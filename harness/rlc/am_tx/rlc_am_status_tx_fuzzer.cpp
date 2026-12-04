// going-deeper (b), track 2: RLC AM STATUS + TX entity harness (written by R1, to be reviewed by R3, owner of
// harness/rlc).
//
// One input = the raw bytes of one RLC AM PDU, data or control (contract H2). The first bit (D/C) is a field of the
// PDU itself, not a selector byte added by the harness. Unlike rlc_am_status_fuzzer.cpp, which calls only the STATUS
// parser (rlc_am_status_pdu::unpack), this calls the real RX entry point rlc_rx_am_entity::handle_pdu
// (lib/rlc/rlc_rx_am_entity.cpp:76; the control/data dispatch is at :87) with a REAL rlc_tx_am_entity wired as its
// status handler. A control PDU is therefore unpacked by the RX entity (rlc_rx_am_entity.cpp:96-104) and handed to
// the real TX entity
// (rlc_tx_am_entity::on_status_pdu :657 -> handle_status_pdu :666): ACK_SN / NACK validation, the ACK loop over the
// TX window, NACK -> retransmission, and the t-PollRetransmit handling all run.
//
// This is the companion the RLC AM RX harness (rlc_am_rx_fuzzer.cpp, PR #72) left open: "the real TX entity is left
// to a later harness". There the TX was a stand-in that only read the STATUS fields; here it is the real entity.
//
// To make the STATUS processing do real work, the TX window must hold outstanding SNs the incoming STATUS can ACK or
// NACK. Each input first runs a fixed preamble (prime_tx_window): push a fixed number of SDUs and pull them into AMD
// PDUs, so the window holds SN 0..preamble_pdus-1 before the fuzzed PDU is delivered. The preamble is identical for
// every input, so it is part of the fixed initial state, not state carried over from a previous input.
//
// Object lifetime (contract H4):
//   - new per input: RX entity + TX entity (protocol state), the surrounding-layer stand-in, two metrics collectors
//   - shared by the process: RX/TX window segment pools, timer_manager, two manual_task_worker, null pcap
//     Shared objects hold no protocol state. The entities are destroyed and their windows return every slot to the
//     pools at the end of each input; a cleanup tick() then drains the timer delete commands and the workers, so
//     nothing left by one input runs inside the next. timer_manager's internal clock/id order carries over but RLC
//     behaviour uses only relative comparisons (measured in S5; see README "입력 사이 상태").
//
// Line numbers refer to OCUDU ef6f83ce (third_party/ocudu/ prefix omitted).

#include "fuzz_support.h"
#include "lib/rlc/rlc_am_interconnect.h"
#include "lib/rlc/rlc_am_pdu.h"
#include "lib/rlc/rlc_bearer_metrics_collector.h"
#include "lib/rlc/rlc_rx_am_entity.h"
#include "lib/rlc/rlc_tx_am_entity.h"
#include "ocudu/pcap/rlc_pcap.h"
#include "ocudu/rlc/rlc_window_seg_pool_factory.h"
#include "ocudu/rlc/rlc_window_seg_pools.h"
#include "ocudu/support/executors/manual_task_worker.h"
#include "ocudu/support/timers.h"
#include <array>
#include <cstdint>
#include <memory>
#include <vector>

using namespace ocudu;

// The binary is built for one bearer configuration the gNB really uses. The default is the default DRB AM bearer of
// 5QI 4, 5, 6, 8, 72, 73, 74, 76 (include/ocudu/du/du_high/du_qos_config_helpers.h:122-134): sn18, and the TX/RX
// timing parameters set below. A 12-bit SRB variant can be added later (loop rule B2) the same way as the AM RX
// harness; it is not built yet because the STATUS+TX code paths do not depend on the SN size.
#if RLC_AM_SN_BITS == 18
static constexpr auto sn_size = rlc_am_sn_size::size18bits;
static rb_id_t        bearer_id()
{
  return drb_id_t::drb1;
}
static auto make_rx_window_pool()
{
  return make_rlc_drb_rx_window_seg_pool(rlc_drb_rx_window_seg_pool_size, rlc_drb_rx_window_seg_size);
}
#else
#error "AM STATUS+TX target requires RLC_AM_SN_BITS=18"
#endif

// gNB default DRB AM parameters (du_qos_config_helpers.h:122-134), stored in their native units. poll_byte is in
// BYTES: the du_qos helper assigns the literal 125 to the int32 rlc_tx_am_config::poll_byte (rlc_config.h:678), so
// 125 bytes is the gNB default on this path. (The rlc_poll_kilo_bytes enum, whose kB125 == 125, is used only on the
// separate RRC/ASN.1 config path, not here.)
static constexpr int32_t  t_poll_retx_ms       = 80;
static constexpr int32_t  poll_pdu             = 64;
static constexpr int32_t  poll_byte            = 125;
static constexpr uint32_t max_retx_thresh      = 4;
static constexpr int32_t  t_reassembly_ms      = 80;
static constexpr int32_t  t_status_prohibit_ms = 10;
// Number of SDUs pushed and pulled into the TX window before the fuzzed PDU. Small so every input is cheap, but > 1
// so an incoming STATUS can ACK some SNs and NACK others. SN 0..preamble_pdus-1 are outstanding afterwards.
static constexpr uint32_t preamble_pdus     = 8;
static constexpr uint32_t preamble_sdu_size = 4; // PDCP header (3 bytes for sn18) + 1 payload byte

namespace {

/// Combined stand-in for the layers around the AM bearer. In the gNB these are PDCP (upper) and the MAC/F1-U (lower);
/// here each callback only reads the values it is given, through observe(), so the sanitizer sees them and the
/// compiler keeps the reads (harness_common.h). It keeps no protocol state, so nothing leaks across inputs (H4).
class surrounding_layers final : public rlc_tx_upper_layer_data_notifier,
                                 public rlc_tx_upper_layer_control_notifier,
                                 public rlc_tx_lower_layer_notifier,
                                 public rlc_rx_upper_layer_data_notifier,
                                 public rlc_metrics_notifier
{
public:
  // rlc_tx_upper_layer_data_notifier: PDCP delivery notifications driven by the ACK loop of handle_status_pdu.
  void on_transmitted_sdu(uint32_t max_tx_pdcp_sn, uint32_t desired_buf_size) override
  {
    ocudu_fuzz::observe((static_cast<uint64_t>(max_tx_pdcp_sn) << 32U) | desired_buf_size);
  }
  void on_delivered_sdu(uint32_t max_deliv_pdcp_sn) override { ocudu_fuzz::observe(max_deliv_pdcp_sn); }
  void on_retransmitted_sdu(uint32_t max_retx_pdcp_sn) override { ocudu_fuzz::observe(max_retx_pdcp_sn); }
  void on_delivered_retransmitted_sdu(uint32_t sn) override { ocudu_fuzz::observe(sn); }

  // rlc_tx_upper_layer_control_notifier: protocol failure (bad ACK_SN) and max-retx reached.
  void on_protocol_failure(rb_id_t /*rb_id*/) override { ocudu_fuzz::observe(0xF1U); }
  void on_max_retx(rb_id_t /*rb_id*/) override { ocudu_fuzz::observe(0xF2U); }

  // rlc_tx_lower_layer_notifier: buffer-state updates toward the MAC.
  void on_buffer_state_update(const rlc_buffer_state& bsr) override { ocudu_fuzz::observe(bsr.pending_bytes); }

  // rlc_rx_upper_layer_data_notifier: a data PDU (D/C = 1) reassembled by the RX entity.
  void on_new_sdu(byte_buffer_chain sdu) override
  {
    uint64_t acc = 0;
    for (uint8_t byte : sdu) {
      acc = acc * 31U + byte;
    }
    ocudu_fuzz::observe(acc);
  }

  // rlc_metrics_notifier: metrics period is 0, so this is never called; defined to satisfy the interface.
  void report_metrics(const rlc_metrics& /*metrics*/) override {}
};

/// Objects created once per process. None holds RLC protocol state.
struct shared_state {
  timer_manager      timers;
  manual_task_worker pcell_worker{128};
  manual_task_worker ue_worker{128};
  null_rlc_pcap      pcap;
  decltype(make_rx_window_pool()) rx_pool = make_rx_window_pool();
  rlc_drb_tx_window_seg_pool      tx_pool{rlc_drb_tx_window_seg_pool_size, rlc_drb_tx_window_seg_size};

  rlc_drb_am_rx_window_seg_pool& rx_am_pool() { return rx_pool->get_pool_of_type<rlc_rx_am_sdu_info>(); }
  rlc_drb_am_tx_window_seg_pool& tx_am_pool() { return tx_pool.get_pool_of_type<rlc_tx_am_sdu_info>(); }
};

shared_state& get_shared_state()
{
  // Built once on the first input (the fuzzing thread), with new and never deleted, to avoid destruction-order
  // problems at exit. It stays reachable, so LeakSanitizer does not report it. Same pattern as the AM RX harness.
  static shared_state& state = *new shared_state();
  return state;
}

rlc_tx_am_config make_tx_config()
{
  rlc_tx_am_config cfg{};
  cfg.sn_field_length  = sn_size;
  cfg.pdcp_sn_len      = pdcp_sn_size::size18bits;
  cfg.t_poll_retx      = t_poll_retx_ms;
  cfg.max_retx_thresh  = max_retx_thresh;
  cfg.poll_pdu         = poll_pdu;
  cfg.poll_byte        = poll_byte;
  cfg.max_window       = 0;
  cfg.queue_size       = 4096;          // gNB default_rlc_queue_size_sdus; large enough for the preamble.
  cfg.queue_size_bytes = 4096U * 1500U; // gNB default_rlc_queue_size_bytes.
  return cfg;
}

rlc_rx_am_config make_rx_config()
{
  rlc_rx_am_config cfg{};
  cfg.sn_field_length   = sn_size;
  cfg.t_reassembly      = t_reassembly_ms;
  cfg.t_status_prohibit = t_status_prohibit_ms;
  // max_sn_per_status stays unset, as in the gNB default DRB AM config.
  return cfg;
}

/// Builds one dummy PDCP data PDU to use as an RLC SDU, copying the layout of test_doubles create_pdcp_pdu for the
/// 18-bit case: D/C = 1, 5 reserved bits = 0, 18-bit PDCP SN, then payload bytes. sdu_size >= 4.
byte_buffer make_pdcp_sdu(uint32_t pdcp_sn, uint32_t sdu_size)
{
  byte_buffer   sdu;
  const uint8_t b0 = static_cast<uint8_t>(0x80U | ((pdcp_sn >> 16U) & 0x03U)); // D/C=1, 5 reserved, top 2 SN bits
  const uint8_t b1 = static_cast<uint8_t>((pdcp_sn >> 8U) & 0xFFU);
  const uint8_t b2 = static_cast<uint8_t>(pdcp_sn & 0xFFU);
  if (not sdu.append(b0) or not sdu.append(b1) or not sdu.append(b2)) {
    return sdu;
  }
  for (uint32_t k = 3; k < sdu_size; ++k) {
    if (not sdu.append(static_cast<uint8_t>(pdcp_sn + k))) {
      break;
    }
  }
  return sdu;
}

/// Primes the TX window with preamble_pdus outstanding SNs, exactly as the gNB TX does when the PDCP feeds it SDUs
/// and the MAC pulls PDUs: handle_sdu enqueues the SDU (rlc_tx_am_entity.cpp:handle_sdu), pull_pdu builds one AMD PDU
/// and advances TX_Next (rlc_tx_am_entity.cpp:pull_pdu). After this, TX_Next_Ack = 0 and TX_Next = preamble_pdus, so
/// an incoming STATUS with ack_sn in (0, preamble_pdus] is inside the window.
void prime_tx_window(rlc_tx_am_entity& tx, shared_state& s)
{
  for (uint32_t i = 0; i < preamble_pdus; ++i) {
    tx.handle_sdu(make_pdcp_sdu(i, preamble_sdu_size), false);
  }
  s.pcell_worker.run_pending_tasks();
  std::array<uint8_t, 64> grant{};
  for (uint32_t i = 0; i < preamble_pdus; ++i) {
    const size_t pdu_len = tx.pull_pdu(grant);
    if (pdu_len == 0) {
      break; // nothing left to pull (should not happen with the sizes above)
    }
  }
  s.pcell_worker.run_pending_tasks();
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  // (1) Copy the input into an OCUDU byte_buffer. Empty / truncated inputs are passed on unchanged; an allocation
  //     failure counts as an ordinary rejection (H10).
  auto pdu = ocudu_fuzz::make_byte_buffer(data, size);
  if (!pdu) {
    ocudu_fuzz::count_input(false);
    return 0;
  }

  // (2) Valid-ratio verdict (H10), with the same basis as the AM RX entity harness (rlc_am_rx_fuzzer.cpp, PR #72):
  //     handle_pdu returns void, so the harness parses once here with the parser the entity will use. A control PDU
  //     (D/C = 0) goes through rlc_am_status_pdu::unpack (the same basis the standalone STATUS parser
  //     rlc_am_status_fuzzer.cpp uses); a data PDU (D/C = 1) goes through the AM data header reader. So for control
  //     PDUs this harness and the STATUS parser agree on the verdict; data PDUs are additionally counted here. An
  //     empty PDU is rejected (the entity drops it before reading the first byte, :80-83). Both parsers only read
  //     the view, so pdu is unchanged; it reaches the entity even when accepted is false, because the gNB also
  //     rejects it inside the entity.
  bool accepted = false;
  if (not pdu.value().empty()) {
    if (rlc_am_status_pdu::is_control_pdu(pdu.value())) {
      rlc_am_status_pdu probe(sn_size);
      accepted = probe.unpack(pdu.value());
    } else {
      rlc_am_pdu_header header{};
      accepted = rlc_am_read_data_pdu_header(pdu.value(), sn_size, &header);
    }
  }
  ocudu_fuzz::count_input(accepted);

  // (3) Shared, protocol-stateless objects (built on the first input only).
  shared_state& s = get_shared_state();

  // (4) Per-input entities and stand-ins. Both entities hold the stand-in and metrics collectors by reference and
  //     each other by raw pointer (status_provider / status_handler / status_notifier). They are unique_ptr so they
  //     can be destroyed before the cleanup tick() in (10). Fresh entities start with all state variables at 0.
  surrounding_layers           layers;
  // Metrics period 0 keeps the metrics timers unarmed, so report_metrics is never called; the stand-in is still
  // passed as the notifier (not nullptr) so that even if a metrics callback ever fired it would be absorbed safely.
  rlc_bearer_metrics_collector tx_metrics{
      gnb_du_id_t::min, du_ue_index_t::MIN_DU_UE_INDEX, bearer_id(), timer_duration{0}, &layers, s.ue_worker};
  rlc_bearer_metrics_collector rx_metrics{
      gnb_du_id_t::min, du_ue_index_t::MIN_DU_UE_INDEX, bearer_id(), timer_duration{0}, &layers, s.ue_worker};
  auto tx = std::make_unique<rlc_tx_am_entity>(gnb_du_id_t::min,
                                               du_ue_index_t::MIN_DU_UE_INDEX,
                                               bearer_id(),
                                               make_tx_config(),
                                               layers,
                                               layers,
                                               layers,
                                               tx_metrics,
                                               s.pcap,
                                               s.pcell_worker,
                                               s.ue_worker,
                                               s.timers,
                                               s.tx_am_pool());
  auto rx = std::make_unique<rlc_rx_am_entity>(gnb_du_id_t::min,
                                               du_ue_index_t::MIN_DU_UE_INDEX,
                                               bearer_id(),
                                               make_rx_config(),
                                               layers,
                                               rx_metrics,
                                               s.pcap,
                                               s.ue_worker,
                                               s.timers,
                                               s.rx_am_pool());
  // Rx/Tx interconnect, exactly as rlc_am_entity does (rlc_am_entity.h:60-62).
  tx->set_status_provider(rx.get());
  rx->set_status_handler(tx.get());
  rx->set_status_notifier(tx.get());

  // (5) Fixed preamble: give the TX an outstanding window for the incoming STATUS to act on.
  prime_tx_window(*tx, s);

  // (6) Real RX entry point. A control PDU is unpacked and handed to the real TX (on_status_pdu -> handle_status_pdu,
  //     run inline by the manual pcell executor); a data PDU is reassembled and may trigger a STATUS report toward
  //     the peer. Ownership of the bytes passes to the entity as a slice.
  rx->handle_pdu(byte_buffer_slice{std::move(pdu.value())});
  s.pcell_worker.run_pending_tasks();
  s.ue_worker.run_pending_tasks();

  // (7) Pull PDUs again so a NACK turns into real retransmissions (rlc_tx_am_entity::pull_pdu rebuilds the NACK'd
  //     SN or segment). Up to preamble_pdus pulls drain whatever the STATUS scheduled for retx.
  {
    std::array<uint8_t, 64> grant{};
    for (uint32_t i = 0; i < preamble_pdus; ++i) {
      if (tx->pull_pdu(grant) == 0) {
        break;
      }
    }
    s.pcell_worker.run_pending_tasks();
    s.ue_worker.run_pending_tasks();
  }

  // (8) Advance time past t-PollRetransmit (+ the RX timers + 1 ms margin): if the poll bit was set and no STATUS
  //     cleared it, t-PollRetransmit expires and schedules a poll retransmission (rlc_tx_am_entity.cpp:
  //     on_expired_poll_retransmit_timer). One tick() = 1 ms; an expiry is queued on the worker, so drain after each.
  for (int32_t ms = 0; ms < t_poll_retx_ms + t_reassembly_ms + t_status_prohibit_ms + 1; ++ms) {
    s.timers.tick();
    s.pcell_worker.run_pending_tasks();
    s.ue_worker.run_pending_tasks();
  }

  // (9) Entity cleanup. stop() stops the timers and turns a queued expiry into a no-op; tx->stop() also defers the
  //     poll-timer stop to the pcell executor (rlc_tx_am_entity.h:176-180). Drain both workers BEFORE reset() so no
  //     task capturing an entity can run after it is destroyed (with the manual executor these lambdas already ran
  //     inline, so this drain is a no-op in the steady path; it removes the dependency on that property). reset()
  //     then destroys the entity, returning its window slots to the pool. RX is destroyed before TX because rx
  //     holds a pointer to tx.
  rx->stop();
  tx->stop();
  s.pcell_worker.run_pending_tasks();
  s.ue_worker.run_pending_tasks();
  rx.reset();
  tx.reset();

  // (10) Timer delete commands free their slots only on the next tick(); draining here leaves the timer_manager and
  //      both workers with no pending work for the next input (H4).
  s.timers.tick();
  s.pcell_worker.run_pending_tasks();
  s.ue_worker.run_pending_tasks();

  return 0; // normal paths return 0 (H5)
}
