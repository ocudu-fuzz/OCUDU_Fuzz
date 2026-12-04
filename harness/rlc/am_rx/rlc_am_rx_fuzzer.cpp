// going-deeper (b), track 2: RLC AM RX entity harness (written by R1, to be reviewed by R3, owner of harness/rlc).
//
// One input = the raw bytes of one RLC AM PDU, data or control (contract H2). The first bit (D/C) is a field of the
// PDU itself, not a selector byte added by the harness. Unlike rlc_am_data_fuzzer.cpp / rlc_am_status_fuzzer.cpp,
// which call only the parsers, this calls the real RX entry point rlc_rx_am_entity::handle_pdu
// (lib/rlc/rlc_rx_am_entity.cpp:76). So window storage, reassembly, state-variable updates, STATUS report building
// and the t-Reassembly / t-StatusProhibit expiries run after the header is parsed.
//
// RX only. The TX entity of the bearer is replaced by tx_stand_in below, which does what the real TX does with the
// RX entity and nothing else (see README.md, section "TX 대역"). The real TX entity is left to a later harness.
//
// Object lifetime (contract H4; README.md, section "입력 사이 상태"):
//   - new per input: RX entity (protocol state), fake upper layer, TX stand-in, metrics collector
//   - shared by the process: window segment pool, timer_manager, manual_task_worker, null pcap
//     Shared objects hold no protocol state. After cleanup (7)-(8) nothing is left that changes the next input's RLC
//     behaviour. timer_manager's internal queue/deque state does carry over and shows up in coverage (measured for
//     both binaries, see README: one process vs. one process per input differs only outside lib/rlc). Timer id
//     order and timer_manager's internal clock do change, but comparisons are relative, so RLC behaviour does not
//     depend on them.
//
// Line numbers below refer to OCUDU ef6f83ce (third_party/ocudu/ prefix omitted).

#include "fuzz_support.h"
#include "lib/rlc/rlc_am_interconnect.h"
#include "lib/rlc/rlc_am_pdu.h"
#include "lib/rlc/rlc_bearer_metrics_collector.h"
#include "lib/rlc/rlc_rx_am_entity.h"
#include "ocudu/pcap/rlc_pcap.h"
#include "ocudu/rlc/rlc_window_seg_pool_factory.h"
#include "ocudu/support/executors/manual_task_worker.h"
#include "ocudu/support/timers.h"
#include <algorithm>
#include <memory>
#include <vector>

using namespace ocudu;

// Two binaries are built from this file. Each one is a bearer configuration the gNB really uses:
//   R3_RLC_SN_BITS=18  default DRB AM of 5QI 4, 5, 6, 8, 72, 73, 74 and 76
//                      (include/ocudu/du/du_high/du_qos_config_helpers.h:129-132 for 5QI 4)
//                      sn18, t-Reassembly 80 ms, t-StatusProhibit 10 ms, DRB window segment pool.
//                      The other default AM DRBs differ in t-Reassembly only: 20 ms for 5QI 9, 10, 69, 70
//                      (:429, :455, :481, :507) and 40 ms for 5QI 71 (:209).
//   R3_RLC_SN_BITS=12  default SRB1/2  (include/ocudu/rlc/rlc_srb_config_factory.h:35-38)
//                      sn12, t-Reassembly 35 ms, t-StatusProhibit 0 (timer unused), SRB window segment pool
// Both leave max_sn_per_status unset, so a STATUS report may visit the whole window (rlc_rx_am_entity.cpp:53-62).
// The metrics period is 0 in both binaries: that is the SRB default (rlc_srb_config_factory.h:39) and, for a DRB,
// a deployment with RLC metrics reporting switched off (du_qos_config_helpers.h:133 takes the period as a parameter).
// The gNB picks the pool by bearer type (lib/rlc/rlc_factory.cpp:64); pool sizes are the gNB defaults
// (include/ocudu/rlc/rlc_window_seg_pools.h:12-23, used by du_high_configuration.h:56-61).
#if R3_RLC_SN_BITS == 18
static constexpr auto    sn_size              = rlc_am_sn_size::size18bits;
static constexpr int32_t t_reassembly_ms      = 80;
static constexpr int32_t t_status_prohibit_ms = 10;
static rb_id_t           bearer_id()
{
  return drb_id_t::drb1;
}
static auto make_window_pool()
{
  return make_rlc_drb_rx_window_seg_pool(rlc_drb_rx_window_seg_pool_size, rlc_drb_rx_window_seg_size);
}
#elif R3_RLC_SN_BITS == 12
static constexpr auto    sn_size              = rlc_am_sn_size::size12bits;
static constexpr int32_t t_reassembly_ms      = 35;
static constexpr int32_t t_status_prohibit_ms = 0;
static rb_id_t           bearer_id()
{
  return srb_id_t::srb1;
}
static auto make_window_pool()
{
  return make_rlc_srb_rx_window_seg_pool(rlc_srb_rx_window_seg_pool_size, rlc_srb_rx_window_seg_size);
}
#else
#error "AM RX target requires R3_RLC_SN_BITS=12 (SRB profile) or 18 (DRB profile)"
#endif

// t-Reassembly must be positive: with 0 or less the entity sets no expiry callback (rlc_rx_am_entity.cpp:48-50).
static_assert(t_reassembly_ms > 0, "t-Reassembly must be positive");

namespace {

/// Fake upper layer (stand-in for PDCP), same as in rlc_um_rx_fuzzer.cpp (PR #65). It does not queue SDUs: queueing
/// would grow memory on every input until libFuzzer's memory limit fires and blames the input of that moment (H6).
class sdu_sink final : public rlc_rx_upper_layer_data_notifier
{
public:
  void on_new_sdu(byte_buffer_chain sdu) override
  {
    // Read every byte of the reassembled SDU so that the memory it points to is really touched.
    // Note: byte_buffer uses a preallocated segment pool (lib/support/byte_buffer.cpp:11, :24). ASan therefore only
    // catches accesses that leave the pool, not bad reads inside it [inferred from code reading].
    // observe() keeps the compiler from removing the reads (harness_common.h:38-42).
    uint64_t acc = 0;
    for (uint8_t byte : sdu) {
      acc = acc * 31U + byte;
    }
    ocudu_fuzz::observe(acc);
  }
};

/// Stand-in for the TX entity of the same AM bearer. In the gNB, rlc_am_entity always connects RX and TX in three
/// directions (lib/rlc/rlc_am_entity.h, constructor):
///   (a) RX -> TX  status_handler->on_status_pdu(): a STATUS PDU sent by the UE     (rlc_rx_am_entity.cpp:102)
///   (b) RX -> TX  status_notifier->on_status_report_changed(): a report is ready   (rlc_rx_am_entity.cpp:681)
///   (c) TX -> RX  status_report_required() / get_status_pdu(): TX fetches it       (rlc_tx_am_entity.cpp:168-173)
/// (a) and (b) are raw pointers that default to nullptr and are called without a check (rlc_rx_am_entity.h:84-86),
/// so an RX entity without them crashes on a null pointer. That would be a harness defect, not an OCUDU bug.
class tx_stand_in final : public rlc_tx_am_status_handler, public rlc_tx_am_status_notifier
{
public:
  /// (a) The real TX hands the report to its own executor (rlc_tx_am_entity.cpp:657-664) and walks the ACK/NACK list
  /// there (handle_status_pdu, :666). That list handling is TX code and out of scope here. Read every field instead,
  /// so that what the RX-side parser produced is really touched.
  void on_status_pdu(rlc_am_status_pdu status) override
  {
    uint64_t acc = status.ack_sn;
    for (const rlc_am_status_nack& nack : status.get_nacks()) {
      acc = acc * 31U + nack.nack_sn;
      acc = acc * 31U + (nack.has_so ? (static_cast<uint64_t>(nack.so_start) << 16U) | nack.so_end : 0U);
      acc = acc * 31U + (nack.has_nack_range ? nack.nack_range : 0U);
    }
    ocudu_fuzz::observe(acc);
  }

  /// (b) The real TX only schedules a buffer-state update here (rlc_tx_am_entity.cpp:862-865 calls
  /// handle_changed_buffer_state, which defers to the cell executor at :1000-1008); the report itself is fetched
  /// later, at a transmit opportunity. The stand-in does that in transmit_opportunity(), so nothing to do here.
  void on_status_report_changed() override {}
};

/// Objects created once per process.
struct shared_state {
  /// Timer manager. The entity constructor creates three timers (status_prohibit and reassembly:
  /// rlc_rx_am_entity.cpp:29-30, high_metrics: rlc_rx_entity.h:33). Destroying the entity only queues delete commands
  /// (lib/support/timers.cpp:208-213); the slots are freed on the next tick() (timers.cpp:350-363).
  timer_manager timers;
  /// Task queue that receives timer expiries (timers.cpp:500, defer) and the deferred start of t-StatusProhibit
  /// (rlc_rx_am_entity.cpp:657). It remembers the thread that created it (manual_task_worker.h:17) and runs execute()
  /// inline on that thread (:28). libFuzzer feeds inputs from one thread, so creating it on the first input is fine.
  manual_task_worker ue_worker{128};
  /// No pcap output, no state (include/ocudu/pcap/rlc_pcap.h:85-96).
  null_rlc_pcap pcap;
  /// Window segment pool of the bearer type (see the profile comment at the top). In the gNB, too, many entities
  /// share one pool. When the entity is destroyed, its window destroys the value in every slot and returns the slots
  /// (include/ocudu/adt/segmented_circular_map.h:370, :521-531, :143-149). So no segment of one input is left for the
  /// next. The AM slot value owns its buffers (rlc_rx_am_entity.h:34-45: byte_buffer_slice or std::set of segments),
  /// so destroying the value releases them.
  /// Note: a returned slot goes back to the pool's free list without being poisoned (segmented_circular_map.h:143-149).
  /// ASan therefore does not see a stale reference into a returned slot [inferred from code reading].
  decltype(make_window_pool()) pool = make_window_pool();

  rlc_drb_am_rx_window_seg_pool& am_pool() { return pool->get_pool_of_type<rlc_rx_am_sdu_info>(); }
};

shared_state& get_shared_state()
{
  // Function-local static: built once, on the first call (= first input, fuzzing thread). Created with new and never
  // deleted, to avoid destruction-order problems at exit; it stays reachable, so LeakSanitizer does not report it.
  // Same as rlc_um_rx_fuzzer.cpp (PR #65). The OCUDU RRC fuzzer also creates its shared state once with new and never
  // deletes it (tests/fuzz/rrc/rrc_ue_fuzzer.cpp:115-126 state, :321-324 creation).
  static shared_state& state = *new shared_state();
  return state;
}

rlc_rx_am_config make_rx_config()
{
  rlc_rx_am_config cfg{};
  cfg.sn_field_length   = sn_size;
  cfg.t_reassembly      = t_reassembly_ms;
  cfg.t_status_prohibit = t_status_prohibit_ms;
  // max_sn_per_status stays unset, as in both gNB default configurations.
  return cfg;
}

/// One transmit opportunity of the TX stand-in: what the real TX does when the MAC asks it for a PDU and RX has a
/// STATUS report to send. Call order copied from the real TX:
///   - buffer state: status_report_required() -> get_status_pdu_length()        (rlc_tx_am_entity.cpp:1074-1075)
///   - pull:         status_report_required() -> get_status_pdu() -> trim if it does not fit -> pack()
///                                                                               (rlc_tx_am_entity.cpp:168-183)
/// Grant size. In the gNB the MAC grant follows the length reported in the buffer state, so the stand-in grants
/// exactly that length (at least the 3-byte minimum the real TX requires, rlc_tx_am_entity.cpp:169-172).
/// pack() writes without checking the buffer size (lib/rlc/rlc_am_pdu.cpp:412-466, :469-525, :527-539); the real
/// TX relies on the size check before it in the same way. The grant is therefore a heap buffer of exactly the
/// granted length: if pack() writes more bytes than the size the report claims (get_packed_size), AddressSanitizer
/// reports it. With a larger fixed buffer that class of bug would go unseen. In this single-threaded harness the
/// reported length equals the size of the report fetched next, so rlc_am_status_pdu::trim is not exercised; the
/// branch is kept to follow the real call order.
/// get_status_pdu() clears the "report wanted" flag and, when t-StatusProhibit is configured, defers the start of
/// that timer to the UE executor with a lambda that captures the entity (rlc_rx_am_entity.cpp:653-661). The caller
/// must therefore run the pending tasks before the entity is destroyed; this function does it right away.
void transmit_opportunity(rlc_rx_am_entity& rx, shared_state& s)
{
  if (not rx.status_report_required()) {
    return;
  }
  const size_t grant_len =
      std::max<size_t>(rx.get_status_pdu_length(), rlc_am_nr_status_pdu_sizeof_header_ack_sn);
  std::vector<uint8_t> grant(grant_len);

  rlc_am_status_pdu& status = rx.get_status_pdu();
  if (status.get_packed_size() > grant.size() and not status.trim(grant.size())) {
    s.ue_worker.run_pending_tasks();
    return;
  }
  const size_t pdu_len = status.pack(span<uint8_t>{grant.data(), grant.size()});

  // Read the packed STATUS PDU, so that every NACK the RX entity put into the report ends up in bytes that are read.
  uint64_t acc = pdu_len;
  for (size_t i = 0; i != pdu_len and i != grant.size(); ++i) {
    acc = acc * 31U + grant[i];
  }
  ocudu_fuzz::observe(acc);

  // Runs the deferred start of t-StatusProhibit (no-op for the SRB profile, where the timer is not configured).
  s.ue_worker.run_pending_tasks();
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  // (1) Copy the input into an OCUDU byte_buffer. Empty and truncated inputs are passed on unchanged. An allocation
  //     failure counts as an ordinary rejection (H10 v1.2 proposal, docs/contracts/harness-runner.md:188-189).
  auto pdu = ocudu_fuzz::make_byte_buffer(data, size);
  if (!pdu) {
    ocudu_fuzz::count_input(false);
    return 0;
  }

  // (2) Valid-ratio verdict (H10, harness-runner.md:28). handle_pdu returns void, so the harness parses once here,
  //     with the parser the entity is going to use for this PDU (rlc_rx_am_entity.cpp:87):
  //       control PDU -> rlc_am_status_pdu::unpack        (entity: :100)  = verdict of rlc_am_status_fuzzer.cpp
  //       data PDU    -> rlc_am_read_data_pdu_header       (entity: :126)  = verdict of rlc_am_data_fuzzer.cpp
  //     An empty PDU is rejected: the entity drops it before looking at the first byte (:80-83), and
  //     is_control_pdu() would read that byte (lib/rlc/rlc_am_pdu.cpp:168-171).
  //     Both parsers only read the view, so pdu is unchanged. The PDU goes to the entity even if accepted is false:
  //     the gNB also rejects it inside the entity.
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

  // (3) Shared objects (actually built on the first input only).
  shared_state& s = get_shared_state();

  // (4) Per-input objects. The entity holds upper and metrics_coll by reference (rlc_rx_entity.h:46, :54) and tx by
  //     pointer, so it must be destroyed first; declaration order (last declared, first destroyed) already
  //     guarantees that. The entity is a unique_ptr for another reason: it must be gone before the cleanup tick()
  //     in (8), see (7).
  //     - metrics period 0: high_metrics_timer is not started (rlc_rx_entity.h:36-42) and metrics recording is off
  //       (lib/rlc/rlc_rx_metrics_container.h:16-23), so only the two protocol timers can run.
  //     - metrics notifier nullptr: with period 0 nothing is ever reported, as in rlc_um_rx_fuzzer.cpp (PR #65).
  //       The object setup otherwise follows tests/benchmarks/rlc/rlc_am_rx_benchmark.cpp:233-268.
  //     - bearer id: selects nothing inside the RX entity; it appears in log and pcap context only. The profile
  //       chooses it together with the pool, to match what the gNB would create.
  //     A new entity starts with all four state variables at 0 (rlc_rx_am_entity.h:49-69), so the receiving window
  //     is [0, AM_Window_Size). An SN outside it is discarded at once (rlc_rx_am_entity.cpp:156-162). That is the
  //     real first-PDU behaviour, not a harness defect.
  sdu_sink                     upper;
  tx_stand_in                  tx;
  rlc_bearer_metrics_collector metrics_coll{
      gnb_du_id_t::min, du_ue_index_t::MIN_DU_UE_INDEX, bearer_id(), timer_duration{0}, nullptr, s.ue_worker};
  auto entity = std::make_unique<rlc_rx_am_entity>(gnb_du_id_t::min,
                                                   du_ue_index_t::MIN_DU_UE_INDEX,
                                                   bearer_id(),
                                                   make_rx_config(),
                                                   upper,
                                                   metrics_coll,
                                                   s.pcap,
                                                   s.ue_worker,
                                                   s.timers,
                                                   s.am_pool());
  // Rx/Tx interconnect, as rlc_am_entity does. Without it (a)/(b) above are null pointers.
  entity->set_status_handler(&tx);
  entity->set_status_notifier(&tx);

  // (5) Real RX entry point. The byte_buffer is passed as a slice, giving ownership to the entity. Tasks queued
  //     during processing run right away, then the TX stand-in gets its first transmit opportunity: a data PDU with
  //     the poll bit set (and a valid header plus at least one payload byte, :126-138) asks for a STATUS report at
  //     once (rlc_rx_am_entity.cpp:150-153, :117-121), also when its SN is outside the window (:156 comes later).
  entity->handle_pdu(byte_buffer_slice{std::move(pdu.value())});
  s.ue_worker.run_pending_tasks();
  transmit_opportunity(*entity, s);

  // (6) Advance time by t_reassembly + t_status_prohibit + 1 ms (README): "the UE sent one PDU and nothing more".
  //     - One tick() = 1 ms. On expiry timer_manager does not call the handler directly; it queues it on the worker
  //       (timers.cpp:500), so run_pending_tasks() is needed after every tick().
  //     - One transmit opportunity per ms, as the MAC would offer one per slot.
  //     - t-Reassembly, if (5) started it (rlc_rx_am_entity.cpp:299-322), expires after t_reassembly ticks. Its
  //       handler updates RX_Highest_Status, rebuilds the STATUS report and asks for it to be sent
  //       (rlc_rx_am_entity.cpp:697-758). The next transmit opportunity fetches that report, which starts
  //       t-StatusProhibit; t_status_prohibit ticks later that timer expires too
  //       (on_expired_status_prohibit_timer, rlc_rx_am_entity.cpp:689-695). The extra tick is a margin.
  //     - For inputs that start no timer (header failure, SN outside the window without the poll bit, SN 0 without
  //       a gap, ...) the loop does nothing but tick. The tick count is fixed, so every input gets the same time.
  for (int32_t ms = 0; ms != t_reassembly_ms + t_status_prohibit_ms + 1; ++ms) {
    s.timers.tick();
    s.ue_worker.run_pending_tasks();
    transmit_opportunity(*entity, s);
  }

  // (7) Entity cleanup. No task that captures the entity is pending here: transmit_opportunity() ran them.
  //     stop() stops all three timers and turns an already queued expiry into a no-op
  //     (rlc_rx_am_entity.h:147-156). The gNB also calls stop() before deleting a bearer
  //     (comment at rlc_rx_entity.h:57-65).
  //     reset() destroys the entity: the window returns its slots to the pool (the premise of sharing the pool), and
  //     the timers leave only delete commands.
  entity->stop();
  entity.reset();

  // (8) Timer delete commands free their slots only on the next tick() (timers.cpp:564-567 -> :350-363). Doing it
  //     here makes every input start with a timer_manager and worker that have no pending commands or tasks
  //     (H4: work left by one input must not run inside the next).
  s.timers.tick();
  s.ue_worker.run_pending_tasks();

  // (9) On return metrics_coll, tx and upper are destroyed (reverse declaration order). Always returns 0 (H5).
  return 0;
}
