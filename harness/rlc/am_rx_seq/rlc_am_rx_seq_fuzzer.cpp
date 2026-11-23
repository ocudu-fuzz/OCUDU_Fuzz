// Multi-PDU RLC AM RX reassembly + STATUS harness (R2, going-deeper / M5).
// Sibling of um_rx_seq: same TLV sequence framing, but the AM RX entity also builds STATUS (ACK/NACK)
// reports and runs a second timer (t-StatusProhibit). A malicious UE drives both the data path
// (handle_data_pdu -> reassembly) and, via the D/C bit in the PDU bytes, the control path
// (handle_control_pdu). Target: OCUDU ef6f83ce, original pin. Owner of harness/rlc is R3; proposed addition.
//
// vs um_rx_seq:
//   * entity REQUIRES a status handler + notifier (fake TX) or the STATUS path null-derefs (analysis C2).
//   * new event STATUS: pull get_status_pdu() -> drives NACK/ACK generation (where O2 lives, :553/:602).
//   * oracle adds a property check: every NACK with has_so must satisfy so_start <= so_end. OCUDU's own
//     ocudu_assert for this (:608) is compiled out at ASSERT_LEVEL=NONE, so the harness checks it and
//     abort()s so it rides the v1.2 crash pipeline. This catches O2 without a patched reference.
//
// DESIGN decisions carried from um_rx_seq: [2] TLV framing, [4] caps, [5] one entity/sequence + flush,
// [7] per-config binary. New: event kinds {PDU, TIME, STATUS}; two timers advanced by TIME.

#include "fuzz_support.h"
#include "lib/rlc/rlc_bearer_metrics_collector.h"
#include "lib/rlc/rlc_rx_am_entity.h"
#include "ocudu/pcap/rlc_pcap.h"
#include "ocudu/rlc/rlc_window_seg_pool_factory.h"
#include "ocudu/support/executors/manual_task_worker.h"
#include "ocudu/support/timers.h"
#include <cstdlib>
#include <memory>

using namespace ocudu;

#if R3_RLC_SN_BITS == 12
static constexpr auto sn_size = rlc_am_sn_size::size12bits;
#elif R3_RLC_SN_BITS == 18
static constexpr auto sn_size = rlc_am_sn_size::size18bits;
#else
#error "AM RX seq target needs R3_RLC_SN_BITS=12 or 18"
#endif

namespace {
constexpr size_t  max_events       = 32;
constexpr int32_t t_reassembly_ms  = 80; // gNB default AM DRB (du_qos_config_helpers.h)
constexpr int32_t t_status_proh_ms = 10;
constexpr int32_t max_time_per_evt = 160; // 2 x t-Reassembly
constexpr int32_t max_time_total   = 500;
constexpr size_t  tlv_header_len   = 2;
enum evt_kind { EVT_TIME, EVT_PDU, EVT_STATUS };

/// Fake upper layer (PDCP stand-in). Touches every delivered byte so ASan sees out-of-pool reads.
class sdu_sink final : public rlc_rx_upper_layer_data_notifier
{
public:
  void on_new_sdu(byte_buffer_chain sdu) override
  {
    uint64_t acc = 0;
    for (uint8_t byte : sdu) {
      acc = acc * 31U + byte;
    }
    ocudu_fuzz::observe(acc);
  }
};

/// Fake TX side. The RX entity forwards received control (STATUS) PDUs here and notifies when its own
/// status report changes. Both are required (set_status_handler/notifier) or the STATUS path null-derefs.
class fake_tx final : public rlc_tx_am_status_handler, public rlc_tx_am_status_notifier
{
public:
  void on_status_pdu(rlc_am_status_pdu /*status*/) override {}
  void on_status_report_changed() override {}
};

struct shared_state {
  timer_manager      timers;
  manual_task_worker ue_worker{128};
  null_rlc_pcap      pcap;
  std::unique_ptr<rlc_drb_rx_window_seg_pool, rlc_pool_deleter> pool =
      make_rlc_drb_rx_window_seg_pool(rlc_drb_rx_window_seg_pool_size, rlc_drb_rx_window_seg_size);
  rlc_drb_am_rx_window_seg_pool& am_pool() { return pool->get_pool_of_type<rlc_rx_am_sdu_info>(); }
};

shared_state& get_shared_state()
{
  static shared_state& state = *new shared_state();
  return state;
}

rlc_rx_am_config make_rx_config()
{
  rlc_rx_am_config cfg{};
  cfg.sn_field_length   = sn_size;
  cfg.t_reassembly      = t_reassembly_ms;
  cfg.t_status_prohibit = t_status_proh_ms;
  return cfg;
}

void advance_time(shared_state& s, int32_t ms)
{
  for (int32_t i = 0; i < ms; ++i) {
    s.timers.tick();
#ifndef RLC_AM_RX_FUZZ_RACE
    s.ue_worker.run_pending_tasks();
#endif
    // RLC_AM_RX_FUZZ_RACE: tick WITHOUT draining, so a t-Reassembly expiry stays deferred on ue_worker.
    // A subsequent PDU event then runs (restarting the timer or moving the window) before the deferred
    // handler executes on the next drain, opening the "already restarted" / "trigger out of window"
    // branches of on_expired_reassembly_timer (rlc_rx_am_entity.cpp:702-709 — design item A7).
  }
}

/// Oracle for O2: a NACK describing a byte range must have so_start <= so_end. OCUDU's own assert for this
/// is compiled out (ASSERT_LEVEL=NONE), so check it here. Pulling the report also exercises :553/:602.
void pull_status_and_check(rlc_rx_am_entity& ent)
{
  if (!ent.status_report_required()) {
    return;
  }
  const rlc_am_status_pdu& status = ent.get_status_pdu();
  for (const rlc_am_status_nack& nack : status.get_nacks()) {
    if (nack.has_so && nack.so_start > nack.so_end) {
      // O2-class: malformed NACK byte range. Define RLC_AM_SKIP_KNOWN_O2 to suppress this known finding
      // and let a campaign hunt other bugs (its stack_hash is this one abort site, so dedup also handles it).
#ifndef RLC_AM_SKIP_KNOWN_O2
      std::abort();
#endif
    }
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  shared_state& s = get_shared_state();

  sdu_sink                     upper;
  fake_tx                      tx;
  rlc_bearer_metrics_collector metrics_coll{
      gnb_du_id_t::min, du_ue_index_t::MIN_DU_UE_INDEX, drb_id_t::drb1, timer_duration{0}, nullptr, s.ue_worker};
  auto entity = std::make_unique<rlc_rx_am_entity>(gnb_du_id_t::min,
                                                   du_ue_index_t::MIN_DU_UE_INDEX,
                                                   drb_id_t::drb1,
                                                   make_rx_config(),
                                                   upper,
                                                   metrics_coll,
                                                   s.pcap,
                                                   s.ue_worker,
                                                   s.timers,
                                                   s.am_pool());
  entity->set_status_handler(&tx);
  entity->set_status_notifier(&tx);

  size_t  pos = 0, n_events = 0;
  int32_t time_spent = 0;
  while (pos + tlv_header_len <= size && n_events < max_events) {
    const uint8_t type = data[pos];
    size_t        len  = data[pos + 1];
    pos += tlv_header_len;
    const size_t avail = size - pos;
    if (len > avail) {
      len = avail;
    }
    const uint8_t* content = data + pos;
    pos += len;
    ++n_events;

    // kind: odd -> PDU (data or control, by the D/C bit in bytes); even&2 -> STATUS; else TIME.
    const evt_kind kind = (type & 1) ? EVT_PDU : ((type & 2) ? EVT_STATUS : EVT_TIME);
    if (kind == EVT_PDU) {
      auto pdu = ocudu_fuzz::make_byte_buffer(content, len);
      if (!pdu) {
        continue;
      }
      entity->handle_pdu(byte_buffer_slice{std::move(pdu.value())});
      s.ue_worker.run_pending_tasks();
    } else if (kind == EVT_STATUS) {
      pull_status_and_check(*entity);
      s.ue_worker.run_pending_tasks();
    } else {
      int32_t ms = (len >= 1) ? static_cast<int32_t>(content[0]) : 0;
      if (ms > max_time_per_evt) {
        ms = max_time_per_evt;
      }
      if (time_spent + ms > max_time_total) {
        ms = max_time_total - time_spent;
      }
      time_spent += ms;
      advance_time(s, ms);
    }
  }

  ocudu_fuzz::count_input(n_events > 0);

  entity->stop();
  entity.reset();
  s.timers.tick();
  s.ue_worker.run_pending_tasks();
  return 0;
}
