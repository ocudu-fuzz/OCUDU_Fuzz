// Multi-PDU RLC UM RX reassembly harness (R2, going-deeper / M5 상태 하니스).
// Owner of harness/rlc is R3; this file is a proposed addition under harness/rlc/um_rx_seq/ (team agreement needed).
//
// WHAT THIS IS, vs R1's rlc_um_rx_fuzzer.cpp (#65):
//   #65:  one input = one RLC UM data PDU. One entity, one handle_pdu, fixed 50 ms, done.
//   here: one input = a SEQUENCE of events (PDU / time) fed to ONE entity, so reassembly state accumulates
//         across PDUs and over time. This is the only way to reach the cross-PDU branches in
//         rlc_rx_um_entity.cpp (overlap loop :315-381, RNR advance :140-150, window cleanup :170-199,
//         timer-running stop :223-239, expiry restart :474-505) — single-PDU input tops out at 192/314 lines.
//
// DESIGN (R2/multi-pdu-reassembly-design; decided items):
//   [2] Framing   = TLV. event = [type:1][len:1][content:len]. Robustness: unknown type -> type&1; len>remaining
//                   -> clamp. One flat libFuzzer blob -> event list.
//   [3] Events    = PDU (feed handle_pdu) and TIME (advance timer). v1 UM only; STATUS is AM-stage.
//   [4] Limits    = <=32 events, TIME<=100 ms each, <=300 ms total (contract 국면2: cap events/bytes/time).
//                   max_len=2048 is a run flag, not enforced here.
//   [5] Reset     = ONE entity for the whole sequence, destroyed + flushed after it (same shared objects as #65).
//   [6] Oracle    = ASan/UBSan (build) + a coarse invariant below; abort() so it rides the v1.2 crash pipeline.
//   [1] Target    = OCUDU ef6f83ce, original pin. Line numbers omit the third_party/ocudu/ prefix.
//
// Object lifetime is identical to #65's (see its (3)-(8)); the comments there apply. Shared objects hold no RLC
// protocol state; the per-sequence entity does, and is reset per input.

#include "fuzz_support.h"
#include "lib/rlc/rlc_bearer_metrics_collector.h"
#include "lib/rlc/rlc_rx_um_entity.h"
#include "lib/rlc/rlc_um_pdu.h"
#include "ocudu/pcap/rlc_pcap.h"
#include "ocudu/rlc/rlc_window_seg_pool_factory.h"
#include "ocudu/support/executors/manual_task_worker.h"
#include "ocudu/support/timers.h"
#include <cstdlib>
#include <memory>

using namespace ocudu;

#if R3_RLC_SN_BITS == 12
static constexpr auto sn_size = rlc_um_sn_size::size12bits;
#elif R3_RLC_SN_BITS == 6
static constexpr auto sn_size = rlc_um_sn_size::size6bits; // exercises the 6-bit SN window/arithmetic path
#else
#error "UM RX seq target needs R3_RLC_SN_BITS=12 or 6"
#endif

namespace {

// --- design [4] limits ---
constexpr size_t  max_events        = 32;  // per-case max measured = 9 (overlap); 3.5x margin
constexpr int32_t t_reassembly_ms   = 50;  // gNB default DRB UM (du_qos_config_helpers.h:66-69)
constexpr int32_t max_time_per_evt  = 100; // 2 x t-Reassembly
constexpr int32_t max_time_total    = 300; // whole sequence
// --- design [2] TLV ---
constexpr size_t  tlv_header_len    = 2;   // [type][len]
enum evt_kind { EVT_TIME = 0, EVT_PDU = 1 };

/// Fake upper layer (PDCP stand-in). Does not queue (queueing would grow memory and misattribute the OOM, #65 H6).
/// Accumulates delivered bytes for the design [6] coarse oracle.
class sdu_sink final : public rlc_rx_upper_layer_data_notifier
{
public:
  uint64_t delivered_bytes = 0;
  void     on_new_sdu(byte_buffer_chain sdu) override
  {
    uint64_t acc = 0;
    for (uint8_t byte : sdu) {
      acc = acc * 31U + byte; // touch every byte so ASan sees out-of-pool reads (#65 note)
    }
    ocudu_fuzz::observe(acc);
    delivered_bytes += sdu.length();
  }
};

/// Built once per process (first input). See #65 (3) for why new-and-never-delete.
struct shared_state {
  timer_manager      timers;
  manual_task_worker ue_worker{128};
  null_rlc_pcap      pcap;
  std::unique_ptr<rlc_drb_rx_window_seg_pool, rlc_pool_deleter> pool =
      make_rlc_drb_rx_window_seg_pool(rlc_drb_rx_window_seg_pool_size, rlc_drb_rx_window_seg_size);
  rlc_drb_um_rx_window_seg_pool& um_pool() { return pool->get_pool_of_type<rlc_rx_um_sdu_info>(); }
};

shared_state& get_shared_state()
{
  static shared_state& state = *new shared_state();
  return state;
}

rlc_rx_um_config make_rx_config()
{
  rlc_rx_um_config cfg{};
  cfg.sn_field_length = sn_size;
  cfg.t_reassembly    = t_reassembly_ms;
  return cfg;
}

/// Advance time by ms, one tick() = 1 ms, draining the worker after each so a queued expiry handler runs
/// (timers.cpp:500 defers the handler; rlc_rx_um_entity.cpp:448-508 runs it). Caller clamps ms.
void advance_time(shared_state& s, int32_t ms)
{
  for (int32_t i = 0; i < ms; ++i) {
    s.timers.tick();
    s.ue_worker.run_pending_tasks();
  }
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  shared_state& s = get_shared_state();

  // (A) ONE entity for the whole sequence (design [5]). A fresh entity starts with all state at 0
  //     (rlc_rx_um_entity.h:48-59): with sn12, SN 2048-4095 is "already passed" on the first PDU and discarded
  //     (:84-88) — real first-PDU behaviour, not a harness defect.
  sdu_sink                     upper;
  rlc_bearer_metrics_collector metrics_coll{
      gnb_du_id_t::min, du_ue_index_t::MIN_DU_UE_INDEX, drb_id_t::drb1, timer_duration{0}, nullptr, s.ue_worker};
  auto entity = std::make_unique<rlc_rx_um_entity>(gnb_du_id_t::min,
                                                   du_ue_index_t::MIN_DU_UE_INDEX,
                                                   drb_id_t::drb1,
                                                   make_rx_config(),
                                                   upper,
                                                   metrics_coll,
                                                   s.pcap,
                                                   s.ue_worker,
                                                   s.timers,
                                                   s.um_pool());

  // (B) TLV event loop (design [2][3]). Walk the blob; each event is one PDU or one time step.
  size_t   pos            = 0;
  size_t   n_events       = 0;
  int32_t  time_spent     = 0;
  bool     any_pdu_parsed = false; // for the count_input valid-ratio verdict
  uint64_t fed_bytes      = 0;     // design [6] coarse oracle bound

  while (pos + tlv_header_len <= size && n_events < max_events) {
    const uint8_t type = data[pos];
    size_t        len  = data[pos + 1];
    pos += tlv_header_len;

    const size_t avail = size - pos;
    if (len > avail) {
      len = avail; // robustness rule 2: clamp to remaining bytes
    }
    const uint8_t* content = data + pos;
    pos += len;
    ++n_events;

    if ((type & 1) == EVT_PDU) {
      // One RLC UM data PDU. Parse the header once for the valid-ratio verdict (handle_pdu returns void), then
      // hand the bytes to the real RX entry point; the entity re-checks and may discard (:47-50).
      auto pdu = ocudu_fuzz::make_byte_buffer(content, len);
      if (!pdu) {
        continue; // allocation failure = ordinary rejection; does not count as a parsed PDU
      }
      rlc_um_pdu_header header{};
      any_pdu_parsed |= rlc_um_read_data_pdu_header(pdu.value(), sn_size, &header);
      fed_bytes += len;
      entity->handle_pdu(byte_buffer_slice{std::move(pdu.value())});
      s.ue_worker.run_pending_tasks();
    } else {
      // Time step. First content byte = ms (0 if empty), clamped per-event and against the total budget.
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

  // (C) Valid-ratio verdict (H10). PROPOSAL: a sequence counts as "accepted" if >=1 PDU event's header parsed.
  //     The single-PDU harnesses count one header; the natural multi-PDU analogue needs team sign-off (open Q).
  ocudu_fuzz::count_input(any_pdu_parsed);

  // (D) Oracle, design [6]. ASan/UBSan already watch memory. Coarse invariant: a reassembled SDU cannot deliver
  //     more bytes than were fed in. fed_bytes counts PDU *content* (header included), so this is conservative —
  //     a violation is unambiguously wrong. Stronger per-SN and AM NACK (so_start<=so_end, O2) checks are TODO
  //     for the AM stage. abort() routes into the v1.2 crash pipeline (exit code + stack_hash dedup).
  //     RLC_SEQ_SKIP_KNOWN gates known behaviours (O1 handled by #66, O4 dup delivery) the same way the team's
  //     skip-known builds do; v1 leaves the hook as a compile flag.
#ifndef RLC_SEQ_SKIP_KNOWN
  if (upper.delivered_bytes > fed_bytes) {
    std::abort();
  }
#endif

  // (E) Cleanup (identical to #65 (7)-(8)): stop() neutralizes a queued expiry; reset() returns window slots to
  //     the pool; the trailing tick() frees the timers' delete-commands so the next input starts clean (H4).
  entity->stop();
  entity.reset();
  s.timers.tick();
  s.ue_worker.run_pending_tasks();

  return 0; // H5
}
