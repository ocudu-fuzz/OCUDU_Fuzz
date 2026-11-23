// RLC AM TX retransmission-state harness (R2, going-deeper / M5).
// NEW attack surface vs the RX harnesses: a malicious UE sends STATUS PDUs (ACK/NACK) that drive the
// gNB TX entity's retransmission state machine (rlc_tx_am_entity::on_status_pdu -> handle_status_pdu ->
// handle_nack -> retx bookkeeping). Unexplored: the stateful HANDLING of attacker STATUS, not the parser
// (rlc_am_status_fuzzer already covers unpack()). Target: OCUDU ef6f83ce, original pin. R3-owned tree.
//
// v2 coverage note: a first version parsed raw STATUS bytes via unpack(), which left the SO-range
// (partial-segment) retransmission and SDU-discard paths of rlc_tx_am_entity under-covered, because
// whole-SDU NACKs dominate and the byte-level SO format is a narrow target. v2 builds the STATUS from
// fuzzer-controlled fields (ack_sn + NACKs each with has_so/so_start/so_end and nack_range), so SO-range
// and NACK-range retx are driven directly; it also varies the pull buffer size (forces retx segmentation),
// enables pdcp_sn_len, and adds a DISCARD event. Measured effect on rlc_tx_am_entity.cpp: lines 70.9->75.1%,
// branches 61.5->66.8%; discard_sdu 0->64%, build_new_pdu 62->75%, build_continued_sdu_segment 61->63%.
// Note: rlc_retx_queue::{has_sn,remove_sn,clear} and rlc_tx_amd_retx::includes are NOT reachable by any
// harness — they have zero call sites in OCUDU (dead/API-complete code), so they are not a coverage target.
//
// TLV event stream, type % 5 selects the event:
//   SDU     (0): queue an SDU for transmission
//   PULL    (1): pull_pdu() with a fuzzer-sized buffer (small buffer -> segmentation) -> PDU in flight
//   STATUS  (2): build a STATUS from fuzzer fields and feed on_status_pdu()           <-- the attack
//   TIME    (3): advance t-Poll-Retx
//   DISCARD (4): discard_sdu() (upper-layer SDU discard by PDCP SN)
// Oracle: ASan/UBSan on the retx state machine (retx-count over/underflow, OOB in the retx queue/window,
// segment-offset arithmetic, UB in max-retx handling). One entity per input; reset + flush after.

#include "fuzz_support.h"
#include "lib/rlc/rlc_bearer_metrics_collector.h"
#include "lib/rlc/rlc_tx_am_entity.h"
#include "ocudu/pcap/rlc_pcap.h"
#include "ocudu/ran/pdcp/pdcp_sn_size.h"
#include "ocudu/rlc/rlc_window_seg_pool_factory.h"
#include "ocudu/support/executors/manual_task_worker.h"
#include "ocudu/support/timers.h"
#include <array>
#include <memory>
#include <random>
#include <vector>

using namespace ocudu;

#ifdef RLC_AM_TX_FUZZ_STATE
// Lightweight observable state feedback (coarse SGFuzz-style). Exposes a per-input "state bucket" derived
// from observable retx-state signals as an extra 8-bit coverage-counter region, so libFuzzer rewards inputs
// that reach new retx states (max-retx hit, protocol-failure, deeper retx/STATUS sequences). The harness
// cannot read the entity's private state, so the signal is built from observable callbacks + event counts.
namespace {
uint8_t   tx_state_counters[256];
uintptr_t tx_state_pctable[256 * 2]; // libFuzzer needs a PC table matching the counters region
unsigned  tx_obs_max_retx   = 0;
unsigned  tx_obs_proto_fail = 0;
unsigned  tx_obs_pulls      = 0;
unsigned  tx_obs_status     = 0;
} // namespace
extern "C" void __sanitizer_cov_8bit_counters_init(uint8_t* start, uint8_t* stop);
extern "C" void __sanitizer_cov_pcs_init(const uintptr_t* beg, const uintptr_t* end);
__attribute__((constructor)) static void tx_state_register()
{
  for (size_t i = 0; i < 256; ++i) {
    tx_state_pctable[2 * i]     = reinterpret_cast<uintptr_t>(&tx_state_counters[i]); // non-null fake PC
    tx_state_pctable[2 * i + 1] = 0;                                                  // flags
  }
  __sanitizer_cov_8bit_counters_init(tx_state_counters, tx_state_counters + sizeof(tx_state_counters));
  __sanitizer_cov_pcs_init(tx_state_pctable, tx_state_pctable + 256 * 2);
}
static inline void tx_state_reset()
{
  tx_obs_max_retx = tx_obs_proto_fail = tx_obs_pulls = tx_obs_status = 0;
}
static inline void tx_state_commit()
{
  auto b = [](unsigned v) -> unsigned { return v == 0 ? 0 : v == 1 ? 1 : v < 4 ? 2 : v < 16 ? 3 : 4; };
  unsigned sig = (tx_obs_max_retx ? 1u : 0u) | ((tx_obs_proto_fail ? 1u : 0u) << 1) | (b(tx_obs_pulls) << 2) |
                 (b(tx_obs_status) << 5);
  tx_state_counters[sig & 0xff]++;
}
#endif

#if R3_RLC_SN_BITS == 12
static constexpr auto     sn_size = rlc_am_sn_size::size12bits;
static constexpr uint32_t sn_mask = 0xfffu;
#elif R3_RLC_SN_BITS == 18
static constexpr auto     sn_size = rlc_am_sn_size::size18bits;
static constexpr uint32_t sn_mask = 0x3ffffu;
#else
#error "AM TX seq target needs R3_RLC_SN_BITS=12 or 18"
#endif

namespace {
constexpr size_t  max_events       = 48;
constexpr size_t  max_nacks        = 16;
constexpr int32_t max_time_per_evt = 160;
constexpr int32_t max_time_total   = 500;
constexpr size_t  tlv_header_len   = 2;
constexpr size_t  pull_buf_size    = 256;
constexpr size_t  min_pull         = 8;
constexpr size_t  cfg_prefix_len   = 5; // RLC_AM_TX_FUZZ_CONFIG: first bytes derive the config
enum evt_kind { EVT_SDU, EVT_PULL, EVT_STATUS, EVT_TIME, EVT_DISCARD, EVT_COUNT };

// Stateless fake peers. The TX entity forwards/queries through these; none hold protocol state.
struct up_data final : rlc_tx_upper_layer_data_notifier {
  void on_transmitted_sdu(uint32_t, uint32_t) override {}
  void on_delivered_sdu(uint32_t) override {}
  void on_retransmitted_sdu(uint32_t) override {}
  void on_delivered_retransmitted_sdu(uint32_t) override {}
};
struct up_ctrl final : rlc_tx_upper_layer_control_notifier {
  void on_protocol_failure(rb_id_t) override
  {
#ifdef RLC_AM_TX_FUZZ_STATE
    ++tx_obs_proto_fail;
#endif
  }
  void on_max_retx(rb_id_t) override
  {
#ifdef RLC_AM_TX_FUZZ_STATE
    ++tx_obs_max_retx;
#endif
  }
};
struct low_notif final : rlc_tx_lower_layer_notifier {
  void on_buffer_state_update(const rlc_buffer_state&) override {}
};
struct status_prov final : rlc_rx_am_status_provider {
  rlc_am_status_pdu st{sn_size};
  rlc_am_status_pdu& get_status_pdu() override { return st; }
  uint32_t           get_status_pdu_length() override { return 0; }
  bool               status_report_required() override { return false; }
};

struct shared_state {
  timer_manager      timers;
  manual_task_worker pcell{128};
  manual_task_worker ue{128};
  null_rlc_pcap      pcap;
  std::unique_ptr<rlc_drb_tx_window_seg_pool, rlc_pool_deleter> pool =
      make_rlc_drb_tx_window_seg_pool(rlc_drb_tx_window_seg_pool_size, rlc_drb_tx_window_seg_size);
};

shared_state& get_shared_state()
{
  static shared_state& state = *new shared_state();
  return state;
}

rlc_tx_am_config make_tx_config(const uint8_t* c, size_t n)
{
  rlc_tx_am_config cfg{};
  cfg.sn_field_length  = sn_size;
  cfg.pdcp_sn_len      = pdcp_sn_size::size12bits; // enable the SDU-discard path
  cfg.t_poll_retx      = 80;
  cfg.max_retx_thresh  = 8;
  cfg.poll_pdu         = 4;
  cfg.poll_byte        = 100;
  cfg.queue_size       = 256;
  cfg.queue_size_bytes = 8192;
  cfg.max_window       = 0;
#ifdef RLC_AM_TX_FUZZ_CONFIG
  // Release the fixed config degree of freedom: let the fuzzer pick thresholds/timers/window so
  // config-dependent branches (on_max_retx timing, is_tx_window_full, polling) open up.
  if (n >= cfg_prefix_len) {
    cfg.max_retx_thresh = 1u + (c[0] % 16);                 // 1..16
    cfg.poll_pdu        = 1 + (c[1] % 32);                  // 1..32
    cfg.poll_byte       = 1 + static_cast<int32_t>(c[2]) * 4; // up to ~1021
    cfg.t_poll_retx     = 5 + (c[3] % 150);                 // 5..154 ms
    cfg.max_window      = (c[4] % 4 == 0) ? 0u : (1u + c[4] % 64); // sometimes limit the window
  }
#else
  (void)c;
  (void)n;
#endif
  return cfg;
}

// Build a STATUS PDU from fuzzer bytes as structured fields, bypassing the byte-level unpack() format so
// the retx state machine (incl. SO-range and NACK-range retx) is reachable without guessing the wire layout.
//   [ack_sn:2] then repeating NACK records:
//     [flags:1] [nack_sn:2] (has_so? [so_start:2][so_end:2]) (has_nack_range? [nack_range:1])
//   flags bit0 = has_so, bit1 = has_nack_range.
rlc_am_status_pdu build_status(const uint8_t* c, size_t len)
{
  rlc_am_status_pdu st{sn_size};
  size_t            p = 0;
  st.ack_sn = (len >= 2) ? ((uint32_t(c[0]) << 8 | c[1]) & sn_mask) : 0;
  p         = (len >= 2) ? 2 : len;
  while (p + 3 <= len && st.get_nacks().size() < max_nacks) {
    const uint8_t      flags = c[p];
    rlc_am_status_nack nack{};
    nack.nack_sn = (uint32_t(c[p + 1]) << 8 | c[p + 2]) & sn_mask;
    p += 3;
    nack.has_so = flags & 0x1;
    if (nack.has_so && p + 4 <= len) {
      nack.so_start = uint16_t(c[p]) << 8 | c[p + 1];
      nack.so_end   = uint16_t(c[p + 2]) << 8 | c[p + 3];
      p += 4;
    }
    nack.has_nack_range = flags & 0x2;
    if (nack.has_nack_range && p + 1 <= len) {
      nack.nack_range = c[p];
      p += 1;
    }
    st.push_nack(nack);
  }
  return st;
}

} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  shared_state& s = get_shared_state();

  up_data                      updn;
  up_ctrl                      upcn;
  low_notif                    lowdn;
  status_prov                  sprov;
  rlc_bearer_metrics_collector mc{
      gnb_du_id_t::min, du_ue_index_t::MIN_DU_UE_INDEX, drb_id_t::drb1, timer_duration{0}, nullptr, s.ue};
  auto tx = std::make_unique<rlc_tx_am_entity>(gnb_du_id_t::min,
                                               du_ue_index_t::MIN_DU_UE_INDEX,
                                               drb_id_t::drb1,
                                               make_tx_config(data, size),
                                               updn,
                                               upcn,
                                               lowdn,
                                               mc,
                                               s.pcap,
                                               s.pcell,
                                               s.ue,
                                               s.timers,
                                               s.pool->get_pool_of_type<rlc_tx_am_sdu_info>());
  tx->set_status_provider(&sprov);

  std::array<uint8_t, pull_buf_size> pull_buf{};
#ifdef RLC_AM_TX_FUZZ_CONFIG
  size_t   pos = (size >= cfg_prefix_len) ? cfg_prefix_len : size; // skip the config prefix
#else
  size_t   pos = 0;
#endif
  size_t   n_events = 0;
  int32_t  time_spent = 0;
  bool     any_status = false;
#ifdef RLC_AM_TX_FUZZ_STATE
  tx_state_reset();
#endif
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

    switch (type % EVT_COUNT) {
      case EVT_SDU: {
        if (len >= 2) { // need room for the PDCP SN now that pdcp_sn_len is set
          auto sdu = ocudu_fuzz::make_byte_buffer(content, len);
          if (sdu) {
            tx->handle_sdu(std::move(sdu.value()), false);
          }
        }
        break;
      }
      case EVT_PULL: {
        size_t bufsz = (len >= 1) ? (min_pull + (content[0] % (pull_buf_size - min_pull))) : 64;
        (void)tx->pull_pdu(span<uint8_t>(pull_buf.data(), bufsz)); // small buffer -> segmentation
#ifdef RLC_AM_TX_FUZZ_STATE
        ++tx_obs_pulls;
#endif
        break;
      }
      case EVT_STATUS: {
        rlc_am_status_pdu st = build_status(content, len); // the attack: structured ACK/NACK
        any_status           = true;
#ifdef RLC_AM_TX_FUZZ_STATE
        ++tx_obs_status;
#endif
        tx->on_status_pdu(std::move(st));
        break;
      }
      case EVT_TIME: {
        int32_t ms = (len >= 1) ? static_cast<int32_t>(content[0]) : 0;
        if (ms > max_time_per_evt) {
          ms = max_time_per_evt;
        }
        if (time_spent + ms > max_time_total) {
          ms = max_time_total - time_spent;
        }
        time_spent += ms;
        for (int32_t i = 0; i < ms; ++i) {
          s.timers.tick();
          s.ue.run_pending_tasks();
        }
        break;
      }
      case EVT_DISCARD: {
        uint32_t start = (len >= 2) ? ((uint32_t(content[0]) << 8 | content[1]) & sn_mask) : 0;
        uint32_t block = (len >= 3) ? (content[2] == 0 ? 1u : content[2]) : 1;
        tx->discard_sdu(start, block);
        break;
      }
    }
    s.ue.run_pending_tasks();
    s.pcell.run_pending_tasks();
  }

  ocudu_fuzz::count_input(any_status); // valid-ratio: at least one STATUS reached the handler

  tx->stop();
  tx.reset();
  s.timers.tick();
  s.ue.run_pending_tasks();
  s.pcell.run_pending_tasks();
#ifdef RLC_AM_TX_FUZZ_STATE
  tx_state_commit();
#endif
  return 0;
}

#ifdef RLC_AM_TX_FUZZ_MUTATOR
// Structure-aware custom mutator: parse the TLV event stream, apply one event-level mutation, re-serialize.
// Generic byte mutations mostly break the framing; event-level ops explore sequences the default mutator can't.
extern "C" size_t LLVMFuzzerMutate(uint8_t* data, size_t size, size_t max_size);
extern "C" size_t LLVMFuzzerCustomMutator(uint8_t* data, size_t size, size_t max_size, unsigned seed)
{
  std::mt19937 rng(seed);
  struct ev {
    uint8_t              type;
    std::vector<uint8_t> content;
  };
  std::vector<ev> evs;
  size_t          p = 0;
  while (p + 2 <= size) {
    uint8_t t = data[p];
    size_t  l = data[p + 1];
    p += 2;
    if (l > size - p) {
      l = size - p;
    }
    evs.push_back({t, std::vector<uint8_t>(data + p, data + p + l)});
    p += l;
  }
  if (evs.empty() || (rng() % 5 == 0)) {
    return LLVMFuzzerMutate(data, size, max_size); // fall back to byte mutation sometimes
  }
  switch (rng() % 6) {
    case 0: { // duplicate an event
      ev e = evs[rng() % evs.size()];
      evs.insert(evs.begin() + (rng() % (evs.size() + 1)), e);
      break;
    }
    case 1: // delete an event
      evs.erase(evs.begin() + (rng() % evs.size()));
      break;
    case 2: // swap two events (reorder)
      if (evs.size() >= 2) {
        std::swap(evs[rng() % evs.size()], evs[rng() % evs.size()]);
      }
      break;
    case 3: // change an event's kind
      evs[rng() % evs.size()].type = static_cast<uint8_t>(rng());
      break;
    case 4: { // flip a content bit
      auto& e = evs[rng() % evs.size()];
      if (!e.content.empty()) {
        e.content[rng() % e.content.size()] ^= static_cast<uint8_t>(1u << (rng() % 8));
      }
      break;
    }
    case 5: { // insert a small new event
      ev     ne;
      ne.type  = static_cast<uint8_t>(rng());
      size_t cl = rng() % 8;
      for (size_t i = 0; i < cl; ++i) {
        ne.content.push_back(static_cast<uint8_t>(rng()));
      }
      evs.insert(evs.begin() + (rng() % (evs.size() + 1)), ne);
      break;
    }
  }
  size_t out = 0;
  for (auto& e : evs) {
    if (out + 2 > max_size) {
      break;
    }
    size_t l = e.content.size() > 255 ? 255 : e.content.size();
    if (out + 2 + l > max_size) {
      l = max_size - out - 2;
    }
    data[out++] = e.type;
    data[out++] = static_cast<uint8_t>(l);
    for (size_t i = 0; i < l; ++i) {
      data[out++] = e.content[i];
    }
  }
  return out == 0 ? LLVMFuzzerMutate(data, size, max_size) : out;
}
#endif
