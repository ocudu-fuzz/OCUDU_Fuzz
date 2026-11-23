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

using namespace ocudu;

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
enum evt_kind { EVT_SDU, EVT_PULL, EVT_STATUS, EVT_TIME, EVT_DISCARD, EVT_COUNT };

// Stateless fake peers. The TX entity forwards/queries through these; none hold protocol state.
struct up_data final : rlc_tx_upper_layer_data_notifier {
  void on_transmitted_sdu(uint32_t, uint32_t) override {}
  void on_delivered_sdu(uint32_t) override {}
  void on_retransmitted_sdu(uint32_t) override {}
  void on_delivered_retransmitted_sdu(uint32_t) override {}
};
struct up_ctrl final : rlc_tx_upper_layer_control_notifier {
  void on_protocol_failure(rb_id_t) override {}
  void on_max_retx(rb_id_t) override {}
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

rlc_tx_am_config make_tx_config()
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
                                               make_tx_config(),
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
  size_t   pos = 0, n_events = 0;
  int32_t  time_spent = 0;
  bool     any_status = false;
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
        break;
      }
      case EVT_STATUS: {
        rlc_am_status_pdu st = build_status(content, len); // the attack: structured ACK/NACK
        any_status           = true;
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
  return 0;
}
