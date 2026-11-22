// RLC AM TX retransmission-state harness (R2, going-deeper / M5).
// NEW attack surface vs the RX harnesses: a malicious UE sends STATUS PDUs (ACK/NACK) that drive the
// gNB TX entity's retransmission state machine (rlc_tx_am_entity::on_status_pdu -> handle_status_pdu ->
// handle_nack -> retx bookkeeping). Unexplored: the stateful HANDLING of attacker STATUS, not the parser
// (rlc_am_status_fuzzer already covers unpack()). Target: OCUDU ef6f83ce, original pin. R3-owned tree.
//
// The sequence (TLV framing shared with um/am_rx_seq) lets the fuzzer build varied TX state and then hit it:
//   SDU    (type&3==0): queue an SDU for transmission
//   PULL   (type&3==1): pull_pdu() -> a PDU goes in flight (SN advances)
//   STATUS (type&3==2): parse content as a STATUS PDU and feed on_status_pdu()  <-- the attack input
//   TIME   (type&3==3): advance t-Poll-Retx
// Oracle: ASan/UBSan on the retx state machine (retx-count over/underflow, max-retx, window bookkeeping).
// One entity per input; reset + flush after (contract 국면2).

#include "fuzz_support.h"
#include "lib/rlc/rlc_bearer_metrics_collector.h"
#include "lib/rlc/rlc_tx_am_entity.h"
#include "ocudu/pcap/rlc_pcap.h"
#include "ocudu/rlc/rlc_window_seg_pool_factory.h"
#include "ocudu/support/executors/manual_task_worker.h"
#include "ocudu/support/timers.h"
#include <array>
#include <memory>

using namespace ocudu;

#if R3_RLC_SN_BITS == 12
static constexpr auto sn_size = rlc_am_sn_size::size12bits;
#elif R3_RLC_SN_BITS == 18
static constexpr auto sn_size = rlc_am_sn_size::size18bits;
#else
#error "AM TX seq target needs R3_RLC_SN_BITS=12 or 18"
#endif

namespace {
constexpr size_t  max_events       = 32;
constexpr int32_t max_time_per_evt = 160;
constexpr int32_t max_time_total   = 500;
constexpr size_t  tlv_header_len   = 2;
constexpr size_t  pull_buf_size    = 256;
enum evt_kind { EVT_SDU, EVT_PULL, EVT_STATUS, EVT_TIME };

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
  cfg.t_poll_retx      = 80;
  cfg.max_retx_thresh  = 8;
  cfg.poll_pdu         = 4;
  cfg.poll_byte        = 100;
  cfg.queue_size       = 256;
  cfg.queue_size_bytes = 8192;
  cfg.max_window       = 0;
  return cfg;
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

    switch (type & 3) {
      case EVT_SDU: {
        if (len > 0) {
          auto sdu = ocudu_fuzz::make_byte_buffer(content, len);
          if (sdu) {
            tx->handle_sdu(std::move(sdu.value()), false);
          }
        }
        break;
      }
      case EVT_PULL: {
        (void)tx->pull_pdu(pull_buf);
        break;
      }
      case EVT_STATUS: {
        // The attack: a STATUS PDU from the UE. Parse, then feed the stateful handler.
        auto buf = ocudu_fuzz::make_byte_buffer(content, len);
        if (buf) {
          rlc_am_status_pdu status{sn_size};
          if (status.unpack(byte_buffer_view{buf.value()})) {
            any_status = true;
            tx->on_status_pdu(std::move(status));
          }
        }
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
    }
    s.ue.run_pending_tasks();
    s.pcell.run_pending_tasks();
  }

  ocudu_fuzz::count_input(any_status); // valid-ratio: at least one well-formed STATUS reached the handler

  tx->stop();
  tx.reset();
  s.timers.tick();
  s.ue.run_pending_tasks();
  s.pcell.run_pending_tasks();
  return 0;
}
