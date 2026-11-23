// Differential trace driver (R2 scratch, not committed).
// Reads ONE TLV-framed sequence file (same framing as rlc_um_rx_seq_fuzzer), runs it through the UM RX
// entity, and prints a deterministic fingerprint of the observable behaviour: the ordered list of
// delivered SDUs as "<len>:<hash>". Build this twice — once against the original pinned rlc_rx_um_entity,
// once against the #66-patched one — then diff the fingerprints over a corpus. Divergent inputs are the
// behaviour differences the oracle flags (O1 et al.), without needing to know the right answer.
#include "lib/rlc/rlc_bearer_metrics_collector.h"
#include "lib/rlc/rlc_rx_um_entity.h"
#include "ocudu/pcap/rlc_pcap.h"
#include "ocudu/rlc/rlc_window_seg_pool_factory.h"
#include "ocudu/support/executors/manual_task_worker.h"
#include "ocudu/support/timers.h"
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <memory>
#include <string>
#include <vector>

using namespace ocudu;

namespace {
constexpr size_t  max_events       = 32;
constexpr int32_t t_reassembly_ms  = 50;
constexpr int32_t max_time_per_evt = 100;
constexpr int32_t max_time_total   = 300;
constexpr size_t  tlv_header_len   = 2;

struct sink final : rlc_rx_upper_layer_data_notifier {
  std::string trace;
  void        on_new_sdu(byte_buffer_chain sdu) override
  {
    uint32_t h = 2166136261u;
    for (uint8_t b : sdu) {
      h = (h ^ b) * 16777619u;
    }
    char buf[32];
    std::snprintf(buf, sizeof buf, "%zu:%08x ", sdu.length(), h);
    trace += buf;
  }
};
} // namespace

int main(int argc, char** argv)
{
  if (argc < 2) {
    std::fprintf(stderr, "usage: %s <tlv_file>\n", argv[0]);
    return 2;
  }
  std::ifstream f(argv[1], std::ios::binary);
  std::vector<uint8_t> data((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());

  ocudulog::init();
  timer_manager      timers;
  manual_task_worker worker{128};
  null_rlc_pcap      pcap;
  auto pool = make_rlc_drb_rx_window_seg_pool(rlc_drb_rx_window_seg_pool_size, rlc_drb_rx_window_seg_size);

  sink                         upper;
  rlc_bearer_metrics_collector mc{
      gnb_du_id_t::min, du_ue_index_t::MIN_DU_UE_INDEX, drb_id_t::drb1, timer_duration{0}, nullptr, worker};
  rlc_rx_um_config cfg{};
  cfg.sn_field_length = rlc_um_sn_size::size12bits;
  cfg.t_reassembly    = t_reassembly_ms;
  auto entity         = std::make_unique<rlc_rx_um_entity>(gnb_du_id_t::min,
                                                   du_ue_index_t::MIN_DU_UE_INDEX,
                                                   drb_id_t::drb1,
                                                   cfg,
                                                   upper,
                                                   mc,
                                                   pcap,
                                                   worker,
                                                   timers,
                                                   pool->get_pool_of_type<rlc_rx_um_sdu_info>());

  size_t  pos = 0, n_events = 0;
  int32_t time_spent = 0;
  while (pos + tlv_header_len <= data.size() && n_events < max_events) {
    const uint8_t type = data[pos];
    size_t        len  = data[pos + 1];
    pos += tlv_header_len;
    const size_t avail = data.size() - pos;
    if (len > avail) {
      len = avail;
    }
    const uint8_t* content = data.data() + pos;
    pos += len;
    ++n_events;
    if ((type & 1) == 1) { // PDU
      byte_buffer b = byte_buffer::create(span<const uint8_t>(content, len)).value();
      entity->handle_pdu(byte_buffer_slice{std::move(b)});
      worker.run_pending_tasks();
    } else { // TIME
      int32_t ms = (len >= 1) ? static_cast<int32_t>(content[0]) : 0;
      if (ms > max_time_per_evt) {
        ms = max_time_per_evt;
      }
      if (time_spent + ms > max_time_total) {
        ms = max_time_total - time_spent;
      }
      time_spent += ms;
      for (int32_t i = 0; i < ms; ++i) {
        timers.tick();
        worker.run_pending_tasks();
      }
    }
  }
  std::printf("##FP##%s\n", upper.trace.c_str());
  entity->stop();
  return 0;
}
