// going-deeper (b): RLC UM RX entity harness (written by R1, to be reviewed by R3, owner of harness/rlc).
//
// One input = the raw bytes of one RLC UM data PDU (contract H2). Unlike rlc_um_data_fuzzer.cpp, which calls only
// the header parser, this calls the real RX entry point rlc_rx_um_entity::handle_pdu (lib/rlc/rlc_rx_um_entity.cpp:40).
// So segment storage, reassembly, window update and t-Reassembly expiry run after the header is parsed.
//
// Object lifetime (contract H4; harness/rlc/README.md, section "RX 엔티티 하니스"):
//   - new per input: RX entity (protocol state), fake upper layer, metrics collector
//   - shared by the process: window segment pool, timer_manager, manual_task_worker, null pcap
//     Shared objects hold no protocol state. After cleanup (7)-(8) nothing is left that changes the next input's RLC
//     behaviour. timer_manager's internal queue/deque state does carry over and shows up in coverage
//     (measured; see README). Timer id order and timer_manager's internal clock do change, but comparisons are
//     relative, so RLC behaviour does not depend on them.
//
// Line numbers below refer to OCUDU ef6f83ce (third_party/ocudu/ prefix omitted).

#include "fuzz_support.h"
#include "lib/rlc/rlc_bearer_metrics_collector.h"
#include "lib/rlc/rlc_rx_um_entity.h"
#include "lib/rlc/rlc_um_pdu.h"
#include "ocudu/pcap/rlc_pcap.h"
#include "ocudu/rlc/rlc_window_seg_pool_factory.h"
#include "ocudu/support/executors/manual_task_worker.h"
#include "ocudu/support/timers.h"
#include <memory>

using namespace ocudu;

// sn12 only (gNB default DRB UM). SN ranges in the comments below are for sn12.
#if R3_RLC_SN_BITS != 12
#error "UM RX target is registered for R3_RLC_SN_BITS=12 only"
#endif
static constexpr auto sn_size = rlc_um_sn_size::size12bits;

namespace {

/// t-Reassembly in ms. Same as the gNB default DRB UM config for 5QI=1
/// (include/ocudu/du/du_high/du_qos_config_helpers.h:66-69: sn12, t_reassembly=50; other 5QIs use 5-100 ms).
/// Must be positive: with 0 or less the entity sets no expiry callback (rlc_rx_um_entity.cpp:33-35).
constexpr int32_t t_reassembly_ms = 50;

/// Fake upper layer (stand-in for PDCP). The interface is on_new_sdu only (include/ocudu/rlc/rlc_rx.h:58-65).
/// The unit-test fake (tests/unittests/rlc/rlc_um_test.cpp:33-37) queues SDUs. This one does not: queueing grows
/// memory on every input until libFuzzer's memory limit fires and blames the input of that moment (H6).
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

/// Objects created once per process.
struct shared_state {
  /// Timer manager. The entity constructor creates two timers (reassembly: rlc_rx_um_entity.cpp:24,
  /// high_metrics: rlc_rx_entity.h:33). Destroying the entity only queues delete commands
  /// (lib/support/timers.cpp:208-213); the slots are freed on the next tick() (timers.cpp:350-363).
  timer_manager timers;
  /// Task queue that receives timer expiries (timers.cpp:500, defer). It remembers the thread that created it
  /// (manual_task_worker.h:17) and runs execute() inline on that thread (:28). run_pending_tasks() asserts the
  /// thread (:63-65, :107-110), but the official build uses ASSERT_LEVEL=NONE, so a violation would pass silently;
  /// take extra care.
  /// libFuzzer feeds inputs from one thread, so creating it on the first input satisfies this (get_shared_state()).
  manual_task_worker ue_worker{128};
  /// No pcap output, no state (include/ocudu/pcap/rlc_pcap.h:84-85).
  null_rlc_pcap pcap;
  /// Window segment pool, gNB default size 2048 x 256 (include/ocudu/rlc/rlc_window_seg_pools.h:12-14).
  /// In the gNB, too, many entities share one pool. When the entity is destroyed, its window destroys the value in
  /// every slot and returns the slots (include/ocudu/adt/segmented_circular_map.h:370, :521-531, :143-149). So no
  /// segment of one input is left for the next.
  std::unique_ptr<rlc_drb_rx_window_seg_pool, rlc_pool_deleter> pool =
      make_rlc_drb_rx_window_seg_pool(rlc_drb_rx_window_seg_pool_size, rlc_drb_rx_window_seg_size);

  rlc_drb_um_rx_window_seg_pool& um_pool() { return pool->get_pool_of_type<rlc_rx_um_sdu_info>(); }
};

shared_state& get_shared_state()
{
  // Function-local static: built once, on the first call (= first input, fuzzing thread).
  // Created with new and never deleted, to avoid destruction-order problems at exit. It stays reachable through the
  // static reference, so LeakSanitizer does not report it. The OCUDU RRC fuzzer also creates its shared state
  // (tests/fuzz/rrc/rrc_ue_fuzzer.cpp:115-126) once with new and never deletes it (:318-324).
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

  // (2) Valid-ratio verdict (H10, harness-runner.md:28). handle_pdu returns void, so parse the header once here,
  //     as the entity's first header check does (rlc_rx_um_entity.cpp:47). The entity's earlier lines (:42-44) only
  //     update metrics and pcap and do not change the verdict.
  //     Same meaning as the parser harness (rlc_um_data_fuzzer.cpp:21-22): "did the header parser accept it".
  //     The parser only reads the view, so pdu is unchanged (rlc_um_pdu.h:58-60).
  //     The PDU goes to the entity even if accepted is false: the gNB also rejects it inside the entity
  //     (rlc_rx_um_entity.cpp:47-50).
  rlc_um_pdu_header header{};
  const bool        accepted = rlc_um_read_data_pdu_header(pdu.value(), sn_size, &header);
  ocudu_fuzz::count_input(accepted);

  // (3) Shared objects (actually built on the first input only).
  shared_state& s = get_shared_state();

  // (4) Per-input objects. The entity holds upper and metrics_coll by reference (rlc_rx_entity.h:46, :54), so it
  //     must be destroyed first; declaration order (last declared, first destroyed) already guarantees that.
  //     The entity is a unique_ptr for another reason: it must be gone before the cleanup tick() in (8), see (7).
  //     - metrics period 0: high_metrics_timer is not started (rlc_rx_entity.h:36-42) and metrics recording is off
  //       (lib/rlc/rlc_rx_metrics_container.h:16-23), so t-Reassembly is the only running timer.
  //     - metrics notifier nullptr: as in the unit test (tests/unittests/rlc/rlc_um_test.cpp:113).
  //     - DRB1: UM is used on DRBs. The id only appears in log and pcap context.
  //     A new entity starts with all state variables at 0 (rlc_rx_um_entity.h:48-59). With sn12 an SN in 2048-4095
  //     is therefore "already passed" and discarded at once (rlc_rx_um_entity.cpp:84-88, :518-522). That is the real
  //     first-PDU behaviour, not a harness defect.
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

  // (5) Real RX entry point. The byte_buffer is passed as a slice, giving ownership to the entity
  //     (rlc_rx_um_entity.h:109). Tasks queued during processing run right away; the unit test's tick() uses the
  //     same pair (rlc_um_test.cpp:266-270).
  entity->handle_pdu(byte_buffer_slice{std::move(pdu.value())});
  s.ue_worker.run_pending_tasks();

  // (6) Advance time by t_reassembly (README): "the UE sent one segment and nothing more".
  //     - One tick() = 1 ms. The unit test also ticks t_reassembly times to expire the timer
  //       (rlc_um_test.cpp:1147-1148).
  //     - On expiry timer_manager does not call the handler directly; it queues it on the worker (timers.cpp:500).
  //       run_pending_tasks() is needed after every tick() for on_expired_reassembly_timer
  //       (rlc_rx_um_entity.cpp:448-508) to run.
  //     - For inputs that started no timer in (5) (full SDU, discard, header failure, ...) this loop does nothing.
  //     - The expiry handler restarts the timer under two conditions (:491-505, run() at :501). With a single PDU it
  //       moves rx_next_reassembly up to rx_next_highest, so both conditions are false and no restart happens in
  //       practice [inferred from code reading, :457-481]. The tick count is fixed anyway, so every input gets the
  //       same time.
  for (int32_t ms = 0; ms != t_reassembly_ms; ++ms) {
    s.timers.tick();
    s.ue_worker.run_pending_tasks();
  }

  // (7) Entity cleanup. stop() stops both timers and turns an already queued expiry into a no-op
  //     (rlc_rx_um_entity.h:100-105). The gNB also calls stop() before deleting a bearer
  //     (comment at rlc_rx_entity.h:57-65).
  //     reset() destroys the entity: the window returns its slots to the pool (the premise of sharing the pool), and
  //     the timers leave only delete commands.
  entity->stop();
  entity.reset();

  // (8) Timer delete commands free their slots only on the next tick() (timers.cpp:564-567 -> :350-363).
  //     Without this tick() the first tick() of the next input in (6) would do it, so slots would not pile up.
  //     It is here so that every input starts with a timer_manager and worker that have no pending commands or tasks
  //     (H4: work left by one input must not run inside the next). In a harness that does not advance time this
  //     tick() would be the only cleanup point, and without it slots would pile up on every input.
  //     The OCUDU RRC fuzzer also drains pending tasks after destroying its objects
  //     (tests/fuzz/rrc/rrc_ue_fuzzer.cpp:212-222).
  s.timers.tick();
  s.ue_worker.run_pending_tasks();

  // (9) On return metrics_coll and upper are destroyed (reverse declaration order). Always returns 0 (H5).
  return 0;
}
