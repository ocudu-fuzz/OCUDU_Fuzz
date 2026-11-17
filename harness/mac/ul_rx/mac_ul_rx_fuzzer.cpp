// going-deeper (b), track 2: MAC UL receive harness (written by R1, to be reviewed by R2, owner of harness/mac).
//
// One input = the raw bytes of one UL-SCH MAC PDU (contract H2), the same input format as mac_ul_sch_pdu_fuzzer.cpp.
// That harness calls the parser mac_ul_sch_pdu::unpack() and then the CE decoders itself. This one hands the PDU to
// the real MAC UL entry point, mac_ul_processor::handle_rx_data_indication (lib/mac/mac_ul/mac_ul_processor.cpp:108),
// the function the gNB calls for a FAPI Rx_Data.indication. From there the code under test is unchanged:
//   handle_rx_data_indication  empty-PDU check (:111), RNTI -> UE lookup (:122), hop to the UE executor (:125)
//   -> pdu_rx_handler::handle_rx_pdu (lib/mac/mac_ul/pdu_rx_handler.cpp:74)  unpack (:85), Msg3 detection (:100-112)
//   -> handle_rx_subpdus (:144) -> handle_sdu (:159) / handle_mac_ce (:215) / handle_crnti_ce (:466) /
//      handle_ccch_msg (:345)
// Nothing in front of the handler is skipped, so there is no entry check for the harness to replicate.
//
// Three binaries are built from this file (CMakeLists.txt). They differ only in the RNTI the PDU arrives with (and,
// for msga, the RACH preamble index), because an input may not carry a selector byte (H2):
//   mac_ul_rx_ue_fuzzer    MAC_UL_RX_MODE=0  RNTI of the registered UE: SDUs to bearers, BSR/PHR/TA to the scheduler
//   mac_ul_rx_msg3_fuzzer  MAC_UL_RX_MODE=1  RNTI unknown to the MAC (Msg3, 4-step RACH): UL-CCCH, C-RNTI CE, discards
//   mac_ul_rx_msga_fuzzer  MAC_UL_RX_MODE=2  RA-RNTI with a RACH preamble index set (Msg3 in a 2-step RACH / MsgA)
//
// What is real and what is a stand-in (README.md):
//   - real: mac_ul_processor, pdu_rx_handler, mac_ul_ue_manager, rnti_manager (RNTI table), the CE decoders
//   - stand-in: scheduler (CE receiver), DU manager (UL-CCCH receiver), RLC bearers (SDU receivers), executors.
//     lib/scheduler is outside the coverage scope of this project, so the path is cut at the scheduler interface.
//
// Object lifetime (contract H4): everything is created once per process, including the registered UE. The receive
// path only reads the RNTI table and the UE context (pdu_rx_handler.cpp:81, :146, :479; mac_ul_ue_manager.h find_ue),
// and the stand-ins keep nothing. This is checked by execution counts, not only by reading (README.md).
//
// Line numbers refer to OCUDU ef6f83ce (third_party/ocudu/ prefix omitted).

#include "lib/mac/mac_ul/mac_scheduler_ce_info_handler.h"
#include "lib/mac/mac_ul/mac_ul_processor.h"
#include "lib/mac/mac_ul/mac_ul_sch_pdu.h"
#include "lib/mac/rnti_manager.h"
#include "ocudu/mac/mac_pdu_handler.h"
#include "ocudu/pcap/mac_pcap.h"
#include "ocudu/support/async/async_test_utils.h"
#include "ocudu/support/executors/manual_task_worker.h"
#include "ocudu/support/timers.h"
#include "ocudu_fuzz/harness_common.h"
#include <array>
#include <cstdio>
#include <cstdlib>
#include <variant>

using namespace ocudu;

#ifndef MAC_UL_RX_MODE
#error "MAC UL RX target requires MAC_UL_RX_MODE=0 (registered UE), 1 (Msg3), or 2 (MsgA, 2-step RACH)"
#endif

/// The one UE the MAC knows about. Any value in the C-RNTI range is a valid C-RNTI (include/ocudu/ran/rnti.h:24-38).
/// 0xc0de is used because the seed corpus already carries it in its C-RNTI CEs (corpus/mac/mac_ul_sch_pdu_fuzzer/
/// crnti_lcid58.bin = 3a c0 de, multi_crnti_sbsr_pad.bin), so the C-RNTI CE path below is reached from the seeds.
static constexpr rnti_t          ue_crnti   = to_rnti(0xc0de);
static constexpr du_ue_index_t   ue_index   = to_du_ue_index(0);
static constexpr du_cell_index_t cell_index = to_du_cell_index(0);

/// Logical channels of a connected UE. The DU creates a UE with SRB0 and SRB1
/// (lib/du/du_high/du_manager/procedures/ue_creation_procedure.cpp:156, :177, :222-236) and adds SRB2 and the DRBs
/// later through a UE reconfiguration (lib/mac/mac_ctrl/ue_reconfiguration_procedure.cpp:35-37). The first DRB gets
/// LCID_MIN_DRB = 4 (lib/du/du_high/du_manager/du_ue/du_ue_bearer_manager.cpp:39-40).
static constexpr std::array<lcid_t, 4> ue_lcids = {LCID_SRB0, LCID_SRB1, LCID_SRB2, LCID_MIN_DRB};

#if MAC_UL_RX_MODE == 0
/// The PDU arrives with the RNTI of the registered UE, and no RACH preamble index (not a Msg3).
static constexpr rnti_t               pdu_rnti  = ue_crnti;
static constexpr std::optional<uint8_t> pdu_rapid = std::nullopt;
#elif MAC_UL_RX_MODE == 1
/// 4-step RACH Msg3: the PDU arrives with a TC-RNTI that is not in the RNTI table yet. The TC-RNTI is allocated at
/// the RACH (rnti_manager::allocate, lib/mac/rnti_manager.h:26-44) and enters the table only when the UE is created.
/// 0x4601 is the first TC-RNTI a gNB hands out (rnti_manager.h:19). No preamble index (4-step PUSCH uses the TC-RNTI).
static constexpr rnti_t               pdu_rnti  = to_rnti(0x4601);
static constexpr std::optional<uint8_t> pdu_rapid = std::nullopt;
#elif MAC_UL_RX_MODE == 2
/// 2-step RACH MsgA: per TS 38.211 6.3.1.1 the PUSCH is decoded with the RA-RNTI, and the handler resolves it back to
/// a TC-RNTI only when a preamble index (rapid) is set (pdu_rx_handler.cpp:351). So this mode sets rapid, which routes
/// a CCCH SDU through the MsgA branch (:351-372). The RA-RNTI is not in the table, so it is still a Msg3 (:100).
static constexpr rnti_t               pdu_rnti  = to_rnti(0x0001);
static constexpr std::optional<uint8_t> pdu_rapid = std::optional<uint8_t>{0};
#else
#error "MAC_UL_RX_MODE must be 0, 1, or 2"
#endif

/// Slot the PDU was received in. Any valid slot works: the receive path only passes it on (pdu_rx_handler.cpp:84).
static constexpr slot_point slot_rx{0, 1};

namespace {

/// Stand-in for the RLC RX entity of one bearer (the real one is bearer.connector.mac_rx_sdu_notifier,
/// ue_creation_procedure.cpp:225). Reads every byte of the SDU so that the memory behind the slice is really touched,
/// and keeps nothing (queueing would grow memory until libFuzzer blames an unrelated input, H6).
class sdu_sink final : public mac_sdu_rx_notifier
{
public:
  void on_new_sdu(byte_buffer_slice sdu) override
  {
    uint64_t acc = 0;
    for (uint8_t byte : sdu) {
      acc = acc * 31U + byte;
    }
    ocudu_fuzz::observe(acc);
  }
};

/// Stand-in for the scheduler side of the MAC (the real one is mac_scheduler_adapter). Every handler reads all fields
/// of what the MAC decoded, so that the sanitizers see the decoded values being used, and keeps nothing.
class scheduler_stand_in final : public mac_scheduler_ce_info_handler
{
public:
  void handle_ul_bsr_indication(const mac_bsr_ce_info& bsr) override
  {
    uint64_t acc = fold(bsr.cell_index, bsr.ue_index, bsr.rnti) * 31U + static_cast<uint64_t>(bsr.bsr_fmt);
    for (const lcg_bsr_report& report : bsr.lcg_reports) {
      acc = acc * 31U + ((static_cast<uint64_t>(report.lcg_id) << 8U) | report.buffer_size);
    }
    ocudu_fuzz::observe(acc);
  }

  void handle_ul_sched_command(const mac_ul_scheduling_command& cmd) override
  {
    ocudu_fuzz::observe(fold(cmd.cell_index, cmd.ue_index, cmd.rnti) * 31U + cmd.sl_rx.sfn());
  }

  /// Not called from the UL receive path (DL MAC CE scheduling).
  void handle_dl_mac_ce_indication(const mac_ce_scheduling_command& ce) override
  {
    ocudu_fuzz::observe(static_cast<uint64_t>(ce.ue_index));
  }

  void handle_ul_phr_indication(const mac_phr_ce_info& phr) override
  {
    uint64_t acc = fold(phr.cell_index, phr.ue_index, phr.rnti) * 31U + phr.slot_rx.sfn();
    for (const cell_ph_report& cell : phr.phr.get_phr()) {
      acc = acc * 31U + static_cast<uint64_t>(cell.serv_cell_id);
      acc = acc * 31U + static_cast<uint64_t>(cell.ph_type);
      acc = acc * 31U + static_cast<uint64_t>(cell.ph.start()) + static_cast<uint64_t>(cell.ph.stop());
      if (cell.p_cmax.has_value()) {
        acc = acc * 31U + static_cast<uint64_t>(cell.p_cmax->start()) + static_cast<uint64_t>(cell.p_cmax->stop());
      }
    }
    ocudu_fuzz::observe(acc);
  }

  void handle_ul_ta_report_indication(const mac_ta_report_ce_info& ta) override
  {
    ocudu_fuzz::observe(fold(ta.cell_index, ta.ue_index, ta.rnti) * 31U + static_cast<uint64_t>(ta.ul_ta.count()));
  }

  void handle_crnti_ce_indication(du_ue_index_t old_ue_index, du_cell_index_t cell) override
  {
    ocudu_fuzz::observe((static_cast<uint64_t>(old_ue_index) << 16U) | static_cast<uint64_t>(cell));
  }

  /// Called for MsgA (2-step RACH) PDUs, which carry a preamble index (pdu_rx_handler.cpp:351). Only the msga binary
  /// sets one; for the other two modes this is never reached.
  std::optional<rnti_t> handle_msga_ccch_sdu(du_cell_index_t        cell,
                                             rnti_t                 ra_rnti,
                                             uint8_t                rapid,
                                             slot_point             sl_rx,
                                             const ue_con_res_id_t& con_res_id) override
  {
    uint64_t acc = fold(cell, ue_index, ra_rnti) * 31U + rapid + sl_rx.sfn();
    for (uint8_t byte : con_res_id) {
      acc = acc * 31U + byte;
    }
    ocudu_fuzz::observe(acc);
#if MAC_UL_RX_MODE == 2
    // Resolve to a fresh TC-RNTI (the one mac_rach_handler would have allocated), so the MsgA path builds and forwards
    // the UL-CCCH message (pdu_rx_handler.cpp:371-400) instead of discarding it. 0x4602 is distinct from the UE above.
    return to_rnti(0x4602);
#else
    // ue / msg3 modes never set a preamble index, so this is never reached; a gNB answers "no TC-RNTI" for an unknown
    // preamble, which is what nullopt means.
    return std::nullopt;
#endif
  }

private:
  static uint64_t fold(du_cell_index_t cell, du_ue_index_t ue, rnti_t rnti)
  {
    return (static_cast<uint64_t>(cell) << 32U) | (static_cast<uint64_t>(ue) << 16U) | static_cast<uint64_t>(rnti);
  }
};

/// Stand-in for the DU manager, which receives UL-CCCH messages (Msg3) and C-RNTI CE notifications. The real one
/// starts a UE creation for the TC-RNTI (lib/du/du_high/du_manager/du_ue/du_ue_manager.cpp:65) and later hands the
/// message back to the MAC (ue_creation_procedure.cpp:89 -> mac_ul_processor::flush_ul_ccch_msg). That second step
/// needs a new UE per input and is not done here (README.md, "한계"). Reads everything the MAC passed, keeps nothing.
class du_manager_stand_in final : public mac_ul_ccch_notifier
{
public:
  void on_ul_ccch_msg_received(const ul_ccch_indication_message& msg) override
  {
    uint64_t acc = (static_cast<uint64_t>(msg.cell_index) << 16U) | static_cast<uint64_t>(msg.tc_rnti);
    acc          = acc * 31U + msg.slot_rx.sfn();
    for (uint8_t byte : msg.subpdu) {
      acc = acc * 31U + byte;
    }
    // MAC CEs of the Msg3 that the MAC decoded now and defers until the UE exists (pdu_rx_handler.cpp:324-343, :385).
    for (const msg3_mac_ce& ce : msg.msg3_mac_ces) {
      acc = acc * 31U + std::visit(ce_reader{}, ce);
    }
    ocudu_fuzz::observe(acc);
  }

  void on_crnti_ce_received(const ul_crnti_ce_indication_message& msg) override
  {
    ocudu_fuzz::observe((static_cast<uint64_t>(msg.cell_index) << 16U) | static_cast<uint64_t>(msg.ue_index));
  }

private:
  struct ce_reader {
    uint64_t operator()(const cell_ph_report& phr) const
    {
      uint64_t acc = static_cast<uint64_t>(phr.serv_cell_id) * 31U + static_cast<uint64_t>(phr.ph_type);
      acc          = acc * 31U + static_cast<uint64_t>(phr.ph.start()) + static_cast<uint64_t>(phr.ph.stop());
      if (phr.p_cmax.has_value()) {
        acc = acc * 31U + static_cast<uint64_t>(phr.p_cmax->start()) + static_cast<uint64_t>(phr.p_cmax->stop());
      }
      return acc;
    }
    uint64_t operator()(std::chrono::microseconds ul_ta) const { return static_cast<uint64_t>(ul_ta.count()); }
  };
};

/// Maps every UE to the one task queue of this harness. The gNB uses several executors to spread UEs over threads;
/// the MAC code is the same whichever executor runs it.
class single_executor_mapper final : public mac_ue_executor_mapper
{
public:
  explicit single_executor_mapper(task_executor& exec_) : exec(exec_) {}

  void           rebind_executors(du_ue_index_t /*ue*/, du_cell_index_t /*pcell*/) override {}
  task_executor& ctrl_executor(du_ue_index_t /*ue*/) override { return exec; }
  task_executor& mac_ul_pdu_executor(du_ue_index_t /*ue*/) override { return exec; }

private:
  task_executor& exec;
};

/// A harness set-up step failed. This is a harness defect, never an input-dependent result, so stop loudly.
[[noreturn]] void setup_failure(const char* what)
{
  std::fprintf(stderr, "mac_ul_rx_fuzzer: harness set-up failed: %s\n", what);
  std::abort();
}

/// Objects created once per process. The construction mirrors the OCUDU unit test of this class
/// (tests/unittests/mac/mac_ul_processor_test.cpp:221-237, :121-133); its helper headers depend on gtest and are not
/// included, the small stand-ins above replace them.
struct shared_state {
  /// Only handed to mac_ul_config. The receive path starts no timer (no timer use in pdu_rx_handler.cpp or
  /// mac_ul_ue_manager.cpp), so this harness never calls tick().
  timer_manager timers;
  /// Task queue for everything. It remembers the thread that created it and runs execute() inline on that thread
  /// (include/ocudu/support/executors/manual_task_worker.h:17, :26-33), so the executor hops at
  /// mac_ul_processor.cpp:125 and pdu_rx_handler.cpp:492 run as plain calls. libFuzzer feeds inputs from one thread,
  /// so creating it on the first input is fine.
  manual_task_worker     worker{128};
  single_executor_mapper exec_mapper{worker};
  du_manager_stand_in    du_manager;
  scheduler_stand_in     scheduler;
  /// RNTI -> UE index table (lib/mac/rnti_manager.h:16; one atomic slot per RNTI, lib/mac/rnti_value_table.h:26).
  rnti_manager rnti_table;
  /// No pcap output, no state (include/ocudu/pcap/mac_pcap.h:73).
  null_mac_pcap pcap;
  mac_ul_config cfg{worker, exec_mapper, du_manager, scheduler, rnti_table, pcap, timers};
  /// The class under test. Owns the UE manager and the PDU handler (mac_ul_processor.h, private members).
  mac_ul_processor mac_ul{cfg};
  /// One SDU receiver per logical channel of the UE.
  std::array<sdu_sink, ue_lcids.size()> sinks;

  shared_state()
  {
    // Register the UE the way the MAC controller does when the DU creates it: RNTI table first, then the UL context.
    if (not rnti_table.add_ue(ue_crnti, ue_index)) {
      setup_failure("RNTI table rejected the UE");
    }
    mac_ue_create_request request{};
    request.cell_index = cell_index;
    request.ue_index   = ue_index;
    request.crnti      = ue_crnti;
    for (size_t i = 0; i != ue_lcids.size(); ++i) {
      request.bearers.push_back(mac_logical_channel_config{ue_lcids[i], &sinks[i], nullptr});
    }
    // add_ue() is a coroutine that hops to the UE executor and back (mac_ul_processor.cpp:20-35). With the single
    // inline task queue it completes at once, as in the unit test (:130-132).
    async_task<bool>         task = mac_ul.add_ue(request);
    lazy_task_launcher<bool> launcher(task);
    worker.run_pending_tasks();
    if (not task.ready() or not task.get()) {
      setup_failure("mac_ul_processor::add_ue did not complete");
    }
    // Adding bearers marks the UE as "RRC configuration pending" (mac_ul_ue_manager.cpp, addmod_bearers). The DU
    // clears the mark when the UE has applied the configuration; do the same so the UE is in its steady state.
    mac_ul.handle_ue_config_applied(ue_index);
    worker.run_pending_tasks();
  }
};

shared_state& get_shared_state()
{
  // Created on the first input and never destroyed, so that no destructor order problem can show up at exit.
  static shared_state& state = *new shared_state();
  return state;
}

#ifdef OCUDU_FUZZ_SKIP_KNOWN
/// Known-crash skip (contract H7), compiled in only for campaign builds (OCUDU_FUZZ_SKIP_KNOWN=1 ./scripts/build.sh).
/// Same condition as mac_ul_sch_pdu_fuzzer.cpp:68-74: a Long BSR / Long Truncated BSR CE with an empty payload, which
/// makes decode_lbsr read an empty buffer (MAC-LBSR-A/B, lib/mac/mac_ul/ul_bsr.cpp:89, :112). That harness skips only
/// the decode call; here the CE cannot be taken out of the PDU, so the whole input is skipped. This also skips Msg3
/// inputs in which the CE would have been discarded before decoding (pdu_rx_handler.cpp:249-253).
bool has_known_crash_ce(const mac_ul_sch_pdu& pdu)
{
  for (const mac_ul_sch_subpdu& subpdu : pdu) {
    const bool is_long_bsr = subpdu.lcid() == lcid_ul_sch_t::LONG_BSR or subpdu.lcid() == lcid_ul_sch_t::LONG_TRUNC_BSR;
    if (is_long_bsr and subpdu.payload().empty()) {
      return true;
    }
  }
  return false;
}
#endif

} // namespace

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** /*argv*/)
{
  // The MAC logs a warning for most rejected PDUs; per-input logging would dominate the run time. With the logger off,
  // the info-only formatting of the decoded PDU (pdu_rx_handler.cpp:92-97) is not executed, as in a gNB at its
  // default log level.
  ocudu_fuzz::silence_loggers({"MAC"});
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  // (1) Copy the input unchanged into a byte_buffer, the type the FAPI adaptor delivers.
  ocudu::expected<byte_buffer> payload = ocudu_fuzz::make_byte_buffer(data, size);
  if (not payload.has_value()) {
    ocudu_fuzz::count_input(false); // allocation failure: counted once as rejected (H10)
    return 0;
  }

  // (2) Valid/invalid verdict (H10). handle_rx_data_indication() returns nothing, so the harness decides first, with
  // the parser the handler itself uses (pdu_rx_handler.cpp:85). An empty PDU counts as rejected: the processor drops
  // it before the handler (mac_ul_processor.cpp:111). The verdict does not change what is fed in (4)-(5).
  // static: the object embeds a static_vector of 4096 subPDUs (mac_ul_sch_pdu.h:47-49), too large to build per call.
  static mac_ul_sch_pdu probe;
  probe.clear();
  const bool accepted = size != 0 and probe.unpack(payload.value()).has_value();
  ocudu_fuzz::count_input(accepted);
#ifdef OCUDU_FUZZ_SKIP_KNOWN
  const bool skip = accepted and has_known_crash_ce(probe);
#else
  const bool skip = false;
#endif
  probe.clear(); // the subPDUs are views into payload: drop them before payload is moved away
  if (skip) {
    return 0;
  }

  // (3) Shared objects (created on the first call).
  shared_state& s = get_shared_state();

  // (4) One Rx_Data.indication carrying this one PDU (include/ocudu/mac/mac_pdu_handler.h:23-37).
  mac_rx_data_indication indication;
  indication.sl_rx      = slot_rx;
  indication.cell_index = cell_index;
  indication.pdus.push_back(
      mac_rx_pdu{.rnti = pdu_rnti, .harq_id = 0, .pdu = std::move(payload.value()), .rapid = pdu_rapid});

  // (5) The real entry point. With the inline task queue the whole handling runs inside this call.
  s.mac_ul.handle_rx_data_indication(std::move(indication));

  // (6) Run anything that was queued instead of executed inline, so that no task outlives the input.
  s.worker.run_pending_tasks();

  return 0;
}
