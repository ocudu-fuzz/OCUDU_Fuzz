// SPDX-FileCopyrightText: Copyright (C) 2021-2026 Software Radio Systems Limited
// SPDX-License-Identifier: BSD-3-Clause-Open-MPI
// Portions of this file may implement 3GPP specifications, which may be subject to additional licensing requirements.

/// \file
/// libFuzzer/AFL++ harness for mac_ul_sch_pdu::unpack(), the UL-SCH MAC PDU decoder that parses
/// subPDUs out of a MAC PDU received from a UE. Production call site:
/// pdu_rx_handler::handle_rx_pdu() -> decoded_subpdus.unpack(); on success each subPDU's CE is run
/// through its decode_* function, mirroring pdu_rx_handler::handle_mac_ce().
///
/// Ported from the local recon spike (OCUDU tests/fuzz/mac) to the shared harness scaffold:
///   - uses ocudu_fuzz:: helpers (harness/common) instead of ad-hoc boilerplate
///   - H10 (contract v1.1): count_input(ok) called once, right after the parse verdict
///   - H7: the known-crash skip (decode_lbsr empty payload, MAC-LBSR-A/B) is OFF by default and
///     only compiled in under -DOCUDU_FUZZ_SKIP_KNOWN (throughput experiments), applied equally to
///     every arm. Default build hits the real bug.
/// static mac_ul_sch_pdu + clear(): the object embeds static_vector<subpdu,4096> (hundreds of KB);
/// a fresh stack instance per input would overflow the libFuzzer worker stack.

#include "lib/mac/mac_ul/mac_ul_sch_pdu.h"
#include "lib/mac/mac_ul/ul_bsr.h"
#include "lib/mac/mac_ul/ul_phr.h"
#include "lib/mac/mac_ul/ul_ta_report.h"
#include "ocudu_fuzz/harness_common.h"
#include <cstddef>
#include <cstdint>

using namespace ocudu;

extern "C" int LLVMFuzzerInitialize(int* /*argc*/, char*** /*argv*/)
{
  ocudu_fuzz::silence_loggers({"MAC"});
  return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  static mac_ul_sch_pdu pdu;
  pdu.clear();

  ocudu::expected<ocudu::byte_buffer> payload = ocudu_fuzz::make_byte_buffer(data, size);
  if (not payload.has_value()) {
    ocudu_fuzz::count_input(false);
    return 0;
  }

  error_type<std::string> ret = pdu.unpack(payload.value());
  ocudu_fuzz::count_input(ret.has_value()); // H10: parser verdict, once per input

  if (not ret.has_value()) {
    return 0;
  }

  // Drive the per-CE decoders for every accepted subPDU, mirroring handle_mac_ce() dispatch.
  for (const mac_ul_sch_subpdu& subpdu : pdu) {
    switch (subpdu.lcid().value()) {
      case lcid_ul_sch_t::CRNTI:
        (void)decode_crnti_ce(subpdu.payload());
        break;
      case lcid_ul_sch_t::SHORT_BSR:
      case lcid_ul_sch_t::SHORT_TRUNC_BSR:
        (void)decode_sbsr(subpdu.payload());
        break;
      case lcid_ul_sch_t::LONG_BSR:
      case lcid_ul_sch_t::LONG_TRUNC_BSR: {
        bsr_format fmt =
            subpdu.lcid() == lcid_ul_sch_t::LONG_BSR ? bsr_format::LONG_BSR : bsr_format::LONG_TRUNC_BSR;
#ifdef OCUDU_FUZZ_SKIP_KNOWN
        // Opt-in throughput skip for the known decode_lbsr empty-payload crash (MAC-LBSR-A/B).
        // Off by default so the baseline build hits the real bug (contract H7, noise-baseline N1).
        if (subpdu.payload().empty() or subpdu.payload().length() == 0) {
          break;
        }
#endif
        (void)decode_lbsr(fmt, subpdu.payload());
        break;
      }
      case lcid_ul_sch_t::SE_PHR:
        (void)decode_se_phr(subpdu.payload());
        break;
      case lcid_ul_sch_t::TIMING_ADVANCE_REPORT:
        (void)decode_ta_report(subpdu.payload());
        break;
      default:
        break;
    }
  }

  return 0;
}
