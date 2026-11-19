# R1 going-deeper (b), track 2: single-PDU RLC AM STATUS + TX entity harness (README.md).
# Built as a local layer via OCUDU_FUZZ_EXTRA_LAYERS, like harness/rlc/am_rx (#72):
#   OCUDU_FUZZ_EXTRA_LAYERS=$PWD/harness/rlc/am_tx ./scripts/build.sh
# Not in the default build, not in targets.json (official experiments) and not in r3_rlc_fuzzers.
# Links ocudu_rlc, which defines both AM entities and the STATUS parser: do not add r3_rlc_status_parser.
#   rlc_am_status_tx_fuzzer  default DRB AM profile (sn18). A 12-bit SRB variant can be added later (loop rule B2).
foreach(sn_bits 18)
  set(am_tx_target rlc_am_status_tx_fuzzer)
  ocudu_fuzz_add_harness(${am_tx_target}
    SOURCES rlc_am_status_tx_fuzzer.cpp
    LIBS ocudu_rlc
    DEFINITIONS RLC_AM_SN_BITS=${sn_bits})
  # fuzz_support.h (LLVMFuzzerInitialize, logger silencing) lives in the parent harness/rlc/ directory.
  target_include_directories(${am_tx_target} PRIVATE "${CMAKE_CURRENT_LIST_DIR}/..")
endforeach()
