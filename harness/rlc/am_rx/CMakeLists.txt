# R1 going-deeper (b), track 2: single-PDU RLC AM RX entity harness (README.md).
# Built as a local layer via OCUDU_FUZZ_EXTRA_LAYERS, like harness/rlc/um_rx_timer_fix (#66):
#   OCUDU_FUZZ_EXTRA_LAYERS=$PWD/harness/rlc/am_rx ./scripts/build.sh
# Not in the default build, not in targets.json (official experiments) and not in r3_rlc_fuzzers.
# Links ocudu_rlc, which defines the STATUS parser symbols itself: do not add r3_rlc_status_parser.
#   rlc_am_rx_sn18_fuzzer  default DRB AM profile
#   rlc_am_rx_sn12_fuzzer  default SRB profile
foreach(sn_bits 12 18)
  set(am_rx_target rlc_am_rx_sn${sn_bits}_fuzzer)
  ocudu_fuzz_add_harness(${am_rx_target}
    SOURCES rlc_am_rx_fuzzer.cpp
    LIBS ocudu_rlc
    DEFINITIONS R3_RLC_SN_BITS=${sn_bits})
  # fuzz_support.h (LLVMFuzzerInitialize, logger silencing) lives in the parent harness/rlc/ directory.
  target_include_directories(${am_rx_target} PRIVATE "${CMAKE_CURRENT_LIST_DIR}/..")
endforeach()
