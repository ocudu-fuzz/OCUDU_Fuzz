# R1 going-deeper (b), track 1: single-PDU RLC UM RX entity harness (README.md).
# Built as a local layer via OCUDU_FUZZ_EXTRA_LAYERS, like harness/rlc/am_rx (#72):
#   OCUDU_FUZZ_EXTRA_LAYERS=$PWD/harness/rlc/um_rx ./scripts/build.sh
# Not in the default build, not in targets.json (official experiments) and not in r3_rlc_fuzzers.
# Links ocudu_rlc, which defines the STATUS parser symbols itself: do not add r3_rlc_status_parser.
ocudu_fuzz_add_harness(rlc_um_rx_sn12_fuzzer
  SOURCES rlc_um_rx_fuzzer.cpp
  LIBS ocudu_rlc
  DEFINITIONS R3_RLC_SN_BITS=12)
# fuzz_support.h (LLVMFuzzerInitialize, logger silencing) lives in the parent harness/rlc/ directory.
target_include_directories(rlc_um_rx_sn12_fuzzer PRIVATE "${CMAKE_CURRENT_LIST_DIR}/..")
