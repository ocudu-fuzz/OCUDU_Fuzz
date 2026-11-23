# R2 AM TX retransmission-state harness. Experiment layer (OCUDU_FUZZ_EXTRA_LAYERS), no shared CMake change.
# R3 owns harness/rlc; targets.json registration is PROPOSE-ONLY, not done here.

ocudu_fuzz_add_harness(rlc_am_tx_seq_sn12_fuzzer
  SOURCES rlc_am_tx_seq_fuzzer.cpp
  LIBS ocudu_rlc
  DEFINITIONS R3_RLC_SN_BITS=12)
target_include_directories(rlc_am_tx_seq_sn12_fuzzer PRIVATE "${CMAKE_CURRENT_LIST_DIR}/..")

ocudu_fuzz_add_harness(rlc_am_tx_seq_sn18_fuzzer
  SOURCES rlc_am_tx_seq_fuzzer.cpp
  LIBS ocudu_rlc
  DEFINITIONS R3_RLC_SN_BITS=18)
target_include_directories(rlc_am_tx_seq_sn18_fuzzer PRIVATE "${CMAKE_CURRENT_LIST_DIR}/..")
