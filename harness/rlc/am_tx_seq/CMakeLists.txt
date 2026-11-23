# R2 AM TX retransmission-state harness. Experiment layer (OCUDU_FUZZ_EXTRA_LAYERS), no shared CMake change.
# R3 owns harness/rlc; targets.json registration is PROPOSE-ONLY, not done here.

# --- base (ASan/UBSan + ASSERT_LEVEL build flag for the internal-assert oracle) ---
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

# --- config-space variant: fuzzer-derived config (releases the fixed-config degree of freedom) ---
ocudu_fuzz_add_harness(rlc_am_tx_seq_cfg_sn12_fuzzer
  SOURCES rlc_am_tx_seq_fuzzer.cpp
  LIBS ocudu_rlc
  DEFINITIONS R3_RLC_SN_BITS=12 RLC_AM_TX_FUZZ_CONFIG)
target_include_directories(rlc_am_tx_seq_cfg_sn12_fuzzer PRIVATE "${CMAKE_CURRENT_LIST_DIR}/..")

# --- structure-aware custom-mutator variant ---
ocudu_fuzz_add_harness(rlc_am_tx_seq_mut_sn12_fuzzer
  SOURCES rlc_am_tx_seq_fuzzer.cpp
  LIBS ocudu_rlc
  DEFINITIONS R3_RLC_SN_BITS=12 RLC_AM_TX_FUZZ_MUTATOR)
target_include_directories(rlc_am_tx_seq_mut_sn12_fuzzer PRIVATE "${CMAKE_CURRENT_LIST_DIR}/..")

# --- state-coverage-feedback variant ---
ocudu_fuzz_add_harness(rlc_am_tx_seq_state_sn12_fuzzer
  SOURCES rlc_am_tx_seq_fuzzer.cpp
  LIBS ocudu_rlc
  DEFINITIONS R3_RLC_SN_BITS=12 RLC_AM_TX_FUZZ_STATE)
target_include_directories(rlc_am_tx_seq_state_sn12_fuzzer PRIVATE "${CMAKE_CURRENT_LIST_DIR}/..")

# --- deep campaign target: config + custom mutator + state feedback, all on ---
ocudu_fuzz_add_harness(rlc_am_tx_seq_deep_sn12_fuzzer
  SOURCES rlc_am_tx_seq_fuzzer.cpp
  LIBS ocudu_rlc
  DEFINITIONS R3_RLC_SN_BITS=12 RLC_AM_TX_FUZZ_CONFIG RLC_AM_TX_FUZZ_MUTATOR RLC_AM_TX_FUZZ_STATE)
target_include_directories(rlc_am_tx_seq_deep_sn12_fuzzer PRIVATE "${CMAKE_CURRENT_LIST_DIR}/..")

# deep 캠페인 sn18
ocudu_fuzz_add_harness(rlc_am_tx_seq_deep_sn18_fuzzer
  SOURCES rlc_am_tx_seq_fuzzer.cpp
  LIBS ocudu_rlc
  DEFINITIONS R3_RLC_SN_BITS=18 RLC_AM_TX_FUZZ_CONFIG RLC_AM_TX_FUZZ_MUTATOR RLC_AM_TX_FUZZ_STATE)
target_include_directories(rlc_am_tx_seq_deep_sn18_fuzzer PRIVATE "${CMAKE_CURRENT_LIST_DIR}/..")
