# R2 going-deeper: multi-PDU AM RX reassembly + STATUS harness.
# Built as a local experiment via OCUDU_FUZZ_EXTRA_LAYERS, like um_rx_seq:
#   OCUDU_FUZZ_EXTRA_LAYERS=$PWD/harness/rlc/am_rx_seq ./scripts/build.sh
# Not in the default build or targets.json. harness/rlc is R3-owned; registration needs team sign-off.
ocudu_fuzz_add_harness(rlc_am_rx_seq_sn12_fuzzer
  SOURCES rlc_am_rx_seq_fuzzer.cpp
  LIBS ocudu_rlc
  DEFINITIONS R3_RLC_SN_BITS=12)
target_include_directories(rlc_am_rx_seq_sn12_fuzzer PRIVATE "${CMAKE_CURRENT_LIST_DIR}/../")

ocudu_fuzz_add_harness(rlc_am_rx_seq_sn18_fuzzer
  SOURCES rlc_am_rx_seq_fuzzer.cpp
  LIBS ocudu_rlc
  DEFINITIONS R3_RLC_SN_BITS=18)
target_include_directories(rlc_am_rx_seq_sn18_fuzzer PRIVATE "${CMAKE_CURRENT_LIST_DIR}/../")

# O2(알려진 관찰)를 끈 변형 — 긴 캠페인에서 신규 버그만 사냥할 때 사용.
ocudu_fuzz_add_harness(rlc_am_rx_seq_sn12_noo2_fuzzer
  SOURCES rlc_am_rx_seq_fuzzer.cpp
  LIBS ocudu_rlc
  DEFINITIONS R3_RLC_SN_BITS=12 RLC_AM_SKIP_KNOWN_O2)
target_include_directories(rlc_am_rx_seq_sn12_noo2_fuzzer PRIVATE "${CMAKE_CURRENT_LIST_DIR}/../")
