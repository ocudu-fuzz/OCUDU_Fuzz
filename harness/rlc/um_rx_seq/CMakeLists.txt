# R2 going-deeper (b2): multi-PDU UM RX reassembly harness.
# Built as a local experiment via OCUDU_FUZZ_EXTRA_LAYERS, like harness/rlc/um_rx_timer_fix (#66):
#   OCUDU_FUZZ_EXTRA_LAYERS=$PWD/harness/rlc/um_rx_seq ./scripts/build.sh
# Not in the default build and not in targets.json (official experiments). See README.md for the
# registration proposal (team / R3 sign-off needed, as harness/rlc is R3-owned).
ocudu_fuzz_add_harness(rlc_um_rx_seq_sn12_fuzzer
  SOURCES rlc_um_rx_seq_fuzzer.cpp
  LIBS ocudu_rlc
  DEFINITIONS R3_RLC_SN_BITS=12)
# fuzz_support.h (LLVMFuzzerInitialize) lives in the parent harness/rlc/ dir, as for R1's rlc_um_rx_fuzzer.
target_include_directories(rlc_um_rx_seq_sn12_fuzzer PRIVATE "${CMAKE_CURRENT_LIST_DIR}/..")

# sn6 형제 바이너리 — 6비트 SN 윈도/산술 경로 개방 (저비용 설정 형제).
ocudu_fuzz_add_harness(rlc_um_rx_seq_sn6_fuzzer
  SOURCES rlc_um_rx_seq_fuzzer.cpp
  LIBS ocudu_rlc
  DEFINITIONS R3_RLC_SN_BITS=6)
target_include_directories(rlc_um_rx_seq_sn6_fuzzer PRIVATE "${CMAKE_CURRENT_LIST_DIR}/..")
