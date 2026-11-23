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

# A7 레이스 변형 — tick/drain 분리로 만료 핸들러의 "이미 재시작/창 밖" 분기(:702-709) 개방.
# O2(알려진 관찰)는 끈다 — 안 끄면 매 입력이 O2로 abort해서 A7 경로를 못 탐색하고 낭비됨.
ocudu_fuzz_add_harness(rlc_am_rx_seq_race_sn12_fuzzer
  SOURCES rlc_am_rx_seq_fuzzer.cpp
  LIBS ocudu_rlc
  DEFINITIONS R3_RLC_SN_BITS=12 RLC_AM_RX_FUZZ_RACE RLC_AM_SKIP_KNOWN_O2)
target_include_directories(rlc_am_rx_seq_race_sn12_fuzzer PRIVATE "${CMAKE_CURRENT_LIST_DIR}/../")

# sn18 O2-off — 긴 캠페인용(기본 sn18은 O2 폭주하므로 캠페인은 이걸 씀).
ocudu_fuzz_add_harness(rlc_am_rx_seq_sn18_noo2_fuzzer
  SOURCES rlc_am_rx_seq_fuzzer.cpp
  LIBS ocudu_rlc
  DEFINITIONS R3_RLC_SN_BITS=18 RLC_AM_SKIP_KNOWN_O2)
target_include_directories(rlc_am_rx_seq_sn18_noo2_fuzzer PRIVATE "${CMAKE_CURRENT_LIST_DIR}/../")
