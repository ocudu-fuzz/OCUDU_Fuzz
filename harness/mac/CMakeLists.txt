# MAC UL-SCH PDU parser harness (owner: R2).
# Ported from the local recon spike to the shared scaffold (harness/common).
# Contract: docs/contracts/harness-runner.md (v1.1 → v1.2). mutation API: docs/contracts/mutation-api.md (v2).

# 기본 하니스 (coverage-guided, 커스텀 뮤테이터 없음)
ocudu_fuzz_add_harness(mac_ul_sch_pdu_fuzzer SOURCES mac_ul_sch_pdu_fuzzer.cpp)
target_link_libraries(mac_ul_sch_pdu_fuzzer PRIVATE ocudu_mac)

# ---- field-aware (FA) 바이너리 ----------------------------------------------------------------
# mutation/common·mutation/mac 라이브러리 타깃을 트리에 편입(1회). 독립 ctest는 standalone 전용이라 비활성.
if(NOT TARGET ocudu_mutate_common)
  add_subdirectory("${OCUDU_FUZZ_ROOT}/mutation" "${CMAKE_BINARY_DIR}/ocudu_mutate")
endif()

# FA 바이너리 = 기본 TestOneInput + 커스텀 뮤테이터(mac_fa_mutator). 이름 = 긴 이름(P4).
# #39 ocudu_fuzz_add_harness_pair 머지 시 이 블록을 pair 매크로(MUTATOR_LIBS)로 대체 예정.
ocudu_fuzz_add_harness(mac_ul_sch_pdu_fa_fuzzer
  SOURCES mac_ul_sch_pdu_fuzzer.cpp mac_fa_mutator.cpp
  LIBS    ocudu_mac ocudu_mutate_mac ocudu_mutate_common
  DEFINITIONS OCUDU_FUZZ_FIELD_AWARE)

# known-crash skip (H7, opt-in). MAC_SKIP_KNOWN=1 ./scripts/build.sh 로 켬 → 두 arm 동일 적용.
# decode_lbsr 빈 payload(MAC-LBSR-A/B) 등 알려진 크래시를 건너뛰고 그 너머를 탐색(탐색·비교 실험용).
if(DEFINED ENV{MAC_SKIP_KNOWN})
  target_compile_definitions(mac_ul_sch_pdu_fuzzer    PRIVATE OCUDU_FUZZ_SKIP_KNOWN)
  target_compile_definitions(mac_ul_sch_pdu_fa_fuzzer PRIVATE OCUDU_FUZZ_SKIP_KNOWN)
  message(STATUS "OCUDU_Fuzz(mac): MAC_SKIP_KNOWN set -> known-crash skip ON (both arms)")
endif()
