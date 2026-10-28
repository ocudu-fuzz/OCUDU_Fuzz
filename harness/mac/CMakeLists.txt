# MAC UL-SCH PDU parser harness (owner: R2).
# base(mac_ul_sch_pdu_fuzzer) + field-aware(mac_ul_sch_pdu_fa_fuzzer) 를 #39 카탈로그 헬퍼로 등록.
#   profile "mac_ul_sch" = harness/common/targets.json (base/field_aware 이름 출처, D19).
# 계약: docs/contracts/harness-runner.md, mutation-api.md (v2 / P5).

# mutation 라이브러리(mutation/common·mutation/mac)를 하니스 레이어보다 먼저 트리에 편입(MUTATOR_LIBS 대상).
if(NOT TARGET ocudu_mutate_common)
  add_subdirectory("${OCUDU_FUZZ_ROOT}/mutation" "${CMAKE_BINARY_DIR}/ocudu_mutate")
endif()

# base + FA 동시 등록. mutator(mac_fa_mutator.cpp)는 FA 바이너리에만 링크되고,
# 헬퍼가 FA 링크에 -Wl,--require-defined=LLVMFuzzerCustomMutator 를 걸어 누락을 링크단계에서 잡는다.
ocudu_fuzz_add_harness_pair(mac_ul_sch
  SOURCES         mac_ul_sch_pdu_fuzzer.cpp
  LIBS            ocudu_mac
  MUTATOR_SOURCES mac_fa_mutator.cpp
  MUTATOR_LIBS    ocudu_mutate_mac ocudu_mutate_common)

# 스키마 경로 빌드 고정(#27 3번 (a)). OCUDU는 최상위 프로젝트라 CMAKE_SOURCE_DIR=third_party/ocudu이므로,
# 반드시 우리 repo 루트(OCUDU_FUZZ_ROOT) 기준 절대경로를 쓴다. env OCUDU_MUTATE_MAC_SCHEMA가 덮어쓸 수 있음.
target_compile_definitions(mac_ul_sch_pdu_fa_fuzzer PRIVATE
  "OCUDU_MUTATE_MAC_SCHEMA_DEFAULT=\"${OCUDU_FUZZ_ROOT}/schemas/mac_ulsch_schema.json\"")

# known-crash skip (H7, D18). 캠페인/비교는 `OCUDU_FUZZ_SKIP_KNOWN=1 ./scripts/build.sh` 로 켠다.
# 두 arm(base·FA)에 동일 적용(공정성). 켜면 decode_lbsr 빈 payload(MAC-LBSR-A/B)를 건너뛰어
# 알려진 크래시 너머를 탐색. 기본(미설정)은 OFF → 기본 빌드가 알려진 버그를 재현(회귀 감지).
if(DEFINED ENV{OCUDU_FUZZ_SKIP_KNOWN})
  target_compile_definitions(mac_ul_sch_pdu_fuzzer    PRIVATE OCUDU_FUZZ_SKIP_KNOWN)
  target_compile_definitions(mac_ul_sch_pdu_fa_fuzzer PRIVATE OCUDU_FUZZ_SKIP_KNOWN)
  message(STATUS "OCUDU_Fuzz(mac): OCUDU_FUZZ_SKIP_KNOWN=1 -> known-crash skip ON (base+FA)")
endif()
