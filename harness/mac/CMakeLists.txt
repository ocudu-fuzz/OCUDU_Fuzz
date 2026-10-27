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
