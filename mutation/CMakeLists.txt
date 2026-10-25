# mutation/ — field-aware mutation (공통 R2·R4, 계층별 각 주인). 계약: docs/contracts/mutation-api.md (v2)
#
# 두 가지 사용 방식:
#  1) 독립 빌드/테스트 (OCUDU 불필요, 순수 로직): cmake -S mutation -B build && cmake --build build && ctest
#  2) fuzz 빌드 통합: FA 하니스가 ocudu_mutate_common·ocudu_mutate_mac 를 LIBS(#39 MUTATOR_LIBS)로 링크
#     → 이 통합 배선은 #39(ocudu_fuzz_add_harness_pair)·#32(harness/mac) 머지 후.
cmake_minimum_required(VERSION 3.16)
project(ocudu_mutate LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_subdirectory(common)
add_subdirectory(mac)

# 독립 빌드일 때만 테스트 활성화 (fuzz 트리에 add_subdirectory 될 땐 생략)
if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  enable_testing()
  set(MUTATION_SCHEMA "${CMAKE_CURRENT_SOURCE_DIR}/../schemas/mac_ulsch_schema.json"
      CACHE FILEPATH "MAC UL-SCH 스키마 경로 (테스트 입력)")
  add_subdirectory(common/tests)
endif()
