# 독립 단위 테스트 (OCUDU/libFuzzer 불필요)
add_executable(test_mutate test_mutate.cpp)
target_link_libraries(test_mutate PRIVATE ocudu_mutate_common ocudu_mutate_mac)
add_test(NAME mutate_unit COMMAND test_mutate "${MUTATION_SCHEMA}")

# MAC 시드 코퍼스 검증: 각 시드를 mac_resolve + mutate로 통과(resolve·결정론·무크래시)
add_executable(corpus_check corpus_check.cpp)
target_link_libraries(corpus_check PRIVATE ocudu_mutate_common ocudu_mutate_mac)
add_test(NAME mac_corpus_check
         COMMAND corpus_check "${MUTATION_SCHEMA}" "${CMAKE_CURRENT_SOURCE_DIR}/../../../corpus/mac/seeds")
