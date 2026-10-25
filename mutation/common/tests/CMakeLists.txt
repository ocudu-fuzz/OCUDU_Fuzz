# 독립 단위 테스트 (OCUDU/libFuzzer 불필요)
add_executable(test_mutate test_mutate.cpp)
target_link_libraries(test_mutate PRIVATE ocudu_mutate_common ocudu_mutate_mac)
add_test(NAME mutate_unit COMMAND test_mutate "${MUTATION_SCHEMA}")
