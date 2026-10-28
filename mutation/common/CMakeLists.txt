# mutation/common — 공통 로더 + 연산자 6개 + 결정론 RNG + count_mutation (owner: R2)
# CMake library target (v2 §폴더구조: FA 하니스가 MUTATOR_LIBS로 링크).
add_library(ocudu_mutate_common STATIC
  src/mutate_common.cpp)
target_include_directories(ocudu_mutate_common PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_compile_features(ocudu_mutate_common PUBLIC cxx_std_17)
