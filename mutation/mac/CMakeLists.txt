# mutation/mac — MAC UL-SCH subPDU resolve (owner: R2)
add_library(ocudu_mutate_mac STATIC
  src/mac_resolve.cpp)
target_include_directories(ocudu_mutate_mac PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_link_libraries(ocudu_mutate_mac PUBLIC ocudu_mutate_common)
target_compile_features(ocudu_mutate_mac PUBLIC cxx_std_17)
