# R3 regression target; included through OCUDU_FUZZ_EXTRA_LAYERS.
# This is a unit test, so it is not registered in the fuzzing manifest.
find_package(GTest REQUIRED)
add_executable(r3_um_rx_timer_test um_rx_timer_test.cpp)
target_include_directories(r3_um_rx_timer_test PRIVATE "${CMAKE_SOURCE_DIR}")
target_link_libraries(r3_um_rx_timer_test PRIVATE
  ocudu_rlc ocudu_support ocudulog GTest::gtest_main)
target_compile_options(r3_um_rx_timer_test PRIVATE -UNDEBUG)
