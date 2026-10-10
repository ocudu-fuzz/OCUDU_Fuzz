# R3-owned integration fragment. R1 registers this directory AFTER the pinned
# OCUDU support/logging targets. This file does not modify the upstream tree.
cmake_minimum_required(VERSION 3.16)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(r3_rlc_harness LANGUAGES CXX)
endif()

set(R3_OCUDU_SOURCE_DIR "" CACHE PATH "OCUDU source checkout pinned to ef6f83ce1c")
if(NOT EXISTS "${R3_OCUDU_SOURCE_DIR}/lib/rlc/rlc_am_pdu.cpp")
  message(FATAL_ERROR "Set R3_OCUDU_SOURCE_DIR to the pinned OCUDU source directory")
endif()
foreach(required_target ocudu_support ocudulog)
  if(NOT TARGET ${required_target})
    message(FATAL_ERROR
      "R1 integration required: add this directory after OCUDU target ${required_target}")
  endif()
endforeach()
if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  message(FATAL_ERROR "These local libFuzzer targets require a Clang compiler with libFuzzer")
endif()

# Instrument the actual out-of-line STATUS parser, not just the wrapper.
# Do not link ocudu_rlc as well: that library also defines these parser symbols.
add_library(r3_rlc_status_parser STATIC
  "${R3_OCUDU_SOURCE_DIR}/lib/rlc/rlc_am_pdu.cpp")
target_include_directories(r3_rlc_status_parser PUBLIC
  "${R3_OCUDU_SOURCE_DIR}" "${R3_OCUDU_SOURCE_DIR}/include"
  "${R3_OCUDU_SOURCE_DIR}/external" "${R3_OCUDU_SOURCE_DIR}/external/fmt/include")
target_link_libraries(r3_rlc_status_parser PUBLIC ocudu_support ocudulog)
target_compile_features(r3_rlc_status_parser PUBLIC cxx_std_17)
target_compile_options(r3_rlc_status_parser PRIVATE
  -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=undefined
  -fno-omit-frame-pointer)

function(r3_add_rlc_fuzzer target source sn_bits)
  add_executable(${target} ${source})
  target_compile_definitions(${target} PRIVATE R3_RLC_SN_BITS=${sn_bits})
  target_compile_features(${target} PRIVATE cxx_std_17)
  target_include_directories(${target} PRIVATE
    "${R3_OCUDU_SOURCE_DIR}" "${R3_OCUDU_SOURCE_DIR}/include"
    "${R3_OCUDU_SOURCE_DIR}/external" "${R3_OCUDU_SOURCE_DIR}/external/fmt/include")
  target_compile_options(${target} PRIVATE
    -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=undefined
    -fno-omit-frame-pointer)
  target_link_options(${target} PRIVATE
    -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined)
  target_link_libraries(${target} PRIVATE ocudu_support ocudulog)
endfunction()

r3_add_rlc_fuzzer(rlc_um_data_sn6_fuzzer rlc_um_data_fuzzer.cpp 6)
r3_add_rlc_fuzzer(rlc_um_data_sn12_fuzzer rlc_um_data_fuzzer.cpp 12)
r3_add_rlc_fuzzer(rlc_am_data_sn12_fuzzer rlc_am_data_fuzzer.cpp 12)
r3_add_rlc_fuzzer(rlc_am_data_sn18_fuzzer rlc_am_data_fuzzer.cpp 18)
r3_add_rlc_fuzzer(rlc_am_status_sn12_fuzzer rlc_am_status_fuzzer.cpp 12)
r3_add_rlc_fuzzer(rlc_am_status_sn18_fuzzer rlc_am_status_fuzzer.cpp 18)
target_link_libraries(rlc_am_status_sn12_fuzzer PRIVATE r3_rlc_status_parser)
target_link_libraries(rlc_am_status_sn18_fuzzer PRIVATE r3_rlc_status_parser)

add_custom_target(r3_rlc_fuzzers DEPENDS
  rlc_um_data_sn6_fuzzer rlc_um_data_sn12_fuzzer
  rlc_am_data_sn12_fuzzer rlc_am_data_sn18_fuzzer
  rlc_am_status_sn12_fuzzer rlc_am_status_sn18_fuzzer)
