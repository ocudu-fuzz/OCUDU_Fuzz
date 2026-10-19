# R3-owned integration fragment, registered by harness/common after OCUDU.
# Shared helpers select fuzz or coverage flags; the upstream tree stays unchanged.
cmake_minimum_required(VERSION 3.16)

if(CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
  project(r3_rlc_harness LANGUAGES CXX)
endif()

set(R3_OCUDU_SOURCE_DIR "" CACHE PATH "OCUDU source checkout pinned to ef6f83ce1c")
if(NOT EXISTS "${R3_OCUDU_SOURCE_DIR}/lib/rlc/rlc_am_pdu.cpp")
  message(FATAL_ERROR "Set R3_OCUDU_SOURCE_DIR to the pinned OCUDU source directory")
endif()
foreach(required_target ocudu_fuzz_common ocudu_support ocudulog)
  if(NOT TARGET ${required_target})
    message(FATAL_ERROR
      "R1 integration required: register this directory through harness/common after ${required_target}")
  endif()
endforeach()
if(NOT COMMAND ocudu_fuzz_add_harness)
  message(FATAL_ERROR "R1 integration required: ocudu_fuzz_add_harness must be available")
endif()

# Instrument the actual out-of-line STATUS parser, not just the wrapper.
# Do not link ocudu_rlc as well: that library also defines these parser symbols.
add_library(r3_rlc_status_parser STATIC
  "${R3_OCUDU_SOURCE_DIR}/lib/rlc/rlc_am_pdu.cpp")
target_link_libraries(r3_rlc_status_parser PUBLIC ocudu_fuzz_common)
target_compile_options(r3_rlc_status_parser PRIVATE ${OCUDU_FUZZ_COMPILE_FLAGS})

function(r3_add_rlc_fuzzer target source sn_bits)
  ocudu_fuzz_add_harness(${target}
    SOURCES ${source}
    DEFINITIONS R3_RLC_SN_BITS=${sn_bits})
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
