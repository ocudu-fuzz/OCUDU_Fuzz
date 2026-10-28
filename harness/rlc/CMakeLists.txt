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

# R3 data extension: shared RNG, layer-specific structural edits. H11 common
# accounting remains a separate integration dependency; see the R3 handoff.
find_package(Python3 REQUIRED COMPONENTS Interpreter)
set(r3_mutation_dir "${CMAKE_CURRENT_LIST_DIR}/../../mutation/rlc")
set(r3_catalog "${CMAKE_CURRENT_LIST_DIR}/../../schemas/rlc_pdu_schema.json")
set(r3_layout "${CMAKE_CURRENT_BINARY_DIR}/generated/rlc_layout_generated.h")
add_custom_command(OUTPUT "${r3_layout}"
  COMMAND "${Python3_EXECUTABLE}" "${r3_mutation_dir}/generate_layout.py"
          "${r3_catalog}" "${r3_layout}"
  DEPENDS "${r3_mutation_dir}/generate_layout.py"
          "${r3_mutation_dir}/schema_adapter.py" "${r3_catalog}"
  VERBATIM)
add_library(r3_rlc_data_mutator STATIC
  "${r3_mutation_dir}/field_mutator.cpp" "${r3_layout}")
target_include_directories(r3_rlc_data_mutator PUBLIC
  "${r3_mutation_dir}"
  "${CMAKE_CURRENT_LIST_DIR}/../../mutation/common/include")
target_include_directories(r3_rlc_data_mutator PRIVATE
  "${CMAKE_CURRENT_BINARY_DIR}/generated")
target_compile_features(r3_rlc_data_mutator PUBLIC cxx_std_17)
target_compile_options(r3_rlc_data_mutator PRIVATE ${OCUDU_FUZZ_COMPILE_FLAGS})

function(r3_add_data_fa profile source sn_bits profile_index)
  ocudu_fuzz_add_field_aware(${profile}
    SOURCES ${source}
    DEFINITIONS R3_RLC_SN_BITS=${sn_bits} R3_RLC_PROFILE=${profile_index}
    MUTATOR_SOURCES rlc_field_mutator.cpp
    MUTATOR_LIBS r3_rlc_data_mutator)
  add_dependencies(r3_rlc_fuzzers ${OCUDU_FUZZ_field_aware_${profile}})
endfunction()
r3_add_data_fa(rlc_um_data_sn6 rlc_um_data_fuzzer.cpp 6 0)
r3_add_data_fa(rlc_um_data_sn12 rlc_um_data_fuzzer.cpp 12 1)
r3_add_data_fa(rlc_am_data_sn12 rlc_am_data_fuzzer.cpp 12 2)
r3_add_data_fa(rlc_am_data_sn18 rlc_am_data_fuzzer.cpp 18 3)
