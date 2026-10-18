# Harness tree root (owner: R1).
#
# This directory is added at the very end of the OCUDU configure step by cmake/ocudu_fuzz_hook.cmake,
# so all OCUDU library targets are visible here and CMAKE_SOURCE_DIR is the pinned OCUDU source tree.
#
# What it provides to the layer harnesses (harness/mac, harness/rlc, ...):
#   - ocudu_fuzz_common          INTERFACE target: OCUDU include dirs + harness/common/include + support/logging libs
#   - ocudu_fuzz_add_harness()   helper that creates one libFuzzer executable with the agreed sanitizer flags
#   - automatic registration     every *_fuzzer executable of a layer is collected into
#                                ${OCUDU_FUZZ_BIN_DIR} and into the `ocudu_fuzz_harnesses` aggregate target
#   - manifest.tsv               name/layer/path of every harness, consumed by runner/

if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "OCUDU_Fuzz harnesses require Clang (libFuzzer). Use scripts/build.sh.")
endif()

set(OCUDU_FUZZ_OCUDU_DIR "${CMAKE_SOURCE_DIR}")
set(OCUDU_FUZZ_BIN_DIR "${CMAKE_BINARY_DIR}/harnesses")

# Sanitizer flags agreed in docs/contracts/harness-runner.md. The OCUDU libraries themselves are
# already compiled with -fsanitize=fuzzer-no-link,address,undefined by scripts/build.sh.
# OCUDU_FUZZ_MODE=coverage (BUILD_MODE=coverage): no sanitizers; the global flags carry
# -fprofile-instr-generate -fcoverage-mapping and libFuzzer is only the input driver for corpus replay.
set(OCUDU_FUZZ_MODE "fuzz" CACHE STRING "fuzz | coverage (set by scripts/build.sh)")
if(OCUDU_FUZZ_MODE STREQUAL "coverage")
    set(OCUDU_FUZZ_COMPILE_FLAGS -fno-omit-frame-pointer)
    set(OCUDU_FUZZ_LINK_FLAGS -fsanitize=fuzzer)
else()
    set(OCUDU_FUZZ_COMPILE_FLAGS
        -fsanitize=fuzzer-no-link,address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer)
    set(OCUDU_FUZZ_LINK_FLAGS
        -fsanitize=fuzzer,address,undefined -fno-sanitize-recover=undefined)
endif()
message(STATUS "OCUDU_Fuzz: mode=${OCUDU_FUZZ_MODE}")

add_library(ocudu_fuzz_common INTERFACE)
target_include_directories(ocudu_fuzz_common INTERFACE
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
    "${OCUDU_FUZZ_OCUDU_DIR}"
    "${OCUDU_FUZZ_OCUDU_DIR}/include"
    "${OCUDU_FUZZ_OCUDU_DIR}/external"
    "${OCUDU_FUZZ_OCUDU_DIR}/external/fmt/include")
target_link_libraries(ocudu_fuzz_common INTERFACE ocudu_support ocudulog)
target_compile_features(ocudu_fuzz_common INTERFACE cxx_std_17)

add_custom_target(ocudu_fuzz_harnesses)

# ocudu_fuzz_add_harness(<name> SOURCES <src>... [LIBS <lib>...] [DEFINITIONS <def>...])
function(ocudu_fuzz_add_harness name)
    cmake_parse_arguments(ARG "" "" "SOURCES;LIBS;DEFINITIONS" ${ARGN})
    if(NOT ARG_SOURCES)
        message(FATAL_ERROR "ocudu_fuzz_add_harness(${name}): SOURCES is required")
    endif()
    add_executable(${name} ${ARG_SOURCES})
    target_link_libraries(${name} PRIVATE ocudu_fuzz_common ${ARG_LIBS})
    target_compile_definitions(${name} PRIVATE ${ARG_DEFINITIONS})
    target_compile_options(${name} PRIVATE ${OCUDU_FUZZ_COMPILE_FLAGS})
    target_link_options(${name} PRIVATE ${OCUDU_FUZZ_LINK_FLAGS})
endfunction()

# Collects every executable target named *_fuzzer (or *_probe) defined in <dir> into the common bin
# dir, the aggregate target and the manifest. Layers do not need to know about any of this.
set(OCUDU_FUZZ_MANIFEST_LINES "")
function(ocudu_fuzz_collect layer dir)
    get_property(targets DIRECTORY "${dir}" PROPERTY BUILDSYSTEM_TARGETS)
    foreach(t ${targets})
        get_target_property(type ${t} TYPE)
        if(type STREQUAL "EXECUTABLE" AND t MATCHES "(_fuzzer|_probe)$")
            set_target_properties(${t} PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${OCUDU_FUZZ_BIN_DIR}")
            add_dependencies(ocudu_fuzz_harnesses ${t})
            list(APPEND OCUDU_FUZZ_MANIFEST_LINES "${t}\t${layer}\t$<TARGET_FILE:${t}>")
            message(STATUS "OCUDU_Fuzz: registered harness ${t} (${layer})")
        endif()
    endforeach()
    set(OCUDU_FUZZ_MANIFEST_LINES "${OCUDU_FUZZ_MANIFEST_LINES}" PARENT_SCOPE)
endfunction()

# R1-owned contract probe: deterministic sanitizer/timeout/OOM triggers used to verify the runner.
add_subdirectory(contract_probe)
ocudu_fuzz_collect(common "${CMAKE_CURRENT_SOURCE_DIR}/contract_probe")

# Layer harnesses: registered automatically once the owner adds a CMakeLists.txt.
# R3's fragment expects R3_OCUDU_SOURCE_DIR to point at the pinned OCUDU tree.
set(R3_OCUDU_SOURCE_DIR "${OCUDU_FUZZ_OCUDU_DIR}" CACHE PATH "Pinned OCUDU source tree" FORCE)
foreach(layer mac rlc)
    set(layer_dir "${OCUDU_FUZZ_ROOT}/harness/${layer}")
    if(EXISTS "${layer_dir}/CMakeLists.txt")
        add_subdirectory("${layer_dir}" "${CMAKE_BINARY_DIR}/ocudu_fuzz_${layer}")
        ocudu_fuzz_collect(${layer} "${layer_dir}")
    else()
        message(STATUS "OCUDU_Fuzz: harness/${layer}/CMakeLists.txt not found, layer skipped")
    endif()
endforeach()

# Out-of-tree harness directories for local experiments (not committed), e.g.
#   OCUDU_FUZZ_EXTRA_LAYERS=/tmp/my_harness ./scripts/build.sh
set(OCUDU_FUZZ_EXTRA_LAYERS "" CACHE STRING "Extra harness directories (local experiments)")
foreach(extra_dir ${OCUDU_FUZZ_EXTRA_LAYERS})
    get_filename_component(extra_name "${extra_dir}" NAME)
    add_subdirectory("${extra_dir}" "${CMAKE_BINARY_DIR}/ocudu_fuzz_extra_${extra_name}")
    ocudu_fuzz_collect("extra:${extra_name}" "${extra_dir}")
endforeach()

list(JOIN OCUDU_FUZZ_MANIFEST_LINES "\n" manifest_body)
file(GENERATE OUTPUT "${OCUDU_FUZZ_BIN_DIR}/manifest.tsv" CONTENT "name\tlayer\tpath\n${manifest_body}\n")
