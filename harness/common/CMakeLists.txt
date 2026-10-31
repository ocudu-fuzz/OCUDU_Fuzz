# Harness tree root (owner: R1).
#
# This directory is added at the very end of the OCUDU configure step by cmake/ocudu_fuzz_hook.cmake,
# so all OCUDU library targets are visible here and CMAKE_SOURCE_DIR is the pinned OCUDU source tree.
#
# What it provides to the layer harnesses (harness/mac, harness/rlc, ...):
#   - ocudu_fuzz_common          INTERFACE target: OCUDU include dirs + harness/common/include + support/logging libs
#   - ocudu_fuzz_mutation_counter INTERFACE target: only harness/common/include, for the OCUDU-free
#                                ocudu_fuzz/mutation_counter.h (H11 count_mutation, D21); mutation/common may link it
#   - ocudu_fuzz_add_harness()   helper that creates one libFuzzer executable with the agreed sanitizer flags
#   - automatic registration     every *_fuzzer executable of a layer is collected into
#                                ${OCUDU_FUZZ_BIN_DIR} and into the `ocudu_fuzz_harnesses` aggregate target
#   - manifest.tsv               name/layer/path of every harness, consumed by runner/

if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "OCUDU_Fuzz harnesses require Clang (libFuzzer). Use scripts/build.sh.")
endif()

set(OCUDU_FUZZ_OCUDU_DIR "${CMAKE_SOURCE_DIR}")
set(OCUDU_FUZZ_BIN_DIR "${CMAKE_BINARY_DIR}/harnesses")
include("${CMAKE_CURRENT_SOURCE_DIR}/cmake/targets.cmake")
option(OCUDU_FUZZ_REQUIRE_FIELD_AWARE "Require all seven baseline/field-aware pairs" OFF)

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

# Include dir only, no OCUDU include path or library: ocudu_fuzz/mutation_counter.h needs just the standard library
# and POSIX. Without this target (standalone build of mutation/common), add harness/common/include to the include path.
add_library(ocudu_fuzz_mutation_counter INTERFACE)
target_include_directories(ocudu_fuzz_mutation_counter INTERFACE "${CMAKE_CURRENT_SOURCE_DIR}/include")
target_compile_features(ocudu_fuzz_mutation_counter INTERFACE cxx_std_17)

add_library(ocudu_fuzz_common INTERFACE)
target_include_directories(ocudu_fuzz_common INTERFACE
    "${CMAKE_CURRENT_SOURCE_DIR}/include"
    "${OCUDU_FUZZ_OCUDU_DIR}"
    "${OCUDU_FUZZ_OCUDU_DIR}/include"
    "${OCUDU_FUZZ_OCUDU_DIR}/external"
    "${OCUDU_FUZZ_OCUDU_DIR}/external/fmt/include")
target_link_libraries(ocudu_fuzz_common INTERFACE ocudu_fuzz_mutation_counter ocudu_support ocudulog)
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

# B-plan helpers (targets.json). Names come from the catalog; SOURCES/LIBS/DEFINITIONS are the harness wrapper.
#   ocudu_fuzz_add_harness_pair(<id> SOURCES ... [LIBS ...] [DEFINITIONS ...] [MUTATOR_SOURCES ...] [MUTATOR_LIBS ...])
#       base binary + (if a mutator is given) the field-aware binary
#   ocudu_fuzz_add_field_aware(<id> SOURCES ... [LIBS ...] [DEFINITIONS ...] MUTATOR_SOURCES ... | MUTATOR_LIBS ...)
#       field-aware binary only, for layers that already register the base binary themselves (R3 harness/rlc)
# The mutator goes into the field-aware binary only. Its link requires LLVMFuzzerCustomMutator to be defined
# (--require-defined): a missing extern "C", a mutator that was not linked, or one hidden in a static archive
# (also behind an INTERFACE target) is pulled in or fails the link, never a silent baseline named *_fa_fuzzer.
function(_ocudu_fuzz_check_profile profile definitions)
    if(NOT profile IN_LIST OCUDU_FUZZ_PROFILES)
        message(FATAL_ERROR "Unknown harness profile '${profile}' (harness/common/targets.json)")
    endif()
    foreach(def IN LISTS definitions)
        # Only the DEFINITIONS passed to this helper are inspected ("R3_RLC_SN_BITS=n" or "-DR3_RLC_SN_BITS=n").
        if(def MATCHES "^(-D)?R3_RLC_SN_BITS=(.*)$" AND NOT CMAKE_MATCH_2 STREQUAL "${OCUDU_FUZZ_sn_bits_${profile}}")
            message(FATAL_ERROR "${profile}: R3_RLC_SN_BITS=${CMAKE_MATCH_2} but targets.json sn_bits="
                                "${OCUDU_FUZZ_sn_bits_${profile}}")
        endif()
    endforeach()
endfunction()

function(ocudu_fuzz_add_field_aware profile)
    cmake_parse_arguments(ARG "" "" "SOURCES;LIBS;DEFINITIONS;MUTATOR_SOURCES;MUTATOR_LIBS" ${ARGN})
    _ocudu_fuzz_check_profile("${profile}" "${ARG_DEFINITIONS}")
    if(NOT ARG_MUTATOR_SOURCES AND NOT ARG_MUTATOR_LIBS)
        message(FATAL_ERROR "ocudu_fuzz_add_field_aware(${profile}): MUTATOR_SOURCES or MUTATOR_LIBS is required")
    endif()
    set(name "${OCUDU_FUZZ_field_aware_${profile}}")
    ocudu_fuzz_add_harness(${name} SOURCES ${ARG_SOURCES} ${ARG_MUTATOR_SOURCES}
        LIBS ${ARG_LIBS} ${ARG_MUTATOR_LIBS} DEFINITIONS ${ARG_DEFINITIONS})
    target_link_options(${name} PRIVATE "LINKER:--require-defined=LLVMFuzzerCustomMutator")
    # Provenance for build_info.txt (scripts/build.sh): which mutator went into which FA binary.
    # '-' for "none": tab is IFS whitespace in bash, so empty TSV fields would be merged by `read` (scripts/build.sh).
    string(REPLACE ";" "," mutator_sources "${ARG_MUTATOR_SOURCES}")
    string(REPLACE ";" "," mutator_libs "${ARG_MUTATOR_LIBS}")
    if(mutator_sources STREQUAL "")
        set(mutator_sources "-")
    endif()
    if(mutator_libs STREQUAL "")
        set(mutator_libs "-")
    endif()
    set_property(GLOBAL APPEND PROPERTY OCUDU_FUZZ_FA_MUTATORS "${name}\t${mutator_sources}\t${mutator_libs}")
endfunction()

function(ocudu_fuzz_add_harness_pair profile)
    cmake_parse_arguments(ARG "" "" "SOURCES;LIBS;DEFINITIONS;MUTATOR_SOURCES;MUTATOR_LIBS" ${ARGN})
    _ocudu_fuzz_check_profile("${profile}" "${ARG_DEFINITIONS}")
    ocudu_fuzz_add_harness(${OCUDU_FUZZ_base_${profile}}
        SOURCES ${ARG_SOURCES} LIBS ${ARG_LIBS} DEFINITIONS ${ARG_DEFINITIONS})
    if(ARG_MUTATOR_SOURCES OR ARG_MUTATOR_LIBS)
        ocudu_fuzz_add_field_aware(${profile} SOURCES ${ARG_SOURCES} LIBS ${ARG_LIBS} DEFINITIONS ${ARG_DEFINITIONS}
            MUTATOR_SOURCES ${ARG_MUTATOR_SOURCES} MUTATOR_LIBS ${ARG_MUTATOR_LIBS})
    else()
        message(STATUS "OCUDU_Fuzz: ${profile} field-aware not registered (mutator not provided)")
    endif()
endfunction()

# Collects every executable target named *_fuzzer (or *_probe) defined in <dir> into the common bin
# dir, the aggregate target and the manifest. Layers do not need to know about any of this.
set(OCUDU_FUZZ_MANIFEST_LINES "")
function(ocudu_fuzz_collect layer dir)
    get_property(targets DIRECTORY "${dir}" PROPERTY BUILDSYSTEM_TARGETS)
    foreach(t ${targets})
        get_target_property(type ${t} TYPE)
        if(type STREQUAL "EXECUTABLE" AND t MATCHES "(_fuzzer|_probe)$")
            # Catalog targets get the catalog layer, also when built from an extra (local) layer directory.
            set(manifest_layer "${layer}")
            foreach(profile IN LISTS OCUDU_FUZZ_PROFILES)
                if(t STREQUAL OCUDU_FUZZ_base_${profile} OR t STREQUAL OCUDU_FUZZ_field_aware_${profile})
                    set(manifest_layer "${OCUDU_FUZZ_layer_${profile}}")
                endif()
            endforeach()
            set_property(GLOBAL APPEND PROPERTY OCUDU_FUZZ_REGISTERED_NAMES "${t}")
            set_target_properties(${t} PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${OCUDU_FUZZ_BIN_DIR}")
            add_dependencies(ocudu_fuzz_harnesses ${t})
            list(APPEND OCUDU_FUZZ_MANIFEST_LINES "${t}\t${manifest_layer}\t$<TARGET_FILE:${t}>")
            message(STATUS "OCUDU_Fuzz: registered harness ${t} (${manifest_layer})")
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

if(OCUDU_FUZZ_REQUIRE_FIELD_AWARE)
    get_property(registered GLOBAL PROPERTY OCUDU_FUZZ_REGISTERED_NAMES)
    set(missing "${OCUDU_FUZZ_EXPECTED_TARGETS}")
    list(REMOVE_ITEM missing ${registered})
    if(missing)
        message(FATAL_ERROR "Full baseline/field-aware build is incomplete; missing: ${missing}")
    endif()
endif()

list(JOIN OCUDU_FUZZ_MANIFEST_LINES "\n" manifest_body)
file(GENERATE OUTPUT "${OCUDU_FUZZ_BIN_DIR}/manifest.tsv" CONTENT "name\tlayer\tpath\n${manifest_body}\n")
get_property(fa_mutators GLOBAL PROPERTY OCUDU_FUZZ_FA_MUTATORS)
list(JOIN fa_mutators "\n" fa_body)
file(GENERATE OUTPUT "${OCUDU_FUZZ_BIN_DIR}/field_aware.tsv"
     CONTENT "name\tmutator_sources\tmutator_libs\n${fa_body}\n")
