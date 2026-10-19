# Injected into OCUDU's top-level `project(ocudu)` call via
#   -DCMAKE_PROJECT_ocudu_INCLUDE=<this file> -DOCUDU_FUZZ_ROOT=<OCUDU_Fuzz repo root>
# (see scripts/build.sh).
#
# OCUDU's CMake assumes it is the top-level project (CMAKE_SOURCE_DIR is used in ~370 places), so it
# cannot be pulled in with add_subdirectory(). Instead, our harness tree is attached at the exact spot
# where OCUDU attaches its own fuzz harnesses: the `if (ENABLE_FUZZTESTS)` check near the end of the
# OCUDU top-level CMakeLists.txt, after add_subdirectory(lib). At that point every OCUDU library
# target (ocudu_support, ocudulog, ocudu_mac, ...) exists. The pinned OCUDU sources are not modified.
#
# cmake_language(DEFER) cannot be used: CMake forbids add_subdirectory() in deferred calls.

if(NOT DEFINED OCUDU_FUZZ_ROOT OR NOT EXISTS "${OCUDU_FUZZ_ROOT}/harness/common/CMakeLists.txt")
    message(FATAL_ERROR "OCUDU_FUZZ_ROOT must point to the OCUDU_Fuzz repository root (use scripts/build.sh)")
endif()

function(_ocudu_fuzz_attach variable access value current_list_file stack)
    get_property(attached GLOBAL PROPERTY OCUDU_FUZZ_ATTACHED)
    if(attached OR NOT access STREQUAL "READ_ACCESS" OR NOT CMAKE_CURRENT_SOURCE_DIR STREQUAL CMAKE_SOURCE_DIR)
        return()
    endif()
    if(NOT TARGET ocudu_support OR NOT TARGET ocudulog)
        # Read before add_subdirectory(lib): not the spot we are looking for.
        return()
    endif()
    set_property(GLOBAL PROPERTY OCUDU_FUZZ_ATTACHED TRUE)
    message(STATUS "OCUDU_Fuzz: attaching harness tree from ${OCUDU_FUZZ_ROOT}")
    add_subdirectory("${OCUDU_FUZZ_ROOT}/harness/common" "${CMAKE_BINARY_DIR}/ocudu_fuzz")
endfunction()

variable_watch(ENABLE_FUZZTESTS _ocudu_fuzz_attach)

# Fail loudly if the attach point disappears (e.g. after bumping the OCUDU pin).
function(_ocudu_fuzz_check_attached)
    get_property(attached GLOBAL PROPERTY OCUDU_FUZZ_ATTACHED)
    if(NOT attached)
        message(FATAL_ERROR "OCUDU_Fuzz: harness tree was not attached; the OCUDU attach point "
                            "`if (ENABLE_FUZZTESTS)` changed. Update harness/common/cmake/ocudu_fuzz_hook.cmake.")
    endif()
endfunction()
cmake_language(DEFER CALL _ocudu_fuzz_check_attached)
