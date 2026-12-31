# SPDX-License-Identifier: MIT
cmake_minimum_required(VERSION 3.20)

# ---------------------------------------------------------------------------
# The product name lives here, and ONLY here. Everything user-facing (the
# binary name, --help text, report headers) derives from this via version.h.
# Rename the tool in this single line.
# ---------------------------------------------------------------------------
set(DUMPSCORE_PROJECT_NAME "dumpscore" CACHE STRING "Product name (single source of truth)")

project(${DUMPSCORE_PROJECT_NAME} VERSION 0.1.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
endif()

option(DUMPSCORE_BUILD_TESTS "Build the dumpscore test suite" ON)

# ---------------------------------------------------------------------------
# Dependencies (FetchContent, pinned). First configure needs network; after
# that the build is fully offline. Nothing else is pulled in.
# ---------------------------------------------------------------------------
include(FetchContent)
set(FETCHCONTENT_QUIET OFF)

FetchContent_Declare(
    nlohmann_json
    GIT_REPOSITORY https://github.com/nlohmann/json.git
    GIT_TAG v3.11.3
    GIT_SHALLOW TRUE)
set(JSON_BuildTests OFF CACHE INTERNAL "")
set(JSON_Install OFF CACHE INTERNAL "")

FetchContent_Declare(
    zydis
    GIT_REPOSITORY https://github.com/zyantific/zydis.git
    GIT_TAG v4.1.1
    GIT_SHALLOW TRUE)
set(ZYDIS_BUILD_TOOLS OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_DOXYGEN OFF CACHE BOOL "" FORCE)
set(ZYDIS_BUILD_SHARED_LIB OFF CACHE BOOL "" FORCE)
set(ZYDIS_DEV_MODE OFF CACHE BOOL "" FORCE)
set(ZYAN_DEV_MODE OFF CACHE BOOL "" FORCE)

FetchContent_MakeAvailable(nlohmann_json zydis)

# ---------------------------------------------------------------------------
# Generated version header (single source of truth propagation).
# ---------------------------------------------------------------------------
set(DUMPSCORE_VERSION "${PROJECT_VERSION}")
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/include/dumpscore/version.h.in"
    "${CMAKE_CURRENT_BINARY_DIR}/generated/dumpscore/version.h"
    @ONLY)

# ---------------------------------------------------------------------------
# Warnings-as-errors, applied to OUR targets only (never to the dependencies).
# ---------------------------------------------------------------------------
add_library(dumpscore_warnings INTERFACE)
if(MSVC)
    target_compile_options(dumpscore_warnings INTERFACE /W4 /WX /permissive-)
    # std::getenv and other Standard C functions trip MSVC's C4996 "unsafe"
    # deprecation; they are correct and portable, so silence that one category
    # (this does not relax any real warning under /W4 /WX).
    target_compile_definitions(dumpscore_warnings INTERFACE _CRT_SECURE_NO_WARNINGS)
else()
    target_compile_options(dumpscore_warnings INTERFACE -Wall -Wextra -Werror)
endif()

# ---------------------------------------------------------------------------
# Core static library: all portable logic. No OS API, no Win32 symbol.
# ---------------------------------------------------------------------------
add_library(dumpscore_core STATIC
    src/core/result.cpp
    src/core/snapshot.cpp
    src/core/pe.cpp
    src/core/entropy.cpp
    src/core/disasm.cpp
    src/core/minidump.cpp
    src/core/registry.cpp
    src/core/report.cpp
    src/core/techniques/t1_header_residue.cpp
    src/core/techniques/t2_plaintext_code.cpp
    src/core/techniques/t3_iat_reconstructability.cpp
    src/core/techniques/t4_rebuild_feasibility.cpp
    src/core/techniques/t5_secret_residue.cpp
    src/core/techniques/t6_entry_timing.cpp)

target_include_directories(dumpscore_core
    PUBLIC
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
        "${CMAKE_CURRENT_BINARY_DIR}/generated")
target_link_libraries(dumpscore_core
    PUBLIC nlohmann_json::nlohmann_json
    PRIVATE Zydis dumpscore_warnings)

# ---------------------------------------------------------------------------
# CLI executable. Named from the single-source-of-truth variable.
# ---------------------------------------------------------------------------
add_executable(dumpscore_cli
    src/cli/main.cpp
    src/cli/cmd_analyze.cpp
    src/cli/cmd_acquire.cpp)
set_target_properties(dumpscore_cli PROPERTIES OUTPUT_NAME "${DUMPSCORE_PROJECT_NAME}")
target_include_directories(dumpscore_cli PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src/cli")
target_link_libraries(dumpscore_cli PRIVATE dumpscore_core dumpscore_warnings)

# Windows-only capture backend: compiled and linked ONLY on Windows, so the
# portable build references no Win32 symbol. This is a CMake-level exclusion,
# not merely a preprocessor guard.
if(WIN32)
    target_sources(dumpscore_cli PRIVATE src/platform/windows/acquire_win.cpp)
    target_link_libraries(dumpscore_cli PRIVATE dbghelp)
endif()

# ---------------------------------------------------------------------------
# Tests (hand-rolled harness; no test-framework dependency).
# ---------------------------------------------------------------------------
if(DUMPSCORE_BUILD_TESTS)
    enable_testing()

    add_library(dumpscore_fixtures STATIC tests/fixtures_lib.cpp)
    target_link_libraries(dumpscore_fixtures PUBLIC dumpscore_core PRIVATE dumpscore_warnings)
    target_include_directories(dumpscore_fixtures PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/tests")

    add_executable(dumpscore_make_fixtures tests/make_fixtures.cpp)
    target_link_libraries(dumpscore_make_fixtures PRIVATE dumpscore_fixtures dumpscore_warnings)

    add_executable(dumpscore_test_unit tests/test_unit.cpp)
    target_link_libraries(dumpscore_test_unit PRIVATE dumpscore_fixtures dumpscore_warnings)

    add_executable(dumpscore_test_e2e tests/test_e2e.cpp)
    target_link_libraries(dumpscore_test_e2e PRIVATE dumpscore_fixtures dumpscore_warnings)

    add_test(NAME unit COMMAND dumpscore_test_unit)
    add_test(NAME e2e COMMAND dumpscore_test_e2e)

    # CLI-level tests over generated fixtures (exercise exit-code gating).
    set(DS_FIX_DIR "${CMAKE_CURRENT_BINARY_DIR}/testfix")
    add_test(NAME gen_fixtures COMMAND dumpscore_make_fixtures "${DS_FIX_DIR}")
    set_tests_properties(gen_fixtures PROPERTIES FIXTURES_SETUP DSFIX)

    add_test(NAME cli_analyze_leaky
             COMMAND dumpscore_cli analyze "${DS_FIX_DIR}/leaky" --quiet)
    set_tests_properties(cli_analyze_leaky PROPERTIES
        FIXTURES_REQUIRED DSFIX
        PASS_REGULAR_EXPRESSION "[0-9]+\\.[0-9]+")

    # Over-threshold -> nonzero exit (gating fires).
    add_test(NAME cli_gate_over
             COMMAND dumpscore_cli analyze "${DS_FIX_DIR}/leaky" --max-exposure 1 --quiet)
    set_tests_properties(cli_gate_over PROPERTIES FIXTURES_REQUIRED DSFIX WILL_FAIL TRUE)

    # Under-threshold -> zero exit (gating passes).
    add_test(NAME cli_gate_under
             COMMAND dumpscore_cli analyze "${DS_FIX_DIR}/sealed" --max-exposure 99 --quiet)
    set_tests_properties(cli_gate_under PROPERTIES FIXTURES_REQUIRED DSFIX)
endif()
