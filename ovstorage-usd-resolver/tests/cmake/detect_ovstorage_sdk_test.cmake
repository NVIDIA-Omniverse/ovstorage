# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Regression test for cmake/DetectOvstorageSdk.cmake. Exercises detection
# against several fixture SDK trees built into ${OVS_DETECT_FIXTURE_ROOT} and
# asserts the facade and compiler floors via `cmake -P`. Nested configures
# with the parent compiler check member availability and required-SDK diagnostics.

include("${OVS_DETECT_MODULE_PATH}")

# A no-SDK build can use a compiler below the concrete bridge's floor. The
# top-level required-SDK configure must then reject the compiler before the API.
set(CMAKE_CXX_COMPILER_ID "${OVS_DETECT_CXX_COMPILER_ID}")
set(CMAKE_CXX_COMPILER_VERSION "${OVS_DETECT_CXX_COMPILER_VERSION}")
ovs_check_ovstorage_compiler_floor(_host_compiler_ok)

function(_ovs_detect_assert label expected actual)
    if(NOT "${expected}" STREQUAL "${actual}")
        message(FATAL_ERROR
            "detect regression [${label}]: expected '${expected}', got '${actual}'")
    endif()
endfunction()

function(_ovs_detect_case label sdk_root expected_detected expected_facade expected_layout expected_have_library expected_have_plugins)
    ovs_detect_ovstorage_sdk("${sdk_root}")

    _ovs_detect_assert("${label}: detected"
        "${expected_detected}" "${OVS_OVSTORAGE_DETECTED}")
    _ovs_detect_assert("${label}: facade"
        "${expected_facade}" "${OVS_OVSTORAGE_FACADE}")
    _ovs_detect_assert("${label}: layout"
        "${expected_layout}" "${OVS_OVSTORAGE_LAYOUT}")

    if(expected_have_library)
        if(NOT OVS_OVSTORAGE_LIBRARY)
            message(FATAL_ERROR
                "detect regression [${label}]: expected OVS_OVSTORAGE_LIBRARY to be populated, got empty")
        endif()
    else()
        _ovs_detect_assert("${label}: library populated"
            "" "${OVS_OVSTORAGE_LIBRARY}")
    endif()

    if(expected_have_plugins)
        if(NOT OVS_OVSTORAGE_PLUGIN_DIR)
            message(FATAL_ERROR
                "detect regression [${label}]: expected OVS_OVSTORAGE_PLUGIN_DIR to be populated, got empty")
        endif()
    else()
        _ovs_detect_assert("${label}: plugin dir populated"
            "" "${OVS_OVSTORAGE_PLUGIN_DIR}")
    endif()

    message(STATUS "detect regression [${label}] ok — facade=${expected_facade} layout=${expected_layout}")
endfunction()

# try_compile is unavailable in script mode. Queue API cases in batches of four
# so each configure has a bounded amount of work, reusing the compiler setup.
set(_api_floor_project "${OVS_DETECT_FIXTURE_ROOT}/api_floor_project")
set(_api_floor_case_count 0)
set(_api_floor_batches "")
file(MAKE_DIRECTORY "${_api_floor_project}")
file(WRITE "${_api_floor_project}/CMakeLists.txt"
    "cmake_minimum_required(VERSION 3.20)\nproject(ovstorage_api_floor_tests LANGUAGES CXX)\ninclude([=[${OVS_DETECT_MODULE_PATH}]=])\n")
file(APPEND "${_api_floor_project}/CMakeLists.txt" [=[
function(_ovs_api_floor_case label include_dir expected_ok expected_missing)
    ovs_check_ovstorage_api_floor("${include_dir}" _actual_ok _actual_missing)
    if(NOT "${expected_ok}" STREQUAL "${_actual_ok}" OR
       NOT "${expected_missing}" STREQUAL "${_actual_missing}")
        message(FATAL_ERROR
            "API floor regression [${label}]: expected '${expected_ok}: ${expected_missing}', got '${_actual_ok}: ${_actual_missing}'")
    endif()
    message(STATUS "API floor regression [${label}] ok")
endfunction()
include("${OVS_API_FLOOR_CASES}")
]=])
function(_ovs_api_floor_case label include_dir expected_ok expected_missing)
    math(EXPR _batch_index "${_api_floor_case_count} / 4")
    math(EXPR _batch_offset "${_api_floor_case_count} % 4")
    set(_batch_file "${_api_floor_project}/cases_${_batch_index}.cmake")
    if(_batch_offset EQUAL 0)
        file(WRITE "${_batch_file}" "")
        list(APPEND _api_floor_batches "${_batch_file}")
        set(_api_floor_batches "${_api_floor_batches}" PARENT_SCOPE)
    endif()
    file(APPEND "${_batch_file}"
        "_ovs_api_floor_case([=[${label}]=] [=[${include_dir}]=] ${expected_ok} [=[${expected_missing}]=])\n")
    math(EXPR _api_floor_case_count "${_api_floor_case_count} + 1")
    set(_api_floor_case_count "${_api_floor_case_count}" PARENT_SCOPE)
endfunction()

function(_ovs_compiler_floor_case compiler version expected_ok)
    set(CMAKE_CXX_COMPILER_ID "${compiler}")
    set(CMAKE_CXX_COMPILER_VERSION "${version}")
    ovs_check_ovstorage_compiler_floor(_actual_ok)
    _ovs_detect_assert("${compiler} ${version}: compiler floor" "${expected_ok}" "${_actual_ok}")
endfunction()

# Compiler floors use each vendor's version scheme, independent of the host.
_ovs_compiler_floor_case("GNU" "10.5" FALSE)
_ovs_compiler_floor_case("GNU" "11.0" TRUE)
_ovs_compiler_floor_case("GNU" "11.4.0" TRUE)
_ovs_compiler_floor_case("GNU" "12.3.0" TRUE)
_ovs_compiler_floor_case("GNU" "13.1.0" TRUE)
_ovs_compiler_floor_case("GNU" "13.3.0" TRUE)
_ovs_compiler_floor_case("Clang" "13.0.1" FALSE)
_ovs_compiler_floor_case("Clang" "14.0" FALSE)
_ovs_compiler_floor_case("Clang" "16.0.6" FALSE)
_ovs_compiler_floor_case("Clang" "17.0" TRUE)
_ovs_compiler_floor_case("Clang" "17.0.1" TRUE)
_ovs_compiler_floor_case("AppleClang" "13.1" FALSE)
_ovs_compiler_floor_case("AppleClang" "14.0" FALSE)
_ovs_compiler_floor_case("AppleClang" "15.0.0.15000309" FALSE)
_ovs_compiler_floor_case("AppleClang" "16.0.0.16000026" TRUE)
_ovs_compiler_floor_case("AppleClang" "17.0.0.17000013" TRUE)
_ovs_compiler_floor_case("MSVC" "19.28" FALSE)
_ovs_compiler_floor_case("MSVC" "19.29" FALSE)
_ovs_compiler_floor_case("MSVC" "19.37.32825" FALSE)
_ovs_compiler_floor_case("MSVC" "19.38" TRUE)
_ovs_compiler_floor_case("MSVC" "19.38.33145" TRUE)
_ovs_compiler_floor_case("MSVC" "19.39.33523" TRUE)
_ovs_compiler_floor_case("MSVC" "19.40" TRUE)
_ovs_compiler_floor_case("MSVC" "19.40.33811" TRUE)

# Case A: nothing (no OVS_OVSTORAGE_SDK_ROOT).
_ovs_detect_case("no_sdk_root" "" FALSE "" "" FALSE FALSE)

# Case B: legacy 0.1 layout — Library facade, prebuilt lib + plugins.
_ovs_detect_case("legacy_full"
    "${OVS_DETECT_FIXTURE_ROOT}/legacy_full"
    TRUE "legacy_library" "legacy" TRUE TRUE)

# Case C: release archive layout — Stack/Layer facade, c-source + prebuilt lib
# + plugins.
_ovs_detect_case("release_archive"
    "${OVS_DETECT_FIXTURE_ROOT}/release_archive"
    TRUE "stack_layer" "release_archive" TRUE TRUE)

# Case D: main source checkout — Stack/Layer facade, c-source only, no
# prebuilt lib, no plugins.
_ovs_detect_case("main_source"
    "${OVS_DETECT_FIXTURE_ROOT}/main_source"
    TRUE "stack_layer" "main_source" FALSE FALSE)

# Case E: main source checkout with a prebuilt dist/lib and dist/plugins on the
# side — verifies that both the include shape (main source) and the alternate
# library path shape are captured.
_ovs_detect_case("main_source_with_dist"
    "${OVS_DETECT_FIXTURE_ROOT}/main_source_with_dist"
    TRUE "stack_layer" "main_source" TRUE TRUE)

_ovs_detect_case("cxx20_only"
    "${OVS_DETECT_FIXTURE_ROOT}/cxx20_only"
    TRUE "cxx20_only" "release_archive" FALSE FALSE)
_ovs_detect_case("below_api_floor"
    "${OVS_DETECT_FIXTURE_ROOT}/below_api_floor"
    TRUE "stack_layer" "release_archive" FALSE FALSE)

# Current release archives and main-source fixtures carry the API used by the
# bridge. A separate old Stack/Layer fixture proves the actionable floor check.
_ovs_api_floor_case("release_archive_api_floor"
    "${OVS_DETECT_FIXTURE_ROOT}/release_archive/c-source/include"
    TRUE "")
_ovs_api_floor_case("below_api_floor"
    "${OVS_DETECT_FIXTURE_ROOT}/below_api_floor/c-source/include"
    FALSE "StackRef::root_info_for(), Status::code_name, LocalDelegate::info() const, OVSTORAGE_HAS_VERB_FIRST_NAMES, StackConfig loader/build API, StackRef::check_access(), InfoView::effective_permissions(), WriteOptions::checkpoint_message, StatOptions::fields")
_ovs_api_floor_case("main_source_api_floor"
    "${OVS_DETECT_FIXTURE_ROOT}/main_source/ovstorage-c-source/include"
    TRUE "")
_ovs_api_floor_case("main_source_with_dist_api_floor"
    "${OVS_DETECT_FIXTURE_ROOT}/main_source_with_dist/ovstorage-c-source/include"
    TRUE "")
_ovs_api_floor_case("cxx20_only_api_floor"
    "${OVS_DETECT_FIXTURE_ROOT}/cxx20_only/c-source/include"
    FALSE "ovstorage_cxx17.hpp")

# Case F: directory with no headers.
_ovs_detect_case("empty_header_dir"
    "${OVS_DETECT_FIXTURE_ROOT}/empty_header_dir"
    FALSE "" "" FALSE FALSE)

# Prefer the C++17 wrapper when both exist; reject an incomplete wrapper even
# when its C++20 sibling is recognizable. Each required name matters, including
# Stack itself (StackConfig and StackRef must not satisfy that check).
set(_dual_root "${OVS_DETECT_FIXTURE_ROOT}/dual_headers")
file(MAKE_DIRECTORY "${_dual_root}/include")
file(READ "${OVS_DETECT_FIXTURE_ROOT}/release_archive/c-source/include/ovstorage_cxx17.hpp"
    _cxx17_header)
file(WRITE "${_dual_root}/include/ovstorage.hpp" "class Library {}; class Stack {};\n")
file(WRITE "${_dual_root}/include/ovstorage_cxx17.hpp" "${_cxx17_header}")
_ovs_detect_case("dual_headers" "${_dual_root}" TRUE "stack_layer" "legacy" FALSE FALSE)
foreach(_required_name "class Registry" "class StackConfig" "class StackRef" "class Stack " "namespace ovstorage_cxx17")
    string(REPLACE "${_required_name}" "removed" _incomplete_header "${_cxx17_header}")
    file(WRITE "${_dual_root}/include/ovstorage_cxx17.hpp" "${_incomplete_header}")
    _ovs_detect_case("missing ${_required_name}" "${_dual_root}" TRUE "unknown" "legacy" FALSE FALSE)
endforeach()
file(WRITE "${_dual_root}/include/ovstorage_cxx17.hpp" "${_cxx17_header}")

# An old C name in a comment cannot substitute for the public Stack::build call.
set(_no_build_include "${OVS_DETECT_FIXTURE_ROOT}/no_stack_build/include")
string(REPLACE "build(" "removed(" _no_build_header "${_cxx17_header}")
file(WRITE "${_no_build_include}/ovstorage_cxx17.hpp"
    "${_no_build_header}\n// ovstorage_stack_build_from_config\n")
_ovs_api_floor_case("missing Stack::build" "${_no_build_include}" FALSE "StackConfig loader/build API")

# Headers without the verb-first C names fail the floor on that alone; a
# comment naming the macro does not define it.
set(_no_verb_first_include "${OVS_DETECT_FIXTURE_ROOT}/no_verb_first_names/include")
file(MAKE_DIRECTORY "${_no_verb_first_include}")
string(REPLACE "#define OVSTORAGE_HAS_VERB_FIRST_NAMES 1" "// OVSTORAGE_HAS_VERB_FIRST_NAMES"
    _no_verb_first_header "${_cxx17_header}")
file(WRITE "${_no_verb_first_include}/ovstorage_cxx17.hpp" "${_no_verb_first_header}")
_ovs_api_floor_case("no_verb_first_names" "${_no_verb_first_include}" FALSE "OVSTORAGE_HAS_VERB_FIRST_NAMES")

# Require both write-access wrapper members independently. The floor reads only
# the C++17 wrapper, so these fixtures need no C header.
foreach(_required_member check_access effective_permissions)
    if(_required_member STREQUAL "check_access")
        set(_access_missing "StackRef::check_access()")
    else()
        set(_access_missing "InfoView::effective_permissions()")
    endif()
    set(_access_include "${OVS_DETECT_FIXTURE_ROOT}/missing_${_required_member}/include")
    file(MAKE_DIRECTORY "${_access_include}")
    string(REPLACE "${_required_member}" "removed" _incomplete_header "${_cxx17_header}")
    file(WRITE "${_access_include}/ovstorage_cxx17.hpp" "${_incomplete_header}")
    _ovs_api_floor_case("missing ${_required_member}" "${_access_include}" FALSE "${_access_missing}")
    foreach(_decoy comment unrelated_class)
        set(_decoy_include "${OVS_DETECT_FIXTURE_ROOT}/${_required_member}_${_decoy}/include")
        file(MAKE_DIRECTORY "${_decoy_include}")
        if(_decoy STREQUAL "comment")
            set(_decoy_header "// ${_access_missing}\n/* void ${_required_member}(); */\n")
        else()
            set(_decoy_header "namespace ovstorage_cxx17 { class Unrelated { public: void ${_required_member}(); }; }\n")
        endif()
        file(WRITE "${_decoy_include}/ovstorage_cxx17.hpp" "${_incomplete_header}\n${_decoy_header}")
        _ovs_api_floor_case("${_required_member} only in ${_decoy}" "${_decoy_include}" FALSE "${_access_missing}")
    endforeach()
endforeach()

# The bridge consumes the blocking result and its decision, not just the call.
# Break each operation independently while retaining check_access itself.
foreach(_case
        "result_void|Result<AccessDecision> check_access|void check_access"
        "result_bool|explicit operator bool|explicit operator int"
        "result_status|status() const|missing_status() const"
        "result_status_type|const Status& status()|int status()"
        "result_value|value()|missing_value()"
        "decision_allowed|allowed() const|missing_allowed() const"
        "decision_denied_ops|denied_ops() const|missing_denied_ops() const"
        "decision_denied_write|ovstorage_access_ops_t denied_ops()|int denied_ops()"
        "decision_reason|reason() const|missing_reason() const"
        "decision_reason_optional|std::optional<std::string> reason()|std::string reason()")
    string(REPLACE "|" ";" _parts "${_case}")
    list(GET _parts 0 _case_name)
    list(GET _parts 1 _required_signature)
    list(GET _parts 2 _replacement)
    set(_contract_include "${OVS_DETECT_FIXTURE_ROOT}/${_case_name}/include")
    file(MAKE_DIRECTORY "${_contract_include}")
    string(REPLACE "${_required_signature}" "${_replacement}" _incomplete_header "${_cxx17_header}")
    file(WRITE "${_contract_include}/ovstorage_cxx17.hpp" "${_incomplete_header}")
    _ovs_api_floor_case("invalid ${_case_name}" "${_contract_include}" FALSE "StackRef::check_access() result/decision contract")
endforeach()

# Isolate the checkpoint-message floor from all other requirements, including
# the compiled access checks, before executing the queued API-floor cases.
set(_no_message_root "${OVS_DETECT_FIXTURE_ROOT}/no_checkpoint_message")
file(MAKE_DIRECTORY "${_no_message_root}/include")
string(REPLACE "std::optional<std::string> checkpoint_message;" ""
    _no_message_header "${_cxx17_header}")
file(WRITE "${_no_message_root}/include/ovstorage_cxx17.hpp" "${_no_message_header}")
_ovs_api_floor_case("no_checkpoint_message"
    "${_no_message_root}/include" FALSE "WriteOptions::checkpoint_message")

set(_no_fields_root "${OVS_DETECT_FIXTURE_ROOT}/no_stat_fields")
file(MAKE_DIRECTORY "${_no_fields_root}/include")
string(REPLACE "InfoFields fields = InfoFields::none;" ""
    _no_fields_header "${_cxx17_header}")
file(WRITE "${_no_fields_root}/include/ovstorage_cxx17.hpp" "${_no_fields_header}")
_ovs_api_floor_case("no_stat_fields"
    "${_no_fields_root}/include" FALSE "StatOptions::fields")

foreach(_api_floor_batch IN LISTS _api_floor_batches)
    execute_process(
        COMMAND "${CMAKE_COMMAND}"
            -S "${_api_floor_project}"
            -B "${_api_floor_project}/build"
            -G "${OVS_DETECT_GENERATOR}"
            "-DCMAKE_CXX_COMPILER=${OVS_DETECT_CXX_COMPILER}"
            "-DOVS_API_FLOOR_CASES=${_api_floor_batch}"
        RESULT_VARIABLE _api_floor_result
        OUTPUT_VARIABLE _api_floor_stdout
        ERROR_VARIABLE _api_floor_stderr
        TIMEOUT 60)
    if(NOT "${_api_floor_result}" STREQUAL "0")
        file(READ "${_api_floor_batch}" _api_floor_cases)
        message(FATAL_ERROR
            "API floor batch '${_api_floor_batch}' failed (${_api_floor_result}):\n${_api_floor_cases}\n${_api_floor_stdout}\n${_api_floor_stderr}")
    endif()
endforeach()

# A source SDK can supply Stack::build without the old C entry point.
# Require the bridge with tests enabled so a skipped bridge cannot pass.
if(_host_compiler_ok)
    set(_renamed_root "${OVS_DETECT_FIXTURE_ROOT}/verb_first")
    file(WRITE "${_renamed_root}/ovstorage-c-source/include/ovstorage_cxx17.hpp" "${_cxx17_header}")
    # Detection needs a source tree, not a mock C ABI. The real build compiles
    # the actual consumers with OVSTORAGE_NO_ORIGINAL_NAMES against a real SDK.
    file(WRITE "${_renamed_root}/ovstorage-c-source/src/stack.c" "")
    execute_process(
        COMMAND "${CMAKE_COMMAND}"
            -S "${OVS_DETECT_SOURCE_DIR}"
            -B "${OVS_DETECT_FIXTURE_ROOT}/verb_first_build"
            -G "${OVS_DETECT_GENERATOR}"
            "-DCMAKE_CXX_COMPILER=${OVS_DETECT_CXX_COMPILER}"
            -DOVS_USD_RESOLVER_BUILD_TESTS=ON
            -DOVS_USD_RESOLVER_BUILD_OPENUSD_PLUGIN=OFF
            -DOVS_OVSTORAGE_REQUIRED=ON
            "-DOVS_OVSTORAGE_SDK_ROOT=${_renamed_root}"
        RESULT_VARIABLE _configure_result
        OUTPUT_VARIABLE _configure_stdout
        ERROR_VARIABLE _configure_stderr
        TIMEOUT 60)
    if(NOT "${_configure_result}" STREQUAL "0")
        message(FATAL_ERROR "Verb-first SDK rejected with tests enabled:\n${_configure_stdout}\n${_configure_stderr}")
    endif()
endif()

# Exercise the real top-level failure branch, rather than just asserting its
# facade classification. A nonzero exit alone could hide an unrelated failure.
execute_process(
    COMMAND "${CMAKE_COMMAND}"
        -S "${OVS_DETECT_SOURCE_DIR}"
        -B "${OVS_DETECT_FIXTURE_ROOT}/cxx20_required_build"
        -G "${OVS_DETECT_GENERATOR}"
        "-DCMAKE_CXX_COMPILER=${OVS_DETECT_CXX_COMPILER}"
        -DOVS_USD_RESOLVER_BUILD_TESTS=OFF
        -DOVS_USD_RESOLVER_BUILD_OPENUSD_PLUGIN=OFF
        -DOVS_OVSTORAGE_REQUIRED=ON
        "-DOVS_OVSTORAGE_SDK_ROOT=${OVS_DETECT_FIXTURE_ROOT}/cxx20_only"
    RESULT_VARIABLE _configure_result
    OUTPUT_VARIABLE _configure_stdout
    ERROR_VARIABLE _configure_stderr
    TIMEOUT 60)
if("${_configure_result}" STREQUAL "0")
    message(FATAL_ERROR "C++20-only SDK unexpectedly passed required-SDK configuration")
endif()
string(REGEX REPLACE "[ \t\r\n]+" " " _configure_output "${_configure_stdout}\n${_configure_stderr}")
foreach(_diagnostic "ovstorage.hpp found at" "no ovstorage_cxx17.hpp beside it"
        "header-only C++17 wrapper" "minimum library version 0.4.0"
        "Point OVS_OVSTORAGE_SDK_ROOT at a source or release SDK containing ovstorage_cxx17.hpp"
        "providers matching its plugin ABI"
        "repository tag v0.4.0 contains library 0.3.0 and lacks this header"
        "docs/compatibility-matrix.md")
    string(FIND "${_configure_output}" "${_diagnostic}" _diagnostic_pos)
    if(_diagnostic_pos EQUAL -1)
        message(FATAL_ERROR "Missing required-SDK diagnostic '${_diagnostic}':\n${_configure_output}")
    endif()
endforeach()

foreach(_case
        "no_stack_build|StackConfig loader/build API"
        "missing_check_access|StackRef::check_access()"
        "missing_effective_permissions|InfoView::effective_permissions()"
        "result_bool|StackRef::check_access() result/decision contract"
        "decision_reason_optional|StackRef::check_access() result/decision contract"
        "no_checkpoint_message|WriteOptions::checkpoint_message"
        "no_stat_fields|StatOptions::fields")
    string(REPLACE "|" ";" _parts "${_case}")
    list(GET _parts 0 _case_name)
    list(GET _parts 1 _access_missing)
    execute_process(
        COMMAND "${CMAKE_COMMAND}"
            -S "${OVS_DETECT_SOURCE_DIR}"
            -B "${OVS_DETECT_FIXTURE_ROOT}/${_case_name}_required_build"
            -G "${OVS_DETECT_GENERATOR}"
            "-DCMAKE_CXX_COMPILER=${OVS_DETECT_CXX_COMPILER}"
            -DOVS_USD_RESOLVER_BUILD_TESTS=OFF
            -DOVS_USD_RESOLVER_BUILD_OPENUSD_PLUGIN=OFF
            -DOVS_OVSTORAGE_REQUIRED=ON
            "-DOVS_OVSTORAGE_SDK_ROOT=${OVS_DETECT_FIXTURE_ROOT}/${_case_name}"
        RESULT_VARIABLE _configure_result
        OUTPUT_VARIABLE _configure_stdout
        ERROR_VARIABLE _configure_stderr
        TIMEOUT 60)
    if("${_configure_result}" STREQUAL "0")
        message(FATAL_ERROR "SDK without ${_access_missing} unexpectedly passed required-SDK configuration")
    endif()
    string(REGEX REPLACE "[ \t\r\n]+" " " _configure_output "${_configure_stdout}\n${_configure_stderr}")
    if(_host_compiler_ok)
        set(_expected_diagnostics
            "the resolver's required API floor. Missing: ${_access_missing}"
            "per-address write-access checks")
    else()
        # All API contracts were still compiled and checked in the batches
        # above. Here assert the earlier production gate on this host compiler.
        set(_expected_diagnostics
            "${OVS_DETECT_CXX_COMPILER_ID} ${OVS_DETECT_CXX_COMPILER_VERSION} is below the required floor."
            "The ovstorage C++17 bridge requires GCC 11+, Clang 17+, Apple Clang 16+, or MSVC 19.38+.")
    endif()
    foreach(_diagnostic IN LISTS _expected_diagnostics)
        string(FIND "${_configure_output}" "${_diagnostic}" _diagnostic_pos)
        if(_diagnostic_pos EQUAL -1)
            message(FATAL_ERROR "Missing required-SDK diagnostic '${_diagnostic}':\n${_configure_output}")
        endif()
    endforeach()
endforeach()

# Wheel builds read the SDK's declared version and require it inside the
# wheel's one-minor ovstorage requirement. A wheel built from the 0.4.0 SDK used
# to install next to ovstorage 0.5.0 and then reject its providers' plugin ABI.
set(_wheel_root "${OVS_DETECT_FIXTURE_ROOT}/wheel_requirement")
file(WRITE "${_wheel_root}/archive/VERSION" "0.5.0\n")
file(WRITE "${_wheel_root}/source/ovstorage-core/ovstorage-python/pyproject.toml"
    "[build-system]\nrequires = [\"maturin>=1.5\"]\n\n[project]\nname = \"ovstorage\"\nversion = \"0.4.0\"\n")
ovs_ovstorage_sdk_version("${_wheel_root}/archive" "release_archive" _wheel_sdk_version)
_ovs_detect_assert("wheel: release archive version" "0.5.0" "${_wheel_sdk_version}")
ovs_ovstorage_sdk_version("${_wheel_root}/source" "main_source" _wheel_sdk_version)
_ovs_detect_assert("wheel: main source version" "0.4.0" "${_wheel_sdk_version}")
# A Packman ovstorage-sdk archive declares its version only in PACKAGE-INFO.yaml.
file(WRITE "${_wheel_root}/packman/PACKAGE-INFO.yaml"
    "Package: \"ovstorage-sdk\"\nVersion: \"0.5.0-rc.1-linux-x86_64-release\"\nPlatform: \"linux-x86_64\"\n")
ovs_ovstorage_sdk_version("${_wheel_root}/packman" "release_archive" _wheel_sdk_version)
_ovs_detect_assert("wheel: Packman archive version" "0.5.0" "${_wheel_sdk_version}")
ovs_ovstorage_sdk_version("${_wheel_root}/packman" "release_archive" _wheel_sdk_version _wheel_sdk_file)
_ovs_detect_assert("wheel: Packman archive version file" "${_wheel_root}/packman/PACKAGE-INFO.yaml" "${_wheel_sdk_file}")
# VERSION, when present, is what the archive declares.
file(WRITE "${_wheel_root}/archive/PACKAGE-INFO.yaml" "Version: \"0.4.0-linux-x86_64-release\"\n")
ovs_ovstorage_sdk_version("${_wheel_root}/archive" "release_archive" _wheel_sdk_version)
_ovs_detect_assert("wheel: VERSION wins over PACKAGE-INFO.yaml" "0.5.0" "${_wheel_sdk_version}")
ovs_ovstorage_sdk_version("${_wheel_root}/archive" "legacy" _wheel_sdk_version)
_ovs_detect_assert("wheel: legacy layout declares no version" "" "${_wheel_sdk_version}")

function(_ovs_wheel_case label pyproject sdk_version expected_api expected_error)
    ovs_check_wheel_ovstorage_requirement("${pyproject}" "${sdk_version}" _api _error)
    _ovs_detect_assert("wheel ${label}: api" "${expected_api}" "${_api}")
    if(expected_error STREQUAL "")
        _ovs_detect_assert("wheel ${label}: error" "" "${_error}")
    else()
        string(FIND "${_error}" "${expected_error}" _error_pos)
        if(_error_pos EQUAL -1)
            message(FATAL_ERROR "detect regression [wheel ${label}]: expected '${expected_error}', got '${_error}'")
        endif()
    endif()
endfunction()
file(WRITE "${_wheel_root}/pyproject.toml" "[project]\ndependencies = [\"ovstorage>=0.5.0,<0.6.0\"]\n")
_ovs_wheel_case("in range" "${_wheel_root}/pyproject.toml" "0.5.0" "0.5.x" "")
_ovs_wheel_case("later patch" "${_wheel_root}/pyproject.toml" "0.5.7" "0.5.x" "")
_ovs_wheel_case("previous minor" "${_wheel_root}/pyproject.toml" "0.4.0" ""
    "the ovstorage SDK is version 0.4.0, outside the wheel's requirement ovstorage>=0.5.0,<0.6.0")
_ovs_wheel_case("next minor" "${_wheel_root}/pyproject.toml" "0.6.0" "" "outside the wheel's requirement")
_ovs_wheel_case("undeclared SDK version" "${_wheel_root}/pyproject.toml" "" "" "declares no X.Y.Z version")
file(WRITE "${_wheel_root}/two-minors.toml" "[project]\ndependencies = [\"ovstorage>=0.5.0,<0.7.0\"]\n")
_ovs_wheel_case("two minor lines" "${_wheel_root}/two-minors.toml" "0.5.0" "" "more than one ovstorage minor line")
file(WRITE "${_wheel_root}/unbounded.toml" "[project]\ndependencies = [\"ovstorage>=0.5.0\"]\n")
_ovs_wheel_case("no upper bound" "${_wheel_root}/unbounded.toml" "0.5.0" "" "must declare dependencies")
# The requirement is the uncommented assignment's one ovstorage entry: a stale
# commented line is ignored, and the array may span lines and list other
# packages.
file(WRITE "${_wheel_root}/commented.toml"
    "[project]\n# dependencies = [\"ovstorage>=0.3.0,<0.4.0\"]\ndependencies = [\"ovstorage>=0.5.0,<0.6.0\"]\n")
_ovs_wheel_case("commented stale line" "${_wheel_root}/commented.toml" "0.5.0" "0.5.x" "")
_ovs_wheel_case("commented stale line, old SDK" "${_wheel_root}/commented.toml" "0.3.0" "" "outside the wheel's requirement")
file(WRITE "${_wheel_root}/multiline.toml"
    "[project]\ndependencies = [\n    \"numpy>=1.20\",  # unrelated\n    'ovstorage >= 0.5.0, < 0.6.0',\n    \"ovstorage-extra; python_version >= '3.10'\",\n]\n")
_ovs_wheel_case("multiline with other packages" "${_wheel_root}/multiline.toml" "0.5.0" "0.5.x" "")
# A `]` inside a string or a comment does not end the array.
file(WRITE "${_wheel_root}/extras.toml"
    "[project]\ndependencies = [\n    \"requests[socks]\",  # see [docs]\n    \"ovstorage>=0.5.0,<0.6.0\",\n]\n")
_ovs_wheel_case("extras before ovstorage" "${_wheel_root}/extras.toml" "0.5.0" "0.5.x" "")
file(WRITE "${_wheel_root}/escaped-quote.toml" "[project]\ndependencies = [\"a\\\"]b\", \"ovstorage>=0.5.0,<0.6.0\"]  # ]\n")
_ovs_wheel_case("escaped quote before ovstorage" "${_wheel_root}/escaped-quote.toml" "0.5.0" "0.5.x" "")
file(WRITE "${_wheel_root}/unclosed.toml" "[project]\ndependencies = [\"ovstorage>=0.5.0,<0.6.0\"\n")
_ovs_wheel_case("unclosed array" "${_wheel_root}/unclosed.toml" "0.5.0" "" "must declare dependencies")
file(WRITE "${_wheel_root}/two-entries.toml"
    "[project]\ndependencies = [\"ovstorage>=0.5.0,<0.6.0\", \"ovstorage>=0.4.0,<0.5.0\"]\n")
_ovs_wheel_case("two ovstorage entries" "${_wheel_root}/two-entries.toml" "0.5.0" "" "exactly one ovstorage dependency")
file(WRITE "${_wheel_root}/marker.toml" "[project]\ndependencies = [\"ovstorage>=0.5.0,<0.6.0; sys_platform == 'linux'\"]\n")
_ovs_wheel_case("environment marker" "${_wheel_root}/marker.toml" "0.5.0" "" "must declare dependencies")
file(WRITE "${_wheel_root}/two-assignments.toml"
    "[project]\ndependencies = [\"ovstorage>=0.5.0,<0.6.0\"]\n[tool.other]\ndependencies = [\"ovstorage>=0.3.0,<0.4.0\"]\n")
# Only [project].dependencies counts: another table's list is not the wheel's.
_ovs_wheel_case("other table's dependencies" "${_wheel_root}/two-assignments.toml" "0.5.0" "0.5.x" "")
file(WRITE "${_wheel_root}/other-table-first.toml"
    "[tool.other]\ndependencies = [\"ovstorage>=0.3.0,<0.4.0\"]\n\n[project]  # the package\nname = \"x\"\ndependencies = [\"ovstorage>=0.5.0,<0.6.0\"]\n[project.urls]\nhome = \"https://example.invalid\"\n")
_ovs_wheel_case("other table first" "${_wheel_root}/other-table-first.toml" "0.5.0" "0.5.x" "")
file(WRITE "${_wheel_root}/no-project.toml" "[tool.other]\ndependencies = [\"ovstorage>=0.5.0,<0.6.0\"]\n")
_ovs_wheel_case("no project table" "${_wheel_root}/no-project.toml" "0.5.0" "" "must declare dependencies")
file(WRITE "${_wheel_root}/repeated.toml"
    "[project]\ndependencies = [\"ovstorage>=0.5.0,<0.6.0\"]\ndependencies = [\"ovstorage>=0.3.0,<0.4.0\"]\n")
_ovs_wheel_case("two project assignments" "${_wheel_root}/repeated.toml" "0.5.0" "" "assigns dependencies more than once")
# The repository's own requirement parses and accepts its lower bound.
file(READ "${OVS_DETECT_SOURCE_DIR}/pyproject.toml" _wheel_project)
if(NOT _wheel_project MATCHES "\"ovstorage>=(([0-9]+\\.[0-9]+)\\.[0-9]+),")
    message(FATAL_ERROR "detect regression [wheel repository]: no ovstorage lower bound in pyproject.toml")
endif()
set(_wheel_api "${CMAKE_MATCH_2}.x")
_ovs_wheel_case("repository pyproject" "${OVS_DETECT_SOURCE_DIR}/pyproject.toml" "${CMAKE_MATCH_1}" "${_wheel_api}" "")

message(STATUS "detect regression suite passed")
