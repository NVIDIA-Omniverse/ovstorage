# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

set(_bin "${CMAKE_CURRENT_BINARY_DIR}/removed_uri_schemes_option")
file(REMOVE_RECURSE "${_bin}")
# Keep the parent build path (which may itself contain "az") out of plugInfo.
execute_process(
    COMMAND "${CMAKE_COMMAND}"
        -S "${OVS_SOURCE_DIR}"
        -B "${_bin}"
        -G "${OVS_GENERATOR}"
        "-DCMAKE_CXX_COMPILER=${OVS_CXX_COMPILER}"
        -DOVS_USD_RESOLVER_LIBRARY_PATH=resolver
        -DOVS_USD_RESOLVER_BUILD_TESTS=OFF
        -DOVS_USD_RESOLVER_URI_SCHEMES=az
    RESULT_VARIABLE _result
    OUTPUT_VARIABLE _stdout
    ERROR_VARIABLE _stderr)
if(NOT "${_result}" STREQUAL "0")
    message(FATAL_ERROR "Configuration with the removed option failed (${_result}):\n${_stdout}\n${_stderr}")
endif()
if(NOT _stderr MATCHES "OVS_USD_RESOLVER_URI_SCHEMES" OR NOT _stderr MATCHES "issues/467([^0-9]|$)")
    message(FATAL_ERROR "Expected a warning naming the removed option and issue 467:\n${_stderr}")
endif()

file(READ "${_bin}/resources/plugInfo.json" _plug_info)
if(_plug_info MATCHES "uriSchemes|az")
    message(FATAL_ERROR "The removed option affected plugInfo.json:\n${_plug_info}")
endif()

file(READ "${_bin}/generated/ovstorage_usd_resolver/build_config.hpp" _config)
if(NOT _config MATCHES "\"s3\"" OR _config MATCHES "\"az\"")
    message(FATAL_ERROR "Expected the default s3 scheme and no az scheme in build_config.hpp:\n${_config}")
endif()

file(STRINGS "${_bin}/CMakeCache.txt" _entries REGEX "^OVS_USD_RESOLVER_URI_SCHEMES:")
if(_entries)
    message(FATAL_ERROR "The removed option persisted in CMakeCache.txt: ${_entries}")
endif()
