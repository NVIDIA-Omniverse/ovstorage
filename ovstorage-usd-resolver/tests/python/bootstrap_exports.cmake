# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20)

if(NOT OVS_LIBRARY)
    message(FATAL_ERROR "OVS_LIBRARY is required")
endif()
if(NOT OVS_NM)
    unset(OVS_NM)
    unset(OVS_NM CACHE)
    find_program(OVS_NM NAMES nm llvm-nm REQUIRED)
endif()

execute_process(
    COMMAND "${OVS_NM}" -D --defined-only "${OVS_LIBRARY}"
    RESULT_VARIABLE result
    OUTPUT_VARIABLE output
    ERROR_VARIABLE error)
if(NOT result STREQUAL "0")
    message(FATAL_ERROR "nm failed for ${OVS_LIBRARY}: ${result}\n${error}")
endif()

string(REPLACE "\n" ";" lines "${output}")
set(symbols)
set(unexpected)
foreach(line IN LISTS lines)
    string(STRIP "${line}" line)
    if(line STREQUAL "")
        continue()
    endif()
    # GNU nm and llvm-nm default to: address, symbol type, symbol name.
    if(NOT line MATCHES "^[0-9a-fA-F]+[ \t]+[A-Za-z?][ \t]+([^ \t]+)$")
        message(FATAL_ERROR "Cannot parse nm output: ${line}")
    endif()
    set(symbol "${CMAKE_MATCH_1}")
    list(APPEND symbols "${symbol}")
    if(NOT symbol MATCHES "^ovs_python_")
        list(APPEND unexpected "${symbol}")
    endif()
endforeach()

if(unexpected)
    list(JOIN unexpected "\n  " unexpected_text)
    message(FATAL_ERROR "Unexpected bootstrap exports:\n  ${unexpected_text}")
endif()
foreach(required IN ITEMS
        ovs_python_abi_version
        ovs_python_quiesce_traces
        ovs_python_wait_released_trace
        ovs_python_storage_adopt
        ovs_python_storage_release_stack
        ovs_python_set_default_storage
        ovs_python_set_default_storage_unscoped
        ovs_python_set_local_form_routing
        ovs_python_set_default_search_path
        ovs_python_set_write_message
        ovs_python_clear_write_message
        ovs_python_set_gil_release)
    if(NOT required IN_LIST symbols)
        message(FATAL_ERROR "Missing required bootstrap export: ${required}")
    endif()
endforeach()
