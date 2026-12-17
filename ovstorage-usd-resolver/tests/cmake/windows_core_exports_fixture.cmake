# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

include("${CMAKE_CURRENT_LIST_DIR}/windows_core_exports_test.cmake")
set(inventory "${CMAKE_CURRENT_LIST_DIR}/../exports/ovstorage_usd_resolver_core_windows.txt")
file(STRINGS "${inventory}" names REGEX "^[^# \t].*")

set(table "  Section contains the following exports for core.dll\r\n\r\n    ordinal hint RVA      name\r\n\r\n")
set(ordinal 0)
foreach(name IN LISTS names)
    math(EXPR ordinal "${ordinal} + 1")
    string(APPEND table "      ${ordinal}  A   00001000 ${name}\r\n")
endforeach()
check_windows_core_exports("${table}\r\n  Summary\r\n" "${inventory}" error)
if(error)
    message(FATAL_ERROR "Valid export inventory rejected: ${error}")
endif()

# An unrelated C++ helper and a forwarded C export both escape a prefix-only check.
foreach(extra IN ITEMS "?helper@unrelated@@YAXXZ" "foreign_forwarder")
    math(EXPR ordinal "${ordinal} + 1")
    if(extra STREQUAL "foreign_forwarder")
        set(row "${ordinal} FF           ${extra} (forwarded to other.forwarder)")
    else()
        set(row "${ordinal} FF 00002000  ${extra} (void __cdecl unrelated::helper(void))")
    endif()
    check_windows_core_exports("${table}${row}\r\n  Summary\r\n" "${inventory}" error)
    string(FIND "${error}" "Unexpected: [${extra}]" position)
    if(position EQUAL -1)
        message(FATAL_ERROR "Expected to reject export ${extra}, got: [${error}]")
    endif()
endforeach()
