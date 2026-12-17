# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Linux dynamic-export inventory check. Patterns are CMake regular expressions
# over demangled names; a leading '?' permits an export without requiring it.

execute_process(
    COMMAND "${OVS_NM}" -D -C --defined-only "${OVS_LIBRARY}"
    RESULT_VARIABLE _nm_result
    OUTPUT_VARIABLE _table
    ERROR_VARIABLE _nm_error
)
if(NOT "${_nm_result}" STREQUAL "0")
    message(FATAL_ERROR
        "nm failed for ${OVS_LIBRARY} (${_nm_result}):\n${_nm_error}\n"
        "Full dynamic symbol table:\n${_table}")
endif()

set(_exports "")
set(_unique "")
string(REPLACE "\r\n" "\n" _lines "${_table}")
# Preserve literal semicolons in demangled names when making a CMake list.
string(REPLACE ";" "\\;" _lines "${_lines}")
string(REPLACE "\n" ";" _lines "${_lines}")
foreach(_line IN LISTS _lines)
    if(_line MATCHES "^[0-9a-fA-F]+[ \t]+([A-Za-z])[ \t]+(.+)$")
        set(_type "${CMAKE_MATCH_1}")
        set(_symbol "${CMAKE_MATCH_2}")
        if(_type STREQUAL "u")
            string(APPEND _unique "  ${_symbol}\n")
        endif()
        if(_symbol MATCHES "^(_init|_fini|_edata|_end|__bss_start)$")
            continue()
        endif()
        string(REPLACE ";" "\\;" _symbol "${_symbol}")
        list(APPEND _exports "${_symbol}")
    elseif(NOT _line STREQUAL "")
        message(FATAL_ERROR
            "Unrecognized nm line: ${_line}\nFull dynamic symbol table:\n${_table}")
    endif()
endforeach()

file(STRINGS "${OVS_EXPECTED_EXPORTS}" _inventory)
set(_patterns "")
set(_missing "")
set(_required_count 0)
set(_optional_count 0)
foreach(_pattern IN LISTS _inventory)
    string(STRIP "${_pattern}" _pattern)
    if(_pattern STREQUAL "" OR _pattern MATCHES "^#")
        continue()
    endif()
    set(_optional FALSE)
    if(_pattern MATCHES "^\\?")
        set(_optional TRUE)
        string(SUBSTRING "${_pattern}" 1 -1 _pattern)
        math(EXPR _optional_count "${_optional_count} + 1")
    else()
        math(EXPR _required_count "${_required_count} + 1")
    endif()
    list(APPEND _patterns "${_pattern}")
    set(_matched FALSE)
    foreach(_symbol IN LISTS _exports)
        if(_symbol MATCHES "${_pattern}")
            set(_matched TRUE)
            break()
        endif()
    endforeach()
    if(NOT _optional AND NOT _matched)
        string(APPEND _missing "  ${_pattern}\n")
    endif()
endforeach()

set(_unexpected "")
foreach(_symbol IN LISTS _exports)
    set(_matched FALSE)
    foreach(_pattern IN LISTS _patterns)
        if(_symbol MATCHES "${_pattern}")
            set(_matched TRUE)
            break()
        endif()
    endforeach()
    if(NOT _matched)
        string(APPEND _unexpected "  ${_symbol}\n")
    endif()
endforeach()

if(NOT _unique STREQUAL "" OR NOT _unexpected STREQUAL "" OR NOT _missing STREQUAL "")
    message(FATAL_ERROR
        "Export inventory failed for ${OVS_LIBRARY}\n"
        "GNU unique symbols (type 'u'):\n${_unique}"
        "Unexpected exports:\n${_unexpected}"
        "Required patterns matching no export:\n${_missing}"
        "Full dynamic symbol table:\n${_table}")
endif()

list(LENGTH _exports _export_count)
message(STATUS
    "Export inventory passed for ${OVS_LIBRARY}: ${_export_count} exports, "
    "${_required_count} required patterns, ${_optional_count} optional patterns, "
    "0 GNU unique symbols")
