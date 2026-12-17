# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

if(OVS_DUMPBIN)
    set(command "${OVS_DUMPBIN}" /exports)
    # ordinal, hex hint, optional RVA (forwarded exports), exported name
    set(row "^[ \t]*[0-9]+[ \t]+[0-9A-Fa-f]+[ \t]+([0-9A-Fa-f]+[ \t]+)?")
else()
    set(command "${OVS_NM}" -D --defined-only)
    set(row "^[0-9A-Fa-f]+[ \t]+[A-Za-z][ \t]+")
endif()
execute_process(COMMAND ${command} "${OVS_LIBRARY}"
    OUTPUT_VARIABLE table COMMAND_ERROR_IS_FATAL ANY)

string(REPLACE "\r\n" "\n" table "${table}")
string(REPLACE "\n" ";" lines "${table}")
set(exports "")
foreach(line IN LISTS lines)
    if(line MATCHES "${row}ovstorage_")
        string(REGEX MATCH "ovstorage_[^ \t]*" name "${line}")
        list(APPEND exports "${name}")
    endif()
endforeach()

list(SORT exports)
if(NOT exports STREQUAL OVS_EXPECTED)
    message(FATAL_ERROR "${OVS_LIBRARY}: expected ovstorage_ exports [${OVS_EXPECTED}], found [${exports}]")
endif()
