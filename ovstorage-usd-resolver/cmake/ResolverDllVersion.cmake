# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

function(ovs_dll_version target description)
    set(version "${PROJECT_VERSION}")
    string(REPLACE "." "," numeric "${version}")
    set(internal "$<TARGET_FILE_BASE_NAME:${target}>")
    set(filename "$<TARGET_FILE_NAME:${target}>")
    set(resource "${CMAKE_CURRENT_BINARY_DIR}/${target}-version")
    configure_file("${CMAKE_CURRENT_FUNCTION_LIST_DIR}/DllVersion.rc.in" "${resource}.in" @ONLY)
    file(GENERATE OUTPUT "${resource}-$<CONFIG>.rc" INPUT "${resource}.in")
    target_sources(${target} PRIVATE "${resource}-$<CONFIG>.rc")
    if(OVS_USD_RESOLVER_BUILD_TESTS AND NOT CMAKE_CROSSCOMPILING)
        add_custom_command(TARGET ${target} POST_BUILD
            COMMAND powershell.exe -NoProfile -ExecutionPolicy Bypass
                -File "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/CheckDllVersion.ps1"
                "$<TARGET_FILE:${target}>" "${version}" "${description}"
            VERBATIM)
    endif()
endfunction()

ovs_dll_version(ovstorage_usd_resolver_core "runtime")
if(TARGET ovstorage_usd_resolver_openusd)
    ovs_dll_version(ovstorage_usd_resolver_openusd "OpenUSD plugin")
endif()
if(TARGET ovstorage_usd_resolver_python)
    ovs_dll_version(ovstorage_usd_resolver_python "Python bootstrap")
endif()
