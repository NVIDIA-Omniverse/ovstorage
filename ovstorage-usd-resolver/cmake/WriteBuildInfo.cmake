# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20)
include("${CMAKE_CURRENT_LIST_DIR}/BuildInfo.cmake")

# Run with cmake -P or include after the runtime files have been installed.
function(_ovs_write_build_info)
    if("${OVS_BUILD_INFO_STATIC}" STREQUAL "" OR "${OVS_BUILD_INFO_ROOT}" STREQUAL ""
            OR NOT DEFINED OVS_BUILD_INFO_FILES)
        message(FATAL_ERROR "Set OVS_BUILD_INFO_STATIC, OVS_BUILD_INFO_ROOT and OVS_BUILD_INFO_FILES")
    endif()
    file(READ "${OVS_BUILD_INFO_STATIC}" info)
    set(files "[]")
    set(index 0)
    foreach(path IN LISTS OVS_BUILD_INFO_FILES)
        if(path MATCHES "^/|^[A-Za-z]:|\\\\|(^|/)\\.\\.(/|$)")
            message(FATAL_ERROR "Expected a relative POSIX path under OVS_BUILD_INFO_ROOT, got '${path}'")
        endif()
        set(file "${OVS_BUILD_INFO_ROOT}/${path}")
        if(NOT EXISTS "${file}" OR IS_DIRECTORY "${file}")
            message(FATAL_ERROR "Missing runtime file: ${file}")
        endif()
        file(SHA256 "${file}" sha256)
        set(entry "{}")
        _ovs_build_info_set_string(entry "${path}" path)
        string(JSON entry SET "${entry}" sha256 "\"${sha256}\"")
        string(JSON files SET "${files}" ${index} "${entry}")
        math(EXPR index "${index} + 1")
    endforeach()
    string(JSON info SET "${info}" runtime_files "${files}")
    file(WRITE "${OVS_BUILD_INFO_ROOT}/build-info.json" "${info}\n")
endfunction()

_ovs_write_build_info()
