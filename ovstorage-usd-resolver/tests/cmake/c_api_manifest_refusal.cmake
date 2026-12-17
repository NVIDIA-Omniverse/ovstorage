# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20)
list(GET CASE_ARGS 0 stage)
list(GET CASE_ARGS 1 shim)
list(GET CASE_ARGS 4 scratch)
list(GET CASE_ARGS 5 scenario)

set(copy "${scratch}/runtime")
file(COPY "${stage}/" DESTINATION "${copy}")
file(READ "${stage}/build-info.json" info)
set(key openusd build_id)
if(scenario STREQUAL "library-name")
    set(key openusd library_name)
elseif(scenario STREQUAL "split-ar-build-mismatch")
    set(key openusd ar build_id)
    string(JSON layout GET "${info}" openusd layout)
    if(layout STREQUAL "monolithic")
        # The host shim is loaded alongside the correct usd library. Use it as
        # the separate Ar image on builders that only have the monolithic SDK.
        include("${CMAKE_CURRENT_LIST_DIR}/../../cmake/BuildIdentity.cmake")
        ovs_build_identity("${shim}" shim_id)
        get_filename_component(shim_name "${shim}" NAME)
        string(JSON info SET "${info}" openusd layout [["split"]])
        string(JSON info SET "${info}" openusd ar "{}")
        string(JSON info SET "${info}" openusd ar library_name "\"${shim_name}\"")
        string(JSON info SET "${info}" openusd ar build_id "\"${shim_id}\"")
    endif()
endif()

string(JSON actual GET "${info}" ${key})
if(actual MATCHES "0$")
    set(last 1)
else()
    set(last 0)
endif()
string(REGEX REPLACE ".$" "${last}" replacement "${actual}")
string(JSON info SET "${info}" ${key} "\"${replacement}\"")
file(WRITE "${copy}/build-info.json" "${info}\n")

list(REMOVE_AT CASE_ARGS 0)
execute_process(COMMAND "${SMOKE}" "${copy}" ${CASE_ARGS} "${actual}" "${replacement}"
    COMMAND_ERROR_IS_FATAL ANY)
