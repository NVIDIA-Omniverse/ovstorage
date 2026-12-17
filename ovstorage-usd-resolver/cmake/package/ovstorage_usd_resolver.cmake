# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20)
include_guard(GLOBAL)

# Include <package>/cmake/ovstorage_usd_resolver.cmake and link the app to
# ovstorage_usd_resolver::core. No host SDK is needed at configure time.
get_filename_component(_ovs_root "${CMAKE_CURRENT_LIST_DIR}" DIRECTORY)
add_library(ovstorage_usd_resolver::core SHARED IMPORTED GLOBAL)
set_target_properties(ovstorage_usd_resolver::core PROPERTIES
    INTERFACE_INCLUDE_DIRECTORIES "${_ovs_root}/include"
    IMPORTED_LOCATION "${_ovs_root}/lib/${CMAKE_SHARED_LIBRARY_PREFIX}ovstorage_usd_resolver_core${CMAKE_SHARED_LIBRARY_SUFFIX}")
if(WIN32)
    set_target_properties(ovstorage_usd_resolver::core PROPERTIES
        IMPORTED_IMPLIB "${_ovs_root}/lib/ovstorage_usd_resolver_core.lib")
endif()
unset(_ovs_root)

function(ovstorage_usd_resolver_stage target)
    cmake_parse_arguments(PARSE_ARGV 1 stage "" "DESTINATION" "")
    if(stage_UNPARSED_ARGUMENTS OR stage_KEYWORDS_MISSING_VALUES)
        message(FATAL_ERROR "Usage: ovstorage_usd_resolver_stage(<target> [DESTINATION <dir>])")
    endif()
    if(NOT DEFINED stage_DESTINATION)
        set(stage_DESTINATION "ovstorage-usd-resolver")
    endif()
    if(IS_ABSOLUTE "${stage_DESTINATION}" OR stage_DESTINATION MATCHES "^[/\\\\]|^[A-Za-z]:")
        message(FATAL_ERROR "DESTINATION must be a relative directory, got '${stage_DESTINATION}'")
    endif()

    get_filename_component(root "${CMAKE_CURRENT_FUNCTION_LIST_DIR}" DIRECTORY)
    set(manifest "${root}/build-info.json")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${manifest}")
    file(READ "${manifest}" info)
    string(JSON count LENGTH "${info}" runtime_files)
    set(files "build-info.json")
    set(index 0)
    while(index LESS count)
        string(JSON path GET "${info}" runtime_files ${index} path)
        if(path STREQUAL "" OR path MATCHES "^/|^[A-Za-z]:|\\\\|(^|/)\\.\\.(/|$)|;|\\$<")
            message(FATAL_ERROR "Invalid runtime_files path '${path}' in ${manifest}")
        endif()
        list(APPEND files "${path}")
        math(EXPR index "${index} + 1")
    endwhile()

    set(output "$<TARGET_FILE_DIR:${target}>/${stage_DESTINATION}")
    foreach(path IN LISTS files)
        get_filename_component(directory "${path}" DIRECTORY)
        set_property(TARGET ${target} APPEND PROPERTY LINK_DEPENDS "${root}/${path}")
        add_custom_command(TARGET ${target} POST_BUILD
            COMMAND "${CMAKE_COMMAND}" -E make_directory "${output}/${directory}"
            COMMAND "${CMAKE_COMMAND}" -E copy_if_different "${root}/${path}" "${output}/${path}"
            VERBATIM)
    endforeach()

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        set(rpath "$ORIGIN/${stage_DESTINATION}/lib")
        get_property(build_rpath TARGET ${target} PROPERTY BUILD_RPATH)
        list(PREPEND build_rpath "${rpath}")
        set_property(TARGET ${target} PROPERTY BUILD_RPATH "${build_rpath}")
        get_property(install_rpath TARGET ${target} PROPERTY INSTALL_RPATH)
        list(PREPEND install_rpath "${rpath}")
        set_property(TARGET ${target} PROPERTY INSTALL_RPATH "${install_rpath}")
    elseif(WIN32)
        set(hook "${CMAKE_CURRENT_FUNCTION_LIST_DIR}/ovstorage_usd_resolver_delay_load.c")
        if(NOT CMAKE_C_COMPILER_LOADED)
            set_source_files_properties("${hook}" PROPERTIES LANGUAGE CXX)
        endif()
        target_sources(${target} PRIVATE "${hook}")
        file(TO_CMAKE_PATH "${stage_DESTINATION}" stage_path)
        target_compile_definitions(${target} PRIVATE "OVS_USD_RESOLVER_STAGE_DIR=L\"${stage_path}\"")
        target_link_options(${target} PRIVATE "/DELAYLOAD:ovstorage_usd_resolver_core.dll")
        target_link_libraries(${target} PRIVATE delayimp)
    endif()
endfunction()
