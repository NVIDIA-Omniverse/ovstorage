# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
cmake_minimum_required(VERSION 3.22)
project(InstalledResolverConsumer LANGUAGES C CXX)
# A host that opts out of ovstorage's original C names must still build
# against the installed resolver headers.
add_compile_definitions(OVSTORAGE_NO_ORIGINAL_NAMES)
# Negative control for a host that has already selected a different USD.
if(TEST_EXISTING_USD_LIBRARY)
    add_library(usd_m SHARED IMPORTED)
    set_target_properties(usd_m PROPERTIES IMPORTED_LOCATION "${TEST_EXISTING_USD_LIBRARY}")
endif()
find_package(OvStorageUsdResolver 0.2.0 EXACT REQUIRED CONFIG)

set(OVS_OVSTORAGE_C_SOURCE_DIR "" CACHE PATH "Directory containing ovstorage C sources")
set(OVS_OVSTORAGE_INCLUDE_DIR "" CACHE PATH "Directory containing the matching ovstorage headers")
if(NOT IS_DIRECTORY "${OVS_OVSTORAGE_C_SOURCE_DIR}" OR NOT EXISTS "${OVS_OVSTORAGE_INCLUDE_DIR}/ovstorage.h")
    message(FATAL_ERROR "Set OVS_OVSTORAGE_C_SOURCE_DIR and OVS_OVSTORAGE_INCLUDE_DIR to matching ovstorage sources and headers")
endif()
file(GLOB ovstorage_sources CONFIGURE_DEPENDS "${OVS_OVSTORAGE_C_SOURCE_DIR}/*.c")
find_package(Threads REQUIRED)
add_library(consumer_ovstorage_capi OBJECT ${ovstorage_sources})
set_target_properties(consumer_ovstorage_capi PROPERTIES
    C_STANDARD 99 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF
    C_VISIBILITY_PRESET hidden POSITION_INDEPENDENT_CODE ON)
target_include_directories(consumer_ovstorage_capi PUBLIC "${OVS_OVSTORAGE_INCLUDE_DIR}")
target_link_libraries(consumer_ovstorage_capi PUBLIC Threads::Threads ${CMAKE_DL_LIBS})
if(NOT WIN32)
    target_compile_definitions(consumer_ovstorage_capi PUBLIC
        _POSIX_C_SOURCE=200809L _XOPEN_SOURCE=700 _FILE_OFFSET_BITS=64)
endif()

add_executable(installed-consumer embed_resolver.cpp)
target_link_libraries(installed-consumer PRIVATE
    consumer_ovstorage_capi ovstorage::usd_resolver_openusd)
# The shared-library host owns its runtime and exports a stack to the plugin.
add_library(installed-host-library SHARED host_consumer.cpp)
set_target_properties(installed-host-library PROPERTIES
    CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF)
target_link_libraries(installed-host-library PRIVATE
    consumer_ovstorage_capi ovstorage::usd_resolver_openusd)
add_executable(installed-host-consumer host_consumer_main.cpp)
target_link_libraries(installed-host-consumer PRIVATE installed-host-library)
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/plugin-path.txt" "${OvStorageUsdResolver_PLUGIN_DIR}")
