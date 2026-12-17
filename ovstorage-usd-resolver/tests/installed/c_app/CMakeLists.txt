# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20)
project(InstalledResolverCApp LANGUAGES C)
# A host that opts out of ovstorage's original C names must still build
# against the installed resolver headers.
add_compile_definitions(OVSTORAGE_NO_ORIGINAL_NAMES)

set(OVS_USD_RESOLVER_PACKAGE "" CACHE PATH "Installed native resolver package")
set(OVS_HOST_SHIM_INCLUDE_DIR "" CACHE PATH "Directory containing host_shim.h")
include("${OVS_USD_RESOLVER_PACKAGE}/cmake/ovstorage_usd_resolver.cmake")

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

add_executable(c-app main.c)
set_target_properties(c-app PROPERTIES C_STANDARD 99 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
target_include_directories(c-app PRIVATE "${OVS_HOST_SHIM_INCLUDE_DIR}")
target_link_libraries(c-app PRIVATE consumer_ovstorage_capi ovstorage_usd_resolver::core)
if(WIN32)
    target_link_libraries(c-app PRIVATE psapi)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    # The original SDK competes with the runtime shipped beside the consumer.
    set_property(TARGET c-app PROPERTY INSTALL_RPATH "${OVS_USD_RESOLVER_PACKAGE}/lib")
endif()
ovstorage_usd_resolver_stage(c-app)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    install(TARGETS c-app RUNTIME DESTINATION bin)
    install(DIRECTORY "$<TARGET_FILE_DIR:c-app>/ovstorage-usd-resolver" DESTINATION bin)
endif()
