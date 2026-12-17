# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

cmake_minimum_required(VERSION 3.20)

if(DEFINED OVS_USD_RESOLVER_URI_SCHEMES)
    message(WARNING
        "OVS_USD_RESOLVER_URI_SCHEMES was removed and its value is ignored. "
        "The plug-in registers only the chained primary resolver, which serves "
        "every scheme a storage route claims at run time. "
        "See issues/467.")
    unset(OVS_USD_RESOLVER_URI_SCHEMES CACHE)
    unset(OVS_USD_RESOLVER_URI_SCHEMES)
endif()

set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${CMAKE_CURRENT_SOURCE_DIR}/VERSION")
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/VERSION" OVS_USD_RESOLVER_VERSION)
string(STRIP "${OVS_USD_RESOLVER_VERSION}" OVS_USD_RESOLVER_VERSION)
if(NOT OVS_USD_RESOLVER_VERSION MATCHES "^[0-9]+\\.[0-9]+\\.[0-9]+$")
    message(FATAL_ERROR
        "VERSION must contain a final numeric X.Y.Z version, got "
        "'${OVS_USD_RESOLVER_VERSION}'")
endif()

project(ovstorage_usd_resolver VERSION "${OVS_USD_RESOLVER_VERSION}" LANGUAGES CXX)

# Kit's GCC 11.4 builder is the portability floor; every translation unit must
# compile at -std=c++17 without compiler extensions.
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

option(OVS_USD_RESOLVER_BUILD_TESTS "Build ovstorage USD resolver tests" ON)
option(OVS_USD_RESOLVER_BUILD_OPENUSD_PLUGIN "Build the OpenUSD ArResolver plugin" OFF)
option(OVS_USD_RESOLVER_BUILD_EXAMPLES "Build SDK-backed consumer examples" OFF)
option(OVS_USD_RESOLVER_INSTALL_NATIVE "Install the native SDK package and CMake exports" OFF)
option(OVS_USD_RESOLVER_INSTALL_WHEEL "Install the Python wheel and native runtime closure" OFF)
option(OVS_USD_RESOLVER_BUILD_PYTHON_BOOTSTRAP "Build the native Python configuration/context bridge" OFF)
option(OVS_OVSTORAGE_REQUIRED "Fail configuration when the concrete ovstorage bridge target cannot be built (missing/incompatible SDK, below-floor compiler, or the current source tree does not enable the target)" OFF)

# Hidden visibility also suppresses GCC -Wattributes field-visibility warnings
# and keeps inline constexpr data such as kBuildTimeRemoteUriSchemes out of the
# dynamic symbol table. These defaults apply to static libraries and executables
# as well as shared libraries (CMP0063 is NEW).
set(CMAKE_CXX_VISIBILITY_PRESET hidden)
set(CMAKE_VISIBILITY_INLINES_HIDDEN ON)
# libstdc++ and pxr templates carry explicit default visibility. Without this
# flag, function-local statics such as std::_Sp_make_shared_tag::_S_ti()::__tag
# and VtValue::_Init<T>::_GetTypeInfo()::ti use STB_GNU_UNIQUE, binding every copy
# in a process to one definition and marking the library NODELETE.
add_compile_options("$<$<AND:$<COMPILE_LANGUAGE:CXX>,$<CXX_COMPILER_ID:GNU>>:-fno-gnu-unique>")

set(
    OVS_USD_SDK_ROOT
    "$ENV{OVS_USD_SDK_ROOT}"
    CACHE PATH
    "Path to the host's OpenUSD SDK root; docs/building.md lists the qualified flavours"
)
option(OVS_USD_ALLOW_UNQUALIFIED_SDK
    "Build the OpenUSD plugin against a recognized SDK layout whose PXR_VERSION has no release evidence"
    OFF)

set(
    OVS_OVSTORAGE_SDK_ROOT
    "$ENV{OVS_OVSTORAGE_SDK_ROOT}"
    CACHE PATH
    "Path to an ovstorage SDK root. Supported layouts: main source checkout (ovstorage-c-source/) or release archive (c-source/). Legacy include/+lib/ layouts are detected only to produce an actionable error."
)

set(_ovs_usd_resolver_default_library_path
    "${CMAKE_CURRENT_BINARY_DIR}/${CMAKE_SHARED_LIBRARY_PREFIX}ovstorage_usd_resolver${CMAKE_SHARED_LIBRARY_SUFFIX}")

if(NOT DEFINED OVS_USD_RESOLVER_LIBRARY_PATH OR
   OVS_USD_RESOLVER_LIBRARY_PATH STREQUAL "@PLUG_INFO_LIBRARY_PATH@")
    set(
        OVS_USD_RESOLVER_LIBRARY_PATH
        "${_ovs_usd_resolver_default_library_path}"
        CACHE STRING
        "LibraryPath value used when configuring the OpenUSD plugInfo.json"
        FORCE
    )
endif()

if(NOT DEFINED OVS_USD_RESOLVER_RESOURCE_PATH OR
   OVS_USD_RESOLVER_RESOURCE_PATH STREQUAL "@PLUG_INFO_RESOURCE_PATH@")
    set(
        OVS_USD_RESOLVER_RESOURCE_PATH
        "."
        CACHE STRING
        "ResourcePath value used when configuring the OpenUSD plugInfo.json"
        FORCE
    )
endif()

if(NOT DEFINED OVS_USD_RESOLVER_PLUGIN_ROOT OR
   OVS_USD_RESOLVER_PLUGIN_ROOT STREQUAL "@PLUG_INFO_ROOT@")
    set(
        OVS_USD_RESOLVER_PLUGIN_ROOT
        "."
        CACHE STRING
        "Root value used when configuring the OpenUSD plugInfo.json"
        FORCE
    )
endif()

set(_ovs_uri_schemes_normalized s3 http https hf)
list(LENGTH _ovs_uri_schemes_normalized _ovs_uri_schemes_count)
set(_ovs_uri_schemes_cpp "")
foreach(_scheme IN LISTS _ovs_uri_schemes_normalized)
    if(NOT _ovs_uri_schemes_cpp STREQUAL "")
        string(APPEND _ovs_uri_schemes_cpp ", ")
    endif()
    string(APPEND _ovs_uri_schemes_cpp "std::string_view{\"${_scheme}\"}")
endforeach()
set(OVS_USD_RESOLVER_URI_SCHEMES_CPP "${_ovs_uri_schemes_cpp}")
set(OVS_USD_RESOLVER_URI_SCHEMES_COUNT "${_ovs_uri_schemes_count}")

configure_file(
    resources/plugInfo.json.in
    ${CMAKE_CURRENT_BINARY_DIR}/resources/plugInfo.json
    @ONLY
)

configure_file(
    src/build_config.hpp.in
    ${CMAKE_CURRENT_BINARY_DIR}/generated/ovstorage_usd_resolver/build_config.hpp
    @ONLY
)

add_library(ovstorage_usd_resolver_core SHARED
    src/capi/build_identity.cpp
    src/capi/build_info.cpp
    src/capi/c_api.cpp
    src/capi/json_subset.cpp
    src/capi/process_modules.cpp
    src/configuration.cpp
    src/identifier.cpp
    src/materialization_cache.cpp
    src/storage.cpp
    src/storage_bridge.cpp
)
add_library(ovstorage::usd_resolver_core ALIAS ovstorage_usd_resolver_core)
# Core consumers (CLI, tests and the USD adapter) link only the explicitly
# annotated public entry points, including through the Windows import
# library. The producer definition selects dllexport in the public export header.
set_target_properties(ovstorage_usd_resolver_core PROPERTIES
    DEFINE_SYMBOL OVS_USD_RESOLVER_CORE_EXPORTS
)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_link_options(ovstorage_usd_resolver_core PRIVATE
        "LINKER:--version-script=${CMAKE_CURRENT_SOURCE_DIR}/src/resolver_exports.map"
    )
    set_property(TARGET ovstorage_usd_resolver_core APPEND PROPERTY LINK_DEPENDS
        "${CMAKE_CURRENT_SOURCE_DIR}/src/resolver_exports.map"
    )
endif()

find_package(Threads REQUIRED)
target_compile_features(ovstorage_usd_resolver_core PUBLIC cxx_std_17)
set(_ovs_process_module_libraries ${CMAKE_DL_LIBS})
if(WIN32)
    list(APPEND _ovs_process_module_libraries psapi)
endif()
target_link_libraries(ovstorage_usd_resolver_core PRIVATE Threads::Threads ${_ovs_process_module_libraries})
if(WIN32)
    target_link_libraries(ovstorage_usd_resolver_core PRIVATE bcrypt)
endif()
target_include_directories(ovstorage_usd_resolver_core
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    PRIVATE
        $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/generated>
)

add_executable(ovstorage_usd_resolver_cli
    tools/ovstorage_usd_resolver_cli.cpp
)
set_target_properties(ovstorage_usd_resolver_cli PROPERTIES
    OUTPUT_NAME ovstorage-usd-resolver
)
target_compile_features(ovstorage_usd_resolver_cli PRIVATE cxx_std_17)
target_include_directories(ovstorage_usd_resolver_cli
    PRIVATE
        ${CMAKE_CURRENT_BINARY_DIR}/generated
)
target_link_libraries(ovstorage_usd_resolver_cli
    PRIVATE
        ovstorage::usd_resolver_core
)

if(OVS_OVSTORAGE_SDK_ROOT OR OVS_OVSTORAGE_REQUIRED)
    include(cmake/DetectOvstorageSdk.cmake)
    ovs_detect_ovstorage_sdk("${OVS_OVSTORAGE_SDK_ROOT}")

    set(_ovs_enable_bridge FALSE)

    if(NOT OVS_OVSTORAGE_DETECTED)
        string(CONCAT _ovs_msg
            "No ovstorage SDK detected under OVS_OVSTORAGE_SDK_ROOT='${OVS_OVSTORAGE_SDK_ROOT}'. "
            "Expected one of:\n"
            "  <root>/ovstorage-c-source/include/ovstorage_cxx17.hpp (ovstorage main source checkout)\n"
            "  <root>/c-source/include/ovstorage_cxx17.hpp (ovstorage release archive)\n"
            "  <root>/include/ovstorage_cxx17.hpp (flat include layout)"
        )
        if(OVS_OVSTORAGE_REQUIRED)
            message(FATAL_ERROR "${_ovs_msg}")
        elseif(OVS_OVSTORAGE_SDK_ROOT)
            message(WARNING "${_ovs_msg}")
        endif()
    elseif(OVS_OVSTORAGE_FACADE STREQUAL "legacy_library")
        string(CONCAT _ovs_msg
            "Detected ovstorage 0.1.x-shape API (class Library) at ${OVS_OVSTORAGE_INCLUDE_DIR}. "
            "This resolver targets the current ovstorage Stack/Layer API "
            "(Registry, StackConfig, Stack, StackRef). Point OVS_OVSTORAGE_SDK_ROOT at an ovstorage "
            "0.4.x main source checkout or release archive to enable the concrete bridge. "
            "See docs/local-verification.md for expected layouts."
        )
        message(FATAL_ERROR "${_ovs_msg}")
    elseif(OVS_OVSTORAGE_FACADE STREQUAL "cxx20_only")
        string(CONCAT _ovs_msg
            "ovstorage.hpp found at ${OVS_OVSTORAGE_INCLUDE_DIR} but no ovstorage_cxx17.hpp beside it; "
            "this resolver requires ovstorage's header-only C++17 wrapper from a library 0.4.x SDK "
            "(minimum library version 0.4.0). Point OVS_OVSTORAGE_SDK_ROOT at a source or release SDK "
            "containing ovstorage_cxx17.hpp and use providers matching its plugin ABI. "
            "Library versions differ from public repository tags: repository tag v0.4.0 contains "
            "library 0.3.0 and lacks this header. See docs/compatibility-matrix.md for SDK availability."
        )
        if(OVS_OVSTORAGE_REQUIRED)
            message(FATAL_ERROR "${_ovs_msg}")
        else()
            message(WARNING "${_ovs_msg} Concrete bridge target will not be built.")
        endif()
    elseif(OVS_OVSTORAGE_FACADE STREQUAL "unknown")
        string(CONCAT _ovs_msg
            "ovstorage headers found at ${OVS_OVSTORAGE_INCLUDE_DIR} but their API shape could not be classified "
            "(neither ovstorage_cxx17 Registry/StackConfig/Stack/StackRef nor a recognized ovstorage.hpp facade found). Concrete bridge target will not be built."
        )
        if(OVS_OVSTORAGE_REQUIRED)
            message(FATAL_ERROR "${_ovs_msg}")
        else()
            message(WARNING "${_ovs_msg}")
        endif()
    elseif(OVS_OVSTORAGE_FACADE STREQUAL "stack_layer")
        ovs_check_ovstorage_compiler_floor(_ovs_compiler_ok)
        if(NOT _ovs_compiler_ok)
            string(CONCAT _ovs_msg
                "Detected ovstorage Stack/Layer API at ${OVS_OVSTORAGE_INCLUDE_DIR}, but "
                "${CMAKE_CXX_COMPILER_ID} ${CMAKE_CXX_COMPILER_VERSION} is below the required floor. "
                "The ovstorage C++17 bridge requires GCC 11+, Clang 17+, Apple Clang 16+, or MSVC 19.38+."
            )
            if(OVS_OVSTORAGE_REQUIRED)
                message(FATAL_ERROR "${_ovs_msg}")
            else()
                message(WARNING "${_ovs_msg} Concrete bridge target will not be built.")
            endif()
        else()
            ovs_check_ovstorage_api_floor(
                "${OVS_OVSTORAGE_INCLUDE_DIR}"
                _ovs_api_ok
                _ovs_missing_api)
            if(NOT _ovs_api_ok)
                string(CONCAT _ovs_msg
                    "Detected ovstorage Stack/Layer API at ${OVS_OVSTORAGE_INCLUDE_DIR}, but it is below "
                    "the resolver's required API floor. Missing: ${_ovs_missing_api}. "
                    "Use an ovstorage build that exposes authoritative per-address routing, "
                    "coherent LocalDelegate metadata, per-address write-access checks, and field-named stat requests."
                )
                if(OVS_OVSTORAGE_REQUIRED)
                    message(FATAL_ERROR "${_ovs_msg}")
                else()
                    message(WARNING "${_ovs_msg} Concrete bridge target will not be built.")
                endif()
            else()
                message(STATUS "Detected compatible ovstorage Stack/Layer API at ${OVS_OVSTORAGE_INCLUDE_DIR} (layout: ${OVS_OVSTORAGE_LAYOUT})")
                set(_ovs_enable_bridge TRUE)
            endif()
        endif()
    endif()

    if(_ovs_enable_bridge)
        # Every target in this project, including the bundled ovstorage C
        # sources, uses only the verb-first ovstorage C names. A leftover
        # original name fails to compile instead of resolving to an alias.
        add_compile_definitions(OVSTORAGE_NO_ORIGINAL_NAMES)

        # Core needs only the exported handle's layout and its producer's drop callback.
        target_include_directories(ovstorage_usd_resolver_core PRIVATE "${OVS_OVSTORAGE_INCLUDE_DIR}")
        target_compile_definitions(ovstorage_usd_resolver_core PRIVATE OVS_USD_RESOLVER_CORE_HAS_OVSTORAGE_PLUGIN_ABI=1)

        # Prefer the prebuilt libovstorage_capi when available (v0.2.0 archive
        # and legacy layouts ship one). Otherwise, compile the ovstorage C
        # sources into an OBJECT library and link the bridge against that,
        # matching the pattern in ovstorage-c-source/CMakeLists.txt.example.
        if(OVS_OVSTORAGE_LIBRARY)
            add_library(ovs_ovstorage_capi SHARED IMPORTED)
            set_target_properties(ovs_ovstorage_capi PROPERTIES
                IMPORTED_LOCATION "${OVS_OVSTORAGE_LIBRARY}"
                INTERFACE_INCLUDE_DIRECTORIES "${OVS_OVSTORAGE_INCLUDE_DIR}"
            )
            set(_ovs_capi_target ovs_ovstorage_capi)
            get_filename_component(_ovs_lib_dir "${OVS_OVSTORAGE_LIBRARY}" DIRECTORY)
        elseif(OVS_OVSTORAGE_C_SOURCE_DIR)
            enable_language(C)
            file(GLOB _ovs_c_sources "${OVS_OVSTORAGE_C_SOURCE_DIR}/*.c")
            if(NOT _ovs_c_sources)
                message(FATAL_ERROR
                    "OVS_OVSTORAGE_C_SOURCE_DIR='${OVS_OVSTORAGE_C_SOURCE_DIR}' contains no .c sources."
                )
            endif()

            # STATIC library archives the C symbols so consumers of the bridge
            # STATIC library link transitively. The upstream example uses
            # OBJECT, but OBJECT propagation does not survive an intervening
            # STATIC archive boundary.
            add_library(ovs_ovstorage_capi STATIC ${_ovs_c_sources})
            # host.hpp requires every copy of the C runtime to keep ovstorage_*
            # out of the process global scope. ovstorage loads providers with
            # RTLD_LOCAL and resolves only ovstorage_plugin_* symbols from them
            # (ovstorage-c-source/src/registry.c, plat.c), so hiding the archive's
            # symbols is safe and makes shared-library hosts compliant even
            # without --exclude-libs,ALL.
            set_target_properties(ovs_ovstorage_capi PROPERTIES
                C_STANDARD 99
                C_STANDARD_REQUIRED YES
                C_EXTENSIONS NO
                C_VISIBILITY_PRESET hidden
                POSITION_INDEPENDENT_CODE ON
                VISIBILITY_INLINES_HIDDEN ON
            )
            target_include_directories(ovs_ovstorage_capi
                PUBLIC "$<BUILD_INTERFACE:${OVS_OVSTORAGE_INCLUDE_DIR}>"
            )
            find_package(Threads REQUIRED)
            target_link_libraries(ovs_ovstorage_capi
                PUBLIC Threads::Threads ${CMAKE_DL_LIBS}
            )
            if(NOT WIN32)
                target_compile_definitions(ovs_ovstorage_capi PUBLIC
                    _POSIX_C_SOURCE=200809L
                    _XOPEN_SOURCE=700
                    _FILE_OFFSET_BITS=64
                )
            endif()
            if(MSVC)
                target_compile_options(ovs_ovstorage_capi PRIVATE /W4)
            else()
                target_compile_options(ovs_ovstorage_capi PRIVATE -Wall -Wextra)
            endif()

            set(_ovs_capi_target ovs_ovstorage_capi)
            set(_ovs_lib_dir "")
        else()
            message(FATAL_ERROR
                "Stack/Layer SDK detected at ${OVS_OVSTORAGE_INCLUDE_DIR} but neither a prebuilt "
                "libovstorage_capi nor a C source directory was found. Report this as a detection bug."
            )
        endif()

        add_library(ovstorage_usd_resolver_ovstorage_bridge STATIC
            src/ovstorage_stack_bridge.cpp
        )
        add_library(ovstorage::usd_resolver_ovstorage_bridge ALIAS ovstorage_usd_resolver_ovstorage_bridge)
        # Position-independent, like the C API it wraps, so hosts can link it
        # (directly or through usd_resolver_host) into a shared library.
        set_target_properties(ovstorage_usd_resolver_ovstorage_bridge PROPERTIES POSITION_INDEPENDENT_CODE ON)
        target_compile_features(ovstorage_usd_resolver_ovstorage_bridge PUBLIC cxx_std_17)
        # The public header
        # `ovstorage_usd_resolver/ovstorage_stack_bridge.hpp` exposes an
        # `OvStorageBridgeOptions::layerHandle` field of type
        # `std::optional<ovstorage_cxx17::Stack>` (defined in ovstorage_cxx17.hpp).
        # Consumers of this static lib — the CLI, the smokes — need
        # ovstorage_cxx17.hpp on the include path to compile their inclusion of
        # the public header, and need OVS_USD_RESOLVER_HAS_OVSTORAGE_BRIDGE
        # so the field is actually declared. Promote both from PRIVATE to
        # PUBLIC. Translation units that include this header without
        # linking the bridge library (nosdk builds of the CLI take that
        # path via a preprocessor gate) see the field disappear, which is
        # the intended behavior — no ovstorage bridge means no way to
        # construct one anyway.
        target_include_directories(ovstorage_usd_resolver_ovstorage_bridge
            PUBLIC
                $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
                "$<BUILD_INTERFACE:${OVS_OVSTORAGE_INCLUDE_DIR}>"
        )
        target_compile_definitions(ovstorage_usd_resolver_ovstorage_bridge
            PUBLIC
                OVS_USD_RESOLVER_HAS_OVSTORAGE_BRIDGE=1
        )
        target_link_libraries(ovstorage_usd_resolver_ovstorage_bridge
            PUBLIC
                ovstorage::usd_resolver_core
                ${_ovs_capi_target}
        )
        if(_ovs_lib_dir)
            set_target_properties(ovstorage_usd_resolver_ovstorage_bridge PROPERTIES
                BUILD_RPATH "${_ovs_lib_dir}"
            )
        endif()

        target_compile_definitions(ovstorage_usd_resolver_cli
            PRIVATE
                OVS_USD_RESOLVER_HAS_OVSTORAGE_BRIDGE=1
        )
        target_link_libraries(ovstorage_usd_resolver_cli
            PRIVATE
                ovstorage::usd_resolver_ovstorage_bridge
        )
        if(_ovs_lib_dir)
            set_target_properties(ovstorage_usd_resolver_cli PROPERTIES
                BUILD_RPATH "${_ovs_lib_dir}"
            )
        endif()

        # Expose the plugin directory and lib directory to CTest fixtures via
        # variables so tests can reference them regardless of layout shape.
        # Source-only layouts leave _ovs_ovstorage_lib_dir empty; tests must
        # tolerate that.
        set(_ovs_ovstorage_plugin_dir "${OVS_OVSTORAGE_PLUGIN_DIR}")
        set(_ovs_ovstorage_lib_dir "${_ovs_lib_dir}")

        # Source builds can link the static host API to adopt a stack built by
        # the same C runtime. Its consumers see both handoff declarations.
        add_library(ovstorage_usd_resolver_host STATIC
            src/host_stack.cpp
        )
        add_library(ovstorage::usd_resolver_host ALIAS ovstorage_usd_resolver_host)
        target_compile_definitions(ovstorage_usd_resolver_host PUBLIC OVS_USD_RESOLVER_HOST_STATIC=1)
        # Hosts are often shared libraries themselves (a Kit extension, a
        # plugin), so the archive must link into one.
        set_target_properties(ovstorage_usd_resolver_host PROPERTIES POSITION_INDEPENDENT_CODE ON)
        target_compile_features(ovstorage_usd_resolver_host
            PUBLIC cxx_std_17
        )
        target_include_directories(ovstorage_usd_resolver_host
            PUBLIC
                $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
                "$<BUILD_INTERFACE:${OVS_OVSTORAGE_INCLUDE_DIR}>"
            PRIVATE
                "${CMAKE_CURRENT_SOURCE_DIR}/src"
        )
        target_link_libraries(ovstorage_usd_resolver_host
            PUBLIC
                ovstorage::usd_resolver_core
            PRIVATE
                ovstorage::usd_resolver_ovstorage_bridge
        )
    endif()
endif()

if(OVS_USD_RESOLVER_BUILD_OPENUSD_PLUGIN)
    include(cmake/NvidiaKitUsd.cmake)
    if(OVS_USD_SDK_LAYOUT STREQUAL "split")
        target_compile_definitions(ovstorage_usd_resolver_core PRIVATE OVS_USD_RESOLVER_REQUIRE_SPLIT_AR)
    endif()
else()
    # OVS_USD_SDK_* describe the SDK this configure links; without the plugin
    # there is none, so entries from an earlier configure must not persist.
    foreach(_ovs_var LAYOUT PRIMARY_TARGET PRIMARY_LIBRARY LIBRARIES PXR_VERSION PXR_NS
            PXR_INTERNAL_NS QUALIFIED)
        unset(OVS_USD_SDK_${_ovs_var} CACHE)
    endforeach()
endif()

include(cmake/BuildInfo.cmake)
ovs_build_info_static(_ovs_build_info_static)
file(CONFIGURE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/build-info-static.json"
    CONTENT "@_ovs_build_info_static@\n" @ONLY)

if(OVS_USD_RESOLVER_BUILD_OPENUSD_PLUGIN)

    add_library(ovstorage_usd_resolver_openusd SHARED
        src/openusd/context.cpp
        src/openusd/primary_resolver.cpp
        src/openusd/resolver.cpp
        src/openusd/writable_asset.cpp
    )
    set_target_properties(ovstorage_usd_resolver_openusd PROPERTIES
        OUTPUT_NAME ovstorage_usd_resolver
        DEFINE_SYMBOL OVS_USD_RESOLVER_OPENUSD_EXPORTS
    )
    # AR_DEFINE_RESOLVER registers through static constructors on dlopen;
    # plugin discovery does not require an exported entry point.
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        # --as-needed keeps the libraries of the OpenUSD SDK's link interface
        # that the plug-in does not call out of its DT_NEEDED; the host's
        # OpenUSD library loads them itself.
        target_link_options(ovstorage_usd_resolver_openusd PRIVATE
            "LINKER:--as-needed"
            "LINKER:--version-script=${CMAKE_CURRENT_SOURCE_DIR}/src/resolver_exports.map"
        )
        set_property(TARGET ovstorage_usd_resolver_openusd APPEND PROPERTY LINK_DEPENDS
            "${CMAKE_CURRENT_SOURCE_DIR}/src/resolver_exports.map"
        )
    endif()
    target_compile_features(ovstorage_usd_resolver_openusd PRIVATE cxx_std_17)
    target_link_libraries(ovstorage_usd_resolver_openusd
        PRIVATE
            ovstorage::usd_resolver_core
            usd_m
    )
    if(TARGET ovstorage_usd_resolver_host)
        target_sources(ovstorage_usd_resolver_openusd PRIVATE src/openusd/entry.cpp src/host_stack.cpp)
        target_include_directories(ovstorage_usd_resolver_openusd PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
        target_link_libraries(ovstorage_usd_resolver_openusd PRIVATE
            ovstorage::usd_resolver_ovstorage_bridge)
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            target_link_options(ovstorage_usd_resolver_openusd PRIVATE "LINKER:--exclude-libs,ALL")
        endif()
    endif()

    # Link the CLI against OpenUSD too, so `trace` can drive a full
    # `UsdStage::Open(uri, context)` instead of the storage-only
    # materialize path. The CLI remains OpenUSD-free in builds without
    # the plugin (no-SDK CI, resolver-only SDK builds), which still
    # get the storage-only trace shape.
    target_compile_features(ovstorage_usd_resolver_cli PRIVATE cxx_std_17)
    target_compile_definitions(ovstorage_usd_resolver_cli
        PRIVATE
            OVS_USD_RESOLVER_HAS_OPENUSD=1
            OVS_USD_RESOLVER_PLUGIN_RESOURCE_DIR="${CMAKE_CURRENT_BINARY_DIR}/resources"
    )
    target_link_libraries(ovstorage_usd_resolver_cli
        PRIVATE
            usd_m
    )
    add_dependencies(ovstorage_usd_resolver_cli ovstorage_usd_resolver_openusd)
endif()

if(OVS_USD_RESOLVER_BUILD_PYTHON_BOOTSTRAP OR OVS_USD_RESOLVER_INSTALL_WHEEL)
    if(NOT TARGET ovstorage_usd_resolver_openusd OR NOT TARGET ovstorage_usd_resolver_ovstorage_bridge)
        message(FATAL_ERROR "Python bootstrap requires both the OpenUSD plugin and concrete ovstorage bridge")
    endif()
    set_target_properties(ovstorage_usd_resolver_ovstorage_bridge PROPERTIES POSITION_INDEPENDENT_CODE ON)
    add_library(ovstorage_usd_resolver_python SHARED src/python/bootstrap.cpp)
    target_compile_features(ovstorage_usd_resolver_python PRIVATE cxx_std_17)
    set_target_properties(ovstorage_usd_resolver_python PROPERTIES
        CXX_VISIBILITY_PRESET hidden
        VISIBILITY_INLINES_HIDDEN ON)
    target_include_directories(ovstorage_usd_resolver_python PRIVATE
        "${OVS_OVSTORAGE_INCLUDE_DIR}" "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_link_libraries(ovstorage_usd_resolver_python PRIVATE
        ovstorage_usd_resolver_openusd ovstorage::usd_resolver_core usd_m)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        target_link_options(ovstorage_usd_resolver_python PRIVATE
            "LINKER:--version-script=${CMAKE_CURRENT_SOURCE_DIR}/src/python/bootstrap.map"
            "LINKER:--exclude-libs,ALL"
        )
        set_property(TARGET ovstorage_usd_resolver_python APPEND PROPERTY LINK_DEPENDS
            "${CMAKE_CURRENT_SOURCE_DIR}/src/python/bootstrap.map"
        )
    endif()
    if(OVS_USD_RESOLVER_BUILD_TESTS)
        add_library(ovstorage_usd_resolver_python_test_host SHARED tests/python/openusd_probe.cpp)
        target_compile_features(ovstorage_usd_resolver_python_test_host PRIVATE cxx_std_17)
        target_link_libraries(ovstorage_usd_resolver_python_test_host PRIVATE usd_m)
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            add_test(NAME ovstorage_usd_resolver.python_bootstrap_exports
                COMMAND ${CMAKE_COMMAND}
                    "-DOVS_LIBRARY=$<TARGET_FILE:ovstorage_usd_resolver_python>"
                    "-DOVS_NM=${CMAKE_NM}"
                    -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/python/bootstrap_exports.cmake")
        endif()
    endif()

endif()

if(WIN32)
    enable_language(RC)
    include(cmake/ResolverDllVersion.cmake)
endif()

if(OVS_USD_RESOLVER_BUILD_EXAMPLES)
    if(NOT TARGET ovstorage_usd_resolver_openusd)
        message(FATAL_ERROR
            "OVS_USD_RESOLVER_BUILD_EXAMPLES requires "
            "OVS_USD_RESOLVER_BUILD_OPENUSD_PLUGIN=ON and a compatible OpenUSD SDK.")
    endif()
    if(NOT TARGET ovstorage_usd_resolver_ovstorage_bridge)
        message(FATAL_ERROR
            "OVS_USD_RESOLVER_BUILD_EXAMPLES requires a compatible ovstorage SDK. "
            "Set OVS_OVSTORAGE_SDK_ROOT and OVS_OVSTORAGE_REQUIRED=ON for an actionable diagnostic.")
    endif()
    add_subdirectory(examples/embed_resolver)
endif()

if(OVS_USD_RESOLVER_BUILD_TESTS)
    enable_language(C)
    enable_testing()

    if(TARGET ovstorage_usd_resolver_openusd AND TARGET ovstorage_usd_resolver_ovstorage_bridge)
        set(_ovs_runtime_stage_dir "${CMAKE_CURRENT_BINARY_DIR}/runtime")
        set(_ovs_runtime_static "${CMAKE_CURRENT_BINARY_DIR}/runtime-build-info.static.json")
        file(CONFIGURE OUTPUT "${_ovs_runtime_static}" CONTENT "@_ovs_build_info_static@\n" @ONLY)

        function(_ovs_runtime_stage_metadata)
            set(OVS_USD_RESOLVER_LIBRARY_PATH "../lib/${CMAKE_SHARED_LIBRARY_PREFIX}ovstorage_usd_resolver${CMAKE_SHARED_LIBRARY_SUFFIX}")
            set(OVS_USD_RESOLVER_PLUGIN_ROOT ".")
            set(OVS_USD_RESOLVER_RESOURCE_PATH ".")
            configure_file(resources/plugInfo.json.in "${_ovs_runtime_stage_dir}/plugin/plugInfo.json" @ONLY)
        endfunction()
        _ovs_runtime_stage_metadata()

        set(_ovs_runtime_files "lib/$<TARGET_FILE_NAME:ovstorage_usd_resolver_core>"
            "lib/$<TARGET_FILE_NAME:ovstorage_usd_resolver_openusd>" "plugin/plugInfo.json")
        add_custom_target(ovstorage_usd_resolver_runtime_stage ALL
            DEPENDS ovstorage_usd_resolver_core ovstorage_usd_resolver_openusd
            COMMAND "${CMAKE_COMMAND}" -E make_directory "${_ovs_runtime_stage_dir}/lib"
            COMMAND "${CMAKE_COMMAND}" -E copy_if_different
                "$<TARGET_FILE:ovstorage_usd_resolver_core>" "$<TARGET_FILE:ovstorage_usd_resolver_openusd>"
                "${_ovs_runtime_stage_dir}/lib"
            COMMAND "${CMAKE_COMMAND}" "-DOVS_BUILD_INFO_STATIC=${_ovs_runtime_static}"
                "-DOVS_BUILD_INFO_ROOT=${_ovs_runtime_stage_dir}" "-DOVS_BUILD_INFO_FILES=${_ovs_runtime_files}"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/WriteBuildInfo.cmake"
            VERBATIM)
    endif()

    add_test(NAME ovstorage_usd_resolver.build_info_writer
        COMMAND "${CMAKE_COMMAND}" "-DCMAKE_SYSTEM_NAME=${CMAKE_SYSTEM_NAME}" "-DCMAKE_READELF=${CMAKE_READELF}"
            "-DOVS_TEST_SONAME_LIBRARY=$<TARGET_FILE:ovstorage_usd_resolver_process_modules_fixture>"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/build_info_test.cmake")

    add_library(ovstorage_usd_resolver_c_header_c99 OBJECT tests/unit/c_header_c99.c)
    target_include_directories(ovstorage_usd_resolver_c_header_c99 PRIVATE include)
    set_target_properties(ovstorage_usd_resolver_c_header_c99 PROPERTIES
        C_STANDARD 99
        C_STANDARD_REQUIRED ON
        C_EXTENSIONS OFF)
    if(MSVC)
        target_compile_options(ovstorage_usd_resolver_c_header_c99 PRIVATE /W4)
    elseif(CMAKE_C_COMPILER_ID MATCHES "^(GNU|Clang|AppleClang)$")
        target_compile_options(ovstorage_usd_resolver_c_header_c99 PRIVATE -Wall -Wextra -pedantic-errors)
    endif()

    add_executable(ovstorage_usd_resolver_c_getters $<TARGET_OBJECTS:ovstorage_usd_resolver_c_header_c99>)
    target_link_libraries(ovstorage_usd_resolver_c_getters PRIVATE ovstorage_usd_resolver_core)
    add_test(NAME ovstorage_usd_resolver.c_getters COMMAND ovstorage_usd_resolver_c_getters)

    # The frozen consumer fixture must not see the current public header.
    add_library(ovstorage_usd_resolver_rc8_core_fixture SHARED tests/capi/rc8_core_fixture.cpp)
    target_include_directories(ovstorage_usd_resolver_rc8_core_fixture PRIVATE tests)
    add_library(ovstorage_usd_resolver_wrong_api_core_fixture SHARED tests/capi/rc8_core_fixture.cpp)
    target_include_directories(ovstorage_usd_resolver_wrong_api_core_fixture PRIVATE tests)
    target_compile_definitions(ovstorage_usd_resolver_wrong_api_core_fixture PRIVATE OVS_TEST_WRONG_API_VERSION)
    add_library(ovstorage_usd_resolver_rc8_producer_contract OBJECT tests/capi/rc8_producer_contract.cpp)
    target_include_directories(ovstorage_usd_resolver_rc8_producer_contract PRIVATE include tests)
    add_dependencies(ovstorage_usd_resolver_rc8_core_fixture
        ovstorage_usd_resolver_rc8_producer_contract ovstorage_usd_resolver_c_header_c99)

    # Test the production private GIL gate without Python headers or SDKs.
    add_executable(ovstorage_usd_resolver_gil_release_tests
        tests/python/gil_release_tests.cpp)
    target_include_directories(ovstorage_usd_resolver_gil_release_tests PRIVATE src)
    target_link_libraries(ovstorage_usd_resolver_gil_release_tests PRIVATE Threads::Threads)
    add_test(NAME ovstorage_usd_resolver.gil_release
        COMMAND ovstorage_usd_resolver_gil_release_tests)
    set_tests_properties(ovstorage_usd_resolver.gil_release PROPERTIES TIMEOUT 15)
    add_library(ovstorage_usd_resolver_gil_release_exit_probe SHARED
        tests/python/gil_release_exit_probe.cpp)
    target_include_directories(ovstorage_usd_resolver_gil_release_exit_probe PRIVATE src)
    target_link_libraries(ovstorage_usd_resolver_gil_release_exit_probe PRIVATE
        ovstorage::usd_resolver_core
        Threads::Threads)

    find_package(Python3 3.10 QUIET COMPONENTS Interpreter)
    if(Python3_Interpreter_FOUND)
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            add_test(NAME ovstorage_usd_resolver.c_getter_isolation
                COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/capi/getter_isolation.py"
                    "$<TARGET_FILE:ovstorage_usd_resolver_wrong_api_core_fixture>"
                    "$<TARGET_FILE:ovstorage_usd_resolver_core>")
        endif()
        add_test(NAME ovstorage_usd_resolver.gil_release_daemon_exit
            COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/python/test_gil_release_exit.py" -v)
        set_tests_properties(ovstorage_usd_resolver.gil_release_daemon_exit PROPERTIES
            TIMEOUT 45
            ENVIRONMENT "OVS_TEST_GIL_RELEASE_PROBE=$<TARGET_FILE:ovstorage_usd_resolver_gil_release_exit_probe>")

        if(TARGET ovstorage_usd_resolver_runtime_stage)
            add_test(NAME ovstorage_usd_resolver.runtime_stage
                COMMAND "${Python3_EXECUTABLE}" -c [=[
import hashlib, json, sys
from pathlib import Path
from unittest import TestCase

root = Path(sys.argv[1])
files = json.loads((root / "build-info.json").read_text())["runtime_files"]
TestCase().assertCountEqual(
    files, [{"path": path, "sha256": hashlib.sha256((root / path).read_bytes()).hexdigest()}
            for path in sys.argv[2:]])
plugin = json.loads((root / "plugin/plugInfo.json").read_text())["Plugins"][0]
TestCase().assertEqual((plugin["Root"], plugin["ResourcePath"], plugin["LibraryPath"]),
                       (".", ".", "../" + sys.argv[3]))
]=] "${_ovs_runtime_stage_dir}" ${_ovs_runtime_files})
        endif()
        add_test(NAME ovstorage_usd_resolver.python_api
            COMMAND "${Python3_EXECUTABLE}" -m unittest discover
                -s "${CMAKE_CURRENT_SOURCE_DIR}/tests/python" -p test_api.py -v)
        set_tests_properties(ovstorage_usd_resolver.python_api PROPERTIES TIMEOUT 60)
        # Run the C++, Python and CMake build-identity readers on the same fixtures.
        add_executable(ovstorage_usd_resolver_build_identity_probe
            tests/unit/build_identity_probe.cpp
            src/capi/build_identity.cpp)
        target_include_directories(ovstorage_usd_resolver_build_identity_probe PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
        if(WIN32)
            target_link_libraries(ovstorage_usd_resolver_build_identity_probe PRIVATE bcrypt)
        endif()
        if(MINGW)
            target_link_options(ovstorage_usd_resolver_build_identity_probe PRIVATE -municode)
        endif()
        add_test(NAME ovstorage_usd_resolver.build_identity
            COMMAND "${Python3_EXECUTABLE}" -m unittest discover
                -s "${CMAKE_CURRENT_SOURCE_DIR}/tests/python" -p test_build_identity.py -v)
        set(_ovs_build_identity_env "OVS_TEST_CMAKE=${CMAKE_COMMAND}"
            "OVS_TEST_IDENTITY_READER=$<TARGET_FILE:ovstorage_usd_resolver_build_identity_probe>")
        if(CMAKE_CXX_COMPILER_ID MATCHES "^(GNU|Clang)$")
            list(APPEND _ovs_build_identity_env "OVS_TEST_COMPILER=${CMAKE_CXX_COMPILER}")
        endif()
        set_tests_properties(ovstorage_usd_resolver.build_identity PROPERTIES
            TIMEOUT 120 ENVIRONMENT "${_ovs_build_identity_env}")

        add_test(NAME ovstorage_usd_resolver.python_front
            COMMAND "${Python3_EXECUTABLE}" -m unittest discover
                -s "${CMAKE_CURRENT_SOURCE_DIR}/tests/python/front" -p "test_*.py" -v)
        set_tests_properties(ovstorage_usd_resolver.python_front PROPERTIES TIMEOUT 120)

        add_test(NAME ovstorage_usd_resolver.python_front_rc8_contract
            COMMAND "${CMAKE_COMMAND}" -E env
                "OVS_TEST_API1_CORE=$<TARGET_FILE:ovstorage_usd_resolver_rc8_core_fixture>"
                "OVS_TEST_WRONG_API_CORE=$<TARGET_FILE:ovstorage_usd_resolver_wrong_api_core_fixture>"
                "${Python3_EXECUTABLE}" -B "${CMAKE_CURRENT_SOURCE_DIR}/tests/python/front/test_rc8_contract.py" -v)
        set_tests_properties(ovstorage_usd_resolver.python_front_rc8_contract PROPERTIES TIMEOUT 40)
    endif()

    if(TARGET ovstorage_usd_resolver_python)
        add_library(ovstorage_usd_resolver_python_close_probe SHARED tests/python/close_probe.cpp)
        target_compile_features(ovstorage_usd_resolver_python_close_probe PRIVATE cxx_std_17)
        target_link_libraries(ovstorage_usd_resolver_python_close_probe PRIVATE
            ovstorage_usd_resolver_python ovstorage_usd_resolver_openusd
            ovstorage::usd_resolver_core ovs_ovstorage_capi usd_m Threads::Threads)
        add_executable(ovstorage_usd_resolver_python_bootstrap_smoke tests/python/bootstrap_smoke.cpp)
        target_compile_features(ovstorage_usd_resolver_python_bootstrap_smoke PRIVATE cxx_std_17)
        target_link_libraries(ovstorage_usd_resolver_python_bootstrap_smoke PRIVATE
            ovstorage_usd_resolver_python_close_probe ovstorage_usd_resolver_python ovstorage_usd_resolver_openusd
            ovstorage::usd_resolver_core ovs_ovstorage_capi usd_m)
        add_test(NAME ovstorage_usd_resolver.python_bootstrap
            COMMAND ovstorage_usd_resolver_python_bootstrap_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources)
        add_test(NAME ovstorage_usd_resolver.python_bootstrap_gil_drain
            COMMAND ovstorage_usd_resolver_python_bootstrap_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources --shutdown-gil-drain)
        add_test(NAME ovstorage_usd_resolver.python_bootstrap_trace_nested_wait
            COMMAND ovstorage_usd_resolver_python_bootstrap_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources --shutdown-trace-nested-wait)
        foreach(_ovs_py_bootstrap_test
            ovstorage_usd_resolver.python_bootstrap
            ovstorage_usd_resolver.python_bootstrap_gil_drain
            ovstorage_usd_resolver.python_bootstrap_trace_nested_wait)
            set_tests_properties(${_ovs_py_bootstrap_test} PROPERTIES TIMEOUT 60)
            if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
                set_tests_properties(${_ovs_py_bootstrap_test} PROPERTIES
                    ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd")
            endif()
        endforeach()
        if(Python3_Interpreter_FOUND)
            add_test(NAME ovstorage_usd_resolver.python_close
                COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/python/test_close.py"
                    "$<TARGET_FILE:ovstorage_usd_resolver_python>"
                    "$<TARGET_FILE:ovstorage_usd_resolver_python_close_probe>"
                    "${CMAKE_CURRENT_BINARY_DIR}/resources" "${OVS_USD_SDK_ROOT}")
            set_tests_properties(ovstorage_usd_resolver.python_close PROPERTIES TIMEOUT 60)
            if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
                set_tests_properties(ovstorage_usd_resolver.python_close PROPERTIES
                    ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd")
            endif()

            add_library(ovstorage_usd_resolver_python_write_message_probe SHARED
                tests/python/write_message_probe.cpp)
            target_compile_features(ovstorage_usd_resolver_python_write_message_probe PRIVATE cxx_std_17)
            set_target_properties(ovstorage_usd_resolver_python_write_message_probe PROPERTIES
                CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON)
            target_link_libraries(ovstorage_usd_resolver_python_write_message_probe PRIVATE
                ovstorage_usd_resolver_openusd ovstorage::usd_resolver_core usd_m)
            add_test(NAME ovstorage_usd_resolver.python_write_message
                COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/python/test_write_message.py"
                    --bootstrap "$<TARGET_FILE:ovstorage_usd_resolver_python>"
                    --probe "$<TARGET_FILE:ovstorage_usd_resolver_python_write_message_probe>"
                    --plugin-resources "${CMAKE_CURRENT_BINARY_DIR}/resources"
                    --package-root "${CMAKE_CURRENT_BINARY_DIR}/python-write-message"
                    --usd-sdk "${OVS_USD_SDK_ROOT}")
            set_tests_properties(ovstorage_usd_resolver.python_write_message PROPERTIES TIMEOUT 60)
            if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
                set_tests_properties(ovstorage_usd_resolver.python_write_message PROPERTIES
                    ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd")
            endif()

            add_library(ovstorage_usd_resolver_python_local_form_routing_probe SHARED
                tests/python/local_form_routing_probe.cpp)
            target_compile_features(ovstorage_usd_resolver_python_local_form_routing_probe PRIVATE cxx_std_17)
            set_target_properties(ovstorage_usd_resolver_python_local_form_routing_probe PROPERTIES
                CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON)
            target_link_libraries(ovstorage_usd_resolver_python_local_form_routing_probe PRIVATE
                ovstorage_usd_resolver_openusd ovstorage::usd_resolver_core usd_m)
            # OpenUSD fixes the routing choice at construction, once per process.
            foreach(_ovs_py_routing_scenario default route)
                set(_ovs_py_routing_test ovstorage_usd_resolver.python_local_form_routing_${_ovs_py_routing_scenario})
                add_test(NAME ${_ovs_py_routing_test}
                    COMMAND "${Python3_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/tests/python/test_local_form_routing.py"
                        --bootstrap "$<TARGET_FILE:ovstorage_usd_resolver_python>"
                        --probe "$<TARGET_FILE:ovstorage_usd_resolver_python_local_form_routing_probe>"
                        --plugin-resources "${CMAKE_CURRENT_BINARY_DIR}/resources"
                        --package-root "${CMAKE_CURRENT_BINARY_DIR}/python-local-form-routing-${_ovs_py_routing_scenario}"
                        --usd-sdk "${OVS_USD_SDK_ROOT}"
                        --scenario "${_ovs_py_routing_scenario}")
                set_tests_properties(${_ovs_py_routing_test} PROPERTIES TIMEOUT 60)
                if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
                    set_tests_properties(${_ovs_py_routing_test} PROPERTIES
                        ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd")
                endif()
            endforeach()

            # The test aliases `http://` hosts to file roots, so it needs the
            # core provider and a build that advertises http.
            list(FIND _ovs_uri_schemes_normalized "http" _ovs_http_scheme_index)
            if(_ovs_ovstorage_plugin_dir AND NOT _ovs_http_scheme_index EQUAL -1)
                add_library(ovstorage_usd_resolver_python_default_storage_writes_probe SHARED
                    tests/python/default_storage_writes_probe.cpp)
                target_compile_features(ovstorage_usd_resolver_python_default_storage_writes_probe PRIVATE cxx_std_17)
                set_target_properties(ovstorage_usd_resolver_python_default_storage_writes_probe PROPERTIES
                    CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON)
                target_link_libraries(ovstorage_usd_resolver_python_default_storage_writes_probe PRIVATE usd_m)
                add_test(NAME ovstorage_usd_resolver.python_default_storage_writes
                    COMMAND "${Python3_EXECUTABLE}"
                        "${CMAKE_CURRENT_SOURCE_DIR}/tests/python/test_default_storage_writes.py"
                        --bootstrap "$<TARGET_FILE:ovstorage_usd_resolver_python>"
                        --probe "$<TARGET_FILE:ovstorage_usd_resolver_python_default_storage_writes_probe>"
                        --plugin-resources "${CMAKE_CURRENT_BINARY_DIR}/resources"
                        --package-root "${CMAKE_CURRENT_BINARY_DIR}/python-default-storage-writes"
                        --usd-sdk "${OVS_USD_SDK_ROOT}"
                        --ovstorage-plugins "${_ovs_ovstorage_plugin_dir}")
                set_tests_properties(ovstorage_usd_resolver.python_default_storage_writes PROPERTIES TIMEOUT 60)
                if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
                    set_tests_properties(ovstorage_usd_resolver.python_default_storage_writes PROPERTIES
                        ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd")
                endif()
            endif()
        endif()
    endif()

    # Threads::Threads is used by the loopback HTTP server helper the bridge
    # and OpenUSD HTTP smokes share.
    find_package(Threads REQUIRED)

    # Detection regression fixtures — fake SDK trees exercising every
    # layout / facade / lib+plugin combination the detection module handles.
    # No ovstorage sources are compiled. The test also checks the required-SDK
    # configure diagnostics for C++20-only and below-API-floor drops.
    set(_ovs_detect_fixture_root "${CMAKE_CURRENT_BINARY_DIR}/detect-fixtures")
    file(MAKE_DIRECTORY
        "${_ovs_detect_fixture_root}/legacy_full/include"
        "${_ovs_detect_fixture_root}/legacy_full/lib"
        "${_ovs_detect_fixture_root}/legacy_full/plugins"
        "${_ovs_detect_fixture_root}/release_archive/c-source/include"
        "${_ovs_detect_fixture_root}/release_archive/c-source/src"
        "${_ovs_detect_fixture_root}/release_archive/lib"
        "${_ovs_detect_fixture_root}/release_archive/plugins"
        "${_ovs_detect_fixture_root}/below_api_floor/c-source/include"
        "${_ovs_detect_fixture_root}/cxx20_only/c-source/include"
        "${_ovs_detect_fixture_root}/main_source/ovstorage-c-source/include"
        "${_ovs_detect_fixture_root}/main_source/ovstorage-c-source/src"
        "${_ovs_detect_fixture_root}/main_source_with_dist/ovstorage-c-source/include"
        "${_ovs_detect_fixture_root}/main_source_with_dist/ovstorage-c-source/src"
        "${_ovs_detect_fixture_root}/main_source_with_dist/dist/lib"
        "${_ovs_detect_fixture_root}/main_source_with_dist/dist/plugins"
        "${_ovs_detect_fixture_root}/empty_header_dir"
    )
    file(WRITE "${_ovs_detect_fixture_root}/legacy_full/include/ovstorage.hpp"
        "class Library { /* legacy 0.1 facade */ };\n")
    file(WRITE "${_ovs_detect_fixture_root}/legacy_full/lib/${CMAKE_SHARED_LIBRARY_PREFIX}ovstorage_capi${CMAKE_SHARED_LIBRARY_SUFFIX}" "")
    file(WRITE "${_ovs_detect_fixture_root}/legacy_full/plugins/${CMAKE_SHARED_LIBRARY_PREFIX}ovstorage_plugin_http${CMAKE_SHARED_LIBRARY_SUFFIX}" "")
    set(_ovs_cxx17_fixture [=[
#define OVSTORAGE_HAS_VERB_FIRST_NAMES 1
#include <optional>
#include <string>
struct ovstorage_access_ops_t { bool write; };
namespace ovstorage_cxx17 {
class Registry {};
struct Status { std::string code_name; };
class AccessDecision { public: bool allowed() const; ovstorage_access_ops_t denied_ops() const; std::optional<std::string> reason() const; };
template<class T> class Result { public: explicit operator bool() const; const Status& status() const; T& value(); };
class StackConfig {
public:
    static Result<StackConfig> from_toml_path(const std::string&);
    static Result<std::optional<StackConfig>> from_default_path();
};
class StackRef { public: void root_info_for(); Result<AccessDecision> check_access(const std::string&, ovstorage_access_ops_t) const; };
class Stack {
public:
    static Result<Stack> build(const StackConfig&, const Registry&);
};
class InfoView { public: std::optional<ovstorage_access_ops_t> effective_permissions() const; };
class LocalDelegate { public: InfoView info() const noexcept; };
enum class InfoFields : unsigned { none = 0, size = 1, mtime = 2, etag = 4, permissions = 0x20 };
constexpr InfoFields operator|(InfoFields lhs, InfoFields rhs) { return static_cast<InfoFields>(static_cast<unsigned>(lhs) | static_cast<unsigned>(rhs)); }
struct StatOptions { InfoFields fields = InfoFields::none; bool versioned_address = false; };
struct WriteOptions { std::optional<std::string> checkpoint_message; };
}
]=])
    file(WRITE "${_ovs_detect_fixture_root}/release_archive/c-source/include/ovstorage_cxx17.hpp"
        "${_ovs_cxx17_fixture}")
    file(WRITE "${_ovs_detect_fixture_root}/release_archive/lib/${CMAKE_SHARED_LIBRARY_PREFIX}ovstorage_capi${CMAKE_SHARED_LIBRARY_SUFFIX}" "")
    file(WRITE "${_ovs_detect_fixture_root}/release_archive/plugins/${CMAKE_SHARED_LIBRARY_PREFIX}ovstorage_plugin_http${CMAKE_SHARED_LIBRARY_SUFFIX}" "")
    file(WRITE "${_ovs_detect_fixture_root}/below_api_floor/c-source/include/ovstorage_cxx17.hpp"
        "namespace ovstorage_cxx17 {\nclass Registry {};\nclass StackConfig {};\nclass StackRef {};\nclass Stack {};\n}\n")
    file(WRITE "${_ovs_detect_fixture_root}/cxx20_only/c-source/include/ovstorage.hpp"
        "class Registry {};\nclass Plugin {};\nclass Stack {};\nclass LayerHandle {};\n")
    file(WRITE "${_ovs_detect_fixture_root}/main_source/ovstorage-c-source/include/ovstorage_cxx17.hpp"
        "${_ovs_cxx17_fixture}")
    file(WRITE "${_ovs_detect_fixture_root}/main_source_with_dist/ovstorage-c-source/include/ovstorage_cxx17.hpp"
        "${_ovs_cxx17_fixture}")
    file(WRITE "${_ovs_detect_fixture_root}/main_source_with_dist/dist/lib/${CMAKE_SHARED_LIBRARY_PREFIX}ovstorage_capi${CMAKE_SHARED_LIBRARY_SUFFIX}" "")
    file(WRITE "${_ovs_detect_fixture_root}/main_source_with_dist/dist/plugins/${CMAKE_SHARED_LIBRARY_PREFIX}ovstorage_plugin_http${CMAKE_SHARED_LIBRARY_SUFFIX}" "")
    add_test(
        NAME ovstorage_usd_resolver.detect_ovstorage_sdk
        COMMAND
            ${CMAKE_COMMAND}
            "-DOVS_DETECT_MODULE_PATH=${CMAKE_CURRENT_SOURCE_DIR}/cmake/DetectOvstorageSdk.cmake"
            "-DOVS_DETECT_FIXTURE_ROOT=${_ovs_detect_fixture_root}"
            "-DOVS_DETECT_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            "-DOVS_DETECT_GENERATOR=${CMAKE_GENERATOR}"
            "-DOVS_DETECT_CXX_COMPILER=${CMAKE_CXX_COMPILER}"
            "-DOVS_DETECT_CXX_COMPILER_ID=${CMAKE_CXX_COMPILER_ID}"
            "-DOVS_DETECT_CXX_COMPILER_VERSION=${CMAKE_CXX_COMPILER_VERSION}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/detect_ovstorage_sdk_test.cmake"
    )

    add_test(
        NAME ovstorage_usd_resolver.removed_uri_schemes_option
        COMMAND
            ${CMAKE_COMMAND}
            "-DOVS_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
            "-DOVS_GENERATOR=${CMAKE_GENERATOR}"
            "-DOVS_CXX_COMPILER=${CMAKE_CXX_COMPILER}"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/removed_uri_schemes_option_test.cmake"
    )
    set_tests_properties(ovstorage_usd_resolver.removed_uri_schemes_option PROPERTIES TIMEOUT 60)

    # OpenUSD SDK flavour detection against synthetic SDK trees; no USD build.
    add_test(
        NAME ovstorage_usd_resolver.detect_usd_sdk
        COMMAND
            ${CMAKE_COMMAND}
            "-DOVS_DETECT_USD_MODULE_PATH=${CMAKE_CURRENT_SOURCE_DIR}/cmake/DetectUsdSdk.cmake"
            "-DOVS_DETECT_USD_FIXTURE_ROOT=${_ovs_detect_fixture_root}/usd-sdk"
            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/detect_usd_sdk_test.cmake"
    )

    add_test(NAME ovstorage_usd_resolver.windows_core_exports_fixture
        COMMAND ${CMAKE_COMMAND} -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/windows_core_exports_fixture.cmake")
    if(WIN32)
        find_program(_ovs_dumpbin dumpbin)
        if(_ovs_dumpbin)
            add_test(
                NAME ovstorage_usd_resolver.core_ovstorage_exports
                COMMAND ${CMAKE_COMMAND}
                    "-DOVS_LIBRARY=$<TARGET_FILE:ovstorage_usd_resolver_core>"
                    "-DOVS_DUMPBIN=${_ovs_dumpbin}"
                    "-DOVS_EXPECTED_EXPORTS=${CMAKE_CURRENT_SOURCE_DIR}/tests/exports/ovstorage_usd_resolver_core_windows.txt"
                    -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/windows_core_exports_test.cmake"
            )
        endif()
    endif()
    if((CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_READELF) OR (WIN32 AND _ovs_dumpbin))
        add_test(
            NAME ovstorage_usd_resolver.core_dependencies
            COMMAND ${CMAKE_COMMAND}
                "-DOVS_LIBRARY=$<TARGET_FILE:ovstorage_usd_resolver_core>"
                "-DOVS_READELF=${CMAKE_READELF}"
                "-DOVS_DUMPBIN=${_ovs_dumpbin}"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/core_dependencies_test.cmake"
        )
    endif()

    # macOS stays hidden-visibility only (not a qualified binary platform).
    # Windows checks the full core export table above and links the CLI and tests through the import library.
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_NM)
        # Exercise the version script with deliberately default-visible symbols
        # outside the inventory, without adding them to a production library.
        add_library(ovstorage_usd_resolver_export_policy_fixture SHARED
            tests/cmake/resolver_exports_fixture.cpp)
        target_compile_features(ovstorage_usd_resolver_export_policy_fixture PRIVATE cxx_std_17)
        target_include_directories(ovstorage_usd_resolver_export_policy_fixture PRIVATE include)
        set_target_properties(ovstorage_usd_resolver_export_policy_fixture PROPERTIES
            DEFINE_SYMBOL OVS_USD_RESOLVER_CORE_EXPORTS)
        target_link_options(ovstorage_usd_resolver_export_policy_fixture PRIVATE
            "LINKER:--version-script=${CMAKE_CURRENT_SOURCE_DIR}/src/resolver_exports.map")
        set_property(TARGET ovstorage_usd_resolver_export_policy_fixture APPEND PROPERTY LINK_DEPENDS
            "${CMAKE_CURRENT_SOURCE_DIR}/src/resolver_exports.map")
        file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/exported_symbols_allowlist.txt"
            "^ovstorage::usd_resolver::hasUriScheme\\(\n")
        add_test(
            NAME ovstorage_usd_resolver.exported_symbols_allowlist
            COMMAND ${CMAKE_COMMAND}
                "-DOVS_NM=${CMAKE_NM}"
                "-DOVS_LIBRARY=$<TARGET_FILE:ovstorage_usd_resolver_export_policy_fixture>"
                "-DOVS_EXPECTED_EXPORTS=${CMAKE_CURRENT_BINARY_DIR}/exported_symbols_allowlist.txt"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/exported_symbols_test.cmake"
        )
        add_test(
            NAME ovstorage_usd_resolver.exported_symbols_core
            COMMAND ${CMAKE_COMMAND}
                "-DOVS_NM=${CMAKE_NM}"
                "-DOVS_LIBRARY=$<TARGET_FILE:ovstorage_usd_resolver_core>"
                "-DOVS_EXPECTED_EXPORTS=${CMAKE_CURRENT_SOURCE_DIR}/tests/exports/ovstorage_usd_resolver_core.txt"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/exported_symbols_test.cmake"
        )
        if(TARGET ovstorage_usd_resolver_python)
            add_test(
                NAME ovstorage_usd_resolver.exported_symbols_python
                COMMAND ${CMAKE_COMMAND}
                    "-DOVS_NM=${CMAKE_NM}"
                    "-DOVS_LIBRARY=$<TARGET_FILE:ovstorage_usd_resolver_python>"
                    "-DOVS_EXPECTED_EXPORTS=${CMAKE_CURRENT_SOURCE_DIR}/tests/exports/ovstorage_usd_resolver_python.txt"
                    -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/exported_symbols_test.cmake"
            )
        endif()
    elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        message(WARNING
            "CMAKE_NM is unavailable; skipping the Linux exported_symbols_* tests. "
            "Set CMAKE_NM to a compatible nm executable to enable export validation.")
    endif()

    # Verify the release compiler flags even without an ovstorage/USD SDK.
    include(cmake/WheelPathMapping.cmake)
    file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/path mapping fixture/diagnostic.h"
        "inline const char* header_source_path() { return __FILE__; }\n")
    add_executable(ovstorage_usd_resolver_wheel_path_mapping_tests
        tests/unit/wheel_path_mapping_tests.cpp)
    target_include_directories(ovstorage_usd_resolver_wheel_path_mapping_tests PRIVATE
        "${CMAKE_CURRENT_BINARY_DIR}/path mapping fixture")
    target_compile_features(ovstorage_usd_resolver_wheel_path_mapping_tests PRIVATE cxx_std_17)
    ovs_map_wheel_source_path(ovstorage_usd_resolver_wheel_path_mapping_tests
        "${PROJECT_SOURCE_DIR}" "resolver")
    ovs_map_wheel_source_path(ovstorage_usd_resolver_wheel_path_mapping_tests
        "${PROJECT_BINARY_DIR}" "build")
    ovs_map_wheel_source_path(ovstorage_usd_resolver_wheel_path_mapping_tests
        "${CMAKE_CURRENT_BINARY_DIR}/path mapping fixture" "dependency")
    add_test(NAME ovstorage_usd_resolver.wheel_path_mapping
        COMMAND ovstorage_usd_resolver_wheel_path_mapping_tests)
    ovs_map_wheel_pdb_path(ovstorage_usd_resolver_wheel_path_mapping_tests)
    # On macOS, ld64 writes absolute object paths into N_OSO stabs in debug
    # builds. No native package is qualified there.
    if(NOT APPLE)
        # Build-tree native targets have legitimate build and SDK directories
        # in their RPATHs. Scan the fixture here; qualify scans installed binaries.
        add_test(NAME ovstorage_usd_resolver.wheel_path_mapping_binary
            COMMAND ${CMAKE_COMMAND}
                "-DOVS_BINARY=$<TARGET_FILE:ovstorage_usd_resolver_wheel_path_mapping_tests>"
                "-DOVS_SOURCE_DIR=${PROJECT_SOURCE_DIR}"
                "-DOVS_BINARY_DIR=${PROJECT_BINARY_DIR}"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/binary_path_scan.cmake")
    endif()

    add_executable(ovstorage_usd_resolver_support_platform_tests tests/unit/support_platform_tests.cpp)
    target_include_directories(ovstorage_usd_resolver_support_platform_tests PRIVATE tests)
    target_compile_features(ovstorage_usd_resolver_support_platform_tests PRIVATE cxx_std_17)
    target_link_libraries(ovstorage_usd_resolver_support_platform_tests PRIVATE Threads::Threads)
    add_test(NAME ovstorage_usd_resolver.support_platform COMMAND ovstorage_usd_resolver_support_platform_tests)
    set_tests_properties(ovstorage_usd_resolver.support_platform PROPERTIES TIMEOUT 90)

    add_executable(ovstorage_usd_resolver_platform_tests tests/unit/platform_tests.cpp)
    target_include_directories(ovstorage_usd_resolver_platform_tests PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_compile_features(ovstorage_usd_resolver_platform_tests PRIVATE cxx_std_17)
    target_link_libraries(ovstorage_usd_resolver_platform_tests PRIVATE Threads::Threads)
    add_test(NAME ovstorage_usd_resolver.platform
        COMMAND ovstorage_usd_resolver_platform_tests)

    add_executable(ovstorage_usd_resolver_fake_lease_tests tests/unit/fake_lease_tests.cpp)
    target_include_directories(ovstorage_usd_resolver_fake_lease_tests PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/tests")
    target_compile_features(ovstorage_usd_resolver_fake_lease_tests PRIVATE cxx_std_17)
    target_link_libraries(ovstorage_usd_resolver_fake_lease_tests PRIVATE
        ovstorage::usd_resolver_core Threads::Threads)
    add_test(NAME ovstorage_usd_resolver.fake_lease
        COMMAND ovstorage_usd_resolver_fake_lease_tests)
    set_tests_properties(ovstorage_usd_resolver.fake_lease PROPERTIES TIMEOUT 120)

    add_executable(ovstorage_usd_resolver_identifier_unit_tests
        tests/unit/identifier_tests.cpp
    )
    target_include_directories(ovstorage_usd_resolver_identifier_unit_tests
        PRIVATE
            ${CMAKE_CURRENT_BINARY_DIR}/generated
    )
    target_link_libraries(ovstorage_usd_resolver_identifier_unit_tests
        PRIVATE
            ovstorage::usd_resolver_core
    )
    add_test(
        NAME ovstorage_usd_resolver.identifier
        COMMAND ovstorage_usd_resolver_identifier_unit_tests
    )

    # `file_root` helpers are inline in `src/file_root.hpp`, so the
    # tests need `src/` on the include path.
    add_executable(ovstorage_usd_resolver_file_root_tests
        tests/unit/file_root_tests.cpp
    )
    target_include_directories(ovstorage_usd_resolver_file_root_tests
        PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/src"
    )
    target_compile_features(ovstorage_usd_resolver_file_root_tests PRIVATE cxx_std_17)
    add_test(
        NAME ovstorage_usd_resolver.file_root
        COMMAND ovstorage_usd_resolver_file_root_tests
    )

    add_executable(ovstorage_usd_resolver_json_subset_tests
        tests/unit/json_subset_tests.cpp
        src/capi/json_subset.cpp
    )
    target_include_directories(ovstorage_usd_resolver_json_subset_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    add_test(NAME ovstorage_usd_resolver.json_subset COMMAND ovstorage_usd_resolver_json_subset_tests)

    add_executable(ovstorage_usd_resolver_build_info_tests
        tests/unit/build_info_tests.cpp
        src/capi/build_info.cpp
        src/capi/json_subset.cpp
    )
    target_include_directories(ovstorage_usd_resolver_build_info_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    add_test(NAME ovstorage_usd_resolver.build_info COMMAND ovstorage_usd_resolver_build_info_tests)

    add_library(ovstorage_usd_resolver_process_modules_fixture SHARED tests/unit/process_modules_fixture.cpp)
    set_target_properties(ovstorage_usd_resolver_process_modules_fixture PROPERTIES OUTPUT_NAME ProcessModulesFixture)
    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        target_link_options(ovstorage_usd_resolver_process_modules_fixture PRIVATE "LINKER:--build-id")
    endif()
    add_executable(ovstorage_usd_resolver_process_modules_tests
        tests/unit/process_modules_tests.cpp
        src/capi/build_identity.cpp
        src/capi/process_modules.cpp
    )
    target_include_directories(ovstorage_usd_resolver_process_modules_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
    target_link_libraries(ovstorage_usd_resolver_process_modules_tests PRIVATE ${_ovs_process_module_libraries})
    add_dependencies(ovstorage_usd_resolver_process_modules_tests ovstorage_usd_resolver_process_modules_fixture)
    add_test(NAME ovstorage_usd_resolver.process_modules
        COMMAND ovstorage_usd_resolver_process_modules_tests $<TARGET_FILE:ovstorage_usd_resolver_process_modules_fixture>)

    # The chained primary type's local identifier forms are inline in
    # `src/local_identifier.hpp`; it needs the core library's identifier
    # helpers.
    add_executable(ovstorage_usd_resolver_local_identifier_tests
        tests/unit/local_identifier_tests.cpp
    )
    target_include_directories(ovstorage_usd_resolver_local_identifier_tests
        PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/src"
    )
    target_compile_features(ovstorage_usd_resolver_local_identifier_tests PRIVATE cxx_std_17)
    target_link_libraries(ovstorage_usd_resolver_local_identifier_tests PRIVATE ovstorage::usd_resolver_core)
    add_test(
        NAME ovstorage_usd_resolver.local_identifier
        COMMAND ovstorage_usd_resolver_local_identifier_tests
    )

    # The Resolve-existence cache's entries are inline in
    # `src/resolve_existence_cache.hpp`; the stat result type they hold needs
    # the core library.
    add_executable(ovstorage_usd_resolver_resolve_existence_cache_tests
        tests/unit/resolve_existence_cache_tests.cpp
    )
    target_include_directories(ovstorage_usd_resolver_resolve_existence_cache_tests
        PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/src"
    )
    target_compile_features(ovstorage_usd_resolver_resolve_existence_cache_tests PRIVATE cxx_std_17)
    target_link_libraries(ovstorage_usd_resolver_resolve_existence_cache_tests
        PRIVATE ovstorage::usd_resolver_core)
    add_test(
        NAME ovstorage_usd_resolver.resolve_existence_cache
        COMMAND ovstorage_usd_resolver_resolve_existence_cache_tests
    )

    add_executable(ovstorage_usd_resolver_configuration_tests
        tests/unit/configuration_tests.cpp
    )
    target_include_directories(ovstorage_usd_resolver_configuration_tests
        PRIVATE
            ${CMAKE_CURRENT_BINARY_DIR}/generated
    )
    target_link_libraries(ovstorage_usd_resolver_configuration_tests
        PRIVATE
            ovstorage::usd_resolver_core
    )
    add_test(
        NAME ovstorage_usd_resolver.configuration
        COMMAND ovstorage_usd_resolver_configuration_tests
    )

    add_executable(ovstorage_usd_resolver_materialized_asset_tests
        tests/unit/materialized_asset_tests.cpp
    )
    target_link_libraries(ovstorage_usd_resolver_materialized_asset_tests
        PRIVATE
            ovstorage::usd_resolver_core
    )
    add_test(
        NAME ovstorage_usd_resolver.materialized_asset
        COMMAND ovstorage_usd_resolver_materialized_asset_tests
    )

    add_executable(ovstorage_usd_resolver_storage_bridge_tests
        tests/unit/storage_bridge_tests.cpp
    )
    target_link_libraries(ovstorage_usd_resolver_storage_bridge_tests
        PRIVATE
            ovstorage::usd_resolver_core
    )
    add_test(
        NAME ovstorage_usd_resolver.storage_bridge
        COMMAND ovstorage_usd_resolver_storage_bridge_tests
    )

    add_executable(ovstorage_usd_resolver_storage_tests
        tests/unit/storage_tests.cpp
    )
    target_link_libraries(ovstorage_usd_resolver_storage_tests
        PRIVATE
            ovstorage::usd_resolver_core
            Threads::Threads
    )
    add_test(
        NAME ovstorage_usd_resolver.storage
        COMMAND ovstorage_usd_resolver_storage_tests
    )
    set_tests_properties(ovstorage_usd_resolver.storage PROPERTIES TIMEOUT 60)

    add_executable(ovstorage_usd_resolver_plug_info_tests
        tests/unit/plug_info_tests.cpp
    )
    target_compile_features(ovstorage_usd_resolver_plug_info_tests PRIVATE cxx_std_17)
    target_compile_definitions(ovstorage_usd_resolver_plug_info_tests
        PRIVATE
            OVS_USD_RESOLVER_PLUG_INFO_TEMPLATE="${CMAKE_CURRENT_SOURCE_DIR}/resources/plugInfo.json.in"
            OVS_USD_RESOLVER_PLUG_INFO_CONFIGURED="${CMAKE_CURRENT_BINARY_DIR}/resources/plugInfo.json"
    )
    add_test(
        NAME ovstorage_usd_resolver.plug_info
        COMMAND ovstorage_usd_resolver_plug_info_tests
    )

    # Resolve diagnostics redact invalid arguments in SDK-free and SDK-on builds.
    add_test(
        NAME ovstorage_usd_resolver.cli_resolve_error_redaction
        COMMAND
            ${CMAKE_COMMAND}
            "-DOVS_CLI_EXECUTABLE=$<TARGET_FILE:ovstorage_usd_resolver_cli>"
            -P
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/no_sdk/cli_resolve_error_redaction.cmake"
    )
    if(_ovs_ovstorage_lib_dir)
        set_tests_properties(ovstorage_usd_resolver.cli_resolve_error_redaction PROPERTIES
            ENVIRONMENT "LD_LIBRARY_PATH=${_ovs_ovstorage_lib_dir}"
        )
    endif()

    add_test(
        NAME ovstorage_usd_resolver.cli_help
        COMMAND $<TARGET_FILE:ovstorage_usd_resolver_cli> --help
    )
    set_tests_properties(ovstorage_usd_resolver.cli_help PROPERTIES
        PASS_REGULAR_EXPRESSION "ovstorage-usd-resolver resolve"
    )

    # Parser errors have the same JSON contract with or without either SDK.
    add_test(
        NAME ovstorage_usd_resolver.cli_json_argument_errors
        COMMAND
            ${CMAKE_COMMAND}
            "-DOVS_CLI_EXECUTABLE=$<TARGET_FILE:ovstorage_usd_resolver_cli>"
            -P
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/no_sdk/cli_json_argument_errors.cmake"
    )
    if(_ovs_ovstorage_lib_dir)
        set_tests_properties(ovstorage_usd_resolver.cli_json_argument_errors PROPERTIES
            ENVIRONMENT "LD_LIBRARY_PATH=${_ovs_ovstorage_lib_dir}"
        )
    endif()

    # Exercise CLI normalization with the first scheme in the fixed core list.
    list(GET _ovs_uri_schemes_normalized 0 _ovs_cli_test_scheme)
    string(TOUPPER "${_ovs_cli_test_scheme}" _ovs_cli_test_scheme_upper)

    # Select a syntactically valid scheme outside the CLI's core list.
    set(_ovs_cli_unadvertised_scheme "ovs-unclaimed")
    list(FIND _ovs_uri_schemes_normalized
        "${_ovs_cli_unadvertised_scheme}" _ovs_cli_unadvertised_scheme_index)
    while(NOT _ovs_cli_unadvertised_scheme_index EQUAL -1)
        string(APPEND _ovs_cli_unadvertised_scheme "x")
        list(FIND _ovs_uri_schemes_normalized
            "${_ovs_cli_unadvertised_scheme}" _ovs_cli_unadvertised_scheme_index)
    endwhile()

    # `PASS_REGULAR_EXPRESSION` treats its value as a regex, so escape URI
    # scheme metacharacters (`+`, `.`, `-`) that appear literally in
    # `custom+v1.2`-style schemes. Backslashes in the CMake string then
    # reach CTest as regex-escaped literals.
    string(REGEX REPLACE "([+.\\-])" "\\\\\\1" _ovs_cli_test_scheme_regex "${_ovs_cli_test_scheme}")

    add_test(
        NAME ovstorage_usd_resolver.cli_resolve_remote_json
        COMMAND
            $<TARGET_FILE:ovstorage_usd_resolver_cli>
            resolve
            "${_ovs_cli_test_scheme_upper}://EXAMPLE.COM/assets/../robot.usd"
            --json
    )
    set_tests_properties(ovstorage_usd_resolver.cli_resolve_remote_json PROPERTIES
        PASS_REGULAR_EXPRESSION "\"normalized\": \"${_ovs_cli_test_scheme_regex}://example.com/robot.usd\""
    )

    add_test(
        NAME ovstorage_usd_resolver.cli_resolve_relative_base_json
        COMMAND
            $<TARGET_FILE:ovstorage_usd_resolver_cli>
            resolve
            ../textures/albedo.png
            --base
            "${_ovs_cli_test_scheme}://example.com/assets/scene/root.usd:SDF_FORMAT_ARGS:target=default"
            --json
    )
    set_tests_properties(ovstorage_usd_resolver.cli_resolve_relative_base_json PROPERTIES
        PASS_REGULAR_EXPRESSION "\"normalized\": \"${_ovs_cli_test_scheme_regex}://example.com/assets/textures/albedo.png\""
    )

    add_test(
        NAME ovstorage_usd_resolver.cli_resolve_root_relative_base_json
        COMMAND
            $<TARGET_FILE:ovstorage_usd_resolver_cli>
            resolve
            /textures/albedo.png
            --base
            "${_ovs_cli_test_scheme}://bucket/path/root.usd"
            --json
    )
    set_tests_properties(ovstorage_usd_resolver.cli_resolve_root_relative_base_json PROPERTIES
        PASS_REGULAR_EXPRESSION "\"normalized\": \"${_ovs_cli_test_scheme_regex}://bucket/textures/albedo\\.png\".*\"owner\": \"ovstorage\""
    )

    add_test(
        NAME ovstorage_usd_resolver.cli_resolve_query_base_json
        COMMAND
            $<TARGET_FILE:ovstorage_usd_resolver_cli>
            resolve
            "?new"
            --base
            "${_ovs_cli_test_scheme}://bucket/path/root.usd?old"
            --json
    )
    set_tests_properties(ovstorage_usd_resolver.cli_resolve_query_base_json PROPERTIES
        PASS_REGULAR_EXPRESSION "\"normalized\": \"${_ovs_cli_test_scheme_regex}://bucket/path/root\\.usd\\?new\".*\"owner\": \"ovstorage\""
    )

    add_test(
        NAME ovstorage_usd_resolver.cli_doctor_json
        COMMAND
            $<TARGET_FILE:ovstorage_usd_resolver_cli>
            doctor
            --json
    )
    set_tests_properties(ovstorage_usd_resolver.cli_doctor_json PROPERTIES
        PASS_REGULAR_EXPRESSION "\"command\": \"doctor\""
    )

    add_test(
        NAME ovstorage_usd_resolver.cli_doctor_non_core_scheme
        COMMAND $<TARGET_FILE:ovstorage_usd_resolver_cli>
            doctor --uri omniverse://example.com/Projects/scene.usda --json
    )
    set_tests_properties(ovstorage_usd_resolver.cli_doctor_non_core_scheme PROPERTIES
        PASS_REGULAR_EXPRESSION
            "\"scheme\": \"omniverse\".*\"owner\": \"default\".*\"status\": \"skipped\".*The CLI probes only its core remote schemes.*through matching storage routes"
    )

    # `cli_stack_config_doctor` below covers bridge construction through
    # ovstorage's StackConfig loader plus routed and unrouted URIs.

    # SDK builds verify primary resolver selection. The no-OpenUSD CLI
    # reports the discovery check as skipped.
    if(OVS_USD_RESOLVER_BUILD_OPENUSD_PLUGIN)
        add_test(
            NAME ovstorage_usd_resolver.cli_doctor_openusd_plugin_discovery_json
            COMMAND
                $<TARGET_FILE:ovstorage_usd_resolver_cli>
                doctor
                --json
        )
        set_tests_properties(ovstorage_usd_resolver.cli_doctor_openusd_plugin_discovery_json PROPERTIES
            PASS_REGULAR_EXPRESSION
                "OpenUSD discovered OvStorageUsdPrimaryResolver and selected it as its primary resolver"
            ENVIRONMENT
                "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
        )
        add_test(
            NAME ovstorage_usd_resolver.cli_doctor_openusd_primary_unavailable
            COMMAND ${CMAKE_COMMAND}
                "-DOVS_EXPECT_FAILURE_EXECUTABLE=$<TARGET_FILE:ovstorage_usd_resolver_cli>"
                "-DOVS_EXPECT_FAILURE_ARGS=doctor;--json"
                "-DOVS_EXPECT_FAILURE_EXIT_CODE=3"
                "-DOVS_EXPECT_FAILURE_REGEX=\"code\": \"openusd_primary_unavailable\".*\"category\": \"configuration\".*selected ArDefaultResolver"
                -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ExpectCommandFailure.cmake"
        )
        set_tests_properties(ovstorage_usd_resolver.cli_doctor_openusd_primary_unavailable PROPERTIES
            ENVIRONMENT "PXR_AR_DISABLE_PLUGIN_RESOLVER=1;LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
        )
    else()
        add_test(
            NAME ovstorage_usd_resolver.cli_doctor_openusd_plugin_discovery_json
            COMMAND
                $<TARGET_FILE:ovstorage_usd_resolver_cli>
                doctor
                --json
        )
        set_tests_properties(ovstorage_usd_resolver.cli_doctor_openusd_plugin_discovery_json PROPERTIES
            PASS_REGULAR_EXPRESSION
                "CLI was built without the OpenUSD plugin"
        )
    endif()

    if(TARGET ovstorage_usd_resolver_ovstorage_bridge)
        # CLI bridge construction is covered through the public StackConfig
        # path in `stack_config_bridge` and `cli_stack_config_doctor` below.

        # `benchmark` requires a URI identifier; invoking it bare must
        # land in the `resolver` category (CLI-side input validation)
        # so callers can distinguish user error from backend failures.
        add_test(
            NAME ovstorage_usd_resolver.cli_benchmark_missing_url
            COMMAND
                ${CMAKE_COMMAND}
                "-DOVS_EXPECT_FAILURE_EXECUTABLE=$<TARGET_FILE:ovstorage_usd_resolver_cli>"
                "-DOVS_EXPECT_FAILURE_ARGS=benchmark;--json"
                "-DOVS_EXPECT_FAILURE_REGEX=\"code\": \"invalid_input\""
                -P
                "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ExpectCommandFailure.cmake"
        )
        if(_ovs_ovstorage_lib_dir)
            set_tests_properties(ovstorage_usd_resolver.cli_benchmark_missing_url PROPERTIES
                ENVIRONMENT "LD_LIBRARY_PATH=${_ovs_ovstorage_lib_dir}"
            )
        endif()

        # `--runs` must be a positive integer. This guards the aggregate
        # invariant that percentile stats are only meaningful over at
        # least one successful run.
        add_test(
            NAME ovstorage_usd_resolver.cli_benchmark_invalid_runs
            COMMAND
                ${CMAKE_COMMAND}
                "-DOVS_EXPECT_FAILURE_EXECUTABLE=$<TARGET_FILE:ovstorage_usd_resolver_cli>"
                "-DOVS_EXPECT_FAILURE_ARGS=benchmark;${_ovs_cli_test_scheme}://example.com/root.usd;--json;--runs;0"
                "-DOVS_EXPECT_FAILURE_REGEX=\"code\": \"invalid_input\""
                -P
                "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ExpectCommandFailure.cmake"
        )
        if(_ovs_ovstorage_lib_dir)
            set_tests_properties(ovstorage_usd_resolver.cli_benchmark_invalid_runs PROPERTIES
                ENVIRONMENT "LD_LIBRARY_PATH=${_ovs_ovstorage_lib_dir}"
            )
        endif()

        # Package members are not standalone provider objects. The CLI must
        # reject one before bridge construction or any storage operation.
        add_test(
            NAME ovstorage_usd_resolver.cli_put_rejects_package_inner
            COMMAND
                ${CMAKE_COMMAND}
                "-DOVS_EXPECT_FAILURE_EXECUTABLE=$<TARGET_FILE:ovstorage_usd_resolver_cli>"
                "-DOVS_EXPECT_FAILURE_ARGS=put;missing.usda;${_ovs_cli_test_scheme}://example.com/archive.usdz[scene/root.usda];--json"
                "-DOVS_EXPECT_FAILURE_REGEX=package-inner"
                -P
                "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ExpectCommandFailure.cmake"
        )
        if(_ovs_ovstorage_lib_dir)
            set_tests_properties(ovstorage_usd_resolver.cli_put_rejects_package_inner PROPERTIES
                ENVIRONMENT "LD_LIBRARY_PATH=${_ovs_ovstorage_lib_dir}"
            )
        endif()
    else()
        add_test(
            NAME ovstorage_usd_resolver.cli_materialize_requires_ovstorage
            COMMAND
                ${CMAKE_COMMAND}
                "-DOVS_EXPECT_FAILURE_EXECUTABLE=$<TARGET_FILE:ovstorage_usd_resolver_cli>"
                "-DOVS_EXPECT_FAILURE_ARGS=materialize;${_ovs_cli_test_scheme}://example.com/root.usd;--out;${CMAKE_CURRENT_BINARY_DIR}/cli-materialize-output/root.usda;--json"
                "-DOVS_EXPECT_FAILURE_REGEX=\"code\": \"ovstorage_unavailable\""
                -P
                "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ExpectCommandFailure.cmake"
        )
        # No-SDK put reports ovstorage_unavailable, matching the
        # storage's fail-closed contract when no concrete bridge is
        # configured.
        set(_ovs_cli_put_nosdk_fixture "${CMAKE_CURRENT_BINARY_DIR}/cli-put-nosdk-fixture.usda")
        file(WRITE "${_ovs_cli_put_nosdk_fixture}" "#usda 1.0\n")
        add_test(
            NAME ovstorage_usd_resolver.cli_error_taxonomy
            COMMAND
                ${CMAKE_COMMAND}
                "-DOVS_CLI_EXECUTABLE=$<TARGET_FILE:ovstorage_usd_resolver_cli>"
                "-DOVS_CLI_ADVERTISED_SCHEME=${_ovs_cli_test_scheme}"
                "-DOVS_CLI_UNADVERTISED_SCHEME=${_ovs_cli_unadvertised_scheme}"
                "-DOVS_CLI_PUT_FIXTURE=${_ovs_cli_put_nosdk_fixture}"
                "-DOVS_CLI_OUTPUT_PATH=${CMAKE_CURRENT_BINARY_DIR}/cli-taxonomy-output.usda"
                -P
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/no_sdk/cli_error_taxonomy.cmake"
        )
        add_test(
            NAME ovstorage_usd_resolver.cli_put_requires_ovstorage
            COMMAND
                ${CMAKE_COMMAND}
                "-DOVS_EXPECT_FAILURE_EXECUTABLE=$<TARGET_FILE:ovstorage_usd_resolver_cli>"
                "-DOVS_EXPECT_FAILURE_ARGS=put;${_ovs_cli_put_nosdk_fixture};${_ovs_cli_test_scheme}://example.com/target.usda;--json"
                "-DOVS_EXPECT_FAILURE_REGEX=\"code\": \"ovstorage_unavailable\""
                -P
                "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ExpectCommandFailure.cmake"
        )
        add_test(
            NAME ovstorage_usd_resolver.cli_doctor_uri_requires_ovstorage
            COMMAND
                ${CMAKE_COMMAND}
                "-DOVS_EXPECT_FAILURE_EXECUTABLE=$<TARGET_FILE:ovstorage_usd_resolver_cli>"
                "-DOVS_EXPECT_FAILURE_ARGS=doctor;--uri;${_ovs_cli_test_scheme}://example.com/root.usd;--json"
                "-DOVS_EXPECT_FAILURE_REGEX=\"code\": \"ovstorage_unavailable\""
                -P
                "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ExpectCommandFailure.cmake"
        )
        # The error object carries a category so callers can route
        # error kinds without parsing message text. no-SDK builds
        # classify missing bridge as a configuration error.
        add_test(
            NAME ovstorage_usd_resolver.cli_doctor_error_category
            COMMAND
                ${CMAKE_COMMAND}
                "-DOVS_EXPECT_FAILURE_EXECUTABLE=$<TARGET_FILE:ovstorage_usd_resolver_cli>"
                "-DOVS_EXPECT_FAILURE_ARGS=doctor;--uri;${_ovs_cli_test_scheme}://example.com/root.usd;--json"
                "-DOVS_EXPECT_FAILURE_REGEX=\"category\": \"configuration\""
                -P
                "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ExpectCommandFailure.cmake"
        )
        # `trace` unambiguously requires the ovstorage bridge. no-SDK
        # builds must reject it cleanly.
        add_test(
            NAME ovstorage_usd_resolver.cli_trace_requires_ovstorage
            COMMAND
                ${CMAKE_COMMAND}
                "-DOVS_EXPECT_FAILURE_EXECUTABLE=$<TARGET_FILE:ovstorage_usd_resolver_cli>"
                "-DOVS_EXPECT_FAILURE_ARGS=trace;${_ovs_cli_test_scheme}://example.com/root.usd;--json"
                "-DOVS_EXPECT_FAILURE_REGEX=\"code\": \"ovstorage_unavailable\""
                -P
                "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ExpectCommandFailure.cmake"
        )
        # `benchmark` also requires the ovstorage bridge — no-SDK builds
        # must return ovstorage_unavailable in the `configuration`
        # category, matching the pattern for `trace` and `put`.
        add_test(
            NAME ovstorage_usd_resolver.cli_benchmark_requires_ovstorage
            COMMAND
                ${CMAKE_COMMAND}
                "-DOVS_EXPECT_FAILURE_EXECUTABLE=$<TARGET_FILE:ovstorage_usd_resolver_cli>"
                "-DOVS_EXPECT_FAILURE_ARGS=benchmark;${_ovs_cli_test_scheme}://example.com/root.usd;--json"
                "-DOVS_EXPECT_FAILURE_REGEX=\"code\": \"ovstorage_unavailable\""
                -P
                "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ExpectCommandFailure.cmake"
        )
    endif()

    if(TARGET ovstorage_usd_resolver_ovstorage_bridge)
        # Host-provided `LayerHandle` construction path.
        add_executable(ovstorage_usd_resolver_error_identity_smoke
            tests/openusd/error_identity_smoke.cpp)
        target_include_directories(ovstorage_usd_resolver_error_identity_smoke
            PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
        target_link_libraries(ovstorage_usd_resolver_error_identity_smoke
            PRIVATE ovstorage::usd_resolver_ovstorage_bridge)
        add_test(NAME ovstorage_usd_resolver.error_identity
            COMMAND ovstorage_usd_resolver_error_identity_smoke)

        # This smoke builds an `ovstorage_cxx17::Stack` locally and hands it in via
        # `OvStorageBridgeOptions::layerHandle`, and exercises stat / read
        # / materialize. See tests/openusd/host_layer_handle_smoke.cpp for
        # the gate mapping. SDK-on only: the smoke touches ovstorage_cxx17.hpp
        # directly to compose the Stack, so it can only build when the
        # bridge target exists.
        add_executable(ovstorage_usd_resolver_host_layer_handle_smoke
            tests/openusd/host_layer_handle_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_host_layer_handle_smoke PRIVATE cxx_std_17)
        target_include_directories(ovstorage_usd_resolver_host_layer_handle_smoke
            PRIVATE
                "${CMAKE_CURRENT_SOURCE_DIR}/tests"
        )
        target_link_libraries(ovstorage_usd_resolver_host_layer_handle_smoke
            PRIVATE
                ovstorage::usd_resolver_ovstorage_bridge
                Threads::Threads
        )
        set_target_properties(ovstorage_usd_resolver_host_layer_handle_smoke PROPERTIES
            BUILD_RPATH "${_ovs_ovstorage_lib_dir}"
        )
        add_test(
            NAME ovstorage_usd_resolver.host_layer_handle
            COMMAND
                ovstorage_usd_resolver_host_layer_handle_smoke
        )

        # Pin the public bridge contract before changing SDK wrappers.
        add_executable(ovstorage_usd_resolver_bridge_contract_smoke
            tests/openusd/ovstorage_bridge_contract_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_bridge_contract_smoke PRIVATE cxx_std_17)
        target_include_directories(ovstorage_usd_resolver_bridge_contract_smoke
            PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/tests"
        )
        target_link_libraries(ovstorage_usd_resolver_bridge_contract_smoke
            PRIVATE
                ovstorage::usd_resolver_ovstorage_bridge
                Threads::Threads
        )
        set_target_properties(ovstorage_usd_resolver_bridge_contract_smoke PROPERTIES
            BUILD_RPATH "${_ovs_ovstorage_lib_dir}"
        )
        add_test(
            NAME ovstorage_usd_resolver.bridge_contract
            COMMAND ovstorage_usd_resolver_bridge_contract_smoke
        )

        # Per-address permissions through the built-in file backend; no OpenUSD needed.
        add_executable(ovstorage_usd_resolver_ovstorage_write_access_smoke
            tests/openusd/ovstorage_write_access_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_ovstorage_write_access_smoke PRIVATE cxx_std_17)
        target_include_directories(ovstorage_usd_resolver_ovstorage_write_access_smoke
            PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/tests"
        )
        target_link_libraries(ovstorage_usd_resolver_ovstorage_write_access_smoke
            PRIVATE
                ovstorage::usd_resolver_ovstorage_bridge
                Threads::Threads
        )
        set_target_properties(ovstorage_usd_resolver_ovstorage_write_access_smoke PROPERTIES
            BUILD_RPATH "${_ovs_ovstorage_lib_dir}"
        )
        add_test(
            NAME ovstorage_usd_resolver.ovstorage_write_access
            COMMAND ovstorage_usd_resolver_ovstorage_write_access_smoke
        )

        # Declarative construction path. This uses the same public
        # OvStorageBridgeOptions::configPath route as the CLI but needs no
        # external plugin because the deterministic fixture uses ovstorage's
        # built-in file backend.
        add_executable(ovstorage_usd_resolver_stack_config_bridge_smoke
            tests/openusd/stack_config_bridge_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_stack_config_bridge_smoke PRIVATE cxx_std_17)
        target_link_libraries(ovstorage_usd_resolver_stack_config_bridge_smoke
            PRIVATE
                ovstorage::usd_resolver_ovstorage_bridge
        )
        set_target_properties(ovstorage_usd_resolver_stack_config_bridge_smoke PROPERTIES
            BUILD_RPATH "${_ovs_ovstorage_lib_dir}"
        )
        add_test(
            NAME ovstorage_usd_resolver.stack_config_bridge
            COMMAND ovstorage_usd_resolver_stack_config_bridge_smoke
        )

        # Build a pinned public Hugging Face connection through the same
        # generic StackConfig/plugin-directory path hosts use. This smoke does
        # not perform provider IO, so default CI and local SDK verification do
        # not acquire a network dependency.
        list(FIND _ovs_uri_schemes_normalized "hf" _ovs_hf_scheme_index)
        if(_ovs_ovstorage_plugin_dir AND NOT _ovs_hf_scheme_index EQUAL -1)
            add_executable(ovstorage_usd_resolver_huggingface_stack_config_smoke
                tests/openusd/huggingface_stack_config_smoke.cpp
            )
            target_compile_features(ovstorage_usd_resolver_huggingface_stack_config_smoke PRIVATE cxx_std_17)
            target_link_libraries(ovstorage_usd_resolver_huggingface_stack_config_smoke
                PRIVATE
                    ovstorage::usd_resolver_ovstorage_bridge
            )
            set_target_properties(ovstorage_usd_resolver_huggingface_stack_config_smoke PROPERTIES
                BUILD_RPATH "${_ovs_ovstorage_lib_dir}"
            )
            add_test(
                NAME ovstorage_usd_resolver.huggingface_stack_config
                COMMAND
                    ovstorage_usd_resolver_huggingface_stack_config_smoke
                    "${_ovs_ovstorage_plugin_dir}"
            )
        endif()

        # A routed native-S3 graph needs three plugin factories: S3 and HTTP
        # provide the backend/redirect behavior, while core provides the
        # router. Build the graph without provider IO, then verify route
        # ownership after the Registry and Stack builder have been destroyed.
        list(FIND _ovs_uri_schemes_normalized "http" _ovs_http_scheme_index)
        list(FIND _ovs_uri_schemes_normalized "https" _ovs_https_scheme_index)
        list(FIND _ovs_uri_schemes_normalized "s3" _ovs_s3_scheme_index)
        if(_ovs_ovstorage_plugin_dir AND
           NOT _ovs_s3_scheme_index EQUAL -1 AND
           (NOT _ovs_http_scheme_index EQUAL -1 OR
            NOT _ovs_https_scheme_index EQUAL -1))
            add_executable(ovstorage_usd_resolver_host_s3_routed_stack_smoke
                tests/openusd/host_s3_routed_stack_smoke.cpp
            )
            target_compile_features(ovstorage_usd_resolver_host_s3_routed_stack_smoke PRIVATE cxx_std_17)
            target_include_directories(ovstorage_usd_resolver_host_s3_routed_stack_smoke
                PRIVATE
                    "${CMAKE_CURRENT_SOURCE_DIR}/tests"
            )
            target_link_libraries(ovstorage_usd_resolver_host_s3_routed_stack_smoke
                PRIVATE
                    ovstorage::usd_resolver_ovstorage_bridge
            )
            set_target_properties(ovstorage_usd_resolver_host_s3_routed_stack_smoke PROPERTIES
                BUILD_RPATH "${_ovs_ovstorage_lib_dir}"
            )
            add_test(
                NAME ovstorage_usd_resolver.host_s3_routed_stack
                COMMAND
                    ovstorage_usd_resolver_host_s3_routed_stack_smoke
                    "${_ovs_ovstorage_plugin_dir}"
            )
        endif()

        # Exercise the user-facing CLI against a real HTTP StackConfig, with
        # routed and genuinely unrouted controls.
        # Source-only SDK layouts can omit plugin artifacts; in that shape the
        # file-backed bridge smoke above still runs and this plugin-dependent
        # proof is intentionally absent.
        if(_ovs_ovstorage_plugin_dir AND NOT _ovs_http_scheme_index EQUAL -1)
            add_executable(ovstorage_usd_resolver_cli_stack_config_doctor_smoke
                tests/openusd/cli_stack_config_doctor_smoke.cpp
            )
            target_compile_features(ovstorage_usd_resolver_cli_stack_config_doctor_smoke PRIVATE cxx_std_17)
            target_include_directories(ovstorage_usd_resolver_cli_stack_config_doctor_smoke
                PRIVATE
                    "${CMAKE_CURRENT_SOURCE_DIR}/tests"
            )
            target_link_libraries(ovstorage_usd_resolver_cli_stack_config_doctor_smoke
                PRIVATE
                    Threads::Threads
            )
            add_test(
                NAME ovstorage_usd_resolver.cli_stack_config_doctor
                COMMAND
                    ovstorage_usd_resolver_cli_stack_config_doctor_smoke
                    $<TARGET_FILE:ovstorage_usd_resolver_cli>
                    "${_ovs_ovstorage_plugin_dir}"
            )
            if(_ovs_ovstorage_lib_dir)
                set_tests_properties(ovstorage_usd_resolver.cli_stack_config_doctor PROPERTIES
                    ENVIRONMENT "LD_LIBRARY_PATH=${_ovs_ovstorage_lib_dir}"
                )
            endif()
        endif()

        # Address-root-driven capability discovery smoke. Covers the
        # capability-discovery gates. The smoke takes an optional
        # plugin dir argument to enable HTTP-only read-only fixtures
        # for the HTTP gates; without the arg it still covers the
        # local file, stat/read, and error-mapping gates. The
        # `OVS_RESOLVER_SOURCE_DIR` env variable feeds the local file
        # gate's
        # `scheme ==` file scan.
        add_executable(ovstorage_usd_resolver_address_root_discovery_smoke
            tests/openusd/address_root_discovery_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_address_root_discovery_smoke PRIVATE cxx_std_17)
        target_include_directories(ovstorage_usd_resolver_address_root_discovery_smoke
            PRIVATE
                "${CMAKE_CURRENT_SOURCE_DIR}/tests"
        )
        target_link_libraries(ovstorage_usd_resolver_address_root_discovery_smoke
            PRIVATE
                ovstorage::usd_resolver_ovstorage_bridge
                Threads::Threads
        )
        set_target_properties(ovstorage_usd_resolver_address_root_discovery_smoke PROPERTIES
            BUILD_RPATH "${_ovs_ovstorage_lib_dir}"
        )
        add_test(
            NAME ovstorage_usd_resolver.address_root_discovery
            COMMAND
                ovstorage_usd_resolver_address_root_discovery_smoke
                "${_ovs_ovstorage_plugin_dir}"
        )
        set_tests_properties(ovstorage_usd_resolver.address_root_discovery PROPERTIES
            ENVIRONMENT "OVS_RESOLVER_SOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}"
        )

        # Per-root range-read strategy reporting. Shipped backends all report
        # Native, so the smoke wraps file stacks in a plugin-ABI passthrough
        # that rewrites the reported strategy. The wrapper copies
        # OVSTORAGE_PASSTHROUGH_VTABLE, a data symbol, so it is built only
        # when the ovstorage C runtime is compiled into the bridge.
        if(OVS_OVSTORAGE_C_SOURCE_DIR AND NOT OVS_OVSTORAGE_LIBRARY)
            add_executable(ovstorage_usd_resolver_range_read_strategy_smoke
                tests/openusd/range_read_strategy_smoke.cpp
            )
            target_compile_features(ovstorage_usd_resolver_range_read_strategy_smoke PRIVATE cxx_std_17)
            target_include_directories(ovstorage_usd_resolver_range_read_strategy_smoke
                PRIVATE
                    "${CMAKE_CURRENT_SOURCE_DIR}/tests"
            )
            target_link_libraries(ovstorage_usd_resolver_range_read_strategy_smoke
                PRIVATE
                    ovstorage::usd_resolver_ovstorage_bridge
                    Threads::Threads
            )
            add_test(
                NAME ovstorage_usd_resolver.range_read_strategy
                COMMAND ovstorage_usd_resolver_range_read_strategy_smoke
            )
        endif()
    endif()

    if(OVS_USD_RESOLVER_BUILD_OPENUSD_PLUGIN)
        add_library(ovstorage_usd_resolver_test_host_shim SHARED
            tests/support/openusd_host_shim/host_shim.cpp)
        target_include_directories(ovstorage_usd_resolver_test_host_shim PUBLIC
            tests/support/openusd_host_shim)
        target_link_libraries(ovstorage_usd_resolver_test_host_shim PRIVATE usd_m ${CMAKE_DL_LIBS})
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            # Monolithic SDK tests use this loaded image for the split Ar identity check.
            target_link_options(ovstorage_usd_resolver_test_host_shim PRIVATE "LINKER:--build-id")
        endif()

        add_library(ovstorage_usd_resolver_test_scope_probe SHARED
            tests/support/openusd_host_shim/scope_probe.cpp)
        target_link_libraries(ovstorage_usd_resolver_test_scope_probe PRIVATE
            ovstorage_usd_resolver_openusd ovstorage::usd_resolver_core usd_m)

        # The TWO_OPENUSD scenario loads this under the OpenUSD library's file name. Without a SONAME,
        # the loader reports the file name as the module name, as it does for a second copy.
        add_library(ovstorage_usd_resolver_test_duplicate_module SHARED
            tests/support/openusd_host_shim/duplicate_module.cpp)
        set_target_properties(ovstorage_usd_resolver_test_duplicate_module PROPERTIES NO_SONAME ON)

        if(TARGET ovstorage_usd_resolver_runtime_stage AND TARGET ovs_ovstorage_capi
                AND (WIN32 OR CMAKE_SYSTEM_NAME STREQUAL "Linux"))
            add_executable(ovstorage_usd_resolver_c_api_initialize_smoke tests/openusd/c_api_initialize_smoke.cpp)
            target_include_directories(ovstorage_usd_resolver_c_api_initialize_smoke PRIVATE include tests)
            target_compile_definitions(ovstorage_usd_resolver_c_api_initialize_smoke PRIVATE
                OVS_TEST_OPENUSD_LIBRARY="${OVS_USD_SDK_ROOT}/${OVS_USD_SDK_PRIMARY_LIBRARY}"
                OVS_TEST_DUPLICATE_MODULE="$<TARGET_FILE:ovstorage_usd_resolver_test_duplicate_module>"
                OVS_TEST_PLUGIN_FILENAME="$<TARGET_FILE_NAME:ovstorage_usd_resolver_openusd>")
            target_link_libraries(ovstorage_usd_resolver_c_api_initialize_smoke PRIVATE
                ovs_ovstorage_capi Threads::Threads ${_ovs_process_module_libraries})
            add_dependencies(ovstorage_usd_resolver_c_api_initialize_smoke ovstorage_usd_resolver_runtime_stage
                ovstorage_usd_resolver_test_host_shim ovstorage_usd_resolver_test_scope_probe
                ovstorage_usd_resolver_test_duplicate_module)
            set(_ovs_c_api_scenarios malformed-handle unloaded-path not-found build-mismatch split-ar-build-mismatch library-name two-openusd
                success-scope second-initialize late abi-mismatch shutdown shutdown-hook)
            if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
                list(APPEND _ovs_c_api_scenarios relative-core relative-core-chdir)
            endif()
            foreach(scenario IN LISTS _ovs_c_api_scenarios)
                set(case_args "${_ovs_runtime_stage_dir}"
                        "$<TARGET_FILE:ovstorage_usd_resolver_test_host_shim>"
                        "$<TARGET_FILE:ovstorage_usd_resolver_test_scope_probe>"
                        "$<TARGET_FILE:ovstorage_usd_resolver_core>"
                        "${CMAKE_CURRENT_BINARY_DIR}/c_api/$<CONFIG>/${scenario}" "${scenario}")
                if(scenario MATCHES "^(build-mismatch|split-ar-build-mismatch|library-name)$")
                    add_test(NAME ovstorage_usd_resolver.c_api_${scenario}
                        COMMAND "${CMAKE_COMMAND}" "-DCASE_ARGS=${case_args}"
                            "-DSMOKE=$<TARGET_FILE:ovstorage_usd_resolver_c_api_initialize_smoke>"
                            -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/c_api_manifest_refusal.cmake")
                else()
                    add_test(NAME ovstorage_usd_resolver.c_api_${scenario}
                        COMMAND ovstorage_usd_resolver_c_api_initialize_smoke ${case_args})
                endif()
                # initialize registers through the canonical setter, so no scenario emits the scope warning.
                set_tests_properties(ovstorage_usd_resolver.c_api_${scenario} PROPERTIES TIMEOUT 60
                    ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
                    FAIL_REGULAR_EXPRESSION "DefaultStorageScope and the scope argument are deprecated")
            endforeach()
        endif()

        # Exercise the standalone host through its C99 interface.
        file(GENERATE OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/host_shim_smoke.c" CONTENT [[
#include "host_shim.h"
#include <stdio.h>
#include <string.h>

int main(int argc, char **argv)
{
    char magic[8];
    if (argc != 2 || !ovs_test_host_openusd_library_path() ||
        !ovs_test_host_touch_resolver() || !ovs_test_host_primary_resolver_type()[0])
        return 1;
    if (!ovs_test_host_write_usdc(argv[1]))
        return 2;
    FILE *file = fopen(argv[1], "rb");
    if (!file)
        return 3;
    size_t count = fread(magic, 1, sizeof(magic), file);
    fclose(file);
    if (count != sizeof(magic) || memcmp(magic, "PXR-USDC", sizeof(magic)) ||
        !ovs_test_host_open_layer(argv[1]))
        return 4;
    void *stage = ovs_test_host_open_stage(argv[1]);
    if (!stage)
        return 5;
    ovs_test_host_close_stage(stage);
    return remove(argv[1]) != 0;
}
]])
        add_executable(ovstorage_usd_resolver_host_shim_smoke "${CMAKE_CURRENT_BINARY_DIR}/host_shim_smoke.c")
        set_target_properties(ovstorage_usd_resolver_host_shim_smoke PROPERTIES
            C_STANDARD 99 C_STANDARD_REQUIRED ON C_EXTENSIONS OFF)
        target_link_libraries(ovstorage_usd_resolver_host_shim_smoke PRIVATE ovstorage_usd_resolver_test_host_shim)
        add_test(NAME ovstorage_usd_resolver.host_shim COMMAND ovstorage_usd_resolver_host_shim_smoke
            "${CMAKE_CURRENT_BINARY_DIR}/host_shim_smoke-$<CONFIG>.usdc")

        # Compile the implementation into this test to exercise its private
        # reader without adding a test-only export to the plugin.
        add_executable(ovstorage_usd_resolver_write_message_tests
            tests/openusd/write_message_tests.cpp
            src/openusd/context.cpp
        )
        target_compile_features(ovstorage_usd_resolver_write_message_tests PRIVATE cxx_std_17)
        target_compile_definitions(ovstorage_usd_resolver_write_message_tests
            PRIVATE OVS_USD_RESOLVER_OPENUSD_EXPORTS)
        target_include_directories(ovstorage_usd_resolver_write_message_tests
            PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src")
        target_link_libraries(ovstorage_usd_resolver_write_message_tests
            PRIVATE ovstorage::usd_resolver_core usd_m Threads::Threads)
        add_test(NAME ovstorage_usd_resolver.write_message
            COMMAND ovstorage_usd_resolver_write_message_tests)

        # A separate consumer checks the public header and actual DSO exports.
        add_executable(ovstorage_usd_resolver_write_message_consumer
            tests/openusd/write_message_consumer.cpp
        )
        target_compile_features(ovstorage_usd_resolver_write_message_consumer PRIVATE cxx_std_17)
        target_link_libraries(ovstorage_usd_resolver_write_message_consumer
            PRIVATE ovstorage::usd_resolver_core ovstorage_usd_resolver_openusd usd_m)
        add_test(NAME ovstorage_usd_resolver.write_message_consumer
            COMMAND ovstorage_usd_resolver_write_message_consumer)
        set_tests_properties(
            ovstorage_usd_resolver.write_message
            ovstorage_usd_resolver.write_message_consumer
            PROPERTIES
                ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
        )

        if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_NM)
            add_test(
                NAME ovstorage_usd_resolver.exported_symbols_openusd
                COMMAND ${CMAKE_COMMAND}
                    "-DOVS_NM=${CMAKE_NM}"
                    "-DOVS_LIBRARY=$<TARGET_FILE:ovstorage_usd_resolver_openusd>"
                    "-DOVS_EXPECTED_EXPORTS=${CMAKE_CURRENT_SOURCE_DIR}/tests/exports/ovstorage_usd_resolver_openusd.txt"
                    -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/exported_symbols_test.cmake"
            )
            if(TARGET ovstorage_usd_resolver_host)
                add_test(NAME ovstorage_usd_resolver.shared_stack_export
                    COMMAND "${CMAKE_NM}" -D -C --defined-only $<TARGET_FILE:ovstorage_usd_resolver_openusd>)
                set_tests_properties(ovstorage_usd_resolver.shared_stack_export PROPERTIES
                    PASS_REGULAR_EXPRESSION " T ovstorage::usd_resolver::createStorageForSharedStack\\(")
            endif()
        endif()
        if(TARGET ovstorage_usd_resolver_host AND
           ((CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_NM) OR (WIN32 AND _ovs_dumpbin)))
            add_test(
                NAME ovstorage_usd_resolver.plugin_ovstorage_exports
                COMMAND ${CMAKE_COMMAND}
                    "-DOVS_LIBRARY=$<TARGET_FILE:ovstorage_usd_resolver_openusd>"
                    "-DOVS_NM=${CMAKE_NM}"
                    "-DOVS_DUMPBIN=${_ovs_dumpbin}"
                    "-DOVS_EXPECTED=ovstorage_usd_resolver_openusd_entry"
                    -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/ovstorage_exports_test.cmake"
            )
        endif()
        add_executable(ovstorage_usd_resolver_openusd_plugin_smoke
            tests/openusd/plugin_registration_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_openusd_plugin_smoke PRIVATE cxx_std_17)
        target_link_libraries(ovstorage_usd_resolver_openusd_plugin_smoke
            PRIVATE
                ovstorage::usd_resolver_core
                usd_m
        )
        add_dependencies(
            ovstorage_usd_resolver_openusd_plugin_smoke
            ovstorage_usd_resolver_openusd
        )
        add_test(
            NAME ovstorage_usd_resolver.openusd_plugin_registration
            COMMAND
                ovstorage_usd_resolver_openusd_plugin_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
        )
        set_tests_properties(ovstorage_usd_resolver.openusd_plugin_registration PROPERTIES
            ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
        )

        # Writable-asset integration smoke against a fake bridge.
        add_executable(ovstorage_usd_resolver_writable_asset_smoke
            tests/openusd/writable_asset_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_writable_asset_smoke PRIVATE cxx_std_17)
        target_include_directories(ovstorage_usd_resolver_writable_asset_smoke
            PRIVATE
                # The Close-failure regression path calls
                # `OvstorageWritableAsset::SetSimulateCloseFailureForTests`,
                # whose declaration lives in the OpenUSD-plugin internal
                # header `src/openusd/writable_asset.hpp`.
                "${CMAKE_CURRENT_SOURCE_DIR}/src"
        )
        target_link_libraries(ovstorage_usd_resolver_writable_asset_smoke
            PRIVATE
                ovstorage::usd_resolver_core
                ovstorage_usd_resolver_openusd
                usd_m
        )
        add_dependencies(
            ovstorage_usd_resolver_writable_asset_smoke
            ovstorage_usd_resolver_openusd
        )
        add_test(
            NAME ovstorage_usd_resolver.writable_asset
            COMMAND
                ovstorage_usd_resolver_writable_asset_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
        )
        set_tests_properties(ovstorage_usd_resolver.writable_asset PROPERTIES
            ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
        )

        # OpenAsset failure diagnostics and trace parity against a fake bridge.
        add_executable(ovstorage_usd_resolver_open_asset_diagnostics_smoke
            tests/openusd/open_asset_diagnostics_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_open_asset_diagnostics_smoke PRIVATE cxx_std_17)
        target_include_directories(ovstorage_usd_resolver_open_asset_diagnostics_smoke
            PRIVATE
                "${CMAKE_CURRENT_SOURCE_DIR}/tests"
        )
        target_link_libraries(ovstorage_usd_resolver_open_asset_diagnostics_smoke
            PRIVATE
                ovstorage::usd_resolver_core
                ovstorage_usd_resolver_openusd
                usd_m
        )
        add_dependencies(
            ovstorage_usd_resolver_open_asset_diagnostics_smoke
            ovstorage_usd_resolver_openusd
        )
        add_test(
            NAME ovstorage_usd_resolver.open_asset_diagnostics
            COMMAND
                ovstorage_usd_resolver_open_asset_diagnostics_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
        )
        set_tests_properties(ovstorage_usd_resolver.open_asset_diagnostics PROPERTIES
            ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
        )

        # Resolve diagnostics for named misses and silent existence probes.
        add_executable(ovstorage_usd_resolver_resolve_not_found_diagnostics_smoke
            tests/openusd/resolve_not_found_diagnostics_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_resolve_not_found_diagnostics_smoke PRIVATE cxx_std_17)
        target_include_directories(ovstorage_usd_resolver_resolve_not_found_diagnostics_smoke
            PRIVATE
                "${CMAKE_CURRENT_SOURCE_DIR}/tests"
        )
        target_link_libraries(ovstorage_usd_resolver_resolve_not_found_diagnostics_smoke
            PRIVATE
                ovstorage::usd_resolver_core
                ovstorage_usd_resolver_openusd
                usd_m
                $<TARGET_NAME_IF_EXISTS:usdShade>
        )
        # The stock split Kit SDK exports only the resolver's composition libraries.
        if(OVS_USD_SDK_LAYOUT STREQUAL "monolithic" OR TARGET usdShade)
            target_compile_definitions(ovstorage_usd_resolver_resolve_not_found_diagnostics_smoke
                PRIVATE OVS_TEST_HAS_USD_SHADE)
        endif()
        add_dependencies(
            ovstorage_usd_resolver_resolve_not_found_diagnostics_smoke
            ovstorage_usd_resolver_openusd
        )
        add_test(
            NAME ovstorage_usd_resolver.resolve_not_found_diagnostics
            COMMAND
                ovstorage_usd_resolver_resolve_not_found_diagnostics_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
        )
        set_tests_properties(ovstorage_usd_resolver.resolve_not_found_diagnostics PROPERTIES
            ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
        )

        # OpenUSD-level write acceptance smoke. Exercises
        # `SdfLayer::CreateNew`/`Save` and `UsdStage::Export` through
        # this resolver's write path. Fake-bridge fixture (the
        # ovstorage HTTP plugin doesn't support write; real
        # end-to-end write proof lives in the env-var-gated
        # `live_write_stage` smoke below).
        add_executable(ovstorage_usd_resolver_openusd_write_sdflayer_smoke
            tests/openusd/openusd_write_sdflayer_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_openusd_write_sdflayer_smoke PRIVATE cxx_std_17)
        target_include_directories(ovstorage_usd_resolver_openusd_write_sdflayer_smoke
            PRIVATE
                "${CMAKE_CURRENT_SOURCE_DIR}/tests"
        )
        target_link_libraries(ovstorage_usd_resolver_openusd_write_sdflayer_smoke
            PRIVATE
                ovstorage::usd_resolver_core
                usd_m
        )
        add_dependencies(
            ovstorage_usd_resolver_openusd_write_sdflayer_smoke
            ovstorage_usd_resolver_openusd
        )
        add_test(
            NAME ovstorage_usd_resolver.openusd_write_sdflayer
            COMMAND
                ovstorage_usd_resolver_openusd_write_sdflayer_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
        )
        set_tests_properties(ovstorage_usd_resolver.openusd_write_sdflayer PROPERTIES
            ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
        )

        # Per-address write permissions and a denied SdfLayer::Save with no PUT.
        add_executable(ovstorage_usd_resolver_openusd_can_write_access_smoke
            tests/openusd/openusd_can_write_access_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_openusd_can_write_access_smoke PRIVATE cxx_std_17)
        target_include_directories(ovstorage_usd_resolver_openusd_can_write_access_smoke
            PRIVATE
                "${CMAKE_CURRENT_SOURCE_DIR}/tests"
        )
        target_link_libraries(ovstorage_usd_resolver_openusd_can_write_access_smoke
            PRIVATE
                ovstorage::usd_resolver_core
                usd_m
        )
        add_dependencies(
            ovstorage_usd_resolver_openusd_can_write_access_smoke
            ovstorage_usd_resolver_openusd
        )
        add_test(
            NAME ovstorage_usd_resolver.openusd_can_write_access
            COMMAND
                ovstorage_usd_resolver_openusd_can_write_access_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
        )
        set_tests_properties(ovstorage_usd_resolver.openusd_can_write_access PROPERTIES
            ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
        )

        # Host checkpoint messages captured by OpenUSD writes against a fake bridge.
        add_executable(ovstorage_usd_resolver_openusd_write_message_smoke
            tests/openusd/openusd_write_message_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_openusd_write_message_smoke PRIVATE cxx_std_17)
        target_include_directories(ovstorage_usd_resolver_openusd_write_message_smoke
            PRIVATE
                "${CMAKE_CURRENT_SOURCE_DIR}/tests"
        )
        target_link_libraries(ovstorage_usd_resolver_openusd_write_message_smoke
            PRIVATE
                ovstorage::usd_resolver_core
                ovstorage_usd_resolver_openusd
                usd_m
                Threads::Threads
        )
        add_dependencies(
            ovstorage_usd_resolver_openusd_write_message_smoke
            ovstorage_usd_resolver_openusd
        )
        add_test(
            NAME ovstorage_usd_resolver.openusd_write_message
            COMMAND
                ovstorage_usd_resolver_openusd_write_message_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
        )
        set_tests_properties(ovstorage_usd_resolver.openusd_write_message PROPERTIES
            ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
        )

        # Proves `file://` writes route through OpenUSD's default
        # resolver, not this URI resolver (symmetric to the read-side
        # `resolver_registration_local_fallback_coexistence` smoke).
        add_executable(ovstorage_usd_resolver_write_local_delegates_to_default_smoke
            tests/openusd/write_local_delegates_to_default_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_write_local_delegates_to_default_smoke PRIVATE cxx_std_17)
        target_link_libraries(ovstorage_usd_resolver_write_local_delegates_to_default_smoke
            PRIVATE
                ovstorage::usd_resolver_core
                usd_m
        )
        add_dependencies(
            ovstorage_usd_resolver_write_local_delegates_to_default_smoke
            ovstorage_usd_resolver_openusd
        )
        add_test(
            NAME ovstorage_usd_resolver.write_local_delegates_to_default
            COMMAND
                ovstorage_usd_resolver_write_local_delegates_to_default_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
        )
        set_tests_properties(ovstorage_usd_resolver.write_local_delegates_to_default PROPERTIES
            ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
        )

        # The chained primary resolver type (D-0019): local parity with
        # ArDefaultResolver, a recording fake downstream chosen through the
        # host API (one without scoped caches, one with), unavailable ovstorage
        # dispatch when ArDefaultResolver is preferred, and strict routing
        # (items 3 to 7), with ArDefaultResolver and with a recording
        # downstream, the Ar notice for root changes (item 11), and schemes the
        # build does not advertise (#442). One process per scenario: OpenUSD
        # chooses its primary resolver, and the host API its downstream, once
        # per process.
        add_executable(ovstorage_usd_resolver_primary_chained_smoke
            tests/openusd/primary_chained_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_primary_chained_smoke PRIVATE cxx_std_17)
        target_link_libraries(ovstorage_usd_resolver_primary_chained_smoke
            PRIVATE
                ovstorage::usd_resolver_core
                ovstorage_usd_resolver_openusd
                usd_m
        )
        add_test(
            NAME ovstorage_usd_resolver.primary_chained_smoke
            COMMAND
                ovstorage_usd_resolver_primary_chained_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
                local
        )
        add_test(
            NAME ovstorage_usd_resolver.primary_chained_forwarding
            COMMAND
                ovstorage_usd_resolver_primary_chained_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
                forwarding
        )
        add_test(
            NAME ovstorage_usd_resolver.primary_chained_forwarding_scoped
            COMMAND
                ovstorage_usd_resolver_primary_chained_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
                forwarding-scoped
        )
        add_test(
            NAME ovstorage_usd_resolver.primary_chained_not_selected
            COMMAND
                ovstorage_usd_resolver_primary_chained_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
                not-selected
        )
        add_test(
            NAME ovstorage_usd_resolver.primary_chained_routing
            COMMAND
                ovstorage_usd_resolver_primary_chained_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
                routing
        )
        add_test(
            NAME ovstorage_usd_resolver.primary_chained_routing_forwarded
            COMMAND
                ovstorage_usd_resolver_primary_chained_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
                routing-forwarded
        )
        add_test(
            NAME ovstorage_usd_resolver.primary_chained_root_notice
            COMMAND
                ovstorage_usd_resolver_primary_chained_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
                root-notice
        )
        add_test(
            NAME ovstorage_usd_resolver.primary_chained_unadvertised
            COMMAND
                ovstorage_usd_resolver_primary_chained_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
                unadvertised
        )
        set_tests_properties(
            ovstorage_usd_resolver.primary_chained_smoke
            ovstorage_usd_resolver.primary_chained_forwarding
            ovstorage_usd_resolver.primary_chained_forwarding_scoped
            ovstorage_usd_resolver.primary_chained_not_selected
            ovstorage_usd_resolver.primary_chained_routing
            ovstorage_usd_resolver.primary_chained_routing_forwarded
            ovstorage_usd_resolver.primary_chained_root_notice
            ovstorage_usd_resolver.primary_chained_unadvertised
            PROPERTIES
                ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
        )

        # The chained primary type's local identifiers (D-0019 items 8, 9 and
        # 13): local forms, native I/O, write checks, #271's rejections and
        # local UDIM, then the network-share setting denied by default and
        # allowed. One process per scenario: the setting is fixed with the
        # primary type, once per process.
        add_executable(ovstorage_usd_resolver_primary_local_identifiers_smoke
            tests/openusd/primary_local_identifiers_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_primary_local_identifiers_smoke PRIVATE cxx_std_17)
        target_link_libraries(ovstorage_usd_resolver_primary_local_identifiers_smoke
            PRIVATE
                ovstorage::usd_resolver_core
                ovstorage_usd_resolver_openusd
                usd_m
        )
        foreach(_ovs_primary_local_scenario local-forms shares-denied shares-allowed)
            string(REPLACE "-" "_" _ovs_primary_local_test "${_ovs_primary_local_scenario}")
            add_test(
                NAME ovstorage_usd_resolver.primary_local_${_ovs_primary_local_test}
                COMMAND
                    ovstorage_usd_resolver_primary_local_identifiers_smoke
                    ${CMAKE_CURRENT_BINARY_DIR}/resources
                    ${_ovs_primary_local_scenario}
            )
            set_tests_properties(ovstorage_usd_resolver.primary_local_${_ovs_primary_local_test} PROPERTIES
                ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
            )
        endforeach()

        # Local-path parity matrix: every local path form (file, folder,
        # trailing separator, symlink, non-ASCII, missing, `file:` URL, UNC on
        # Windows, relative under an anchor and the working directory) gives
        # ArDefaultResolver's Resolve, ResolveForNewAsset, CreateIdentifier and
        # CreateIdentifierForNewAsset answers, except D-0019's recorded
        # differences, under Kit's KeepLocal and under Route. One process per
        # routing choice.
        add_executable(ovstorage_usd_resolver_primary_local_parity_smoke
            tests/openusd/primary_local_parity_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_primary_local_parity_smoke PRIVATE cxx_std_17)
        target_link_libraries(ovstorage_usd_resolver_primary_local_parity_smoke
            PRIVATE
                ovstorage::usd_resolver_core
                ovstorage_usd_resolver_openusd
                usd_m
        )
        foreach(_ovs_parity_scenario keep-local routed)
            string(REPLACE "-" "_" _ovs_parity_test "${_ovs_parity_scenario}")
            add_test(
                NAME ovstorage_usd_resolver.primary_local_parity_${_ovs_parity_test}
                COMMAND
                    ovstorage_usd_resolver_primary_local_parity_smoke
                    ${CMAKE_CURRENT_BINARY_DIR}/resources
                    ${_ovs_parity_scenario}
            )
            set_tests_properties(ovstorage_usd_resolver.primary_local_parity_${_ovs_parity_test} PROPERTIES
                ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
            )
        endforeach()

        # A Kit-shaped storage claims every `file:///` URL. The chained primary
        # keeps local forms on the filesystem by default and with Kit's explicit
        # KeepLocal, while remote layers still use storage. A host can opt into
        # Route. Each scenario constructs the primary type in its own process.
        add_executable(ovstorage_usd_resolver_primary_keep_local_smoke
            tests/openusd/primary_keep_local_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_primary_keep_local_smoke PRIVATE cxx_std_17)
        target_link_libraries(ovstorage_usd_resolver_primary_keep_local_smoke
            PRIVATE
                ovstorage::usd_resolver_core
                ovstorage_usd_resolver_openusd
                usd_m
        )
        foreach(_ovs_keep_local_scenario default routed kept-local)
            string(REPLACE "-" "_" _ovs_keep_local_test "${_ovs_keep_local_scenario}")
            add_test(
                NAME ovstorage_usd_resolver.primary_keep_local_${_ovs_keep_local_test}
                COMMAND
                    ovstorage_usd_resolver_primary_keep_local_smoke
                    ${CMAKE_CURRENT_BINARY_DIR}/resources
                    ${_ovs_keep_local_scenario}
            )
            set_tests_properties(ovstorage_usd_resolver.primary_keep_local_${_ovs_keep_local_test} PROPERTIES
                ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
            )
        endforeach()

        # The host API for the chained type's downstream
        # (`setPrimaryDownstreamResolver`, openusd_host.hpp) and the contexts
        # the type composes: the ArDefaultResolver default with an
        # ArDefaultResolverContext search path through the merged context, a
        # downstream chosen by TfType, one chosen by name, and the refused
        # choices. One process per scenario, as above.
        add_executable(ovstorage_usd_resolver_host_api_primary_downstream_smoke
            tests/openusd/host_api_primary_downstream_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_host_api_primary_downstream_smoke PRIVATE cxx_std_17)
        target_link_libraries(ovstorage_usd_resolver_host_api_primary_downstream_smoke
            PRIVATE
                ovstorage::usd_resolver_core
                ovstorage_usd_resolver_openusd
                usd_m
        )
        foreach(_ovs_downstream_scenario default by-type by-name errors)
            string(REPLACE "-" "_" _ovs_downstream_test "${_ovs_downstream_scenario}")
            add_test(
                NAME ovstorage_usd_resolver.host_api_primary_downstream_${_ovs_downstream_test}
                COMMAND
                    ovstorage_usd_resolver_host_api_primary_downstream_smoke
                    ${CMAKE_CURRENT_BINARY_DIR}/resources
                    ${_ovs_downstream_scenario}
            )
            set_tests_properties(ovstorage_usd_resolver.host_api_primary_downstream_${_ovs_downstream_test}
                PROPERTIES
                    ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
            )
        endforeach()
        unset(_ovs_downstream_scenario)
        unset(_ovs_downstream_test)

        # Every C++ sample in the primary-resolver host guide, compiled as
        # written. The samples that include host.hpp need the ovstorage SDK's
        # host library, so they compile only in a build that has it.
        include(cmake/DocSamples.cmake)
        ovs_extract_doc_samples(
            "${CMAKE_CURRENT_SOURCE_DIR}/docs/primary-resolver-host-guide.md"
            "${CMAKE_CURRENT_BINARY_DIR}/doc_samples"
            _ovs_doc_samples
            _ovs_doc_host_samples
        )
        set(_ovs_doc_openusd_samples ${_ovs_doc_samples})
        if(_ovs_doc_host_samples)
            list(REMOVE_ITEM _ovs_doc_openusd_samples ${_ovs_doc_host_samples})
        endif()
        add_library(ovstorage_usd_resolver_doc_samples OBJECT ${_ovs_doc_openusd_samples})
        set_target_properties(ovstorage_usd_resolver_doc_samples PROPERTIES
            CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF
        )
        target_link_libraries(ovstorage_usd_resolver_doc_samples
            PRIVATE
                ovstorage::usd_resolver_core
                ovstorage_usd_resolver_openusd
                usd_m
        )
        if(_ovs_doc_host_samples AND TARGET ovstorage_usd_resolver_host)
            add_library(ovstorage_usd_resolver_doc_host_samples OBJECT ${_ovs_doc_host_samples})
            set_target_properties(ovstorage_usd_resolver_doc_host_samples PROPERTIES
                CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF
            )
            target_link_libraries(ovstorage_usd_resolver_doc_host_samples
                PRIVATE
                    ovstorage::usd_resolver_host
                    usd_m
            )
        endif()
        unset(_ovs_doc_samples)
        unset(_ovs_doc_host_samples)
        unset(_ovs_doc_openusd_samples)

        add_executable(ovstorage_usd_resolver_registration_smoke
            tests/openusd/resolver_registration_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_registration_smoke PRIVATE cxx_std_17)
        target_link_libraries(ovstorage_usd_resolver_registration_smoke
            PRIVATE
                ovstorage::usd_resolver_core
                usd_m
        )
        add_dependencies(
            ovstorage_usd_resolver_registration_smoke
            ovstorage_usd_resolver_openusd
        )
        add_test(
            NAME ovstorage_usd_resolver.resolver_registration_local_fallback_coexistence
            COMMAND
                ovstorage_usd_resolver_registration_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
        )
        set_tests_properties(ovstorage_usd_resolver.resolver_registration_local_fallback_coexistence PROPERTIES
            ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
        )

        add_executable(ovstorage_usd_resolver_usdz_package_smoke
            tests/openusd/usdz_package_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_usdz_package_smoke PRIVATE cxx_std_17)
        target_link_libraries(ovstorage_usd_resolver_usdz_package_smoke
            PRIVATE
                ovstorage::usd_resolver_core
                usd_m
        )
        add_dependencies(
            ovstorage_usd_resolver_usdz_package_smoke
            ovstorage_usd_resolver_openusd
        )
        add_test(
            NAME ovstorage_usd_resolver.usdz_package
            COMMAND
                ovstorage_usd_resolver_usdz_package_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
        )
        set_tests_properties(ovstorage_usd_resolver.usdz_package PROPERTIES
            ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
        )

        # Prove that an absolute dependency authored inside a package leaves
        # package context and dispatches through another advertised scheme.
        # A single-scheme build keeps the ordinary USDZ smoke above.
        if(_ovs_uri_schemes_count GREATER 1)
            list(GET _ovs_uri_schemes_normalized 0 _ovs_package_test_scheme)
            list(GET _ovs_uri_schemes_normalized 1 _ovs_external_test_scheme)
            add_executable(ovstorage_usd_resolver_cross_scheme_usdz_smoke
                tests/openusd/cross_scheme_usdz_smoke.cpp
            )
            target_compile_features(ovstorage_usd_resolver_cross_scheme_usdz_smoke PRIVATE cxx_std_17)
            target_link_libraries(ovstorage_usd_resolver_cross_scheme_usdz_smoke
                PRIVATE
                    ovstorage::usd_resolver_core
                    usd_m
            )
            add_dependencies(
                ovstorage_usd_resolver_cross_scheme_usdz_smoke
                ovstorage_usd_resolver_openusd
            )
            add_test(
                NAME ovstorage_usd_resolver.cross_scheme_usdz
                COMMAND
                    ovstorage_usd_resolver_cross_scheme_usdz_smoke
                    ${CMAKE_CURRENT_BINARY_DIR}/resources
                    ${_ovs_package_test_scheme}
                    ${_ovs_external_test_scheme}
            )
            set_tests_properties(ovstorage_usd_resolver.cross_scheme_usdz PROPERTIES
                ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
            )
        endif()

        # Investigate whether `parsePackageIdentifier` is actually
        # load-bearing on the composition path or only on direct-API
        # bracketed calls. Evidence lands in the ctest log.
        add_executable(ovstorage_usd_resolver_package_path_investigation_smoke
            tests/openusd/package_path_investigation_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_package_path_investigation_smoke PRIVATE cxx_std_17)
        target_link_libraries(ovstorage_usd_resolver_package_path_investigation_smoke
            PRIVATE
                ovstorage::usd_resolver_core
                usd_m
        )
        add_dependencies(
            ovstorage_usd_resolver_package_path_investigation_smoke
            ovstorage_usd_resolver_openusd
        )
        add_test(
            NAME ovstorage_usd_resolver.package_path_investigation
            COMMAND
                ovstorage_usd_resolver_package_path_investigation_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
        )
        set_tests_properties(ovstorage_usd_resolver.package_path_investigation PROPERTIES
            ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
        )

        # Default-context smoke: proves `UsdStage::Open(url)` works
        # after `setDefaultResolverStorage` without an explicit binder.
        add_executable(ovstorage_usd_resolver_default_context_smoke
            tests/openusd/default_context_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_default_context_smoke PRIVATE cxx_std_17)
        target_include_directories(ovstorage_usd_resolver_default_context_smoke
            PRIVATE
                "${CMAKE_CURRENT_SOURCE_DIR}/tests"
        )
        target_link_libraries(ovstorage_usd_resolver_default_context_smoke
            PRIVATE
                ovstorage::usd_resolver_core
                ovstorage_usd_resolver_openusd
                usd_m
        )
        add_test(
            NAME ovstorage_usd_resolver.default_context
            COMMAND
                ovstorage_usd_resolver_default_context_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
        )
        set_tests_properties(ovstorage_usd_resolver.default_context PROPERTIES
            ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
        )

        # `SdfLayer::Reload` picks up bytes another writer changed through
        # the fake bridge; the fake reports explicit opt-in mtimes.
        add_executable(ovstorage_usd_resolver_openusd_reload_smoke
            tests/openusd/reload_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_openusd_reload_smoke PRIVATE cxx_std_17)
        target_include_directories(ovstorage_usd_resolver_openusd_reload_smoke
            PRIVATE
                "${CMAKE_CURRENT_SOURCE_DIR}/tests"
        )
        target_link_libraries(ovstorage_usd_resolver_openusd_reload_smoke
            PRIVATE
                ovstorage::usd_resolver_core
                ovstorage_usd_resolver_openusd
                usd_m
        )
        add_test(
            NAME ovstorage_usd_resolver.openusd_reload
            COMMAND
                ovstorage_usd_resolver_openusd_reload_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
        )
        set_tests_properties(ovstorage_usd_resolver.openusd_reload PROPERTIES
            ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
        )

        # How many bridge stats layer opens and reloads cost inside and
        # outside an ArResolverScopedCache, counted by a fake bridge (#415).
        add_executable(ovstorage_usd_resolver_openusd_stat_scope_smoke
            tests/openusd/stat_scope_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_openusd_stat_scope_smoke PRIVATE cxx_std_17)
        target_include_directories(ovstorage_usd_resolver_openusd_stat_scope_smoke
            PRIVATE
                "${CMAKE_CURRENT_SOURCE_DIR}/tests"
        )
        target_link_libraries(ovstorage_usd_resolver_openusd_stat_scope_smoke
            PRIVATE
                ovstorage::usd_resolver_core
                ovstorage_usd_resolver_openusd
                usd_m
        )
        add_test(
            NAME ovstorage_usd_resolver.openusd_stat_scope
            COMMAND
                ovstorage_usd_resolver_openusd_stat_scope_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
        )
        set_tests_properties(ovstorage_usd_resolver.openusd_stat_scope PROPERTIES
            ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
        )

        # Layer opens overlap: a fake bridge delays every stat and checks
        # that none runs under OpenUSD's layer-registry lock (#483).
        add_executable(ovstorage_usd_resolver_openusd_layer_open_overlap_smoke
            tests/openusd/layer_open_overlap_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_openusd_layer_open_overlap_smoke PRIVATE cxx_std_17)
        target_include_directories(ovstorage_usd_resolver_openusd_layer_open_overlap_smoke
            PRIVATE
                "${CMAKE_CURRENT_SOURCE_DIR}/tests"
        )
        target_link_libraries(ovstorage_usd_resolver_openusd_layer_open_overlap_smoke
            PRIVATE
                ovstorage::usd_resolver_core
                ovstorage_usd_resolver_openusd
                usd_m
                Threads::Threads
        )
        add_test(
            NAME ovstorage_usd_resolver.openusd_layer_open_overlap
            COMMAND
                ovstorage_usd_resolver_openusd_layer_open_overlap_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
        )
        set_tests_properties(ovstorage_usd_resolver.openusd_layer_open_overlap PROPERTIES
            ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
        )

        add_executable(ovstorage_usd_resolver_search_path_smoke
            tests/openusd/search_path_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_search_path_smoke PRIVATE cxx_std_17)
        target_include_directories(ovstorage_usd_resolver_search_path_smoke
            PRIVATE
                "${CMAKE_CURRENT_SOURCE_DIR}/tests"
        )
        target_link_libraries(ovstorage_usd_resolver_search_path_smoke
            PRIVATE
                ovstorage::usd_resolver_core
                ovstorage_usd_resolver_openusd
                usd_m
        )
        add_test(
            NAME ovstorage_usd_resolver.search_path
            COMMAND
                ovstorage_usd_resolver_search_path_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
        )
        set_tests_properties(ovstorage_usd_resolver.search_path PROPERTIES
            ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
        )
        # The same proof under the chained primary type, which resolves
        # search-path names against a locked list and so admits a setter that
        # races resolution (#389).
        add_test(
            NAME ovstorage_usd_resolver.search_path_primary
            COMMAND
                ovstorage_usd_resolver_search_path_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
                --primary
        )
        set_tests_properties(ovstorage_usd_resolver.search_path_primary PROPERTIES
            ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
        )
        # Remote search roots (#391): Nucleus and https:// roots in the default
        # search path, searched by the primary type through fake routed roots.
        add_executable(ovstorage_usd_resolver_search_path_remote_smoke
            tests/openusd/search_path_remote_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_search_path_remote_smoke PRIVATE cxx_std_17)
        target_include_directories(ovstorage_usd_resolver_search_path_remote_smoke
            PRIVATE
                "${CMAKE_CURRENT_SOURCE_DIR}/tests"
        )
        target_link_libraries(ovstorage_usd_resolver_search_path_remote_smoke
            PRIVATE
                ovstorage::usd_resolver_core
                ovstorage_usd_resolver_openusd
                usd_m
        )
        add_test(
            NAME ovstorage_usd_resolver.search_path_remote_roots
            COMMAND
                ovstorage_usd_resolver_search_path_remote_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
        )
        set_tests_properties(ovstorage_usd_resolver.search_path_remote_roots PROPERTIES
            ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
        )
        # Its concurrency check alone, for the ThreadSanitizer leg.
        add_test(
            NAME ovstorage_usd_resolver.search_path_remote_race
            COMMAND
                ovstorage_usd_resolver_search_path_remote_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
                --race
        )
        set_tests_properties(ovstorage_usd_resolver.search_path_remote_race PROPERTIES
            ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
        )
        # A host that sets its search path only through OpenUSD's own setter
        # keeps it under the primary type; the concurrency check alone, which
        # the ThreadSanitizer leg in sdk-plugin.yml runs; and bare names under
        # local anchors a `file:` route claims, with local forms routed (#417).
        foreach(_ovs_search_path_mode IN ITEMS stock-setter race routed-local)
            string(REPLACE "-" "_" _ovs_search_path_test "${_ovs_search_path_mode}")
            add_test(
                NAME ovstorage_usd_resolver.search_path_${_ovs_search_path_test}
                COMMAND
                    ovstorage_usd_resolver_search_path_smoke
                    ${CMAKE_CURRENT_BINARY_DIR}/resources
                    --${_ovs_search_path_mode}
            )
            set_tests_properties(ovstorage_usd_resolver.search_path_${_ovs_search_path_test} PROPERTIES
                ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
            )
        endforeach()

        list(GET _ovs_uri_schemes_normalized 0 _ovs_hierarchical_test_scheme)
        add_executable(ovstorage_usd_resolver_hierarchical_reference_smoke
            tests/openusd/hierarchical_reference_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_hierarchical_reference_smoke PRIVATE cxx_std_17)
        target_include_directories(ovstorage_usd_resolver_hierarchical_reference_smoke
            PRIVATE
                "${CMAKE_CURRENT_SOURCE_DIR}/tests"
        )
        target_link_libraries(ovstorage_usd_resolver_hierarchical_reference_smoke
            PRIVATE
                ovstorage::usd_resolver_core
                ovstorage_usd_resolver_openusd
                usd_m
        )
        add_test(
            NAME ovstorage_usd_resolver.hierarchical_reference
            COMMAND
                ovstorage_usd_resolver_hierarchical_reference_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
                ${_ovs_hierarchical_test_scheme}
        )
        set_tests_properties(ovstorage_usd_resolver.hierarchical_reference PROPERTIES
            ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
        )

        add_executable(ovstorage_usd_resolver_primary_only_schemes_smoke
            tests/openusd/primary_only_schemes_smoke.cpp
        )
        target_compile_features(ovstorage_usd_resolver_primary_only_schemes_smoke PRIVATE cxx_std_17)
        target_include_directories(ovstorage_usd_resolver_primary_only_schemes_smoke
            PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests
        )
        target_link_libraries(ovstorage_usd_resolver_primary_only_schemes_smoke
            PRIVATE ovstorage::usd_resolver_core usd_m
        )
        add_dependencies(ovstorage_usd_resolver_primary_only_schemes_smoke
            ovstorage_usd_resolver_openusd
        )
        add_test(
            NAME ovstorage_usd_resolver.openusd_primary_only_schemes
            COMMAND
                ovstorage_usd_resolver_primary_only_schemes_smoke
                ${CMAKE_CURRENT_BINARY_DIR}/resources
        )
        set_tests_properties(ovstorage_usd_resolver.openusd_primary_only_schemes PROPERTIES
            ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
        )

        if(TARGET ovstorage_usd_resolver_ovstorage_bridge)
            # Run the public consumer example as a separate process against a
            # deterministic loopback HTTP stage. This is enabled only in the
            # full SDK shape and only when provider artifacts are available.
            # A release-product build that supplies both pinned SDKs gets the
            # source-only consumer proof without adding a network dependency
            # to ordinary CI.
            if(TARGET ovstorage_usd_resolver_embed AND
               _ovs_ovstorage_plugin_dir AND
               NOT _ovs_http_scheme_index EQUAL -1)
                add_executable(ovstorage_usd_resolver_embed_example_smoke
                    tests/openusd/embed_resolver_example_smoke.cpp
                )
                target_compile_features(ovstorage_usd_resolver_embed_example_smoke PRIVATE cxx_std_17)
                target_include_directories(ovstorage_usd_resolver_embed_example_smoke
                    PRIVATE
                        "${CMAKE_CURRENT_SOURCE_DIR}/tests"
                )
                target_link_libraries(ovstorage_usd_resolver_embed_example_smoke
                    PRIVATE
                        Threads::Threads
                )
                add_test(
                    NAME ovstorage_usd_resolver.embed_example
                    COMMAND
                        ovstorage_usd_resolver_embed_example_smoke
                        $<TARGET_FILE:ovstorage_usd_resolver_embed>
                        ${CMAKE_CURRENT_BINARY_DIR}/resources
                        "${_ovs_ovstorage_plugin_dir}"
                )
                set(_ovs_embed_example_env
                    "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd")
                if(_ovs_ovstorage_lib_dir)
                    string(APPEND _ovs_embed_example_env ":${_ovs_ovstorage_lib_dir}")
                endif()
                set_tests_properties(ovstorage_usd_resolver.embed_example PROPERTIES
                    ENVIRONMENT "${_ovs_embed_example_env}"
                    TIMEOUT 30
                )
            endif()

            add_executable(ovstorage_usd_resolver_openusd_ovstorage_bridge_smoke
                tests/openusd/ovstorage_bridge_openusd_smoke.cpp
            )
            target_compile_features(ovstorage_usd_resolver_openusd_ovstorage_bridge_smoke PRIVATE cxx_std_17)
            target_include_directories(ovstorage_usd_resolver_openusd_ovstorage_bridge_smoke
                PRIVATE
                    "${CMAKE_CURRENT_SOURCE_DIR}/tests"
            )
            target_link_libraries(ovstorage_usd_resolver_openusd_ovstorage_bridge_smoke
                PRIVATE
                    ovstorage::usd_resolver_ovstorage_bridge
                    usd_m
                    Threads::Threads
            )
            if(_ovs_ovstorage_lib_dir)
                set_target_properties(ovstorage_usd_resolver_openusd_ovstorage_bridge_smoke PROPERTIES
                    BUILD_RPATH "${_ovs_ovstorage_lib_dir}"
                )
            endif()
            add_dependencies(
                ovstorage_usd_resolver_openusd_ovstorage_bridge_smoke
                ovstorage_usd_resolver_openusd
            )
            add_test(
                NAME ovstorage_usd_resolver.openusd_ovstorage_bridge_http
                COMMAND
                    ovstorage_usd_resolver_openusd_ovstorage_bridge_smoke
                    ${CMAKE_CURRENT_BINARY_DIR}/resources
                    "${_ovs_ovstorage_plugin_dir}"
            )
            set(_ovs_openusd_bridge_http_env "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd")
            if(_ovs_ovstorage_lib_dir)
                string(APPEND _ovs_openusd_bridge_http_env ":${_ovs_ovstorage_lib_dir}")
            endif()
            set_tests_properties(ovstorage_usd_resolver.openusd_ovstorage_bridge_http PROPERTIES
                ENVIRONMENT "${_ovs_openusd_bridge_http_env}"
            )

            # The chained primary type over a real `file` stack: a layer is
            # ours exactly when the stack's live route claims it, including
            # under a root the host connects after startup (D-0019 item 3),
            # and adding or removing that root sends the Ar notice (item 11).
            # The built-in `file` backend needs no provider plugin.
            add_executable(ovstorage_usd_resolver_primary_chained_live_root_smoke
                tests/openusd/primary_chained_live_root_smoke.cpp
            )
            target_compile_features(ovstorage_usd_resolver_primary_chained_live_root_smoke PRIVATE cxx_std_17)
            target_link_libraries(ovstorage_usd_resolver_primary_chained_live_root_smoke
                PRIVATE
                    ovstorage::usd_resolver_ovstorage_bridge
                    ovstorage_usd_resolver_openusd
                    usd_m
                    Threads::Threads
            )
            if(_ovs_ovstorage_lib_dir)
                set_target_properties(ovstorage_usd_resolver_primary_chained_live_root_smoke PROPERTIES
                    BUILD_RPATH "${_ovs_ovstorage_lib_dir}"
                )
            endif()
            add_dependencies(
                ovstorage_usd_resolver_primary_chained_live_root_smoke
                ovstorage_usd_resolver_openusd
            )
            add_test(
                NAME ovstorage_usd_resolver.primary_chained_live_root
                COMMAND
                    ovstorage_usd_resolver_primary_chained_live_root_smoke
                    ${CMAKE_CURRENT_BINARY_DIR}/resources
            )
            set_tests_properties(ovstorage_usd_resolver.primary_chained_live_root PROPERTIES
                ENVIRONMENT "${_ovs_openusd_bridge_http_env}"
            )

            # Remote search roots (#391) over a real stack: an `alias` layer
            # maps an `omniverse://` root onto a `file` root.
            if(_ovs_ovstorage_plugin_dir)
                add_executable(ovstorage_usd_resolver_search_path_remote_ovstorage_smoke
                    tests/openusd/search_path_remote_smoke.cpp
                )
                target_compile_features(ovstorage_usd_resolver_search_path_remote_ovstorage_smoke PRIVATE cxx_std_17)
                target_compile_definitions(ovstorage_usd_resolver_search_path_remote_ovstorage_smoke
                    PRIVATE
                        OVS_SEARCH_PATH_REMOTE_OVSTORAGE=1
                )
                target_include_directories(ovstorage_usd_resolver_search_path_remote_ovstorage_smoke
                    PRIVATE
                        "${CMAKE_CURRENT_SOURCE_DIR}/tests"
                )
                target_link_libraries(ovstorage_usd_resolver_search_path_remote_ovstorage_smoke
                    PRIVATE
                        ovstorage::usd_resolver_ovstorage_bridge
                        ovstorage_usd_resolver_openusd
                        usd_m
                )
                if(_ovs_ovstorage_lib_dir)
                    set_target_properties(ovstorage_usd_resolver_search_path_remote_ovstorage_smoke PROPERTIES
                        BUILD_RPATH "${_ovs_ovstorage_lib_dir}"
                    )
                endif()
                add_dependencies(
                    ovstorage_usd_resolver_search_path_remote_ovstorage_smoke
                    ovstorage_usd_resolver_openusd
                )
                add_test(
                    NAME ovstorage_usd_resolver.search_path_remote_roots_ovstorage
                    COMMAND
                        ovstorage_usd_resolver_search_path_remote_ovstorage_smoke
                        ${CMAKE_CURRENT_BINARY_DIR}/resources
                        "${_ovs_ovstorage_plugin_dir}"
                )
                set_tests_properties(ovstorage_usd_resolver.search_path_remote_roots_ovstorage PROPERTIES
                    ENVIRONMENT "${_ovs_openusd_bridge_http_env}"
                )
            endif()

            # Existence probes ask the stack for existence only (#422): with
            # `metadata_cache` over the S3 provider, a route that opts into
            # list-backed stats, and no missing answer kept by the resolver
            # (Kit's negative TTL of 0), 100 CreateIdentifier and 100 Resolve
            # calls anchored in one directory reach a loopback S3-compatible
            # origin as one listing and no stat. Needs the S3, cache and HTTP
            # provider plugins.
            list(FIND _ovs_uri_schemes_normalized "s3" _ovs_existence_probe_s3_scheme_index)
            if(_ovs_ovstorage_plugin_dir AND NOT _ovs_existence_probe_s3_scheme_index EQUAL -1)
                add_executable(ovstorage_usd_resolver_existence_probe_listing_smoke
                    tests/openusd/existence_probe_listing_smoke.cpp
                )
                target_compile_features(ovstorage_usd_resolver_existence_probe_listing_smoke PRIVATE cxx_std_17)
                target_include_directories(ovstorage_usd_resolver_existence_probe_listing_smoke
                    PRIVATE
                        "${CMAKE_CURRENT_SOURCE_DIR}/tests"
                )
                target_link_libraries(ovstorage_usd_resolver_existence_probe_listing_smoke
                    PRIVATE
                        ovstorage::usd_resolver_ovstorage_bridge
                        ovstorage_usd_resolver_openusd
                        usd_m
                        Threads::Threads
                )
                if(_ovs_ovstorage_lib_dir)
                    set_target_properties(ovstorage_usd_resolver_existence_probe_listing_smoke PROPERTIES
                        BUILD_RPATH "${_ovs_ovstorage_lib_dir}"
                    )
                endif()
                add_dependencies(
                    ovstorage_usd_resolver_existence_probe_listing_smoke
                    ovstorage_usd_resolver_openusd
                )
                add_test(
                    NAME ovstorage_usd_resolver.existence_probe_listing
                    COMMAND
                        ovstorage_usd_resolver_existence_probe_listing_smoke
                        ${CMAKE_CURRENT_BINARY_DIR}/resources
                        "${_ovs_ovstorage_plugin_dir}"
                )
                set_tests_properties(ovstorage_usd_resolver.existence_probe_listing PROPERTIES
                    ENVIRONMENT "${_ovs_openusd_bridge_http_env}"
                    TIMEOUT 120
                )
            endif()

            # `openusd_reload` case 1 on a `file`-root stack rewritten on
            # disk. The core plugin's `alias` layer maps an `http://` prefix
            # onto the file root, since the resolver never claims `file:`.
            if(_ovs_ovstorage_plugin_dir AND NOT _ovs_http_scheme_index EQUAL -1)
                add_executable(ovstorage_usd_resolver_openusd_reload_ovstorage_smoke
                    tests/openusd/reload_smoke.cpp
                )
                target_compile_features(ovstorage_usd_resolver_openusd_reload_ovstorage_smoke PRIVATE cxx_std_17)
                target_compile_definitions(ovstorage_usd_resolver_openusd_reload_ovstorage_smoke
                    PRIVATE
                        OVS_RELOAD_SMOKE_OVSTORAGE=1
                )
                target_include_directories(ovstorage_usd_resolver_openusd_reload_ovstorage_smoke
                    PRIVATE
                        "${CMAKE_CURRENT_SOURCE_DIR}/tests"
                )
                target_link_libraries(ovstorage_usd_resolver_openusd_reload_ovstorage_smoke
                    PRIVATE
                        ovstorage::usd_resolver_ovstorage_bridge
                        usd_m
                )
                if(_ovs_ovstorage_lib_dir)
                    set_target_properties(ovstorage_usd_resolver_openusd_reload_ovstorage_smoke PROPERTIES
                        BUILD_RPATH "${_ovs_ovstorage_lib_dir}"
                    )
                endif()
                add_dependencies(
                    ovstorage_usd_resolver_openusd_reload_ovstorage_smoke
                    ovstorage_usd_resolver_openusd
                )
                add_test(
                    NAME ovstorage_usd_resolver.openusd_reload_ovstorage
                    COMMAND
                        ovstorage_usd_resolver_openusd_reload_ovstorage_smoke
                        ${CMAKE_CURRENT_BINARY_DIR}/resources
                        "${_ovs_ovstorage_plugin_dir}"
                )
                set_tests_properties(ovstorage_usd_resolver.openusd_reload_ovstorage PROPERTIES
                    ENVIRONMENT "${_ovs_openusd_bridge_http_env}"
                )
            endif()

            # The chained primary type over a StackConfig whose `alias` layer
            # maps a remote-looking root onto a local `file` root: the native
            # path and the alias both resolve through ovstorage (D-0019
            # item 8).
            if(_ovs_ovstorage_plugin_dir)
                add_executable(ovstorage_usd_resolver_primary_local_alias_smoke
                    tests/openusd/primary_local_alias_smoke.cpp
                )
                target_compile_features(ovstorage_usd_resolver_primary_local_alias_smoke PRIVATE cxx_std_17)
                target_include_directories(ovstorage_usd_resolver_primary_local_alias_smoke
                    PRIVATE
                        "${CMAKE_CURRENT_SOURCE_DIR}/tests"
                )
                target_link_libraries(ovstorage_usd_resolver_primary_local_alias_smoke
                    PRIVATE
                        ovstorage::usd_resolver_ovstorage_bridge
                        ovstorage_usd_resolver_openusd
                        usd_m
                )
                if(_ovs_ovstorage_lib_dir)
                    set_target_properties(ovstorage_usd_resolver_primary_local_alias_smoke PROPERTIES
                        BUILD_RPATH "${_ovs_ovstorage_lib_dir}"
                    )
                endif()
                add_dependencies(
                    ovstorage_usd_resolver_primary_local_alias_smoke
                    ovstorage_usd_resolver_openusd
                )
                add_test(
                    NAME ovstorage_usd_resolver.primary_local_alias
                    COMMAND
                        ovstorage_usd_resolver_primary_local_alias_smoke
                        ${CMAKE_CURRENT_BINARY_DIR}/resources
                        "${_ovs_ovstorage_plugin_dir}"
                )
                set_tests_properties(ovstorage_usd_resolver.primary_local_alias PROPERTIES
                    ENVIRONMENT "${_ovs_openusd_bridge_http_env}"
                )
            endif()

            # The chained primary type's local-form routing (#392) over a real
            # stack shaped like Kit's default StackConfig, a `file` layer with
            # a `file:///` connection. Local forms stay local by default or
            # with explicit KeepLocal. Route opts in to storage routing.
            # One process per scenario.
            if(_ovs_ovstorage_plugin_dir)
                add_executable(ovstorage_usd_resolver_primary_keep_local_ovstorage_smoke
                    tests/openusd/primary_keep_local_ovstorage_smoke.cpp
                )
                target_compile_features(ovstorage_usd_resolver_primary_keep_local_ovstorage_smoke PRIVATE cxx_std_17)
                target_include_directories(ovstorage_usd_resolver_primary_keep_local_ovstorage_smoke
                    PRIVATE
                        "${CMAKE_CURRENT_SOURCE_DIR}/tests"
                )
                target_link_libraries(ovstorage_usd_resolver_primary_keep_local_ovstorage_smoke
                    PRIVATE
                        ovstorage::usd_resolver_ovstorage_bridge
                        ovstorage_usd_resolver_openusd
                        usd_m
                )
                if(_ovs_ovstorage_lib_dir)
                    set_target_properties(ovstorage_usd_resolver_primary_keep_local_ovstorage_smoke PROPERTIES
                        BUILD_RPATH "${_ovs_ovstorage_lib_dir}"
                    )
                endif()
                add_dependencies(
                    ovstorage_usd_resolver_primary_keep_local_ovstorage_smoke
                    ovstorage_usd_resolver_openusd
                )
                foreach(_ovs_keep_local_scenario default routed kept-local)
                    string(REPLACE "-" "_" _ovs_keep_local_test "${_ovs_keep_local_scenario}")
                    add_test(
                        NAME ovstorage_usd_resolver.primary_keep_local_ovstorage_${_ovs_keep_local_test}
                        COMMAND
                            ovstorage_usd_resolver_primary_keep_local_ovstorage_smoke
                            ${CMAKE_CURRENT_BINARY_DIR}/resources
                            "${_ovs_ovstorage_plugin_dir}"
                            ${_ovs_keep_local_scenario}
                    )
                    set_tests_properties(
                        ovstorage_usd_resolver.primary_keep_local_ovstorage_${_ovs_keep_local_test} PROPERTIES
                            ENVIRONMENT "${_ovs_openusd_bridge_http_env}"
                    )
                endforeach()
            endif()

            # Concrete-bridge USDZ smoke. Serves a synthetic USDZ
            # through the loopback HTTP fixture, opens it through
            # a redirect-follower -> http Stack, then hands the
            # materialized outer package to OpenUSD's package
            # resolver for inner composition. Complements the
            # fake-bridge USDZ smoke by
            # closing the ovstorage side of the release-criteria bullet
            # "USDZ is covered by an automated or documented smoke."
            add_executable(ovstorage_usd_resolver_openusd_ovstorage_bridge_usdz_smoke
                tests/openusd/ovstorage_bridge_usdz_smoke.cpp
            )
            target_compile_features(ovstorage_usd_resolver_openusd_ovstorage_bridge_usdz_smoke PRIVATE cxx_std_17)
            target_include_directories(ovstorage_usd_resolver_openusd_ovstorage_bridge_usdz_smoke
                PRIVATE
                    "${CMAKE_CURRENT_SOURCE_DIR}/tests"
            )
            target_link_libraries(ovstorage_usd_resolver_openusd_ovstorage_bridge_usdz_smoke
                PRIVATE
                    ovstorage::usd_resolver_ovstorage_bridge
                    usd_m
                    Threads::Threads
            )
            if(_ovs_ovstorage_lib_dir)
                set_target_properties(ovstorage_usd_resolver_openusd_ovstorage_bridge_usdz_smoke PROPERTIES
                    BUILD_RPATH "${_ovs_ovstorage_lib_dir}"
                )
            endif()
            add_dependencies(
                ovstorage_usd_resolver_openusd_ovstorage_bridge_usdz_smoke
                ovstorage_usd_resolver_openusd
            )
            add_test(
                NAME ovstorage_usd_resolver.openusd_ovstorage_bridge_usdz
                COMMAND
                    ovstorage_usd_resolver_openusd_ovstorage_bridge_usdz_smoke
                    ${CMAKE_CURRENT_BINARY_DIR}/resources
                    "${_ovs_ovstorage_plugin_dir}"
            )
            set_tests_properties(ovstorage_usd_resolver.openusd_ovstorage_bridge_usdz PROPERTIES
                ENVIRONMENT "${_ovs_openusd_bridge_http_env}"
            )

            # The CLI uses `--stack-config <toml>`, backed by ovstorage's
            # StackConfig loader. Stage-open end-to-end coverage also lives in
            # the library-level smokes that build a `LayerHandle` in-process:
            # `openusd_ovstorage_bridge_smoke` (root layer + child
            # composition) and `openusd_ovstorage_bridge_usdz_smoke`.

            add_executable(ovstorage_usd_resolver_live_http_stage_smoke
                tests/openusd/ovstorage_live_http_stage_smoke.cpp
            )
            target_compile_features(ovstorage_usd_resolver_live_http_stage_smoke PRIVATE cxx_std_17)
            target_link_libraries(ovstorage_usd_resolver_live_http_stage_smoke
                PRIVATE
                    ovstorage::usd_resolver_ovstorage_bridge
                    usd_m
            )
            if(_ovs_ovstorage_lib_dir)
                set_target_properties(ovstorage_usd_resolver_live_http_stage_smoke PROPERTIES
                    BUILD_RPATH "${_ovs_ovstorage_lib_dir}"
                )
            endif()
            add_dependencies(
                ovstorage_usd_resolver_live_http_stage_smoke
                ovstorage_usd_resolver_openusd
            )
            add_test(
                NAME ovstorage_usd_resolver.live_http_stage
                COMMAND
                    ovstorage_usd_resolver_live_http_stage_smoke
                    ${CMAKE_CURRENT_BINARY_DIR}/resources
                    "${_ovs_ovstorage_plugin_dir}"
            )
            set_tests_properties(ovstorage_usd_resolver.live_http_stage PROPERTIES
                ENVIRONMENT "${_ovs_openusd_bridge_http_env}"
                SKIP_RETURN_CODE 77
            )

            # Env-var-gated live S3 smoke. Same shape as the live
            # HTTP smoke — skipped unless
            # OVS_USD_RESOLVER_LIVE_S3_STAGE_URL is set. Additional
            # env knobs
            # (OVS_USD_RESOLVER_LIVE_S3_STAGE_REGION, ..._ENDPOINT,
            # ..._PROFILE, ..._COMPAT, ..._REQUESTER_PAYS) let a single
            # binary drive AWS qualification or optional non-AWS provider
            # compatibility investigations.
            add_executable(ovstorage_usd_resolver_live_s3_stage_smoke
                tests/openusd/ovstorage_live_s3_stage_smoke.cpp
            )
            target_compile_features(ovstorage_usd_resolver_live_s3_stage_smoke PRIVATE cxx_std_17)
            target_link_libraries(ovstorage_usd_resolver_live_s3_stage_smoke
                PRIVATE
                    ovstorage::usd_resolver_ovstorage_bridge
                    usd_m
            )
            if(_ovs_ovstorage_lib_dir)
                set_target_properties(ovstorage_usd_resolver_live_s3_stage_smoke PROPERTIES
                    BUILD_RPATH "${_ovs_ovstorage_lib_dir}"
                )
            endif()
            add_dependencies(
                ovstorage_usd_resolver_live_s3_stage_smoke
                ovstorage_usd_resolver_openusd
            )
            add_test(
                NAME ovstorage_usd_resolver.live_s3_stage
                COMMAND
                    ovstorage_usd_resolver_live_s3_stage_smoke
                    ${CMAKE_CURRENT_BINARY_DIR}/resources
                    "${_ovs_ovstorage_plugin_dir}"
            )
            set_tests_properties(ovstorage_usd_resolver.live_s3_stage PROPERTIES
                ENVIRONMENT "${_ovs_openusd_bridge_http_env}"
                SKIP_RETURN_CODE 77
            )

            # Opt-in live proof for the shipping hf:// default. The fixture is
            # a public NVIDIA sample pinned to an immutable repository commit;
            # normal test runs skip before performing network IO.
            if(NOT _ovs_hf_scheme_index EQUAL -1)
                add_executable(ovstorage_usd_resolver_live_hf_stage_smoke
                    tests/openusd/ovstorage_live_hf_stage_smoke.cpp
                )
                target_compile_features(ovstorage_usd_resolver_live_hf_stage_smoke PRIVATE cxx_std_17)
                target_link_libraries(ovstorage_usd_resolver_live_hf_stage_smoke
                    PRIVATE
                        ovstorage::usd_resolver_ovstorage_bridge
                        usd_m
                )
                if(_ovs_ovstorage_lib_dir)
                    set_target_properties(ovstorage_usd_resolver_live_hf_stage_smoke PROPERTIES
                        BUILD_RPATH "${_ovs_ovstorage_lib_dir}"
                    )
                endif()
                add_dependencies(
                    ovstorage_usd_resolver_live_hf_stage_smoke
                    ovstorage_usd_resolver_openusd
                )
                add_test(
                    NAME ovstorage_usd_resolver.live_hf_stage
                    COMMAND
                        ovstorage_usd_resolver_live_hf_stage_smoke
                        ${CMAKE_CURRENT_BINARY_DIR}/resources
                        "${_ovs_ovstorage_plugin_dir}"
                )
                set_tests_properties(ovstorage_usd_resolver.live_hf_stage PROPERTIES
                    ENVIRONMENT "${_ovs_openusd_bridge_http_env}"
                    SKIP_RETURN_CODE 77
                )
            endif()

            # Env-var-gated live smoke that exercises the
            # `setDefaultResolverStorage` + `ScopedDefaultContext` embedder
            # ergonomic against a real HTTP(S)-hosted URL. Reuses
            # `OVS_USD_RESOLVER_LIVE_HTTP_STAGE_URL` — one URL exercises
            # both this smoke and the plain live_http_stage smoke.
            add_executable(ovstorage_usd_resolver_live_default_context_stage_smoke
                tests/openusd/live_default_context_stage_smoke.cpp
            )
            target_compile_features(ovstorage_usd_resolver_live_default_context_stage_smoke PRIVATE cxx_std_17)
            target_link_libraries(ovstorage_usd_resolver_live_default_context_stage_smoke
                PRIVATE
                    ovstorage_usd_resolver_openusd
                    ovstorage::usd_resolver_ovstorage_bridge
                    usd_m
            )
            if(_ovs_ovstorage_lib_dir)
                set_target_properties(ovstorage_usd_resolver_live_default_context_stage_smoke PROPERTIES
                    BUILD_RPATH "${_ovs_ovstorage_lib_dir}"
                )
            endif()
            add_test(
                NAME ovstorage_usd_resolver.live_default_context_stage
                COMMAND
                    ovstorage_usd_resolver_live_default_context_stage_smoke
                    ${CMAKE_CURRENT_BINARY_DIR}/resources
                    "${_ovs_ovstorage_plugin_dir}"
            )
            set_tests_properties(ovstorage_usd_resolver.live_default_context_stage PROPERTIES
                ENVIRONMENT "${_ovs_openusd_bridge_http_env}"
                SKIP_RETURN_CODE 77
            )

            # Env-var-gated live smoke that exercises per-storage
            # isolation: two independent storages with different
            # `isolationKey`s and independent trace sinks each open
            # the same URL under their own `ArResolverContextBinder`.
            # The resolver holds no per-storage cache root — the
            # ovstorage runtime picks the materialized-file location
            # and hands the resolver a lease — so isolation is
            # asserted at the trace-sink level (each sink observes only
            # its own storage's `open_asset.*` events). Reuses the same
            # env var as above.
            add_executable(ovstorage_usd_resolver_live_isolation_two_storages_smoke
                tests/openusd/live_isolation_two_storages_smoke.cpp
            )
            target_compile_features(ovstorage_usd_resolver_live_isolation_two_storages_smoke PRIVATE cxx_std_17)
            target_link_libraries(ovstorage_usd_resolver_live_isolation_two_storages_smoke
                PRIVATE
                    ovstorage_usd_resolver_openusd
                    ovstorage::usd_resolver_ovstorage_bridge
                    usd_m
            )
            if(_ovs_ovstorage_lib_dir)
                set_target_properties(ovstorage_usd_resolver_live_isolation_two_storages_smoke PROPERTIES
                    BUILD_RPATH "${_ovs_ovstorage_lib_dir}"
                )
            endif()
            add_test(
                NAME ovstorage_usd_resolver.live_isolation_two_storages
                COMMAND
                    ovstorage_usd_resolver_live_isolation_two_storages_smoke
                    ${CMAKE_CURRENT_BINARY_DIR}/resources
                    "${_ovs_ovstorage_plugin_dir}"
            )
            set_tests_properties(ovstorage_usd_resolver.live_isolation_two_storages PROPERTIES
                ENVIRONMENT "${_ovs_openusd_bridge_http_env}"
                SKIP_RETURN_CODE 77
            )

            # Env-var-gated live write smoke against a real S3
            # bucket. Skipped unless
            # `OVS_USD_RESOLVER_LIVE_WRITE_STAGE_URL` is set. Real
            # end-to-end write proof — the fake-bridge OpenUSD-level
            # smoke covers the resolver's write path; this covers the
            # ovstorage backend PUT.
            add_executable(ovstorage_usd_resolver_live_write_stage_smoke
                tests/openusd/live_write_stage_smoke.cpp
            )
            target_compile_features(ovstorage_usd_resolver_live_write_stage_smoke PRIVATE cxx_std_17)
            target_link_libraries(ovstorage_usd_resolver_live_write_stage_smoke
                PRIVATE
                    ovstorage_usd_resolver_openusd
                    ovstorage::usd_resolver_ovstorage_bridge
                    usd_m
            )
            if(_ovs_ovstorage_lib_dir)
                set_target_properties(ovstorage_usd_resolver_live_write_stage_smoke PROPERTIES
                    BUILD_RPATH "${_ovs_ovstorage_lib_dir}"
                )
            endif()
            add_test(
                NAME ovstorage_usd_resolver.live_write_stage
                COMMAND
                    ovstorage_usd_resolver_live_write_stage_smoke
                    ${CMAKE_CURRENT_BINARY_DIR}/resources
                    "${_ovs_ovstorage_plugin_dir}"
            )
            set_tests_properties(ovstorage_usd_resolver.live_write_stage PROPERTIES
                ENVIRONMENT "${_ovs_openusd_bridge_http_env}"
                SKIP_RETURN_CODE 77
            )
        endif()
    endif()

    # Host-owned stack API. Test TUs compile at C++17 against host.hpp /
    # openusd_host.hpp, the way a C++17 host does.
    if(OVS_USD_RESOLVER_BUILD_OPENUSD_PLUGIN)
        # Registration and dispatch-check diagnostics. One process per
        # scenario: OpenUSD's resolver is a process-wide singleton.
        add_executable(ovstorage_usd_resolver_host_api_registration_smoke
            tests/openusd/host_api_registration_diagnostics_smoke.cpp
        )
        set_target_properties(ovstorage_usd_resolver_host_api_registration_smoke PROPERTIES
            CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF
        )
        target_include_directories(ovstorage_usd_resolver_host_api_registration_smoke
            PRIVATE
                "${CMAKE_CURRENT_SOURCE_DIR}/tests"
                "${CMAKE_CURRENT_BINARY_DIR}/generated"
        )
        target_link_libraries(ovstorage_usd_resolver_host_api_registration_smoke
            PRIVATE
                ovstorage::usd_resolver_core
                usd_m
        )
        add_dependencies(ovstorage_usd_resolver_host_api_registration_smoke ovstorage_usd_resolver_openusd)
        foreach(_ovs_scenario IN ITEMS diagnostics competitor unloadable impostor)
            add_test(
                NAME ovstorage_usd_resolver.host_api_registration_${_ovs_scenario}
                COMMAND
                    ovstorage_usd_resolver_host_api_registration_smoke
                    ${CMAKE_CURRENT_BINARY_DIR}/resources
                    ${_ovs_scenario}
            )
            set_tests_properties(ovstorage_usd_resolver.host_api_registration_${_ovs_scenario} PROPERTIES
                ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
            )
        endforeach()
    endif()

    if(TARGET ovstorage_usd_resolver_openusd AND TARGET ovstorage_usd_resolver_host AND
       OVS_OVSTORAGE_C_SOURCE_DIR AND NOT OVS_OVSTORAGE_LIBRARY AND
       (WIN32 OR CMAKE_SYSTEM_NAME STREQUAL "Linux"))
        # Model a package consumer embedding ovstorage's C runtime in its own library.
        add_library(ovstorage_usd_resolver_test_host_consumer SHARED tests/installed/host_consumer.cpp)
        set_target_properties(ovstorage_usd_resolver_test_host_consumer PROPERTIES
            CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF
        )
        target_link_libraries(ovstorage_usd_resolver_test_host_consumer PRIVATE
            ovs_ovstorage_capi ovstorage_usd_resolver_openusd ovstorage::usd_resolver_core usd_m
        )
        add_executable(ovstorage_usd_resolver_host_consumer_smoke tests/installed/host_consumer_main.cpp)
        target_link_libraries(ovstorage_usd_resolver_host_consumer_smoke PRIVATE
            ovstorage_usd_resolver_test_host_consumer
        )
        add_test(NAME ovstorage_usd_resolver.host_api_shared_library
            COMMAND ovstorage_usd_resolver_host_consumer_smoke
                "${CMAKE_CURRENT_BINARY_DIR}/resources" "${CMAKE_CURRENT_BINARY_DIR}"
        )
        set_tests_properties(ovstorage_usd_resolver.host_api_shared_library PROPERTIES
            PASS_REGULAR_EXPRESSION "installed host consumer OK"
            TIMEOUT 60
            ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
        )
        if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_NM)
            add_test(NAME ovstorage_usd_resolver.host_api_shared_library_exports
                COMMAND ${CMAKE_COMMAND}
                    "-DOVS_LIBRARY=$<TARGET_FILE:ovstorage_usd_resolver_test_host_consumer>"
                    "-DOVS_NM=${CMAKE_NM}"
                    "-DOVS_EXPECTED="
                    -P "${CMAKE_CURRENT_SOURCE_DIR}/tests/cmake/ovstorage_exports_test.cmake"
            )
        endif()
    endif()

    if(TARGET ovstorage_usd_resolver_host AND OVS_OVSTORAGE_C_SOURCE_DIR AND
       CMAKE_SYSTEM_NAME STREQUAL "Linux")
        # Compile the installed-consumer hosts in-tree as well, so the
        # directory-wide OVSTORAGE_NO_ORIGINAL_NAMES also covers sources that
        # otherwise build only in the separate installed-package projects.
        add_library(ovstorage_usd_resolver_verb_first_hosts OBJECT
            tests/support/foreign_host/foreign_host.c
            tests/installed/c_app/main.c
            tests/openusd/host_api_stack_smoke.cpp
        )
        target_include_directories(ovstorage_usd_resolver_verb_first_hosts PRIVATE
            "${CMAKE_CURRENT_SOURCE_DIR}/tests"
            "${CMAKE_CURRENT_SOURCE_DIR}/tests/support/openusd_host_shim"
        )
        target_link_libraries(ovstorage_usd_resolver_verb_first_hosts PRIVATE
            ovstorage::usd_resolver_host Threads::Threads)
        if(OVS_USD_RESOLVER_BUILD_OPENUSD_PLUGIN)
            target_sources(ovstorage_usd_resolver_verb_first_hosts PRIVATE
                tests/installed/host_consumer.cpp
                tests/openusd/kit_shaped_primary_smoke.cpp
            )
            target_link_libraries(ovstorage_usd_resolver_verb_first_hosts PRIVATE usd_m)
        endif()

        # A second, separately compiled copy of ovstorage's C runtime in a
        # shared library whose symbols are all hidden except the test entry
        # points: the "host embeds a different copy" case the export/import
        # handoff exists for.
        file(GLOB _ovs_foreign_c_sources "${OVS_OVSTORAGE_C_SOURCE_DIR}/*.c")
        set(_ovs_foreign_map "${CMAKE_CURRENT_SOURCE_DIR}/tests/support/foreign_host/foreign_host.map")
        add_library(ovstorage_usd_resolver_test_foreign_host SHARED
            tests/support/foreign_host/foreign_host.c
            tests/support/counting_layer.c
            ${_ovs_foreign_c_sources}
        )
        set_target_properties(ovstorage_usd_resolver_test_foreign_host PROPERTIES
            C_STANDARD 11
            C_STANDARD_REQUIRED YES
            C_EXTENSIONS NO
            C_VISIBILITY_PRESET hidden
            LINK_DEPENDS "${_ovs_foreign_map}"
        )
        target_include_directories(ovstorage_usd_resolver_test_foreign_host
            PRIVATE
                "${OVS_OVSTORAGE_INCLUDE_DIR}"
                "${CMAKE_CURRENT_SOURCE_DIR}/tests/support"
        )
        target_compile_definitions(ovstorage_usd_resolver_test_foreign_host
            PRIVATE
                _POSIX_C_SOURCE=200809L
                _XOPEN_SOURCE=700
                _FILE_OFFSET_BITS=64
        )
        target_link_libraries(ovstorage_usd_resolver_test_foreign_host
            PRIVATE
                Threads::Threads
                ${CMAKE_DL_LIBS}
        )
        target_link_options(ovstorage_usd_resolver_test_foreign_host
            PRIVATE
                "LINKER:--version-script=${_ovs_foreign_map}"
                "LINKER:--no-undefined"
        )

        add_executable(ovstorage_usd_resolver_host_api_stack_smoke
            tests/openusd/host_api_stack_smoke.cpp
            tests/support/counting_layer.c
        )
        set_target_properties(ovstorage_usd_resolver_host_api_stack_smoke PROPERTIES
            CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF
        )
        target_include_directories(ovstorage_usd_resolver_host_api_stack_smoke
            PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/tests"
        )
        target_link_libraries(ovstorage_usd_resolver_host_api_stack_smoke
            PRIVATE
                ovstorage::usd_resolver_host
                ovstorage_usd_resolver_test_foreign_host
                Threads::Threads
        )
        add_test(
            NAME ovstorage_usd_resolver.host_api_stack
            COMMAND ovstorage_usd_resolver_host_api_stack_smoke
        )

        if(OVS_USD_RESOLVER_BUILD_OPENUSD_PLUGIN)
            add_executable(ovstorage_usd_resolver_openusd_write_message_ovstorage_smoke
                tests/openusd/openusd_write_message_ovstorage_smoke.cpp
                tests/support/counting_layer.c
            )
            set_target_properties(ovstorage_usd_resolver_openusd_write_message_ovstorage_smoke PROPERTIES
                CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF
            )
            target_include_directories(ovstorage_usd_resolver_openusd_write_message_ovstorage_smoke
                PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/tests"
            )
            target_link_libraries(ovstorage_usd_resolver_openusd_write_message_ovstorage_smoke
                PRIVATE
                    ovstorage::usd_resolver_host
                    ovstorage_usd_resolver_openusd
                    ovstorage::usd_resolver_core
                    usd_m
                    Threads::Threads
            )
            add_dependencies(ovstorage_usd_resolver_openusd_write_message_ovstorage_smoke
                ovstorage_usd_resolver_openusd)
            add_test(
                NAME ovstorage_usd_resolver.ovstorage_write_message
                COMMAND
                    ovstorage_usd_resolver_openusd_write_message_ovstorage_smoke
                    ${CMAKE_CURRENT_BINARY_DIR}/resources
                    ""
            )
            set_tests_properties(ovstorage_usd_resolver.ovstorage_write_message PROPERTIES
                ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
                TIMEOUT 60
            )
            if(_ovs_ovstorage_plugin_dir AND NOT _ovs_http_scheme_index EQUAL -1)
                add_test(
                    NAME ovstorage_usd_resolver.openusd_write_message_ovstorage
                    COMMAND
                        ovstorage_usd_resolver_openusd_write_message_ovstorage_smoke
                        ${CMAKE_CURRENT_BINARY_DIR}/resources
                        "${_ovs_ovstorage_plugin_dir}"
                )
                set_tests_properties(ovstorage_usd_resolver.openusd_write_message_ovstorage PROPERTIES
                    ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
                    TIMEOUT 60
                )
            endif()
        endif()

        if(OVS_USD_RESOLVER_BUILD_OPENUSD_PLUGIN AND _ovs_ovstorage_plugin_dir AND
           NOT _ovs_http_scheme_index EQUAL -1)
            add_executable(ovstorage_usd_resolver_default_storage_writes_smoke
                tests/openusd/default_storage_writes_ovstorage_smoke.cpp
            )
            set_target_properties(ovstorage_usd_resolver_default_storage_writes_smoke PROPERTIES
                CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF
            )
            target_include_directories(ovstorage_usd_resolver_default_storage_writes_smoke
                PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/tests"
            )
            target_link_libraries(ovstorage_usd_resolver_default_storage_writes_smoke
                PRIVATE
                    ovstorage::usd_resolver_host
                    ovstorage_usd_resolver_openusd
                    ovstorage::usd_resolver_core
                    usd_m
                    Threads::Threads
            )
            add_dependencies(ovstorage_usd_resolver_default_storage_writes_smoke
                ovstorage_usd_resolver_openusd)
            add_test(
                NAME ovstorage_usd_resolver.default_storage_writes
                COMMAND
                    ovstorage_usd_resolver_default_storage_writes_smoke
                    ${CMAKE_CURRENT_BINARY_DIR}/resources
                    "${_ovs_ovstorage_plugin_dir}"
            )
            set_tests_properties(ovstorage_usd_resolver.default_storage_writes PROPERTIES
                ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
                TIMEOUT 60
            )
        endif()

        if(OVS_USD_RESOLVER_BUILD_OPENUSD_PLUGIN AND _ovs_ovstorage_plugin_dir AND
           NOT _ovs_http_scheme_index EQUAL -1)
            add_executable(ovstorage_usd_resolver_host_api_openusd_smoke
                tests/openusd/host_api_openusd_smoke.cpp
            )
            set_target_properties(ovstorage_usd_resolver_host_api_openusd_smoke PROPERTIES
                CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF
            )
            target_include_directories(ovstorage_usd_resolver_host_api_openusd_smoke
                PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/tests"
            )
            target_link_libraries(ovstorage_usd_resolver_host_api_openusd_smoke
                PRIVATE
                    ovstorage::usd_resolver_host
                    ovstorage_usd_resolver_test_foreign_host
                    usd_m
                    Threads::Threads
            )
            add_dependencies(ovstorage_usd_resolver_host_api_openusd_smoke ovstorage_usd_resolver_openusd)
            add_test(
                NAME ovstorage_usd_resolver.host_api_openusd
                COMMAND
                    ovstorage_usd_resolver_host_api_openusd_smoke
                    ${CMAKE_CURRENT_BINARY_DIR}/resources
                    "${_ovs_ovstorage_plugin_dir}"
            )
            set_tests_properties(ovstorage_usd_resolver.host_api_openusd PROPERTIES
                ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
                TIMEOUT 60
            )

            # Kit's startup order with the chained primary type: the host's
            # stack and storage, the primary type and the merged context bound
            # around instance creation, then a stage over a routed remote, a
            # local and an unknown-scheme layer, opened and saved on a worker
            # (docs/primary-resolver-host-guide.md).
            add_executable(ovstorage_usd_resolver_kit_shaped_primary_smoke
                tests/openusd/kit_shaped_primary_smoke.cpp
            )
            set_target_properties(ovstorage_usd_resolver_kit_shaped_primary_smoke PROPERTIES
                CXX_STANDARD 17 CXX_STANDARD_REQUIRED ON CXX_EXTENSIONS OFF
            )
            target_include_directories(ovstorage_usd_resolver_kit_shaped_primary_smoke
                PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/tests"
            )
            target_link_libraries(ovstorage_usd_resolver_kit_shaped_primary_smoke
                PRIVATE
                    ovstorage::usd_resolver_host
                    usd_m
                    Threads::Threads
            )
            add_dependencies(ovstorage_usd_resolver_kit_shaped_primary_smoke ovstorage_usd_resolver_openusd)
            add_test(
                NAME ovstorage_usd_resolver.kit_shaped_primary_smoke
                COMMAND
                    ovstorage_usd_resolver_kit_shaped_primary_smoke
                    ${CMAKE_CURRENT_BINARY_DIR}/resources
                    "${_ovs_ovstorage_plugin_dir}"
            )
            set_tests_properties(ovstorage_usd_resolver.kit_shaped_primary_smoke PROPERTIES
                ENVIRONMENT "LD_LIBRARY_PATH=${OVS_USD_SDK_ROOT}/lib:${OVS_USD_SDK_ROOT}/plugin/usd"
                TIMEOUT 60
            )
        endif()
    endif()
endif()

# Windows needs both Kit runtime directories; imported link libraries alone
# do not teach the process loader where the DLLs are. Apply to every CTest,
# including CMake-script tests that launch the CLI as a child process.
if(WIN32 AND OVS_USD_RESOLVER_BUILD_TESTS AND OVS_USD_RESOLVER_BUILD_OPENUSD_PLUGIN)
    if(CMAKE_VERSION VERSION_LESS "3.22")
        message(FATAL_ERROR "Windows SDK-backed tests require CMake 3.22+ for DLL search paths")
    endif()
    get_property(_ovs_all_tests DIRECTORY PROPERTY TESTS)
    foreach(_test IN LISTS _ovs_all_tests)
        set_property(TEST "${_test}" APPEND PROPERTY ENVIRONMENT_MODIFICATION
            "PATH=path_list_prepend:${OVS_USD_SDK_ROOT}/lib"
            "PATH=path_list_prepend:${OVS_USD_SDK_ROOT}/bin"
            "PATH=path_list_prepend:${OVS_USD_SDK_ROOT}/plugin/usd"
            "PATH=path_list_prepend:$<TARGET_FILE_DIR:ovstorage_usd_resolver_core>")
    endforeach()
endif()

# The stock py312 SDK's split libraries need the selected Python runtime even
# in C++ tests. On Linux it lives beside Python3::Python (usually <python>/lib);
# on Windows it is the directory containing python312[_d].dll. Use the imported
# target so Debug tests select the Debug DLL when the Python SDK provides it.
# All tests, including embed_example, are registered in this directory; the
# examples/embed_resolver subdirectory only defines the consumer executable.
if(OVS_USD_RESOLVER_BUILD_OPENUSD_PLUGIN AND OVS_USD_SDK_LAYOUT STREQUAL "split" AND OVS_USD_RESOLVER_BUILD_TESTS)
    if(CMAKE_VERSION VERSION_LESS "3.22")
        message(FATAL_ERROR "Stock SDK tests require CMake 3.22+ for Python runtime search paths")
    endif()
    get_property(_ovs_all_tests DIRECTORY PROPERTY TESTS)
    foreach(_test IN LISTS _ovs_all_tests)
        if(WIN32)
            set_property(TEST "${_test}" APPEND PROPERTY ENVIRONMENT_MODIFICATION
                "PATH=path_list_prepend:$<TARGET_FILE_DIR:Python3::Python>")
        elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
            set_property(TEST "${_test}" APPEND PROPERTY ENVIRONMENT_MODIFICATION
                "LD_LIBRARY_PATH=path_list_prepend:$<TARGET_FILE_DIR:Python3::Python>")
        endif()
    endforeach()
endif()

if(OVS_USD_RESOLVER_INSTALL_WHEEL)
    include(cmake/InstallWheel.cmake)
endif()

if(OVS_USD_RESOLVER_INSTALL_NATIVE)
    include(cmake/InstallNative.cmake)
endif()
