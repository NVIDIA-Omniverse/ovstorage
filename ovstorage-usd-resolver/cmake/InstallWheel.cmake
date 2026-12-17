# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
get_target_property(_ovs_capi_type ovs_ovstorage_capi TYPE)
if(NOT _ovs_capi_type STREQUAL "STATIC_LIBRARY")
    message(FATAL_ERROR "Wheel builds require ovstorage C sources; an external prebuilt C API would leave an unbundled dependency")
endif()
if(APPLE)
    message(FATAL_ERROR "No Kit USD SDK is qualified for a macOS wheel; use source portability builds")
endif()
# Refresh the static wheel metadata when its Python requirement or bootstrap ABI changes.
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS
    "${PROJECT_SOURCE_DIR}/src/python/bootstrap.cpp" "${PROJECT_SOURCE_DIR}/pyproject.toml")
# The wheel's providers come from its declared ovstorage requirement, so its C
# API must come from the same minor line. Record that line from the same source.
ovs_ovstorage_sdk_version("${OVS_OVSTORAGE_SDK_ROOT}" "${OVS_OVSTORAGE_LAYOUT}" _ovs_storage_sdk_version
    _ovs_storage_sdk_version_file)
# The SDK's declared version is checked at configure time too.
if(_ovs_storage_sdk_version_file)
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_ovs_storage_sdk_version_file}")
endif()
ovs_check_wheel_ovstorage_requirement("${PROJECT_SOURCE_DIR}/pyproject.toml" "${_ovs_storage_sdk_version}"
    _ovs_ovstorage_api _ovs_requirement_error)
if(_ovs_requirement_error)
    message(FATAL_ERROR "Wheel build: ${_ovs_requirement_error}.")
endif()
# The package refuses any other bootstrap ABI when it loads; record the one built.
file(STRINGS "${PROJECT_SOURCE_DIR}/src/python/bootstrap.cpp" _ovs_python_abi
    REGEX "ovs_python_abi_version\\(\\) noexcept \\{ return [0-9]+; \\}")
list(LENGTH _ovs_python_abi _ovs_python_abi_lines)
# file(STRINGS) escapes the statement's semicolon, so match before it.
if(NOT _ovs_python_abi_lines EQUAL 1 OR NOT _ovs_python_abi MATCHES "\\{ return ([0-9]+)")
    message(FATAL_ERROR "Wheel build: cannot read the Python bootstrap ABI from src/python/bootstrap.cpp")
endif()
set(_ovs_python_abi "${CMAKE_MATCH_1}")

include("${CMAKE_CURRENT_LIST_DIR}/WheelPathMapping.cmake")
foreach(_target ovstorage_usd_resolver_core ovstorage_usd_resolver_openusd
        ovstorage_usd_resolver_python ovstorage_usd_resolver_cli ovs_ovstorage_capi)
    ovs_map_wheel_source_path(${_target} "${PROJECT_SOURCE_DIR}" "resolver")
    ovs_map_wheel_source_path(${_target} "${PROJECT_BINARY_DIR}" "build")
    ovs_map_wheel_source_path(${_target} "${OVS_USD_SDK_ROOT}" "openusd")
    ovs_map_wheel_source_path(${_target} "${OVS_OVSTORAGE_C_SOURCE_DIR}" "ovstorage/c-source")
    ovs_map_wheel_source_path(${_target} "${OVS_OVSTORAGE_INCLUDE_DIR}" "ovstorage/include")
    ovs_map_wheel_pdb_path(${_target})
endforeach()

foreach(_target ovstorage_usd_resolver_core ovstorage_usd_resolver_openusd ovstorage_usd_resolver_python)
    set_target_properties(${_target} PROPERTIES INSTALL_RPATH "$ORIGIN")
    install(TARGETS ${_target}
        LIBRARY DESTINATION lib COMPONENT wheel
        RUNTIME DESTINATION lib COMPONENT wheel)
endforeach()
set_target_properties(ovstorage_usd_resolver_cli PROPERTIES INSTALL_RPATH "$ORIGIN/../lib")
target_compile_definitions(ovstorage_usd_resolver_cli PRIVATE OVS_USD_RESOLVER_INSTALLED_CLI=1)
if(WIN32)
    # The loader must find the core DLL before entering main(). Keep the
    # executable beside its private DLLs; cli_path() hides the platform layout.
    install(TARGETS ovstorage_usd_resolver_cli RUNTIME DESTINATION lib COMPONENT wheel)
else()
    install(TARGETS ovstorage_usd_resolver_cli RUNTIME DESTINATION bin COMPONENT wheel)
endif()

# Use local variables so installed metadata never changes build-tree metadata.
function(_ovs_install_wheel_metadata)
    set(OVS_USD_RESOLVER_LIBRARY_PATH "../lib/${CMAKE_SHARED_LIBRARY_PREFIX}ovstorage_usd_resolver${CMAKE_SHARED_LIBRARY_SUFFIX}")
    set(OVS_USD_RESOLVER_PLUGIN_ROOT ".")
    set(OVS_USD_RESOLVER_RESOURCE_PATH ".")
    configure_file(resources/plugInfo.json.in wheel/plugInfo.json @ONLY)
    install(FILES "${CMAKE_CURRENT_BINARY_DIR}/wheel/plugInfo.json" DESTINATION plugin COMPONENT wheel)
endfunction()
_ovs_install_wheel_metadata()

# The wheel links the C API, including its copied MIT TOML parser. Rust
# provider code and its notices are distributed by the ovstorage dependency.
install(FILES "${OVS_OVSTORAGE_C_SOURCE_DIR}/vendor/tomlc17/LICENSE"
    DESTINATION licenses RENAME tomlc17-LICENSE COMPONENT wheel)

# Wheels advertise one exact host ABI, so require the acquisition receipt.
set(_ovs_sdk_marker "${OVS_USD_SDK_ROOT}/.ovs-openusd-sdk.json")
if(NOT EXISTS "${_ovs_sdk_marker}")
    message(FATAL_ERROR "Wheel builds require the pinned SDK acquisition helper and its provenance receipt")
endif()
file(READ "${_ovs_sdk_marker}" _ovs_sdk_provenance)
string(JSON _ovs_sdk_version GET "${_ovs_sdk_provenance}" version)
string(JSON _ovs_sdk_package GET "${_ovs_sdk_provenance}" package)
if(NOT _ovs_sdk_version STREQUAL "0.25.11.kit.4-gl.21081" OR
   NOT _ovs_sdk_package MATCHES "^usd\\.nopy\\.(manylinux_2_35_(x86_64|aarch64)|windows-x86_64)\\.ov-full-monolithic\\.release$")
    message(FATAL_ERROR "SDK receipt is not the selected Kit nopy 25.11 flavour")
endif()
file(SHA256 "${OVS_USD_SDK_ROOT}/${OVS_USD_SDK_PRIMARY_LIBRARY}" _ovs_sdk_library_hash)
# The runtime check compares build identities (BuildIdentity.cmake), so a
# signed or stripped copy of the same build passes; it also accepts the
# build-time file's exact bytes, the hash recorded beside it. The wheel's Kit
# SDK records an identity on each platform (a GNU build-id, or the Authenticode
# image hash its Windows release DLL needs CMake 3.24+ to read), so a fallback
# here means this CMake cannot read it.
string(JSON _ovs_sdk_library_build_id GET "${_ovs_build_info_static}" openusd build_id)
if(_ovs_sdk_library_build_id MATCHES "^sha256:")
    message(FATAL_ERROR "The wheel records ${OVS_USD_SDK_PRIMARY_LIBRARY}'s build identity, and this CMake "
        "(${CMAKE_VERSION}) reads none; reading a Windows DLL's Authenticode image hash needs CMake 3.24 or newer")
endif()
# A revision inferred from Git is read at configure time. Checking out another
# commit can leave every version file unchanged, so reconfigure when the
# checkout's HEAD or the ref it names moves; otherwise build-info would keep
# the old commit while the build compiles the new sources.
function(_ovs_wheel_track_git_head dir)
    execute_process(COMMAND git -C "${dir}" rev-parse --path-format=absolute
            --git-path HEAD --git-path packed-refs
        OUTPUT_VARIABLE _paths OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET RESULT_VARIABLE _result)
    if(NOT _result EQUAL 0)
        return()
    endif()
    string(REPLACE "\n" ";" _paths "${_paths}")
    execute_process(COMMAND git -C "${dir}" symbolic-ref -q HEAD
        OUTPUT_VARIABLE _ref OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET RESULT_VARIABLE _result)
    if(_result EQUAL 0 AND _ref)
        execute_process(COMMAND git -C "${dir}" rev-parse --path-format=absolute --git-path "${_ref}"
            OUTPUT_VARIABLE _ref_path OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
        list(APPEND _paths "${_ref_path}")
    endif()
    foreach(_path IN LISTS _paths)
        if(_path AND EXISTS "${_path}")
            set_property(DIRECTORY "${PROJECT_SOURCE_DIR}" APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${_path}")
        endif()
    endforeach()
endfunction()
set(OVS_OVSTORAGE_SOURCE_REVISION "" CACHE STRING "Exact ovstorage source commit recorded in wheel provenance")
if(NOT OVS_OVSTORAGE_SOURCE_REVISION)
    get_filename_component(_ovs_real_header "${OVS_OVSTORAGE_INCLUDE_DIR}/ovstorage.h" REALPATH)
    get_filename_component(_ovs_real_include "${_ovs_real_header}" DIRECTORY)
    execute_process(COMMAND git -C "${_ovs_real_include}" rev-parse HEAD
        OUTPUT_VARIABLE OVS_OVSTORAGE_SOURCE_REVISION OUTPUT_STRIP_TRAILING_WHITESPACE
        ERROR_QUIET)
    _ovs_wheel_track_git_head("${_ovs_real_include}")
endif()
string(LENGTH "${OVS_OVSTORAGE_SOURCE_REVISION}" _ovs_revision_length)
if(NOT _ovs_revision_length EQUAL 40 OR NOT OVS_OVSTORAGE_SOURCE_REVISION MATCHES "^[0-9a-f]+$")
    message(FATAL_ERROR "Wheel provenance requires the exact 40-digit OVS_OVSTORAGE_SOURCE_REVISION (or a git source checkout)")
endif()
set(OVS_USD_RESOLVER_SOURCE_REVISION "" CACHE STRING "Resolver source commit for wheel evidence")
if(NOT OVS_USD_RESOLVER_SOURCE_REVISION)
    execute_process(COMMAND git -C "${PROJECT_SOURCE_DIR}" rev-parse HEAD
        OUTPUT_VARIABLE OVS_USD_RESOLVER_SOURCE_REVISION OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
    _ovs_wheel_track_git_head("${PROJECT_SOURCE_DIR}")
endif()
string(LENGTH "${OVS_USD_RESOLVER_SOURCE_REVISION}" _ovs_resolver_revision_length)
if(NOT _ovs_resolver_revision_length EQUAL 40 OR NOT OVS_USD_RESOLVER_SOURCE_REVISION MATCHES "^[0-9a-f]+$")
    message(FATAL_ERROR "Wheel provenance requires OVS_USD_RESOLVER_SOURCE_REVISION or a git checkout")
endif()
# Preserve the Kit acquisition receipt and take the runtime fields from the linked SDK.
foreach(key IN ITEMS layout library_name build_id)
    string(JSON _ovs_value GET "${_ovs_build_info_static}" openusd ${key})
    _ovs_build_info_set_string(_ovs_sdk_provenance "${_ovs_value}" ${key})
endforeach()
string(JSON _ovs_wheel_info SET "${_ovs_build_info_static}" openusd "${_ovs_sdk_provenance}")
_ovs_build_info_set_string(_ovs_wheel_info "${OVS_USD_RESOLVER_SOURCE_REVISION}" resolver_source_revision)
_ovs_build_info_set_string(_ovs_wheel_info "${_ovs_sdk_library_hash}" openusd_library_sha256)
_ovs_build_info_set_string(_ovs_wheel_info "${OVS_OVSTORAGE_SOURCE_REVISION}" ovstorage_source_revision)
_ovs_build_info_set_string(_ovs_wheel_info "${_ovs_ovstorage_api}" ovstorage_api)
_ovs_build_info_set_string(_ovs_wheel_info "ovstorage Python distribution" provider_source)
string(JSON _ovs_wheel_info SET "${_ovs_wheel_info}" python_native_abi "${_ovs_python_abi}")
set(_ovs_wheel_static "${CMAKE_CURRENT_BINARY_DIR}/wheel/build-info.static.json")
file(CONFIGURE OUTPUT "${_ovs_wheel_static}" CONTENT "@_ovs_wheel_info@\n" @ONLY)

install(CODE "
    set(OVS_BUILD_INFO_STATIC \"${_ovs_wheel_static}\")
    set(OVS_BUILD_INFO_ROOT \"\$ENV{DESTDIR}\${CMAKE_INSTALL_PREFIX}\")
    set(OVS_BUILD_INFO_FILES
        \"lib/$<TARGET_FILE_NAME:ovstorage_usd_resolver_core>\"
        \"lib/$<TARGET_FILE_NAME:ovstorage_usd_resolver_openusd>\"
        \"lib/$<TARGET_FILE_NAME:ovstorage_usd_resolver_python>\"
        \"plugin/plugInfo.json\")
    include(\"${CMAKE_CURRENT_LIST_DIR}/WriteBuildInfo.cmake\")
" COMPONENT wheel)
