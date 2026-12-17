# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Describe an OpenUSD SDK from the files it ships, without find_package, so the
# same logic runs at configure time and in `cmake -P` regression tests.
#
# ovs_detect_usd_sdk(<sdk_root> <build_type>) reads <sdk_root>/pxrConfig.cmake,
# <sdk_root>/cmake/pxrTargets*.cmake, <sdk_root>/include/pxr/pxr.h and the
# optional acquisition receipt <sdk_root>/.ovs-openusd-sdk.json. It sets in the
# caller's scope:
#
#   OVS_USD_SDK_DETECTED         TRUE when the SDK is a recognized layout
#   OVS_USD_SDK_ERROR            why detection failed; empty on success
#   OVS_USD_SDK_LAYOUT           monolithic (one usd_m library) | split (one library per pxr module)
#   OVS_USD_SDK_PRIMARY_TARGET   usd_m (monolithic) | usd (split)
#   OVS_USD_SDK_CONFIGURATION    imported configuration read, e.g. RELEASE
#   OVS_USD_SDK_PRIMARY_LIBRARY  runtime library of the primary target, relative to <sdk_root>
#   OVS_USD_SDK_PXR_VERSION      PXR_VERSION, e.g. 2511
#   OVS_USD_SDK_PXR_NS           public C++ namespace, e.g. ov or pxr; empty without namespaces
#   OVS_USD_SDK_PXR_INTERNAL_NS  versioned internal namespace that tags every exported symbol
#
# The imported configuration is the one CMake links for the build type, chosen
# by ovs_usd_imported_location_property with CMAKE_MAP_IMPORTED_CONFIG_<CONFIG>
# as the mapping when that variable is defined (even as an empty string): CMake
# initialises the SDK targets' MAP_IMPORTED_CONFIG_<CONFIG> from it.
#
# ovs_usd_sdk_imported_locations(<sdk_root> <prefix>) reads every exported
# target's IMPORTED_LOCATION_<CONFIG> from the SDK's files. It sets
# <prefix>_<target>_CONFIGS (in the order pxrTargets.cmake imports them) and
# <prefix>_<target>_LOCATION_<CONFIG> (relative to <sdk_root>).
#
# ovs_usd_target_location(<target> <build_type> <out_var>) sets <out_var> to the
# runtime library (IMPORTED_LOCATION[_<CONFIG>]) for an existing imported
# target, or "" when CMake finds none.
#
# ovs_usd_target_link_location(<target> <build_type> <out_var>
#     [<property_var> [<cmp0200>]])
# sets <out_var> to the library CMake links for an existing imported target,
# preferring IMPORTED_IMPLIB[_<CONFIG>] on Windows when present and falling back
# to IMPORTED_LOCATION[_<CONFIG>]. The optional <property_var> receives the
# selected property normalized to IMPORTED_LOCATION[_<CONFIG>] (also for an
# import library or INTERFACE configuration selection), or "" when none is
# selected, under <cmp0200> (OLD or NEW). INTERFACE imports have no library
# path output.
#
# Without <cmp0200>, both functions follow the CMP0200 setting CMake applies to
# the target, which is the one recorded when the target was created, not the
# policy in effect at the call (CMake 4.2+; OLD before). When
# ovs_usd_target_cmp0200 cannot tell it, they report only a file (and property)
# both settings select, so a selection the settings disagree on yields "".
#
# ovs_usd_target_cmp0200(<target> <build_type> <out_var>) sets <out_var> to the
# CMP0200 setting (OLD or NEW) CMake applies to an existing imported target in
# <build_type>, as its runtime file selection (LOCATION_<CONFIG>) shows, or ""
# when that file is the same under both settings or neither is identified.
# If only one setting supplies a file, assume the host target is linkable and
# use that setting; this is not an independent check of target validity.
#
# ovs_check_usd_sdk_qualified(<layout> <pxr_version> <out_var>) sets <out_var>
# to TRUE when the pair has release evidence, FALSE otherwise. Qualification is
# a build-system claim only: binary compatibility with a host additionally needs
# the host's exact SDK (headers, library bytes, architecture, configuration,
# compiler ABI and C++ runtime).

# Layout and PXR_VERSION pairs with release evidence in
# docs/compatibility-matrix.md. A pair enters this list only with that evidence.
set(OVS_USD_QUALIFIED_SDKS "monolithic:2511" "split:2511")

function(ovs_check_usd_sdk_qualified layout pxr_version out_var)
    if("${layout}:${pxr_version}" IN_LIST OVS_USD_QUALIFIED_SDKS)
        set(${out_var} TRUE PARENT_SCOPE)
    else()
        set(${out_var} FALSE PARENT_SCOPE)
    endif()
endfunction()

# First value of `#define <name> <value>` in a header; empty when absent.
function(_ovs_usd_header_define header name out_var)
    set(_value "")
    file(STRINGS "${header}" _lines REGEX "^#define ${name}( |$)")
    if(_lines)
        list(GET _lines 0 _line)
        if(_line MATCHES "^#define ${name} +([^ ]+)")
            set(_value "${CMAKE_MATCH_1}")
        endif()
    endif()
    set(${out_var} "${_value}" PARENT_SCOPE)
endfunction()

# Export files are read in the order pxrTargets.cmake includes them (sorted glob).
function(ovs_usd_sdk_imported_locations sdk_root prefix)
    file(GLOB _config_files "${sdk_root}/cmake/pxrTargets-*.cmake")
    list(SORT _config_files)
    set(_targets "")
    foreach(_file IN LISTS _config_files)
        file(STRINGS "${_file}" _lines)
        set(_current "")
        foreach(_line IN LISTS _lines)
            if(_line MATCHES "^set_target_properties\\(([^ ]+) PROPERTIES")
                set(_current "${CMAKE_MATCH_1}")
            elseif(_line MATCHES "^[ \t]*\\)")
                set(_current "")
            elseif(NOT _current STREQUAL "" AND
                   _line MATCHES "IMPORTED_LOCATION_([A-Z0-9_]+) +\"([^\"]+)\"")
                set(_config "${CMAKE_MATCH_1}")
                set(_location "${CMAKE_MATCH_2}")
                string(REPLACE "\${_IMPORT_PREFIX}/" "" _location "${_location}")
                if(IS_ABSOLUTE "${_location}")
                    file(RELATIVE_PATH _location "${sdk_root}" "${_location}")
                endif()
                list(APPEND _targets "${_current}")
                list(APPEND _configs_${_current} "${_config}")
                set(${prefix}_${_current}_LOCATION_${_config} "${_location}" PARENT_SCOPE)
            endif()
        endforeach()
    endforeach()
    list(REMOVE_DUPLICATES _targets)
    foreach(_target IN LISTS _targets)
        set(${prefix}_${_target}_CONFIGS "${_configs_${_target}}" PARENT_SCOPE)
    endforeach()
endfunction()

# ovs_usd_imported_location_property(<out_var> <build_type> <located> <listed>
#     <mapping_set> <mapping> <unsuffixed>)
#
# The IMPORTED_LOCATION property CMake reads when it links an imported target
# in <build_type>. <located> names the configurations with an
# IMPORTED_LOCATION_<CONFIG>, <listed> is IMPORTED_CONFIGURATIONS in order,
# <mapping_set> is true when the target's MAP_IMPORTED_CONFIG_<BUILD_TYPE> is
# set, even to an empty string, <mapping> is its value and <unsuffixed> is true
# when the target has a configuration-less IMPORTED_LOCATION. CMake's rule: a
# set mapping is tried in order and nothing else, where an empty entry, or an
# empty mapping as a whole, names the configuration-less location; without a
# mapping, the exact configuration, then the configuration-less location, then
# the first listed configuration that has a location. Sets <out_var> to
# IMPORTED_LOCATION_<CONFIG>, IMPORTED_LOCATION, or "" when CMake finds none.
function(ovs_usd_imported_location_property out_var build_type located listed mapping_set
        mapping unsuffixed)
    string(TOUPPER "${build_type}" _wanted)
    string(TOUPPER "${located}" _located)
    string(TOUPPER "${listed}" _listed)
    set(_property "")
    if(mapping_set)
        set(_entries "${mapping}")
        if("${mapping}" STREQUAL "")
            # foreach skips an empty list; CMake reads it as one empty entry.
            set(_entries ";")
        endif()
        foreach(_mapped IN LISTS _entries)
            string(TOUPPER "${_mapped}" _mapped)
            if(_mapped STREQUAL "" AND unsuffixed)
                set(_property IMPORTED_LOCATION)
                break()
            elseif(NOT _mapped STREQUAL "" AND _mapped IN_LIST _located)
                set(_property "IMPORTED_LOCATION_${_mapped}")
                break()
            endif()
        endforeach()
    elseif(_wanted AND _wanted IN_LIST _located)
        set(_property "IMPORTED_LOCATION_${_wanted}")
    elseif(unsuffixed)
        set(_property IMPORTED_LOCATION)
    else()
        foreach(_config IN LISTS _listed)
            if(_config IN_LIST _located)
                set(_property "IMPORTED_LOCATION_${_config}")
                break()
            endif()
        endforeach()
    endif()
    set(${out_var} "${_property}" PARENT_SCOPE)
endfunction()

# The runtime file CMake reports (LOCATION_<CONFIG>) for an imported <target>
# when it selects <property> (IMPORTED_LOCATION[_<CONFIG>]) under <cmp0200>, or
# "" when there is none: the location, then a shared library's import library;
# NEW also falls back to each configuration-less property.
function(_ovs_usd_selected_runtime target property cmp0200 out_var)
    set(_runtime "")
    if(property)
        string(REPLACE "IMPORTED_LOCATION" "" _suffix "${property}")
        set(_bases IMPORTED_LOCATION)
        get_target_property(_type "${target}" TYPE)
        if(_type STREQUAL "SHARED_LIBRARY")
            list(APPEND _bases IMPORTED_IMPLIB)
        endif()
        set(_candidates "")
        foreach(_base IN LISTS _bases)
            list(APPEND _candidates "${_base}${_suffix}")
            if(cmp0200 STREQUAL "NEW" AND NOT _suffix STREQUAL "")
                list(APPEND _candidates "${_base}")
            endif()
        endforeach()
        foreach(_candidate IN LISTS _candidates)
            get_target_property(_runtime "${target}" "${_candidate}")
            if(_runtime)
                break()
            endif()
            set(_runtime "")
        endforeach()
    endif()
    set(${out_var} "${_runtime}" PARENT_SCOPE)
endfunction()

function(ovs_usd_target_cmp0200 target build_type out_var)
    set(_policy "")
    get_target_property(_imported "${target}" IMPORTED)
    get_target_property(_type "${target}" TYPE)
    if(NOT POLICY CMP0200)
        set(_policy OLD)
    elseif(_imported AND NOT _type STREQUAL "INTERFACE_LIBRARY")
        # An INTERFACE import has no file to show its selection.
        set(_allow_implib FALSE)
        if(_type STREQUAL "SHARED_LIBRARY")
            set(_allow_implib TRUE)
        endif()
        _ovs_usd_target_imported_file("${target}" "${build_type}" "${_allow_implib}"
            _unused _old_property OLD)
        _ovs_usd_target_imported_file("${target}" "${build_type}" "${_allow_implib}"
            _unused _new_property NEW)
        _ovs_usd_selected_runtime("${target}" "${_old_property}" OLD _old_runtime)
        _ovs_usd_selected_runtime("${target}" "${_new_property}" NEW _new_runtime)
        if("${_old_runtime}" STREQUAL "${_new_runtime}")
            # Same file (or none) either way; only an INTERFACE import, or the
            # configuration $<CONFIG:...> matches, can still differ.
        elseif("${_new_runtime}" STREQUAL "")
            set(_policy OLD)
        elseif("${_old_runtime}" STREQUAL "")
            set(_policy NEW)
        else()
            # Query CMake only when both settings supply a candidate. For a
            # SHARED import LOCATION_<CONFIG> can itself be an import library.
            string(TOUPPER "${build_type}" _wanted)
            if(_wanted)
                get_target_property(_actual "${target}" "LOCATION_${_wanted}")
            else()
                get_target_property(_actual "${target}" LOCATION)
            endif()
            if("${_actual}" STREQUAL "${_old_runtime}")
                set(_policy OLD)
            elseif("${_actual}" STREQUAL "${_new_runtime}")
                set(_policy NEW)
            endif()
        endif()
    endif()
    set(${out_var} "${_policy}" PARENT_SCOPE)
endfunction()

function(_ovs_usd_target_imported_file target build_type allow_implib out_var)
    set(_cmp0200 "OLD")
    if(ARGC GREATER 5)
        set(_cmp0200 "${ARGV5}")
    elseif(POLICY CMP0200)
        # CMake selects with the CMP0200 setting recorded when the imported
        # target was created, not the policy in effect here or at the caller (an
        # installed package config runs under its find_package caller's policy).
        # Use the setting ovs_usd_target_cmp0200 shows CMake applies. When it
        # cannot tell, keep only what both settings select; a file they disagree
        # on selects nothing (fail closed).
        ovs_usd_target_cmp0200("${target}" "${build_type}" _pinned)
        if(_pinned)
            _ovs_usd_target_imported_file("${target}" "${build_type}" "${allow_implib}"
                _file _property "${_pinned}")
        else()
            _ovs_usd_target_imported_file("${target}" "${build_type}" "${allow_implib}"
                _old_file _old_property OLD)
            _ovs_usd_target_imported_file("${target}" "${build_type}" "${allow_implib}"
                _new_file _new_property NEW)
            set(_file "")
            set(_property "")
            if("${_old_file}" STREQUAL "${_new_file}")
                set(_file "${_old_file}")
                if("${_old_property}" STREQUAL "${_new_property}")
                    set(_property "${_old_property}")
                endif()
            endif()
        endif()
        set(${out_var} "${_file}" PARENT_SCOPE)
        if(ARGC GREATER 4 AND NOT "${ARGV4}" STREQUAL "")
            set(${ARGV4} "${_property}" PARENT_SCOPE)
        endif()
        return()
    endif()
    string(TOUPPER "${build_type}" _wanted)
    get_target_property(_listed "${target}" IMPORTED_CONFIGURATIONS)
    if(NOT _listed)
        set(_listed "")
    endif()
    set(_mapping "")
    set(_mapping_set FALSE)
    if(_wanted)
        get_property(_mapping_set TARGET "${target}" PROPERTY "MAP_IMPORTED_CONFIG_${_wanted}" SET)
        if(_mapping_set)
            get_property(_mapping TARGET "${target}" PROPERTY "MAP_IMPORTED_CONFIG_${_wanted}")
        endif()
    endif()
    # INTERFACE imports select a configuration by IMPORTED_LIBNAME presence
    # (even when set to the empty string), not a file location. Report that
    # selection too, but do not return a bare link name as a library path.
    get_target_property(_type "${target}" TYPE)
    set(_location_property IMPORTED_LOCATION)
    if(_type STREQUAL "INTERFACE_LIBRARY")
        set(_location_property IMPORTED_LIBNAME)
        set(allow_implib FALSE)
    endif()
    # Configuration-specific properties cannot be enumerated; probe every
    # configuration the rule can name.
    set(_located "")
    foreach(_config IN LISTS _listed _mapping _wanted)
        string(TOUPPER "${_config}" _config)
        if(_config)
            if(_type STREQUAL "INTERFACE_LIBRARY")
                get_property(_present TARGET "${target}" PROPERTY "${_location_property}_${_config}" SET)
                if(_present)
                    list(APPEND _located "${_config}")
                endif()
            else()
                set(_file "")
                if(allow_implib)
                    get_target_property(_file "${target}" "IMPORTED_IMPLIB_${_config}")
                endif()
                if(NOT _file)
                    get_target_property(_file "${target}" "${_location_property}_${_config}")
                endif()
                if(_file)
                    list(APPEND _located "${_config}")
                endif()
            endif()
        endif()
    endforeach()
    set(_unsuffixed FALSE)
    if(_type STREQUAL "INTERFACE_LIBRARY")
        get_property(_unsuffixed TARGET "${target}" PROPERTY "${_location_property}" SET)
    else()
        if(allow_implib)
            get_target_property(_unsuffixed_file "${target}" IMPORTED_IMPLIB)
            if(_unsuffixed_file)
                set(_unsuffixed TRUE)
            endif()
        endif()
        if(NOT _unsuffixed)
            get_target_property(_unsuffixed_file "${target}" "${_location_property}")
            if(_unsuffixed_file)
                set(_unsuffixed TRUE)
            endif()
        endif()
    endif()
    if(_cmp0200 STREQUAL "NEW")
        string(TOUPPER "${_listed}" _upper_listed)
        set(_property "")
        if(_upper_listed)
            if(_mapping_set)
                foreach(_mapped IN LISTS _mapping)
                    string(TOUPPER "${_mapped}" _mapped)
                    if(NOT _mapped STREQUAL "" AND _mapped IN_LIST _upper_listed)
                        set(_property "IMPORTED_LOCATION_${_mapped}")
                        break()
                    endif()
                endforeach()
            elseif(_wanted AND _wanted IN_LIST _upper_listed)
                set(_property "IMPORTED_LOCATION_${_wanted}")
            else()
                list(GET _upper_listed 0 _first)
                set(_property "IMPORTED_LOCATION_${_first}")
            endif()
        elseif(_mapping_set)
            set(_entries "${_mapping}")
            if("${_mapping}" STREQUAL "")
                set(_entries ";")
            endif()
            foreach(_mapped IN LISTS _entries)
                string(TOUPPER "${_mapped}" _mapped)
                if(_type STREQUAL "INTERFACE_LIBRARY" OR _unsuffixed OR
                   (NOT _mapped STREQUAL "" AND _mapped IN_LIST _located))
                    if(_mapped STREQUAL "")
                        set(_property IMPORTED_LOCATION)
                    else()
                        set(_property "IMPORTED_LOCATION_${_mapped}")
                    endif()
                    break()
                endif()
            endforeach()
        elseif(_type STREQUAL "INTERFACE_LIBRARY" OR _unsuffixed OR
               (_wanted AND _wanted IN_LIST _located))
            if(_wanted)
                set(_property "IMPORTED_LOCATION_${_wanted}")
            else()
                set(_property IMPORTED_LOCATION)
            endif()
        endif()
    else()
        ovs_usd_imported_location_property(_property "${build_type}" "${_located}"
            "${_listed}" "${_mapping_set}" "${_mapping}" "${_unsuffixed}")
        if(NOT _property AND _type STREQUAL "INTERFACE_LIBRARY")
            # Under CMP0200 OLD an INTERFACE import without a matching libname
            # remains available: an unmapped list retains the last configuration
            # tried; otherwise CMake uses the consumer's configuration.
            if(NOT _mapping_set AND _listed)
                list(GET _listed -1 _last)
                string(TOUPPER "${_last}" _last)
                set(_property "IMPORTED_LOCATION_${_last}")
            elseif(_wanted)
                set(_property "IMPORTED_LOCATION_${_wanted}")
            else()
                set(_property IMPORTED_LOCATION)
            endif()
        endif()
    endif()
    set(_file "")
    if(_property AND NOT _type STREQUAL "INTERFACE_LIBRARY")
        if(allow_implib)
            string(REPLACE "IMPORTED_LOCATION" "IMPORTED_IMPLIB" _implib_property "${_property}")
            get_target_property(_file "${target}" "${_implib_property}")
            # The Windows linker uses the unsuffixed import library before
            # falling back to a DLL, even under CMP0200 OLD.
            if(NOT _file AND NOT _implib_property STREQUAL "IMPORTED_IMPLIB")
                get_target_property(_file "${target}" IMPORTED_IMPLIB)
            endif()
        endif()
        if(NOT _file)
            get_target_property(_file "${target}" "${_property}")
        endif()
        if(NOT _file AND _cmp0200 STREQUAL "NEW" AND NOT _property STREQUAL "IMPORTED_LOCATION")
            get_target_property(_file "${target}" IMPORTED_LOCATION)
        endif()
        if(NOT _file)
            set(_file "")
        endif()
    endif()
    set(${out_var} "${_file}" PARENT_SCOPE)
    if(ARGC GREATER 4 AND NOT "${ARGV4}" STREQUAL "")
        set(${ARGV4} "${_property}" PARENT_SCOPE)
    endif()
endfunction()

function(ovs_usd_target_location target build_type out_var)
    _ovs_usd_target_imported_file("${target}" "${build_type}" FALSE _location)
    set(${out_var} "${_location}" PARENT_SCOPE)
endfunction()

function(ovs_usd_target_link_location target build_type out_var)
    if(WIN32)
        set(_allow_implib TRUE)
    else()
        set(_allow_implib FALSE)
    endif()
    if(ARGC GREATER 4)
        _ovs_usd_target_imported_file("${target}" "${build_type}" "${_allow_implib}"
            _location _property "${ARGV4}")
    else()
        _ovs_usd_target_imported_file("${target}" "${build_type}" "${_allow_implib}"
            _location _property)
    endif()
    set(${out_var} "${_location}" PARENT_SCOPE)
    if(ARGC GREATER 3 AND NOT "${ARGV3}" STREQUAL "")
        set(${ARGV3} "${_property}" PARENT_SCOPE)
    endif()
endfunction()

# Strip platform library decoration: libX.so[.N], libX.dylib, X.dll, X.lib.
function(_ovs_usd_library_stem file out_var)
    get_filename_component(_name "${file}" NAME)
    if(_name MATCHES "^(.+)\\.([Dd][Ll][Ll]|[Ll][Ii][Bb])$")
        set(_name "${CMAKE_MATCH_1}")
    elseif(_name MATCHES "^lib(.+)\\.(so(\\..*)?|dylib)$")
        set(_name "${CMAKE_MATCH_1}")
    endif()
    set(${out_var} "${_name}" PARENT_SCOPE)
endfunction()

function(ovs_detect_usd_sdk sdk_root build_type)
    foreach(_var DETECTED ERROR LAYOUT PRIMARY_TARGET CONFIGURATION PRIMARY_LIBRARY
            PXR_VERSION PXR_NS PXR_INTERNAL_NS)
        set(OVS_USD_SDK_${_var} "" PARENT_SCOPE)
    endforeach()
    set(OVS_USD_SDK_DETECTED FALSE PARENT_SCOPE)

    macro(_ovs_usd_fail)
        string(CONCAT _message ${ARGN})
        set(OVS_USD_SDK_ERROR "${_message}" PARENT_SCOPE)
        return()
    endmacro()

    if(NOT sdk_root)
        _ovs_usd_fail("OVS_USD_SDK_ROOT is not set; point it at the host's OpenUSD SDK root")
    endif()
    foreach(_required pxrConfig.cmake cmake/pxrTargets.cmake include/pxr/pxr.h)
        if(NOT EXISTS "${sdk_root}/${_required}")
            _ovs_usd_fail("${sdk_root} is not an installed OpenUSD SDK: missing ${_required}")
        endif()
    endforeach()

    # Layout: the exported primary target and its library type.
    file(STRINGS "${sdk_root}/cmake/pxrTargets.cmake" _declarations
        REGEX "^add_library\\((usd_m|usd) [A-Z]+ IMPORTED")
    set(_kind_usd_m "")
    set(_kind_usd "")
    foreach(_declaration IN LISTS _declarations)
        if(_declaration MATCHES "^add_library\\((usd_m|usd) ([A-Z]+) IMPORTED")
            set(_kind_${CMAKE_MATCH_1} "${CMAKE_MATCH_2}")
        endif()
    endforeach()
    if(_kind_usd_m)
        set(_layout monolithic)
        set(_target usd_m)
        set(_kind "${_kind_usd_m}")
    elseif(_kind_usd STREQUAL "SHARED" OR _kind_usd STREQUAL "STATIC")
        set(_layout split)
        set(_target usd)
        set(_kind "${_kind_usd}")
    else()
        _ovs_usd_fail("Unsupported OpenUSD SDK layout at ${sdk_root}: "
            "cmake/pxrTargets.cmake exports neither the monolithic usd_m library "
            "nor a split usd library (found usd as '${_kind_usd}'). Supported "
            "layouts: monolithic (usd_m) and split (usd, sdf, ar, ... per module).")
    endif()
    if(NOT _kind STREQUAL "SHARED")
        _ovs_usd_fail("Unsupported OpenUSD SDK layout at ${sdk_root}: ${_layout} "
            "target ${_target} is a ${_kind} library. The resolver is a plugin that "
            "must share the host's USD runtime, so it needs a shared-library SDK.")
    endif()

    # Primary library for the configuration CMake will import.
    ovs_usd_sdk_imported_locations("${sdk_root}" _imported)
    set(_configs "${_imported_${_target}_CONFIGS}")
    if(NOT _configs)
        _ovs_usd_fail("OpenUSD SDK at ${sdk_root} declares ${_target} but no "
            "cmake/pxrTargets-<config>.cmake file gives its IMPORTED_LOCATION")
    endif()
    string(TOUPPER "${build_type}" _wanted)
    set(_mapping "")
    set(_mapping_set FALSE)
    if(_wanted AND DEFINED CMAKE_MAP_IMPORTED_CONFIG_${_wanted})
        set(_mapping_set TRUE)
        set(_mapping "${CMAKE_MAP_IMPORTED_CONFIG_${_wanted}}")
    endif()
    ovs_usd_imported_location_property(_property "${build_type}" "${_configs}"
        "${_configs}" "${_mapping_set}" "${_mapping}" FALSE)
    if(NOT _property)
        _ovs_usd_fail("OpenUSD SDK at ${sdk_root} exports ${_target} only for "
            "configurations '${_configs}', none of which "
            "CMAKE_MAP_IMPORTED_CONFIG_${_wanted} ('${_mapping}') names")
    endif()
    string(REPLACE "IMPORTED_LOCATION_" "" _config "${_property}")
    set(_library "${_imported_${_target}_LOCATION_${_config}}")
    if(NOT EXISTS "${sdk_root}/${_library}")
        _ovs_usd_fail("OpenUSD SDK at ${sdk_root} is incomplete: ${_target} "
            "(${_config}) names ${_library}, which does not exist")
    endif()

    # Version and namespace, from both the CMake package and the C++ header.
    file(STRINGS "${sdk_root}/pxrConfig.cmake" _version_lines
        REGEX "^set\\(PXR_VERSION ")
    set(_version "")
    if(_version_lines MATCHES "^set\\(PXR_VERSION \"?([0-9]+)\"?\\)")
        set(_version "${CMAKE_MATCH_1}")
    endif()
    set(_header "${sdk_root}/include/pxr/pxr.h")
    _ovs_usd_header_define("${_header}" PXR_VERSION _header_version)
    if(NOT _version OR NOT _version STREQUAL _header_version)
        _ovs_usd_fail("OpenUSD SDK at ${sdk_root} is inconsistent: pxrConfig.cmake "
            "PXR_VERSION '${_version}' differs from include/pxr/pxr.h '${_header_version}'")
    endif()
    _ovs_usd_header_define("${_header}" PXR_USE_NAMESPACES _use_namespaces)
    set(_ns "")
    set(_internal_ns "")
    if(_use_namespaces)
        _ovs_usd_header_define("${_header}" PXR_NS _ns)
        _ovs_usd_header_define("${_header}" PXR_INTERNAL_NS _internal_ns)
    endif()

    # An acquisition receipt records the layout the helper verified. A receipt
    # that disagrees with the SDK means OVS_USD_SDK_ROOT is not that package.
    set(_receipt_file "${sdk_root}/.ovs-openusd-sdk.json")
    if(EXISTS "${_receipt_file}")
        file(READ "${_receipt_file}" _receipt)
        _ovs_usd_library_stem("${_library}" _stem)
        string(JSON _receipt_monolithic ERROR_VARIABLE _no_monolithic
            GET "${_receipt}" monolithic)
        string(JSON _receipt_flavor ERROR_VARIABLE _no_flavor GET "${_receipt}" flavor)
        set(_receipt_layout "")
        if(NOT _no_monolithic)
            if(_receipt_monolithic STREQUAL "" OR _receipt_monolithic STREQUAL "null")
                set(_receipt_layout split)
            else()
                _ovs_usd_library_stem("${_receipt_monolithic}" _receipt_stem)
                if(NOT _layout STREQUAL "monolithic" OR NOT _receipt_stem STREQUAL _stem)
                    _ovs_usd_fail("OpenUSD SDK at ${sdk_root} does not match its receipt: "
                        "the receipt names monolithic library ${_receipt_monolithic}, "
                        "the SDK exports ${_layout} ${_target} as ${_library}")
                endif()
            endif()
        elseif(NOT _no_flavor AND _receipt_flavor STREQUAL "kit-stock")
            set(_receipt_layout split)
        endif()
        if(_receipt_layout AND NOT _receipt_layout STREQUAL _layout)
            _ovs_usd_fail("OpenUSD SDK at ${sdk_root} does not match its receipt: "
                "the receipt describes a ${_receipt_layout} SDK, the SDK exports "
                "${_layout} ${_target} as ${_library}")
        endif()
    endif()

    set(OVS_USD_SDK_DETECTED TRUE PARENT_SCOPE)
    set(OVS_USD_SDK_LAYOUT "${_layout}" PARENT_SCOPE)
    set(OVS_USD_SDK_PRIMARY_TARGET "${_target}" PARENT_SCOPE)
    set(OVS_USD_SDK_CONFIGURATION "${_config}" PARENT_SCOPE)
    set(OVS_USD_SDK_PRIMARY_LIBRARY "${_library}" PARENT_SCOPE)
    set(OVS_USD_SDK_PXR_VERSION "${_version}" PARENT_SCOPE)
    set(OVS_USD_SDK_PXR_NS "${_ns}" PARENT_SCOPE)
    set(OVS_USD_SDK_PXR_INTERNAL_NS "${_internal_ns}" PARENT_SCOPE)
endfunction()
