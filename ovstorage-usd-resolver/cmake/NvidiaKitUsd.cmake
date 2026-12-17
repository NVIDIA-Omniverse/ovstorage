# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Links the resolver against the host's OpenUSD SDK at OVS_USD_SDK_ROOT.
# DetectUsdSdk.cmake derives the SDK's layout, version, namespace and library
# names from its own files; this module rejects unqualified flavours, supplies
# the dependency targets that NVIDIA Kit SDKs bundle instead of exporting, runs
# find_package(pxr) and publishes the result as these cache variables:
#
#   OVS_USD_SDK_LAYOUT           monolithic | split
#   OVS_USD_SDK_PRIMARY_TARGET   usd_m | usd; usd_m is always a valid link name
#   OVS_USD_SDK_PRIMARY_LIBRARY  primary runtime library, relative to OVS_USD_SDK_ROOT
#   OVS_USD_SDK_LIBRARIES        every USD runtime library the resolver's link closure
#                                fingerprints, relative to OVS_USD_SDK_ROOT
#   OVS_USD_SDK_PXR_VERSION      PXR_VERSION, e.g. 2511
#   OVS_USD_SDK_PXR_NS           public C++ namespace, e.g. ov or pxr
#   OVS_USD_SDK_PXR_INTERNAL_NS  versioned internal namespace of every USD symbol
#   OVS_USD_SDK_QUALIFIED        TRUE when the layout/version pair has release evidence

include("${CMAKE_CURRENT_LIST_DIR}/DetectUsdSdk.cmake")

ovs_detect_usd_sdk("${OVS_USD_SDK_ROOT}" "${CMAKE_BUILD_TYPE}")
if(NOT OVS_USD_SDK_DETECTED)
    message(FATAL_ERROR "${OVS_USD_SDK_ERROR}")
endif()
ovs_check_usd_sdk_qualified("${OVS_USD_SDK_LAYOUT}" "${OVS_USD_SDK_PXR_VERSION}"
    OVS_USD_SDK_QUALIFIED)
set(_ovs_usd_flavour
    "${OVS_USD_SDK_LAYOUT} OpenUSD PXR_VERSION ${OVS_USD_SDK_PXR_VERSION} "
    "(namespace '${OVS_USD_SDK_PXR_NS}', ${OVS_USD_SDK_PRIMARY_LIBRARY})")
string(CONCAT _ovs_usd_flavour ${_ovs_usd_flavour})
if(NOT OVS_USD_SDK_QUALIFIED)
    string(REPLACE ";" ", " _ovs_usd_qualified_list "${OVS_USD_QUALIFIED_SDKS}")
    if(OVS_USD_ALLOW_UNQUALIFIED_SDK)
        message(WARNING
            "Building against an unqualified OpenUSD SDK flavour: ${_ovs_usd_flavour} "
            "at ${OVS_USD_SDK_ROOT}. Qualified layout:version pairs are "
            "${_ovs_usd_qualified_list}. The result is a source port with no "
            "release evidence; qualify it against the host before shipping it.")
    else()
        message(FATAL_ERROR
            "Unsupported OpenUSD SDK flavour: ${_ovs_usd_flavour} at "
            "${OVS_USD_SDK_ROOT}. Qualified layout:version pairs are "
            "${_ovs_usd_qualified_list} (docs/building.md). To attempt an "
            "unqualified source port, configure with "
            "-DOVS_USD_ALLOW_UNQUALIFIED_SDK=ON.")
    endif()
endif()

# Fingerprint the library each USD target links in this build, named by its
# path in OVS_USD_SDK_ROOT. ovs_usd_target_location gives the file CMake links
# for the target; that file must be one of the files the SDK's export files
# name for the target, in any configuration. A host may already define the
# targets with its own configuration names and mappings, or import the same SDK
# through another path (a symlink, a second copy, a signed or stripped copy), so
# the match is by canonical path first and then by build identity
# (BuildIdentity.cmake). Native packages record the build identity of every
# exported USD library of a split SDK and the single library of a monolithic one.
include("${CMAKE_CURRENT_LIST_DIR}/BuildIdentity.cmake")
ovs_usd_sdk_imported_locations("${OVS_USD_SDK_ROOT}" _ovs_usd_sdk)
function(_ovs_usd_sdk_relative target build_type out_var)
    set(_out_config_var "")
    if(ARGC GREATER_EQUAL 4)
        set(_out_config_var "${ARGV3}")
    endif()
    get_target_property(_actual "${target}" ALIASED_TARGET)
    if(NOT _actual)
        set(_actual "${target}")
    endif()
    _ovs_usd_target_imported_file("${_actual}" "${build_type}" FALSE _linked _property)
    if(NOT _linked OR NOT EXISTS "${_linked}")
        message(FATAL_ERROR "OpenUSD target ${target} links no existing library "
            "in build type '${build_type}' (found '${_linked}')")
    endif()
    if(ARGC GREATER_EQUAL 5 AND NOT "${ARGV4}" STREQUAL "")
        set(_exported "${ARGV4}")
    elseif(DEFINED _ovs_usd_sdk_${target}_CONFIGS)
        set(_exported "${target}")
    else()
        set(_exported "${_actual}")
    endif()
    set(_preferred_config "${OVS_USD_SDK_CONFIGURATION}")
    get_property(_multi_config GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
    if(_multi_config AND CMAKE_CONFIGURATION_TYPES AND _out_config_var AND _property MATCHES "^IMPORTED_LOCATION_(.+)$")
        # Prefer the selected USD export if multiple configs name the same file.
        set(_preferred_config "${CMAKE_MATCH_1}")
    endif()
    set(_configs "${_ovs_usd_sdk_${_exported}_CONFIGS}")
    if(_preferred_config IN_LIST _configs)
        list(PREPEND _configs "${_preferred_config}")
    endif()
    set(_candidates "")
    set(_candidate_configs "")
    foreach(_config IN LISTS _configs)
        set(_candidate "${_ovs_usd_sdk_${_exported}_LOCATION_${_config}}")
        if(EXISTS "${OVS_USD_SDK_ROOT}/${_candidate}" AND NOT _candidate IN_LIST _candidates)
            list(APPEND _candidates "${_candidate}")
            list(APPEND _candidate_configs "${_config}")
        endif()
    endforeach()
    file(REAL_PATH "${_linked}" _linked_real)
    foreach(_candidate _config IN ZIP_LISTS _candidates _candidate_configs)
        file(REAL_PATH "${OVS_USD_SDK_ROOT}/${_candidate}" _candidate_real)
        if(_candidate_real STREQUAL _linked_real)
            if(out_var)
                set(${out_var} "${_candidate}" PARENT_SCOPE)
            endif()
            if(_out_config_var)
                set(${_out_config_var} "${_config}" PARENT_SCOPE)
            endif()
            return()
        endif()
    endforeach()
    ovs_build_identity("${_linked}" _linked_identity)
    foreach(_candidate _config IN ZIP_LISTS _candidates _candidate_configs)
        ovs_build_identity("${OVS_USD_SDK_ROOT}/${_candidate}" _candidate_identity)
        if(_candidate_identity STREQUAL _linked_identity)
            if(out_var)
                set(${out_var} "${_candidate}" PARENT_SCOPE)
            endif()
            if(_out_config_var)
                set(${_out_config_var} "${_config}" PARENT_SCOPE)
            endif()
            return()
        endif()
    endforeach()
    message(FATAL_ERROR "OpenUSD target ${target} links ${_linked}, which differs "
        "from every library OVS_USD_SDK_ROOT ${OVS_USD_SDK_ROOT} exports for "
        "${_exported} ('${_candidates}')")
endfunction()

# NVIDIA Kit SDKs ship these dependencies as bare libraries without CMake
# packages. Supply each one that the SDK's exported targets reference.
file(READ "${OVS_USD_SDK_ROOT}/cmake/pxrTargets.cmake" _ovs_pxr_targets)
function(_ovs_usd_sdk_references target out_var)
    string(FIND "${_ovs_pxr_targets}" "${target}" _at)
    if(_at EQUAL -1)
        set(${out_var} FALSE PARENT_SCOPE)
    else()
        set(${out_var} TRUE PARENT_SCOPE)
    endif()
endfunction()

function(_ovs_usd_set_shared_import target build_type unix_name windows_dll windows_implib)
    set(_suffix "")
    if(NOT "${build_type}" STREQUAL "")
        string(TOUPPER "${build_type}" _config)
        # These files are already selected for the consumer config. Don't apply
        # the mapping inherited from CMAKE_MAP_IMPORTED_CONFIG a second time.
        set_property(TARGET "${target}" PROPERTY "MAP_IMPORTED_CONFIG_${_config}")
        get_property(_multi_config GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
        if(_multi_config AND CMAKE_CONFIGURATION_TYPES)
            set(_suffix "_${_config}")
            set_property(TARGET "${target}" APPEND PROPERTY IMPORTED_CONFIGURATIONS "${_config}")
        endif()
    endif()
    if(WIN32)
        set(_location "${OVS_USD_SDK_ROOT}/${windows_dll}")
        set(_implib "${OVS_USD_SDK_ROOT}/${windows_implib}")
        if(NOT EXISTS "${_implib}")
            message(FATAL_ERROR "Kit SDK import library missing for ${target}: ${_implib}")
        endif()
        set_target_properties("${target}" PROPERTIES "IMPORTED_IMPLIB${_suffix}" "${_implib}")
    else()
        set(_location "${OVS_USD_SDK_ROOT}/lib/${CMAKE_SHARED_LIBRARY_PREFIX}${unix_name}${CMAKE_SHARED_LIBRARY_SUFFIX}")
    endif()
    if(NOT EXISTS "${_location}")
        message(FATAL_ERROR "Kit SDK runtime library missing for ${target}: ${_location}")
    endif()
    set_target_properties("${target}" PROPERTIES "IMPORTED_LOCATION${_suffix}" "${_location}")
endfunction()

function(ovs_usd_define_shared_import target unix_name windows_dll windows_implib)
    if(NOT TARGET "${target}")
        add_library("${target}" SHARED IMPORTED)
        _ovs_usd_set_shared_import("${target}" "" "${unix_name}" "${windows_dll}" "${windows_implib}")
    endif()
endfunction()

# Inspection of Kit's Debug archives (Linux and Windows): only TBB and Imath
# change names. Alembic, MaterialX, draco and OpenSubdiv keep their names.
# Use the SDK export that matches the USD file actually selected for this
# consumer config, including the mapping of any existing host USD target.
function(_ovs_usd_configure_dependencies build_type tbb_definitions_var)
    _ovs_usd_sdk_relative("${OVS_USD_SDK_PRIMARY_TARGET}" "${build_type}" _primary_library _ovs_usd_config)
    if(OVS_USD_SDK_LAYOUT STREQUAL "split")
        # Both entry points receive the same dependency usage and identity
        # record. Independent host imports must therefore select the same build.
        _ovs_usd_sdk_relative(usd_m "${build_type}" _entry_library _entry_config usd)
        # RELEASE and RELWITHDEBINFO can name the same file. Compare builds,
        # not configuration labels, and avoid reading identical paths twice.
        file(REAL_PATH "${OVS_USD_SDK_ROOT}/${_primary_library}" _primary_real)
        file(REAL_PATH "${OVS_USD_SDK_ROOT}/${_entry_library}" _entry_real)
        if(NOT _primary_real STREQUAL _entry_real)
            ovs_build_identity("${_primary_real}" _primary_identity)
            ovs_build_identity("${_entry_real}" _entry_identity)
            if(NOT _primary_identity STREQUAL _entry_identity)
                message(FATAL_ERROR "OpenUSD entry targets usd and usd_m select different SDK builds "
                    "in build type '${build_type}': ${_ovs_usd_config}/${_primary_library} "
                    "versus ${_entry_config}/${_entry_library}")
            endif()
        endif()
    endif()
    set(_ovs_tbb_unix tbb)
    set(_ovs_tbb_dll bin/tbb12.dll)
    set(_ovs_tbb_implib lib/tbb.lib)
    set(_ovs_tbb_debug FALSE)
    set(_ovs_imath_unix Imath)
    set(_ovs_imath_dll bin/Imath-3_1.dll)
    set(_ovs_imath_implib lib/Imath-3_1.lib)
    if(_ovs_usd_config STREQUAL "DEBUG")
        if(WIN32)
            if(EXISTS "${OVS_USD_SDK_ROOT}/bin/tbb12_debug.dll" AND
                    EXISTS "${OVS_USD_SDK_ROOT}/lib/tbb_debug.lib")
                set(_ovs_tbb_dll bin/tbb12_debug.dll)
                set(_ovs_tbb_implib lib/tbb_debug.lib)
                set(_ovs_tbb_debug TRUE)
            endif()
            if(EXISTS "${OVS_USD_SDK_ROOT}/bin/Imath-3_1_d.dll" AND
                    EXISTS "${OVS_USD_SDK_ROOT}/lib/Imath-3_1_d.lib")
                set(_ovs_imath_dll bin/Imath-3_1_d.dll)
                set(_ovs_imath_implib lib/Imath-3_1_d.lib)
            endif()
        else()
            if(EXISTS "${OVS_USD_SDK_ROOT}/lib/${CMAKE_SHARED_LIBRARY_PREFIX}tbb_debug${CMAKE_SHARED_LIBRARY_SUFFIX}")
                set(_ovs_tbb_unix tbb_debug)
                set(_ovs_tbb_debug TRUE)
            endif()
            if(EXISTS "${OVS_USD_SDK_ROOT}/lib/${CMAKE_SHARED_LIBRARY_PREFIX}Imath_d${CMAKE_SHARED_LIBRARY_SUFFIX}")
                set(_ovs_imath_unix Imath_d)
            endif()
        endif()
    endif()
    if(_ovs_create_tbb)
        _ovs_usd_set_shared_import(TBB::tbb "${build_type}" "${_ovs_tbb_unix}"
            "${_ovs_tbb_dll}" "${_ovs_tbb_implib}")
    endif()
    if(_ovs_create_imath)
        _ovs_usd_set_shared_import(Imath::Imath "${build_type}" "${_ovs_imath_unix}"
            "${_ovs_imath_dll}" "${_ovs_imath_implib}")
    endif()
    set(_entry "")
    if(_ovs_tbb_target)
        _ovs_tbb_host_definitions("${build_type}" _entry)
    elseif(_ovs_tbb_debug)
        set(_entry TBB_USE_DEBUG=1)
    elseif(WIN32)
        set(_entry TBB_USE_DEBUG=0)
    endif()
    set(${tbb_definitions_var} "${_entry}" PARENT_SCOPE)
endfunction()

# The mode a oneTBB library file needs: 1 for a debug binary, 0 for a release
# one on Windows (oneTBB otherwise follows a mutable _DEBUG there), and "" for a
# release one elsewhere. <named_var> is TRUE when the file is a oneTBB library.
function(_ovs_tbb_file_mode file mode_var named_var)
    # Link interfaces may use bare names or -l<name> instead of a full path.
    string(REGEX REPLACE "^-l:?" "" _library "${file}")
    _ovs_usd_library_stem("${_library}" _stem)
    if(WIN32)
        string(TOLOWER "${_stem}" _stem)
    endif()
    set(_mode "")
    if(_stem MATCHES "^tbb(12)?_debug$")
        set(_mode 1)
    elseif(WIN32 AND _stem MATCHES "^tbb(12)?$")
        set(_mode 0)
    endif()
    set(${mode_var} "${_mode}" PARENT_SCOPE)
    if(_stem MATCHES "^tbb(12)?(_debug)?$")
        set(${named_var} TRUE PARENT_SCOPE)
    else()
        set(${named_var} FALSE PARENT_SCOPE)
    endif()
endfunction()

# Imported link file and selected property for <target> in <config> under one
# CMP0200 setting. When a Windows import library has a non-oneTBB name, fall
# back to the runtime DLL selected for the same configuration to classify the
# oneTBB variant while keeping ovs_usd_target_link_location's link-file result.
function(_ovs_tbb_link_file target config cmp0200 file_var prop_var)
    ovs_usd_target_link_location("${target}" "${config}" _file _prop "${cmp0200}")
    if(_file AND WIN32 AND _prop)
        _ovs_tbb_file_mode("${_file}" _unused _named)
        if(NOT _named)
            _ovs_usd_selected_runtime("${target}" "${_prop}" "${cmp0200}" _runtime)
            if(_runtime)
                _ovs_tbb_file_mode("${_runtime}" _unused _runtime_named)
                if(_runtime_named)
                    set(_file "${_runtime}")
                endif()
            endif()
        endif()
    endif()
    set(${file_var} "${_file}" PARENT_SCOPE)
    set(${prop_var} "${_prop}" PARENT_SCOPE)
endfunction()

# Imported link file and selected property for <target> in <config> under the
# CMP0200 policy (CMake 4.2+) recorded on the imported target: the one
# <cmp0200_overrides> fixes, else the one ovs_usd_target_cmp0200 shows CMake
# applies. When neither decides and the OLD and NEW selections differ,
# <file_var>/<prop_var> get the OLD selection and <new_file_var>/<new_prop_var>
# the NEW one; otherwise both pairs get the same selection. The caller records
# a split (_ovs_tbb_note_split) only where the difference changes its result.
function(_ovs_tbb_target_selection target config cmp0200_overrides file_var prop_var
        new_file_var new_prop_var)
    if(NOT POLICY CMP0200 OR "${target}=OLD" IN_LIST cmp0200_overrides)
        _ovs_tbb_link_file("${target}" "${config}" OLD _file _prop)
    elseif("${target}=NEW" IN_LIST cmp0200_overrides)
        _ovs_tbb_link_file("${target}" "${config}" NEW _file _prop)
    else()
        _ovs_tbb_link_file("${target}" "${config}" OLD _file _prop)
        _ovs_tbb_link_file("${target}" "${config}" NEW _new_file _new_prop)
        if(NOT "${_file}|${_prop}" STREQUAL "${_new_file}|${_new_prop}")
            ovs_usd_target_cmp0200("${target}" "${config}" _pinned)
            if(_pinned STREQUAL "NEW")
                set(_file "${_new_file}")
                set(_prop "${_new_prop}")
            elseif(NOT _pinned STREQUAL "OLD")
                set(${file_var} "${_file}" PARENT_SCOPE)
                set(${prop_var} "${_prop}" PARENT_SCOPE)
                set(${new_file_var} "${_new_file}" PARENT_SCOPE)
                set(${new_prop_var} "${_new_prop}" PARENT_SCOPE)
                return()
            endif()
        endif()
    endif()
    set(${file_var} "${_file}" PARENT_SCOPE)
    set(${prop_var} "${_prop}" PARENT_SCOPE)
    set(${new_file_var} "${_file}" PARENT_SCOPE)
    set(${new_prop_var} "${_prop}" PARENT_SCOPE)
endfunction()

# Branch on <target>'s recorded CMP0200 policy at generation time unless this
# pass already branches on another target. Each pass fixes one more target in
# its overrides, so the recursion ends once every target whose policy changes
# the result is fixed; there is no depth cutoff.
macro(_ovs_tbb_note_split target)
    if(_split STREQUAL "")
        set(_split "${target}")
    endif()
endmacro()

# The mode a selected oneTBB file implies, as "<located>|<mode>|<named>".
function(_ovs_tbb_selection_effect file out_var)
    set(_mode "")
    set(_named FALSE)
    set(_located FALSE)
    if(file)
        set(_located TRUE)
        _ovs_tbb_file_mode("${file}" _mode _named)
    endif()
    set(${out_var} "${_located}|${_mode}|${_named}" PARENT_SCOPE)
endfunction()

# Configurations that $<CONFIG:...> matches on <target> when a consumer in
# <config> links it with selected property <prop>: the consumer's configuration
# and either an OLD-policy explicit mapping or (since CMake 3.26) the selected
# imported configuration.
function(_ovs_tbb_configs_for_selection target config cmp0199 prop out_var)
    string(TOUPPER "${config}" _upper)
    set(_matched "")
    if(NOT _upper STREQUAL "")
        list(APPEND _matched "${_upper}")
    endif()
    get_target_property(_imported "${target}" IMPORTED)
    if(_imported)
        set(_selected_config "")
        if(NOT CMAKE_VERSION VERSION_LESS 3.26 AND prop MATCHES "^IMPORTED_LOCATION_(.+)$")
            set(_selected_config "${CMAKE_MATCH_1}")
        endif()
        set(_map_set FALSE)
        set(_map "")
        if(NOT _upper STREQUAL "")
            get_property(_map_set TARGET "${target}" PROPERTY "MAP_IMPORTED_CONFIG_${_upper}" SET)
            if(_map_set)
                get_property(_map TARGET "${target}" PROPERTY "MAP_IMPORTED_CONFIG_${_upper}")
            endif()
        endif()
        # Before 3.26, CONFIG checks only the consumer config and explicit map.
        # Since 3.26 it also checks the selected config when no OLD-policy map
        # applies. <prop> is nonempty whenever the target has a suitable config.
        if(prop)
            if(NOT cmp0199 STREQUAL "NEW" AND _map_set)
                foreach(_entry IN LISTS _map)
                    string(TOUPPER "${_entry}" _entry)
                    if(NOT _entry STREQUAL "")
                        list(APPEND _matched "${_entry}")
                    endif()
                endforeach()
            elseif(NOT _selected_config STREQUAL "")
                list(APPEND _matched "${_selected_config}")
            endif()
        endif()
    endif()
    list(REMOVE_DUPLICATES _matched)
    set(${out_var} "${_matched}" PARENT_SCOPE)
endfunction()

# Configurations $<CONFIG:...> matches on <target> under the imported target's
# own file selection (_ovs_tbb_target_selection). <out_var> gets them under the
# OLD (or the decided) CMP0200 selection and <new_out_var> under the NEW one;
# the two differ only while the target's recorded policy is undecided.
function(_ovs_tbb_matched_configs target config cmp0199 cmp0200_overrides out_var new_out_var)
    set(_prop "")
    set(_new_prop "")
    get_target_property(_imported "${target}" IMPORTED)
    if(_imported)
        _ovs_tbb_target_selection("${target}" "${config}" "${cmp0200_overrides}"
            _file _prop _new_file _new_prop)
    endif()
    _ovs_tbb_configs_for_selection("${target}" "${config}" "${cmp0199}" "${_prop}" _matched)
    set(_new_matched "${_matched}")
    if(NOT "${_prop}" STREQUAL "${_new_prop}")
        _ovs_tbb_configs_for_selection("${target}" "${config}" "${cmp0199}" "${_new_prop}" _new_matched)
    endif()
    set(${out_var} "${_matched}" PARENT_SCOPE)
    set(${new_out_var} "${_new_matched}" PARENT_SCOPE)
endfunction()

# Evaluate configuration generator expressions in one interface property entry
# (such as the $<CONFIG:...> / $<NOT:$<CONFIG:...>> pairs CMake stores for
# debug/optimized keywords, $<IF:...>, $<AND:...>, $<OR:...>, $<STREQUAL:...>).
# Non-configuration expressions such as $<LINK_ONLY:...> leave <resolved_var>
# FALSE.
function(_ovs_tbb_eval_config_genex entry config matched_configs out_var resolved_var)
    set(_expr "${entry}")
    while(_expr MATCHES "\\$<")
        string(REGEX MATCH "\\$<[^$<>]*>" _inner "${_expr}")
        if(NOT _inner)
            set(${resolved_var} FALSE PARENT_SCOPE)
            return()
        endif()
        set(_ok TRUE)
        set(_val "")
        if(_inner STREQUAL "$<CONFIG>")
            set(_val "${config}")
        elseif(_inner STREQUAL "$<SEMICOLON>")
            set(_val ";")
        elseif(_inner STREQUAL "$<COMMA>")
            set(_val ",")
        elseif(_inner MATCHES "^\\$<([^:]+):(.*)>$")
            set(_op "${CMAKE_MATCH_1}")
            set(_arg "${CMAKE_MATCH_2}")
            if(_op STREQUAL "0")
                set(_val "")
            elseif(_op STREQUAL "1")
                set(_val "${_arg}")
            elseif(_op STREQUAL "CONFIG")
                set(_val 0)
                string(REPLACE "," ";" _cfgs "${_arg}")
                if("${_arg}" STREQUAL "" AND "${config}" STREQUAL "")
                    set(_val 1)
                endif()
                foreach(_cfg IN LISTS _cfgs)
                    string(TOUPPER "${_cfg}" _cfg)
                    if(_cfg IN_LIST matched_configs)
                        set(_val 1)
                        break()
                    endif()
                endforeach()
            elseif(_op STREQUAL "NOT")
                if(_arg STREQUAL "0")
                    set(_val 1)
                elseif(_arg STREQUAL "1")
                    set(_val 0)
                else()
                    set(_ok FALSE)
                endif()
            elseif(_op STREQUAL "BOOL")
                string(TOUPPER "${_arg}" _upper_arg)
                if(_upper_arg STREQUAL "" OR _upper_arg MATCHES "^(0|FALSE|OFF|N|NO|IGNORE|NOTFOUND|.*-NOTFOUND)$")
                    set(_val 0)
                else()
                    set(_val 1)
                endif()
            elseif(_op STREQUAL "AND" OR _op STREQUAL "OR")
                string(REPLACE "," ";" _bits "${_arg}")
                if(_op STREQUAL "AND")
                    set(_val 1)
                else()
                    set(_val 0)
                endif()
                foreach(_bit IN LISTS _bits)
                    if(NOT _bit MATCHES "^[01]$")
                        set(_ok FALSE)
                        break()
                    elseif(_op STREQUAL "AND" AND _bit STREQUAL "0")
                        set(_val 0)
                    elseif(_op STREQUAL "OR" AND _bit STREQUAL "1")
                        set(_val 1)
                    endif()
                endforeach()
            elseif(_op STREQUAL "IF" AND _arg MATCHES "^([01]),([^,]*),([^,]*)$")
                if(CMAKE_MATCH_1 STREQUAL "1")
                    set(_val "${CMAKE_MATCH_2}")
                else()
                    set(_val "${CMAKE_MATCH_3}")
                endif()
            elseif(_op STREQUAL "STREQUAL" AND _arg MATCHES "^([^,]*),([^,]*)$")
                if(CMAKE_MATCH_1 STREQUAL CMAKE_MATCH_2)
                    set(_val 1)
                else()
                    set(_val 0)
                endif()
            elseif(_op STREQUAL "UPPER_CASE")
                string(TOUPPER "${_arg}" _val)
            elseif(_op STREQUAL "LOWER_CASE")
                string(TOLOWER "${_arg}" _val)
            else()
                set(_ok FALSE)
            endif()
        else()
            set(_ok FALSE)
        endif()
        if(NOT _ok)
            set(${resolved_var} FALSE PARENT_SCOPE)
            return()
        endif()
        string(REPLACE "${_inner}" "${_val}" _expr "${_expr}")
    endwhile()
    set(${out_var} "${_expr}" PARENT_SCOPE)
    set(${resolved_var} TRUE PARENT_SCOPE)
endfunction()

# Copy only TBB_USE_DEBUG declarations from <target> for <config>. Resolve
# configuration tests in the declaring target's context before forwarding them:
# USD's imported mapping must not change their meaning. Leave other predicates
# to CMake at generation time, then filter out macros grouped with TBB_USE_DEBUG.
# Host targets and declarations must be complete before this module is included.
function(_ovs_tbb_mode_definitions definitions target config cmp0199 cmp0200_overrides split_var out_var)
    set(_split "${${split_var}}")
    _ovs_tbb_matched_configs("${target}" "${config}" "${cmp0199}"
        "${cmp0200_overrides}" _matched _new_matched)
    _ovs_tbb_select_mode_definitions("${definitions}" "${config}" "${_matched}" _selected)
    if(NOT "${_matched}" STREQUAL "${_new_matched}")
        _ovs_tbb_select_mode_definitions("${definitions}" "${config}" "${_new_matched}" _new_selected)
        if(NOT "${_selected}" STREQUAL "${_new_selected}")
            _ovs_tbb_note_split("${target}")
        endif()
    endif()
    set(${split_var} "${_split}" PARENT_SCOPE)
    set(${out_var} "${_selected}" PARENT_SCOPE)
endfunction()

# The TBB_USE_DEBUG entries of <definitions> with configuration tests resolved
# against <matched> (the configurations $<CONFIG:...> matches).
function(_ovs_tbb_select_mode_definitions definitions config matched out_var)
    set(_matched "${matched}")
    set(_selected "")
    set(_entry "")
    set(_open FALSE)
    foreach(_item IN LISTS definitions)
        if(_open)
            string(APPEND _entry ";${_item}")
        else()
            set(_entry "${_item}")
        endif()
        string(REGEX MATCHALL "\\$<" _starts "${_entry}")
        string(REGEX MATCHALL ">" _ends "${_entry}")
        list(LENGTH _starts _start_count)
        list(LENGTH _ends _end_count)
        if(_start_count GREATER _end_count)
            set(_open TRUE)
        else()
            set(_open FALSE)
            if(NOT _entry MATCHES "(^|[:,;])(-D)?TBB_USE_DEBUG(=|>|,|;|$)")
            elseif(_entry MATCHES "\\$<")
                # Replace configuration leaves even if another predicate (for
                # example CXX_COMPILER_ID) cannot be resolved at configure time.
                string(REGEX MATCHALL "\\$<CONFIG(:[^$<>]*)?>" _config_tests "${_entry}")
                foreach(_test IN LISTS _config_tests)
                    _ovs_tbb_eval_config_genex("${_test}" "${config}" "${_matched}" _value _resolved)
                    string(REPLACE "${_test}" "${_value}" _entry "${_entry}")
                endforeach()
                _ovs_tbb_eval_config_genex("${_entry}" "${config}" "${_matched}" _eval_items _resolved)
                if(_resolved)
                    foreach(_def IN LISTS _eval_items)
                        if(_def MATCHES "^(-D)?TBB_USE_DEBUG(=|$)")
                            list(APPEND _selected "${_def}")
                        endif()
                    endforeach()
                else()
                    list(APPEND _selected "$<FILTER:${_entry},INCLUDE,^(-D)?TBB_USE_DEBUG(=|$)>")
                endif()
            else()
                list(APPEND _selected "${_entry}")
            endif()
        endif()
    endforeach()
    set(${out_var} "${_selected}" PARENT_SCOPE)
endfunction()

# Whether link name <name>, looked up from source directory <dir> (or, when
# <dir> is empty because CMP0079 hid the edge's directory, from any directory),
# can be a non-global imported target this directory cannot see, or a visible
# local import or non-global alias that the edge may not see: TRUE or FALSE, or
# UNKNOWN before CMake 3.21 when an uninspectable directory must be checked
# (IMPORTED_TARGETS requires 3.21). With an opaque CMP0079 id, even an unrelated
# sibling's same-named import can trigger the conservative check. CMake does not
# list directory-local ALIAS names, so this cannot detect a hidden alias
# declared only in another directory. Visibility is checked by directory ancestry
# and GLOBAL state, not configure-time declaration order: a parent import or
# alias created after add_subdirectory(), or a GLOBAL import created after a
# same-named local one, is still followed although CMake links the earlier scope.
function(_ovs_tbb_hidden_target name dir out_var)
    set(_local_dir "")
    if(TARGET "${name}")
        get_target_property(_imported "${name}" IMPORTED)
        get_target_property(_aliased "${name}" ALIASED_TARGET)
        if(_aliased)
            get_target_property(_global "${name}" ALIAS_GLOBAL)
            if(NOT _imported OR _global)
                # Global names are unique: every directory resolves this target.
                set(${out_var} FALSE PARENT_SCOPE)
                return()
            endif()
            # CMake reports the underlying target's SOURCE_DIR on an alias, not
            # where the alias itself was declared, and promoting the underlying
            # target leaves ALIAS_GLOBAL false. Treat a non-global alias as in
            # scope at <dir> only when the including directory (and thus every
            # ancestor that could have declared it) is in <dir>'s ancestry.
            set(_local_dir "${CMAKE_CURRENT_SOURCE_DIR}")
        else()
            get_target_property(_global "${name}" IMPORTED_GLOBAL)
            if(NOT _imported OR _global)
                # Global names are unique: every directory resolves this target.
                set(${out_var} FALSE PARENT_SCOPE)
                return()
            endif()
            get_target_property(_local_dir "${name}" SOURCE_DIR)
        endif()
    endif()
    # Directories whose imports this directory sees as well.
    set(_visible "")
    set(_walk "${CMAKE_CURRENT_SOURCE_DIR}")
    while(_walk)
        list(APPEND _visible "${_walk}")
        get_directory_property(_walk DIRECTORY "${_walk}" PARENT_DIRECTORY)
    endwhile()
    set(_dirs "")
    if(dir)
        set(_walk "${dir}")
        while(_walk)
            list(APPEND _dirs "${_walk}")
            get_directory_property(_walk DIRECTORY "${_walk}" PARENT_DIRECTORY)
        endwhile()
    else()
        set(_pending "${CMAKE_SOURCE_DIR}")
        while(_pending)
            list(POP_FRONT _pending _walk)
            list(APPEND _dirs "${_walk}")
            get_directory_property(_subdirs DIRECTORY "${_walk}" SUBDIRECTORIES)
            list(APPEND _pending ${_subdirs})
        endwhile()
    endif()
    # TARGET looks up the name in the including directory, not at the edge.
    # Its local import may shadow a parent's plain name or a different import.
    # Never queue it unless its defining directory is reachable at the edge.
    # With an opaque id, only a root-local import is visible from every scope.
    if(_local_dir AND ((dir AND NOT _local_dir IN_LIST _dirs) OR
            (NOT dir AND NOT _local_dir STREQUAL CMAKE_SOURCE_DIR)))
        set(${out_var} TRUE PARENT_SCOPE)
        return()
    endif()
    foreach(_walk IN LISTS _dirs)
        if(NOT _walk IN_LIST _visible)
            if(CMAKE_VERSION VERSION_LESS 3.21)
                set(${out_var} UNKNOWN PARENT_SCOPE)
                return()
            endif()
            get_directory_property(_imports DIRECTORY "${_walk}" IMPORTED_TARGETS)
            if(name IN_LIST _imports)
                set(${out_var} TRUE PARENT_SCOPE)
                return()
            endif()
        endif()
    endforeach()
    set(${out_var} FALSE PARENT_SCOPE)
endfunction()

# A host TBB target, then every target its INTERFACE_LINK_LIBRARIES reach in
# <config> (aliases and configuration-qualified branches resolved), and the
# absolute library paths or recognizable oneTBB link names they name.
# Non-configuration generator expressions such as $<LINK_ONLY:...> are not
# followed. Unknown bare names may be child-local imports: do not treat an
# uninspectable declaration set as empty when probing the closure's policy.
# Optional 8th/9th arguments receive whether the closure is complete and the
# link names that may be such hidden imports (see _ovs_tbb_hidden_target).
function(_ovs_tbb_host_closure target config cmp0199 cmp0200_overrides split_var targets_var files_var)
    set(_split "${${split_var}}")
    set(_queue "${target}")
    set(_targets "")
    set(_files "")
    set(_unresolved "")
    set(_complete TRUE)
    while(_queue)
        list(POP_FRONT _queue _item)
        get_target_property(_aliased "${_item}" ALIASED_TARGET)
        if(_aliased)
            set(_item "${_aliased}")
        endif()
        if(_item IN_LIST _targets)
            continue()
        endif()
        list(APPEND _targets "${_item}")
        get_target_property(_links "${_item}" INTERFACE_LINK_LIBRARIES)
        if(NOT _links)
            continue()
        endif()
        _ovs_tbb_matched_configs("${_item}" "${config}" "${cmp0199}"
            "${cmp0200_overrides}" _matched _new_matched)
        set(_entry "")
        set(_open FALSE)
        get_target_property(_owner_dir "${_item}" SOURCE_DIR)
        set(_indirect FALSE)
        foreach(_link IN LISTS _links)
            # CMP0079 wraps links added from another directory in an opaque
            # ::@(directory-id);...;::@ pair. Its scope need not be ours.
            if(_link MATCHES "^::@[(]")
                set(_indirect TRUE)
                continue()
            elseif(_link STREQUAL "::@")
                set(_indirect FALSE)
                continue()
            endif()
            if(_open)
                string(APPEND _entry ";${_link}")
            else()
                set(_entry "${_link}")
            endif()
            string(REGEX MATCHALL "\\$<" _starts "${_entry}")
            string(REGEX MATCHALL ">" _ends "${_entry}")
            list(LENGTH _starts _start_count)
            list(LENGTH _ends _end_count)
            if(_start_count GREATER _end_count)
                set(_open TRUE)
            else()
                set(_open FALSE)
                set(_items "")
                _ovs_tbb_eval_config_genex("${_entry}" "${config}" "${_matched}" _items _resolved)
                if(NOT "${_matched}" STREQUAL "${_new_matched}")
                    # Branch on this target's CMP0200 policy only when it
                    # changes which links are active.
                    set(_new_items "")
                    _ovs_tbb_eval_config_genex("${_entry}" "${config}" "${_new_matched}"
                        _new_items _new_resolved)
                    if(NOT "${_resolved}|${_items}" STREQUAL "${_new_resolved}|${_new_items}")
                        _ovs_tbb_note_split("${_item}")
                    endif()
                endif()
                if(_resolved)
                    foreach(_candidate IN LISTS _items)
                        set(_hidden FALSE)
                        if((_indirect OR NOT _owner_dir STREQUAL CMAKE_CURRENT_SOURCE_DIR)
                                AND NOT IS_ABSOLUTE "${_candidate}" AND NOT _candidate MATCHES "^-"
                                AND NOT "${_candidate}" STREQUAL "")
                            # CMake resolves this name in the edge's directory.
                            if(_indirect)
                                _ovs_tbb_hidden_target("${_candidate}" "" _hidden)
                            else()
                                _ovs_tbb_hidden_target("${_candidate}" "${_owner_dir}" _hidden)
                            endif()
                        endif()
                        if(_hidden STREQUAL "TRUE")
                            # Even `tbb` can be a child-local import. Do not
                            # infer a binary or predict usage from its name.
                            set(_complete FALSE)
                            list(APPEND _unresolved "${_candidate}")
                        elseif(_hidden STREQUAL "UNKNOWN")
                            # Before CMake 3.21 a hidden import cannot be told
                            # from a library or shadowed local import of the
                            # same name. A oneTBB name or visible non-global
                            # target makes the mode ambiguous; others, such as
                            # pthread, keep the SDK fallback as before.
                            set(_complete FALSE)
                            _ovs_tbb_file_mode("${_candidate}" _unused _named)
                            if(_named OR TARGET "${_candidate}")
                                list(APPEND _unresolved "${_candidate}")
                            endif()
                        elseif(TARGET "${_candidate}")
                            list(APPEND _queue "${_candidate}")
                        else()
                            # A plain library name (such as a system oneTBB).
                            _ovs_tbb_file_mode("${_candidate}" _unused _named)
                            if(IS_ABSOLUTE "${_candidate}" OR _named)
                                list(APPEND _files "${_candidate}")
                            endif()
                        endif()
                    endforeach()
                else()
                    set(_complete FALSE)
                endif()
            endif()
        endforeach()
    endwhile()
    set(${split_var} "${_split}" PARENT_SCOPE)
    set(${targets_var} "${_targets}" PARENT_SCOPE)
    set(${files_var} "${_files}" PARENT_SCOPE)
    if(ARGC GREATER 7 AND NOT "${ARGV7}" STREQUAL "")
        set(${ARGV7} "${_complete}" PARENT_SCOPE)
    endif()
    if(ARGC GREATER 8 AND NOT "${ARGV8}" STREQUAL "")
        set(${ARGV8} "${_unresolved}" PARENT_SCOPE)
    endif()
endfunction()

# A globally visible, definition-only target for a deferred policy selection.
# Host imports remain directory-local and untouched. Each selection gets its
# own target so CMake's transitive-property DAG cannot consume another probe.
function(_ovs_tbb_definition_target out_var)
    get_property(_index GLOBAL PROPERTY _OVS_TBB_DEFINITION_TARGET_INDEX)
    if(NOT _index)
        set(_index 0)
    endif()
    math(EXPR _index "${_index} + 1")
    set_property(GLOBAL PROPERTY _OVS_TBB_DEFINITION_TARGET_INDEX "${_index}")
    set(_target "_ovs_tbb_definitions_${_index}")
    if(ARGC GREATER 1 AND "${ARGV1}" STREQUAL "CMP0199_NEW")
        cmake_policy(PUSH)
        cmake_policy(SET CMP0199 NEW)
        add_library("${_target}" INTERFACE IMPORTED GLOBAL)
        cmake_policy(POP)
    else()
        add_library("${_target}" INTERFACE IMPORTED GLOBAL)
    endif()
    set(${out_var} "${_target}" PARENT_SCOPE)
endfunction()

# Transitive TBB_USE_DEBUG declarations on <target>'s link closure under
# CMP0199 NEW when <cmp0200_overrides> decides every link and every
# INTERFACE_COMPILE_DEFINITIONS entry in the closure using only configuration
# generator expressions (so TARGET_PROPERTY:...,INTERFACE_COMPILE_DEFINITIONS
# is safe to evaluate inside a link-interface probe).
function(_ovs_tbb_closure_mode_definitions target config cmp0200_overrides complete_var defs_var)
    set(_sub_split "")
    _ovs_tbb_host_closure("${target}" "${config}" NEW "${cmp0200_overrides}"
        _sub_split _closure _unused_files _complete)
    set(_declared "")
    if(_complete AND _sub_split STREQUAL "")
        foreach(_item IN LISTS _closure)
            get_target_property(_defs "${_item}" INTERFACE_COMPILE_DEFINITIONS)
            if(_defs)
                _ovs_tbb_matched_configs("${_item}" "${config}" NEW
                    "${cmp0200_overrides}" _matched _new_matched)
                if(_defs MATCHES "\\$<")
                    set(_entry "")
                    set(_open FALSE)
                    foreach(_part IN LISTS _defs)
                        if(_open)
                            string(APPEND _entry ";${_part}")
                        else()
                            set(_entry "${_part}")
                        endif()
                        string(REGEX MATCHALL "\\$<" _starts "${_entry}")
                        string(REGEX MATCHALL ">" _ends "${_entry}")
                        list(LENGTH _starts _start_count)
                        list(LENGTH _ends _end_count)
                        if(_start_count GREATER _end_count)
                            set(_open TRUE)
                        else()
                            set(_open FALSE)
                            if(_entry MATCHES "\\$<")
                                foreach(_match_set IN ITEMS _matched _new_matched)
                                    _ovs_tbb_eval_config_genex("${_entry}" "${config}"
                                        "${${_match_set}}" _unused _entry_ok)
                                    if(NOT _entry_ok)
                                        set(_complete FALSE)
                                        break()
                                    endif()
                                endforeach()
                                if(NOT _complete)
                                    break()
                                endif()
                            endif()
                        endif()
                    endforeach()
                    if(_open OR NOT _complete)
                        set(_complete FALSE)
                        break()
                    endif()
                endif()
                _ovs_tbb_select_mode_definitions("${_defs}" "${config}" "${_matched}" _item_defs)
                if(NOT "${_matched}" STREQUAL "${_new_matched}")
                    _ovs_tbb_select_mode_definitions("${_defs}" "${config}" "${_new_matched}" _new_item_defs)
                    # Constant mode definitions and unrelated macros need no
                    # policy branch just because the matched configs differ.
                    if(NOT "${_item_defs}" STREQUAL "${_new_item_defs}")
                        set(_complete FALSE)
                        break()
                    endif()
                endif()
                if(NOT "${_item_defs}" STREQUAL "")
                    list(APPEND _declared "${_item_defs}")
                endif()
            endif()
        endforeach()
    endif()
    if(NOT _sub_split STREQUAL "")
        set(_complete FALSE)
    endif()
    set(${complete_var} "${_complete}" PARENT_SCOPE)
    set(${defs_var} "${_declared}" PARENT_SCOPE)
endfunction()

# A boolean generator expression probing <target>'s recorded CMP0200 policy,
# evaluated in a helper target's link interface (where <target> is visible):
# <probe_var> is 1 under one setting, and <new_var> TRUE when that setting is
# NEW. Prefer $<CONFIG:c> on <target> when a configuration separates its OLD
# and NEW selections under either CMP0199 setting of <target>. For an
# explicitly mapped import, CMP0199 OLD matches every mapped configuration, so
# fall back to evaluating <target>'s transitive TBB_USE_DEBUG
# INTERFACE_COMPILE_DEFINITIONS through a CMP0199 NEW helper target whenever
# the closure's declarations use only configuration predicates and separate OLD
# from NEW. Both paths apply <target>'s recorded CMP0200 natively, silently
# using OLD when it is unset. TARGET_POLICY:CMP0200 remains only when neither
# can separate OLD and NEW (for example, an explicitly mapped INTERFACE wrapper
# whose conditional links carry no TBB_USE_DEBUG declarations, or a closure
# with uninspectable linked targets or non-configuration compile-definition
# predicates); that residual fallback
# emits CMake's developer warning if <target> left CMP0200 unset.
function(_ovs_tbb_policy_probe target config cmp0200_overrides probe_var new_var)
    _ovs_tbb_target_selection("${target}" "${config}" "${cmp0200_overrides}"
        _file _prop _new_file _new_prop)
    string(TOUPPER "${config}" _upper)
    set(_candidates "")
    foreach(_cmp0199 IN ITEMS OLD NEW)
        _ovs_tbb_configs_for_selection("${target}" "${config}" "${_cmp0199}" "${_prop}" _old_${_cmp0199})
        _ovs_tbb_configs_for_selection("${target}" "${config}" "${_cmp0199}" "${_new_prop}" _new_${_cmp0199})
        list(APPEND _candidates ${_old_${_cmp0199}} ${_new_${_cmp0199}})
    endforeach()
    list(REMOVE_DUPLICATES _candidates)
    foreach(_candidate IN LISTS _candidates)
        if(_candidate STREQUAL _upper OR NOT _candidate MATCHES "^[A-Za-z0-9_]+$")
            continue()
        endif()
        set(_direction "")
        foreach(_cmp0199 IN ITEMS OLD NEW)
            set(_in_old FALSE)
            set(_in_new FALSE)
            if(_candidate IN_LIST _old_${_cmp0199})
                set(_in_old TRUE)
            endif()
            if(_candidate IN_LIST _new_${_cmp0199})
                set(_in_new TRUE)
            endif()
            if(_in_old AND NOT _in_new)
                list(APPEND _direction OLD)
            elseif(_in_new AND NOT _in_old)
                list(APPEND _direction NEW)
            else()
                list(APPEND _direction NONE)
            endif()
        endforeach()
        if(_direction STREQUAL "OLD;OLD" OR _direction STREQUAL "NEW;NEW")
            set(${probe_var} "$<TARGET_GENEX_EVAL:${target},$<1:$><CONFIG:${_candidate}$<ANGLE-R>>" PARENT_SCOPE)
            if(_direction STREQUAL "NEW;NEW")
                set(${new_var} TRUE PARENT_SCOPE)
            else()
                set(${new_var} FALSE PARENT_SCOPE)
            endif()
            return()
        endif()
    endforeach()
    if(POLICY CMP0199 AND NOT "${_old_NEW}" STREQUAL "${_new_NEW}")
        _ovs_tbb_closure_mode_definitions("${target}" "${config}"
            "${cmp0200_overrides};${target}=OLD" _old_complete _defs_old)
        _ovs_tbb_closure_mode_definitions("${target}" "${config}"
            "${cmp0200_overrides};${target}=NEW" _new_complete _defs_new)
        if(_old_complete AND _new_complete)
            if(_defs_old)
                list(REMOVE_DUPLICATES _defs_old)
                list(SORT _defs_old)
            endif()
            if(_defs_new)
                list(REMOVE_DUPLICATES _defs_new)
                list(SORT _defs_new)
            endif()
            if(NOT "${_defs_old}" STREQUAL "${_defs_new}" AND
                    NOT _defs_old MATCHES "[\\$<>]")
                string(REPLACE "," "$<COMMA>" _expected "${_defs_old}")
                string(REPLACE ";" "$<SEMICOLON>" _expected "${_expected}")
                _ovs_tbb_definition_target(_head CMP0199_NEW)
                set(_live "$<FILTER:$<TARGET_GENEX_EVAL:${_head},$<1:$><TARGET_PROPERTY:${target},INTERFACE_COMPILE_DEFINITIONS$<ANGLE-R>>,INCLUDE,^(-D)?TBB_USE_DEBUG(=|$)>")
                set(${probe_var} "$<STREQUAL:$<LIST:SORT,$<LIST:REMOVE_DUPLICATES,${_live}>>,${_expected}>" PARENT_SCOPE)
                set(${new_var} FALSE PARENT_SCOPE)
                return()
            endif()
        endif()
    endif()
    set(${probe_var} "$<TARGET_GENEX_EVAL:${target},$<1:$><TARGET_POLICY:CMP0200$<ANGLE-R>>" PARENT_SCOPE)
    set(${new_var} TRUE PARENT_SCOPE)
endfunction()

# Resolve the host TBB definition for one consumer CMP0199 policy, splitting at
# generation time when an imported target's recorded CMP0200 policy changes the
# outcome.
function(_ovs_tbb_resolve_host_definitions config cmp0199 cmp0200_overrides out_var)
    set(_split "")
    _ovs_tbb_target_selection("${_ovs_tbb_target}" "${config}"
        "${cmp0200_overrides}" _location _prop _new_location _new_prop)
    _ovs_tbb_selection_effect("${_location}" _effect)
    _ovs_tbb_selection_effect("${_new_location}" _new_effect)
    # Whether a file is selected decides whether the linked-library fallback
    # applies; whether it is named oneTBB does not matter here.
    string(REGEX REPLACE "\\|[^|]*$" "" _effect "${_effect}")
    string(REGEX REPLACE "\\|[^|]*$" "" _new_effect "${_new_effect}")
    if(NOT "${_effect}" STREQUAL "${_new_effect}")
        _ovs_tbb_note_split("${_ovs_tbb_target}")
    endif()
    set(_mode "")
    if(_location)
        _ovs_tbb_file_mode("${_location}" _mode _named)
    endif()
    if(NOT _mode STREQUAL "")
        set(_definition "TBB_USE_DEBUG=${_mode}")
    else()
        _ovs_tbb_host_closure("${_ovs_tbb_target}" "${config}" "${cmp0199}"
            "${cmp0200_overrides}" _split _closure _closure_files _unused_complete _hidden)
        # Determine the fallback even when a declaration may be active. Predicates
        # such as PLATFORM_ID, CXX_COMPILER_ID or COMPILE_LANGUAGE are evaluated by
        # CMake at generation time, not by our configuration-only evaluator.
        set(_definition "")
        set(_ambiguous FALSE)
        if(NOT _location)
            set(_named FALSE)
            set(_linked "${_closure}")
            list(POP_FRONT _linked)
            foreach(_target IN LISTS _linked)
                _ovs_tbb_target_selection("${_target}" "${config}"
                    "${cmp0200_overrides}" _file _prop _new_file _new_prop)
                _ovs_tbb_selection_effect("${_file}" _effect)
                _ovs_tbb_selection_effect("${_new_file}" _new_effect)
                if(NOT "${_effect}" STREQUAL "${_new_effect}")
                    _ovs_tbb_note_split("${_target}")
                endif()
                if(_file)
                    _ovs_tbb_file_mode("${_file}" _mode _named)
                    if(_named)
                        break()
                    endif()
                endif()
            endforeach()
            if(NOT _named)
                foreach(_file IN LISTS _closure_files)
                    _ovs_tbb_file_mode("${_file}" _mode _named)
                    if(_named)
                        break()
                    endif()
                endforeach()
            endif()
            if(_named)
                if(NOT _mode STREQUAL "")
                    set(_definition "TBB_USE_DEBUG=${_mode}")
                endif()
            elseif(_hidden)
                # The linked oneTBB may be one of these names; its mode can
                # differ from the SDK's. Fail below unless a declaration decides.
                set(_ambiguous TRUE)
            elseif(_ovs_tbb_debug)
                set(_definition TBB_USE_DEBUG=1)
            elseif(WIN32)
                set(_definition TBB_USE_DEBUG=0)
            endif()
        endif()
        set(_declared "")
        foreach(_target IN LISTS _closure)
            get_target_property(_defs "${_target}" INTERFACE_COMPILE_DEFINITIONS)
            if(_defs)
                _ovs_tbb_mode_definitions("${_defs}" "${_target}" "${config}"
                    "${cmp0199}" "${cmp0200_overrides}" _split _defs)
                list(APPEND _declared "${_defs}")
            endif()
        endforeach()
        if(_ambiguous)
            # Only a declaration that is active in every context decides.
            set(_decided FALSE)
            foreach(_def IN LISTS _declared)
                if(NOT _def MATCHES "\\$<" AND _def MATCHES "^(-D)?TBB_USE_DEBUG(=|$)")
                    set(_decided TRUE)
                endif()
            endforeach()
            if(NOT _decided)
                message(FATAL_ERROR "Cannot determine the oneTBB mode for OpenUSD consumers "
                    "in configuration '${config}' under CMP0199 ${cmp0199}: "
                    "${_ovs_tbb_target} links '${_hidden}' from another directory. "
                    "A directory-local import may be hidden here, or the visible import "
                    "or non-global alias may be out of scope at that link edge (CMake before 3.21 cannot "
                    "distinguish a hidden import from a library name). For CMP0079 edges "
                    "with opaque directory ids, any same-named local import in the "
                    "processed project, including an unrelated sibling, may trigger "
                    "this conservative check. Both CMP0199 OLD/unset and NEW consumers "
                    "must be resolvable, even when the including directory sets NEW; "
                    "an OLD-only ambiguity still fails configuration. Use a GLOBAL "
                    "import visible at the edge, link the oneTBB file by path or as "
                    "-l<name>, or declare a constant TBB_USE_DEBUG on ${_ovs_tbb_target}.")
            endif()
        endif()
        if(_declared)
            # Use the copied, configuration-adjusted declarations, not a repeated
            # TARGET_PROPERTY query: CMake's transitive-property DAG suppresses the
            # second read in IF(BOOL(property), property, fallback). A snapshot also
            # cannot consume the host's normal usage edge or disappear if another
            # USD entry point already queried it. JOIN ignores empty list entries
            # left by inactive predicates; only a nonempty mode suppresses fallback.
            set(_definition "$<IF:$<BOOL:$<JOIN:${_declared},>>,${_declared},${_definition}>")
        endif()
    endif()
    if(NOT _split STREQUAL "")
        _ovs_tbb_resolve_host_definitions("${config}" "${cmp0199}"
            "${cmp0200_overrides};${_split}=OLD" _def_old)
        _ovs_tbb_resolve_host_definitions("${config}" "${cmp0199}"
            "${cmp0200_overrides};${_split}=NEW" _def_new)
        if("${_def_old}" STREQUAL "${_def_new}")
            set(_definition "${_def_old}")
        else()
            _ovs_tbb_definition_target(_selector)
            _ovs_tbb_definition_target(_old)
            _ovs_tbb_definition_target(_new)
            set_property(TARGET "${_old}" PROPERTY INTERFACE_COMPILE_DEFINITIONS "${_def_old}")
            set_property(TARGET "${_new}" PROPERTY INTERFACE_COMPILE_DEFINITIONS "${_def_new}")
            # TARGET_GENEX_EVAL changes the head target, not the lookup directory.
            # A link interface is evaluated in its defining directory, where the
            # original import is visible even to a parent/sibling USD consumer.
            _ovs_tbb_policy_probe("${_split}" "${config}" "${cmp0200_overrides}"
                _probe _probe_new)
            if(_probe_new)
                set(_branches "${_new},${_old}")
            else()
                set(_branches "${_old},${_new}")
            endif()
            set_property(TARGET "${_selector}" PROPERTY INTERFACE_LINK_LIBRARIES
                "$<IF:${_probe},${_branches}>")
            set(_definition "$<TARGET_PROPERTY:${_selector},INTERFACE_COMPILE_DEFINITIONS>")
        endif()
    endif()
    set(${out_var} "${_definition}" PARENT_SCOPE)
endfunction()

# The TBB_USE_DEBUG entries for USD consumers of the host TBB target in
# <config>. The oneTBB file the target links in <config>, after its alias and
# imported-configuration mapping, decides when it needs an explicit mode.
# Otherwise keep active host declarations (including for a located release
# library on Linux). When none evaluate to a mode, an INTERFACE wrapper falls
# back to the oneTBB file its active links select, or only with no oneTBB file
# at all to the SDK's selection. Both wrapper link branches and declarations
# preserve the eventual consumer's CMP0199 policy. Both branches must resolve:
# the include-time policy cannot rule out a later OLD/unset consumer, whose
# CONFIG tests also match unselected mapped configurations. An ambiguity only
# on that branch therefore still requires an unambiguous link or declaration.
# Reads _ovs_tbb_target and _ovs_tbb_debug.
function(_ovs_tbb_host_definitions config out_var)
    _ovs_tbb_resolve_host_definitions("${config}" OLD "" _definition)
    if(POLICY CMP0199)
        _ovs_tbb_resolve_host_definitions("${config}" NEW "" _new_definition)
        if(NOT "${_definition}" STREQUAL "${_new_definition}")
            _ovs_tbb_definition_target(_selector)
            # Native CONFIG silently uses OLD when CMP0199 is unset, unlike
            # TARGET_POLICY. Map to one selected config and one unselected marker:
            # only OLD matches the latter. Keep this in compile usage so it uses
            # the eventual consumer's policy, not the helper's own policy.
            string(TOUPPER "${config}" _upper)
            string(TOUPPER "${_selector}_selected" _selected)
            string(TOUPPER "${_selector}_unselected" _unselected)
            while(_unselected STREQUAL _upper)
                string(APPEND _unselected "_")
            endwhile()
            set_target_properties("${_selector}" PROPERTIES
                IMPORTED_CONFIGURATIONS "${_selected}"
                "IMPORTED_LIBNAME_${_selected}" ""
                "MAP_IMPORTED_CONFIG_${_upper}" "${_selected};${_unselected}"
                INTERFACE_COMPILE_DEFINITIONS
                    "$<IF:$<CONFIG:${_unselected}>,${_definition},${_new_definition}>")
            set(_definition "$<TARGET_PROPERTY:${_selector},INTERFACE_COMPILE_DEFINITIONS>")
        endif()
    endif()
    set(${out_var} "${_definition}" PARENT_SCOPE)
endfunction()

set(_ovs_tbb_target "")
set(_ovs_create_tbb FALSE)
if(TARGET TBB::tbb)
    # A host import wins over the SDK's dependency filenames; the host target
    # is never modified.
    get_target_property(_ovs_tbb_target TBB::tbb ALIASED_TARGET)
    if(NOT _ovs_tbb_target)
        set(_ovs_tbb_target TBB::tbb)
    endif()
else()
    _ovs_usd_sdk_references(TBB::tbb _ovs_uses)
    if(_ovs_uses)
        add_library(TBB::tbb SHARED IMPORTED)
        set(_ovs_create_tbb TRUE)
    endif()
endif()
_ovs_usd_sdk_references(Alembic::Alembic _ovs_uses)
if(_ovs_uses)
    ovs_usd_define_shared_import(Alembic::Alembic Alembic lib/Alembic.dll lib/Alembic.lib)
endif()
# The Windows monolithic SDK ships draco.dll, already imported by usd_m,
# but no draco import library. Resolver consumers use no draco API directly.
# Satisfy the SDK's transitive interface name without inventing an import lib.
_ovs_usd_sdk_references(draco::draco _ovs_uses)
if(_ovs_uses AND WIN32)
    if(NOT EXISTS "${OVS_USD_SDK_ROOT}/lib/draco.dll")
        message(FATAL_ERROR "Kit SDK is missing lib/draco.dll")
    endif()
    if(NOT TARGET draco::draco)
        add_library(draco::draco INTERFACE IMPORTED)
    endif()
elseif(_ovs_uses)
    ovs_usd_define_shared_import(draco::draco draco "" "")
endif()

_ovs_usd_sdk_references(opensubdiv::opensubdiv _ovs_uses)
if(_ovs_uses AND NOT TARGET opensubdiv::opensubdiv)
    add_library(opensubdiv::opensubdiv INTERFACE IMPORTED)
    foreach(_component osdCPU osdGPU)
        if(WIN32)
            set(_osd_library "${OVS_USD_SDK_ROOT}/lib/${_component}.lib")
        else()
            set(_osd_library "${OVS_USD_SDK_ROOT}/lib/${CMAKE_SHARED_LIBRARY_PREFIX}${_component}${CMAKE_SHARED_LIBRARY_SUFFIX}")
        endif()
        if(NOT EXISTS "${_osd_library}")
            message(FATAL_ERROR "Kit SDK OpenSubdiv library missing: ${_osd_library}")
        endif()
        target_link_libraries(opensubdiv::opensubdiv INTERFACE "${_osd_library}")
    endforeach()
endif()

# pxrConfig.cmake looks Imath up whenever the SDK was built with Imath support,
# whether or not an exported target names it.
# Declare it before find_package(pxr) loads the Imath shim; populate its files
# (and those of TBB) once the actual USD imports and their mappings are known.
set(_ovs_create_imath FALSE)
if(NOT TARGET Imath::Imath)
    add_library(Imath::Imath SHARED IMPORTED)
    set(_ovs_create_imath TRUE)
endif()

if(NOT TARGET OpenGL::GL)
    # The Kit OpenUSD libraries need libGL.so.1. GLVND's OpenGL::GL
    # (libOpenGL, libGLX) would resolve their GL references in our link
    # and enter our DT_NEEDED although nothing here calls GL, so a host
    # without those libraries could not load the resolver.
    if(NOT DEFINED OpenGL_GL_PREFERENCE)
        set(OpenGL_GL_PREFERENCE LEGACY)
    endif()
    find_package(OpenGL REQUIRED)
endif()

set(_ovs_usd_sdk_shim_dir "${CMAKE_CURRENT_BINARY_DIR}/cmake/usd-sdk-shims")
configure_file(
    "${CMAKE_CURRENT_LIST_DIR}/ImathConfig.cmake.in"
    "${_ovs_usd_sdk_shim_dir}/Imath/ImathConfig.cmake"
    @ONLY
)

list(PREPEND CMAKE_PREFIX_PATH
    "${OVS_USD_SDK_ROOT}"
    "${OVS_USD_SDK_ROOT}/lib/cmake"
    "${_ovs_usd_sdk_shim_dir}"
)

set(PXR_FIND_TBB_IN_CONFIG OFF CACHE BOOL "TBB target is supplied by NvidiaKitUsd.cmake" FORCE)
set(PXR_FIND_OPENSUBDIV_IN_CONFIG OFF CACHE BOOL "OpenSubdiv target is supplied by NvidiaKitUsd.cmake" FORCE)

# Stock exports its own boost/python targets and requires a real Python 3.12
# Development package. Its headers and shared libraries use the Python C API;
# an empty Python shim would leave unresolved symbols at link/load time.
# Python3_ROOT_DIR can select the host's Python SDK when it is not on PATH.
find_package(pxr REQUIRED CONFIG PATHS "${OVS_USD_SDK_ROOT}" NO_DEFAULT_PATH)

if(NOT PXR_VERSION STREQUAL OVS_USD_SDK_PXR_VERSION OR
        NOT TARGET "${OVS_USD_SDK_PRIMARY_TARGET}")
    message(FATAL_ERROR
        "find_package(pxr) at ${OVS_USD_SDK_ROOT} disagrees with its files: "
        "expected PXR_VERSION ${OVS_USD_SDK_PXR_VERSION} and target "
        "${OVS_USD_SDK_PRIMARY_TARGET}, found PXR_VERSION ${PXR_VERSION}")
endif()

if(NOT TARGET usd_m)
    # Keep one link entry point for resolver consumers. usd's exported interface
    # supplies the complete composition closure, including Python and Boost.
    add_library(usd_m ALIAS usd)
endif()

set(_ovs_tbb_definitions "")
get_property(_ovs_multi_config GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
if(_ovs_multi_config AND CMAKE_CONFIGURATION_TYPES)
    # $<CONFIG> without arguments, unlike $<CONFIG:...>, ignores USD's and
    # TBB's imported mapping and checks the consumer's own configuration.
    set(_ovs_tbb_uniform TRUE)
    set(_ovs_tbb_index 0)
    foreach(_ovs_config IN LISTS CMAKE_CONFIGURATION_TYPES)
        _ovs_usd_configure_dependencies("${_ovs_config}" _ovs_entry)
        if(_ovs_tbb_index EQUAL 0)
            set(_ovs_tbb_first "${_ovs_entry}")
        elseif(NOT "${_ovs_entry}" STREQUAL "${_ovs_tbb_first}")
            set(_ovs_tbb_uniform FALSE)
        endif()
        math(EXPR _ovs_tbb_index "${_ovs_tbb_index} + 1")
        if(NOT "${_ovs_entry}" STREQUAL "")
            string(TOUPPER "${_ovs_config}" _ovs_config)
            list(APPEND _ovs_tbb_definitions
                "$<$<STREQUAL:$<UPPER_CASE:$<CONFIG>>,${_ovs_config}>:${_ovs_entry}>")
        endif()
    endforeach()
    if(_ovs_tbb_uniform)
        set(_ovs_tbb_definitions "${_ovs_tbb_first}")
    endif()
else()
    _ovs_usd_configure_dependencies("${CMAKE_BUILD_TYPE}" _ovs_tbb_definitions)
endif()
if(_ovs_create_tbb AND _ovs_tbb_definitions)
    target_compile_definitions(TBB::tbb INTERFACE "${_ovs_tbb_definitions}")
endif()

# Resolver consumers link usd_m. A host may have imported usd_m itself rather
# than as an alias of the SDK's primary target (usd for a split SDK), so the
# USD usage requirements go on the target behind usd_m and on the primary one.
set(_ovs_usd_entry_targets "")
foreach(_ovs_target IN ITEMS usd_m "${OVS_USD_SDK_PRIMARY_TARGET}")
    get_target_property(_ovs_actual "${_ovs_target}" ALIASED_TARGET)
    if(NOT _ovs_actual)
        set(_ovs_actual "${_ovs_target}")
    endif()
    if(NOT _ovs_actual IN_LIST _ovs_usd_entry_targets)
        list(APPEND _ovs_usd_entry_targets "${_ovs_actual}")
    endif()
endforeach()
foreach(_ovs_target IN LISTS _ovs_usd_entry_targets)
    if(WIN32)
        # Do not depend on the SDK continuing to expose its TBB target as a
        # transitive CMake edge.
        target_compile_definitions("${_ovs_target}" INTERFACE __TBB_NO_IMPLICIT_LINKAGE=1)
    endif()
    if(_ovs_tbb_definitions)
        # oneTBB's debug binaries require TBB_USE_DEBUG=1: GCC's Debug flags do
        # not define _DEBUG. On Windows pin 0 for a release binary too: oneTBB's
        # lazy _DEBUG default breaks later `#if TBB_USE_ASSERT` (C1017) if a
        # header redefines _DEBUG to empty. Carry the mode on USD even for a
        # host-owned TBB target or a USD export without a transitive TBB edge.
        set_property(TARGET "${_ovs_target}" APPEND PROPERTY
            INTERFACE_COMPILE_DEFINITIONS "${_ovs_tbb_definitions}")
    endif()
endforeach()

_ovs_usd_sdk_relative("${OVS_USD_SDK_PRIMARY_TARGET}" "${CMAKE_BUILD_TYPE}" OVS_USD_SDK_PRIMARY_LIBRARY)
set(OVS_USD_SDK_LIBRARIES "${OVS_USD_SDK_PRIMARY_LIBRARY}")
if(OVS_USD_SDK_LAYOUT STREQUAL "split")
    set(OVS_USD_SDK_LIBRARIES "")
    foreach(_target IN LISTS PXR_LIBRARIES)
        _ovs_usd_sdk_relative("${_target}" "${CMAKE_BUILD_TYPE}" _library)
        list(APPEND OVS_USD_SDK_LIBRARIES "${_library}")
    endforeach()
endif()

foreach(_ovs_var LAYOUT PRIMARY_TARGET PRIMARY_LIBRARY LIBRARIES PXR_VERSION PXR_NS
        PXR_INTERNAL_NS QUALIFIED)
    set(OVS_USD_SDK_${_ovs_var} "${OVS_USD_SDK_${_ovs_var}}" CACHE INTERNAL
        "Derived from OVS_USD_SDK_ROOT by cmake/NvidiaKitUsd.cmake")
endforeach()

if(OVS_USD_SDK_QUALIFIED)
    set(_ovs_usd_status "qualified")
else()
    set(_ovs_usd_status "UNQUALIFIED")
endif()
if(EXISTS "${OVS_USD_SDK_ROOT}/.ovs-openusd-sdk.json")
    string(APPEND _ovs_usd_status ", acquisition receipt present")
else()
    string(APPEND _ovs_usd_status ", package provenance not recorded")
endif()
message(STATUS "OpenUSD SDK: ${_ovs_usd_flavour} [${_ovs_usd_status}]")
