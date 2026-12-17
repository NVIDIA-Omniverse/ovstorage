# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Detect an ovstorage SDK layout and classify its API facade.
#
# Sets in the caller's scope:
#   OVS_OVSTORAGE_DETECTED   TRUE when either C++ wrapper was found under sdk_root
#   OVS_OVSTORAGE_INCLUDE_DIR  Directory holding the ovstorage headers
#   OVS_OVSTORAGE_C_SOURCE_DIR Directory holding ovstorage C sources (may be empty)
#   OVS_OVSTORAGE_LIBRARY    Prebuilt libovstorage_capi path (may be empty)
#   OVS_OVSTORAGE_PLUGIN_DIR Plugin cdylib directory (may be empty)
#   OVS_OVSTORAGE_FACADE     stack_layer | legacy_library | cxx20_only | unknown
#   OVS_OVSTORAGE_LAYOUT     main_source | release_archive | legacy | unclassified
#
# The facade probe grep-checks the header for the Stack/Layer class names
# that the current ovstorage API exposes. That is authoritative for what
# the bridge sources can call, even when a consumer has assembled the
# current code into a legacy directory layout.

function(_ovs_probe_ovstorage_header include_dir facade_var)
    set(_facade "unknown")
    if(EXISTS "${include_dir}/ovstorage_cxx17.hpp")
        file(READ "${include_dir}/ovstorage_cxx17.hpp" _ovs_header_content)
        # Require the C++17 namespace and all four classes. A present but
        # incomplete C++17 header must not fall back to the C++20 facade.
        if(_ovs_header_content MATCHES "class Registry[ \t\r\n:{;]" AND
           _ovs_header_content MATCHES "class StackConfig[ \t\r\n:{;]" AND
           _ovs_header_content MATCHES "class Stack[ \t\r\n:{;]" AND
           _ovs_header_content MATCHES "class StackRef[ \t\r\n:{;]" AND
           _ovs_header_content MATCHES "namespace ovstorage_cxx17[ \t\r\n{]")
            set(_facade "stack_layer")
        endif()
    elseif(EXISTS "${include_dir}/ovstorage.hpp")
        file(READ "${include_dir}/ovstorage.hpp" _ovs_header_content)
        if(_ovs_header_content MATCHES "class Library[ \t\r\n:{;]")
            set(_facade "legacy_library")
        elseif(_ovs_header_content MATCHES "class Stack[ \t\r\n:{;]")
            set(_facade "cxx20_only")
        endif()
    endif()
    set(${facade_var} "${_facade}" PARENT_SCOPE)
endfunction()

function(ovs_detect_ovstorage_sdk sdk_root)
    # Build results in locally scoped variables, then publish once at the end.
    # `set(... PARENT_SCOPE)` only writes to the parent scope, so relying on
    # PARENT_SCOPE for a check inside this function would short-circuit the
    # subsequent library / plugin probes.
    set(_detected FALSE)
    set(_include_dir "")
    set(_c_source_dir "")
    set(_library "")
    set(_plugin_dir "")
    set(_facade "")
    set(_layout "")

    if(NOT "${sdk_root}" STREQUAL "")
        # Probe layouts in preference order: main source, release archive, legacy.
        set(_probe_paths
            "${sdk_root}/ovstorage-c-source|main_source"
            "${sdk_root}/c-source|release_archive"
            "${sdk_root}|legacy"
        )

        foreach(_probe IN LISTS _probe_paths)
            string(REPLACE "|" ";" _parts "${_probe}")
            list(GET _parts 0 _root)
            list(GET _parts 1 _probe_layout)
            if(EXISTS "${_root}/include/ovstorage_cxx17.hpp" OR
               EXISTS "${_root}/include/ovstorage.hpp")
                _ovs_probe_ovstorage_header("${_root}/include" _probe_facade)
                set(_include_dir "${_root}/include")
                if(IS_DIRECTORY "${_root}/src")
                    set(_c_source_dir "${_root}/src")
                endif()
                set(_facade "${_probe_facade}")
                set(_layout "${_probe_layout}")
                set(_detected TRUE)
                break()
            endif()
        endforeach()

        if(_detected)
            # Prebuilt library probe. Absent for main source checkouts; present
            # for release archives and legacy SDK layouts that ship a lib/.
            # CMAKE_SHARED_LIBRARY_PREFIX/SUFFIX are unset in `cmake -P`
            # script mode; fall back to host-system defaults so the regression
            # test works.
            if(CMAKE_SHARED_LIBRARY_PREFIX AND CMAKE_SHARED_LIBRARY_SUFFIX)
                set(_lib_names "${CMAKE_SHARED_LIBRARY_PREFIX}ovstorage_capi${CMAKE_SHARED_LIBRARY_SUFFIX}")
            else()
                # Try each platform's common name in turn.
                set(_lib_names
                    "libovstorage_capi.so"
                    "libovstorage_capi.dylib"
                    "ovstorage_capi.dll"
                )
            endif()
            foreach(_lib_name IN LISTS _lib_names)
                foreach(_lp
                    "${sdk_root}/lib/${_lib_name}"
                    "${sdk_root}/dist/lib/${_lib_name}"
                )
                    if(EXISTS "${_lp}")
                        set(_library "${_lp}")
                        break()
                    endif()
                endforeach()
                if(_library)
                    break()
                endif()
            endforeach()

            # Plugin cdylib directory probe.
            foreach(_pd
                "${sdk_root}/plugins"
                "${sdk_root}/dist/plugins"
            )
                if(IS_DIRECTORY "${_pd}")
                    set(_plugin_dir "${_pd}")
                    break()
                endif()
            endforeach()
        endif()
    endif()

    set(OVS_OVSTORAGE_DETECTED "${_detected}" PARENT_SCOPE)
    set(OVS_OVSTORAGE_INCLUDE_DIR "${_include_dir}" PARENT_SCOPE)
    set(OVS_OVSTORAGE_C_SOURCE_DIR "${_c_source_dir}" PARENT_SCOPE)
    set(OVS_OVSTORAGE_LIBRARY "${_library}" PARENT_SCOPE)
    set(OVS_OVSTORAGE_PLUGIN_DIR "${_plugin_dir}" PARENT_SCOPE)
    set(OVS_OVSTORAGE_FACADE "${_facade}" PARENT_SCOPE)
    set(OVS_OVSTORAGE_LAYOUT "${_layout}" PARENT_SCOPE)
endfunction()

# Return TRUE when the detected C++ compiler meets the ovstorage header-only
# C++17 wrapper floor (GCC 11+, Clang 17+, Apple Clang 16+, MSVC 19.38+).
# MSVC 19.38 is VCTools 14.38, the toolset Kit compiles with and links these
# libraries into (#383). ovstorage's 19.40 floor is for its C++20 ovstorage.hpp;
# the C++17 wrapper the bridge uses states none beyond C++17. The Kit package
# builds (kit-dev-package, release-candidate) compile the bridge with it.
# The Clang floor is retained pending native validation of lower versions with
# the C++17 bridge; GCC 11.4 has SDK-backed local evidence.
function(ovs_check_ovstorage_compiler_floor result_var)
    set(${result_var} TRUE PARENT_SCOPE)
    if(CMAKE_CXX_COMPILER_ID STREQUAL "GNU")
        if(CMAKE_CXX_COMPILER_VERSION VERSION_LESS "11.0")
            set(${result_var} FALSE PARENT_SCOPE)
        endif()
    elseif(CMAKE_CXX_COMPILER_ID STREQUAL "AppleClang")
        # Xcode 16.0-16.2 ships Apple Clang 16 based on LLVM 17.0.6;
        # Apple's version scheme must be checked before upstream Clang's.
        if(CMAKE_CXX_COMPILER_VERSION VERSION_LESS "16.0")
            set(${result_var} FALSE PARENT_SCOPE)
        endif()
    elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
        if(CMAKE_CXX_COMPILER_VERSION VERSION_LESS "17.0")
            set(${result_var} FALSE PARENT_SCOPE)
        endif()
    elseif(CMAKE_CXX_COMPILER_ID STREQUAL "MSVC")
        if(CMAKE_CXX_COMPILER_VERSION VERSION_LESS "19.38")
            set(${result_var} FALSE PARENT_SCOPE)
        endif()
    endif()
endfunction()

# Return TRUE only when the C++17 wrapper exposes the API surface used by the
# concrete resolver bridge, including the verb-first ovstorage C names,
# per-address write-access checks, effective permissions on stat results,
# optional checkpoint messages, and field-named stat requests.
# This gives consumers a configure-time diagnostic instead of a compiler error
# deep in ovstorage_stack_bridge.cpp.
function(ovs_check_ovstorage_api_floor include_dir result_var missing_var)
    set(_header "${include_dir}/ovstorage_cxx17.hpp")
    set(_missing "")

    if(NOT EXISTS "${_header}")
        list(APPEND _missing "ovstorage_cxx17.hpp")
    else()
        file(READ "${_header}" _ovs_header_content)
        string(REGEX MATCH
            "root_info_for[ \t\r\n]*\\("
            _root_info_for_match
            "${_ovs_header_content}")
        string(REGEX MATCH
            "InfoView[ \t\r\n]+info[ \t\r\n]*\\([ \t\r\n]*\\)[ \t\r\n]*const"
            _local_delegate_info_match
            "${_ovs_header_content}")

        if(_root_info_for_match STREQUAL "")
            list(APPEND _missing "StackRef::root_info_for()")
        endif()
        string(REGEX MATCH "std::string[ \t\r\n]+code_name[ \t\r\n]*;"
            _status_code_name_match "${_ovs_header_content}")
        if(_status_code_name_match STREQUAL "")
            list(APPEND _missing "Status::code_name")
        endif()
        if(_local_delegate_info_match STREQUAL "")
            list(APPEND _missing "LocalDelegate::info() const")
        endif()

        # Compile the calls on their owning types: names in comments, another
        # class, or an asynchronous-only wrapper must not satisfy this floor.
        # Exercise the result/decision contract as well as the call itself.
        # No ovstorage library is needed for these header-only checks.
        include(CheckCXXSourceCompiles)
        set(CMAKE_REQUIRED_INCLUDES "${include_dir}")
        set(CMAKE_REQUIRED_QUIET TRUE)
        set(CMAKE_TRY_COMPILE_TARGET_TYPE STATIC_LIBRARY)
        set(CMAKE_CXX_STANDARD 17)
        set(CMAKE_CXX_STANDARD_REQUIRED ON)
        set(CMAKE_CXX_EXTENSIONS OFF)
        # The resolver compiles with OVSTORAGE_NO_ORIGINAL_NAMES, so it needs a
        # header set that declares the verb-first C names, and every probe
        # compiles without the original names as the resolver does.
        set(CMAKE_REQUIRED_DEFINITIONS -DOVSTORAGE_NO_ORIGINAL_NAMES)
        unset(_ovs_verb_first_names CACHE)
        check_cxx_source_compiles([=[
            #include <ovstorage_cxx17.hpp>
            #if !defined(OVSTORAGE_HAS_VERB_FIRST_NAMES)
            #error ovstorage headers lack the verb-first C names
            #endif
        ]=] _ovs_verb_first_names)
        if(NOT _ovs_verb_first_names)
            list(APPEND _missing "OVSTORAGE_HAS_VERB_FIRST_NAMES")
        endif()
        unset(_ovs_verb_first_names CACHE)
        # The wrapper may change its underlying C entry point independently.
        unset(_ovs_stack_config CACHE)
        check_cxx_source_compiles([=[
            #include <ovstorage_cxx17.hpp>
            namespace ov = ovstorage_cxx17;
            ov::Result<ov::Stack> probe(ov::StackConfig& config, ov::Registry& registry,
                                        const std::string& path)
            {
                auto fromPath = ov::StackConfig::from_toml_path(path);
                auto fromDefault = ov::StackConfig::from_default_path();
                (void)fromPath;
                (void)fromDefault;
                return ov::Stack::build(config, registry);
            }
        ]=] _ovs_stack_config)
        if(NOT _ovs_stack_config)
            list(APPEND _missing "StackConfig loader/build API")
        endif()
        unset(_ovs_check_access CACHE)
        check_cxx_source_compiles([=[
            #include <ovstorage_cxx17.hpp>
            bool probe(const ovstorage_cxx17::StackRef& stack,
                       ovstorage_cxx17::Status& status, std::string& reason)
            {
                ovstorage_access_ops_t ops{};
                ops.write = true;
                auto result = stack.check_access("address", ops);
                if (result)
                {
                    const auto& decision = result.value();
                    // Retain the documented AccessDecision shape; the bridge uses only allowed() and reason().
                    const bool deniedWrite = decision.denied_ops().write;
                    (void)deniedWrite;
                    if (decision.allowed())
                    {
                        return true;
                    }
                    reason = decision.reason().value_or("");
                    return false;
                }
                status = result.status();
                return false;
            }
        ]=] _ovs_check_access)
        unset(_ovs_effective_permissions CACHE)
        check_cxx_source_compiles([=[
            #include <ovstorage_cxx17.hpp>
            bool probe(const ovstorage_cxx17::InfoView& info)
            {
                auto permissions = info.effective_permissions();
                return permissions && permissions->write;
            }
        ]=] _ovs_effective_permissions)
        if(NOT _ovs_check_access)
            # Distinguish an absent callable from a present method whose
            # return type lacks the result or decision operations above.
            # An unevaluated call also permits incomplete/void return types,
            # which belong to the latter diagnostic rather than "missing".
            unset(_ovs_check_access_callable CACHE)
            check_cxx_source_compiles([=[
                #include <ovstorage_cxx17.hpp>
                #include <utility>
                using AccessResult = decltype(
                    std::declval<const ovstorage_cxx17::StackRef&>().check_access(
                        std::declval<const std::string&>(),
                        std::declval<ovstorage_access_ops_t>()));
            ]=] _ovs_check_access_callable)
            if(_ovs_check_access_callable)
                list(APPEND _missing "StackRef::check_access() result/decision contract")
            else()
                list(APPEND _missing "StackRef::check_access()")
            endif()
            unset(_ovs_check_access_callable CACHE)
        endif()
        if(NOT _ovs_effective_permissions)
            list(APPEND _missing "InfoView::effective_permissions()")
        endif()
        unset(_ovs_stack_config CACHE)
        unset(_ovs_check_access CACHE)
        unset(_ovs_effective_permissions CACHE)

        string(REGEX MATCH "std::optional<std::string>[ \t\r\n]+checkpoint_message[ \t\r\n]*;"
            _checkpoint_message_match "${_ovs_header_content}")
        if(_checkpoint_message_match STREQUAL "")
            list(APPEND _missing "WriteOptions::checkpoint_message")
        endif()

        unset(_ovs_stat_fields CACHE)
        check_cxx_source_compiles([=[
            #include <ovstorage_cxx17.hpp>
            ovstorage_cxx17::StatOptions probe()
            {
                ovstorage_cxx17::StatOptions options;
                options.fields = ovstorage_cxx17::InfoFields::size | ovstorage_cxx17::InfoFields::etag
                               | ovstorage_cxx17::InfoFields::mtime | ovstorage_cxx17::InfoFields::permissions;
                return options;
            }
        ]=] _ovs_stat_fields)
        if(NOT _ovs_stat_fields)
            list(APPEND _missing "StatOptions::fields")
        endif()
        unset(_ovs_stat_fields CACHE)
    endif()

    if(_missing)
        set(${result_var} FALSE PARENT_SCOPE)
    else()
        set(${result_var} TRUE PARENT_SCOPE)
    endif()
    list(JOIN _missing ", " _missing_text)
    set(${missing_var} "${_missing_text}" PARENT_SCOPE)
endfunction()

# Return the ovstorage library version an SDK declares, as X.Y.Z: the Python
# package version in a main source checkout; in a release archive, VERSION
# (what tools/release/ovstorage_sdk_package.py extracts) or, in a root from the
# retired Packman ovstorage-sdk archive, the leading X.Y.Z of PACKAGE-INFO.yaml's Version
# ("0.5.0-rc.1-linux-x86_64-release"). Return "" for a layout that declares none.
# An optional fourth argument names a variable that receives the file read, or
# "" when there was none.
function(ovs_ovstorage_sdk_version sdk_root layout result_var)
    set(_version "")
    set(_read "")
    set(_candidates "")
    if(layout STREQUAL "main_source")
        list(APPEND _candidates
            "${sdk_root}/ovstorage-core/ovstorage-python/pyproject.toml|^version *= *\"([0-9]+\\.[0-9]+\\.[0-9]+)")
    elseif(layout STREQUAL "release_archive")
        list(APPEND _candidates
            "${sdk_root}/VERSION|^([0-9]+\\.[0-9]+\\.[0-9]+)"
            "${sdk_root}/PACKAGE-INFO.yaml|^Version: *\"?([0-9]+\\.[0-9]+\\.[0-9]+)")
    endif()
    foreach(_candidate IN LISTS _candidates)
        string(FIND "${_candidate}" "|" _bar)
        string(SUBSTRING "${_candidate}" 0 ${_bar} _file)
        math(EXPR _bar "${_bar} + 1")
        string(SUBSTRING "${_candidate}" ${_bar} -1 _pattern)
        if(EXISTS "${_file}")
            set(_read "${_file}")
            file(STRINGS "${_file}" _lines REGEX "${_pattern}")
            if(_lines)
                list(GET _lines 0 _line)
                if(_line MATCHES "${_pattern}")
                    set(_version "${CMAKE_MATCH_1}")
                endif()
            endif()
            break()
        endif()
    endforeach()
    set(${result_var} "${_version}" PARENT_SCOPE)
    if(ARGC GREATER 3)
        set(${ARGV3} "${_read}" PARENT_SCOPE)
    endif()
endfunction()

# Check an ovstorage SDK against the requirement a wheel's pyproject.toml
# declares. pip installs providers from that requirement, and released
# ovstorage versions change the plugin ABI only with a minor version, so the
# requirement must name one minor line (>=X.Y.Z,<X.Y+1.0) and the SDK whose C
# API the wheel links must lie inside it. Otherwise the wheel installs cleanly
# and then rejects the providers. This enforces the declared minor line only:
# pre-release builds of one version have changed the plugin ABI (ABI 28 at the
# 0.5.0 development commit c59a3c6, ABI 29 at v0.5.0-rc1), so a wheel built from
# a candidate SDK needs providers from the same commit, which build-info records
# as ovstorage_source_revision.
#
# The requirement is the [project] table's uncommented `dependencies = [...]`
# assignment, which may span lines and
# list other packages, and its one ovstorage entry. Sets api_var to "X.Y.x" and
# error_var to "", or error_var to why not.
function(ovs_check_wheel_ovstorage_requirement pyproject sdk_version api_var error_var)
    set(_api "")
    set(_error "")
    set(_shape "${pyproject} must declare dependencies = [\"ovstorage>=X.Y.Z,<X.Y+1.0\"]")
    file(READ "${pyproject}" _project)
    # A list separator in the text would split the entries below.
    string(REPLACE ";" "<semicolon>" _project "\n${_project}")
    # Only the [project] table's dependencies are the wheel's runtime
    # requirements; another table may declare its own. Keep the text from the
    # [project] header (its newline included) to the next table header.
    string(REGEX MATCH "\n[ \t]*\\[project\\][ \t]*(#[^\n]*)?\n" _header "${_project}")
    if(_header STREQUAL "")
        set(_project "")
    else()
        string(FIND "${_project}" "${_header}" _start)
        string(LENGTH "${_header}" _length)
        math(EXPR _start "${_start} + ${_length} - 1")
        string(SUBSTRING "${_project}" ${_start} -1 _project)
        string(REGEX MATCH "\n[ \t]*\\[" _next "${_project}")
        if(NOT _next STREQUAL "")
            string(FIND "${_project}" "${_next}" _end)
            string(SUBSTRING "${_project}" 0 ${_end} _project)
        endif()
    endif()
    set(_assignment_pattern "\n[ \t]*dependencies[ \t]*=[ \t]*\\[")
    string(REGEX MATCHALL "${_assignment_pattern}" _assignments "${_project}")
    # A `[` in a list element would group the elements after it.
    string(REPLACE "[" "" _assignments "${_assignments}")
    list(LENGTH _assignments _assignment_count)
    set(_entries "")
    if(_assignment_count EQUAL 1)
        string(REGEX MATCH "${_assignment_pattern}" _assignment "${_project}")
        string(FIND "${_project}" "${_assignment}" _start)
        string(LENGTH "${_assignment}" _length)
        math(EXPR _start "${_start} + ${_length}")
        string(SUBSTRING "${_project}" ${_start} -1 _rest)
        # The array ends at the first `]` outside a string and a comment
        # (`"requests[socks]"` holds one). Comments are dropped on the way.
        string(LENGTH "${_rest}" _rest_length)
        set(_array "")
        set(_quote "")
        set(_comment FALSE)
        set(_escaped FALSE)
        set(_end -1)
        set(_i 0)
        while(_i LESS _rest_length)
            string(SUBSTRING "${_rest}" ${_i} 1 _c)
            if(_comment)
                if(_c STREQUAL "\n")
                    set(_comment FALSE)
                    string(APPEND _array "${_c}")
                endif()
            elseif(NOT _quote STREQUAL "")
                string(APPEND _array "${_c}")
                if(_escaped)
                    set(_escaped FALSE)
                elseif(_quote STREQUAL "\"" AND _c STREQUAL "\\")
                    set(_escaped TRUE)
                elseif(_c STREQUAL _quote)
                    set(_quote "")
                endif()
            elseif(_c STREQUAL "\"" OR _c STREQUAL "'")
                set(_quote "${_c}")
                string(APPEND _array "${_c}")
            elseif(_c STREQUAL "#")
                set(_comment TRUE)
            elseif(_c STREQUAL "]")
                set(_end ${_i})
                break()
            else()
                string(APPEND _array "${_c}")
            endif()
            math(EXPR _i "${_i} + 1")
        endwhile()
        if(NOT _end EQUAL -1)
            string(REPLACE "[" "<bracket>" _array "${_array}")
            string(REPLACE "]" "<bracket>" _array "${_array}")
            string(REGEX MATCHALL "(\"([^\"\\\\]|\\\\.)*\"|'[^']*')" _quoted "${_array}")
            foreach(_entry IN LISTS _quoted)
                string(REGEX REPLACE "^.(.*).$" "\\1" _entry "${_entry}")
                if(_entry MATCHES "^ovstorage([^A-Za-z0-9_.-]|$)")
                    list(APPEND _entries "${_entry}")
                endif()
            endforeach()
        endif()
    endif()
    list(LENGTH _entries _entry_count)
    if(_assignment_count GREATER 1)
        set(_error "${pyproject} assigns dependencies more than once")
    elseif(_entry_count GREATER 1)
        set(_error "${pyproject} must declare exactly one ovstorage dependency")
    elseif(NOT _entry_count EQUAL 1 OR NOT _entries MATCHES
            "^ovstorage[ \t]*>=[ \t]*([0-9]+)\\.([0-9]+)\\.([0-9]+)[ \t]*,[ \t]*<[ \t]*([0-9]+\\.[0-9]+\\.[0-9]+)[ \t]*$")
        set(_error "${_shape}")
    else()
        set(_line "${CMAKE_MATCH_1}.${CMAKE_MATCH_2}")
        set(_lower "${_line}.${CMAKE_MATCH_3}")
        set(_upper "${CMAKE_MATCH_4}")
        math(EXPR _next_minor "${CMAKE_MATCH_2} + 1")
        set(_requirement "ovstorage>=${_lower},<${_upper}")
        if(NOT _upper STREQUAL "${CMAKE_MATCH_1}.${_next_minor}.0")
            set(_error "${_requirement} in ${pyproject} spans more than one ovstorage minor line, and the plugin ABI can change with each minor version")
        elseif(NOT sdk_version MATCHES "^[0-9]+\\.[0-9]+\\.[0-9]+$")
            set(_error "the ovstorage SDK declares no X.Y.Z version (ovstorage-core/ovstorage-python/pyproject.toml in a source checkout; VERSION or PACKAGE-INFO.yaml in a release archive) to check against ${_requirement}")
        elseif(sdk_version VERSION_LESS _lower OR NOT sdk_version VERSION_LESS _upper)
            set(_error "the ovstorage SDK is version ${sdk_version}, outside the wheel's requirement ${_requirement}. A wheel built from it would install next to providers from that range and then reject their plugin ABI. Use an SDK from the ${_line} line")
        else()
            set(_api "${_line}.x")
        endif()
    endif()
    set(${api_var} "${_api}" PARENT_SCOPE)
    set(${error_var} "${_error}" PARENT_SCOPE)
endfunction()
