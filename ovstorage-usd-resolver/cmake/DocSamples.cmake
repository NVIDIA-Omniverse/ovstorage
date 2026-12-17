# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

# Compile the C++ samples a Markdown page shows. Each ```cpp fenced block
# becomes its own translation unit under `output_directory`, starting with a
# `#line` directive, so a compiler diagnostic names the page and line. Every
# block is therefore a complete translation unit: its own includes, then
# namespace-scope code. Editing the page re-runs configure.
#
# `out_sources` receives every extracted file; `out_host_sources` receives the
# ones that include host.hpp, which need the ovstorage SDK's host library.
function(ovs_extract_doc_samples markdown output_directory out_sources out_host_sources)
    file(READ "${markdown}" text)
    # A Windows checkout may have CRLF line endings.
    string(REPLACE "\r\n" "\n" text "${text}")
    set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS "${markdown}")
    get_filename_component(stem "${markdown}" NAME_WE)
    file(RELATIVE_PATH display "${CMAKE_CURRENT_SOURCE_DIR}" "${markdown}")
    file(MAKE_DIRECTORY "${output_directory}")

    set(open_fence "```cpp\n")
    string(LENGTH "${open_fence}" open_length)
    set(sources)
    set(host_sources)
    set(index 0)
    # The line the remaining text starts on.
    set(line 1)
    while(TRUE)
        string(FIND "${text}" "${open_fence}" start)
        if(start EQUAL -1)
            break()
        endif()
        string(SUBSTRING "${text}" 0 ${start} before)
        _ovs_count_newlines("${before}" skipped)
        # The block's first line follows the fence line.
        math(EXPR line "${line} + ${skipped} + 1")
        math(EXPR body_start "${start} + ${open_length}")
        string(SUBSTRING "${text}" ${body_start} -1 text)
        string(FIND "${text}" "```" end)
        if(end EQUAL -1)
            message(FATAL_ERROR "${display}: the ```cpp block on line ${line} is not closed")
        endif()
        string(SUBSTRING "${text}" 0 ${end} body)

        math(EXPR index "${index} + 1")
        set(source "${output_directory}/${stem}_sample_${index}.cpp")
        # Rewritten only when it changes, so an unrelated edit to the page
        # does not rebuild every sample.
        set(content "#line ${line} \"${display}\"\n${body}")
        set(existing "")
        if(EXISTS "${source}")
            file(READ "${source}" existing)
        endif()
        if(NOT existing STREQUAL content)
            file(WRITE "${source}" "${content}")
        endif()
        list(APPEND sources "${source}")
        string(FIND "${body}" "ovstorage_usd_resolver/host.hpp" host_include)
        if(NOT host_include EQUAL -1)
            list(APPEND host_sources "${source}")
        endif()

        _ovs_count_newlines("${body}" body_lines)
        math(EXPR line "${line} + ${body_lines}")
        string(SUBSTRING "${text}" ${end} -1 text)
    endwhile()

    if(index EQUAL 0)
        message(FATAL_ERROR "${display} has no ```cpp samples to compile")
    endif()
    set(${out_sources} "${sources}" PARENT_SCOPE)
    set(${out_host_sources} "${host_sources}" PARENT_SCOPE)
endfunction()

function(_ovs_count_newlines text out_count)
    string(LENGTH "${text}" with)
    string(REPLACE "\n" "" stripped "${text}")
    string(LENGTH "${stripped}" without)
    math(EXPR count "${with} - ${without}")
    set(${out_count} ${count} PARENT_SCOPE)
endfunction()
