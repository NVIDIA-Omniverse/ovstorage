// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// A `file` stack whose only connection is rooted at an empty directory of its
// own, so it routes no address a test uses and fails every operation on one.
// A plugin-ABI decorator that must fail an operation hands that stack the
// request: its native operation consumes the request and allocates the error
// on the ABI heap, and the decorator changes only the error's code. The
// decorator allocates no ABI value itself and relies on no helper symbol a
// particular storage exports, so it works with compiled C sources and with a
// prebuilt C API library. A `file` layer with no connections does not serve
// this purpose: on Windows it serves the whole local filesystem.

#pragma once

#include "../../support/platform.hpp"

#include "ovstorage_cxx17.hpp"

#include <atomic>
#include <filesystem>
#include <string>
#include <system_error>
#include <utility>

namespace ovstorage::usd_resolver::test_support
{

// The empty directory, removed when its owner is destroyed.
struct EmptyRoot
{
    std::filesystem::path path;
    EmptyRoot() = default;
    explicit EmptyRoot(std::filesystem::path value) : path(std::move(value)) {}
    EmptyRoot(EmptyRoot&& other) noexcept : path(std::move(other.path)) { other.path.clear(); }
    EmptyRoot(const EmptyRoot&) = delete;
    EmptyRoot& operator=(const EmptyRoot&) = delete;
    EmptyRoot& operator=(EmptyRoot&&) = delete;
    ~EmptyRoot()
    {
        if (!path.empty())
        {
            std::error_code ignored;
            std::filesystem::remove_all(path, ignored);
        }
    }
};

struct UnroutedStack
{
    // Declared before `stack` so the directory outlives the stack.
    EmptyRoot root;
    ovstorage_cxx17::SharedStack stack;
};

// Returns false and sets outMessage on failure.
inline bool buildUnroutedStack(UnroutedStack& out, std::string& outMessage)
{
    static std::atomic<unsigned long long> sequence{ 0 };
    std::error_code directoryError;
    EmptyRoot root(std::filesystem::temp_directory_path(directoryError)
        / ("ovstorage-usd-resolver-unrouted-" + std::to_string(processId()) + "-" + std::to_string(++sequence)));
    if (!directoryError)
    {
        std::filesystem::create_directories(root.path, directoryError);
    }
    if (directoryError)
    {
        outMessage = "unrouted root directory creation failed: " + directoryError.message();
        return false;
    }
    auto registry = ovstorage_cxx17::Registry::create();
    if (!registry)
    {
        outMessage = "unrouted registry failed: " + registry.status().to_string();
        return false;
    }
    ovstorage_cxx17::StackBuilder builder;
    builder.add_layer(registry.value(), "unrouted", "file")
        .add_connection("unrouted", ovstorage_cxx17::ConnectionRequest("file").config("root", fileRootUrl(root.path)))
        .set_root("unrouted");
    auto unrouted = builder.build();
    if (!unrouted)
    {
        outMessage = "unrouted stack failed: " + unrouted.status().to_string();
        return false;
    }
    auto shared = unrouted.value().share();
    if (!shared)
    {
        outMessage = "unrouted share failed: " + shared.status().to_string();
        return false;
    }
    out.stack = std::move(shared).value();
    out.root.path = std::move(root.path);
    root.path.clear();
    return true;
}

} // namespace ovstorage::usd_resolver::test_support
