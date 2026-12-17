// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// file: belongs to OpenUSD's local resolver, so exercise the concrete bridge
// directly. Resolver-dispatch denial coverage uses the fake remote bridge.
#include "../support/platform.hpp"
#include "ovstorage_usd_resolver/ovstorage_stack_bridge.hpp"
#include "ovstorage_usd_resolver/storage_bridge.hpp"
#include "support/host_stack_builder.hpp"

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>

#ifndef _WIN32
#include <unistd.h>
#endif

namespace
{
using namespace ovstorage::usd_resolver;
namespace fs = std::filesystem;

constexpr auto kWritePermissions = fs::perms::owner_write | fs::perms::group_write | fs::perms::others_write;
int g_failures = 0;

void requireAccess(bool condition, const StorageWriteAccessResult& result, const std::string& message)
{
    if (!condition)
    {
        ++g_failures;
        std::cerr << "FAIL: " << message << ": outcome=" << toString(result.outcome)
                  << ", address=" << result.address << ", reason=" << result.reason
                  << ", status=" << toString(result.status.code) << ": " << result.status.message << '\n';
    }
}

void runSmoke(const fs::path& root)
{
    fs::create_directories(root / "readonly-dir");
    fs::create_directories(root / "writable-dir");
    for (const auto* name : { "writable.usda", "readonly.usda" })
    {
        std::ofstream stream(root / name, std::ios::binary | std::ios::trunc);
        stream << "#usda 1.0\n";
        stream.close();
        if (!stream)
        {
            throw std::runtime_error(std::string("could not write fixture ") + name);
        }
    }
    fs::permissions(root / "readonly.usda", kWritePermissions, fs::perm_options::remove);
    fs::permissions(root / "readonly-dir", kWritePermissions, fs::perm_options::remove);

    std::string message;
    auto registry = test_support::createHostRegistry(message);
    if (!registry.valid())
    {
        throw std::runtime_error("host registry creation failed: " + message);
    }
    auto stack = test_support::buildHostFileStack(registry, root, message);
    if (!stack.valid())
    {
        throw std::runtime_error("file stack construction failed: " + message);
    }
    OvStorageBridgeOptions options;
    options.layerHandle = std::move(stack);
    StorageStatus status;
    auto bridge = createOvStorageBridge(std::move(options), status);
    if (!bridge || !status.ok())
    {
        throw std::runtime_error("bridge construction failed: " + status.message);
    }

    const auto readonlyAddress = test_support::fileUrl(root / "readonly.usda");
    const auto readonly = bridge->checkWriteAccess(readonlyAddress);
    requireAccess(readonly.outcome == StorageWriteAccessOutcome::Denied
            && readonly.address == readonlyAddress && !readonly.reason.empty(),
        readonly, "read-only file must be denied at its own address with a reason");

    const auto readonlyDirectory = test_support::fileRootUrl(root / "readonly-dir");
    const auto readonlyChild = bridge->checkWriteAccess(readonlyDirectory + "new.usda");
#ifdef _WIN32
    // Removing the write bits sets the directory's read-only attribute, which Windows does not
    // enforce on the directory's entries (shell folders such as Documents carry it), so ovstorage's
    // file backend allows creating a file there.
    requireAccess(readonlyChild.outcome == StorageWriteAccessOutcome::Allowed,
        readonlyChild, "new file in a directory with the read-only attribute must be allowed on Windows");
#else
    requireAccess(readonlyChild.outcome == StorageWriteAccessOutcome::Denied
            && readonlyChild.address == readonlyDirectory && !readonlyChild.reason.empty(),
        readonlyChild, "new file in read-only directory must be denied at the directory prefix with a reason");
#endif

    const auto writable = bridge->checkWriteAccess(test_support::fileUrl(root / "writable.usda"));
    requireAccess(writable.outcome == StorageWriteAccessOutcome::Allowed,
        writable, "writable file must be allowed");

    const auto writableChild = bridge->checkWriteAccess(test_support::fileRootUrl(root / "writable-dir") + "new.usda");
    requireAccess(writableChild.outcome == StorageWriteAccessOutcome::Allowed,
        writableChild, "new file in writable directory must be allowed");

    const auto missing = bridge->checkWriteAccess(test_support::fileRootUrl(root) + "missing.usda");
    requireAccess(missing.outcome == StorageWriteAccessOutcome::Allowed
            || missing.outcome == StorageWriteAccessOutcome::Unreported,
        missing, "missing file at routed root must be allowed or unreported");
}
} // namespace

int main()
{
#ifndef _WIN32
    if (geteuid() == 0)
    {
        std::cout << "skipping ovstorage_write_access smoke: running as root\n";
        return EXIT_SUCCESS;
    }
#endif

    fs::path root;
    try
    {
        root = fs::temp_directory_path()
            / ("ovstorage-usd-resolver-write-access-smoke-" + std::to_string(test_support::processId()));
        runSmoke(root);
    }
    catch (const std::exception& error)
    {
        ++g_failures;
        std::cerr << "FAIL: ovstorage_write_access smoke: " << error.what() << '\n';
    }

    // All post-setup exits converge here, including partially constructed fixtures.
    // Restore permissions on both entries before attempting to remove the tree.
    if (!root.empty())
    {
        for (const auto* name : { "readonly.usda", "readonly-dir" })
        {
            std::error_code error;
            if (fs::exists(root / name, error))
            {
                fs::permissions(root / name, kWritePermissions, fs::perm_options::add, error);
            }
            if (error)
            {
                ++g_failures;
                std::cerr << "FAIL: restoring permissions on " << name << ": " << error.message() << '\n';
            }
        }
        std::error_code error;
        fs::remove_all(root, error);
        if (error)
        {
            ++g_failures;
            std::cerr << "FAIL: removing fixture: " << error.message() << '\n';
        }
    }

    if (g_failures != 0)
    {
        return EXIT_FAILURE;
    }
    std::cout << "ovstorage_write_access smoke passed\n";
    return EXIT_SUCCESS;
}
