// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
//
// With KeepLocal, the chained primary writes native paths and file: URLs to
// the filesystem even when a write-capable storage is bound.

#include "../support/platform.hpp"

#include <pxr/pxr.h>
#include <pxr/base/plug/registry.h>
#include <pxr/usd/ar/resolver.h>
#include <pxr/usd/ar/resolverContextBinder.h>
#include <pxr/usd/ar/writableAsset.h>

#include "ovstorage_usd_resolver/openusd_context.hpp"
#include "ovstorage_usd_resolver/openusd_host.hpp"
#include "support/fake_storage_bridge.hpp"

#include <atomic>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

PXR_NAMESPACE_USING_DIRECTIVE

namespace
{

int g_failures = 0;

void require(bool condition, const std::string& message)
{
    if (!condition)
    {
        ++g_failures;
        std::cerr << "FAIL: " << message << '\n';
    }
}

using ovstorage::usd_resolver::test_support::fileUrl;
using ovstorage::usd_resolver::test_support::pathToUtf8;
using ovstorage::usd_resolver::test_support::ObjectMap;

} // namespace

int main(int argc, char** argv)
{
    if (argc != 2)
    {
        std::cerr << "usage: " << argv[0] << " <plugin-resource-directory>\n";
        return EXIT_FAILURE;
    }

    const auto root = std::filesystem::temp_directory_path() / "ovstorage-usd-resolver-write-local-delegates";
    std::filesystem::remove_all(root);
    std::filesystem::create_directories(root);
    std::atomic<bool> sawStorageTrace{ false };
    auto storage = ovstorage::usd_resolver::test_support::makeStorageCapturingBridge(
        std::make_shared<ObjectMap>(), true, [&](const ovstorage::usd_resolver::ResolverTraceEvent&) {
            sawStorageTrace = true;
        });
    require(storage.ok(), "storage creation succeeds");
    if (!storage.ok())
    {
        return EXIT_FAILURE;
    }

    PlugRegistry::GetInstance().RegisterPlugins(argv[1]);
    ArSetPreferredResolver(ovstorage::usd_resolver::kPrimaryResolverTypeName);
    ArResolver& resolver = ArGetResolver();

    auto context = ovstorage::usd_resolver::makeOpenUsdResolverContext(storage.result.storage, "local-write-delegates");
    ArResolverContextBinder binder(context);

    const auto writeLocal = [&](const std::filesystem::path& path, const std::string& identifier) {
        const auto resolved = resolver.ResolveForNewAsset(identifier);
        std::string whyNot;
        const ArResolvedPath target(identifier);
        require(resolver.CanWriteAssetToPath(target, &whyNot), "local target is writable: " + identifier);
        auto asset = resolver.OpenAssetForWrite(target, ArResolver::WriteMode::Replace);
        require(static_cast<bool>(asset), "local target opens for writing: " + identifier);
        if (asset)
        {
            const std::string contents = "#usda 1.0";
            require(asset->Write(contents.data(), contents.size(), 0) == contents.size(),
                "local write accepts every byte: " + identifier);
            require(asset->Close(), "local write closes successfully: " + identifier);
            std::string line;
            std::ifstream input(path, std::ios::binary);
            require(std::getline(input, line) && line == contents, "written bytes reach the local file: " + identifier);
        }
        std::error_code error;
        require(resolved && std::filesystem::equivalent(
                std::filesystem::u8path(resolved.GetPathString()), path, error),
            "new-asset resolution names the written native file: " + identifier);
    };
    const auto nativePath = root / "native.usda";
    const auto urlPath = root / "file url.usda";
    writeLocal(nativePath, pathToUtf8(nativePath));
    writeLocal(urlPath, fileUrl(urlPath));

    require(storage.bridge->routesIdentifierCallCount() == 0, "local writes never query a storage route");
    require(!sawStorageTrace, "local writes emit no storage trace");

    std::filesystem::remove_all(root);
    if (g_failures != 0)
    {
        std::cerr << g_failures << " local-delegation smoke failure(s)\n";
        return EXIT_FAILURE;
    }

    std::cout << "write-local-delegates-to-default smoke passed\n";
    return EXIT_SUCCESS;
}
