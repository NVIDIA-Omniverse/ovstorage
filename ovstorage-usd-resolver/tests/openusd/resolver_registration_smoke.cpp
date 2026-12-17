// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include <pxr/pxr.h>
#include <pxr/base/plug/registry.h>
#include <pxr/usd/ar/asset.h>
#include <pxr/usd/ar/resolver.h>
#include <pxr/usd/ar/resolverContextBinder.h>
#include <pxr/usd/pcp/errors.h>
#include <pxr/usd/usd/stage.h>

#include "ovstorage_usd_resolver/configuration.hpp"
#include "ovstorage_usd_resolver/openusd_context.hpp"
#include "ovstorage_usd_resolver/openusd_host.hpp"
#include "ovstorage_usd_resolver/storage.hpp"
#include "support/fake_storage_bridge.hpp"

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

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

std::string readAssetText(const std::shared_ptr<PXR_NS::ArAsset>& asset, const std::string& description)
{
    return ovstorage::usd_resolver::test_support::readAssetText(asset, description, require);
}

using ovstorage::usd_resolver::test_support::bytes;
using ovstorage::usd_resolver::test_support::ObjectMap;

} // namespace

int main(int argc, char** argv)
{
    if (argc != 2)
    {
        std::cerr << "usage: " << argv[0] << " <plugin-resource-directory>\n";
        return EXIT_FAILURE;
    }

    const std::string scheme = ovstorage::usd_resolver::defaultResolverOptions().remoteUriSchemes.front();
    const std::string pluginResourceDirectory = argv[1];
    const auto root = std::filesystem::temp_directory_path() / "ovstorage-usd-resolver-registration-smoke";
    std::filesystem::remove_all(root);
    std::filesystem::create_directories(root);

    const auto localAssetPath = root / "local.usda";
    {
        std::ofstream stream(localAssetPath, std::ios::binary);
        stream << "#usda 1.0\n# local\n";
    }
    const auto bareLocalName = std::string("bare-local.usda");
    const auto bareLocalPath = root / bareLocalName;
    {
        std::ofstream stream(bareLocalPath, std::ios::binary);
        stream << "#usda 1.0\n# bare local\n";
    }

    auto objects = std::make_shared<ObjectMap>();
    const std::string remote = scheme + "://example.com/root.usd";
    (*objects)[remote] = bytes("#usda 1.0\n# remote\n");

    std::mutex traceMutex;
    std::vector<ovstorage::usd_resolver::ResolverTraceEvent> traceEvents;
    auto storage = ovstorage::usd_resolver::test_support::makeStorageCapturingBridge(
        objects, false, [&](const ovstorage::usd_resolver::ResolverTraceEvent& event) {
            std::lock_guard<std::mutex> lock(traceMutex);
            traceEvents.push_back(event);
        });
    require(storage.ok(), "resolver storage with a trace sink is created");
    if (!storage.ok())
    {
        return EXIT_FAILURE;
    }

    PlugRegistry::GetInstance().RegisterPlugins(pluginResourceDirectory);
    ArSetPreferredResolver(ovstorage::usd_resolver::kPrimaryResolverTypeName);

    ArResolver& resolver = ArGetResolver();

    const ArResolvedPath localResolved = resolver.Resolve(localAssetPath.string());
    require(static_cast<bool>(localResolved), "local file resolves through default filesystem behavior");
    auto localAsset = resolver.OpenAsset(localResolved);
    require(static_cast<bool>(localAsset), "local file opens without ovstorage context");
    if (localAsset)
    {
        require(readAssetText(localAsset, "local asset read") == "#usda 1.0\n# local\n", "local asset bytes match");
    }

    const auto unboundRemote = resolver.Resolve(remote);
    require(unboundRemote == ArResolvedPath(remote), "unbound core URI resolves for the diagnostic on open");
    // Compose before any direct OpenAsset can consume the rate-limited error for this cause.
    const auto referenceLayer = root / "reference.usda";
    {
        std::ofstream stream(referenceLayer, std::ios::binary);
        stream << "#usda 1.0\ndef Xform \"Model\" (references = @" << remote << "@</Model>) {}\n";
    }
    {
        const auto stage = UsdStage::Open(referenceLayer.string());
        require(static_cast<bool>(stage), "the local layer opens without a storage context");
        if (stage)
        {
            const auto errors = stage->GetCompositionErrors();
            require(errors.size() == 1, "the unbound remote reference produces one composition error");
            for (const auto& error : errors)
            {
                const auto text = error->ToString();
                require(text.find("could not open '" + remote + "': no ovstorage storage reaches this thread") !=
                            std::string::npos &&
                        text.find("no process default is registered") != std::string::npos &&
                        text.find("Keep ScopedDefaultContext(storage) active") != std::string::npos,
                    "composition reports the failing URI, missing storage and binding remedy: " + text);
            }
        }
    }
    require(!resolver.OpenAsset(unboundRemote), "remote URI asset fails closed without ovstorage context");

    auto context = ovstorage::usd_resolver::makeOpenUsdResolverContext(storage.result.storage, "registration-smoke");
    ArResolverContextBinder binder(context);
    const ArResolvedPath remoteResolved = resolver.Resolve(remote);
    require(remoteResolved.GetPathString() == remote, "remote URI resolves through the chained primary");
    {
        std::lock_guard<std::mutex> lock(traceMutex);
        require(std::any_of(traceEvents.begin(), traceEvents.end(), [&](const auto& event) {
            return event.operation == "resolve.end" && event.identifier == remote && event.status.ok();
        }), "bound storage traces the successful remote resolve");
    }

    auto remoteAsset = resolver.OpenAsset(remoteResolved);
    require(static_cast<bool>(remoteAsset), "remote URI asset opens with ovstorage context");
    if (remoteAsset)
    {
        require(readAssetText(remoteAsset, "remote asset read") == "#usda 1.0\n# remote\n", "remote asset bytes match");
    }

    // KeepLocal applies even while the storage that served the remote URI is bound.
    {
        std::lock_guard<std::mutex> lock(traceMutex);
        traceEvents.clear();
    }
    const auto routeQueries = storage.bridge->routesIdentifierCallCount();
    const auto boundLocal = resolver.Resolve(localAssetPath.string());
    require(boundLocal == localResolved && resolver.OpenAsset(boundLocal),
        "the absolute local file still resolves and opens under the bound context");

    const auto previousCwd = std::filesystem::current_path();
    std::filesystem::current_path(root);
    const ArResolvedPath bareResolved = resolver.Resolve(bareLocalName);
    require(
        static_cast<bool>(bareResolved),
        "bare local name resolves under a bound ovstorage context "
        "(delegated to the default filesystem resolver)");
    auto bareAsset = resolver.OpenAsset(bareResolved);
    require(
        static_cast<bool>(bareAsset),
        "bare local asset opens under a bound ovstorage context");
    if (bareAsset)
    {
        require(
            readAssetText(bareAsset, "bare local asset read") == "#usda 1.0\n# bare local\n",
            "bare local asset bytes match");
    }
    std::filesystem::current_path(previousCwd);

    const ArResolvedPath missingBareResolved = resolver.Resolve("missing-bare.usda");
    require(
        !missingBareResolved,
        "missing bare local name fails closed via default filesystem resolver "
        "(no ovstorage lookup)");

    require(storage.bridge->routesIdentifierCallCount() == routeQueries,
        "absolute and bare local paths never query a storage route");
    {
        std::lock_guard<std::mutex> lock(traceMutex);
        require(traceEvents.empty(), "absolute and bare local paths emit no storage trace");
    }

    // Relative dependencies of a routed layer stay under the remote anchor.
    const std::string relativeInsideRemote = resolver.CreateIdentifier(
        "./materials/paint.usd",
        ArResolvedPath(scheme + "://example.com/scenes/robot.usd"));
    require(
        relativeInsideRemote == scheme + "://example.com/scenes/materials/paint.usd",
        "relative reference inside explicit remote layer anchors to the remote layer");
    const std::string relativeInsideRemoteWithParent = resolver.CreateIdentifier(
        "../textures/albedo.png",
        ArResolvedPath(scheme + "://example.com/scenes/robot.usd"));
    require(
        relativeInsideRemoteWithParent == scheme + "://example.com/textures/albedo.png",
        "parent-relative reference inside explicit remote layer anchors to the remote layer");

    std::filesystem::remove_all(root);

    if (g_failures != 0)
    {
        std::cerr << g_failures << " resolver registration/local fallback failure(s)\n";
        return EXIT_FAILURE;
    }

    std::cout << "resolver registration/local fallback smoke passed\n";
    return EXIT_SUCCESS;
}
