// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// An alias onto a local root, through the chained primary type and a real
// ovstorage stack (D-0019 item 8, #330). The StackConfig's `alias` layer maps
// a remote-looking root, `omniverse://alias.invalid/`, onto a `file` root
// over a local directory. Both spellings of a layer in that directory resolve
// through ovstorage:
//
//   - the remote-looking identifier, routed as itself;
//   - the native path, which the primary type asks the stack about as its
//     `file:` URL. The stack routes the URL, so the storage opens it, while
//     the identifier and the resolved path stay native.
//
// `file:` URLs and native paths are local forms that reach the stack only
// because the host opts into `Route`.
//
// A local file outside the stack's roots stays local: Ar's filesystem assets
// open it, and the storage never sees it.

#include "ovstorage_usd_resolver/configuration.hpp"
#include "ovstorage_usd_resolver/openusd_context.hpp"
#include "ovstorage_usd_resolver/openusd_host.hpp"
#include "ovstorage_usd_resolver/ovstorage_stack_bridge.hpp"
#include "ovstorage_usd_resolver/storage.hpp"
#include "support/platform.hpp"

#include <pxr/pxr.h>
#include <pxr/base/plug/registry.h>
#include <pxr/base/tf/pathUtils.h>
#include <pxr/base/tf/type.h>
#include <pxr/usd/ar/asset.h>
#include <pxr/usd/ar/filesystemAsset.h>
#include <pxr/usd/ar/resolvedPath.h>
#include <pxr/usd/ar/resolver.h>
#include <pxr/usd/ar/resolverContextBinder.h>
#include <pxr/usd/sdf/path.h>
#include <pxr/usd/usd/prim.h>
#include <pxr/usd/usd/stage.h>

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

PXR_NAMESPACE_USING_DIRECTIVE

namespace
{

namespace ovsr = ovstorage::usd_resolver;

int g_failures = 0;

void require(bool condition, const std::string& message)
{
    if (!condition)
    {
        ++g_failures;
        std::cerr << "FAIL: " << message << '\n';
    }
    else
    {
        std::cout << "PASS: " << message << '\n';
    }
}

void writeFile(const std::filesystem::path& path, const std::string& text)
{
    std::ofstream(path, std::ios::binary | std::ios::trunc) << text;
}

std::string readAssetText(const std::shared_ptr<ArAsset>& asset)
{
    std::string text(asset->GetSize(), '\0');
    text.resize(asset->Read(text.data(), text.size(), 0));
    return text;
}

bool definesPrims(const UsdStageRefPtr& stage, const std::vector<std::string>& paths)
{
    return stage && std::all_of(paths.begin(), paths.end(),
        [&stage](const std::string& path) { return static_cast<bool>(stage->GetPrimAtPath(SdfPath(path))); });
}

// The identifiers of the storage's `open_asset.begin` events.
struct OpenLog
{
    std::mutex mutex;
    std::vector<std::string> opened;

    std::vector<std::string> take()
    {
        std::lock_guard<std::mutex> lock(mutex);
        return std::exchange(opened, {});
    }
};

bool contains(const std::vector<std::string>& values, const std::string& value)
{
    return std::find(values.begin(), values.end(), value) != values.end();
}

} // namespace

int main(int argc, char** argv)
{
    if (argc != 3)
    {
        std::cerr << "usage: " << argv[0] << " <resolver-plugin-resource-dir> <ovstorage-plugin-dir>\n";
        return EXIT_FAILURE;
    }
    const auto scratchRoot = std::filesystem::temp_directory_path() /
        ("ovstorage-usd-resolver-primary-local-alias-" + std::to_string(ovsr::test_support::processId()));
    std::filesystem::remove_all(scratchRoot);
    std::filesystem::create_directories(scratchRoot / "assets");
    std::filesystem::create_directories(scratchRoot / "outside");
    // Canonical, so native paths compare equal to resolved ones.
    const auto scratch = std::filesystem::canonical(scratchRoot);
    const auto assets = scratch / "assets";
    writeFile(assets / "scene.usda", "#usda 1.0\n(\n    subLayers = [@./sub.usda@]\n)\n\ndef \"Scene\"\n{\n}\n");
    writeFile(assets / "sub.usda", "#usda 1.0\n\ndef \"Sub\"\n{\n}\n");
    writeFile(scratch / "outside" / "local.usda", "#usda 1.0\n\ndef \"Local\"\n{\n}\n");

    const std::string fileRoot = ovsr::test_support::fileRootUrl(assets);
    const std::string aliasRoot = "omniverse://alias.invalid/";
    const auto configPath = scratch / "alias.toml";
    writeFile(configPath,
        "[ovstorage]\n"
        "root = \"alias\"\n\n"
        "[ovstorage.layers.alias]\n"
        "inner = \"file\"\n\n"
        "[[ovstorage.layers.alias.aliases]]\n"
        "from = \"" + aliasRoot + "\"\n"
        "to = \"" + fileRoot + "\"\n\n"
        "[ovstorage.layers.file]\n\n"
        "[[ovstorage.connections]]\n"
        "backend_kind = \"file\"\n"
        "config = { root = \"" + fileRoot + "\" }\n");

    auto log = std::make_shared<OpenLog>();
    ovsr::OvStorageBridgeOptions bridgeOptions;
    bridgeOptions.configPath = configPath;
    bridgeOptions.pluginDirectory = argv[2];
    auto options = ovsr::defaultResolverOptions();
    options.storageBridgeFactory = ovsr::ovStorageBridgeFactory(std::move(bridgeOptions));
    options.traceSink = [log](const ovsr::ResolverTraceEvent& event) {
        if (event.operation == "open_asset.begin")
        {
            std::lock_guard<std::mutex> lock(log->mutex);
            log->opened.push_back(event.identifier);
        }
    };
    auto created = ovsr::createResolverStorage(std::move(options));
    require(created.ok() && created.storage, "the storage over the alias StackConfig is created: " + created.status.message);
    if (!created.ok() || !created.storage)
    {
        return EXIT_FAILURE;
    }

    PlugRegistry::GetInstance().RegisterPlugins(argv[1]);
    require(ovsr::setPrimaryLocalFormRouting(ovsr::LocalFormRouting::Route).ok(),
        "the host routes local forms (not the default, #439)");
    ArSetPreferredResolver("OvStorageUsdPrimaryResolver");
    ArResolver& resolver = ArGetResolver();
    require(TfType::Find(ArGetUnderlyingResolver()) == TfType::FindByName("OvStorageUsdPrimaryResolver"),
        "the chained type is OpenUSD's primary resolver");
    const ArResolverContext context = ovsr::makeOpenUsdResolverContext(created.storage, "local-alias");

    const std::string remote = aliasRoot + "scene.usda";
    const std::string native = ovsr::test_support::pathToUtf8(assets / "scene.usda");
    const std::string nativeUrl = ovsr::test_support::fileUrl(assets / "scene.usda");
    {
        ArResolverContextBinder binder(context);

        // The remote-looking root, routed as itself.
        require(resolver.Resolve(remote) == ArResolvedPath(remote), "the aliased remote-looking identifier resolves to itself");
        const auto remoteAsset = resolver.OpenAsset(ArResolvedPath(remote));
        require(remoteAsset && readAssetText(remoteAsset).find("def \"Scene\"") != std::string::npos,
            "the aliased identifier opens through ovstorage with the local directory's bytes");
        require(contains(log->take(), remote), "the storage opened the aliased identifier");

        // The native path in the aliased directory: asked as its file: URL,
        // which the stack routes, so ovstorage serves it under that URL while
        // the caller keeps the native path.
        require(resolver.CreateIdentifier(native) == TfNormPath(native), "the native path keeps its form");
        const ArResolvedPath resolved = resolver.Resolve(native);
        require(resolved && resolved.GetPathString().rfind("file:", 0) != 0 &&
                std::filesystem::equivalent(ovsr::host_detail::pathFromUtf8(resolved.GetPathString()), assets / "scene.usda"),
            "the native path resolves to itself, not to its file: URL: " + resolved.GetPathString());
        const auto nativeAsset = resolver.OpenAsset(resolved);
        require(nativeAsset && std::dynamic_pointer_cast<ArFilesystemAsset>(nativeAsset) == nullptr &&
                readAssetText(nativeAsset).find("def \"Scene\"") != std::string::npos,
            "the native path opens through ovstorage, not Ar's filesystem asset");
        const auto opened = log->take();
        require(contains(opened, nativeUrl), "the storage opened the native path's file: URL " + nativeUrl);
        for (const std::string& identifier : opened)
        {
            require(identifier.rfind("file:", 0) == 0, "the storage receives only the file: URL: " + identifier);
        }

        // The same file named by its file: URL (#370): it resolves to the
        // same native path, and timestamps, asset info and the read all come
        // from the stack under the canonical file: URL.
        const ArResolvedPath urlResolved = resolver.Resolve(nativeUrl);
        require(urlResolved == resolved, "the file: URL resolves to the same native path: " + urlResolved.GetPathString());
        require(resolver.GetModificationTimestamp(nativeUrl, urlResolved).IsValid(),
            "the file: URL with its native resolved path has a timestamp from the stack");
        require(!resolver.GetAssetInfo(nativeUrl, urlResolved).version.empty(),
            "the file: URL with its native resolved path has asset info from the stack");
        const auto urlAsset = resolver.OpenAsset(urlResolved);
        require(urlAsset && std::dynamic_pointer_cast<ArFilesystemAsset>(urlAsset) == nullptr,
            "the file: URL's native result opens through ovstorage, not Ar's filesystem asset");
        require(contains(log->take(), nativeUrl), "the storage opened the canonical file: URL " + nativeUrl);

        // A local file outside every root stays local.
        const auto outside = scratch / "outside" / "local.usda";
        const ArResolvedPath outsideResolved = resolver.Resolve(ovsr::test_support::pathToUtf8(outside));
        require(std::dynamic_pointer_cast<ArFilesystemAsset>(resolver.OpenAsset(outsideResolved)) != nullptr,
            "a local file outside the stack's roots opens as an ArFilesystemAsset");
        require(log->take().empty(), "the storage never opens a local file outside its roots");
    }

    require(definesPrims(UsdStage::Open(remote, context), { "/Scene", "/Sub" }),
        "a stage opened by the aliased identifier composes its relative sublayer through ovstorage");
    log->take();
    require(definesPrims(UsdStage::Open(native, context), { "/Scene", "/Sub" }),
        "a stage opened by the native path composes its relative sublayer through ovstorage");
    const auto stageOpens = log->take();
    require(contains(stageOpens, nativeUrl) &&
            contains(stageOpens, ovsr::test_support::fileUrl(assets / "sub.usda")),
        "the native stage's layers are opened through ovstorage as file: URLs");

    log->take();
    require(definesPrims(UsdStage::Open(nativeUrl, context), { "/Scene", "/Sub" }),
        "a stage opened by the file: URL composes its relative sublayer through ovstorage");
    require(contains(log->take(), nativeUrl), "the file: URL stage's root layer is opened through ovstorage");

    std::error_code error;
    std::filesystem::remove_all(scratchRoot, error);
    if (g_failures != 0)
    {
        std::cerr << g_failures << " primary_local_alias failure(s)\n";
        return EXIT_FAILURE;
    }
    std::cout << "primary_local_alias passed\n";
    return EXIT_SUCCESS;
}
