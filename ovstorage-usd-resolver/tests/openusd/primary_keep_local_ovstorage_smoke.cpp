// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// The chained primary type's local-form routing (`setPrimaryLocalFormRouting`,
// #392) over a real ovstorage stack shaped like Kit's default StackConfig: a
// `file` layer with a `file:///` connection, which routes every local path.
// The stack is the process default for unbound calls, as Kit lends it. One
// scenario per process, because the choice is fixed with the primary type.
//
// The fixture is omni.runtime.core's: `A/root.usda` with the sublayer
// `../B/sub.usda`, which authors `@near-root.png@`; the file exists only in
// `A/`, which ArDefaultResolver's default context for the root layer
// searches.
//
// `routed` opts into Route. The stack serves the local layers. The bare name,
//   missing in `B/` on disk and through the stack, stays bare and resolves
//   next to the root layer, as kept local (#417).
// `default` makes no routing call and `kept-local` explicitly selects KeepLocal.
//   In both cases the stack sees no local path. The bare name resolves next to
//   the root layer, a `file:` URL resolves to its native path, and a save is
//   written once, in place, by ArFilesystemWritableAsset.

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
#include <pxr/usd/ar/filesystemWritableAsset.h>
#include <pxr/usd/ar/resolvedPath.h>
#include <pxr/usd/ar/resolver.h>
#include <pxr/usd/ar/resolverContextBinder.h>
#include <pxr/usd/ar/writableAsset.h>
#include <pxr/usd/sdf/assetPath.h>
#include <pxr/usd/sdf/layer.h>
#include <pxr/usd/sdf/path.h>
#include <pxr/usd/usd/attribute.h>
#include <pxr/usd/usd/prim.h>
#include <pxr/usd/usd/stage.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <sstream>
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

std::string readFile(const std::filesystem::path& path)
{
    std::ifstream stream(path, std::ios::binary);
    std::ostringstream text;
    text << stream.rdbuf();
    return text.str();
}

bool sameFile(const std::string& resolved, const std::filesystem::path& path)
{
    std::error_code error;
    return !resolved.empty() && std::filesystem::equivalent(ovsr::host_detail::pathFromUtf8(resolved), path, error) &&
        !error;
}

// The identifiers of the storage's open and write events.
struct StorageLog
{
    std::mutex mutex;
    std::vector<std::string> events;

    std::vector<std::string> take()
    {
        std::lock_guard<std::mutex> lock(mutex);
        return std::exchange(events, {});
    }
};

std::string resolvedAttribute(const UsdStageRefPtr& stage, const char* name)
{
    if (!stage)
    {
        return {};
    }
    SdfAssetPath value;
    const UsdAttribute attribute = stage->GetPrimAtPath(SdfPath("/Sub")).GetAttribute(TfToken(name));
    return attribute && attribute.Get(&value) ? value.GetResolvedPath() : std::string();
}

} // namespace

int main(int argc, char** argv)
{
    if (argc != 4)
    {
        std::cerr << "usage: " << argv[0]
                  << " <resolver-plugin-resource-dir> <ovstorage-plugin-dir> default|routed|kept-local\n";
        return EXIT_FAILURE;
    }
    const std::string scenario = argv[3];
    if (scenario != "default" && scenario != "routed" && scenario != "kept-local")
    {
        std::cerr << "unknown scenario " << scenario << '\n';
        return EXIT_FAILURE;
    }
    const bool keptLocal = scenario != "routed";
    const auto scratchRoot = std::filesystem::temp_directory_path() /
        ("ovstorage-usd-resolver-primary-keep-local-ovstorage-" + scenario + "-" +
            std::to_string(ovsr::test_support::processId()));
    std::filesystem::remove_all(scratchRoot);
    std::filesystem::create_directories(scratchRoot / "A");
    std::filesystem::create_directories(scratchRoot / "B");
    // Canonical, so native paths compare equal to resolved ones.
    const auto scratch = std::filesystem::canonical(scratchRoot);
    const auto a = scratch / "A";
    const auto b = scratch / "B";
    writeFile(a / "root.usda", "#usda 1.0\n(\n    subLayers = [@../B/sub.usda@]\n)\n\ndef \"Root\"\n{\n}\n");
    writeFile(b / "sub.usda", "#usda 1.0\n\ndef \"Sub\"\n{\n    asset tex = @near-root.png@\n}\n");
    writeFile(a / "near-root.png", "png");
    const std::string root = ovsr::test_support::pathToUtf8(a / "root.usda");
    const std::string sub = ovsr::test_support::pathToUtf8(b / "sub.usda");

    // Kit's default StackConfig: a `file` layer whose connection serves the
    // whole local filesystem.
    const std::string fileRoot = ovsr::test_support::fileRootUrl(std::filesystem::path(scratch.root_path()));
    const auto configPath = scratch / "kit.toml";
    writeFile(configPath,
        "[ovstorage]\n"
        "root = \"file\"\n\n"
        "[ovstorage.layers.file]\n\n"
        "[[ovstorage.connections]]\n"
        "backend_kind = \"file\"\n"
        "config = { root = \"" + fileRoot + "\" }\n");

    auto log = std::make_shared<StorageLog>();
    ovsr::OvStorageBridgeOptions bridgeOptions;
    bridgeOptions.configPath = configPath;
    bridgeOptions.pluginDirectory = argv[2];
    auto options = ovsr::defaultResolverOptions();
    options.storageBridgeFactory = ovsr::ovStorageBridgeFactory(std::move(bridgeOptions));
    options.traceSink = [log](const ovsr::ResolverTraceEvent& event) {
        if (event.operation == "open_asset.begin" || event.operation == "write.begin")
        {
            std::lock_guard<std::mutex> lock(log->mutex);
            log->events.push_back(event.operation + " " + event.identifier);
        }
    };
    auto created = ovsr::createResolverStorage(std::move(options));
    require(created.ok() && created.storage, "the storage over Kit's StackConfig is created: " + created.status.message);
    if (!created.ok() || !created.storage)
    {
        return EXIT_FAILURE;
    }
    ovsr::setDefaultResolverStorage(created.storage);

    PlugRegistry::GetInstance().RegisterPlugins(argv[1]);
    if (scenario == "kept-local")
    {
        require(ovsr::setPrimaryLocalFormRouting(ovsr::LocalFormRouting::KeepLocal).ok(),
            "the host keeps local forms local before the first resolve");
    }
    else if (scenario == "routed")
    {
        require(ovsr::setPrimaryLocalFormRouting(ovsr::LocalFormRouting::Route).ok(),
            "the host routes local forms before the first resolve");
    }
    ArSetPreferredResolver("OvStorageUsdPrimaryResolver");
    ArResolver& resolver = ArGetResolver();
    require(TfType::Find(ArGetUnderlyingResolver()) == TfType::FindByName("OvStorageUsdPrimaryResolver"),
        "the chained type is OpenUSD's primary resolver");
    require(created.storage->routesIdentifier(ovsr::test_support::fileUrl(b / "sub.usda")),
        "the stack's file:/// connection routes the local sublayer's file: URL");

    const ArResolvedPath subResolved = resolver.Resolve(sub);
    require(sameFile(subResolved.GetPathString(), b / "sub.usda"), "the sublayer resolves to its native path");
    const std::string bare = resolver.CreateIdentifier("near-root.png", subResolved);
    const UsdStageRefPtr stage = UsdStage::Open(root);
    require(stage && stage->GetPrimAtPath(SdfPath("/Sub")), "the stage composes its sublayer");
    const std::string tex = resolvedAttribute(stage, "tex");
    const auto opens = log->take();

    if (!keptLocal)
    {
        require(bare == "near-root.png", "routed, a bare name missing next to its layer stays bare: " + bare);
        require(sameFile(tex, a / "near-root.png"),
            "routed, the bare name in B/sub.usda resolves next to the root layer in A/: " + tex);
        writeFile(b / "here.png", "png");
        require(resolver.CreateIdentifier("here.png", subResolved) ==
                TfNormPath(ovsr::test_support::pathToUtf8(b / "here.png")),
            "routed, a bare name present next to its layer is joined");
        std::filesystem::create_directories(b / "folder.png");
        require(resolver.CreateIdentifier("folder.png", subResolved) == "folder.png",
            "routed, a bare name whose anchored path is a folder stays bare (#400)");
        require(!opens.empty(), "routed, the stack opens the local layers");
        const auto writable = resolver.OpenAssetForWrite(subResolved, ArResolver::WriteMode::Replace);
        require(writable && std::dynamic_pointer_cast<ArFilesystemWritableAsset>(writable) == nullptr,
            "routed, a local write goes through the stack");
    }
    else
    {
        require(bare == "near-root.png", "kept local, a bare name missing next to its layer stays bare: " + bare);
        require(sameFile(tex, a / "near-root.png"),
            "kept local, the bare name in B/sub.usda resolves next to the root layer in A/: " + tex);
        for (const std::string& event : opens)
        {
            require(false, "kept local, the stack opens no local layer: " + event);
        }
        const std::string subUrl = ovsr::test_support::fileUrl(b / "sub.usda");
        require(resolver.Resolve(subUrl) == subResolved, "kept local, a file: URL resolves to its native path");
        require(std::dynamic_pointer_cast<ArFilesystemAsset>(resolver.OpenAsset(subResolved)) != nullptr,
            "kept local, a local layer opens as an ArFilesystemAsset");
        const auto writable = resolver.OpenAssetForWrite(subResolved, ArResolver::WriteMode::Replace);
        require(std::dynamic_pointer_cast<ArFilesystemWritableAsset>(writable) != nullptr,
            "kept local, a local write goes through ArFilesystemWritableAsset");
        if (writable)
        {
            const std::string original = readFile(b / "sub.usda");
            writable->Write(original.data(), original.size(), 0);
            writable->Close();
        }
        const SdfLayerHandle subLayer = SdfLayer::Find(sub);
        if (subLayer)
        {
            subLayer->SetComment("saved locally");
            require(subLayer->Save() && readFile(b / "sub.usda").find("saved locally") != std::string::npos,
                "kept local, the sublayer saves in place");
        }
        require(log->take().empty(), "kept local, the stack writes no local layer");
    }

    ovsr::setDefaultResolverStorage(nullptr);
    std::error_code error;
    std::filesystem::remove_all(scratchRoot, error);
    if (g_failures != 0)
    {
        std::cerr << g_failures << " primary_keep_local_ovstorage " << scenario << " failure(s)\n";
        return EXIT_FAILURE;
    }
    std::cout << "primary_keep_local_ovstorage " << scenario << " passed\n";
    return EXIT_SUCCESS;
}
