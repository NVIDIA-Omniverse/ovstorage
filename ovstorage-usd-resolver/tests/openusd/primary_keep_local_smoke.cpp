// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// The chained primary type's local-form routing (`setPrimaryLocalFormRouting`,
// openusd_host.hpp, #392), with a Kit-shaped storage: a route claims every
// `file:///` URL, as Kit's default StackConfig's `file` layer with a
// `file:///` connection does, and the storage is the process default for
// unbound calls. One scenario per process, because OpenUSD constructs its
// primary resolver, and with it fixes the choice, once per process.
//
// The fixture is omni.runtime.core's: a root layer `A/root.usda` with the
// sublayer `../B/sub.usda`, which authors `@near-root.png@`. The file exists
// only next to the root layer, so it is found through the search path that
// `ArDefaultResolver`'s default context for the root layer holds (`A/`).
//
// `default`: without a routing call, local layers compose and save through
//   Ar's filesystem assets. Local lookups use the layer, host and environment
//   search paths without querying storage. A routed remote stage composes
//   its relative sublayer, and the primary serves a default-profile URL
//   through its storage route.
// `kept-local`: Kit explicitly selects KeepLocal and gets the same behavior.
// `routed`: a host selects KeepLocal then Route before construction. The
//   file route serves local layers and writes, and probes anchored bare names.
// All scenarios check that a late call reports the choice fixed for the process.

#include "../support/platform.hpp"

#include "ovstorage_usd_resolver/configuration.hpp"
#include "ovstorage_usd_resolver/openusd_context.hpp"
#include "ovstorage_usd_resolver/openusd_host.hpp"
#include "ovstorage_usd_resolver/storage.hpp"
#include "support/fake_storage_bridge.hpp"

#include <pxr/pxr.h>
#include <pxr/base/arch/env.h>
#include <pxr/base/plug/registry.h>
#include <pxr/base/tf/pathUtils.h>
#include <pxr/base/tf/type.h>
#include <pxr/usd/ar/asset.h>
#include <pxr/usd/ar/assetInfo.h>
#include <pxr/usd/ar/defaultResolverContext.h>
#include <pxr/usd/ar/filesystemAsset.h>
#include <pxr/usd/ar/filesystemWritableAsset.h>
#include <pxr/usd/ar/resolvedPath.h>
#include <pxr/usd/ar/resolver.h>
#include <pxr/usd/ar/resolverContext.h>
#include <pxr/usd/ar/resolverContextBinder.h>
#include <pxr/usd/ar/writableAsset.h>
#include <pxr/usd/sdf/assetPath.h>
#include <pxr/usd/sdf/layer.h>
#include <pxr/usd/sdf/path.h>
#include <pxr/usd/usd/attribute.h>
#include <pxr/usd/usd/prim.h>
#include <pxr/usd/usd/stage.h>

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#if !defined(_WIN32)
#include <unistd.h>
#endif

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

std::string u8(const std::filesystem::path& path)
{
    return ovsr::test_support::pathToUtf8(path);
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

// Every route query and every other bridge call, and the roots the bridge
// routes: Kit's `file:///` connection claims every local `file:` URL.
struct BridgeLog
{
    std::mutex mutex;
    std::vector<std::string> roots;
    std::vector<std::string> routeQueries;
    std::vector<std::string> otherCalls;

    bool contains(std::vector<std::string> BridgeLog::*member, const std::string& entry)
    {
        std::lock_guard<std::mutex> lock(mutex);
        const auto& entries = this->*member;
        return std::find(entries.begin(), entries.end(), entry) != entries.end();
    }

    std::vector<std::string> take(std::vector<std::string> BridgeLog::*member)
    {
        std::lock_guard<std::mutex> lock(mutex);
        return std::exchange(this->*member, {});
    }
};

class RecordingBridge final : public ovsr::StorageBridge
{
public:
    RecordingBridge(std::shared_ptr<ovsr::test_support::ObjectMap> objects, std::shared_ptr<BridgeLog> log)
        : m_inner(std::move(objects)),
          m_log(std::move(log))
    {
        m_inner.setCanWrite(true);
    }

    ovsr::StorageCapabilities capabilities() const override { return m_inner.capabilities(); }
    bool routesIdentifier(std::string_view identifier) const override
    {
        std::lock_guard<std::mutex> lock(m_log->mutex);
        m_log->routeQueries.emplace_back(identifier);
        return std::any_of(m_log->roots.begin(), m_log->roots.end(),
            [identifier](const std::string& root) { return identifier.substr(0, root.size()) == root; });
    }
    bool canWriteRoute(std::string_view identifier) const override
    {
        note("canWriteRoute", identifier);
        return m_inner.canWriteRoute(identifier);
    }
    ovsr::StorageWriteAccessResult checkWriteAccess(std::string_view identifier) override
    {
        note("checkWriteAccess", identifier);
        return m_inner.checkWriteAccess(identifier);
    }
    ovsr::StorageStatResult stat(std::string_view identifier) override
    {
        note("stat", identifier);
        return m_inner.stat(identifier);
    }
    ovsr::StorageReadResult read(const ovsr::StorageReadRequest& request) override
    {
        note("read", request.identifier);
        return m_inner.read(request);
    }
    ovsr::StorageMaterializeResult materialize(std::string_view identifier) override
    {
        note("materialize", identifier);
        return m_inner.materialize(identifier);
    }
    ovsr::StorageWriteResult write(const ovsr::StorageWriteRequest& request) override
    {
        note("write", request.identifier);
        return m_inner.write(request);
    }

private:
    void note(const char* call, std::string_view identifier) const
    {
        std::lock_guard<std::mutex> lock(m_log->mutex);
        m_log->otherCalls.push_back(std::string(call) + " " + std::string(identifier));
    }

    ovsr::test_support::FakeStorageBridge m_inner;
    std::shared_ptr<BridgeLog> m_log;
};

const std::string kRootLayer = "#usda 1.0\n(\n    subLayers = [@../B/sub.usda@]\n)\n\ndef \"Root\"\n{\n}\n";
const std::string kSubLayer = "#usda 1.0\n\ndef \"Sub\"\n{\n    asset tex = @near-root.png@\n"
                              "    asset mdl = @OmniPBR.mdl@\n    asset udim = @tiles.<UDIM>.png@\n"
                              "    asset udimUp = @../textures/up.<UDIM>.png@\n}\n";
const std::string kRemoteRoot = "omniverse://host-392/scene/root.usda";
const std::string kRemoteSub = "omniverse://host-392/scene/sub.usda";
const std::string kAlongsideLayer = "#usda 1.0\n\ndef \"Alongside\"\n{\n}\n";

// omni.runtime.core's layout, under `scratch`. The storage holds the same
// layers under their `file:` URLs, so a routed read composes too.
struct Fixture
{
    std::filesystem::path a;
    std::filesystem::path b;
    std::string root;
    std::string sub;
    std::string alongsideUrl;
    std::shared_ptr<ovsr::test_support::ObjectMap> objects = std::make_shared<ovsr::test_support::ObjectMap>();
    std::shared_ptr<BridgeLog> log = std::make_shared<BridgeLog>();
    std::shared_ptr<ovsr::ResolverStorage> storage;
};

Fixture makeFixture(const std::filesystem::path& scratch)
{
    Fixture fixture;
    fixture.a = scratch / "A";
    fixture.b = scratch / "B";
    std::filesystem::create_directories(fixture.a);
    std::filesystem::create_directories(fixture.b);
    writeFile(fixture.a / "root.usda", kRootLayer);
    writeFile(fixture.b / "sub.usda", kSubLayer);
    writeFile(fixture.a / "near-root.png", "png");
    writeFile(fixture.a / "OmniPBR.mdl", "mdl 1.0;\n");
    writeFile(fixture.b / "tiles.1001.png", "png");
    std::filesystem::create_directories(scratch / "envDir");
    writeFile(scratch / "envDir" / "env-only.usda", "#usda 1.0\n");
    std::filesystem::create_directories(scratch / "mdl" / "nvidia");
    writeFile(scratch / "mdl" / "nvidia" / "core_definitions.mdl", "mdl 1.0;\n");
    // A tile set past row 10 (Kit's omni.kit.property.material test textures).
    std::filesystem::create_directories(fixture.b.parent_path() / "textures");
    writeFile(fixture.b.parent_path() / "textures" / "up.2002.png", "png");
    fixture.root = u8(fixture.a / "root.usda");
    fixture.sub = u8(fixture.b / "sub.usda");
    (*fixture.objects)[ovsr::test_support::fileUrl(fixture.a / "root.usda")] = ovsr::test_support::bytes(kRootLayer);
    (*fixture.objects)[ovsr::test_support::fileUrl(fixture.b / "sub.usda")] = ovsr::test_support::bytes(kSubLayer);
    (*fixture.objects)[kRemoteRoot] = ovsr::test_support::bytes(
        "#usda 1.0\n(\n    subLayers = [@./sub.usda@]\n)\n\ndef \"RemoteRoot\"\n{\n}\n");
    (*fixture.objects)[kRemoteSub] = ovsr::test_support::bytes("#usda 1.0\n\ndef \"RemoteSub\"\n{\n}\n");
    auto options = ovsr::defaultResolverOptions();
    const std::string alongsideRoot = options.remoteUriSchemes.front() + "://alongside.invalid/";
    fixture.alongsideUrl = alongsideRoot + "remote.usda";
    (*fixture.objects)[fixture.alongsideUrl] = ovsr::test_support::bytes(kAlongsideLayer);
    {
        std::lock_guard<std::mutex> lock(fixture.log->mutex);
        fixture.log->roots.push_back("file:///");
        fixture.log->roots.push_back("omniverse://host-392/");
        fixture.log->roots.push_back(alongsideRoot);
    }

    options.storageBridgeFactory = [objects = fixture.objects, log = fixture.log]() {
        return std::make_unique<RecordingBridge>(objects, log);
    };
    auto created = ovsr::createResolverStorage(std::move(options));
    require(created.ok() && created.storage, "the Kit-shaped storage is created: " + created.status.message);
    fixture.storage = created.storage;
    // Kit lends its stack as the process default for unbound reads and
    // writes, so a plain UsdStage::Open gets it in its default context.
    ovsr::setDefaultResolverStorage(fixture.storage);
    return fixture;
}

ArResolver& primaryResolver()
{
    ArResolver& resolver = ArGetResolver();
    require(TfType::Find(ArGetUnderlyingResolver()) == TfType::FindByName(ovsr::kPrimaryResolverTypeName),
        "the chained type is OpenUSD's primary resolver");
    return resolver;
}

// The resolved path of `/Sub`'s asset attribute `name` in a stage.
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

int routedScenario(const std::filesystem::path& scratch)
{
    require(ovsr::setPrimaryLocalFormRouting(ovsr::LocalFormRouting::KeepLocal).ok() &&
            ovsr::setPrimaryLocalFormRouting(ovsr::LocalFormRouting::Route).ok(),
        "before the first resolve every call replaces the previous one");
    Fixture fixture = makeFixture(scratch);
    if (!fixture.storage)
    {
        return EXIT_FAILURE;
    }
    ArResolver& resolver = primaryResolver();

    const ArResolvedPath subResolved = resolver.Resolve(fixture.sub);
    require(sameFile(subResolved.GetPathString(), fixture.b / "sub.usda"), "the sublayer resolves to its native path");
    const auto queries = fixture.log->take(&BridgeLog::routeQueries);
    require(std::find(queries.begin(), queries.end(), ovsr::test_support::fileUrl(fixture.b / "sub.usda")) !=
            queries.end(),
        "the route is asked about the sublayer as its file: URL");

    // A bare name missing next to the sublayer stays bare, after the route
    // is asked about it (an alias may serve it there), so the search path is
    // consulted as it is kept local (#417). Joined, it never reached the
    // search path: Kit's TestStageDirtyListener failure.
    fixture.log->take(&BridgeLog::otherCalls);
    const std::string nearRoot = resolver.CreateIdentifier("near-root.png", subResolved);
    const auto probes = fixture.log->take(&BridgeLog::otherCalls);
    require(nearRoot == "near-root.png",
        "under a routed local anchor a bare name missing next to the anchor stays bare: " + nearRoot);
    require(std::count_if(probes.begin(), probes.end(),
                [](const std::string& call) {
                    return call.rfind("stat file:", 0) == 0 && call.find("/B/near-root.png") != std::string::npos;
                }) == 1,
        "the route is asked once about the bare name next to the anchor, as its file: URL");
    writeFile(fixture.b / "here.png", "png");
    require(resolver.CreateIdentifier("here.png", subResolved) == TfNormPath(u8(fixture.b / "here.png")),
        "under a routed local anchor a bare name present next to the anchor is joined");
    const UsdStageRefPtr stage = UsdStage::Open(fixture.root);
    require(stage && stage->GetPrimAtPath(SdfPath("/Sub")), "the routed stage composes its sublayer");
    const std::string tex = resolvedAttribute(stage, "tex");
    require(sameFile(tex, fixture.a / "near-root.png"),
        "routed, the bare name in B/sub.usda resolves next to the root layer in A/: '" + tex + "'");
    const auto calls = fixture.log->take(&BridgeLog::otherCalls);
    require(std::any_of(calls.begin(), calls.end(),
                [](const std::string& call) { return call.find("file:///") != std::string::npos; }),
        "routed, the storage serves the local layers");

    // A save goes through the storage's writable asset (staged, buffered and
    // written again), not ArFilesystemWritableAsset.
    {
        const ArResolverContextBinder binder(ovsr::makeContext(fixture.storage));
        const auto writable = resolver.OpenAssetForWrite(subResolved, ArResolver::WriteMode::Replace);
        require(writable && std::dynamic_pointer_cast<ArFilesystemWritableAsset>(writable) == nullptr,
            "routed, a local write goes through the storage, not ArFilesystemWritableAsset");
    }
    const ovsr::StorageStatus late = ovsr::setPrimaryLocalFormRouting(ovsr::LocalFormRouting::KeepLocal);
    require(late.code == ovsr::StorageErrorCode::Unavailable && late.message.find("stay routed") != std::string::npos,
        "a late KeepLocal choice reports that local forms stay routed: " + late.message);
    return EXIT_SUCCESS;
}

int keptLocalScenario(const std::filesystem::path& scratch, bool explicitKeepLocal)
{
    if (explicitKeepLocal)
    {
        require(ovsr::setPrimaryLocalFormRouting(ovsr::LocalFormRouting::KeepLocal).ok(),
            "the host keeps local forms local before the first resolve");
    }
    Fixture fixture = makeFixture(scratch);
    if (!fixture.storage)
    {
        return EXIT_FAILURE;
    }
    ArResolver& resolver = primaryResolver();
    const auto noBridgeCalls = [&fixture](const std::string& what) {
        const auto queries = fixture.log->take(&BridgeLog::routeQueries);
        for (const std::string& query : queries)
        {
            require(query.rfind("file:", 0) != 0, what + ": no route is asked about a local form: " + query);
        }
        for (const std::string& call : fixture.log->take(&BridgeLog::otherCalls))
        {
            require(call.find("file:") == std::string::npos, what + ": the storage sees no local form: " + call);
        }
    };

    // The Kit symptom: a stage opened with its default context, which holds
    // the storage and ArDefaultResolver's search path for the root layer.
    const UsdStageRefPtr stage = UsdStage::Open(fixture.root);
    require(stage && stage->GetPrimAtPath(SdfPath("/Root")) && stage->GetPrimAtPath(SdfPath("/Sub")),
        "the stage composes its sublayer");
    const std::string tex = resolvedAttribute(stage, "tex");
    require(sameFile(tex, fixture.a / "near-root.png"),
        "a bare name in B/sub.usda resolves next to the root layer in A/: '" + tex + "'");
    const std::string mdl = resolvedAttribute(stage, "mdl");
    require(sameFile(mdl, fixture.a / "OmniPBR.mdl"),
        "an MDL name missing next to its layer resolves through the search path: '" + mdl + "'");
    // A UDIM pattern whose tile is next to its layer resolves there, still
    // the pattern (Kit's TestDocumentView, OmniUsdResolver's behaviour).
    const std::string udim = resolvedAttribute(stage, "udim");
    require(udim.find("<UDIM>") != std::string::npos && sameFile(TfGetPathName(udim), fixture.b),
        "a bare UDIM pattern with a tile next to its layer resolves there: '" + udim + "'");
    const std::string udimUp = resolvedAttribute(stage, "udimUp");
    require(udimUp.find("<UDIM>") != std::string::npos &&
            sameFile(TfGetPathName(udimUp), fixture.b.parent_path() / "textures"),
        "a ../ UDIM pattern whose only tile is past 1100 resolves as the pattern: '" + udimUp + "'");
    noBridgeCalls("stage open");

    const ArResolvedPath subResolved = resolver.Resolve(fixture.sub);
    require(sameFile(subResolved.GetPathString(), fixture.b / "sub.usda") &&
            subResolved.GetPathString().rfind("file:", 0) != 0,
        "the sublayer resolves to its native path");
    require(resolver.CreateIdentifier("near-root.png", subResolved) == "near-root.png",
        "a bare name missing next to a native local anchor stays bare (look-here-first)");
    require(resolver.CreateIdentifier("OmniPBR.mdl", subResolved) == "OmniPBR.mdl",
        "an MDL name missing next to a native local anchor stays bare");
    writeFile(fixture.b / "here.png", "png");
    require(resolver.CreateIdentifier("here.png", subResolved) == TfNormPath(u8(fixture.b / "here.png")),
        "a bare name present next to a native local anchor is joined");
    // A UDIM pattern is anchored only when a tile is next to the layer
    // (#402), under a native anchor and a `file:` anchor (lookHereFirst).
    require(resolver.CreateIdentifier("none.<UDIM>.png", subResolved) == "none.<UDIM>.png",
        "a bare UDIM pattern with no tile next to its native local anchor stays bare: " +
            resolver.CreateIdentifier("none.<UDIM>.png", subResolved));
    {
        const ArResolvedPath fileAnchor(ovsr::test_support::fileUrl(fixture.b / "sub.usda"));
        const std::string tiled = resolver.CreateIdentifier("tiles.<UDIM>.png", fileAnchor);
        require(tiled != "tiles.<UDIM>.png" && resolver.Resolve(tiled).GetPathString().find("<UDIM>") != std::string::npos &&
                sameFile(TfGetPathName(resolver.Resolve(tiled).GetPathString()), fixture.b),
            "a bare UDIM pattern with a tile next to its file: anchor is joined there: " + tiled + " -> " +
                resolver.Resolve(tiled).GetPathString());
        require(resolver.CreateIdentifier("none.<UDIM>.png", fileAnchor) == "none.<UDIM>.png",
            "a bare UDIM pattern with no tile next to its file: anchor stays bare: " +
                resolver.CreateIdentifier("none.<UDIM>.png", fileAnchor));
    }
    require(resolver.CreateIdentifierForNewAsset("near-root.png", subResolved) ==
            TfNormPath(u8(fixture.b / "near-root.png")),
        "a new asset under a native local anchor is joined");
    {
        const ArResolverContextBinder binder(ArResolverContext(std::vector<ArResolverContext>{
            ovsr::makeContext(fixture.storage),
            ArResolverContext(ArDefaultResolverContext(std::vector<std::string>{ u8(fixture.a) })) }));
        const ArResolvedPath bare = resolver.Resolve("near-root.png");
        require(sameFile(bare.GetPathString(), fixture.a / "near-root.png"),
            "the bare name resolves through the bound ArDefaultResolverContext: " + bare.GetPathString());
    }
    noBridgeCalls("identifiers");

    // `file:` URLs: the identifier keeps the URL, which resolves to its
    // native path; under a `file:` anchor, look-here-first in the URL form.
    const std::string subUrl = ovsr::test_support::fileUrl(fixture.b / "sub.usda");
    require(resolver.CreateIdentifier(subUrl) == subUrl, "a file: URL keeps its form");
    const ArResolvedPath urlResolved = resolver.Resolve(subUrl);
    require(urlResolved == subResolved, "a file: URL resolves to its native path: " + urlResolved.GetPathString());
    const ArResolvedPath urlAnchor(subUrl);
    require(resolver.CreateIdentifier("near-root.png", urlAnchor) == "near-root.png",
        "a bare name missing next to a file: anchor stays bare");
    require(resolver.CreateIdentifier("here.png", urlAnchor) == ovsr::test_support::fileUrl(fixture.b / "here.png"),
        "a bare name present next to a file: anchor is joined in the URL form");
    require(std::dynamic_pointer_cast<ArFilesystemAsset>(resolver.OpenAsset(urlResolved)) != nullptr,
        "a file: URL's native result opens as an ArFilesystemAsset");
    require(resolver.GetModificationTimestamp(subUrl, urlResolved).IsValid(),
        "a file: URL with its native resolved path has the file's timestamp");
    noBridgeCalls("file: URLs");

    // Local I/O: memory-mappable reads, local timestamps, ArDefaultResolver's
    // empty asset info, a permission write check, an atomic in-place save.
    {
        const ArResolverContextBinder binder(ovsr::makeContext(fixture.storage));
        require(std::dynamic_pointer_cast<ArFilesystemAsset>(resolver.OpenAsset(subResolved)) != nullptr,
            "a local layer opens as an ArFilesystemAsset");
        require(resolver.GetModificationTimestamp(fixture.sub, subResolved).IsValid(),
            "a local layer has its file's timestamp");
        require(resolver.GetAssetInfo(fixture.sub, subResolved).version.empty(),
            "a local layer has ArDefaultResolver's empty asset info");
        std::string whyNot;
        require(resolver.CanWriteAssetToPath(subResolved, &whyNot), "a writable local layer can be written: " + whyNot);
        const auto writable = resolver.OpenAssetForWrite(subResolved, ArResolver::WriteMode::Replace);
        require(std::dynamic_pointer_cast<ArFilesystemWritableAsset>(writable) != nullptr,
            "a local write goes through ArFilesystemWritableAsset");
        if (writable)
        {
            // The original bytes, so the file is unchanged until the save
            // below.
            writable->Write(kSubLayer.data(), kSubLayer.size(), 0);
            require(writable->Close(), "the unchanged write closes");
        }
        // Refused for a superuser too (the file's permissions decide).
        {
            const auto readOnly = fixture.a / "read-only.usda";
            writeFile(readOnly, "#usda 1.0\n");
            namespace fs = std::filesystem;
            fs::permissions(readOnly, fs::perms::owner_read | fs::perms::group_read | fs::perms::others_read);
            whyNot.clear();
            const bool allowed = resolver.CanWriteAssetToPath(resolver.Resolve(u8(readOnly)), &whyNot);
            require(!allowed && !whyNot.empty(), "a read-only local file is refused by its permissions: " + whyNot);
            fs::permissions(readOnly, fs::perms::owner_write, fs::perm_options::add);
        }
    }
    const SdfLayerHandle subLayer = SdfLayer::Find(fixture.sub);
    require(subLayer, "the sublayer is open under its native path");
    if (subLayer)
    {
        subLayer->SetComment("saved locally");
        require(subLayer->Save(), "the sublayer saves");
        const std::string saved = readFile(fixture.b / "sub.usda");
        require(saved.find("saved locally") != std::string::npos && saved.find("@near-root.png@") != std::string::npos,
            "the save reached the file on disk and kept the bare name:\n" + saved);
    }
    noBridgeCalls("local I/O");

    // A UNC form is still a local form, so it follows the network-share
    // setting, never a route; on POSIX it is always refused.
#if !defined(_WIN32)
    require(!resolver.Resolve("//server/share/x.usda"), "a UNC form is still refused on POSIX");
    noBridgeCalls("UNC");
#endif

    require(ovsr::setDefaultSearchPath({ u8(scratch / "mdl") }).ok(), "the host installs its MDL search root");
    require(sameFile(resolver.Resolve("env-only.usda").GetPathString(), scratch / "envDir" / "env-only.usda"),
        "the environment search root still resolves its layer");
    require(sameFile(resolver.Resolve("nvidia/core_definitions.mdl").GetPathString(),
                scratch / "mdl" / "nvidia" / "core_definitions.mdl"),
        "the host search root resolves the nested MDL name");
    noBridgeCalls("search roots");

    const UsdStageRefPtr remoteStage = UsdStage::Open(kRemoteRoot);
    require(remoteStage && remoteStage->GetPrimAtPath(SdfPath("/RemoteRoot")) &&
            remoteStage->GetPrimAtPath(SdfPath("/RemoteSub")),
        "the routed remote stage composes its relative sublayer");
    require(fixture.log->contains(&BridgeLog::routeQueries, kRemoteSub), "the route is asked about the remote sublayer");
    require(fixture.log->contains(&BridgeLog::otherCalls, "materialize " + kRemoteSub),
        "the storage supplies the remote sublayer");
    require(resolver.CreateIdentifier("sub.usda", ArResolvedPath(kRemoteRoot)) == kRemoteSub,
        "a bare name under a remote anchor joins to the sublayer URL");
    noBridgeCalls("remote stage");

    {
        const ArResolverContextBinder binder(ovsr::makeContext(fixture.storage));
        const ArResolvedPath resolved = resolver.Resolve(fixture.alongsideUrl);
        require(resolved == ArResolvedPath(fixture.alongsideUrl), "the routed URL resolves unchanged");
        require(fixture.log->contains(&BridgeLog::routeQueries, fixture.alongsideUrl),
            "the primary checks the route for the default-profile URL");
        const auto asset = resolver.OpenAsset(resolved);
        require(asset && ovsr::test_support::readAssetText(asset, fixture.alongsideUrl, require) == kAlongsideLayer,
            "the routed URL opens with the object's bytes");
        require(fixture.log->contains(&BridgeLog::otherCalls, "materialize " + fixture.alongsideUrl),
            "the storage supplies the routed URL");
    }
    noBridgeCalls("default-profile URL");

    // Fixed for the process.
    const ovsr::StorageStatus late = ovsr::setPrimaryLocalFormRouting(ovsr::LocalFormRouting::Route);
    require(late.code == ovsr::StorageErrorCode::Unavailable && late.message.find("stay local") != std::string::npos,
        "a late choice is refused and names the choice in force: " + late.message);
    require(resolver.CreateIdentifier("near-root.png", subResolved) == "near-root.png",
        "a late choice changes nothing");
    noBridgeCalls("late choice");
    require(ovsr::setDefaultSearchPath({}).ok(), "the host clears its search path");
    return EXIT_SUCCESS;
}

} // namespace

int main(int argc, char** argv)
{
    if (argc != 3)
    {
        std::cerr << "usage: " << argv[0] << " <resolver-plugin-resource-dir> default|routed|kept-local\n";
        return EXIT_FAILURE;
    }
    const std::string scenario = argv[2];
    const auto scratchRoot = std::filesystem::temp_directory_path() /
        ("ovstorage-usd-resolver-primary-keep-local-" + scenario + "-" +
            std::to_string(ovsr::test_support::processId()));
    std::filesystem::remove_all(scratchRoot);
    std::filesystem::create_directories(scratchRoot);
    // Canonical, so native paths compare equal to resolved ones.
    const auto scratch = std::filesystem::canonical(scratchRoot);
    require(ArchSetEnv("PXR_AR_DEFAULT_SEARCH_PATH", u8(scratch / "envDir"), true), "set the environment search root");

    int result = EXIT_FAILURE;
    PlugRegistry::GetInstance().RegisterPlugins(argv[1]);
    ArSetPreferredResolver(ovsr::kPrimaryResolverTypeName);
    if (scenario == "default" || scenario == "kept-local")
    {
        result = keptLocalScenario(scratch, /*explicitKeepLocal=*/scenario == "kept-local");
    }
    else if (scenario == "routed")
    {
        result = routedScenario(scratch);
    }
    else
    {
        std::cerr << "unknown scenario " << scenario << '\n';
    }

    ovsr::setDefaultResolverStorage(nullptr);
    std::error_code error;
    std::filesystem::remove_all(scratchRoot, error);
    if (result != EXIT_SUCCESS || g_failures != 0)
    {
        std::cerr << g_failures << " primary_keep_local " << scenario << " failure(s)\n";
        return EXIT_FAILURE;
    }
    std::cout << "primary_keep_local " << scenario << " passed\n";
    return EXIT_SUCCESS;
}
