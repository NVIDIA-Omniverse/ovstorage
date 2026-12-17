// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include <pxr/pxr.h>
#include <pxr/base/plug/registry.h>
#include <pxr/base/tf/diagnosticMgr.h>
#include <pxr/base/tf/errorMark.h>
#include <pxr/base/tf/token.h>
#include <pxr/base/tf/type.h>
#include <pxr/usd/ar/asset.h>
#include <pxr/usd/ar/defaultResolver.h>
#include <pxr/usd/ar/resolver.h>
#include <pxr/usd/ar/resolverContextBinder.h>
#include <pxr/usd/sdf/assetPath.h>
#include <pxr/usd/sdf/path.h>
#include <pxr/usd/usd/attribute.h>
#include <pxr/usd/usd/prim.h>
#include <pxr/usd/usd/stage.h>

#include "ovstorage_usd_resolver/openusd_host.hpp"
#include "ovstorage_usd_resolver/storage.hpp"
#include "support/fake_storage_bridge.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>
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

bool contains(const std::vector<std::string>& values, const std::string& value)
{
    return std::find(values.begin(), values.end(), value) != values.end();
}

std::string readAssetText(const std::shared_ptr<PXR_NS::ArAsset>& asset, const std::string& description)
{
    return ovstorage::usd_resolver::test_support::readAssetText(asset, description, require);
}

using ovstorage::usd_resolver::test_support::bytes;
using ovstorage::usd_resolver::test_support::makeStorage;
using ovstorage::usd_resolver::test_support::ObjectMap;

ovstorage::usd_resolver::ResolverStorageCreateResult makeNarrowedStorage(
    const std::shared_ptr<ObjectMap>& objects,
    std::vector<std::string> schemes,
    ovstorage::usd_resolver::test_support::FakeStorageBridge** capturedBridge)
{
    namespace ovsr = ovstorage::usd_resolver;
    auto options = ovsr::defaultResolverOptions();
    options.remoteUriSchemes = std::move(schemes);
    options.storageBridgeFactory = [objects, capturedBridge]() {
        auto bridge = std::make_unique<ovsr::test_support::FakeStorageBridge>(objects);
        bridge->setCanWrite(true);
        *capturedBridge = bridge.get();
        return bridge;
    };
    return ovsr::createResolverStorage(std::move(options));
}

ovstorage::usd_resolver::ResolverStorageCreateResult makeExistenceStorage(
    const std::shared_ptr<ObjectMap>& objects,
    ovstorage::usd_resolver::test_support::FakeStorageBridge** capturedBridge = nullptr,
    ovstorage::usd_resolver::ResolverTraceSink traceSink = {})
{
    namespace ovsr = ovstorage::usd_resolver;
    auto options = ovsr::defaultResolverOptions();
    options.resolveVerifiesExistence = true;
    options.traceSink = std::move(traceSink);
    options.storageBridgeFactory = [objects, capturedBridge]() {
        auto bridge = std::make_unique<ovsr::test_support::FakeStorageBridge>(objects);
        bridge->setCanWrite(true);
        if (capturedBridge != nullptr)
        {
            *capturedBridge = bridge.get();
        }
        return bridge;
    };
    return ovsr::createResolverStorage(std::move(options));
}

class FetchFailureBridge final : public ovstorage::usd_resolver::StorageBridge
{
public:
    ovstorage::usd_resolver::StorageStatus status;
    std::string lastIdentifier;

    ovstorage::usd_resolver::StorageCapabilities capabilities() const override
    {
        ovstorage::usd_resolver::StorageCapabilities caps;
        caps.canRead = true;
        return caps;
    }
    ovstorage::usd_resolver::StorageStatResult stat(std::string_view) override
    {
        return { status, std::nullopt };
    }
    ovstorage::usd_resolver::StorageReadResult read(
        const ovstorage::usd_resolver::StorageReadRequest&) override
    {
        return { status, {}, std::nullopt };
    }
    ovstorage::usd_resolver::StorageWriteResult write(
        const ovstorage::usd_resolver::StorageWriteRequest&) override
    {
        return { status, std::nullopt };
    }
    ovstorage::usd_resolver::StorageMaterializeResult materialize(std::string_view identifier) override
    {
        lastIdentifier = std::string(identifier);
        return { status, {}, nullptr, std::nullopt };
    }
};

class FetchDiagnosticDelegate final : public TfDiagnosticMgr::Delegate
{
public:
    FetchDiagnosticDelegate() { TfDiagnosticMgr::GetInstance().AddDelegate(this); }
    ~FetchDiagnosticDelegate() override { TfDiagnosticMgr::GetInstance().RemoveDelegate(this); }

    void IssueWarning(const TfWarning& warning) override
    {
        warnings.push_back(warning.GetCommentary());
        warningThread = std::this_thread::get_id();
    }
    void IssueError(const TfError&) override { ++unexpectedDiagnostics; }
    void IssueStatus(const TfStatus&) override { ++unexpectedDiagnostics; }
    void IssueFatalError(const TfCallContext&, const std::string&) override { std::abort(); }

    // Calls in this test are sequential, including the joined worker call.
    std::vector<std::string> warnings;
    std::thread::id warningThread;
    int unexpectedDiagnostics = 0;
};

void testFetchFailureDiagnostics(ArResolver& resolver, const std::string& scheme)
{
    using namespace ovstorage::usd_resolver;
    const std::string providerIdentifier =
        scheme + "://alice:password@example.com/a%20b.usd?token=secret#private";
    const std::string identifier = providerIdentifier + ":SDF_FORMAT_ARGS:target=hidden";
    const std::string redactedProvider = scheme + "://example.com/a%20b.usd?<redacted>#<redacted>";
    const std::string redactedIdentifier = redactedProvider + ":SDF_FORMAT_ARGS:<redacted>";
    const std::string message =
        "100% failed %s %n at https://bob:credential@example.com/a.usd?sig=secret#private";
    const std::string redactedMessage =
        "100% failed %s %n at https://example.com/a.usd?<redacted>#<redacted>";
    FetchDiagnosticDelegate diagnostics;

    // An unbound fetch reports the missing storage and its remedy on the caller's error mark.
    {
        TfErrorMark mark;
        require(!resolver.OpenAsset(ArResolvedPath(identifier)), "unbound fetch fails closed");
        std::size_t errors = 0;
        for (const auto& error : mark)
        {
            ++errors;
            require(error.GetDiagnosticCode() == TfEnum(TF_DIAGNOSTIC_RUNTIME_ERROR_TYPE),
                "unbound fetch posts a TF runtime error");
            const auto& text = error.GetCommentary();
            require(text.find("no ovstorage storage reaches this thread") != std::string::npos,
                "unbound fetch explains the missing storage");
            require(text.find("set_default_storage(storage)") != std::string::npos,
                "unbound fetch names the canonical default registration");
            require(text.find(redactedIdentifier) != std::string::npos, "unbound fetch names the redacted identifier");
            for (const auto* secret : { "password", "secret", "private", "hidden" })
            {
                require(text.find(secret) == std::string::npos, "unbound fetch omits sensitive identifier fields");
            }
        }
        require(errors == 1, "unbound fetch posts exactly one error");
        require(diagnostics.warnings.empty(), "unbound fetch posts no warning");
        mark.Clear();
    }

    for (bool withTrace : { false, true })
    {
        std::mutex traceMutex;
        std::vector<ResolverTraceEvent> trace;
        FetchFailureBridge* bridge = nullptr;
        auto options = defaultResolverOptions();
        options.storageBridgeFactory = [&bridge]() {
            auto result = std::make_unique<FetchFailureBridge>();
            bridge = result.get();
            return result;
        };
        if (withTrace)
        {
            options.traceSink = [&](const ResolverTraceEvent& event) {
                std::lock_guard<std::mutex> lock(traceMutex);
                trace.push_back(event);
            };
        }
        auto storage = createResolverStorage(std::move(options));
        require(storage.ok() && bridge, "fetch failure storage is created");
        if (!storage.ok() || !bridge)
        {
            continue;
        }
        const auto context = makeOpenUsdResolverContext(storage.storage, "fetch-diagnostics");
        auto checkFailure = [&](StorageErrorCode code, bool emptyMessage) {
            bridge->status = { code, emptyMessage ? std::string() : message };
            const bool invalidLease = code == StorageErrorCode::Success;
            const auto expectedCode = invalidLease ? StorageErrorCode::BackendError : code;
            const std::string expectedMessage = invalidLease
                ? "bridge returned success without a materialization lease"
                : (emptyMessage ? std::string() : redactedMessage);
            const std::string expected = "ovstorage-usd-resolver: could not open '" +
                redactedIdentifier + "': " + std::string(toString(expectedCode)) +
                (expectedMessage.empty() ? std::string() : ": " + expectedMessage);
            diagnostics.warnings.clear();
            trace.clear();
            ArResolverContextBinder binder(context);
            TfErrorMark mark;
            require(!resolver.OpenAsset(ArResolvedPath(identifier)), "failed fetch returns no asset");
            require(bridge->lastIdentifier == providerIdentifier,
                "bridge receives exact credentials and no SDF arguments");
            std::size_t errors = 0;
            for (const auto& error : mark)
            {
                ++errors;
                require(error.GetDiagnosticCode() == TfEnum(TF_DIAGNOSTIC_RUNTIME_ERROR_TYPE),
                    "fetch failure is a TF runtime error");
                require(error.GetCommentary() == expected, "error text is exact and redacted");
            }
            const bool missing = expectedCode == StorageErrorCode::NotFound;
            require(errors == (missing ? 0u : 1u), "exactly one error except for NotFound");
            require(diagnostics.warnings.size() == (missing ? 1u : 0u),
                "exactly one warning only for NotFound");
            if (missing && diagnostics.warnings.size() == 1)
            {
                require(diagnostics.warnings.front() == expected, "warning text is exact and redacted");
                require(diagnostics.warningThread == std::this_thread::get_id(),
                    "warning is posted on the calling thread");
            }
            mark.Clear();
            if (withTrace)
            {
                require(trace.size() == 3, "fetch keeps exactly raw_input, begin and end traces");
                if (trace.size() == 3)
                {
                    require(trace[0].operation == "open_asset.raw_input" &&
                            trace[0].identifier == redactedIdentifier && trace[0].status.ok(),
                        "raw trace keeps the redacted full identifier");
                    require(trace[1].operation == "open_asset.begin" &&
                            trace[1].identifier == redactedProvider && trace[1].status.ok(),
                        "begin trace keeps the redacted provider identifier");
                    require(trace[2].operation == "open_asset.end" &&
                            trace[2].identifier == redactedProvider &&
                            trace[2].status.code == expectedCode &&
                            trace[2].status.message == expectedMessage && trace[2].message == expectedMessage,
                        "end trace keeps the redacted provider failure");
                }
            }
        };
        for (auto code : { StorageErrorCode::NotFound, StorageErrorCode::Unavailable,
                 StorageErrorCode::PermissionDenied, StorageErrorCode::Unsupported,
                 StorageErrorCode::Timeout, StorageErrorCode::InvalidArgument,
                 StorageErrorCode::BackendError, StorageErrorCode::AbiMismatch,
                 StorageErrorCode::Conflict, StorageErrorCode::Success })
        {
            checkFailure(code, false);
        }
        checkFailure(StorageErrorCode::NotFound, true);
        checkFailure(StorageErrorCode::BackendError, true);
        // Each worker must bind its own context and collect errors on that thread.
        std::thread worker([&]() {
            checkFailure(StorageErrorCode::PermissionDenied, false);
            checkFailure(StorageErrorCode::NotFound, false);
        });
        worker.join();
    }
    require(diagnostics.unexpectedDiagnostics == 0, "no extra TF diagnostics escape error marks");
}

} // namespace

int main(int argc, char** argv)
{
    if (argc != 2)
    {
        std::cerr << "usage: " << argv[0] << " <plugin-resource-directory>\n";
        return EXIT_FAILURE;
    }

    const std::string pluginResourceDirectory = argv[1];
    const auto cacheRoot = std::filesystem::temp_directory_path() / "ovstorage-usd-resolver-openusd-smoke";
    std::filesystem::remove_all(cacheRoot);

    const auto resolverDefaults =
        ovstorage::usd_resolver::defaultResolverOptions();
    const std::string primary = resolverDefaults.remoteUriSchemes.front();
    std::string primaryUpper = primary;
    std::transform(primaryUpper.begin(), primaryUpper.end(), primaryUpper.begin(), [](unsigned char character) {
        return static_cast<char>(std::toupper(character));
    });

    auto objects = std::make_shared<ObjectMap>();
    (*objects)[primary + "://example.com/robot.usd"] = bytes("#usda 1.0\n");

    auto storageResult = makeStorage(objects);
    require(storageResult.ok(), "resolver storage creation succeeds");
    require(static_cast<bool>(storageResult.storage), "resolver storage handle is populated");

    PlugRegistry::GetInstance().RegisterPlugins(pluginResourceDirectory);
    ArSetPreferredResolver(ovstorage::usd_resolver::kPrimaryResolverTypeName);

    const std::vector<std::string>& schemes = ArGetRegisteredURISchemes();
    for (const auto& scheme : resolverDefaults.remoteUriSchemes)
    {
        require(
            !contains(schemes, scheme),
            scheme + " has no registered URI resolver");
    }

    ArResolver& resolver = ArGetResolver();
    ArResolver& underlying = ArGetUnderlyingResolver();
    require(TfType::Find(underlying).GetTypeName() == ovstorage::usd_resolver::kPrimaryResolverTypeName,
        "OpenUSD selected the chained primary resolver");
    testFetchFailureDiagnostics(resolver, primary);

    // With no storage, a core-scheme read resolves to the normalized URI so
    // that opening it can report why the asset is unavailable.
    const std::string absoluteIdentifier = primaryUpper + "://EXAMPLE.COM/assets/./Robot.usd";
    require(resolver.CreateIdentifier(absoluteIdentifier) == absoluteIdentifier, "unbound identifier stays unchanged");
    require(resolver.Resolve(absoluteIdentifier).GetPathString() == primary + "://example.com/assets/Robot.usd",
        "unbound remote identifier resolves to its normalized URL");
    require(resolver.ResolveForNewAsset(absoluteIdentifier).GetPathString() == absoluteIdentifier,
        "unbound new asset keeps its path");
    require(!resolver.OpenAsset(ArResolvedPath(absoluteIdentifier)), "unbound remote asset does not open");

    require(!resolver.Resolve("local.usd"), "missing relative local asset resolves empty");
    require(resolver.ResolveForNewAsset("local.usd") == ArDefaultResolver().ResolveForNewAsset("local.usd"),
        "new local asset resolves to the default resolver's absolute path");

    ArResolvedPath resolved;
    const auto storageContext =
        ovstorage::usd_resolver::makeOpenUsdResolverContext(storageResult.storage, "plugin-registration-smoke");
    {
        ArResolverContextBinder binder(storageContext);
        require(resolver.CreateIdentifier("", ArResolvedPath()).empty(), "empty asset identifier stays empty");
        require(
            resolver.CreateIdentifier(absoluteIdentifier, ArResolvedPath()) ==
                primary + "://example.com/assets/Robot.usd",
            "absolute remote identifier is normalized");

        const std::string identifier = resolver.CreateIdentifier(
            "textures/../robot.usd",
            ArResolvedPath(primary + "://example.com/assets/root.usd"));
        require(identifier == primary + "://example.com/assets/robot.usd", "relative remote identifier is normalized");
        require(
            resolver.CreateIdentifier(
                "../textures/albedo.png",
                ArResolvedPath(primary + "://example.com/assets/scene/root.usd:SDF_FORMAT_ARGS:target=default")) ==
                primary + "://example.com/assets/textures/albedo.png",
            "existing asset identifier strips anchor SDF args when joining relative dependency");
        // Test the primary's join with the complete anchor, before Ar handles the package path.
        require(
            underlying.CreateIdentifier(
                "../textures/albedo.png",
                ArResolvedPath(primary + "://example.com/assets/pkg.usdz[scene/root.usd]")) ==
                primary + "://example.com/assets/pkg.usdz[textures/albedo.png]",
            "existing asset identifier joins relative dependency inside package context");

        require(
            resolver.CreateIdentifierForNewAsset("./new.usd", ArResolvedPath(primary + "://example.com/assets/root.usd")) ==
                primary + "://example.com/assets/new.usd",
            "new remote asset identifier anchors relative path against containing remote asset");
        require(
            resolver.CreateIdentifierForNewAsset(
                primaryUpper + "://EXAMPLE.COM/assets/../new.usd:SDF_FORMAT_ARGS:target=default",
                ArResolvedPath()) == primary + "://example.com/new.usd:SDF_FORMAT_ARGS:target=default",
            "absolute new remote asset identifier is normalized");

        require(resolver.GetExtension(primary + "://example.com/assets/robot.usd") == "usd", "remote extension is reported");
        require(
            resolver.GetExtension(primary + "://example.com/assets/root.usd:SDF_FORMAT_ARGS:target=default") == "usd",
            "remote extension ignores SDF format args");
        // OpenUSD answers a package member's extension before dispatching to the primary.
        const std::string packageMember = primary + "://example.com/assets/pkg.usdz[scene/root.usd]";
        require(resolver.GetExtension(packageMember) == "usd", "OpenUSD reports the package member extension");
        require(underlying.GetExtension(packageMember) == "usdz",
            "direct resolver package extension comes from outer package");

        resolved = resolver.Resolve(primary + "://example.com/assets/../robot.usd");
        require(resolved.GetPathString() == primary + "://example.com/robot.usd", "remote URI resolves to normalized path");
        const auto newAssetResolved = resolver.ResolveForNewAsset(primary + "://example.com/new.usd");
        require(
            newAssetResolved.GetPathString() == primary + "://example.com/new.usd",
            "remote URI is claimed for new asset resolution");

        auto asset = resolver.OpenAsset(resolved);
        require(static_cast<bool>(asset), "remote asset opens through configured storage bridge");
        if (asset)
        {
            require(
                readAssetText(asset, "remote asset read") == "#usda 1.0\n",
                "remote asset bytes match fake bridge payload");
        }

        const ArResolvedPath missingResolved = resolver.Resolve(primary + "://example.com/missing.usd");
        require(
            missingResolved.GetPathString() == primary + "://example.com/missing.usd",
            "missing remote URI still resolves to normalized path");
        require(
            !resolver.OpenAsset(missingResolved),
            "missing remote asset read fails closed through configured storage bridge");
    }

    // Legacy-compatible Resolve behavior is opt-in and entirely context-owned.
    const std::string compatibilityBase =
        resolverDefaults.remoteUriSchemes.front() + "://example.com/compatibility/";
    const std::string compatibilityExisting = compatibilityBase + "existing.usd";
    const std::string compatibilityMissing = compatibilityBase + "missing.png";
    const std::string compatibilityNew = compatibilityBase + "new.usd";
    const std::string compatibilityPackage = compatibilityBase + "archive.usdz";
    const std::string compatibilityShared = compatibilityBase + "shared.usd";

    auto compatibilityObjects = std::make_shared<ObjectMap>();
    (*compatibilityObjects)[compatibilityExisting] = bytes("#usda 1.0\n");
    (*compatibilityObjects)[compatibilityPackage] = bytes("package bytes");
    (*compatibilityObjects)[compatibilityShared] = bytes("#usda 1.0\n");
    // One tile of a tile set, so a pattern whose tiles exist is covered as well
    // as one with no tiles (`albedo.<UDIM>.png` below has none).
    const std::string compatibilityTile = compatibilityBase + "textures/tiled.1001.png";
    (*compatibilityObjects)[compatibilityTile] = bytes("tile bytes");
    ovstorage::usd_resolver::test_support::FakeStorageBridge* compatibilityBridge = nullptr;
    std::vector<ovstorage::usd_resolver::ResolverTraceEvent> compatibilityTrace;
    auto compatibilityStorage = makeExistenceStorage(
        compatibilityObjects,
        &compatibilityBridge,
        [&compatibilityTrace](const ovstorage::usd_resolver::ResolverTraceEvent& event) {
            compatibilityTrace.push_back(event);
        });
    require(compatibilityStorage.ok(), "existence-verifying storage creation succeeds");
    require(compatibilityBridge != nullptr, "existence-verifying bridge is captured");

    {
        ArResolverContextBinder binder(storageContext);
        require(
            resolver.Resolve(compatibilityMissing).GetPathString() == compatibilityMissing,
            "routed Resolve preserves the missing path with existence verification off");
    }
    {
        auto context = ovstorage::usd_resolver::makeOpenUsdResolverContext(
            compatibilityStorage.storage,
            "existence-compatibility");
        PXR_NS::ArResolverContextBinder binder(context);

        require(
            resolver.Resolve(compatibilityExisting).GetPathString() == compatibilityExisting,
            "compatibility mode resolves an existing remote object");
        require(
            !resolver.Resolve(compatibilityMissing),
            "compatibility mode returns empty for a missing generic asset");
        // The storage keeps that NotFound for the MDL and search-root
        // probes, but Resolve never answers from it: its caller may have
        // created the object through another client since.
        {
            const auto statsBefore = compatibilityBridge->statCallCount();
            require(
                !resolver.Resolve(compatibilityMissing),
                "repeated missing Resolve still returns empty");
            require(
                compatibilityBridge->statCallCount() == statsBefore + 1,
                "repeated missing Resolve asks storage again instead of taking the kept NotFound");
        }
        // A UDIM tag names a tile set, not an object: no storage object is
        // ever called `...<UDIM>.png`, so an existence probe would always
        // report NotFound and drop the texture set. The pattern resolves
        // unverified and without a bridge stat, for the renderer to expand.
        // Each delimiter is raw or percent-encoded, independently, and
        // percent-escape hex digits match in either case; tag names do not.
        // By decision (D-0010, #268) a pattern resolves whether or not any of
        // its tiles exists: `albedo` has no tiles here, `tiled` has 1001.
        {
            const auto statsBefore = compatibilityBridge->statCallCount();
            for (const std::string tag : { std::string("UDIM"), std::string("UVTILE0"), std::string("UVTILE1") })
            {
                for (const std::string open : { std::string("<"), std::string("%3C"), std::string("%3c") })
                {
                    for (const std::string close : { std::string(">"), std::string("%3E"), std::string("%3e") })
                    {
                        const std::string udim =
                            compatibilityBase + "textures/albedo." + open + tag + close + ".png";
                        require(
                            resolver.Resolve(udim).GetPathString() == udim,
                            "compatibility mode returns a UDIM tile-set pattern unverified: " + udim);
                    }
                }
            }
            const std::string tiled = compatibilityBase + "textures/tiled.<UDIM>.png";
            require(
                resolver.Resolve(tiled).GetPathString() == tiled,
                "compatibility mode returns a UDIM tile-set pattern whose tiles exist unverified");
            // A query does not hide a tag in the path.
            const std::string udimWithQuery = compatibilityBase + "textures/albedo.<UDIM>.png?version=2";
            require(
                resolver.Resolve(udimWithQuery).GetPathString() == udimWithQuery,
                "compatibility mode returns a UDIM tile-set pattern with a query unverified");
            require(
                compatibilityBridge->statCallCount() == statsBefore,
                "compatibility mode does not probe storage for a UDIM tile-set pattern");
        }
        // A concrete tile is an ordinary object: it keeps the existence check.
        {
            const auto statsBefore = compatibilityBridge->statCallCount();
            require(
                resolver.Resolve(compatibilityTile).GetPathString() == compatibilityTile,
                "compatibility mode resolves an existing concrete tile");
            require(
                !resolver.Resolve(compatibilityBase + "textures/tiled.1002.png"),
                "compatibility mode returns empty for a missing concrete tile");
            require(
                compatibilityBridge->statCallCount() == statsBefore + 2,
                "compatibility mode probes storage for each concrete tile");
        }
        // Only the path of the object that would be probed can be a tile set.
        // A tag in SDF format arguments, in a package's inner path, in the URI
        // query or fragment, missing a delimiter, or with a different-case name
        // leaves an ordinary
        // identifier, which keeps the existence check and resolves empty when
        // storage reports NotFound.
        for (const std::string ordinary : {
                 compatibilityBase + "missing-args.usd:SDF_FORMAT_ARGS:comment=<UDIM>",
                 compatibilityBase + "missing-encoded-args.usd:SDF_FORMAT_ARGS:comment=%3cUDIM%3e",
                 compatibilityBase + "missing-archive.usdz[textures/albedo.<UDIM>.png]",
                 compatibilityBase + "textures/albedo.%3Cudim%3E.png",
                 compatibilityBase + "textures/albedo.<UDIM.png",
                 compatibilityBase + "textures/albedo.UDIM%3E.png",
                 compatibilityBase + "missing.png?note=%3CUDIM%3E",
                 compatibilityBase + "missing.png?note=<UDIM>",
                 compatibilityBase + "missing.png#<UDIM>" })
        {
            const auto statsBefore = compatibilityBridge->statCallCount();
            require(
                !resolver.Resolve(ordinary),
                "compatibility mode keeps the existence check for a non-pattern object: " + ordinary);
            require(
                compatibilityBridge->statCallCount() == statsBefore + 1,
                "compatibility mode probes storage for a non-pattern object: " + ordinary);
        }
        require(
            resolver.ResolveForNewAsset(compatibilityNew).GetPathString() == compatibilityNew,
            "ResolveForNewAsset remains usable for an absent destination");

        const std::string decoratedPackage =
            compatibilityPackage + "[scene/root.usd]:SDF_FORMAT_ARGS:target=default";
        require(
            resolver.Resolve(decoratedPackage).GetPathString() == decoratedPackage,
            "existence verification stats the package outer object after stripping SDF args");

        compatibilityBridge->setStatStatusOverride(
            ovstorage::usd_resolver::StorageStatus::error(
                ovstorage::usd_resolver::StorageErrorCode::Unsupported,
                "simulated unsupported stat route"));
        const std::string unknown = compatibilityBase + "unknown.usd";
        require(
            resolver.Resolve(unknown).GetPathString() == unknown,
            "Unsupported stat preserves a nonempty claimed path rather than pretending absence");
        compatibilityBridge->setStatStatusOverride(std::nullopt);
    }
    require(
        std::any_of(
            compatibilityTrace.begin(), compatibilityTrace.end(),
            [&compatibilityMissing](const ovstorage::usd_resolver::ResolverTraceEvent& event) {
                return event.operation == "resolve.end" &&
                    event.identifier == compatibilityMissing &&
                    event.status.code == ovstorage::usd_resolver::StorageErrorCode::NotFound;
            }),
        "resolve trace identifies authoritative missing status");
    require(
        std::any_of(
            compatibilityTrace.begin(), compatibilityTrace.end(),
            [&compatibilityBase](const ovstorage::usd_resolver::ResolverTraceEvent& event) {
                return event.operation == "resolve.end" &&
                    event.identifier == compatibilityBase + "unknown.usd" &&
                    event.status.code == ovstorage::usd_resolver::StorageErrorCode::Unsupported;
            }),
        "resolve trace identifies backend-unknown status while preserving the path");

    auto missingCompatibilityObjects = std::make_shared<ObjectMap>();
    auto missingCompatibilityStorage = makeExistenceStorage(missingCompatibilityObjects);
    require(missingCompatibilityStorage.ok(), "second existence-verifying storage creation succeeds");
    {
        auto context = ovstorage::usd_resolver::makeOpenUsdResolverContext(
            compatibilityStorage.storage,
            "existence-present-storage");
        PXR_NS::ArResolverContextBinder binder(context);
        require(
            resolver.Resolve(compatibilityShared).GetPathString() == compatibilityShared,
            "first storage resolves its shared identifier as present");
    }
    {
        auto context = ovstorage::usd_resolver::makeOpenUsdResolverContext(
            missingCompatibilityStorage.storage,
            "existence-missing-storage");
        PXR_NS::ArResolverContextBinder binder(context);
        require(
            !resolver.Resolve(compatibilityShared),
            "second storage independently resolves the same identifier as absent");
    }

    // Exercise the actual USD value-resolution path, not only direct
    // ArResolver calls. The root layer exists; its relative non-MDL asset
    // does not. SdfAssetPath must therefore retain the authored path but
    // expose an empty resolved path under compatibility mode.
    const std::string stageRoot = compatibilityBase + "stage/root.usda";
    auto stageObjects = std::make_shared<ObjectMap>();
    (*stageObjects)[stageRoot] = bytes(
        "#usda 1.0\n"
        "def Scope \"Root\"\n"
        "{\n"
        "    custom asset dependency = @missing-texture.png@\n"
        "}\n");
    std::atomic<std::size_t> resolveProbeMisses{ 0 };
    auto stageStorage = makeExistenceStorage(
        stageObjects,
        nullptr,
        [&resolveProbeMisses](const ovstorage::usd_resolver::ResolverTraceEvent& event) {
            if (event.operation == "resolve_existence_cache.miss")
            {
                resolveProbeMisses.fetch_add(1, std::memory_order_relaxed);
            }
        });
    require(stageStorage.ok(), "stage compatibility storage creation succeeds");
    {
        auto context = ovstorage::usd_resolver::makeOpenUsdResolverContext(
            stageStorage.storage,
            "missing-relative-asset-stage");
        PXR_NS::ArResolverContextBinder binder(context);
        auto stage = PXR_NS::UsdStage::Open(stageRoot, context);
        require(static_cast<bool>(stage), "remote root stage opens in compatibility mode");
        if (stage)
        {
            const auto prim = stage->GetPrimAtPath(PXR_NS::SdfPath("/Root"));
            require(prim.IsValid(), "root prim from remote stage is valid");
            const auto attribute = prim.GetAttribute(PXR_NS::TfToken("dependency"));
            PXR_NS::SdfAssetPath dependency;
            require(attribute.Get(&dependency), "generic asset attribute value is readable");
            require(
                dependency.GetAssetPath() == "missing-texture.png",
                "authored relative asset path is preserved");
            require(
                dependency.GetResolvedPath().empty(),
                "missing relative asset has an empty SdfAssetPath resolved path");
        }
    }
    require(
        resolveProbeMisses.load(std::memory_order_relaxed) == 2,
        "stage composition probes each of the root and missing dependency only once");

    auto hostAObjects = std::make_shared<ObjectMap>();
    auto hostBObjects = std::make_shared<ObjectMap>();
    (*hostAObjects)[primary + "://example.com/shared.usd"] = bytes("#usda 1.0\n# host A\n");
    (*hostBObjects)[primary + "://example.com/shared.usd"] = bytes("#usda 1.0\n# host B\n");

    auto hostAStorage = makeStorage(hostAObjects);
    auto hostBStorage = makeStorage(hostBObjects);
    require(hostAStorage.ok(), "host A storage creation succeeds");
    require(hostBStorage.ok(), "host B storage creation succeeds");
    require(static_cast<bool>(hostAStorage.storage), "host A storage handle is populated");
    require(static_cast<bool>(hostBStorage.storage), "host B storage handle is populated");

    ArResolvedPath sharedResolved;

    {
        auto context = ovstorage::usd_resolver::makeOpenUsdResolverContext(hostAStorage.storage, "host-a");
        PXR_NS::ArResolverContextBinder binder(context);
        sharedResolved = resolver.Resolve(primary + "://example.com/shared.usd");
        require(
            sharedResolved.GetPathString() == primary + "://example.com/shared.usd",
            "shared remote URI resolves to normalized path");
        auto asset = resolver.OpenAsset(sharedResolved);
        require(static_cast<bool>(asset), "host A context opens shared asset");
        if (asset)
        {
            require(readAssetText(asset, "host A asset read") == "#usda 1.0\n# host A\n", "host A bytes win");
        }
    }

    {
        auto context = ovstorage::usd_resolver::makeOpenUsdResolverContext(hostBStorage.storage, "host-b");
        PXR_NS::ArResolverContextBinder binder(context);
        auto asset = resolver.OpenAsset(sharedResolved);
        require(static_cast<bool>(asset), "host B context opens shared asset");
        if (asset)
        {
            require(readAssetText(asset, "host B asset read") == "#usda 1.0\n# host B\n", "host B bytes win");
        }
    }

    {
        auto context = ovstorage::usd_resolver::makeOpenUsdResolverContext(hostAStorage.storage, "host-a-repeat");
        PXR_NS::ArResolverContextBinder binder(context);
        auto asset = resolver.OpenAsset(sharedResolved);
        require(static_cast<bool>(asset), "host A context can be rebound after host B");
        if (asset)
        {
            require(
                readAssetText(asset, "host A repeat asset read") == "#usda 1.0\n# host A\n",
                "host A bytes still win after rebinding");
        }
    }

    // Storage scheme narrowing is context-local. Keep both storages alive
    // in the same process and bind each in turn: one owns only the first
    // scheme, the other only the second. Disabled operations must stop
    // before their bridge.
    {
        auto narrowedObjects = std::make_shared<ObjectMap>();
        const std::string firstSchemeUrl = resolverDefaults.remoteUriSchemes[0] + "://example.com/narrowed.usd";
        const std::string secondSchemeUrl = resolverDefaults.remoteUriSchemes[1] + "://example.com/narrowed.usd";
        (*narrowedObjects)[firstSchemeUrl] = bytes("#usda 1.0\n# first-scheme storage\n");
        (*narrowedObjects)[secondSchemeUrl] = bytes("#usda 1.0\n# second-scheme storage\n");

        ovstorage::usd_resolver::test_support::FakeStorageBridge* firstSchemeBridge = nullptr;
        ovstorage::usd_resolver::test_support::FakeStorageBridge* secondSchemeBridge = nullptr;
        auto firstSchemeStorage = makeNarrowedStorage(
            narrowedObjects, { resolverDefaults.remoteUriSchemes[0] }, &firstSchemeBridge);
        auto secondSchemeStorage = makeNarrowedStorage(
            narrowedObjects, { resolverDefaults.remoteUriSchemes[1] }, &secondSchemeBridge);
        require(firstSchemeStorage.ok() && firstSchemeBridge != nullptr,
            "first-scheme-only storage and bridge are created");
        require(secondSchemeStorage.ok() && secondSchemeBridge != nullptr,
            "second-scheme-only storage and bridge are created");

        if (firstSchemeStorage.ok() && firstSchemeBridge != nullptr)
        {
            auto context = ovstorage::usd_resolver::makeOpenUsdResolverContext(
                firstSchemeStorage.storage, "first-scheme-only");
            PXR_NS::ArResolverContextBinder binder(context);

            require(resolver.Resolve(firstSchemeUrl).GetPathString() == firstSchemeUrl,
                "first-scheme-only storage claims first-scheme");
            require(!resolver.Resolve(secondSchemeUrl),
                "first-scheme-only storage does not resolve compiled-in second-scheme");
            require(resolver.CreateIdentifier(secondSchemeUrl, ArResolvedPath()) == secondSchemeUrl,
                "first-scheme-only storage preserves the unserved second-scheme identifier");

            const auto materializeCalls = firstSchemeBridge->materializeCallCount();
            require(!resolver.OpenAsset(ArResolvedPath(secondSchemeUrl)),
                "first-scheme-only storage refuses a pre-resolved second-scheme asset");
            require(firstSchemeBridge->materializeCallCount() == materializeCalls,
                "disabled second-scheme open does not call the first-scheme bridge");

            const auto statCalls = firstSchemeBridge->statCallCount();
            const auto disabledStat = firstSchemeStorage.storage->stat(secondSchemeUrl);
            require(disabledStat.status.code == ovstorage::usd_resolver::StorageErrorCode::Unsupported,
                "direct disabled-scheme stat reports Unsupported");
            require(firstSchemeBridge->statCallCount() == statCalls,
                "disabled second-scheme stat does not call the first-scheme bridge");

            ovstorage::usd_resolver::StorageWriteRequest request;
            request.identifier = secondSchemeUrl;
            request.bytes = bytes("not written");
            const auto writeCalls = firstSchemeBridge->writeCallCount();
            const auto disabledWrite = firstSchemeStorage.storage->write(request);
            require(disabledWrite.status.code == ovstorage::usd_resolver::StorageErrorCode::Unsupported,
                "direct disabled-scheme write reports Unsupported");
            require(firstSchemeBridge->writeCallCount() == writeCalls,
                "disabled second-scheme write does not call the first-scheme bridge");

            std::string whyNot;
            require(!resolver.CanWriteAssetToPath(ArResolvedPath(secondSchemeUrl), &whyNot),
                "first-scheme-only storage refuses second-scheme write capability");
            require(whyNot == "no storage route serves " + secondSchemeUrl,
                "disabled-scheme write rejection names the unserved identifier");
            require(!resolver.OpenAssetForWrite(
                        ArResolvedPath(secondSchemeUrl), ArResolver::WriteMode::Replace),
                "first-scheme-only storage refuses a pre-resolved second-scheme writer");

            auto firstSchemeAsset = resolver.OpenAsset(ArResolvedPath(firstSchemeUrl));
            require(static_cast<bool>(firstSchemeAsset),
                "first-scheme-only storage still opens its enabled scheme");
        }

        if (secondSchemeStorage.ok() && secondSchemeBridge != nullptr)
        {
            auto context = ovstorage::usd_resolver::makeOpenUsdResolverContext(
                secondSchemeStorage.storage, "second-scheme-only");
            PXR_NS::ArResolverContextBinder binder(context);

            require(resolver.Resolve(secondSchemeUrl).GetPathString() == secondSchemeUrl,
                "second-scheme-only storage claims second-scheme");
            require(!resolver.Resolve(firstSchemeUrl),
                "second-scheme-only storage does not resolve compiled-in first-scheme");
            const auto materializeCalls = secondSchemeBridge->materializeCallCount();
            require(!resolver.OpenAsset(ArResolvedPath(firstSchemeUrl)),
                "second-scheme-only storage refuses a pre-resolved first-scheme asset");
            require(secondSchemeBridge->materializeCallCount() == materializeCalls,
                "disabled first-scheme open does not call the second-scheme bridge");
            auto secondSchemeAsset = resolver.OpenAsset(ArResolvedPath(secondSchemeUrl));
            require(static_cast<bool>(secondSchemeAsset),
                "second-scheme-only storage still opens its enabled scheme");
        }
    }

    {
        auto missingAfterBindings = resolver.OpenAsset(sharedResolved);
        require(
            !missingAfterBindings,
            "shared remote asset fails closed again after context binders leave scope");
    }

    // Write capability without a bound context returns false with a
    // populated whyNot — the resolver cannot inspect the bridge's
    // capabilities until a context is bound.
    {
        std::string whyNot;
        require(
            !resolver.CanWriteAssetToPath(resolved, &whyNot),
            "CanWriteAssetToPath returns false with no context bound");
        require(!whyNot.empty(), "no-context write rejection populates whyNot");
    }
    require(
        !resolver.OpenAssetForWrite(resolved, ArResolver::WriteMode::Update),
        "OpenAssetForWrite returns null without a bound context");
    require(
        !resolver.OpenAssetForWrite(resolved, ArResolver::WriteMode::Replace),
        "OpenAssetForWrite returns null without a bound context (Replace)");

    // With a context bound to a read-only bridge (fake bridge with
    // canWrite=false — the default from makeStorage), CanWriteAssetToPath
    // returns false with a specific "not writable" reason from the
    // capability probe.
    {
        auto readOnlyContext = ovstorage::usd_resolver::makeOpenUsdResolverContext(
            storageResult.storage, "plugin-registration-write-capability");
        PXR_NS::ArResolverContextBinder binder(readOnlyContext);
        std::string whyNot;
        require(
            !resolver.CanWriteAssetToPath(resolved, &whyNot),
            "CanWriteAssetToPath returns false against a read-only backend");
        require(
            whyNot.find("write") != std::string::npos,
            "read-only rejection whyNot mentions write");
        require(
            !resolver.OpenAssetForWrite(
                resolved, ArResolver::WriteMode::Replace),
            "direct OpenAssetForWrite rejects a read-only route at open");
    }

    // With a context bound to a write-capable bridge, CanWriteAssetToPath
    // returns true. Actual write success depends on the bridge accepting
    // Close-time PUT; that's covered in writable_asset_smoke.
    auto writableObjects = std::make_shared<ObjectMap>();
    auto writableStorage = makeStorage(writableObjects, /*writable=*/true);
    require(writableStorage.ok(), "writable storage creation succeeds");
    {
        auto writableContext = ovstorage::usd_resolver::makeOpenUsdResolverContext(
            writableStorage.storage, "plugin-registration-write-capable");
        PXR_NS::ArResolverContextBinder binder(writableContext);
        std::string whyNot;
        require(
            resolver.CanWriteAssetToPath(resolved, &whyNot),
            "CanWriteAssetToPath returns true against a write-capable backend");
        require(whyNot.empty(), "write-capable acceptance leaves whyNot untouched");
    }

    std::filesystem::remove_all(cacheRoot);

    if (g_failures != 0)
    {
        std::cerr << g_failures << " OpenUSD plugin smoke failure(s)\n";
        return EXIT_FAILURE;
    }

    std::cout << "OpenUSD plugin registration smoke passed\n";
    return EXIT_SUCCESS;
}
