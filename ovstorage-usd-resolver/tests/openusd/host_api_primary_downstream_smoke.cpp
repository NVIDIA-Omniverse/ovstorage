// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// The host API for the chained primary type's downstream (D-0019 item 2,
// `setPrimaryDownstreamResolver` in openusd_host.hpp), and the contexts the
// type composes (item 10). One scenario per process, because OpenUSD
// constructs its primary resolver once.
//
// `default`: without the host API the downstream is `ArDefaultResolver`. An
//   `ArDefaultResolverContext` search path, bound through one
//   `ArResolverContext` that also holds the resolver's own context object,
//   resolves a bare asset name through the downstream while the same binding
//   serves a remote identifier through the storage, and one stage composes
//   both. The contexts the type creates carry both objects. After the first
//   resolve a choice is refused and `ArDefaultResolver` still serves.
// `by-type`: a downstream chosen by `TfType` receives the forwarded calls and
//   the bound context; after the first resolve a change is refused, by
//   `TfType` and by name, and the chosen downstream still serves.
// `by-name`: the same for a downstream chosen by registered type name. Until
//   OpenUSD constructs the primary type the last choice stands, and a refused
//   call in between changes nothing.
// `errors`: an empty or unknown name, an unknown `TfType`, a type that is not
//   an `ArResolver`, the primary type itself and a type no plugin declares are
//   each `InvalidArgument`, and the downstream stays `ArDefaultResolver`.

#include "ovstorage_usd_resolver/configuration.hpp"
#include "ovstorage_usd_resolver/openusd_context.hpp"
#include "ovstorage_usd_resolver/openusd_host.hpp"
#include "ovstorage_usd_resolver/storage.hpp"
#include "support/fake_storage_bridge.hpp"

#include <pxr/pxr.h>
#include <pxr/base/plug/registry.h>
#include <pxr/base/tf/type.h>
#include <pxr/base/vt/value.h>
#include <pxr/usd/ar/asset.h>
#include <pxr/usd/ar/defaultResolver.h>
#include <pxr/usd/ar/defaultResolverContext.h>
#include <pxr/usd/ar/defineResolver.h>
#include <pxr/usd/ar/resolvedPath.h>
#include <pxr/usd/ar/resolver.h>
#include <pxr/usd/ar/resolverContext.h>
#include <pxr/usd/ar/resolverContextBinder.h>
#include <pxr/usd/sdf/layer.h>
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

constexpr const char* kChosenTypeName = "OvsHostTestDownstream";
constexpr const char* kOtherTypeName = "OvsHostTestOtherDownstream";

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
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream << text;
}

// Every call a fake downstream receives, as "<type> <call> <argument>".
struct Recorder
{
    std::mutex mutex;
    std::vector<std::string> calls;
};

Recorder& recorder()
{
    static Recorder instance;
    return instance;
}

void record(std::string call)
{
    std::lock_guard<std::mutex> lock(recorder().mutex);
    recorder().calls.push_back(std::move(call));
}

std::vector<std::string> takeCalls()
{
    std::lock_guard<std::mutex> lock(recorder().mutex);
    return std::exchange(recorder().calls, {});
}

std::size_t countCalls(const std::vector<std::string>& calls, const std::string& call)
{
    return static_cast<std::size_t>(std::count(calls.begin(), calls.end(), call));
}

} // namespace

// A context object only the fake downstreams create and read.
struct OvsHostTestContext
{
    std::string tag;

    bool operator==(const OvsHostTestContext& other) const { return tag == other.tag; }
    bool operator<(const OvsHostTestContext& other) const { return tag < other.tag; }
};

inline std::size_t hash_value(const OvsHostTestContext& context)
{
    return std::hash<std::string>()(context.tag);
}

PXR_NAMESPACE_OPEN_SCOPE
AR_DECLARE_RESOLVER_CONTEXT(OvsHostTestContext);
PXR_NAMESPACE_CLOSE_SCOPE

// A recording fake downstream whose results name the type that produced
// them, so a test can tell which downstream served a call.
class OvsHostTestDownstreamBase : public ArResolver
{
protected:
    virtual std::string name() const = 0;

    std::string _CreateIdentifier(const std::string& assetPath, const ArResolvedPath& /* anchorAssetPath */) const override
    {
        record(name() + " CreateIdentifier " + assetPath);
        return name() + ":" + assetPath;
    }

    std::string _CreateIdentifierForNewAsset(
        const std::string& assetPath,
        const ArResolvedPath& /* anchorAssetPath */) const override
    {
        record(name() + " CreateIdentifierForNewAsset " + assetPath);
        return name() + ":" + assetPath;
    }

    ArResolvedPath _Resolve(const std::string& assetPath) const override
    {
        record(name() + " Resolve " + assetPath);
        return ArResolvedPath("/" + name() + "/" + assetPath);
    }

    ArResolvedPath _ResolveForNewAsset(const std::string& assetPath) const override
    {
        record(name() + " ResolveForNewAsset " + assetPath);
        return ArResolvedPath("/" + name() + "/" + assetPath);
    }

    void _BindContext(const ArResolverContext& context, VtValue* /* bindingData */) override
    {
        const auto* object = context.Get<OvsHostTestContext>();
        record(name() + " BindContext " + (object ? object->tag : std::string("<none>")));
    }

    void _UnbindContext(const ArResolverContext& context, VtValue* /* bindingData */) override
    {
        const auto* object = context.Get<OvsHostTestContext>();
        record(name() + " UnbindContext " + (object ? object->tag : std::string("<none>")));
    }

    ArResolverContext _CreateDefaultContext() const override
    {
        record(name() + " CreateDefaultContext");
        return ArResolverContext(OvsHostTestContext{ name() + ":default" });
    }

    ArResolverContext _CreateDefaultContextForAsset(const std::string& assetPath) const override
    {
        record(name() + " CreateDefaultContextForAsset " + assetPath);
        return ArResolverContext(OvsHostTestContext{ name() + ":for-asset:" + assetPath });
    }

    ArResolverContext _GetCurrentContext() const override
    {
        if (const auto* object = _GetCurrentContextObject<OvsHostTestContext>())
        {
            return ArResolverContext(*object);
        }
        return {};
    }

    std::shared_ptr<ArAsset> _OpenAsset(const ArResolvedPath& resolvedPath) const override
    {
        record(name() + " OpenAsset " + resolvedPath.GetPathString());
        return nullptr;
    }

    std::shared_ptr<ArWritableAsset> _OpenAssetForWrite(
        const ArResolvedPath& resolvedPath,
        WriteMode /* writeMode */) const override
    {
        record(name() + " OpenAssetForWrite " + resolvedPath.GetPathString());
        return nullptr;
    }
};

class OvsHostTestDownstream final : public OvsHostTestDownstreamBase
{
protected:
    std::string name() const override { return kChosenTypeName; }
};

class OvsHostTestOtherDownstream final : public OvsHostTestDownstreamBase
{
protected:
    std::string name() const override { return kOtherTypeName; }
};

// Registered with TfType by the `errors` scenario alone, after OpenUSD has
// constructed its resolver, and declared by no plugin.
class OvsHostTestUndeclaredDownstream final : public OvsHostTestDownstreamBase
{
protected:
    std::string name() const override { return "OvsHostTestUndeclaredDownstream"; }
};

AR_DEFINE_RESOLVER(OvsHostTestDownstream, ArResolver);
AR_DEFINE_RESOLVER(OvsHostTestOtherDownstream, ArResolver);

namespace
{

// A plugInfo.json for the fake downstream types, which live in this
// executable: an empty LibraryPath makes the plugin load without a library,
// as OpenUSD's own monolithic plugins do.
void registerFakeDownstreams(const std::filesystem::path& directory)
{
    std::filesystem::create_directories(directory);
    writeFile(directory / "plugInfo.json",
        std::string("{\n"
                    "  \"Plugins\": [\n"
                    "    {\n"
                    "      \"Info\": { \"Types\": {\n"
                    "        \"")
            + kChosenTypeName
            + "\": { \"bases\": [ \"ArResolver\" ], \"implementsContexts\": true },\n"
              "        \""
            + kOtherTypeName
            + "\": { \"bases\": [ \"ArResolver\" ], \"implementsContexts\": true }\n"
              "      } },\n"
              "      \"LibraryPath\": \"\",\n"
              "      \"Name\": \"ovs host test downstreams\",\n"
              "      \"ResourcePath\": \".\",\n"
              "      \"Root\": \".\",\n"
              "      \"Type\": \"library\"\n"
              "    }\n"
              "  ]\n"
              "}\n");
    PlugRegistry::GetInstance().RegisterPlugins(directory.string());
    require(!TfType::FindByName(kChosenTypeName).IsUnknown() && !TfType::FindByName(kOtherTypeName).IsUnknown(),
        "the fake downstream types are registered");
}

// The host's startup sequence after registration: the primary type is
// preferred, then the deferred dispatch check constructs OpenUSD's resolver.
ArResolver& constructPrimary()
{
    ArSetPreferredResolver(ovsr::kPrimaryResolverTypeName);
    const ovsr::StorageStatus verified = ovsr::verifyResolverDispatch();
    require(verified.ok(), "the deferred dispatch check passes: " + verified.message);
    ArResolver& resolver = ArGetResolver();
    require(TfType::Find(ArGetUnderlyingResolver()) == TfType::FindByName(ovsr::kPrimaryResolverTypeName),
        "the chained type is OpenUSD's primary resolver");
    return resolver;
}

// A storage over a fake bridge holding one remote layer.
struct RemoteFixture
{
    std::string remote;
    std::shared_ptr<ovsr::ResolverStorage> storage;
};

RemoteFixture makeRemoteFixture()
{
    RemoteFixture fixture;
    const std::string scheme = ovsr::defaultResolverOptions().remoteUriSchemes.front();
    fixture.remote = scheme + "://example.com/remote.usda";
    auto objects = std::make_shared<ovsr::test_support::ObjectMap>();
    (*objects)[fixture.remote] = ovsr::test_support::bytes("#usda 1.0\n\ndef \"Remote\"\n{\n}\n");
    auto created = ovsr::test_support::makeStorage(objects);
    require(created.ok() && created.storage, "the fake-bridge storage is created");
    fixture.storage = created.storage;
    return fixture;
}

// After OpenUSD has constructed the primary type, both overloads refuse a
// change with `Unavailable`, naming the downstream in use.
void requireLateCallsRefused(const std::string& currentTypeName)
{
    for (const std::string& name : { std::string(kChosenTypeName), std::string(kOtherTypeName),
             std::string("ArDefaultResolver") })
    {
        const ovsr::StorageStatus byType = ovsr::setPrimaryDownstreamResolver(TfType::FindByName(name));
        require(byType.code == ovsr::StorageErrorCode::Unavailable &&
                byType.message.find("'" + currentTypeName + "'") != std::string::npos,
            "after the first resolve, choosing " + name + " by TfType is Unavailable and names the downstream in use: "
                + byType.message);
        const ovsr::StorageStatus byName = ovsr::setPrimaryDownstreamResolver(name);
        require(byName.code == ovsr::StorageErrorCode::Unavailable,
            "after the first resolve, choosing " + name + " by name is Unavailable: " + byName.message);
    }
}

// The downstream is ArDefaultResolver: a local path resolves as with a stock
// instance, and no fake downstream is involved.
void requireDefaultDownstream(ArResolver& resolver, const std::filesystem::path& scratch, const std::string& when)
{
    const auto localPath = scratch / "local.usda";
    writeFile(localPath, "#usda 1.0\n");
    const std::unique_ptr<ArResolver> stock = ArCreateResolver(TfType::Find<ArDefaultResolver>());
    takeCalls();
    const ArResolvedPath resolved = resolver.Resolve(localPath.string());
    require(resolved && resolved == stock->Resolve(localPath.string()),
        when + ", a local path resolves to ArDefaultResolver's resolved path");
    require(resolver.CreateIdentifier("sub.usda", resolved) == stock->CreateIdentifier("sub.usda", resolved),
        when + ", a search-path identifier is created as ArDefaultResolver creates it");
    const auto calls = takeCalls();
    require(calls.empty(), when + ", no fake downstream receives a call");
    for (const auto& call : calls)
    {
        std::cerr << "  unexpected downstream call: " << call << '\n';
    }
}

void defaultScenario(const std::filesystem::path& scratch)
{
    ArResolver& resolver = constructPrimary();
    requireDefaultDownstream(resolver, scratch, "without the host API");

    const RemoteFixture remote = makeRemoteFixture();
    if (!remote.storage)
    {
        return;
    }

    // One context: the resolver's own object and an ArDefaultResolverContext
    // search path. Through it, a bare name resolves through the downstream
    // and a remote identifier through the storage.
    const auto searchDirectory = scratch / "search";
    std::filesystem::create_directories(searchDirectory);
    const auto barePath = searchDirectory / "bare.usda";
    writeFile(barePath, "#usda 1.0\n\ndef \"Bare\"\n{\n}\n");
    const ArResolverContext merged(std::vector<ArResolverContext>{
        ovsr::makeOpenUsdResolverContext(remote.storage, "merged"),
        ArResolverContext(ArDefaultResolverContext({ searchDirectory.string() })) });
    require(merged.Get<ovsr::OpenUsdResolverContext>() != nullptr && merged.Get<ArDefaultResolverContext>() != nullptr,
        "one ArResolverContext holds the resolver's context object and an ArDefaultResolverContext");
    {
        ArResolverContextBinder binder(merged);
        const std::unique_ptr<ArResolver> stock = ArCreateResolver(TfType::Find<ArDefaultResolver>());
        const ArResolvedPath bare = resolver.Resolve("bare.usda");
        require(bare && std::filesystem::equivalent(bare.GetPathString(), barePath),
            "a bare asset name resolves through the search path of the bound ArDefaultResolverContext");
        require(bare == stock->Resolve("bare.usda"),
            "the bare name resolves exactly as a stock ArDefaultResolver resolves it under the same binding");
        require(!resolver.Resolve("missing.usda"), "a bare name the search path does not hold resolves empty");

        const ArResolvedPath remoteResolved = resolver.Resolve(remote.remote);
        require(remoteResolved == ArResolvedPath(remote.remote),
            "the remote identifier resolves through the storage under the same binding");
        const auto asset = resolver.OpenAsset(remoteResolved);
        require(asset && asset->GetSize() > 0, "the remote identifier opens through the storage under the same binding");

        const ArResolverContext current = resolver.GetCurrentContext();
        const auto* ours = current.Get<ovsr::OpenUsdResolverContext>();
        const auto* theirs = current.Get<ArDefaultResolverContext>();
        require(ours != nullptr && ours->storage() == remote.storage,
            "the current context holds the resolver's context object with the bound storage");
        require(theirs != nullptr && theirs->GetSearchPath().size() == 1 &&
                std::filesystem::equivalent(theirs->GetSearchPath().front(), searchDirectory),
            "the current context holds the ArDefaultResolverContext with the bound search path");
    }

    // One stage composes a search-path sublayer and a remote sublayer
    // through the same context.
    const auto stageDirectory = scratch / "stage";
    std::filesystem::create_directories(stageDirectory);
    const auto rootPath = stageDirectory / "root.usda";
    writeFile(rootPath,
        "#usda 1.0\n(\n    subLayers = [\n        @bare.usda@,\n        @" + remote.remote
            + "@\n    ]\n)\n\ndef \"Root\"\n{\n}\n");
    {
        const UsdStageRefPtr stage = UsdStage::Open(rootPath.string(), merged);
        require(stage != nullptr, "a stage opens with the merged context");
        if (stage)
        {
            require(stage->GetPrimAtPath(SdfPath("/Bare")).IsValid(),
                "the stage composes a bare-name sublayer found on the ArDefaultResolverContext search path");
            require(stage->GetPrimAtPath(SdfPath("/Remote")).IsValid(),
                "the stage composes a remote sublayer served by the storage");
            const ArResolverContext stageContext = stage->GetPathResolverContext();
            const auto* stageSearchPath = stageContext.Get<ArDefaultResolverContext>();
            require(stageSearchPath != nullptr && stageSearchPath->GetSearchPath().size() == 1,
                "the stage keeps the ArDefaultResolverContext of the merged context");
        }
    }

    // The contexts the primary type creates merge the resolver's own object,
    // from the registered default storage, with ArDefaultResolver's part:
    // exactly what a stock instance creates, which for CreateDefaultContext
    // is no ArDefaultResolverContext at all in OpenUSD 25.11.
    ovsr::setDefaultResolverStorage(remote.storage);
    {
        const std::unique_ptr<ArResolver> stock = ArCreateResolver(TfType::Find<ArDefaultResolver>());
        const ArResolverContext created = resolver.CreateDefaultContext();
        const auto* ours = created.Get<ovsr::OpenUsdResolverContext>();
        require(ours != nullptr && ours->storage() == remote.storage,
            "CreateDefaultContext carries the resolver's context object with the default storage");
        const auto* theirs = created.Get<ArDefaultResolverContext>();
        const ArResolverContext stockCreated = stock->CreateDefaultContext();
        const auto* stockTheirs = stockCreated.Get<ArDefaultResolverContext>();
        require((theirs == nullptr) == (stockTheirs == nullptr) && (theirs == nullptr || *theirs == *stockTheirs),
            "CreateDefaultContext carries exactly ArDefaultResolver's part of a default context");

        const ArResolverContext forAsset = resolver.CreateDefaultContextForAsset(rootPath.string());
        const auto* oursForAsset = forAsset.Get<ovsr::OpenUsdResolverContext>();
        const auto* theirsForAsset = forAsset.Get<ArDefaultResolverContext>();
        const ArResolverContext stockForAssetContext = stock->CreateDefaultContextForAsset(rootPath.string());
        const auto* stockForAsset = stockForAssetContext.Get<ArDefaultResolverContext>();
        require(oursForAsset != nullptr && oursForAsset->storage() == remote.storage && theirsForAsset != nullptr &&
                stockForAsset != nullptr && *theirsForAsset == *stockForAsset,
            "CreateDefaultContextForAsset carries both objects, ArDefaultResolver's for the same asset path");
        // Bound, the created context's ArDefaultResolverContext (the asset's
        // directory) serves a bare name next to the asset.
        writeFile(stageDirectory / "sibling.usda", "#usda 1.0\n");
        ArResolverContextBinder binder(forAsset);
        const ArResolvedPath sibling = resolver.Resolve("sibling.usda");
        require(sibling && std::filesystem::equivalent(sibling.GetPathString(), stageDirectory / "sibling.usda"),
            "bound, the created context's ArDefaultResolverContext resolves a bare name next to the asset");
    }
    ovsr::setDefaultResolverStorage(nullptr);

    // Too late: the primary type exists, so the downstream is fixed.
    requireLateCallsRefused("ArDefaultResolver");
    requireDefaultDownstream(resolver, scratch, "after a refused late choice");
}

// The chosen fake downstream serves the forwarded calls and receives the
// bound context; a late change is refused and it keeps serving.
void requireChosenDownstreamServes(ArResolver& resolver, const std::string& when)
{
    const std::string unrouted = "unrouted/asset.usda";
    const std::string chosen = kChosenTypeName;
    takeCalls();
    require(resolver.Resolve(unrouted).GetPathString() == "/" + chosen + "/" + unrouted,
        when + ", Resolve of an unrouted identifier returns the chosen downstream's result");
    require(resolver.CreateIdentifier(unrouted) == chosen + ":" + unrouted,
        when + ", CreateIdentifier returns the chosen downstream's identifier");
    {
        ArResolverContextBinder binder(ArResolverContext(OvsHostTestContext{ "bound" }));
        const ArResolverContext currentContext = resolver.GetCurrentContext();
        const auto* current = currentContext.Get<OvsHostTestContext>();
        require(current != nullptr && current->tag == "bound",
            when + ", the bound context reaches the chosen downstream, which reads its own object from it");
    }
    const auto calls = takeCalls();
    require(countCalls(calls, chosen + " Resolve " + unrouted) == 1 &&
            countCalls(calls, chosen + " CreateIdentifier " + unrouted) == 1,
        when + ", the chosen downstream receives the forwarded calls");
    require(countCalls(calls, chosen + " BindContext bound") == 1 && countCalls(calls, chosen + " UnbindContext bound") == 1,
        when + ", the chosen downstream receives BindContext and UnbindContext");
    const bool otherInvolved = std::any_of(calls.begin(), calls.end(),
        [](const std::string& call) { return call.compare(0, std::string(kOtherTypeName).size(), kOtherTypeName) == 0; });
    require(!otherInvolved, when + ", no other downstream receives a call");
}

void byTypeScenario()
{
    const ovsr::StorageStatus chosen = ovsr::setPrimaryDownstreamResolver(TfType::FindByName(kChosenTypeName));
    require(chosen.ok(), "choosing the downstream by TfType before the first resolve succeeds: " + chosen.message);
    ArResolver& resolver = constructPrimary();
    requireChosenDownstreamServes(resolver, "chosen by TfType");

    const RemoteFixture remote = makeRemoteFixture();
    if (remote.storage)
    {
        ovsr::setDefaultResolverStorage(remote.storage);
        const ArResolverContext created = resolver.CreateDefaultContext();
        const auto* ours = created.Get<ovsr::OpenUsdResolverContext>();
        const auto* theirs = created.Get<OvsHostTestContext>();
        require(ours != nullptr && ours->storage() == remote.storage && theirs != nullptr &&
                theirs->tag == std::string(kChosenTypeName) + ":default",
            "CreateDefaultContext merges the resolver's context object with the chosen downstream's");
        ovsr::setDefaultResolverStorage(nullptr);
    }

    requireLateCallsRefused(kChosenTypeName);
    requireChosenDownstreamServes(resolver, "after a refused late change");
}

void byNameScenario()
{
    // The last choice before OpenUSD constructs the primary type stands, and
    // a refused call in between changes nothing.
    const ovsr::StorageStatus first = ovsr::setPrimaryDownstreamResolver(kOtherTypeName);
    require(first.ok(), "choosing a downstream by name before the first resolve succeeds: " + first.message);
    const ovsr::StorageStatus second = ovsr::setPrimaryDownstreamResolver(kChosenTypeName);
    require(second.ok(), "a second choice by name before the first resolve succeeds: " + second.message);
    const ovsr::StorageStatus unknown = ovsr::setPrimaryDownstreamResolver("OvsHostTestNoSuchResolver");
    require(unknown.code == ovsr::StorageErrorCode::InvalidArgument,
        "an unknown name is InvalidArgument: " + unknown.message);

    ArResolver& resolver = constructPrimary();
    requireChosenDownstreamServes(resolver, "chosen by name, the last choice before the first resolve");
    requireLateCallsRefused(kChosenTypeName);
    requireChosenDownstreamServes(resolver, "after a refused late change");
}

void errorsScenario(const std::filesystem::path& scratch)
{
    const auto expectInvalid = [](const ovsr::StorageStatus& status, const std::string& what) {
        require(status.code == ovsr::StorageErrorCode::InvalidArgument,
            what + " is InvalidArgument: " + status.message);
    };
    expectInvalid(ovsr::setPrimaryDownstreamResolver(std::string()), "an empty name");
    expectInvalid(ovsr::setPrimaryDownstreamResolver("OvsHostTestNoSuchResolver"), "an unknown name");
    expectInvalid(ovsr::setPrimaryDownstreamResolver(TfType()), "an unknown TfType");
    const TfType layerType = TfType::Find<SdfLayer>();
    require(!layerType.IsUnknown(), "SdfLayer is a registered type that is not an ArResolver");
    expectInvalid(ovsr::setPrimaryDownstreamResolver(layerType), "a TfType that does not derive from ArResolver");
    expectInvalid(ovsr::setPrimaryDownstreamResolver(layerType.GetTypeName()),
        "the name of a type that does not derive from ArResolver");
    const TfType primaryType = TfType::FindByName(ovsr::kPrimaryResolverTypeName);
    require(!primaryType.IsUnknown(), "the chained primary type is registered");
    expectInvalid(ovsr::setPrimaryDownstreamResolver(primaryType), "the chained primary type itself, by TfType");
    expectInvalid(ovsr::setPrimaryDownstreamResolver(ovsr::kPrimaryResolverTypeName),
        "the chained primary type itself, by name");

    // None of the refused calls chose anything.
    ArResolver& resolver = constructPrimary();
    requireDefaultDownstream(resolver, scratch, "after only refused choices");

    // A type no plugin declares. Registered with TfType only now: Ar reports a
    // plugin-less ArResolver type when it enumerates resolvers, which the
    // construction above has done.
    const TfType undeclared = TfType::Define<OvsHostTestUndeclaredDownstream, TfType::Bases<ArResolver>>();
    require(!undeclared.IsUnknown() && undeclared.IsA<ArResolver>() &&
            !PlugRegistry::GetInstance().GetPluginForType(undeclared),
        "an ArResolver type no plugin declares is registered with TfType");
    expectInvalid(ovsr::setPrimaryDownstreamResolver(undeclared), "an ArResolver type no plugin declares");
}

} // namespace

int main(int argc, char** argv)
{
    const std::string scenario = argc == 3 ? argv[2] : "";
    if (scenario != "default" && scenario != "by-type" && scenario != "by-name" && scenario != "errors")
    {
        std::cerr << "usage: " << argv[0] << " <resolver-plugin-resource-dir> default|by-type|by-name|errors\n";
        return EXIT_FAILURE;
    }
    const auto scratch =
        std::filesystem::temp_directory_path() / ("ovstorage-usd-resolver-host-api-primary-downstream-" + scenario);
    std::filesystem::remove_all(scratch);
    std::filesystem::create_directories(scratch);

    // A host registers the plugin before any OpenUSD use, with the dispatch
    // check deferred until the primary resolver and its downstream are chosen.
    const ovsr::StorageStatus registered = ovsr::registerResolverPlugin(argv[1], false);
    require(registered.ok(), "the resolver plugin registers before any OpenUSD use: " + registered.message);
    // The fake downstream types are defined in this executable, so every
    // scenario declares their plugin: Ar enumerates every ArResolver type.
    registerFakeDownstreams(scratch / "downstreams");

    if (scenario == "default")
    {
        defaultScenario(scratch);
    }
    else if (scenario == "by-type")
    {
        byTypeScenario();
    }
    else if (scenario == "by-name")
    {
        byNameScenario();
    }
    else
    {
        errorsScenario(scratch);
    }
    std::filesystem::remove_all(scratch);

    if (g_failures != 0)
    {
        std::cerr << g_failures << " host_api_primary_downstream " << scenario << " failure(s)\n";
        return EXIT_FAILURE;
    }
    std::cout << "host_api_primary_downstream " << scenario << " passed\n";
    return EXIT_SUCCESS;
}
