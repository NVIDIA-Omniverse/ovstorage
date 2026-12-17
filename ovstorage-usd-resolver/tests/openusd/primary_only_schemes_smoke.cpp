// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include <pxr/base/tf/errorMark.h>
#include <pxr/base/tf/type.h>
#include <pxr/base/vt/dictionary.h>
#include <pxr/usd/ar/assetInfo.h>
#include <pxr/usd/ar/defaultResolver.h>
#include <pxr/usd/ar/resolver.h>
#include <pxr/usd/ar/resolverContextBinder.h>
#include <pxr/usd/ar/resolverScopedCache.h>
#include <pxr/usd/ar/timestamp.h>
#include <pxr/usd/ar/writableAsset.h>
#include <pxr/usd/pcp/errors.h>
#include <pxr/usd/pcp/primIndex.h>
#include <pxr/usd/sdf/layer.h>
#include <pxr/usd/sdf/primSpec.h>
#include <pxr/usd/usd/editTarget.h>
#include <pxr/usd/usd/prim.h>
#include <pxr/usd/usd/stage.h>

#include "ovstorage_usd_resolver/identifier.hpp"
#include "ovstorage_usd_resolver/openusd_host.hpp"
#include "support/fake_storage_bridge.hpp"
#include "support/stage_acceptance.hpp"
#include "../support/platform.hpp"

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <initializer_list>
#include <iostream>
#include <iterator>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <utility>

PXR_NAMESPACE_USING_DIRECTIVE

namespace
{

using namespace ovstorage::usd_resolver;
using namespace ovstorage::usd_resolver::test_support;

int g_failures = 0;
constexpr char kExactKey[] = "s3://exact-bucket/scene//exact.usda";

void require(bool condition, const std::string& message)
{
    if (!condition)
    {
        ++g_failures;
        std::cerr << "FAIL: " << message << '\n';
    }
}

class FourSchemeBridge final : public StorageBridge
{
public:
    explicit FourSchemeBridge(std::shared_ptr<ObjectMap> objects) : inner(std::move(objects)) {}

    bool routesIdentifier(std::string_view id) const override
    {
        if (id.rfind("omniverse://server/Projects/", 0) == 0)
        {
            return true;
        }
        return inner.routesIdentifier(id) &&
            (id == kExactKey || id.rfind("s3://bucket/scene/", 0) == 0 ||
                id.rfind("https://example.com/layers/", 0) == 0 || id.rfind("hf://datasets/org/repo/", 0) == 0);
    }
    StorageCapabilities capabilities() const override { return inner.capabilities(); }
    bool canWriteRoute(std::string_view id) const override { return inner.canWriteRoute(id); }
    bool canWriteIfMatchRoute(std::string_view id) const override { return inner.canWriteIfMatchRoute(id); }
    bool canWriteNoOverwriteRoute(std::string_view id) const override { return inner.canWriteNoOverwriteRoute(id); }
    StorageRangeReadMode rangeReadModeForRoute(std::string_view id) const override
    {
        return inner.rangeReadModeForRoute(id);
    }
    std::optional<std::string> resolveOwningTargetForIdentifier(std::string_view id) const override
    {
        return inner.resolveOwningTargetForIdentifier(id);
    }
    StorageAddressRootsResult listAddressRoots() const override { return inner.listAddressRoots(); }
    StorageWriteAccessResult checkWriteAccess(std::string_view id) override { return inner.checkWriteAccess(id); }
    StorageStatResult stat(std::string_view id) override { return inner.stat(id); }
    StorageStatResult statExistence(std::string_view id) override { return inner.statExistence(id); }
    StorageStatResult statFields(std::string_view id, StorageStatFields fields) override
    {
        return inner.statFields(id, fields);
    }
    StorageReadResult read(const StorageReadRequest& request) override { return inner.read(request); }
    StorageMaterializeResult materialize(std::string_view id) override { return inner.materialize(id); }
    StorageWriteResult write(const StorageWriteRequest& request) override { return inner.write(request); }

    FakeStorageBridge inner;
};

StorageWithBridge makeRoutedStorage(ResolverOptions options, const std::shared_ptr<ObjectMap>& objects)
{
    StorageWithBridge out;
    options.storageBridgeFactory = [objects, capture = &out.bridge]() {
        auto bridge = std::make_unique<FourSchemeBridge>(objects);
        bridge->inner.setCanWrite(true);
        *capture = &bridge->inner;
        return bridge;
    };
    out.result = createResolverStorage(std::move(options));
    return out;
}

void checkRoutedLayer(ArResolver& resolver, const std::string& id, const ObjectMap& objects,
    const FakeStorageBridge& bridge)
{
    const auto directory = id.substr(0, id.rfind('/') + 1);
    const ArResolvedPath anchor(directory + "scene/root.usda:SDF_FORMAT_ARGS:target=default");
    require(resolver.CreateIdentifier(id) == id, id + " keeps its absolute identifier");
    require(resolver.CreateIdentifier("../textures/albedo.png", anchor) == directory + "textures/albedo.png",
        id + " joins a relative dependency without the anchor's SDF arguments");
    require(resolver.CreateIdentifierForNewAsset("./new.usda", ArResolvedPath(id)) == directory + "new.usda",
        id + " anchors a new asset in the same directory");

    const auto resolved = resolver.Resolve(id);
    require(resolved == ArResolvedPath(id), id + " resolves to itself");
    require(resolver.GetExtension(id + ":SDF_FORMAT_ARGS:target=default") == "usda",
        id + " reports the layer extension");
    const auto info = resolver.GetAssetInfo(id, resolved);
    const auto* url = info.resolverInfo.IsHolding<VtDictionary>()
        ? info.resolverInfo.UncheckedGet<VtDictionary>().GetValueAtPath("url") : nullptr;
    require(url && *url == VtValue(id), id + " reports its resolved URL in resolverInfo");

    // The fake objects have no mtime. Verify the invalid timestamp came from a routed stat.
    const auto stats = bridge.statCallCount();
    require(!resolver.GetModificationTimestamp(id, resolved).IsValid(), id + " has no modification timestamp");
    require(bridge.statCallCount() > stats, id + " queries bridge metadata for its timestamp");

    const auto asset = resolver.OpenAsset(resolved);
    require(asset && bytes(readAssetText(asset, id, require)) == objects.at(id),
        id + " opens with the bridge object's bytes");

    const ArResolvedPath newId(directory + "new.usda");
    std::string whyNot;
    const bool canWrite = resolver.CanWriteAssetToPath(newId, &whyNot);
    require(canWrite, newId.GetPathString() + " permits writes: " + whyNot);
    const auto writable = resolver.OpenAssetForWrite(newId, ArResolver::WriteMode::Replace);
    require(writable != nullptr, newId.GetPathString() + " opens for replacement");
    if (writable)
    {
        const std::string body = "#usda 1.0\n# written from " + id + "\n";
        require(writable->Write(body.data(), body.size(), 0) == body.size(), id + " writes the complete layer");
        require(writable->Close(), newId.GetPathString() + " commits successfully");
        const auto stored = objects.find(newId.GetPathString());
        require(stored != objects.end() && stored->second == bytes(body),
            newId.GetPathString() + " holds the exact bytes written through Ar");
    }
}

struct LayerEdit
{
    std::string identifier;
    SdfPath parent;
    TfToken name;
};

void checkStageWrites(const UsdStageRefPtr& stage, const ObjectMap& objects, std::initializer_list<LayerEdit> edits)
{
    const ObjectMap original = objects;
    for (const auto& edit : edits)
    {
        const auto parent = stage->GetPrimAtPath(edit.parent);
        require(static_cast<bool>(parent), edit.parent.GetString() + " exists on the composed stage");
        if (!parent)
        {
            continue;
        }
        const auto stack = parent.GetPrimStack();
        const auto spec = std::find_if(stack.begin(), stack.end(), [&](const SdfPrimSpecHandle& candidate) {
            return candidate->GetLayer()->GetIdentifier() == edit.identifier;
        });
        require(spec != stack.end(), edit.identifier + " supplies a prim spec for " + edit.parent.GetString());
        if (spec == stack.end())
        {
            continue;
        }
        // The composition node maps stage paths into the referenced layer's namespace.
        const auto node = parent.GetPrimIndex().GetNodeProvidingSpec(*spec);
        require(static_cast<bool>(node), edit.identifier + " has a contributing composition node");
        if (node)
        {
            stage->SetEditTarget(UsdEditTarget((*spec)->GetLayer(), node));
            const SdfPath path = edit.parent.AppendChild(edit.name);
            require(static_cast<bool>(stage->DefinePrim(path, TfToken("Scope"))), "author " + path.GetString());
        }
    }

    stage->Save();
    for (const auto& edit : edits)
    {
        const auto& stored = objects.at(edit.identifier);
        const std::string text(stored.begin(), stored.end());
        require(stored != original.at(edit.identifier) &&
                text.find("def Scope \"" + edit.name.GetString() + "\"") != std::string::npos,
            edit.identifier + " contains the saved " + edit.name.GetString() + " prim");
    }
}

} // namespace

int main(int argc, char** argv)
{
    if (argc != 2)
    {
        std::cerr << "usage: " << argv[0] << " <resource-dir>\n";
        return EXIT_FAILURE;
    }

    const auto registration = registerResolverPlugin(argv[1], false);
    require(registration.ok(), "register resolver plugin: " + registration.message);
    ArSetPreferredResolver(kPrimaryResolverTypeName);
    const auto dispatch = verifyResolverDispatch();
    require(dispatch.ok(), "verify primary dispatch: " + dispatch.message);
    require(TfType::FindByName("OvStorageUsdResolver").IsUnknown(), "the URI resolver type is absent");
    require(TfType::Find(ArGetUnderlyingResolver()).GetTypeName() == kPrimaryResolverTypeName,
        "the chained primary is OpenUSD's underlying resolver");
    const auto registered = ArGetRegisteredURISchemes();
    for (const std::string scheme : { "s3", "http", "https", "hf", "omniverse" })
    {
        require(std::find(registered.begin(), registered.end(), scheme) == registered.end(),
            scheme + " has no URI resolver registered");
    }
    if (g_failures)
    {
        return EXIT_FAILURE;
    }

    const std::string root = "s3://bucket/scene/root.usda";
    const std::string child = "https://example.com/layers/child.usda";
    const std::string ref = "hf://datasets/org/repo/ref.usda";
    const std::string ovLayer = "omniverse://server/Projects/ov.usda";
    const std::string sibling = "s3://bucket/scene/sibling.usda";
    const std::string unbound = "s3://bucket/scene/unbound-control.usda";
    auto objects = std::make_shared<ObjectMap>();
    (*objects)[root] = bytes(
        "#usda 1.0\n"
        "(subLayers = [@" + child + "@, @./sibling.usda@])\n"
        "def Xform \"Model\" (references = @" + ref + "@</Ref>) {}\n"
        "def Xform \"Project\" (references = @" + ovLayer + "@</OV>) {}\n");
    (*objects)[child] = bytes("#usda 1.0\ndef Xform \"Child\" {}\n");
    (*objects)[sibling] = bytes("#usda 1.0\ndef Xform \"Sibling\" {}\n");
    (*objects)[ref] = bytes("#usda 1.0\ndef Xform \"Ref\" {\n    def Mesh \"Mesh\" {}\n}\n");
    (*objects)[ovLayer] = bytes("#usda 1.0\ndef Xform \"OV\" {\n    def Scope \"Content\" {}\n}\n");
    (*objects)[unbound] = bytes("#usda 1.0\ndef Xform \"Unbound\" {}\n");
    (*objects)[kExactKey] = bytes("#usda 1.0\ndef Xform \"Exact\" {}\n");

    StageTraceRecorder trace;
    auto options = defaultResolverOptions();
    options.traceSink = trace.sink();
    const auto storage = makeRoutedStorage(options, objects);
    require(storage.ok(), "create four-scheme storage: " + storage.result.status.message);
    if (!storage.ok())
    {
        return EXIT_FAILURE;
    }
    const auto context = makeOpenUsdResolverContext(storage.result.storage, "four-scheme-stage");
    trace.clear();
    {
        const auto stage = UsdStage::Open(root, context);
        const auto observation = observeStage(stage, trace);
        const std::set<std::string> layers{ root, child, ref, ovLayer, sibling };
        const bool accepted = strictlyAccepts(observation, ExactStageSignature{
            { "/Child", "/Sibling", "/Model", "/Model/Mesh", "/Project", "/Project/Content" }, layers, layers });
        if (!accepted)
        {
            printStageObservation(std::cerr, observation);
        }
        require(accepted, "the primary composes and opens exactly the five fixture layers");
        if (accepted)
        {
            ArResolverContextBinder binder(context);
            checkStageWrites(stage, *objects, {
                { root, SdfPath("/Model"), TfToken("S3Edit") },
                { child, SdfPath("/Child"), TfToken("HttpsEdit") },
                { ref, SdfPath("/Model"), TfToken("HfEdit") },
                { ovLayer, SdfPath("/Project"), TfToken("OmniverseEdit") },
            });
        }
    }

    auto& resolver = ArGetResolver();
    const auto checkFormatArgsOnly = [&](const std::string& id) {
        const ArResolvedPath anchor(id + "?rev=2#part:SDF_FORMAT_ARGS:target=original");
        const std::string args = ":SDF_FORMAT_ARGS:target=preview";
        const std::string expected = id + "?rev=2" + args;
        require(resolver.CreateIdentifier(args, anchor) == expected,
            id + " inherits the anchor path and query with the reference's format arguments");
        require(resolver.CreateIdentifierForNewAsset(args, anchor) == expected,
            id + " inherits the same anchor path and query for a new asset");
        require(resolver.CreateIdentifier("", anchor).empty() && resolver.CreateIdentifierForNewAsset("", anchor).empty(),
            id + " keeps an empty reference empty");
    };
    checkFormatArgsOnly(root);
    {
        ArResolverContextBinder binder(context);
        checkFormatArgsOnly(root);
        checkFormatArgsOnly(ovLayer);
        for (const auto& id : { root, child, ref, ovLayer })
        {
            checkRoutedLayer(resolver, id, *objects, *storage.bridge);
        }
        const auto checkSpelling = [&](const std::string& authored, const std::string& canonical) {
            require(resolver.CreateIdentifier(authored) == canonical, authored + " creates the canonical identifier");
            const auto resolved = resolver.Resolve(authored);
            require(resolved == ArResolvedPath(canonical), authored + " resolves through the canonical route");
            const auto asset = resolved ? resolver.OpenAsset(resolved) : nullptr;
            require(asset && bytes(readAssetText(asset, authored, require)) == objects->at(canonical),
                authored + " opens the canonical object's bytes");
        };
        checkSpelling("S3://BUCKET/scene/./root.usda", root);
        checkSpelling("https://example.com/./layers/child.usda", child);
        checkSpelling("HF://DATASETS/org/repo/./ref.usda", ref);
        const std::string canonicalKey = normalizeIdentifier(kExactKey);
        require(canonicalKey != kExactKey && !storage.result.storage->routesIdentifier(canonicalKey),
            "only the double-slash provider key is routed");
        const ArResolvedPath exact(std::string(kExactKey) + ":SDF_FORMAT_ARGS:target=test");
        const auto exactAsset = resolver.OpenAsset(exact);
        require(exactAsset && bytes(readAssetText(exactAsset, kExactKey, require)) == objects->at(kExactKey),
            "a direct resolved open reads the exact provider key without its SDF arguments");
        require(resolver.GetAssetInfo(kExactKey, exact).version == FakeStorageBridge::fakeEtag(objects->at(kExactKey)),
            "an unscoped metadata read uses the same exact provider key");
        {
            const auto otherPrimary = ArCreateResolver(TfType::FindByName(kPrimaryResolverTypeName));
            const std::string authored = "s3://BUCKET/scene/root.usda";
            ArResolverScopedCache scope;
            require(otherPrimary && otherPrimary->GetAssetInfo(authored, ArResolvedPath(authored)).version ==
                    FakeStorageBridge::fakeEtag(objects->at(root)),
                "a second primary uses the thread's active stat scope to route the canonical key");
        }
        const std::string outsideRoot = "S3://BUCKET/scene/../outside.usda";
        require(resolver.CreateIdentifier(outsideRoot) == outsideRoot &&
                resolver.Resolve(outsideRoot) == ArResolvedPath("s3://bucket/outside.usda"),
            "outside a route, creation preserves the authored identifier and Resolve normalizes it for open");
        require(!resolver.IsContextDependentPath(outsideRoot), "an unrouted absolute core URL is context independent");
        require(resolver.GetExtension(outsideRoot + ":SDF_FORMAT_ARGS:target=test") == "usda",
            "an unrouted core URL reports the layer extension without SDF format arguments");

        const auto statsBefore = storage.bridge->statCallCount();
        const auto opensBefore = storage.bridge->materializeCallCount();
        const auto layer = SdfLayer::CreateAnonymous("missing-route.usda");
        const std::string outsideRef = "s3://bucket/outside.usda?token=fixture-secret";
        const std::string otherRef = "s3://other-bucket/outside.usda?token=fixture-secret";
        require(layer && layer->ImportFromString(
            "#usda 1.0\ndef Xform \"Model\" (references = @" + outsideRef + "@</Ref>) {}\n"
            "def Xform \"Other\" (references = @" + otherRef + "@</Ref>) {}\n"),
            "create references under two different missing roots");
        const auto partialStage = layer ? UsdStage::Open(layer, context) : UsdStageRefPtr{};
        require(static_cast<bool>(partialStage), "the root layer still opens with an unrouted reference");
        if (partialStage)
        {
            const auto errors = partialStage->GetCompositionErrors();
            std::set<std::string> expectedRefs{ outsideRef, otherRef };
            require(errors.size() == expectedRefs.size(), "each unrouted reference has a composition error");
            for (const auto& error : errors)
            {
                // Pcp records the authored URL separately from the resolver's diagnostic.
                const auto arc = std::dynamic_pointer_cast<PcpErrorInvalidAssetPath>(error);
                require(arc && expectedRefs.erase(arc->assetPath) == 1 &&
                        arc->messages.find("no storage route serves '" +
                            redactIdentifierForDiagnostics(arc->assetPath) + "'") != std::string::npos &&
                        arc->messages.find("fixture-secret") == std::string::npos,
                    "the reference error carries the missing-route cause and redacted identifier");
            }
        }
        TfErrorMark repeatedOpen;
        require(!resolver.OpenAsset(ArResolvedPath(outsideRef)) && repeatedOpen.IsClean(),
            "an immediate repeat open fails without reposting the missing-route diagnostic");
        require(storage.bridge->statCallCount() == statsBefore && storage.bridge->materializeCallCount() == opensBefore,
            "unrouted composition bypasses bridge stats and materialization");

        const ArResolvedPath outsideHttpsRoot("https://example.com/scenes/root.usda");
        require(!storage.result.storage->routesIdentifier(outsideHttpsRoot.GetPathString()),
            "the HTTPS anchor is outside the route");
        const auto joined = resolver.CreateIdentifier("/layers/child.usda", outsideHttpsRoot);
        require(joined == child && resolver.CreateIdentifierForNewAsset("/layers/child.usda", outsideHttpsRoot) == child,
            "a root-relative reference can join from outside the HTTPS route into it");
        const auto resolvedChild = resolver.Resolve(joined);
        const auto childAsset = resolvedChild ? resolver.OpenAsset(resolvedChild) : nullptr;
        require(childAsset && bytes(readAssetText(childAsset, joined, require)) == objects->at(child),
            "the joined HTTPS URL opens the routed child's bytes");

        const std::string absolute = "/tmp/override.usda";
        const ArResolvedPath ovAnchor(ovLayer);
        require(resolver.CreateIdentifier(absolute, ovAnchor) == resolver.CreateIdentifier(absolute),
            "a slash-prefixed local path stays local under a routed omniverse anchor");
        require(resolver.CreateIdentifierForNewAsset(absolute, ovAnchor) == resolver.CreateIdentifierForNewAsset(absolute),
            "a new slash-prefixed local asset stays local under a routed omniverse anchor");
    }

    // A present but never-opened layer cannot be served from Sdf's layer registry.
    const auto unboundCalls = storage.bridge->materializeCallCount();
    trace.clear();
    require(!UsdStage::Open(unbound), "a remote stage fails to open without a bound context");
    require(storage.bridge->materializeCallCount() == unboundCalls && trace.snapshot().empty(),
        "the unbound open never reaches storage");

    // The binder has expired and this process never installed default storage.
    const auto routes = storage.bridge->routesIdentifierCallCount();
    const auto checks = storage.bridge->writeAccessChecks().size();
    const auto writes = storage.bridge->writeCallCount();
    const ArResolvedPath unboundPath(unbound);
    std::string whyNot;
    require(!resolver.CanWriteAssetToPath(unboundPath, &whyNot) && !whyNot.empty(),
        "an unbound S3 write is refused with a reason");
    require(!resolver.OpenAssetForWrite(unboundPath, ArResolver::WriteMode::Replace),
        "an unbound S3 write cannot open an asset");
    require(storage.bridge->routesIdentifierCallCount() == routes && storage.bridge->writeAccessChecks().size() == checks &&
            storage.bridge->writeCallCount() == writes && trace.snapshot().empty(),
        "the unbound write never reaches storage");

    options.remoteUriSchemes = { "s3" };
    const auto narrowed = makeRoutedStorage(options, objects);
    require(narrowed.ok(), "create S3-only storage: " + narrowed.result.status.message);
    if (narrowed.ok())
    {
        ArResolverContextBinder binder(makeOpenUsdResolverContext(narrowed.result.storage, "s3-only"));
        require(static_cast<bool>(resolver.OpenAsset(resolver.Resolve(root))), "S3 still opens under narrowed storage");
        const auto calls = narrowed.bridge->materializeCallCount();
        const ArResolvedPath disabledAnchor("https://other.example/scenes/root.usda");
        const std::string reference = "//example.com/layers/child.usda";
        require(resolver.CreateIdentifier(reference, disabledAnchor) == child &&
                resolver.CreateIdentifierForNewAsset(reference, disabledAnchor) == child,
            "a disabled core scheme still joins an authority-relative reference for reads and writes");
        require(!resolver.Resolve(child), "narrowed storage does not resolve HTTPS");
        TfErrorMark disabledOpen;
        require(!resolver.OpenAsset(ArResolvedPath(child)) && disabledOpen.IsClean(),
            "narrowed storage quietly refuses a direct HTTPS open");
        require(narrowed.bridge->materializeCallCount() == calls, "disabled HTTPS never reaches materialization");

        narrowed.result.storage->close();
        TfErrorMark closedOpen;
        const std::string closedRef = "s3://bucket/outside.usda?token=fixture-secret";
        require(!resolver.OpenAsset(resolver.Resolve(closedRef)), "closed bound storage refuses a core URL");
        const auto error = closedOpen.GetBegin();
        require(error != closedOpen.GetEnd() &&
                error->GetCommentary().find("'s3://bucket/outside.usda?<redacted>': storage is closed") !=
                    std::string::npos,
            "opening on closed storage reports the closed cause even after a missing route for the same URL");
        closedOpen.Clear();
    }

    const auto tempRoot = std::filesystem::temp_directory_path() /
        ("ovstorage-primary-only-schemes-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    if (!std::filesystem::create_directory(tempRoot))
    {
        require(false, "local fixture directory is created");
        return EXIT_FAILURE;
    }
    const auto localPath = tempRoot / "child.usda";
    const std::string localText = "#usda 1.0\ndef Xform \"Local\" {}\n";
    {
        std::ofstream stream(localPath, std::ios::binary);
        stream << localText;
        stream.close();
        require(static_cast<bool>(stream), "local fixture is written");
    }
    trace.clear();
    const auto checkLocal = [&]() {
        const auto resolved = resolver.Resolve(localPath.string());
        require(static_cast<bool>(resolved), "local file resolves");
        const auto asset = resolver.OpenAsset(resolved);
        require(asset && readAssetText(asset, "local asset", require) == localText, "local file opens with its own bytes");
    };
    {
        const auto previousDirectory = std::filesystem::current_path();
        std::filesystem::current_path(tempRoot);
        const ArResolvedPath anchor("s3:/scene/root.usda");
        const std::string expected = "s3:/scene/child.usda";
        require(resolver.CreateIdentifier("./child.usda", anchor) == expected,
            "an unbound relative read keeps the single-slash S3 anchor");
        const auto writeId = resolver.CreateIdentifierForNewAsset("./child.usda", anchor);
        require(writeId == expected, "an unbound relative write keeps the single-slash S3 anchor");
        const auto writePath = resolver.ResolveForNewAsset(writeId);
        require(writePath == ArResolvedPath(expected), "the new asset destination stays remote");
        const auto writer = resolver.OpenAssetForWrite(writePath, ArResolver::WriteMode::Replace);
        require(!writer, "unbound Replace refuses the joined S3 destination");
        if (writer)
        {
            writer->Write("X", 1, 0);
            writer->Close();
        }
        std::filesystem::current_path(previousDirectory);
        require(std::distance(std::filesystem::directory_iterator(tempRoot), std::filesystem::directory_iterator()) == 1,
            "the refused Replace adds no files to the working directory");
    }
    {
        const auto cwd = tempRoot / "empty";
        std::filesystem::create_directory(cwd);
        const auto previousDirectory = std::filesystem::current_path();
        std::filesystem::current_path(cwd);
        ArDefaultResolver::SetDefaultSearchPath({ pathToUtf8(tempRoot) });
        const ArResolvedPath opaqueAnchor("s3:root.usda");
        const std::string fileRelative = "./child.usda";
        const auto id = resolver.CreateIdentifier(fileRelative, opaqueAnchor);
        require(id == fileRelative && resolver.CreateIdentifierForNewAsset(fileRelative, opaqueAnchor) == fileRelative,
            "an opaque core anchor preserves the explicit file-relative identifier for reads and writes");
        require(resolver.Resolve("child.usda") && !resolver.Resolve(id),
            "only the bare search name finds the child outside the working directory");
        ArDefaultResolver::SetDefaultSearchPath({});
        std::filesystem::current_path(previousDirectory);
    }
    checkLocal();
    {
        const auto stage = UsdStage::Open(localPath.string());
        // Sdf stores CreateIdentifier's result, including its platform-specific spelling.
        require(strictlyAccepts(observeStage(stage, trace), ExactStageSignature{
                    { "/Local" }, { resolver.CreateIdentifier(localPath.string()) }, {} }),
            "local stage composes without storage opens");
#ifndef _WIN32
        if (stage)
        {
            const auto saveDirectory = tempRoot / "saves";
            std::filesystem::create_directory(saveDirectory);
            const auto previousDirectory = std::filesystem::current_path();
            std::filesystem::current_path(saveDirectory);
            for (const std::string id : { "s3:scene.usda", "s3:/scene.usda" })
            {
                require(resolver.CreateIdentifierForNewAsset(id) == id && resolver.ResolveForNewAsset(id) == ArResolvedPath(id),
                    id + " keeps its scheme during new asset resolution");
                TfErrorMark mark;
                require(!stage->Export(id), id + " refuses export without storage");
                mark.Clear();
            }
            std::filesystem::current_path(previousDirectory);
            require(std::filesystem::is_empty(saveDirectory), "unserved core-scheme exports leave the directory empty");
        }
#endif
    }
    {
        ArResolverContextBinder binder(context);
        checkLocal();
    }
    require(trace.snapshot().empty(), "local file never enters the storage trace");
    std::filesystem::remove_all(tempRoot);
    if (g_failures)
    {
        return EXIT_FAILURE;
    }
    std::cout << "primary-only four-scheme stage read and write smoke passed\n";
    return EXIT_SUCCESS;
}
