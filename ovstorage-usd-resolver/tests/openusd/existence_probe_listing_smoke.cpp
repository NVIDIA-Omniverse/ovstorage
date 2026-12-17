// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Existence probes through a stack whose metadata cache answers them from
// directory listings (#422).
//
// The host's stack is ovstorage's `metadata_cache` over the S3 provider, a
// route that opts into list-backed stats, against a loopback S3-compatible
// server that counts the requests it gets. The storage is configured as Kit
// configures it: Resolve verifies existence, and no missing answer is kept
// (`resolveExistenceNegativeTtl` 0), so the resolver itself remembers nothing
// about a missing object.
//
// Each probe asks the stack for existence only, so the cache answers it,
// found or missing, from the parent directory's listing:
//
// - 100 `CreateIdentifier("OmniPBR.mdl", anchor)` calls (the MDL
//   look-here-first probe, #369) and 100 `Resolve` calls of present and
//   missing siblings, all anchored in one directory, reach the backend as
//   one listing of that directory and no stat. This holds for a directory
//   that lacks the module, where the identifier stays the bare name, and for
//   one that has it, where the identifier is the anchored one;
// - a bare MDL name searched under a remote default-search-path root (#391)
//   costs one listing of the root's directory, however often it is asked;
// - a cached listing supplies asset info and a timestamp without another
//   request. Scoped and unscoped asset info report the object's ETag. A
//   direct S3 HEAD supplies the same asset version and also carries S3's
//   distinct version id;
// - a stat requesting the S3 version id through a fresh metadata cache
//   reaches the backend as one HEAD because listing entries lack that field;
// - a scoped stage open with sibling sublayers needs only listings of their
//   shared directory and GetObject reads of the layers.
//
// Every directory here fits in one ListObjectsV2 page, which is what makes a
// listing one request. A directory the backend paginates costs one request
// per page; that is not covered.

#include "support/platform.hpp"

#include <pxr/pxr.h>
#include <pxr/base/plug/registry.h>
#include <pxr/base/tf/type.h>
#include <pxr/base/vt/dictionary.h>
#include <pxr/usd/ar/resolvedPath.h>
#include <pxr/usd/ar/resolver.h>
#include <pxr/usd/ar/resolverContextBinder.h>
#include <pxr/usd/ar/resolverScopedCache.h>
#include <pxr/usd/ar/assetInfo.h>
#include <pxr/usd/ar/timestamp.h>
#include <pxr/usd/sdf/layer.h>
#include <pxr/usd/usd/stage.h>

#include "ovstorage_usd_resolver/openusd_context.hpp"
#include "ovstorage_usd_resolver/openusd_host.hpp"
#include "ovstorage_usd_resolver/ovstorage_stack_bridge.hpp"
#include "ovstorage_usd_resolver/storage.hpp"
#include "support/local_s3_server.hpp"
#include "support/stage_acceptance.hpp"

#include "ovstorage_cxx17.hpp"

#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <map>
#include <memory>
#include <string>
#include <utility>

PXR_NAMESPACE_USING_DIRECTIVE

namespace
{

namespace ovsr = ovstorage::usd_resolver;
using ovsr::test_support::LocalS3Server;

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

constexpr const char* kBucket = "ovs-existence-probes";
constexpr int kCalls = 100;
constexpr int kStackSublayers = 12;

std::string numbered(const char* stem, int index, const char* extension)
{
    char digits[8];
    std::snprintf(digits, sizeof(digits), "%02d", index);
    return std::string(stem) + digits + extension;
}

std::string describe(const LocalS3Server::Counts& counts)
{
    std::string text = std::to_string(counts.list) + " listing(s), " + std::to_string(counts.head) + " stat(s), "
        + std::to_string(counts.get) + " object read(s), " + std::to_string(counts.other) + " other request(s)";
    for (const auto& [prefix, count] : counts.listByPrefix)
    {
        text += "; listed '" + prefix + "' x" + std::to_string(count);
    }
    for (const auto& [key, count] : counts.headByKey)
    {
        text += "; HEAD '" + key + "' x" + std::to_string(count);
    }
    for (const auto& [key, count] : counts.getByKey)
    {
        text += "; GET '" + key + "' x" + std::to_string(count);
    }
    for (const auto& line : counts.otherRequestLines)
    {
        text += "; other: " + line;
    }
    return text;
}

// The backend saw exactly one listing, of `prefix`, and nothing else.
void requireOneListing(const LocalS3Server& server, const std::string& prefix, const std::string& what)
{
    const auto counts = server.counts();
    const auto listed = counts.listByPrefix.find(prefix);
    require(counts.list == 1 && listed != counts.listByPrefix.end() && listed->second == 1,
        what + " reach the backend as one listing of '" + prefix + "': " + describe(counts));
    require(counts.head == 0, what + " reach the backend as no stat: " + describe(counts));
    require(counts.get == 0 && counts.other == 0, what + " make no other backend request: " + describe(counts));
}

void requireOneHead(const LocalS3Server& server, const std::string& key, const std::string& what)
{
    const auto counts = server.counts();
    require(counts.total() == 1 && counts.head == 1 && counts.headByKey.count(key) == 1,
        what + " sends exactly one HEAD for '" + key + "': " + describe(counts));
}

// Both stacks reach the same path-style S3 endpoint.
ovstorage_cxx17::Stack buildStack(
    ovstorage_cxx17::Registry& registry,
    const LocalS3Server& server,
    std::string& message,
    bool useMetadataCache = true)
{
    ovstorage_cxx17::ConnectionRequest connection("s3");
    connection.config("bucket", server.bucket())
        .config("region", "us-east-1")
        .config("endpoint", server.endpoint())
        .config("compatibility_profile", "minio");
    // The server checks no signature; the provider signs with what it is given.
    connection.credential("aws_access_key_id", "existence-probe-key")
        .credential("aws_secret_access_key", "existence-probe-secret");
    ovstorage_cxx17::StackBuilder builder;
    builder.add_layer(registry, "s3", "s3")
        .add_connection("s3", std::move(connection));
    if (useMetadataCache)
    {
        // The HTTP plugin follows the presigned GetObject returned by S3.
        builder.add_layer(registry, "redirects", "redirect_follower")
            .set_inner("redirects", "s3");
        builder.add_layer(registry, "metadata", "metadata_cache")
            // Keep listings for the duration of the smoke.
            .layer_config("metadata", "ttl_seconds", std::int64_t{ 600 })
            .set_inner("metadata", "redirects");
    }
    builder.set_root(useMetadataCache ? "metadata" : "s3");
    auto built = builder.build();
    if (!built)
    {
        message = "stack build failed: " + built.status().to_string();
        return {};
    }
    return std::move(built).value();
}

ovsr::ResolverStorageCreateResult buildStorage(ovstorage_cxx17::Stack stack, ovsr::ResolverTraceSink traceSink = {})
{
    ovsr::OvStorageBridgeOptions bridgeOptions;
    bridgeOptions.layerHandle = std::move(stack);
    auto options = ovsr::defaultResolverOptions();
    // Kit's settings: a nonempty Resolve() means the asset exists, and no
    // missing answer is remembered by the resolver.
    options.resolveVerifiesExistence = true;
    options.resolveExistenceNegativeTtl = std::chrono::milliseconds(0);
    options.traceSink = std::move(traceSink);
    options.storageBridgeFactory = ovsr::ovStorageBridgeFactory(std::move(bridgeOptions));
    return ovsr::createResolverStorage(std::move(options));
}

} // namespace

int main(int argc, char** argv)
{
    if (argc != 3)
    {
        std::cerr << "usage: " << argv[0] << " <resolver-plugin-resource-dir> <ovstorage-provider-plugin-dir>\n";
        return EXIT_FAILURE;
    }
    const std::string pluginResources = argv[1];
    const std::filesystem::path providerDirectory = argv[2];

    // Two scene directories, one with the MDL module next to the layer and
    // one without, each with 50 textures; and an MDL library directory that
    // serves as a remote search root.
    std::map<std::string, std::string> objects;
    const std::string sceneBytes = "#usda 1.0\n";
    for (const char* directory : { "scenes/with/", "scenes/without/" })
    {
        objects[std::string(directory) + "scene.usda"] = sceneBytes;
        for (int i = 0; i < kCalls / 2; ++i)
        {
            objects[directory + numbered("tex_", i, ".png")] = "texture";
        }
    }
    objects["scenes/with/OmniPBR.mdl"] = "mdl 1.0;\n";
    objects["mdl/OmniPBR.mdl"] = "mdl 1.0;\n";
    objects["mdl/nvidia/core_definitions.mdl"] = "mdl 1.0;\n";

    std::string stackRoot = "#usda 1.0\n(\n    subLayers = [\n";
    for (int i = 0; i < kStackSublayers; ++i)
    {
        const std::string name = numbered("Layer", i, "");
        const std::string file = name + ".usda";
        if (i != 0) stackRoot += ",\n";
        stackRoot += "        @./" + file + "@";
        objects["stack/" + file] = "#usda 1.0\ndef Xform \"" + name + "\"\n{\n}\n";
    }
    objects["stack/root.usda"] = stackRoot + "\n    ]\n)\n";
    LocalS3Server server(kBucket, std::move(objects));
    require(server.ok(), "the S3-compatible origin starts: " + server.error());
    if (!server.ok())
    {
        return EXIT_FAILURE;
    }
    const std::string root = std::string("s3://") + kBucket + "/";

    std::string message;
    auto registryResult = ovstorage_cxx17::Registry::create();
    require(static_cast<bool>(registryResult), "the host registry is created");
    if (!registryResult)
    {
        return EXIT_FAILURE;
    }
    auto registry = std::move(registryResult).value();
    for (const char* provider : { "s3", "cache", "http" })
    {
        const auto loaded = registry.load_plugin(
            ovsr::test_support::pathToUtf8(providerDirectory / ovsr::test_support::providerLibraryName(provider)));
        if (!loaded.ok())
        {
            std::cerr << "load_plugin(" << provider << ") failed: " << loaded.to_string() << '\n';
            return EXIT_FAILURE;
        }
    }
    auto stack = buildStack(registry, server, message);
    require(stack.valid(), "the host composes metadata_cache over the S3 route: " + message);
    if (!stack.valid())
    {
        return EXIT_FAILURE;
    }

    ovsr::test_support::StageTraceRecorder trace;
    auto created = buildStorage(std::move(stack), trace.sink());
    require(created.ok() && created.storage, "the stack-backed storage is created: " + created.status.message);
    if (!created.ok() || !created.storage)
    {
        return EXIT_FAILURE;
    }
    const std::shared_ptr<ovsr::ResolverStorage> storage = created.storage;
    require(storage->routesIdentifier(root + "scenes/with/scene.usda"), "the S3 route claims the scene's address");

    PlugRegistry::GetInstance().RegisterPlugins(pluginResources);
    ArSetPreferredResolver(ovsr::kPrimaryResolverTypeName);
    require(TfType::Find(ArGetUnderlyingResolver()).GetTypeName() == ovsr::kPrimaryResolverTypeName,
        "OpenUSD's primary resolver is the chained primary type");
    ovsr::setDefaultResolverStorage(storage);
    ArResolver& resolver = ArGetResolver();
    const ArResolverContextBinder binder(ovsr::makeOpenUsdResolverContext(storage, "existence-probe-listing"));

    // ------------------------------------------------------------------
    // 1. The MDL look-here-first probe and Resolve, anchored in one
    //    directory: one listing answers all 200 calls, found and missing.
    // ------------------------------------------------------------------
    struct Directory
    {
        std::string prefix;
        std::string expectedIdentifier;
        std::string label;
    };
    const Directory directories[] = {
        { "scenes/without/", "OmniPBR.mdl", "a directory without the module" },
        { "scenes/with/", root + "scenes/with/OmniPBR.mdl", "a directory with the module" },
    };
    for (const auto& directory : directories)
    {
        const std::string base = root + directory.prefix;
        const ArResolvedPath anchor(base + "scene.usda");
        server.resetCounts();

        int identifiersAsExpected = 0;
        std::string unexpectedIdentifier;
        for (int i = 0; i < kCalls; ++i)
        {
            const std::string identifier = resolver.CreateIdentifier("OmniPBR.mdl", anchor);
            if (identifier == directory.expectedIdentifier)
            {
                ++identifiersAsExpected;
            }
            else
            {
                unexpectedIdentifier = identifier;
            }
        }
        require(identifiersAsExpected == kCalls,
            "under " + directory.label + ", CreateIdentifier(\"OmniPBR.mdl\", anchor) returns '"
                + directory.expectedIdentifier + "' every time" +
                (unexpectedIdentifier.empty() ? std::string() : " (got '" + unexpectedIdentifier + "')"));

        int presentResolved = 0;
        int missingUnresolved = 0;
        for (int i = 0; i < kCalls / 2; ++i)
        {
            // Anchoring a non-MDL sibling makes no existence probe; only the
            // Resolve calls below do.
            const std::string present = resolver.CreateIdentifier(numbered("tex_", i, ".png"), anchor);
            const std::string missing = resolver.CreateIdentifier(numbered("absent_", i, ".png"), anchor);
            if (resolver.Resolve(present).GetPathString() == base + numbered("tex_", i, ".png"))
            {
                ++presentResolved;
            }
            if (resolver.Resolve(missing).IsEmpty())
            {
                ++missingUnresolved;
            }
        }
        require(presentResolved == kCalls / 2,
            "under " + directory.label + ", every present sibling resolves to its routed identifier");
        require(missingUnresolved == kCalls / 2,
            "under " + directory.label + ", every missing sibling resolves to nothing");

        requireOneListing(server, directory.prefix,
            std::to_string(kCalls) + " MDL CreateIdentifier calls and " + std::to_string(kCalls)
                + " Resolve calls under "
                + directory.label);
    }

    // ------------------------------------------------------------------
    // 2. A bare MDL name under a remote search root: the walk's probe and
    //    the Resolve of its hit are answered by one listing of the root.
    // ------------------------------------------------------------------
    {
        const auto status = ovsr::setDefaultSearchPath({ root + "mdl/" });
        require(status.ok(), "the remote search root is accepted: " + status.message);
        server.resetCounts();
        int found = 0;
        int missing = 0;
        for (int i = 0; i < kCalls; ++i)
        {
            if (resolver.Resolve("OmniPBR.mdl").GetPathString() == root + "mdl/OmniPBR.mdl")
            {
                ++found;
            }
            if (resolver.Resolve("Absent.mdl").IsEmpty())
            {
                ++missing;
            }
        }
        require(found == kCalls, "a bare MDL name under the remote search root resolves to it every time");
        require(missing == kCalls, "a bare MDL name under no root resolves to nothing every time");
        requireOneListing(server, "mdl/", std::to_string(2 * kCalls) + " Resolve calls of bare MDL names");
    }

    // ------------------------------------------------------------------
    // 3. Compare the asset version supplied by a cached listing and a direct
    //    HEAD for the same object in a versioned bucket.
    // ------------------------------------------------------------------
    const std::string key = "scenes/with/scene.usda";
    const std::string identifier = root + key;
    const ArResolvedPath resolved(identifier);
    const std::string etag = LocalS3Server::etagOf(key);
    const std::string sibling = root + "scenes/with/OmniPBR.mdl";
    require(resolver.Resolve(sibling).GetPathString() == sibling, "a sibling resolves from the folder listing");

    server.resetCounts();
    const ArAssetInfo listedInfo = resolver.GetAssetInfo(identifier, resolved);
    require(listedInfo.version == etag,
        "unscoped asset info reports the listed object's ETag: '" + listedInfo.version + "'");
    require(listedInfo.resolverInfo.IsHolding<VtDictionary>(), "the listed object has a resolverInfo dictionary");
    if (listedInfo.resolverInfo.IsHolding<VtDictionary>())
    {
        const auto& dict = listedInfo.resolverInfo.UncheckedGet<VtDictionary>();
        require(VtDictionaryGet<std::string>(dict, "etag", VtDefault = std::string()) == etag,
            "resolverInfo reports the listed object's ETag");
        const auto listedSize = VtDictionaryGet<std::int64_t>(dict, "size", VtDefault = -1);
        require(listedSize == static_cast<std::int64_t>(sceneBytes.size()),
            "resolverInfo reports the listed object's byte size");
    }
    require(resolver.GetModificationTimestamp(identifier, resolved).IsValid(), "the listed object has a timestamp");
    const auto listedCounts = server.counts();
    require(listedCounts.total() == 0,
        "unscoped asset info and timestamp use the cached listing: " + describe(listedCounts));

    {
        server.resetCounts();
        const ArResolverScopedCache scope;
        const std::string scopedKey = "scenes/with/" + numbered("tex_", 1, ".png");
        const std::string scopedIdentifier = root + scopedKey;
        const ArResolvedPath scopedPath = resolver.Resolve(scopedIdentifier);
        require(scopedPath.GetPathString() == scopedIdentifier, "a listed object resolves inside a cache scope");
        const auto info = resolver.GetAssetInfo(scopedIdentifier, scopedPath);
        require(info.version == LocalS3Server::etagOf(scopedKey),
            "scoped asset info reports the listed object's ETag: '" + info.version + "'");
        const auto counts = server.counts();
        require(counts.total() == 0, "scoped Resolve and asset info use the cached listing: " + describe(counts));
    }

    {
        auto directStack = buildStack(registry, server, message, /*useMetadataCache=*/false);
        require(directStack.valid(), "the direct S3 stack builds: " + message);
        if (!directStack.valid())
        {
            return EXIT_FAILURE;
        }
        const auto direct = buildStorage(std::move(directStack));
        require(direct.ok() && direct.storage, "the direct S3 storage is created: " + direct.status.message);
        if (!direct.ok() || !direct.storage)
        {
            return EXIT_FAILURE;
        }
        const ArResolverContextBinder directBinder(ovsr::makeOpenUsdResolverContext(direct.storage, "direct-s3"));
        server.resetCounts();
        const ArAssetInfo directInfo = resolver.GetAssetInfo(identifier, resolved);
        requireOneHead(server, key, "direct asset info");
        require(directInfo.version == etag && directInfo.version != LocalS3Server::versionIdOf(key),
            "direct asset info reports the object's ETag: '" + directInfo.version + "'");
        require(directInfo.version == listedInfo.version, "direct and listing-backed asset versions match");

        const auto stat = direct.storage->stat(identifier);
        require(stat.status.ok() && stat.metadata && stat.metadata->version == LocalS3Server::versionIdOf(key),
            "the direct storage stat carries the HEAD's S3 version id");
    }

    // ------------------------------------------------------------------
    // 4. Request the version id through a fresh metadata cache. S3 only
    //    supplies this field on a HEAD.
    // ------------------------------------------------------------------
    {
        auto control = buildStack(registry, server, message);
        require(control.valid(), "the control stack builds: " + message);
        if (control.valid())
        {
            server.resetCounts();
            ovstorage_cxx17::StatOptions options;
            options.fields = ovstorage_cxx17::InfoFields::version;
            const auto stat = control.stat(identifier, options);
            require(stat && stat.value().version() == LocalS3Server::versionIdOf(key),
                "the control stat reports the requested S3 version id");
            requireOneHead(server, key, "the version-only control stat");
        }
    }

    // ------------------------------------------------------------------
    // 5. Open a stage in a fresh folder inside a resolver cache scope.
    //    Concurrent sublayer opens can fetch the same listing more than once.
    // ------------------------------------------------------------------
    server.resetCounts();
    {
        const std::string rootLayer = root + "stack/root.usda";
        ovsr::test_support::ExactStageSignature expected;
        expected.usedLayerIdentifiers.insert(rootLayer);
        for (int i = 0; i < kStackSublayers; ++i)
        {
            const auto name = numbered("Layer", i, "");
            expected.primPaths.insert("/" + name);
            expected.usedLayerIdentifiers.insert(root + "stack/" + name + ".usda");
        }
        expected.successfulOpenIdentifiers = expected.usedLayerIdentifiers;

        const ArResolverScopedCache scope;
        trace.clear();
        const auto stage = UsdStage::Open(rootLayer);
        const auto observation = ovsr::test_support::observeStage(stage, trace);
        require(static_cast<bool>(stage), "the scoped S3 stage opens");
        const bool accepted = ovsr::test_support::strictlyAccepts(observation, expected);
        if (!accepted)
        {
            ovsr::test_support::printStageObservation(std::cerr, observation);
        }
        require(accepted, "the scoped S3 stage has the exact prim, layer and open sets with no failures");
    }
    const auto counts = server.counts();
    const std::string requests = describe(counts);
    require(counts.head == 0, "the scoped open sends no HEAD: " + requests);
    require(counts.list > 0 && counts.listByPrefix.size() == 1 && counts.listByPrefix.count("stack/") == 1,
        "the scoped open lists only 'stack/': " + requests);
    require(counts.other == 0, "the scoped open sends only listings and object reads: " + requests);
    require(counts.getByKey.size() == kStackSublayers + 1 && counts.getByKey.count("stack/root.usda") == 1,
        "the scoped open reads the root and exactly twelve other distinct keys: " + requests);
    for (int i = 0; i < kStackSublayers; ++i)
    {
        const std::string layer = numbered("stack/Layer", i, ".usda");
        require(counts.getByKey.count(layer) == 1, "the scoped open reads " + layer);
    }

    ovsr::setDefaultResolverStorage(nullptr);
    std::cout << "existence probe listing smoke: " << g_failures << " failure(s)\n";
    return g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
