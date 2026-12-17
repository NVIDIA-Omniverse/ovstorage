// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include <pxr/pxr.h>
#include <pxr/base/plug/registry.h>
#include <pxr/usd/ar/resolver.h>
#include <pxr/usd/ar/resolverContextBinder.h>
#include <pxr/usd/ar/resolvedPath.h>
#include <pxr/usd/usd/stage.h>

#include "ovstorage_usd_resolver/identifier.hpp"
#include "ovstorage_usd_resolver/openusd_context.hpp"
#include "ovstorage_usd_resolver/openusd_host.hpp"
#include "ovstorage_usd_resolver/storage.hpp"
#include "support/fake_storage_bridge.hpp"
#include "support/stage_acceptance.hpp"

#include <cstdlib>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>
#include <utility>

PXR_NAMESPACE_USING_DIRECTIVE

namespace
{

using namespace ovstorage::usd_resolver;
using namespace ovstorage::usd_resolver::test_support;

int g_failures = 0;

void require(bool condition, const std::string& message)
{
    if (!condition)
    {
        ++g_failures;
        std::cerr << "FAIL: " << message << '\n';
    }
}

// Storage traces redact query values, collapsing rev=1 and rev=2. Capture
// the actual fake-provider request on the materializing thread, then correlate
// it with that thread's synchronous open_asset.end event. This keeps exact
// successful-open evidence without changing production trace redaction.
thread_local std::string g_materializedIdentifier;

class RecordingFakeStorageBridge final : public StorageBridge
{
public:
    explicit RecordingFakeStorageBridge(std::shared_ptr<ObjectMap> objects)
        : m_fake(std::move(objects))
    {
    }

    StorageCapabilities capabilities() const override
    {
        return m_fake.capabilities();
    }

    StorageStatResult stat(std::string_view identifier) override
    {
        return m_fake.stat(identifier);
    }

    StorageReadResult read(const StorageReadRequest& request) override
    {
        return m_fake.read(request);
    }

    StorageMaterializeResult materialize(std::string_view identifier) override
    {
        auto result = m_fake.materialize(identifier);
        g_materializedIdentifier = std::string(identifier);
        return result;
    }

    StorageWriteResult write(const StorageWriteRequest& request) override
    {
        return m_fake.write(request);
    }

private:
    FakeStorageBridge m_fake;
};

} // namespace

int main(int argc, char** argv)
{
    if (argc != 3)
    {
        std::cerr << "usage: " << argv[0]
                  << " <plugin-resource-directory> <scheme>\n";
        return EXIT_FAILURE;
    }

    const std::string prefix = std::string(argv[2]) + "://";
    const std::string root = prefix + "host.example/scenes/root.usda?rev=1";
    const std::string materials = prefix + "host.example/shared/materials.usda";
    const std::string queryLayer = prefix + "host.example/scenes/root.usda?rev=2";
    const std::string chair = prefix + "host.example/scenes/props/chair.usda?rev=7";

    auto objects = std::make_shared<ObjectMap>();
    (*objects)[root] = bytes(
        "#usda 1.0\n"
        "(\n"
        "    subLayers = [@/shared/materials.usda@, @?rev=2@]\n"
        ")\n"
        "def Xform \"World\"\n"
        "{\n"
        "    def Xform \"Props\" (\n"
        "        references = @./props/chair.usda?rev=7@\n"
        "    ) {}\n"
        "}\n");
    (*objects)[materials] = bytes(
        "#usda 1.0\n"
        "def Xform \"World\"\n"
        "{\n"
        "    def Xform \"FromRootRelative\" {}\n"
        "}\n");
    (*objects)[queryLayer] = bytes(
        "#usda 1.0\n"
        "def Xform \"World\"\n"
        "{\n"
        "    def Xform \"FromQueryOnly\" {}\n"
        "}\n");
    (*objects)[chair] = bytes(
        "#usda 1.0\n"
        "(defaultPrim = \"Chair\")\n"
        "def Xform \"Chair\"\n"
        "{\n"
        "    def Xform \"FromQueryBearing\" {}\n"
        "}\n");

    StageTraceRecorder trace;
    auto options = defaultResolverOptions();
    options.storageBridgeFactory = [objects]() {
        return std::make_unique<RecordingFakeStorageBridge>(objects);
    };
    options.traceSink = [&trace](const ResolverTraceEvent& event) {
        auto recorded = event;
        if (event.operation == "open_asset.begin")
        {
            g_materializedIdentifier.clear();
        }
        else if (event.operation == "open_asset.end")
        {
            const auto identifier = std::exchange(g_materializedIdentifier, {});
            if (!identifier.empty() &&
                redactIdentifierForDiagnostics(identifier) == event.identifier)
            {
                recorded.identifier = identifier;
            }
        }
        trace.record(recorded);
    };
    auto storage = createResolverStorage(std::move(options));
    require(storage.ok() && static_cast<bool>(storage.storage),
        "hierarchical-reference resolver storage is created");
    if (!storage.ok() || !storage.storage)
    {
        return EXIT_FAILURE;
    }

    PlugRegistry::GetInstance().RegisterPlugins(argv[1]);
    ArSetPreferredResolver(kPrimaryResolverTypeName);
    auto context = makeOpenUsdResolverContext(storage.storage, "hierarchical-reference-smoke");

    trace.clear();
    auto stage = UsdStage::Open(root, context, UsdStage::LoadAll);
    const auto observation = observeStage(stage, trace);
    printStageObservation(std::cout, observation);
    require(static_cast<bool>(stage), "hierarchical-reference stage opens");
    require(observation.rootIdentifier == root, "stage keeps the query-bearing root identifier");
    require(
        strictlyAccepts(observation, ExactStageSignature{
            { "/World", "/World/FromRootRelative", "/World/FromQueryOnly",
              "/World/Props", "/World/Props/FromQueryBearing" },
            { root, materials, queryLayer, chair },
            { root, materials, queryLayer, chair } }),
        "stage has the exact prim/layer/open signature and no failures");
    if (g_failures != 0)
    {
        for (const auto& event : trace.snapshot())
        {
            if (event.operation == "create_identifier.begin" ||
                event.operation == "create_identifier.end")
            {
                std::cerr << event.operation << " " << event.identifier << '\n';
            }
        }
    }

    // Exercise the public dispatcher, after observing the stage so these calls
    // cannot affect the exact composition trace interval.
    {
        ArResolverContextBinder binder(context);
        struct ReferenceCase
        {
            const char* reference;
            std::string expected;
        };
        const ReferenceCase cases[] = {
            { "/shared/materials.usda", materials },
            { "//other.example/shared/materials.usda",
              prefix + "other.example/shared/materials.usda" },
            { "?rev=2", queryLayer },
            { "#part", root + "#part" },
        };
        auto& resolver = ArGetResolver();
        const ArResolvedPath anchor(root);
        for (const auto& entry : cases)
        {
            const auto actual = resolver.CreateIdentifier(entry.reference, anchor);
            require(actual == entry.expected,
                std::string("dispatcher anchors ") + entry.reference +
                ": expected " + entry.expected + ", got " + actual);
            require(resolver.CreateIdentifierForNewAsset(entry.reference, anchor) == entry.expected,
                std::string("new asset keeps the same hierarchical join for ") + entry.reference);
        }
        // These anchors retain the primary's local handling of slash-prefixed paths.
        const std::string absolutePath = "/shared/materials.usda";
        for (const char* localOrUnrouted : { "file:///scenes/root.usda", "unserved://host/scenes/root.usda" })
        {
            require(resolver.CreateIdentifier(absolutePath, ArResolvedPath(localOrUnrouted)) ==
                    resolver.CreateIdentifier(absolutePath),
                std::string("the absolute path stays local under ") + localOrUnrouted);
        }
    }

    if (g_failures != 0)
    {
        std::cerr << g_failures << " hierarchical-reference smoke failure(s)\n";
        return EXIT_FAILURE;
    }
    std::cout << "hierarchical-reference smoke passed: " << argv[2] << '\n';
    return EXIT_SUCCESS;
}
