// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Kit's startup order with the chained primary resolver type (D-0019), end to
// end through a stack the host builds. Compiled at C++17 against host.hpp and
// openusd_host.hpp, the way a C++17 host consumes them. One process, because
// OpenUSD chooses its primary resolver once. docs/primary-resolver-host-guide.md
// describes the same order for hosts.
//
//   1. The host registers the resolver plugin with the dispatch check
//      deferred, builds its one ovstorage stack (an HTTP provider over a
//      loopback origin) and adopts it with `createStorageForStack`.
//   2. It prefers the primary type, runs the deferred dispatch check (the
//      process's first `ArGetResolver()`), and binds one context holding the
//      resolver's context object and an `ArDefaultResolverContext` search
//      path around OVStage's instance creation. Instance creation captures
//      the bound context merged with the default context, as kit#612 does.
//   3. A population worker binds the captured context and opens a local
//      stage that references a routed remote layer, a relative local layer
//      and a bare-name layer on the search path, over an unknown-scheme
//      sublayer.
//   4. Each resolves through the right resolver: the remote layer through
//      the storage and the host's stack, the local layers through
//      `ArDefaultResolver` (the default downstream) exactly as a stock one
//      resolves them, and the unknown scheme stays absolute in identifier
//      creation and resolves through the downstream too, which resolves it
//      empty and reports one composition error. Nothing
//      but the remote layer reaches ovstorage.
//   5. The worker edits and saves the root layer. The saved layer keeps
//      every asset path in the form it was written.
//   6. A layer opened under the captured context still holds the storage
//      after the stage and the captured context are gone.

#include "ovstorage_usd_resolver/host.hpp"
#include "ovstorage_usd_resolver/openusd_host.hpp"

#include "openusd/support/stage_acceptance.hpp"
#include "support/local_http_server.hpp"
#include "support/platform.hpp"

#include "ovstorage.h"

#include <pxr/pxr.h>
#include <pxr/base/tf/type.h>
#include <pxr/usd/ar/defaultResolver.h>
#include <pxr/usd/ar/defaultResolverContext.h>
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
#include <iterator>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <thread>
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
    std::filesystem::create_directories(path.parent_path());
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream << text;
}

std::string readFile(const std::filesystem::path& path)
{
    std::ifstream stream(path, std::ios::binary);
    return { std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>() };
}

bool contains(const std::string& text, const std::string& part)
{
    return text.find(part) != std::string::npos;
}

// The host's one stack: ovstorage's HTTP provider over `rootUrl`, built with
// the same C-runtime copy the resolver links. Returns null on failure, with
// the reason in `message`.
ovstorage_layer_handle_t* buildHostStack(
    const std::filesystem::path& providerDirectory,
    const std::string& rootUrl,
    std::string& message)
{
    const std::string pluginPath =
        ovsr::test_support::pathToUtf8(providerDirectory / ovsr::test_support::providerLibraryName("http"));
    const std::string toml = "[ovstorage]\nroot = \"http\"\n\n[ovstorage.layers.http]\n\n"
                             "[[ovstorage.connections]]\nbackend_kind = \"http\"\nconfig = { root_url = \""
        + rootUrl + "\" }\n";
    ovstorage_error_t error{};
    ovstorage_plugin_t* plugin = nullptr;
    ovstorage_registry_t* registry = ovstorage_create_registry();
    ovstorage_stack_config_t* config = nullptr;
    ovstorage_layer_handle_t* handle = nullptr;
    auto status = ovstorage_load_plugin(pluginPath.c_str(), false, &plugin, &error);
    if (status == OVSTORAGE_STATUS_OK)
    {
        status = ovstorage_add_plugin_to_registry(registry, plugin, &error);
    }
    if (status == OVSTORAGE_STATUS_OK)
    {
        status = ovstorage_create_stack_config_from_toml_string(toml.c_str(), &config, &error);
    }
    if (status == OVSTORAGE_STATUS_OK)
    {
        status = ovstorage_build_stack_from_config_sync(config, registry, nullptr, &handle, &error);
    }
    if (status != OVSTORAGE_STATUS_OK)
    {
        message = error.message != nullptr ? error.message : "stack build failed";
        ovstorage_destroy_layer_handle(handle);
        handle = nullptr;
    }
    ovstorage_clear_error(&error);
    ovstorage_destroy_stack_config(config);
    // The stack keeps clones of the factories it resolved, which keep the
    // provider library mapped.
    ovstorage_destroy_registry(registry);
    ovstorage_destroy_plugin(plugin);
    return handle;
}

// What `ovstage_create_instance` does with the resolver context (kit#612):
// the context bound on the calling thread, merged with the resolver's
// default context, the bound objects winning per context type.
ArResolverContext captureLikeOvStageCreateInstance()
{
    ArResolver& resolver = ArGetResolver();
    return ArResolverContext(std::vector<ArResolverContext>{ resolver.GetCurrentContext(),
        resolver.CreateDefaultContext() });
}

} // namespace

int main(int argc, char** argv)
{
    if (argc != 3)
    {
        std::cerr << "usage: " << argv[0] << " <resolver-plugin-resource-dir> <ovstorage-provider-plugin-dir>\n";
        return EXIT_FAILURE;
    }
    const std::string resources = argv[1];
    const std::filesystem::path providerDirectory = argv[2];
    const auto scratch = std::filesystem::temp_directory_path()
        / ("ovstorage-usd-resolver-kit-shaped-primary-" + std::to_string(ovsr::test_support::processId()));
    std::filesystem::remove_all(scratch);

    // ------------------------------------------------------------------
    // 1. Plugin registration, then the host's stack and storage. Nothing
    //    here calls ArGetResolver().
    // ------------------------------------------------------------------
    const ovsr::StorageStatus registered = ovsr::registerResolverPlugin(resources, false);
    require(registered.ok(), "the resolver plugin registers before any OpenUSD use: " + registered.message);

    const std::string remotePayload =
        "#usda 1.0\n\ndef Xform \"RemoteAsset\"\n{\n    def Sphere \"RemoteLeaf\"\n    {\n    }\n}\n";
    ovsr::test_support::LocalHttpServer server("#usda 1.0\n", "#usda 1.0\n",
        ovsr::test_support::LocalHttpServer::ExtraObjects{ { "/remote.usda", remotePayload } });
    require(server.ok(), "the remote origin starts: " + server.error());
    const std::string rootUrl = "http://127.0.0.1:" + std::to_string(server.port()) + "/";
    const std::string remoteUrl = rootUrl + "remote.usda";

    std::string stackMessage;
    ovstorage_layer_handle_t* hostStack = buildHostStack(providerDirectory, rootUrl, stackMessage);
    require(hostStack != nullptr, "the host builds its one ovstorage stack: " + stackMessage);
    if (hostStack == nullptr)
    {
        return EXIT_FAILURE;
    }
    ovsr::test_support::StageTraceRecorder trace;
    auto options = ovsr::defaultResolverOptions();
    options.resolveVerifiesExistence = true; // OVStage treats a nonempty Resolve() as existence
    options.traceSink = trace.sink();
    auto created = ovsr::createStorageForStack(hostStack, std::move(options));
    require(created.ok() && created.storage, "the resolver adopts the host's stack: " + created.status.message);
    if (!created.storage)
    {
        ovstorage_destroy_layer_handle(hostStack);
        return EXIT_FAILURE;
    }
    std::shared_ptr<ovsr::ResolverStorage> storage = std::move(created.storage);

    // ------------------------------------------------------------------
    // 2. Primary type, dispatch check, merged context bound around OVStage's
    //    instance creation.
    // ------------------------------------------------------------------
    ArSetPreferredResolver(ovsr::kPrimaryResolverTypeName);
    const ovsr::StorageStatus verified = ovsr::verifyResolverDispatch();
    require(verified.ok(), "the deferred dispatch check passes: " + verified.message);
    require(TfType::Find(ArGetUnderlyingResolver()) == TfType::FindByName(ovsr::kPrimaryResolverTypeName),
        "the chained type is OpenUSD's primary resolver");
    const std::vector<std::string>& uriSchemes = ArGetRegisteredURISchemes();
    require(std::find(uriSchemes.begin(), uriSchemes.end(), "http") == uriSchemes.end(),
        "no URI resolver claims http, so the remote layer goes to the primary");
    require(std::find(uriSchemes.begin(), uriSchemes.end(), "dasset") == uriSchemes.end(),
        "no URI resolver claims dasset, so the unknown-scheme layer also goes to the primary");

    const auto searchDirectory = scratch / "search";
    const auto stageDirectory = scratch / "stage";
    const auto rootPath = stageDirectory / "root.usda";
    const auto localPath = stageDirectory / "local.usda";
    const auto sharedPath = searchDirectory / "shared.usda";
    const std::string unknownPath = "dasset://assets.example/unknown.usda";
    writeFile(localPath, "#usda 1.0\n\ndef Xform \"LocalAsset\"\n{\n}\n");
    writeFile(sharedPath, "#usda 1.0\n\ndef Xform \"SharedAsset\"\n{\n}\n");
    const std::string remoteReference = "@" + remoteUrl + "@</RemoteAsset>";
    const std::string localReference = "@./local.usda@</LocalAsset>";
    const std::string sharedReference = "@shared.usda@</SharedAsset>";
    const std::string unknownSublayer = "@" + unknownPath + "@";
    writeFile(rootPath,
        "#usda 1.0\n(\n    subLayers = [\n        " + unknownSublayer
            + "\n    ]\n)\n\n"
              "def Xform \"World\"\n{\n"
              "    def Xform \"Remote\" (\n        references = "
            + remoteReference
            + "\n    )\n    {\n    }\n\n"
              "    def Xform \"Local\" (\n        references = "
            + localReference
            + "\n    )\n    {\n    }\n\n"
              "    def Xform \"Shared\" (\n        references = "
            + sharedReference + "\n    )\n    {\n    }\n}\n");

    ArResolverContext captured;
    {
        const ArResolverContext hostContext(
            ovsr::makeContext(storage, "kit"), ArDefaultResolverContext({ searchDirectory.string() }));
        ArResolverContextBinder binder(hostContext);
        captured = captureLikeOvStageCreateInstance();
    }
    const auto* capturedOurs = captured.Get<ovsr::OpenUsdResolverContext>();
    const auto* capturedSearchPath = captured.Get<ArDefaultResolverContext>();
    require(capturedOurs != nullptr && capturedOurs->storage() == storage,
        "the captured context holds the resolver's context object with the host's storage");
    require(capturedSearchPath != nullptr && capturedSearchPath->GetSearchPath().size() == 1
            && std::filesystem::equivalent(capturedSearchPath->GetSearchPath().front(), searchDirectory),
        "the captured context holds the host's ArDefaultResolverContext search path");

    // ------------------------------------------------------------------
    // 3-5. Population on a worker thread: open, check, edit and save.
    // ------------------------------------------------------------------
    const auto stock = ArCreateResolver(TfType::Find<ArDefaultResolver>());
    trace.clear();
    // The worker only does OpenUSD work and records what it saw; the main
    // thread reports it after join(). Thread start and join order everything
    // the two threads share: the captured context, the stock resolver and the
    // results. The trace recorder and the HTTP server synchronize internally.
    std::vector<std::pair<bool, std::string>> workerChecks;
    std::ostringstream workerLog;
    SdfLayerRefPtr remoteLayer;
    std::thread worker([&]() {
        const auto check = [&](bool condition, std::string message) {
            workerChecks.emplace_back(condition, std::move(message));
        };
        ArResolverContextBinder binder(captured);
        ArResolver& resolver = ArGetResolver();
        // Passed as well as bound: a stage opened without a context composes
        // under the default context for its root layer, which would drop the
        // host's search path.
        UsdStageRefPtr stage = UsdStage::Open(rootPath.string(), captured, UsdStage::LoadAll);
        check(stage != nullptr, "the population worker opens the stage with the captured context");
        if (!stage)
        {
            return;
        }
        const ovsr::test_support::StageObservation observation = ovsr::test_support::observeStage(stage, trace);

        for (const char* prim : { "/World/Remote/RemoteLeaf", "/World/Local", "/World/Shared" })
        {
            check(stage->GetPrimAtPath(SdfPath(prim)).IsValid(), std::string("the stage composes ") + prim);
        }
        // A search-path layer keeps its bare name as its identifier.
        const std::set<std::string> expectedLayers = { rootPath.string(), localPath.string(), "shared.usda",
            remoteUrl };
        std::set<std::string> layers;
        for (const auto& identifier : observation.usedLayerIdentifiers)
        {
            if (identifier.rfind("anon:", 0) != 0)
            {
                layers.insert(identifier);
            }
        }
        check(layers == expectedLayers,
            "the stage uses exactly the root, local, search-path and remote layers, not the unknown-scheme one");
        if (layers != expectedLayers)
        {
            for (const auto& identifier : layers)
            {
                workerLog << "  used layer: " << identifier << '\n';
            }
        }

        // The primary serves the remote layer because the host's stack routes its URL.
        check(observation.successfulOpenIdentifiers == std::set<std::string>{ remoteUrl },
            "the storage opened the remote layer and nothing else");
        check(resolver.Resolve(remoteUrl) == ArResolvedPath(remoteUrl),
            "the remote identifier resolves through the storage");
        check(server.extraRequestCount("/remote.usda") > 0, "the host's stack fetched the remote layer");

        // The local layers: the primary type forwards them to its default
        // downstream, ArDefaultResolver, which resolves them exactly as a
        // stock instance does under the same binding.
        const ArResolvedPath rootResolved(rootPath.string());
        const std::string localIdentifier = resolver.CreateIdentifier("./local.usda", rootResolved);
        check(localIdentifier == stock->CreateIdentifier("./local.usda", rootResolved)
                && std::filesystem::equivalent(localIdentifier, localPath),
            "the relative local path anchors to the root layer as a stock ArDefaultResolver anchors it");
        const ArResolvedPath local = resolver.Resolve(localIdentifier);
        check(local && local == stock->Resolve(localIdentifier),
            "the anchored local layer resolves as a stock ArDefaultResolver resolves it");
        const ArResolvedPath shared = resolver.Resolve("shared.usda");
        check(shared && std::filesystem::equivalent(shared.GetPathString(), sharedPath)
                && shared == stock->Resolve("shared.usda"),
            "the bare name resolves through the captured search path as a stock ArDefaultResolver resolves it");

        // The unknown scheme: identifier creation keeps it absolute, where
        // ArDefaultResolver would anchor it as a relative path, and Resolve
        // goes to the downstream, which serves no such scheme and resolves it
        // empty, like a stock ArDefaultResolver.
        check(resolver.CreateIdentifier(unknownPath, rootResolved) == unknownPath,
            "identifier creation keeps the unrouted dasset:// sublayer absolute");
        check(!resolver.Resolve(unknownPath) && !stock->Resolve(unknownPath),
            "the unknown-scheme sublayer goes to the downstream, which resolves it empty");
        const bool unknownReported = observation.compositionErrorCount == 1
            && contains(observation.compositionErrors.front(), "unknown.usda");
        check(unknownReported, "the stage reports one composition error, for the unknown-scheme sublayer");
        if (!unknownReported)
        {
            ovsr::test_support::printStageObservation(workerLog, observation);
        }

        // Only the remote layer reached ovstorage.
        const auto events = trace.snapshot();
        const bool onlyRemote = std::all_of(events.begin(), events.end(),
            [&](const ovsr::ResolverTraceEvent& event) { return event.identifier == remoteUrl; });
        check(!events.empty() && onlyRemote, "every storage trace event names the remote layer");
        if (!onlyRemote)
        {
            for (const auto& event : events)
            {
                workerLog << "  trace: " << event.operation << ' ' << event.identifier << '\n';
            }
        }

        // Edit and save the root layer, as an application save does.
        trace.clear();
        stage->DefinePrim(SdfPath("/World/Edited"), TfToken("Xform"));
        check(stage->GetRootLayer()->Save(), "the root layer saves through the downstream");
        const auto saveEvents = trace.snapshot();
        check(std::all_of(saveEvents.begin(), saveEvents.end(),
                    [&](const ovsr::ResolverTraceEvent& event) { return event.identifier == remoteUrl; }),
            "saving the local root layer makes no ovstorage call for it");

        // Kept past the stage, as a layer another holder still has open.
        remoteLayer = SdfLayer::Find(remoteUrl);
        check(remoteLayer != nullptr, "the remote layer is in OpenUSD's layer registry while the stage is open");
    });
    worker.join();
    for (auto& [condition, message] : workerChecks)
    {
        require(condition, message);
    }
    std::cerr << workerLog.str();

    const std::string saved = readFile(rootPath);
    require(contains(saved, "def Xform \"Edited\""), "the saved root layer holds the edit");
    require(contains(saved, remoteReference), "the saved layer keeps the remote URL as written: " + remoteReference);
    require(contains(saved, localReference), "the saved layer keeps the relative local path as written");
    require(contains(saved, sharedReference), "the saved layer keeps the bare search-path name as written");
    require(contains(saved, unknownSublayer), "the saved layer keeps the unknown-scheme sublayer as written");
    require(!contains(saved, "dasset:/assets") && !contains(saved, stageDirectory.string())
            && !contains(saved, searchDirectory.string()),
        "the saved layer holds no anchored or absolute form of any asset path");
    if (g_failures != 0)
    {
        std::cerr << "saved root layer:\n" << saved << '\n';
    }

    // Lifetime: every context copy holds the storage, which holds the stack.
    // A layer stores a copy of the context it was opened under, so with the
    // stage and the captured context gone, the remote layer still holds the
    // storage until it is released too.
    captured = ArResolverContext();
    require(storage.use_count() > 1,
        "a layer opened under the captured context still holds the storage after the stage and the context are gone");
    remoteLayer.Reset();
    require(storage.use_count() == 1, "releasing the last such layer releases the storage's last OpenUSD reference");
    storage.reset();
    ovstorage_destroy_layer_handle(hostStack);
    std::filesystem::remove_all(scratch);

    if (g_failures != 0)
    {
        std::cerr << g_failures << " kit_shaped_primary_smoke failure(s)\n";
        return EXIT_FAILURE;
    }
    std::cout << "kit_shaped_primary_smoke: all checks passed\n";
    return EXIT_SUCCESS;
}
