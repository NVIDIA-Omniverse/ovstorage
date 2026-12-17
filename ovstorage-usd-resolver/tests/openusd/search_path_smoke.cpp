// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Proves the host-supplied search path for bare asset names
// (`setDefaultSearchPath`): a root layer with `subLayers = [@shared.usda@]`
// and no sibling `shared.usda` composes the first match from the host's
// directories in order, a search-path change at runtime is honoured by the
// next resolution, `PXR_AR_DEFAULT_SEARCH_PATH` keeps working after the
// host's entries, and a host that sets nothing sees OpenUSD's unchanged behavior. Every way a host
// opens USD is covered: a default-context open (with a registered default
// storage, as Kit does), an explicit `OpenUsdResolverContext` open, a
// `ScopedDefaultContext` open, and a direct `Resolve` under a bound context.
//
// Bare names are resolved by the primary resolver, never by this URI
// resolver, so the trace sink must not see them and no remote open happens.
// A stage held open across a change keeps its composed layer's file: Pcp
// compares identifiers, which do not change. Relative entries are made
// absolute when the call runs and returned verbatim by the getter.
//
// Run twice: with ArDefaultResolver as OpenUSD's primary resolver, and with
// `--primary`, the chained primary type, which resolves search-path names
// itself against a locked copy of the list (#389). Under the primary type the
// setter may also run while other threads resolve.
//
// `--routed-local` runs the primary type with a storage whose route claims
// every `file:` URL, as Kit's default StackConfig's `file` layer does, and
// the host explicitly selecting `LocalFormRouting::Route`. A bare name
// missing next to such a routed local anchor stays bare and composes from the
// host's search path, while a file of that name next to the layer, or one the
// route serves there, still wins (#417). A nested name, and a name under a
// package anchor, follow the same rule; a route that cannot say keeps the
// join.

#include <pxr/pxr.h>
#include <pxr/base/arch/env.h>
#include <pxr/base/plug/registry.h>
#include <pxr/base/tf/notice.h>
#include <pxr/base/tf/type.h>
#include <pxr/usd/ar/defaultResolver.h>
#include <pxr/usd/ar/defaultResolverContext.h>
#include <pxr/usd/ar/notice.h>
#include <pxr/usd/ar/resolver.h>
#include <pxr/usd/ar/resolverContextBinder.h>
#include <pxr/usd/sdf/layer.h>
#include <pxr/usd/sdf/zipFile.h>
#include <pxr/usd/usd/prim.h>
#include <pxr/usd/usd/stage.h>

#include "ovstorage_usd_resolver/openusd_context.hpp"
#include "ovstorage_usd_resolver/openusd_host.hpp"
#include "ovstorage_usd_resolver/storage.hpp"
#include "../support/platform.hpp"
#include "support/fake_storage_bridge.hpp"
#include "support/stage_acceptance.hpp"

#include <cstdlib>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <vector>

#if defined(_WIN32)
#    include <process.h>
#else
#    include <unistd.h>
#endif

PXR_NAMESPACE_USING_DIRECTIVE

namespace
{

namespace fs = std::filesystem;
namespace usd_resolver = ovstorage::usd_resolver;

int g_failures = 0;

// Records what `getDefaultSearchPath` returns from inside the synchronous
// `ArNotice::ResolverChanged` that the OpenUSD setter sends.
class ChangeListener : public TfWeakBase
{
public:
    ChangeListener()
    {
        m_key = TfNotice::Register(TfCreateWeakPtr(this), &ChangeListener::onChanged);
    }
    ~ChangeListener() { TfNotice::Revoke(m_key); }
    void onChanged(const ArNotice::ResolverChanged&)
    {
        ++count;
        seen = usd_resolver::getDefaultSearchPath();
    }
    int count = 0;
    std::vector<std::string> seen;

private:
    TfNotice::Key m_key;
};

// Calls the setter once from inside the notice the outer setter sends.
class ReentrantListener : public TfWeakBase
{
public:
    explicit ReentrantListener(std::vector<std::string> nested)
        : m_nested(std::move(nested))
    {
        m_key = TfNotice::Register(TfCreateWeakPtr(this), &ReentrantListener::onChanged);
    }
    ~ReentrantListener() { TfNotice::Revoke(m_key); }
    void onChanged(const ArNotice::ResolverChanged&)
    {
        ++notices;
        if (!nestedCalled)
        {
            nestedCalled = true;
            nestedOk = usd_resolver::setDefaultSearchPath(m_nested).ok();
        }
    }
    int notices = 0;
    bool nestedCalled = false;
    bool nestedOk = false;

private:
    std::vector<std::string> m_nested;
    TfNotice::Key m_key;
};

void require(bool condition, const std::string& message)
{
    if (!condition)
    {
        ++g_failures;
        std::cerr << "FAIL: " << message << '\n';
    }
}

// Per process, so concurrent runs never remove each other's fixtures.
fs::path fixtureRoot()
{
#if defined(_WIN32)
    const int processId = _getpid();
#else
    const int processId = getpid();
#endif
    return fs::temp_directory_path() / ("ovstorage-usd-resolver-search-path-smoke-" + std::to_string(processId));
}

void writeFile(const fs::path& path, const std::string& text)
{
    fs::create_directories(path.parent_path());
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream << text;
}

void writePrimLayer(const fs::path& path, const std::string& primName)
{
    writeFile(path, "#usda 1.0\ndef Xform \"" + primName + "\" {}\n");
}

// Windows may differ in separators and case, so compare files, not strings.
bool samePath(const std::string& actual, const fs::path& expected)
{
    std::error_code error;
    return !actual.empty() && fs::equivalent(fs::path(actual), expected, error) && !error;
}

std::string resolve(const std::string& assetPath)
{
    return ArGetResolver().Resolve(assetPath).GetPathString();
}

std::string describe(const std::vector<std::string>& values)
{
    std::string result = "[";
    for (const auto& value : values)
    {
        result += (result.size() > 1 ? ", " : "") + value;
    }
    return result + "]";
}

std::vector<std::string> strings(const std::vector<fs::path>& paths)
{
    std::vector<std::string> result;
    for (const auto& path : paths)
    {
        result.push_back(path.string());
    }
    return result;
}

class SearchPathFixture
{
public:
    explicit SearchPathFixture(usd_resolver::test_support::StageTraceRecorder& trace)
        : m_trace(trace)
    {
    }

    // Writes a fresh root layer: a stage opened after a change must not reuse
    // a root layer an earlier stage registered.
    fs::path newRoot()
    {
        const auto path = fixtureRoot() / "roots" / ("root" + std::to_string(++m_rootCount) + ".usda");
        writeFile(path, "#usda 1.0\n(\n    subLayers = [@shared.usda@]\n)\ndef Xform \"Root\" {}\n");
        return path;
    }

    // Requires the exact composed signature: the root plus the bare-name
    // sublayer, the expected source prim, no remote open, and the sublayer
    // read from `expectedShared`.
    void requireComposes(
        const UsdStageRefPtr& stage,
        const fs::path& rootPath,
        const std::string& expectedPrim,
        const fs::path& expectedShared,
        const std::string& label)
    {
        require(static_cast<bool>(stage), label + ": stage opens");
        if (!stage)
        {
            return;
        }
        const auto observation = usd_resolver::test_support::observeStage(stage, m_trace);
        usd_resolver::test_support::printStageObservation(std::cout, observation);
        require(
            usd_resolver::test_support::strictlyAccepts(
                observation,
                usd_resolver::test_support::ExactStageSignature{
                    { "/Root", expectedPrim },
                    { ArGetResolver().CreateIdentifier(rootPath.string()), "shared.usda" },
                    {} }),
            label + ": exact prim/layer signature with " + expectedPrim + " and no remote open");

        std::string sharedResolved;
        for (const auto& layer : stage->GetUsedLayers())
        {
            if (layer->GetIdentifier() == "shared.usda")
            {
                sharedResolved = layer->GetResolvedPath().GetPathString();
            }
        }
        require(
            samePath(sharedResolved, expectedShared),
            label + ": shared.usda is read from " + expectedShared.string() + " (got '" + sharedResolved + "')");
    }

private:
    usd_resolver::test_support::StageTraceRecorder& m_trace;
    int m_rootCount = 0;
};

} // namespace

// The primary type reads a locked copy of the list, so a setter may run while
// other threads create identifiers and resolve: each result is one whole
// list's answer, never a torn or empty one. `shared.usda` is in both
// directories; the anchor's directory holds none, so the identifier stays the
// bare search-path name.
//
// The readers and the setter must actually overlap, on any core count: every
// reader finishes one resolution before the setter starts, and the setter
// keeps alternating lists until the readers have done kOverlapResolutions
// more (at least kMinimumSwaps swaps; a time cap keeps a hang from waiting
// forever and fails the check).
void checkConcurrentResolution(const fs::path& dirA, const fs::path& dirB)
{
    constexpr int kReaders = 4;
    constexpr long kOverlapResolutions = 1000;
    constexpr int kMinimumSwaps = 400;
    constexpr auto kCap = std::chrono::seconds(60);

    const PXR_NS::ArResolvedPath anchor((dirA.parent_path() / "cwd" / "anchor.usda").string());
    std::atomic<bool> stop{ false };
    std::atomic<int> ready{ 0 };
    std::atomic<long> resolutions{ 0 };
    std::atomic<int> wrong{ 0 };
    std::string firstWrong;
    std::mutex wrongMutex;
    auto reader = [&]() {
        bool counted = false;
        while (!stop.load())
        {
            const std::string identifier = ArGetResolver().CreateIdentifier("shared.usda", anchor);
            const std::string resolved = ArGetResolver().Resolve(identifier).GetPathString();
            if (identifier != "shared.usda" ||
                (!samePath(resolved, dirA / "shared.usda") && !samePath(resolved, dirB / "shared.usda")))
            {
                if (wrong.fetch_add(1) == 0)
                {
                    std::lock_guard<std::mutex> lock(wrongMutex);
                    firstWrong = identifier + " -> " + resolved;
                }
            }
            resolutions.fetch_add(1);
            if (!counted)
            {
                counted = true;
                ready.fetch_add(1);
            }
        }
    };
    std::vector<std::thread> readers;
    for (int index = 0; index < kReaders; ++index)
    {
        readers.emplace_back(reader);
    }
    const auto deadline = std::chrono::steady_clock::now() + kCap;
    while (ready.load() < kReaders && std::chrono::steady_clock::now() < deadline)
    {
        std::this_thread::yield();
    }
    const bool started = ready.load() == kReaders;
    const long before = resolutions.load();
    int swaps = 0;
    while (started && std::chrono::steady_clock::now() < deadline &&
        (swaps < kMinimumSwaps || resolutions.load() - before < kOverlapResolutions))
    {
        usd_resolver::setDefaultSearchPath(swaps % 2 ? strings({ dirA }) : strings({ dirB }));
        ++swaps;
    }
    const long overlapped = resolutions.load() - before;
    stop = true;
    for (auto& thread : readers)
    {
        thread.join();
    }
    require(started, "every reader resolved once before the setter started");
    require(overlapped >= kOverlapResolutions,
        "readers resolved " + std::to_string(overlapped) + " times while the setter ran " + std::to_string(swaps) +
            " swaps (want at least " + std::to_string(kOverlapResolutions) + ")");
    require(wrong.load() == 0,
        "every concurrent identifier and resolution is one whole list's answer: " + std::to_string(wrong.load()) +
            " wrong, first '" + firstWrong + "'");
}

namespace
{

// A route that claims every `file:` URL, as Kit's default StackConfig's `file`
// layer with a `file:///` connection does, so every local form is routed. It
// serves the bytes the fixture puts in the object map under each file's
// `file:` URL, which is how a routed local layer is read. It also claims
// `claimed:` identifiers to distinguish those from unclaimed ambiguous POSIX
// filenames. A stat of a name holding `flaky` answers Unavailable: a route
// that cannot say.
class FileRoutingBridge final : public usd_resolver::StorageBridge
{
public:
    explicit FileRoutingBridge(std::shared_ptr<usd_resolver::test_support::ObjectMap> objects)
        : m_inner(std::move(objects))
    {
    }

    usd_resolver::StorageCapabilities capabilities() const override { return m_inner.capabilities(); }
    bool routesIdentifier(std::string_view identifier) const override
    {
        return identifier.substr(0, 5) == "file:" || identifier.substr(0, 8) == "claimed:";
    }
    usd_resolver::StorageStatResult stat(std::string_view identifier) override
    {
        if (identifier.find("flaky") != std::string_view::npos)
        {
            return { usd_resolver::StorageStatus::error(
                         usd_resolver::StorageErrorCode::Unavailable, "the route cannot say"),
                std::nullopt };
        }
        return m_inner.stat(identifier);
    }
    usd_resolver::StorageReadResult read(const usd_resolver::StorageReadRequest& request) override
    {
        return m_inner.read(request);
    }
    usd_resolver::StorageMaterializeResult materialize(std::string_view identifier) override
    {
        return m_inner.materialize(identifier);
    }
    usd_resolver::StorageWriteResult write(const usd_resolver::StorageWriteRequest& request) override
    {
        return m_inner.write(request);
    }

private:
    usd_resolver::test_support::FakeStorageBridge m_inner;
};

std::string readText(const fs::path& path)
{
    std::ifstream stream(path, std::ios::binary);
    std::ostringstream text;
    text << stream.rdbuf();
    return text.str();
}

// The resolved path of the used layer whose identifier is `identifier`.
std::string usedLayerResolvedPath(const UsdStageRefPtr& stage, const std::string& identifier)
{
    if (stage)
    {
        for (const auto& layer : stage->GetUsedLayers())
        {
            if (layer->GetIdentifier() == identifier)
            {
                return layer->GetResolvedPath().GetPathString();
            }
        }
    }
    return {};
}

// #417: under a routed local anchor, a search-path name follows
// ArDefaultResolver's look-here-first, as it does under an unrouted one. The
// primary type is OpenUSD's primary resolver and local forms are routed
// (main() names `LocalFormRouting::Route` before the first resolve).
int routedLocalScenario(const fs::path& root)
{
    const auto dirA = root / "routed" / "dirA";
    const auto scene = root / "routed" / "scene";
    const auto sibling = root / "routed" / "sibling";
    const std::string bareSublayer = "#usda 1.0\n(\n    subLayers = [@shared.usda@]\n)\ndef Xform \"Root\" {}\n";
    writePrimLayer(dirA / "shared.usda", "FromA");
    writePrimLayer(dirA / "folder-or-file.usda", "FileInA");
    writeFile(scene / "root.usda", bareSublayer);
    writeFile(scene / "served-root.usda",
        "#usda 1.0\n(\n    subLayers = [@served.usda@]\n)\ndef Xform \"Root\" {}\n");
    fs::create_directories(scene / "folder-or-file.usda");
    writeFile(sibling / "root.usda", bareSublayer);
    writePrimLayer(sibling / "shared.usda", "FromSibling");
    // A nested search-path name, found only in the search directory.
    writePrimLayer(dirA / "sub" / "nested.usda", "NestedInA");
    // A name holding a character a `file:` URL path escapes.
    writePrimLayer(dirA / "100%.usda", "PercentInA");
    writePrimLayer(sibling / "100%.usda", "PercentInSibling");
    // Names a URL path reference escapes: `a%20b.usda` names `a b.usda`.
    writePrimLayer(sibling / "a b.usda", "SpacedInSibling");
    writePrimLayer(sibling / "100% done.usda", "MixedInSibling");
    // `a b.usda` only in the search directory, next to a file literally named
    // `a%20b.usda`: under a routed `file:` anchor the bare name must mean the
    // file the name next to the layer meant.
    writePrimLayer(dirA / "a b.usda", "SpacedInA");
    writePrimLayer(dirA / "a%20b.usda", "LiteralEscapeInA");
    // A file literally named as a reference with a URL fragment.
    writePrimLayer(dirA / "frag.usda#preview", "FragmentNamedInA");
#if !defined(_WIN32)
    // An ambiguous POSIX filename no route claims, only in the search directory.
    writePrimLayer(dirA / "look:v2.usda", "ColonNamedInA");
#endif
    // Decoys next to the scene layer that only a wrong probe finds (#429):
    // one that decodes `models%2Fv1/../shared.usda` before removing its dot
    // segments, and one that counts the empty segment in `sub//../shared.usda`.
    writePrimLayer(scene / "models" / "shared.usda", "ModelsDecoyInScene");
    writePrimLayer(scene / "sub" / "shared.usda", "SubDecoyInScene");
    // A package next to the scene layer whose root layer sublayers the bare
    // name: Sdf looks inside the package first, then anchors the name to the
    // package's outer path.
    const auto packageSource = root / "routed" / "package-source";
    writeFile(packageSource / "root.usda",
        "#usda 1.0\n(\n    subLayers = [@shared.usda@]\n)\ndef Xform \"PackagedRoot\" {}\n");
    {
        auto writer = SdfZipFileWriter::CreateNew((scene / "pkg.usdz").string());
        require(static_cast<bool>(writer) &&
                writer.AddFile((packageSource / "root.usda").string(), "root.usda") == "root.usda" && writer.Save(),
            "routed: the package next to the scene layer is written");
    }

    // The route serves every file above under its `file:` URL, and one more,
    // `scene/served.usda`, that is not on disk: an alias may serve a local
    // path from elsewhere.
    auto objects = std::make_shared<usd_resolver::test_support::ObjectMap>();
    for (const auto& path : { dirA / "shared.usda", dirA / "folder-or-file.usda", dirA / "sub" / "nested.usda",
             dirA / "100%.usda", scene / "root.usda", scene / "served-root.usda", scene / "pkg.usdz",
             sibling / "root.usda", sibling / "shared.usda", sibling / "100%.usda", sibling / "a b.usda",
             sibling / "100% done.usda", dirA / "a b.usda", dirA / "a%20b.usda", dirA / "frag.usda#preview" })
    {
        (*objects)[usd_resolver::test_support::fileUrl(path)] = usd_resolver::test_support::bytes(readText(path));
    }
    (*objects)[usd_resolver::test_support::fileUrl(scene / "served.usda")] =
        usd_resolver::test_support::bytes("#usda 1.0\ndef Xform \"Served\" {}\n");
    // The route also serves the folder's path, so only the folder rule (#400)
    // can leave that name bare.
    (*objects)[usd_resolver::test_support::fileUrl(scene / "folder-or-file.usda")] =
        usd_resolver::test_support::bytes("#usda 1.0\ndef Xform \"FolderServed\" {}\n");

    auto options = usd_resolver::defaultResolverOptions();
    options.storageBridgeFactory = [objects]() { return std::make_unique<FileRoutingBridge>(objects); };
    auto created = usd_resolver::createResolverStorage(std::move(options));
    require(created.ok() && static_cast<bool>(created.storage), "routed: the file-routing storage is created");
    if (!created.ok() || !created.storage)
    {
        return EXIT_FAILURE;
    }
    const auto storage = created.storage;
    // Kit lends its stack as the process default for unbound calls.
    usd_resolver::setDefaultResolverStorage(storage);
    require(storage->routesIdentifier(usd_resolver::test_support::fileUrl(scene / "root.usda")),
        "routed: the route claims a local layer's file: URL");
    require(usd_resolver::setDefaultSearchPath(strings({ dirA })).ok(), "routed: the host sets the search path");
    // The same route in a storage that verifies existence, as Kit's does:
    // the route is then asked through Resolve's cached probe.
    auto verifyingOptions = usd_resolver::defaultResolverOptions();
    verifyingOptions.resolveVerifiesExistence = true;
    verifyingOptions.storageBridgeFactory = [objects]() { return std::make_unique<FileRoutingBridge>(objects); };
    auto verifying = usd_resolver::createResolverStorage(std::move(verifyingOptions));
    require(verifying.ok() && static_cast<bool>(verifying.storage), "routed: the verifying storage is created");
    if (!verifying.ok() || !verifying.storage)
    {
        return EXIT_FAILURE;
    }

    ArResolver& resolver = ArGetResolver();
    const ArResolvedPath anchor = resolver.Resolve((scene / "root.usda").string());
    require(samePath(anchor.GetPathString(), scene / "root.usda"),
        "routed: the scene layer resolves to its native path: " + anchor.GetPathString());
    const auto joinedInScene = [&scene](const std::string& identifier, const char* name) {
        return fs::path(identifier).filename() == name && samePath(fs::path(identifier).parent_path().string(), scene);
    };

    // A bare name missing next to the routed native anchor stays bare and
    // resolves through the search path.
    const std::string bare = resolver.CreateIdentifier("shared.usda", anchor);
    require(bare == "shared.usda",
        "routed: a bare name missing next to a routed local anchor stays bare: " + bare);
    require(samePath(resolver.Resolve(bare).GetPathString(), dirA / "shared.usda"),
        "routed: the bare name resolves from the search directory: " + resolver.Resolve(bare).GetPathString());

#if !defined(_WIN32)
    // Normalizing a relative name can expose an ambiguous POSIX filename
    // (D-0019 item 3). Unclaimed, it must stay bare just like the plain spelling.
    require(!storage->routesIdentifier("look:v2.usda"), "routed: no route claims the ambiguous filename");
    for (const char* name : { "look:v2.usda", "sub/../look:v2.usda" })
    {
        const std::string identifier = resolver.CreateIdentifier(name, anchor);
        require(identifier == "look:v2.usda",
            std::string("routed: an unclaimed ambiguous filename stays bare: ") + name + " -> " + identifier);
        const std::string resolved = resolver.Resolve(identifier).GetPathString();
        require(samePath(resolved, dirA / "look:v2.usda"),
            std::string("routed: an unclaimed ambiguous filename resolves from the search directory: ") + name +
                " -> " + resolved);
    }
    const std::string colonArguments = ":SDF_FORMAT_ARGS:foo=a/../b";
    require(resolver.CreateIdentifier("sub/../look:v2.usda" + colonArguments, anchor) == "look:v2.usda" + colonArguments,
        "routed: an unclaimed ambiguous filename keeps its format arguments unchanged");
    // The ambiguous spelling is not a filename when a route claims it, or
    // when it belongs to a core scheme. Neither may escape the native join.
    require(storage->routesIdentifier("claimed:v2.usda"), "routed: a route claims the custom identifier");
    require(!storage->routesIdentifier("s3:v2.usda"), "routed: no route claims the core identifier");
    for (const char* tail : { "claimed:v2.usda", "s3:v2.usda" })
    {
        const std::string identifier = resolver.CreateIdentifier(std::string("sub/../") + tail, anchor);
        require(identifier == (scene / tail).generic_string(),
            std::string("routed: a normalized core or claimed identifier keeps its exact native join: ") + tail +
                " -> " + identifier);
    }
#endif

    // The stage composes the bare-name sublayer from the search directory.
    {
        const UsdStageRefPtr stage = UsdStage::Open((scene / "root.usda").string());
        require(stage && stage->GetPrimAtPath(SdfPath("/Root")) && stage->GetPrimAtPath(SdfPath("/FromA")),
            "routed: a bare-name sublayer composes from the host's search path");
        require(samePath(usedLayerResolvedPath(stage, "shared.usda"), dirA / "shared.usda"),
            "routed: shared.usda is read from the search directory: '" + usedLayerResolvedPath(stage, "shared.usda") +
                "'");
        require(stage && stage->GetCompositionErrors().empty(), "routed: the stage has no composition errors");
    }

    // A sibling of the same name still wins over the search path.
    {
        const ArResolvedPath siblingAnchor = resolver.Resolve((sibling / "root.usda").string());
        const std::string joined = resolver.CreateIdentifier("shared.usda", siblingAnchor);
        require(samePath(joined, sibling / "shared.usda"),
            "routed: a bare name present next to the routed local anchor is joined: " + joined);
        const UsdStageRefPtr stage = UsdStage::Open((sibling / "root.usda").string());
        require(stage && stage->GetPrimAtPath(SdfPath("/FromSibling")) && !stage->GetPrimAtPath(SdfPath("/FromA")),
            "routed: the sibling layer wins over the search directory");
    }

    // A name the route serves next to the layer, though not on disk, is
    // joined, and composes through the route.
    {
        const std::string served = resolver.CreateIdentifier("served.usda", anchor);
        require(fs::path(served).filename() == "served.usda" &&
                samePath(fs::path(served).parent_path().string(), scene),
            "routed: a name the route serves next to the layer is joined: " + served);
        const UsdStageRefPtr stage = UsdStage::Open((scene / "served-root.usda").string());
        require(stage && stage->GetPrimAtPath(SdfPath("/Served")),
            "routed: a sublayer the route serves next to the layer composes");
    }

    // A folder next to the layer is no asset (#400): the name stays bare and
    // resolves to the search directory's file.
    {
        const std::string folder = resolver.CreateIdentifier("folder-or-file.usda", anchor);
        require(folder == "folder-or-file.usda",
            "routed: a name whose anchored path is a folder stays bare: " + folder);
        require(samePath(resolver.Resolve(folder).GetPathString(), dirA / "folder-or-file.usda"),
            "routed: ... and resolves to the search directory's file");
    }

    // A route that cannot say (Unavailable) keeps the join, with or without
    // existence verification, as for an MDL module (#369): only NotFound
    // means missing, so a transient failure never rewrites an identifier.
    {
        const std::string flaky = resolver.CreateIdentifier("flaky.usda", anchor);
        require(joinedInScene(flaky, "flaky.usda"), "routed: a name the route cannot answer for keeps the join: " + flaky);
        const ArResolverContextBinder binder(usd_resolver::makeOpenUsdResolverContext(verifying.storage, "verifying"));
        const std::string verified = resolver.CreateIdentifier("flaky.usda", anchor);
        require(joinedInScene(verified, "flaky.usda"),
            "routed: ... and keeps it when the storage verifies existence: " + verified);
    }

    // A nested search-path name missing next to the layer stays bare too and
    // resolves from the search directory.
    {
        const std::string nested = resolver.CreateIdentifier("sub/nested.usda", anchor);
        require(nested == "sub/nested.usda",
            "routed: a nested search-path name missing next to the layer stays bare: " + nested);
        require(samePath(resolver.Resolve(nested).GetPathString(), dirA / "sub" / "nested.usda"),
            "routed: ... and resolves from the search directory: " + resolver.Resolve(nested).GetPathString());
    }

    // Under a package-relative anchor Ar hands the primary type the package's
    // outer path, after Sdf has looked inside the package. A name in neither
    // stays bare, so a routed package's root layer composes its bare-name
    // sublayer from the search directory.
    {
        const std::string packaged =
            resolver.CreateIdentifier("shared.usda", ArResolvedPath((scene / "pkg.usdz").string() + "[root.usda]"));
        require(packaged == "shared.usda",
            "routed: a name missing in and next to a packaged anchor stays bare: " + packaged);
        const UsdStageRefPtr stage = UsdStage::Open((scene / "pkg.usdz").string());
        require(stage && stage->GetPrimAtPath(SdfPath("/PackagedRoot")) && stage->GetPrimAtPath(SdfPath("/FromA")),
            "routed: a routed package's bare-name sublayer composes from the search directory");
        require(stage && stage->GetCompositionErrors().empty(), "routed: the package stage has no composition errors");
    }

    // The same rules under a routed local `file:` URL anchor, joined in its
    // URL form.
    {
        const ArResolvedPath urlAnchor(usd_resolver::test_support::fileUrl(scene / "root.usda"));
        const std::string fromUrl = resolver.CreateIdentifier("shared.usda", urlAnchor);
        require(fromUrl == "shared.usda", "routed: a bare name missing next to a routed file: anchor stays bare: " + fromUrl);
        const ArResolvedPath siblingUrlAnchor(usd_resolver::test_support::fileUrl(sibling / "root.usda"));
        const std::string siblingUrl = resolver.CreateIdentifier("shared.usda", siblingUrlAnchor);
        require(siblingUrl.rfind("file:", 0) == 0 &&
                samePath(resolver.Resolve(siblingUrl).GetPathString(), sibling / "shared.usda"),
            "routed: a bare name present next to a routed file: anchor is joined in the URL form: " + siblingUrl);
        const std::string servedUrl = resolver.CreateIdentifier("served.usda", urlAnchor);
        const std::string servedResolved = resolver.Resolve(servedUrl).GetPathString();
        require(servedUrl.rfind("file:", 0) == 0 && fs::path(servedResolved).filename() == "served.usda" &&
                samePath(fs::path(servedResolved).parent_path().string(), scene),
            "routed: a name the route serves next to a routed file: anchor is joined: " + servedUrl);
    }

    // A name holding `%` is joined to a routed `file:` anchor as a `file:` URL
    // path is encoded (`100%25.usda`), never with the literal `%`, which no
    // URL parser accepts: found next to the layer, and otherwise bare and
    // resolved from the search directory, as under a native anchor.
    {
        const std::string native = resolver.CreateIdentifier("100%.usda", anchor);
        require(native == "100%.usda", "routed: a name with % missing next to a routed native anchor stays bare: " + native);
        const ArResolvedPath urlAnchor(usd_resolver::test_support::fileUrl(scene / "root.usda"));
        const std::string missing = resolver.CreateIdentifier("100%.usda", urlAnchor);
        require(missing == "100%.usda", "routed: a name with % missing next to a routed file: anchor stays bare: " + missing);
        require(samePath(resolver.Resolve(missing).GetPathString(), dirA / "100%.usda"),
            "routed: ... and resolves from the search directory: " + resolver.Resolve(missing).GetPathString());
        const ArResolvedPath siblingUrlAnchor(usd_resolver::test_support::fileUrl(sibling / "root.usda"));
        const std::string present = resolver.CreateIdentifier("100%.usda", siblingUrlAnchor);
        require(present.rfind("file:", 0) == 0 && present.find("100%25.usda") != std::string::npos &&
                samePath(resolver.Resolve(present).GetPathString(), sibling / "100%.usda"),
            "routed: a name with % next to a routed file: anchor is joined, percent-encoded: " + present + " -> " +
                resolver.Resolve(present).GetPathString());
        // Under a routed `file:` anchor the reference is a URL path, as the
        // URI type joined it: a valid escape keeps its meaning, so
        // `a%20b.usda` opens `a b.usda` next to the layer, never a file named
        // `a%20b.usda` (`%2520`). In one reference, a `%` that starts no
        // valid escape is literal and a valid escape is decoded:
        // `100%%20done.usda` and the fully escaped `100%25%20done.usda` both
        // name `100% done.usda`.
        const std::string escaped = resolver.CreateIdentifier("a%20b.usda", siblingUrlAnchor);
        require(escaped.rfind("file:", 0) == 0 && escaped.find("a%20b.usda") != std::string::npos &&
                samePath(resolver.Resolve(escaped).GetPathString(), sibling / "a b.usda"),
            "routed: a valid %20 escape under a routed file: anchor names its sibling: " + escaped + " -> " +
                resolver.Resolve(escaped).GetPathString());
        const std::string mixed = resolver.CreateIdentifier("100%%20done.usda", siblingUrlAnchor);
        require(mixed.find("100%25%20done.usda") != std::string::npos &&
                samePath(resolver.Resolve(mixed).GetPathString(), sibling / "100% done.usda"),
            "routed: a literal % then a valid escape name 100% done.usda: " + mixed + " -> " +
                resolver.Resolve(mixed).GetPathString());
        const std::string fullyEscaped = resolver.CreateIdentifier("100%25%20done.usda", siblingUrlAnchor);
        require(fullyEscaped == mixed, "routed: the fully escaped spelling joins to the same URL: " + fullyEscaped);
    }

    // Under a routed `file:` anchor the bare name is the file the name next
    // to the layer meant: `a%20b.usda`, missing there, searches for
    // `a b.usda`, never a file literally named `a%20b.usda`.
    {
        const ArResolvedPath urlAnchor(usd_resolver::test_support::fileUrl(scene / "root.usda"));
        const std::string spaced = resolver.CreateIdentifier("a%20b.usda", urlAnchor);
        require(spaced == "a b.usda", "routed: an escaped name missing next to a routed file: anchor stays bare, decoded: " +
                spaced);
        require(samePath(resolver.Resolve(spaced).GetPathString(), dirA / "a b.usda"),
            "routed: ... and resolves to the search directory's a b.usda: " + resolver.Resolve(spaced).GetPathString());
        // Dot segments go before decoding, as in the probe's join:
        // `models%2Fv1` is one segment, so `models%2Fv1/../shared.usda` is
        // `shared.usda`, never `models/shared.usda`. A probe that decoded
        // first would find the decoy `scene/models/shared.usda` and join it.
        const std::string dotted = resolver.CreateIdentifier("models%2Fv1/../shared.usda", urlAnchor);
        require(dotted == "shared.usda", "routed: dot segments are removed before decoding: " + dotted);
        // An empty segment is dropped before `..` is applied, as the routed
        // engine and ArDefaultResolver's TfNormPath drop it: `sub//../shared.usda`
        // is `shared.usda` next to the layer, never the decoy
        // `scene/sub/shared.usda`, under a `file:` and a native anchor alike.
        const std::string doubled = resolver.CreateIdentifier("sub//../shared.usda", urlAnchor);
        require(doubled == "shared.usda", "routed: an empty segment before .. is dropped under a file: anchor: " + doubled);
        require(samePath(resolver.Resolve(doubled).GetPathString(), dirA / "shared.usda"),
            "routed: ... and resolves from the search directory: " + resolver.Resolve(doubled).GetPathString());
        const std::string doubledNative = resolver.CreateIdentifier("sub//../shared.usda", anchor);
        require(doubledNative == "shared.usda",
            "routed: an empty segment before .. is dropped under a native anchor: " + doubledNative);
        // A name that decodes to anything but a plain search-path name keeps
        // the URL join, exactly as the probe joined it: an absolute path, a
        // `../` form, a URL, a NUL, a `#` or `?` a remote search root would
        // read as a URL delimiter, or an escape left after decoding, which a
        // remote search root would decode again (`a%2520b.usda` names the
        // file `a%20b.usda`, never `a b.usda`).
        const std::string anchorUrl = urlAnchor.GetPathString();
        const std::string sceneUrl = anchorUrl.substr(0, anchorUrl.rfind('/') + 1);
        for (const auto& [name, tail] : std::vector<std::pair<std::string, std::string>> {
                 { "%2Fetc%2Fx.usda", "%2Fetc%2Fx.usda" },
                 { "%2E%2E%2Fx.usda", "%2E%2E%2Fx.usda" },
                 { "sub/../file%3A/x.usda", "file%3A/x.usda" },
                 { "%00x.usda", "%00x.usda" },
                 { "look%23v2.usda", "look%23v2.usda" },
                 { "look%3Fv2.usda", "look%3Fv2.usda" },
                 { "a%2520b.usda", "a%2520b.usda" } })
        {
            const std::string kept = resolver.CreateIdentifier(name, urlAnchor);
            require(kept == sceneUrl + tail,
                "routed: a name decoding to no plain search-path name keeps the URL join: " + name + " -> " + kept +
                    " (want " + sceneUrl + tail + ")");
        }
        // Under a native anchor, a name that normalizes to no relative name
        // keeps the join too: `sub/../file:/library/shared.usda` left bare
        // would be the absolute URL `file:/library/shared.usda`.
        const std::string urlShaped = resolver.CreateIdentifier("sub/../file:/library/shared.usda", anchor);
        require(urlShaped.rfind("file:", 0) != 0 && fs::path(urlShaped).filename() == "shared.usda" &&
                samePath(fs::path(urlShaped).parent_path().parent_path().parent_path().string(), scene),
            "routed: a name normalizing to a URL under a routed native anchor keeps the join: " + urlShaped);
        // Under a native anchor the name is a file name, escape and all.
        const std::string literal = resolver.CreateIdentifier("a%20b.usda", anchor);
        require(literal == "a%20b.usda" && samePath(resolver.Resolve(literal).GetPathString(), dirA / "a%20b.usda"),
            "routed: under a routed native anchor the escape is literal: " + literal);
    }

    // A raw `?` or `#` under a routed `file:` anchor starts a query or a
    // fragment, so the name keeps the URI type's join and never reaches the
    // search directory, even where a file is literally named that way.
    {
        const ArResolvedPath urlAnchor(usd_resolver::test_support::fileUrl(scene / "root.usda"));
        const std::string fragment = resolver.CreateIdentifier("frag.usda#preview", urlAnchor);
        require(fragment.rfind("file:", 0) == 0 && fragment.find("frag.usda#preview") != std::string::npos,
            "routed: a reference with a fragment under a routed file: anchor keeps the URL join: " + fragment);
        const std::string query = resolver.CreateIdentifier("frag.usda?rev=2", urlAnchor);
        require(query.rfind("file:", 0) == 0 && query.find("frag.usda?rev=2") != std::string::npos,
            "routed: a reference with a query under a routed file: anchor keeps the URL join: " + query);
    }

    // Sdf format arguments are kept as written, never normalized with the
    // path: a `..` inside one must not swallow the layer name. The path part
    // alone is probed next to the layer and normalized.
    {
        const std::string withArguments = "x/../shared.usda:SDF_FORMAT_ARGS:foo=a/../b";
        const std::string arguments = ":SDF_FORMAT_ARGS:foo=a/../b";
        const std::string bareWithArguments = resolver.CreateIdentifier(withArguments, anchor);
        require(bareWithArguments == "shared.usda" + arguments,
            "routed: a bare name keeps its format arguments as written: " + bareWithArguments);
        const SdfLayerRefPtr layer = SdfLayer::FindOrOpen(bareWithArguments);
        require(layer && samePath(layer->GetRealPath(), dirA / "shared.usda"),
            "routed: ... and opens from the search directory: " + (layer ? layer->GetRealPath() : std::string("(none)")));
        const ArResolvedPath siblingAnchor = resolver.Resolve((sibling / "root.usda").string());
        const std::string joinedWithArguments = resolver.CreateIdentifier(withArguments, siblingAnchor);
        const bool keepsArguments = joinedWithArguments.size() > arguments.size() &&
            joinedWithArguments.compare(joinedWithArguments.size() - arguments.size(), arguments.size(), arguments) == 0;
        require(keepsArguments &&
                samePath(joinedWithArguments.substr(0, joinedWithArguments.size() - arguments.size()),
                    sibling / "shared.usda"),
            "routed: a name present next to the layer is joined with its format arguments as written: " +
                joinedWithArguments);
        const std::string fromUrl =
            resolver.CreateIdentifier(withArguments, ArResolvedPath(usd_resolver::test_support::fileUrl(scene / "root.usda")));
        require(fromUrl == "shared.usda" + arguments,
            "routed: under a routed file: anchor too, a bare name keeps its format arguments: " + fromUrl);
    }

    // Unchanged: a new asset, a `./` form and a UDIM pattern are joined, and
    // an MDL name missing next to the layer stays bare (#369).
    {
        const std::string newAsset = resolver.CreateIdentifierForNewAsset("shared.usda", anchor);
        require(joinedInScene(newAsset, "shared.usda"),
            "routed: a new asset under a routed local anchor is joined: " + newAsset);
        const std::string dotted = resolver.CreateIdentifier("./shared.usda", anchor);
        require(joinedInScene(dotted, "shared.usda"), "routed: a ./ form under a routed local anchor is joined: " + dotted);
        const std::string udim = resolver.CreateIdentifier("tiles.<UDIM>.png", anchor);
        require(joinedInScene(udim, "tiles.<UDIM>.png"),
            "routed: a UDIM pattern under a routed local anchor keeps its join: " + udim);
        // A UDIM tag in a directory component is a pattern too, as the URI
        // type reads one: joined, raw or percent-encoded.
        const std::string udimDirectory = resolver.CreateIdentifier("tiles/<UDIM>/albedo.png", anchor);
        require(udimDirectory != "tiles/<UDIM>/albedo.png" && fs::path(udimDirectory).filename() == "albedo.png" &&
                samePath(fs::path(udimDirectory).parent_path().parent_path().parent_path().string(), scene),
            "routed: a UDIM tag in a directory under a routed local anchor keeps its join: " + udimDirectory);
        const ArResolvedPath urlAnchor(usd_resolver::test_support::fileUrl(scene / "root.usda"));
        const std::string udimUrl = resolver.CreateIdentifier("tiles/%3CUDIM%3E/albedo.png", urlAnchor);
        require(udimUrl.rfind("file:", 0) == 0 && udimUrl.find("tiles/%3CUDIM%3E/albedo.png") != std::string::npos,
            "routed: an encoded UDIM tag in a directory under a routed file: anchor keeps its join: " + udimUrl);
        require(resolver.CreateIdentifier("OmniPBR.mdl", anchor) == "OmniPBR.mdl",
            "routed: an MDL name missing next to a routed local anchor stays bare");
    }

    usd_resolver::setDefaultSearchPath({});
    usd_resolver::setDefaultResolverStorage(nullptr);
    return g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}

} // namespace

int main(int argc, char** argv)
{
    // Before any Ar call: ArDefaultResolver reads the variable lazily, once.
    ArchSetEnv("PXR_AR_DEFAULT_SEARCH_PATH", (fixtureRoot() / "envDir").string(), true);

    // --primary: the whole proof under the chained primary type.
    // --race: only the concurrency check, under the primary type (the TSan leg).
    // --stock-setter: the primary type for a host that sets its search path
    //   only through OpenUSD's own setter.
    // --routed-local: the primary type with every local form routed (#417).
    const std::string mode = argc == 3 ? argv[2] : "";
    const bool race = mode == "--race";
    const bool stockSetter = mode == "--stock-setter";
    const bool routedLocal = mode == "--routed-local";
    const bool primary = mode == "--primary" || race || stockSetter || routedLocal;
    if (argc != 2 && !(argc == 3 && primary))
    {
        std::cerr << "usage: " << argv[0]
                  << " <plugin-resource-directory> [--primary|--race|--stock-setter|--routed-local]\n";
        return EXIT_FAILURE;
    }
    if (routedLocal)
    {
        // Opt into Route before OpenUSD constructs the primary type below.
        require(usd_resolver::setPrimaryLocalFormRouting(usd_resolver::LocalFormRouting::Route).ok(),
            "routed: local forms are routed");
    }

    const std::string pluginResourceDirectory = argv[1];
    const auto root = fixtureRoot();
    std::filesystem::remove_all(root);
    std::filesystem::create_directories(root);

    const auto dirA = root / "dirA";
    const auto dirB = root / "dirB";
    const auto envDir = root / "envDir";
    writePrimLayer(dirA / "shared.usda", "FromA");
    writePrimLayer(dirB / "shared.usda", "FromB");
    writePrimLayer(dirB / "only-b.usda", "OnlyB");
    // A folder in dirA named like a file in dirB.
    std::filesystem::create_directories(dirA / "folder-or-file.usda");
    writePrimLayer(dirB / "folder-or-file.usda", "FileInB");
    // A file in dirB named like a folder created in the working directory
    // below, and a layer whose sibling folder is named like dirB's file.
    writePrimLayer(dirB / "cwd-folder.usda", "CwdFolderFileInB");
    writePrimLayer(root / "anch" / "root.usda", "Anchor");
    std::filesystem::create_directories(root / "anch" / "folder-or-file.usda");
    writePrimLayer(dirB / "nvidia" / "nested.usda", "Nested");
    writePrimLayer(envDir / "shared.usda", "FromEnv");
    writePrimLayer(envDir / "env-only.usda", "EnvOnly");

    // Resolution looks in the current directory first; keep it empty.
    const auto originalDirectory = fs::current_path();
    const auto scratch = root / "cwd";
    fs::create_directories(scratch);
    fs::current_path(scratch);
    // A folder in the working directory, which ArDefaultResolver searches
    // first, named like dirB's file (#400).
    fs::create_directories(scratch / "cwd-folder.usda");

    usd_resolver::test_support::StageTraceRecorder trace;
    auto options = usd_resolver::defaultResolverOptions();
    options.storageBridgeFactory = []() {
        return std::make_unique<usd_resolver::test_support::FakeStorageBridge>(
            std::make_shared<usd_resolver::test_support::ObjectMap>());
    };
    options.traceSink = trace.sink();
    auto storage = usd_resolver::createResolverStorage(std::move(options));
    require(storage.ok() && static_cast<bool>(storage.storage), "test storage is created");
    if (!storage.ok() || !storage.storage)
    {
        fs::current_path(originalDirectory);
        return EXIT_FAILURE;
    }

    PlugRegistry::GetInstance().RegisterPlugins(pluginResourceDirectory);
    // Named either way: with no preference, OpenUSD picks the plugin's
    // primary type, the first registered type without URI schemes.
    ArSetPreferredResolver(primary ? usd_resolver::kPrimaryResolverTypeName : "ArDefaultResolver");
    const std::string primaryType = TfType::Find(ArGetUnderlyingResolver()).GetTypeName();
    std::cout << "primary resolver: " << primaryType << '\n';
    require(primaryType == (primary ? usd_resolver::kPrimaryResolverTypeName : "ArDefaultResolver"),
        "OpenUSD's primary resolver is the one this run tests: " + primaryType);
    if (race)
    {
        require(usd_resolver::setDefaultSearchPath(strings({ dirA })).ok(), "race: the host sets the search path");
        checkConcurrentResolution(dirA, dirB);
        fs::current_path(originalDirectory);
        return g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    if (routedLocal)
    {
        const int result = routedLocalScenario(root);
        fs::current_path(originalDirectory);
        std::error_code removeError;
        fs::remove_all(root, removeError);
        if (result != EXIT_SUCCESS || g_failures != 0)
        {
            std::cerr << g_failures << " routed-local search-path failure(s)\n";
            return EXIT_FAILURE;
        }
        std::cout << "routed-local search-path smoke passed\n";
        return EXIT_SUCCESS;
    }
    if (stockSetter)
    {
        // A host that never calls setDefaultSearchPath keeps OpenUSD's own
        // setter under the primary type, as before #389.
        ArDefaultResolver::SetDefaultSearchPath({ dirB.string() });
        require(samePath(resolve("only-b.usda"), dirB / "only-b.usda"),
            "stock setter only: only-b.usda resolves from its directory: " + resolve("only-b.usda"));
        require(samePath(resolve("shared.usda"), dirB / "shared.usda"),
            "stock setter only: shared.usda resolves from its directory, not the environment's");
        // ArDefaultResolver's own search stops at the working directory's
        // folder; the primary type then resolves nothing rather than the
        // folder (#400). It cannot search on: OpenUSD has no getter for the
        // list its own setter holds.
        require(resolve("cwd-folder.usda").empty(),
            "stock setter only: a folder in the working directory is not an asset: " + resolve("cwd-folder.usda"));
        fs::current_path(originalDirectory);
        return g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    // Default-context opens look like Kit's: the plugin's default context
    // overrides wrap this storage.
    usd_resolver::setDefaultResolverStorage(storage.storage);

    SearchPathFixture fixture(trace);
    // Opened under [dirA, dirB] and held across the change in (d).
    fs::path heldRoot;
    UsdStageRefPtr heldStage;

    // (a) Nothing set: OpenUSD's behavior, with the environment's entries.
    {
        require(usd_resolver::getDefaultSearchPath().empty(), "no host search path by default");
        require(resolve("only-b.usda").empty(), "nothing set: only-b.usda does not resolve");
        require(samePath(resolve("shared.usda"), envDir / "shared.usda"),
            "nothing set: shared.usda resolves from PXR_AR_DEFAULT_SEARCH_PATH");
        require(samePath(resolve("env-only.usda"), envDir / "env-only.usda"),
            "nothing set: env-only.usda resolves from PXR_AR_DEFAULT_SEARCH_PATH");
        const auto rootPath = fixture.newRoot();
        fixture.requireComposes(
            UsdStage::Open(rootPath.string()), rootPath, "/FromEnv", envDir / "shared.usda", "nothing set");
    }

    // (b) Order: the first host directory that has the name wins, and later
    // directories still serve names the earlier ones lack.
    {
        const auto status = usd_resolver::setDefaultSearchPath(strings({ dirA, dirB }));
        require(status.ok(), "setDefaultSearchPath([dirA, dirB]) succeeds: " + status.message);
        require(usd_resolver::getDefaultSearchPath() == strings({ dirA, dirB }),
            "getDefaultSearchPath returns the host entries in order: "
                + describe(usd_resolver::getDefaultSearchPath()));
        require(samePath(resolve("shared.usda"), dirA / "shared.usda"), "[dirA, dirB]: shared.usda resolves from dirA");
        require(samePath(resolve("only-b.usda"), dirB / "only-b.usda"), "[dirA, dirB]: only-b.usda resolves from dirB");
        // A directory is not an asset under the chained primary type: the
        // search goes past dirA's folder to dirB's file (ArDefaultResolver
        // stops at the folder).
        if (primary)
        {
            require(samePath(resolve("folder-or-file.usda"), dirB / "folder-or-file.usda"),
                "[dirA, dirB]: a folder of the same name does not shadow a later file: " + resolve("folder-or-file.usda"));
            require(samePath(resolve("cwd-folder.usda"), dirB / "cwd-folder.usda"),
                "[dirA, dirB]: a folder in the working directory does not shadow a later file: " +
                    resolve("cwd-folder.usda"));
            // Anchored to a layer whose sibling folder has the name: the
            // identifier stays bare and resolves through the search path.
            ArResolver& resolver = ArGetResolver();
            const ArResolvedPath anchor = resolver.Resolve((root / "anch" / "root.usda").string());
            require(static_cast<bool>(anchor), "the anchoring layer resolves");
            const std::string identifier = resolver.CreateIdentifier("folder-or-file.usda", anchor);
            require(identifier == "folder-or-file.usda",
                "[dirA, dirB]: a name whose anchored path is a folder stays bare: " + identifier);
            require(samePath(resolver.Resolve(identifier).GetPathString(), dirB / "folder-or-file.usda"),
                "[dirA, dirB]: the bare name resolves to the later file: " + resolver.Resolve(identifier).GetPathString());
            // The same under a `file:` URL anchor (lookHereFirst).
            const ArResolvedPath fileUrlAnchor(usd_resolver::test_support::fileUrl(root / "anch" / "root.usda"));
            const std::string fromUrl = resolver.CreateIdentifier("folder-or-file.usda", fileUrlAnchor);
            require(fromUrl == "folder-or-file.usda",
                "[dirA, dirB]: under a file: URL anchor a name whose anchored path is a folder stays bare: " + fromUrl);
            require(samePath(resolver.Resolve(fromUrl).GetPathString(), dirB / "folder-or-file.usda"),
                "[dirA, dirB]: ... and resolves to the later file: " + resolver.Resolve(fromUrl).GetPathString());
            // An explicit `./` keeps its anchoring and names its path, so the
            // folder it names resolves to that folder, as with
            // ArDefaultResolver. Only a search-path name skips a folder.
            const std::string dotted = resolver.CreateIdentifier("./folder-or-file.usda", anchor);
            require(samePath(dotted, root / "anch" / "folder-or-file.usda"),
                "[dirA, dirB]: ./name stays anchored to the layer: " + dotted);
            require(samePath(resolver.Resolve(dotted).GetPathString(), root / "anch" / "folder-or-file.usda"),
                "[dirA, dirB]: ./name naming a folder resolves to the folder: " +
                    resolver.Resolve(dotted).GetPathString());
        }
        // A nested search-path name, and one with Sdf format arguments, resolve
        // the same way under both primaries.
        require(samePath(resolve("nvidia/nested.usda"), dirB / "nvidia" / "nested.usda"),
            "[dirA, dirB]: a nested name resolves from dirB: " + resolve("nvidia/nested.usda"));
        {
            // A bound ArDefaultResolverContext's directories come before the
            // default search path, as in ArDefaultResolver.
            ArResolverContextBinder binder(ArResolverContext(ArDefaultResolverContext({ dirB.string() })));
            require(samePath(resolve("shared.usda"), dirB / "shared.usda"),
                "[dirA, dirB]: a bound ArDefaultResolverContext [dirB] wins over the default search path: " +
                    resolve("shared.usda"));
        }
        {
            const auto layer = SdfLayer::FindOrOpen("shared.usda:SDF_FORMAT_ARGS:review=389");
            require(layer && samePath(layer->GetRealPath(), dirA / "shared.usda"),
                "[dirA, dirB]: a name with format arguments opens from dirA: " +
                    (layer ? layer->GetRealPath() : std::string("(none)")));
        }
        // (e) The environment's entries follow the host's.
        require(samePath(resolve("env-only.usda"), envDir / "env-only.usda"),
            "[dirA, dirB]: env-only.usda still resolves from PXR_AR_DEFAULT_SEARCH_PATH");

        heldRoot = fixture.newRoot();
        heldStage = UsdStage::Open(heldRoot.string());
        fixture.requireComposes(heldStage, heldRoot, "/FromA", dirA / "shared.usda", "[dirA, dirB] default context");
    }

    // (c) Every way a host opens USD sees the list.
    {
        const auto explicitRoot = fixture.newRoot();
        fixture.requireComposes(
            UsdStage::Open(explicitRoot.string(), usd_resolver::makeOpenUsdResolverContext(storage.storage)),
            explicitRoot,
            "/FromA",
            dirA / "shared.usda",
            "[dirA, dirB] explicit OpenUsdResolverContext");

        const auto scopedRoot = fixture.newRoot();
        {
            usd_resolver::ScopedDefaultContext scope(storage.storage, "search-path");
            fixture.requireComposes(
                UsdStage::Open(scopedRoot.string()),
                scopedRoot,
                "/FromA",
                dirA / "shared.usda",
                "[dirA, dirB] ScopedDefaultContext");
        }

        ArResolverContextBinder binder(usd_resolver::makeOpenUsdResolverContext(storage.storage, "binder"));
        require(samePath(resolve("shared.usda"), dirA / "shared.usda"),
            "[dirA, dirB]: Resolve under a bound context finds dirA");
    }

    // (d) A search-path change at runtime is honoured by the next resolution
    // and stage open.
    {
        const auto status = usd_resolver::setDefaultSearchPath(strings({ dirB, dirA }));
        require(status.ok(), "setDefaultSearchPath([dirB, dirA]) succeeds: " + status.message);
        require(usd_resolver::getDefaultSearchPath() == strings({ dirB, dirA }),
            "getDefaultSearchPath reflects the change: " + describe(usd_resolver::getDefaultSearchPath()));
        require(samePath(resolve("shared.usda"), dirB / "shared.usda"), "[dirB, dirA]: shared.usda resolves from dirB");
        require(samePath(resolve("only-b.usda"), dirB / "only-b.usda"), "[dirB, dirA]: only-b.usda resolves from dirB");
        require(samePath(resolve("env-only.usda"), envDir / "env-only.usda"),
            "[dirB, dirA]: env-only.usda still resolves from PXR_AR_DEFAULT_SEARCH_PATH");

        const auto rootPath = fixture.newRoot();
        fixture.requireComposes(
            UsdStage::Open(rootPath.string()), rootPath, "/FromB", dirB / "shared.usda", "[dirB, dirA] after change");

        // The stage held open since (b) keeps its composed layer's file.
        fixture.requireComposes(
            heldStage, heldRoot, "/FromA", dirA / "shared.usda", "stage held open across the change");
        heldStage = nullptr;
    }

    // (g) Empty entries, and URI-shaped entries that are not remote search
    // roots (#391), are rejected before any state changes.
    {
        // The same rules hold whether or not the build advertises the scheme.
        require(!usd_resolver::supportsRemoteScheme(usd_resolver::defaultResolverOptions(), "x-ovs-unadvertised"),
            "x-ovs-unadvertised is not an advertised scheme");
        const std::vector<std::vector<std::string>> rejected = {
            { "https://user:secret@example.com/search/" },
            { dirA.string(), "" },
            { "x-ovs-unadvertised://user:secret@bucket/search/" },
            { dirA.string(), "file:///search/" },
            { dirA.string(), "https://example.com/search/?token=secret" },
            { "https://example.com/search/#secret" },
            { "omniverse:///search/" },
            { "omniverse:search/" },
            { "https://example.com/pack.usdz[inner]/" },
            { "s3://bucket/search:SDF_FORMAT_ARGS:a=b" },
        };
        for (const auto& entries : rejected)
        {
            const auto status = usd_resolver::setDefaultSearchPath(entries);
            require(status.code == usd_resolver::StorageErrorCode::InvalidArgument,
                "setDefaultSearchPath(" + describe(entries) + ") fails with InvalidArgument");
            require(status.message.find("secret") == std::string::npos,
                "rejection message redacts credentials: " + status.message);
            require(usd_resolver::getDefaultSearchPath() == strings({ dirB, dirA }),
                "rejected call leaves getDefaultSearchPath unchanged: " + describe(usd_resolver::getDefaultSearchPath()));
            require(samePath(resolve("shared.usda"), dirB / "shared.usda"),
                "rejected call leaves resolution unchanged");
            std::cout << "rejected " << describe(entries) << ": " << status.message << '\n';
        }
        {
            // A ResolverChanged listener calling the getter must neither
            // deadlock nor see the old list.
            ChangeListener listener;
            require(usd_resolver::setDefaultSearchPath({ dirA.string(), dirB.string() }).ok(),
                "set under listener");
            require(listener.count > 0, "ResolverChanged reached the listener");
            require(listener.seen == strings({ dirA, dirB }),
                "listener sees the new list: " + describe(listener.seen));
        }
        {
            // A listener may call the setter again on the same thread; the
            // nested call sends another notice, the listener's guard stops
            // the recursion, and the nested call's list wins.
            ReentrantListener listener(strings({ dirB, dirA }));
            require(usd_resolver::setDefaultSearchPath(strings({ dirA })).ok(), "set under re-entrant listener");
            require(listener.nestedCalled && listener.nestedOk, "nested setDefaultSearchPath from a listener succeeds");
            require(listener.notices == 2,
                "nested call re-notifies the listener once: " + std::to_string(listener.notices));
            require(usd_resolver::getDefaultSearchPath() == strings({ dirB, dirA }),
                "nested call's list is the getter's: " + describe(usd_resolver::getDefaultSearchPath()));
            require(samePath(resolve("shared.usda"), dirB / "shared.usda"),
                "nested call's list is the resolver's");
        }
        {
            // Concurrent setters neither deadlock nor leave the getter and
            // resolution disagreeing about which call ran last.
            auto hammer = [](const std::vector<std::string>& entries) {
                for (int iteration = 0; iteration < 200; ++iteration)
                {
                    usd_resolver::setDefaultSearchPath(entries);
                }
            };
            std::thread first(hammer, strings({ dirA }));
            std::thread second(hammer, strings({ dirB }));
            first.join();
            second.join();
            const auto last = usd_resolver::getDefaultSearchPath();
            require(last == strings({ dirA }) || last == strings({ dirB }),
                "concurrent setters leave one caller's list: " + describe(last));
            if (!last.empty())
            {
                require(samePath(resolve("shared.usda"), fs::path(last.front()) / "shared.usda"),
                    "concurrent setters leave getter and resolution consistent: " + describe(last));
            }
        }
        {
            // A remote root is accepted before any route serves it and kept in
            // the getter's list as written. ArDefaultResolver is given only the
            // local entries: it would take the URL for a directory under the
            // working directory. Clear the default so no storage serves these
            // unbound calls and the primary type skips the root too.
            usd_resolver::setDefaultResolverStorage(nullptr);
#if !defined(_WIN32)
            writePrimLayer(scratch / "s3:" / "bucket-391" / "search" / "absolutised.usda", "Absolutised");
#endif
            const std::vector<std::string> withRoot = { "s3://bucket-391/search", dirB.string(), dirA.string() };
            const auto status = usd_resolver::setDefaultSearchPath(withRoot);
            require(status.ok(), "a remote search root is accepted: " + status.message);
            require(usd_resolver::getDefaultSearchPath() == withRoot,
                "the getter returns the remote root as written: " + describe(usd_resolver::getDefaultSearchPath()));
            require(samePath(resolve("shared.usda"), dirB / "shared.usda"),
                "local entries after a remote root keep resolving: " + resolve("shared.usda"));
            require(resolve("absolutised.usda").empty(),
                "a remote root is never searched as a directory under the working directory: " +
                    resolve("absolutised.usda"));
            usd_resolver::setDefaultResolverStorage(storage.storage);
        }
        // A single-letter prefix is a Windows drive letter, not a URI scheme,
        // so drive-letter paths pass validation. Restore the list afterwards.
        for (const char* drive : { "C:\\search", "C:/search" })
        {
            const auto status = usd_resolver::setDefaultSearchPath({ drive });
            require(status.ok(), std::string("drive-letter entry is not URI-shaped: ") + drive);
        }
        require(usd_resolver::setDefaultSearchPath({ dirB.string(), dirA.string() }).ok(),
            "restore search path after drive-letter check");
        require(usd_resolver::getDefaultSearchPath() == strings({ dirB, dirA }),
            "restored list is the getter's: " + describe(usd_resolver::getDefaultSearchPath()));
        require(samePath(resolve("shared.usda"), dirB / "shared.usda"), "restored list drives resolution");
        require(samePath(resolve("env-only.usda"), envDir / "env-only.usda"),
            "environment entries still resolve after the restore");
        if (!primary)
        {
            // An extra primary-type instance (ArCreateResolver) does not make
            // the setter stop updating ArDefaultResolver while ArDefaultResolver
            // is OpenUSD's primary resolver.
            auto extra = ArCreateResolver(TfType::FindByName(usd_resolver::kPrimaryResolverTypeName));
            require(static_cast<bool>(extra), "an extra primary-type instance is created");
            require(usd_resolver::setDefaultSearchPath(strings({ dirA })).ok(), "set [dirA] beside the extra instance");
            require(samePath(resolve("shared.usda"), dirA / "shared.usda"),
                "with an extra primary-type instance alive, ArDefaultResolver still follows the setter: " +
                    resolve("shared.usda"));
            require(usd_resolver::setDefaultSearchPath({ dirB.string(), dirA.string() }).ok(),
                "restore search path after the extra-instance check");
        }
        if (primary)
        {
            checkConcurrentResolution(dirA, dirB);
            require(usd_resolver::setDefaultSearchPath({ dirB.string(), dirA.string() }).ok(),
                "restore search path after the concurrency check");
        }
    }

    // (f) Clearing restores the environment-only behavior.
    {
        const auto status = usd_resolver::setDefaultSearchPath({});
        require(status.ok(), "setDefaultSearchPath([]) succeeds: " + status.message);
        require(usd_resolver::getDefaultSearchPath().empty(), "cleared: getDefaultSearchPath is empty");
        require(resolve("only-b.usda").empty(), "cleared: only-b.usda no longer resolves");
        require(samePath(resolve("shared.usda"), envDir / "shared.usda"),
            "cleared: shared.usda resolves from PXR_AR_DEFAULT_SEARCH_PATH");
        require(samePath(resolve("env-only.usda"), envDir / "env-only.usda"),
            "cleared: env-only.usda resolves from PXR_AR_DEFAULT_SEARCH_PATH");

        const auto rootPath = fixture.newRoot();
        fixture.requireComposes(
            UsdStage::Open(rootPath.string()), rootPath, "/FromEnv", envDir / "shared.usda", "cleared");
    }

    // (i) A relative entry is made absolute when the call runs; the getter
    // returns it as written, so reapplying it after a working-directory
    // change searches the new directory. The current directory itself has no
    // shared.usda, so the search path decides.
    {
        const auto otherCwd = root / "cwd2";
        writePrimLayer(scratch / "rel" / "shared.usda", "FromRelCwd");
        writePrimLayer(otherCwd / "rel" / "shared.usda", "FromRelCwd2");

        const auto status = usd_resolver::setDefaultSearchPath({ "rel" });
        require(status.ok(), "setDefaultSearchPath([rel]) succeeds: " + status.message);
        require(usd_resolver::getDefaultSearchPath() == std::vector<std::string>{ "rel" },
            "getDefaultSearchPath returns the relative entry verbatim: "
                + describe(usd_resolver::getDefaultSearchPath()));
        require(samePath(resolve("shared.usda"), scratch / "rel" / "shared.usda"),
            "[rel]: shared.usda resolves under the current directory at call time");

        fs::current_path(otherCwd);
        require(samePath(resolve("shared.usda"), scratch / "rel" / "shared.usda"),
            "[rel]: a later working-directory change does not move the effective entry");
        require(usd_resolver::setDefaultSearchPath(usd_resolver::getDefaultSearchPath()).ok(),
            "reapplying the getter's list succeeds");
        require(samePath(resolve("shared.usda"), otherCwd / "rel" / "shared.usda"),
            "[rel] reapplied: shared.usda resolves under the new working directory");
        fs::current_path(scratch);

        require(usd_resolver::setDefaultSearchPath({}).ok(), "clear after the relative-entry check");
    }

    // The URI resolver is never asked about a bare name.
    for (const auto& event : trace.snapshot())
    {
        const bool namesBareAsset = event.identifier.find("shared.usda") != std::string::npos
            || event.identifier.find("only-b.usda") != std::string::npos
            || event.identifier.find("env-only.usda") != std::string::npos;
        require(!namesBareAsset, "trace sink never sees a bare name: " + event.operation + " " + event.identifier);
    }

    // (h) Cleanup so process-static state does not leak.
    usd_resolver::setDefaultResolverStorage(nullptr);
    fs::current_path(originalDirectory);
    std::error_code removeError;
    fs::remove_all(root, removeError);

    if (g_failures != 0)
    {
        std::cerr << g_failures << " search-path smoke failure(s)\n";
        return EXIT_FAILURE;
    }

    std::cout << "search-path smoke passed\n";
    return EXIT_SUCCESS;
}
