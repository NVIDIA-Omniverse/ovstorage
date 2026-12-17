// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
//
// `SdfLayer::Reload` freshness when another writer changes a layer's bytes
// in storage, not through the layer. Ports the legacy `reloadNotifications`,
// `reloadAfterRestore` and `verifyUpdateAssetInfoRealPath` tests.
//
// Fake-bridge build (`openusd_reload`), with a bound context:
//
//   1. Write A through the bridge, open, write B, `Reload()`: B's content
//      and exactly one `SdfNotice::LayersDidChange` naming the layer.
//   2. Restore A with a newer mtime than B's and `Reload()`: A's content and
//      one notice.
//   3. `Reload()` with unchanged bytes and mtime is skipped: no error, no
//      content change, no re-read and no `LayersDidChange`.
//   4. `UpdateAssetInfo()` keeps `GetRealPath()`, before and after a reload.
//
// The fake reports an mtime only on opt-in, and every mtime here is a fixed
// constant: `Reload()` compares `_GetModificationTimestamp`, so a wall clock
// could tie two writes. Two changes within one backend mtime tick look
// unchanged to `Reload()` (D-0012).
//
// ovstorage build (`openusd_reload_ovstorage`,
// `OVS_RELOAD_SMOKE_OVSTORAGE`): case 1 against a `file`-root stack. An
// `alias` layer maps an advertised-scheme prefix onto the file root, because
// the resolver never claims `file:`. The file is rewritten directly on disk
// and its mtimes are set with `std::filesystem::last_write_time`. ovstorage's
// stat must report a stable mtime (an unchanged reload is skipped) that
// advances with the rewrite, which then reloads B (#105).

#include <pxr/pxr.h>
#include <pxr/base/arch/fileSystem.h>
#include <pxr/base/plug/registry.h>
#include <pxr/base/tf/errorMark.h>
#include <pxr/base/tf/notice.h>
#include <pxr/base/tf/weakBase.h>
#include <pxr/base/tf/weakPtr.h>
#include <pxr/usd/ar/resolverContextBinder.h>
#include <pxr/usd/sdf/attributeSpec.h>
#include <pxr/usd/sdf/layer.h>
#include <pxr/usd/sdf/notice.h>
#include <pxr/usd/sdf/path.h>
#include <pxr/usd/sdf/primSpec.h>

#include "ovstorage_usd_resolver/configuration.hpp"
#include "ovstorage_usd_resolver/openusd_context.hpp"
#include "ovstorage_usd_resolver/storage.hpp"

#if defined(OVS_RELOAD_SMOKE_OVSTORAGE)
#include "ovstorage_usd_resolver/ovstorage_stack_bridge.hpp"
#include "support/platform.hpp"

#include <chrono>
#include <filesystem>
#include <exception>
#include <fstream>
#include <system_error>
#else
#include "support/fake_storage_bridge.hpp"

#include <cstdint>
#endif

#include <cstdlib>
#include <iostream>
#include <optional>
#include <string>
#include <utility>

PXR_NAMESPACE_USING_DIRECTIVE

namespace
{

int g_failures = 0;

void require(bool condition, const std::string& message)
{
    if (condition)
    {
        std::cout << "PASS: " << message << '\n';
    }
    else
    {
        ++g_failures;
        std::cerr << "FAIL: " << message << '\n';
    }
}

// Two versions of one layer. B changes an attribute value and adds a prim.
const std::string kContentA =
    "#usda 1.0\n"
    "\n"
    "def \"Root\"\n"
    "{\n"
    "    custom double marker = 1\n"
    "}\n";
const std::string kContentB =
    "#usda 1.0\n"
    "\n"
    "def \"Root\"\n"
    "{\n"
    "    custom double marker = 2\n"
    "}\n"
    "\n"
    "def \"OnlyInB\"\n"
    "{\n"
    "}\n";

std::optional<double> marker(const SdfLayerHandle& layer)
{
    const auto attribute = layer->GetAttributeAtPath(SdfPath("/Root.marker"));
    if (!attribute || !attribute->GetDefaultValue().IsHolding<double>())
    {
        return std::nullopt;
    }
    return attribute->GetDefaultValue().UncheckedGet<double>();
}

bool hasContentA(const SdfLayerHandle& layer)
{
    return marker(layer) == 1.0 && !layer->GetPrimAtPath(SdfPath("/OnlyInB"));
}

bool hasContentB(const SdfLayerHandle& layer)
{
    return marker(layer) == 2.0 && static_cast<bool>(layer->GetPrimAtPath(SdfPath("/OnlyInB")));
}

// Counts every `LayersDidChange` and the ones whose change list names the
// watched layer.
class LayersDidChangeRecorder final : public TfWeakBase
{
public:
    explicit LayersDidChangeRecorder(SdfLayerHandle layer)
        : m_layer(std::move(layer))
    {
        m_key = TfNotice::Register(TfCreateWeakPtr(this), &LayersDidChangeRecorder::onLayersDidChange);
    }
    ~LayersDidChangeRecorder() { TfNotice::Revoke(m_key); }
    LayersDidChangeRecorder(const LayersDidChangeRecorder&) = delete;
    LayersDidChangeRecorder& operator=(const LayersDidChangeRecorder&) = delete;

    void reset()
    {
        m_total = 0;
        m_naming = 0;
    }
    int total() const { return m_total; }
    int naming() const { return m_naming; }

private:
    void onLayersDidChange(const SdfNotice::LayersDidChange& notice)
    {
        ++m_total;
        for (const auto& entry : notice.GetChangeListVec())
        {
            if (entry.first == m_layer)
            {
                ++m_naming;
                break;
            }
        }
    }

    SdfLayerHandle m_layer;
    TfNotice::Key m_key;
    int m_total = 0;
    int m_naming = 0;
};

#if defined(OVS_RELOAD_SMOKE_OVSTORAGE)

void writeText(const std::filesystem::path& path, const std::string& text)
{
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    output << text;
}

// Removes the scratch directory on every exit from its scope: an early
// return, or any thrown exception, which `main` catches so the stack
// unwinds.
class ScratchDirectory final
{
public:
    explicit ScratchDirectory(std::filesystem::path path)
        : m_path(std::move(path))
    {
    }
    ~ScratchDirectory()
    {
        std::error_code error;
        std::filesystem::remove_all(m_path, error);
    }
    ScratchDirectory(const ScratchDirectory&) = delete;
    ScratchDirectory& operator=(const ScratchDirectory&) = delete;

private:
    std::filesystem::path m_path;
};

int runOvstorageFileRoot(const std::filesystem::path& ovstoragePluginDirectory)
{
    using namespace ovstorage::usd_resolver;
    namespace fs = std::filesystem;

    // ArchMakeTmpSubdir creates a fresh, uniquely named directory exclusively,
    // so nothing another user planted in the temp directory is followed.
    const fs::path root = ArchMakeTmpSubdir(ArchGetTmpDir(), "ovstorage-usd-resolver-reload-smoke");
    require(!root.empty(), "file root: exclusive scratch directory is created");
    if (root.empty())
    {
        return EXIT_FAILURE;
    }
    // Declared before the storage and layer so they release the files first.
    const ScratchDirectory scratch(root);
    fs::create_directory(root / "assets");
    const auto layerFile = root / "assets" / "layer.usda";
    writeText(layerFile, kContentA);

    // Set both mtimes explicitly, B's two seconds after A's, so even a
    // one-second backend tick cannot tie them. C++17 `file_time_type` has
    // no portable epoch, so A's is anchored an hour before the write's own.
    const auto mtimeA = fs::last_write_time(layerFile) - std::chrono::hours(1);
    fs::last_write_time(layerFile, mtimeA);

    const std::string fileRoot = test_support::fileRootUrl(root / "assets");
    const std::string aliasRoot = "http://reload.invalid/";
    const std::string url = aliasRoot + "layer.usda";
    const auto configPath = root / "reload.toml";
    writeText(
        configPath,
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

    OvStorageBridgeOptions bridgeOptions;
    bridgeOptions.configPath = configPath;
    bridgeOptions.pluginDirectory = ovstoragePluginDirectory;
    auto options = defaultResolverOptions();
    options.storageBridgeFactory = ovStorageBridgeFactory(std::move(bridgeOptions));
    auto storage = createResolverStorage(std::move(options));
    require(storage.ok(), "resolver storage is created: " + storage.status.message);
    if (!storage.ok())
    {
        return EXIT_FAILURE;
    }

    {
        ArResolverContextBinder binder(makeOpenUsdResolverContext(storage.storage, "reload-file-root"));
        const auto layer = SdfLayer::FindOrOpen(url);
        require(static_cast<bool>(layer), "file root: layer opens through the alias");
        if (layer)
        {
            require(hasContentA(layer), "file root: opened layer has A's content");

            // Without a provider mtime OpenUSD reloads every time (D-0012), so
            // the rewrite below proves nothing unless ovstorage's stat reports
            // a valid mtime that holds still, then moves with the rewrite.
            const auto statA = storage.storage->stat(url);
            const auto mtimeBefore = statA.metadata.has_value()
                ? statA.metadata->mtimeUnixNanos
                : std::nullopt;
            require(statA.status.ok() && mtimeBefore.has_value(),
                "file root: ovstorage stat reports A's mtime: " + statA.status.message);

            LayersDidChangeRecorder recorder(layer);
            {
                TfErrorMark mark;
                require(!layer->Reload(), "file root: unchanged Reload() is skipped");
                require(mark.IsClean(), "file root: skipped Reload() posts no error");
            }
            require(hasContentA(layer) && recorder.total() == 0,
                "file root: skipped Reload() keeps A's content and sends no LayersDidChange");

            writeText(layerFile, kContentB);
            fs::last_write_time(layerFile, mtimeA + std::chrono::seconds(2));

            const auto statB = storage.storage->stat(url);
            const auto mtimeAfter = statB.metadata.has_value()
                ? statB.metadata->mtimeUnixNanos
                : std::nullopt;
            require(statB.status.ok() && mtimeAfter.has_value() && mtimeBefore.has_value()
                    && *mtimeAfter > *mtimeBefore,
                "file root: ovstorage stat reports a newer mtime after the rewrite");

            recorder.reset();
            require(layer->Reload(), "file root: Reload() after an on-disk rewrite succeeds");
            require(hasContentB(layer), "file root: Reload() picks up B's content");
            require(recorder.naming() == 1,
                "file root: Reload() sends one LayersDidChange naming the layer, got "
                    + std::to_string(recorder.naming()));
        }
    }

    return EXIT_SUCCESS;
}

#else

using ovstorage::usd_resolver::StorageWriteRequest;
using ovstorage::usd_resolver::test_support::FakeStorageBridge;

// Explicit, strictly increasing mtimes, one second apart.
constexpr std::uint64_t kSecond = 1'000'000'000ULL;
constexpr std::uint64_t kMtimeA = 1'700'000'000ULL * kSecond;
constexpr std::uint64_t kMtimeB = kMtimeA + kSecond;
constexpr std::uint64_t kMtimeRestoredA = kMtimeB + kSecond;
constexpr std::uint64_t kMtimeCase4 = kMtimeRestoredA + kSecond;

// Another writer: the bytes go through the bridge, not through the layer.
void writeThroughBridge(
    FakeStorageBridge& bridge,
    const std::string& url,
    const std::string& content,
    std::uint64_t mtime,
    const std::string& label)
{
    bridge.stampWritesWithMtime(mtime);
    StorageWriteRequest request;
    request.identifier = url;
    request.bytes = ovstorage::usd_resolver::test_support::bytes(content);
    const auto written = bridge.write(request);
    require(written.status.ok(), label + ": bridge write succeeds: " + written.status.message);
}

std::optional<std::uint64_t> reportedMtime(FakeStorageBridge& bridge, const std::string& url)
{
    const auto stat = bridge.stat(url);
    if (!stat.status.ok() || !stat.metadata.has_value())
    {
        return std::nullopt;
    }
    return stat.metadata->mtimeUnixNanos;
}

int runFakeBridge()
{
    using namespace ovstorage::usd_resolver;

    auto objects = std::make_shared<test_support::ObjectMap>();
    auto storage = test_support::makeStorageCapturingBridge(objects, /* writable = */ true);
    require(storage.ok(), "fake storage captures its bridge");
    if (!storage.ok())
    {
        return EXIT_FAILURE;
    }
    FakeStorageBridge& bridge = *storage.bridge;

    const std::string url = defaultResolverOptions().remoteUriSchemes.front()
        + "://reload.example.com/scene/layer.usda";
    ArResolverContextBinder binder(makeOpenUsdResolverContext(storage.result.storage, "reload"));

    // Case 1: write A, open, write B, reload.
    writeThroughBridge(bridge, url, kContentA, kMtimeA, "case 1 (write A)");
    require(reportedMtime(bridge, url) == kMtimeA, "case 1: the write stamps A's explicit mtime");
    const auto layer = SdfLayer::FindOrOpen(url);
    require(static_cast<bool>(layer), "case 1: layer opens through the bound context");
    if (!layer)
    {
        return EXIT_FAILURE;
    }
    require(hasContentA(layer), "case 1: opened layer has A's content");

    LayersDidChangeRecorder recorder(layer);
    writeThroughBridge(bridge, url, kContentB, kMtimeB, "case 1 (write B)");
    require(layer->Reload(), "case 1: Reload() succeeds");
    require(hasContentB(layer), "case 1: Reload() picks up B's content");
    require(recorder.naming() == 1,
        "case 1: Reload() sends one LayersDidChange naming the layer, got "
            + std::to_string(recorder.naming()));

    // Case 2: restore A. The bytes go back while the mtime moves forward.
    recorder.reset();
    writeThroughBridge(bridge, url, kContentA, kMtimeRestoredA, "case 2 (restore A)");
    const auto restoredMtime = reportedMtime(bridge, url);
    require(restoredMtime.has_value() && *restoredMtime > kMtimeB,
        "case 2: restored A reports a newer mtime than B's");
    require(layer->Reload(), "case 2: Reload() succeeds");
    require(hasContentA(layer), "case 2: Reload() restores A's content");
    require(recorder.naming() == 1,
        "case 2: Reload() sends one LayersDidChange naming the layer, got "
            + std::to_string(recorder.naming()));

    // Case 3: unchanged bytes and unchanged mtime. Reload() is a no-op.
    recorder.reset();
    std::string before;
    layer->ExportToString(&before);
    const auto materializeCalls = bridge.materializeCallCount();
    {
        // OpenUSD returns false for a skipped reload; skipping is not an error.
        TfErrorMark mark;
        require(!layer->Reload(), "case 3: unchanged Reload() is skipped");
        require(mark.IsClean(), "case 3: skipped Reload() posts no error");
    }
    std::string after;
    layer->ExportToString(&after);
    require(after == before && hasContentA(layer), "case 3: unchanged Reload() leaves the content as it was");
    require(bridge.materializeCallCount() == materializeCalls, "case 3: unchanged Reload() does not re-read the layer");
    require(recorder.total() == 0,
        "case 3: unchanged Reload() sends no LayersDidChange, got " + std::to_string(recorder.total()));

    // Case 4: UpdateAssetInfo() keeps GetRealPath(), before and after a reload.
    const std::string realPath = layer->GetRealPath();
    require(realPath == url, "case 4: GetRealPath() is the resolved remote URL, got " + realPath);
    layer->UpdateAssetInfo();
    require(layer->GetRealPath() == realPath, "case 4: UpdateAssetInfo() keeps GetRealPath()");
    writeThroughBridge(bridge, url, kContentB, kMtimeCase4, "case 4 (write B)");
    require(layer->Reload() && hasContentB(layer), "case 4: Reload() picks up B's content");
    require(layer->GetRealPath() == realPath, "case 4: Reload() keeps GetRealPath()");
    layer->UpdateAssetInfo();
    require(layer->GetRealPath() == realPath, "case 4: UpdateAssetInfo() after Reload() keeps GetRealPath()");

    return EXIT_SUCCESS;
}

#endif

} // namespace

int main(int argc, char** argv)
{
#if defined(OVS_RELOAD_SMOKE_OVSTORAGE)
    if (argc != 3)
    {
        std::cerr << "usage: " << argv[0] << " <plugin-resource-directory> <ovstorage-plugin-directory>\n";
        return EXIT_FAILURE;
    }
#else
    if (argc != 2)
    {
        std::cerr << "usage: " << argv[0] << " <plugin-resource-directory>\n";
        return EXIT_FAILURE;
    }
#endif
    PlugRegistry::GetInstance().RegisterPlugins(argv[1]);

#if defined(OVS_RELOAD_SMOKE_OVSTORAGE)
    // Catch everything here so any exception unwinds through
    // `ScratchDirectory` instead of terminating without cleanup.
    int result = EXIT_FAILURE;
    try
    {
        result = runOvstorageFileRoot(argv[2]);
    }
    catch (const std::exception& error)
    {
        require(false, std::string("file root: unexpected exception: ") + error.what());
    }
    catch (...)
    {
        require(false, "file root: unexpected non-standard exception");
    }
#else
    const int result = runFakeBridge();
#endif
    return result == EXIT_SUCCESS && g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
