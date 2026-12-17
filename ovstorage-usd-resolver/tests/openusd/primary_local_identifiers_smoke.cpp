// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// The chained primary resolver type's local identifiers (D-0019 items 8, 9
// and 13, #330), through Ar's dispatch with ArDefaultResolver downstream. One
// scenario per process, because OpenUSD chooses its primary resolver, and the
// host its network-share setting, once per process.
// Each scenario opts into `Route` before OpenUSD constructs the primary type.
//
// `local-forms`: each local form (`/x`, `C:/x` on Windows, `file:/x`,
//   `file:///x`) is owned and keeps the caller's form: a layer opened by it
//   has it as its identifier, composes, and saves to its native path with
//   its absolute asset paths unchanged. A percent-encoded `file:` URL keeps
//   its exact spelling. A recording bridge sees each local form only as the
//   `file:` URL a route is asked about, and, when a route claims it, the
//   storage is served that URL while the caller keeps their form. Local
//   files resolve to native paths, `.usdc` opens with a file handle, saves go
//   through ArFilesystemWritableAsset and a failed save leaves the original,
//   and the write check reads permissions. #271's rejections are refused at
//   every entry point, one named case each. A local UDIM tile-set pattern
//   resolves to itself when a tile exists, with or without a storage and
//   with existence verification on or off.
// `shares-denied`: with no network-share setting, every UNC spelling is
//   refused at every entry point without touching the filesystem, a
//   relative path under a UNC anchor is never forwarded, a forwarded result
//   that names a share is refused, and a late setting is refused. A
//   recording downstream shows what reaches it.
// `shares-allowed`: a host that allows network shares before the first
//   resolve gets them on Windows, where a share layer round-trips in its UNC
//   form; on Linux and macOS UNC forms are still refused.

#include "../support/platform.hpp"

#include "ovstorage_usd_resolver/configuration.hpp"
#include "ovstorage_usd_resolver/openusd_context.hpp"
#include "ovstorage_usd_resolver/openusd_host.hpp"
#include "ovstorage_usd_resolver/storage.hpp"
#include "support/fake_storage_bridge.hpp"

#include <pxr/pxr.h>
#include <pxr/base/plug/registry.h>
#include <pxr/base/tf/diagnosticMgr.h>
#include <pxr/base/tf/errorMark.h>
#include <pxr/base/tf/pathUtils.h>
#include <pxr/base/tf/stringUtils.h>
#include <pxr/base/tf/type.h>
#include <pxr/usd/ar/asset.h>
#include <pxr/usd/ar/assetInfo.h>
#include <pxr/usd/ar/defineResolver.h>
#include <pxr/usd/ar/filesystemAsset.h>
#include <pxr/usd/ar/filesystemWritableAsset.h>
#include <pxr/usd/ar/packageUtils.h>
#include <pxr/usd/ar/resolvedPath.h>
#include <pxr/usd/ar/resolver.h>
#include <pxr/usd/ar/resolverContext.h>
#include <pxr/usd/ar/resolverContextBinder.h>
#include <pxr/usd/ar/timestamp.h>
#include <pxr/usd/ar/writableAsset.h>
#include <pxr/usd/sdf/layer.h>
#include <pxr/usd/sdf/layerUtils.h>
#include <pxr/usd/sdf/path.h>
#include <pxr/usd/sdf/variableExpression.h>
#include <pxr/usd/usd/editTarget.h>
#include <pxr/usd/usd/prim.h>
#include <pxr/usd/usd/stage.h>

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <mutex>
#include <optional>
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

constexpr const char* kPrimaryTypeName = "OvStorageUsdPrimaryResolver";

int g_failures = 0;

void require(bool condition, const std::string& message)
{
    if (!condition)
    {
        ++g_failures;
        std::cerr << "FAIL: " << message << '\n';
    }
}

class ScopedResolveWarningCheck final : public TfDiagnosticMgr::Delegate
{
public:
    ScopedResolveWarningCheck() { TfDiagnosticMgr::GetInstance().AddDelegate(this); }
    ~ScopedResolveWarningCheck() override
    {
        TfDiagnosticMgr::GetInstance().RemoveDelegate(this);
        for (const auto& warning : m_warnings)
        {
            require(warning.rfind("ovstorage-usd-resolver: could not resolve", 0) != 0,
                "unexpected resolver warning: " + warning);
        }
    }

    void IssueWarning(const TfWarning& warning) override
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_warnings.push_back(warning.GetCommentary());
    }
    void IssueError(const TfError&) override {}
    void IssueStatus(const TfStatus&) override {}
    void IssueFatalError(const TfCallContext&, const std::string&) override { std::abort(); }

private:
    std::mutex m_mutex;
    std::vector<std::string> m_warnings;
};

void skip(const std::string& message)
{
    std::cout << "SKIP: " << message << '\n';
}

std::string u8(const std::filesystem::path& path)
{
    return ovsr::test_support::pathToUtf8(path);
}

std::filesystem::path fromU8(const std::string& text)
{
    return ovsr::host_detail::pathFromUtf8(text);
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

std::string readAssetText(const std::shared_ptr<ArAsset>& asset)
{
    std::string text(asset->GetSize(), '\0');
    text.resize(asset->Read(text.data(), text.size(), 0));
    return text;
}

bool startsWith(const std::string& text, std::string_view prefix)
{
    return text.compare(0, prefix.size(), prefix) == 0;
}

bool startsWith(const ArResolvedPath& resolved, std::string_view prefix)
{
    return startsWith(resolved.GetPathString(), prefix);
}

// Whether `resolved` names the file at `path`. Through an SMB share a file
// can report another volume, so equal contents also count there.
bool sameFile(const std::string& resolved, const std::filesystem::path& path)
{
    if (resolved.empty())
    {
        return false;
    }
    std::error_code error;
    if (std::filesystem::equivalent(fromU8(resolved), path, error) && !error)
    {
        return true;
    }
    return startsWith(resolved, "\\\\") && std::filesystem::is_regular_file(fromU8(resolved), error) &&
        readFile(fromU8(resolved)) == readFile(path);
}

bool sameFile(const ArResolvedPath& resolved, const std::filesystem::path& path)
{
    return sameFile(resolved.GetPathString(), path);
}

bool definesPrims(const UsdStageRefPtr& stage, const std::vector<std::string>& paths)
{
    return stage && std::all_of(paths.begin(), paths.end(),
        [&stage](const std::string& path) { return static_cast<bool>(stage->GetPrimAtPath(SdfPath(path))); });
}

bool runningAsRoot()
{
#if defined(_WIN32)
    return false;
#else
    return geteuid() == 0;
#endif
}

// The local forms of one file. Each returns empty when the form cannot name
// that file on this host.
std::string nativeDriveForm(const std::filesystem::path& path)
{
#if defined(_WIN32)
    return TfNormPath(u8(path));
#else
    (void)path;
    return {};
#endif
}

// `/x`: on Windows a path on the current drive, so only when the file is on
// the working directory's drive. The drive comes from the standard library's
// `root_name()`, not from the resolver's own drive predicate, so this expected
// value stays independent of the code under test.
std::string nativeRootedForm(const std::filesystem::path& path)
{
#if defined(_WIN32)
    const std::string drive = u8(path.root_name());
    const std::string currentDrive = u8(std::filesystem::current_path().root_name());
    const std::string normalized = TfNormPath(u8(path));
    return !drive.empty() && TfStringToLower(drive) == TfStringToLower(currentDrive) &&
            TfStringToLower(normalized.substr(0, drive.size())) == TfStringToLower(drive)
        ? normalized.substr(drive.size())
        : std::string();
#else
    return u8(path);
#endif
}

std::string fileTripleSlashForm(const std::filesystem::path& path)
{
    return ovsr::test_support::fileUrl(path);
}

std::string fileSingleSlashForm(const std::filesystem::path& path)
{
    return "file:/" + ovsr::test_support::fileUrl(path).substr(std::string("file:///").size());
}

struct Form
{
    std::string name;
    std::function<std::string(const std::filesystem::path&)> spell;
};

// A fresh directory for one round trip, holding a root layer whose sublayers
// are an absolute one in the form under test and a relative one, and whose
// prim references a layer in the form under test.
struct RoundTripFixture
{
    std::filesystem::path directory;
    std::string root;
    std::string sub;
    std::string ref;
};

RoundTripFixture makeRoundTripFixture(const std::filesystem::path& directory, const Form& form)
{
    std::filesystem::create_directories(directory);
    RoundTripFixture fixture{ directory, form.spell(directory / "root.usda"), form.spell(directory / "sub.usda"),
        form.spell(directory / "ref.usda") };
    writeFile(directory / "sub.usda", "#usda 1.0\n\ndef \"Sub\"\n{\n}\n");
    writeFile(directory / "rel.usda", "#usda 1.0\n\ndef \"Rel\"\n{\n}\n");
    writeFile(directory / "ref.usda",
        "#usda 1.0\n(\n    defaultPrim = \"Ref\"\n)\n\ndef \"Ref\"\n{\n    def \"FromRef\"\n    {\n    }\n}\n");
    writeFile(directory / "root.usda",
        "#usda 1.0\n(\n    subLayers = [\n        @" + fixture.sub + "@,\n        @./rel.usda@\n    ]\n)\n\n"
        "def \"Root\" (\n    prepend references = @" + fixture.ref + "@\n)\n{\n}\n");
    return fixture;
}

// D-0019 item 8's round trip for one form: the layer opened by it keeps it as
// its identifier, composes, and saves to the native file with every absolute
// asset path in that form unchanged, including after Kit's "make every
// sublayer path absolute and move the layer" flow.
void checkRoundTrip(const std::filesystem::path& directory, const Form& form)
{
    const std::string what = form.name + ": ";
    if (form.spell(directory / "root.usda").empty())
    {
        skip(what + "this form cannot name a file in the scratch directory on this host");
        return;
    }
    const RoundTripFixture fixture = makeRoundTripFixture(directory, form);
    ArResolver& resolver = ArGetResolver();

    require(resolver.CreateIdentifier(fixture.root) == fixture.root &&
            resolver.CreateIdentifierForNewAsset(fixture.root) == fixture.root,
        what + "identifier creation keeps the caller's form: " + resolver.CreateIdentifier(fixture.root));
    const ArResolvedPath resolved = resolver.Resolve(fixture.root);
    require(sameFile(resolved.GetPathString(), directory / "root.usda") && !startsWith(resolved, "file:"),
        what + "resolves to the native path: " + resolved.GetPathString());

    const UsdStageRefPtr stage = UsdStage::Open(fixture.root);
    require(definesPrims(stage, { "/Root", "/Sub", "/Rel", "/Root/FromRef" }),
        what + "a stage composes the absolute and relative sublayers and the reference");
    if (!stage)
    {
        return;
    }
    const SdfLayerHandle layer = stage->GetRootLayer();
    require(layer->GetIdentifier() == fixture.root, what + "the layer's identifier is the caller's form: " +
            layer->GetIdentifier());
    require(SdfLayer::Find(fixture.root) == layer, what + "the layer is found by the caller's form");
    require(layer->ComputeAbsolutePath(fixture.sub) == fixture.sub,
        what + "an absolute sublayer path in the form stays in it: " + layer->ComputeAbsolutePath(fixture.sub));

    // Kit's move: every sublayer path made absolute, into a new layer.
    const std::string movedForm = form.spell(directory / "moved.usda");
    const SdfLayerRefPtr moved = SdfLayer::CreateNew(movedForm);
    require(moved && moved->GetIdentifier() == movedForm, what + "a new layer is created in the form");
    if (moved)
    {
        for (const std::string& path : layer->GetSubLayerPaths())
        {
            moved->InsertSubLayerPath(layer->ComputeAbsolutePath(path));
        }
        require(moved->Save(), what + "the moved layer saves");
        const std::string text = readFile(directory / "moved.usda");
        require(text.find("@" + fixture.sub + "@") != std::string::npos,
            what + "the saved moved layer keeps the absolute sublayer in the form:\n" + text);
        require(text.find("file:") == std::string::npos || startsWith(fixture.sub, "file:"),
            what + "no file: URL is written for a native form:\n" + text);
    }

    // An edit saved to the native file keeps the layer's own asset paths.
    layer->SetComment("saved in its form");
    require(layer->Save(), what + "the edited layer saves");
    const std::string saved = readFile(directory / "root.usda");
    require(saved.find("saved in its form") != std::string::npos &&
            saved.find("@" + fixture.sub + "@") != std::string::npos &&
            saved.find("@" + fixture.ref + "@") != std::string::npos,
        what + "the saved file has the edit and the asset paths in the form:\n" + saved);
    require(SdfLayer::FindOrOpen(fixture.root) == layer, what + "reopening by the form finds the same layer");
}

// The fake bridge's objects, routed only under `roots`; every route query
// and every other bridge call is recorded.
struct BridgeLog
{
    std::mutex mutex;
    std::vector<std::string> roots;
    std::vector<std::string> routeQueries;
    std::vector<std::string> otherCalls;
    // When set, every stat answers with this status (a route that cannot say).
    std::optional<ovsr::StorageStatus> statOverride;

    template <typename T>
    std::vector<std::string> take(std::vector<std::string> T::*member)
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
        {
            std::lock_guard<std::mutex> lock(m_log->mutex);
            if (m_log->statOverride)
            {
                return { *m_log->statOverride, std::nullopt };
            }
        }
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

std::shared_ptr<ovsr::ResolverStorage> makeRecordingStorage(
    const std::shared_ptr<ovsr::test_support::ObjectMap>& objects,
    const std::shared_ptr<BridgeLog>& log,
    bool verifiesExistence = false)
{
    auto options = ovsr::defaultResolverOptions();
    options.resolveVerifiesExistence = verifiesExistence;
    options.storageBridgeFactory = [objects, log]() { return std::make_unique<RecordingBridge>(objects, log); };
    auto created = ovsr::createResolverStorage(std::move(options));
    require(created.ok() && created.storage, "the recording-bridge storage is created");
    return created.storage;
}

// D-0019 item 8: the `file:` URL is used only to ask a route. Unrouted, a
// native local form makes no other bridge call and no URL appears in any
// identifier, resolved path or saved layer. Routed, the storage is served
// that URL, and the caller keeps their form.
// On Windows, a local path no route claims resolves with its drive letter in
// upper case (#394), so the spellings `C:\\...` and `c:\\...` of one layer are
// one layer: a stage opened by one spelling has its sublayer found by the
// other, and that layer is the stage's edit target. Kit opens its root as
// `C:/...` and a script may pass `c:\\...`. Elsewhere, `c:` is a filename.
void checkDriveCaseIdentity(const std::filesystem::path& scratch)
{
#if defined(_WIN32)
    ArResolver& resolver = ArGetResolver();
    const auto directory = scratch / "drive case";
    std::filesystem::create_directories(directory / "sublayers");
    writeFile(directory / "layers.usda", "#usda 1.0\n(\n    subLayers = [@./sublayers/sublayer.usda@]\n)\n");
    writeFile(directory / "sublayers" / "sublayer.usda", "#usda 1.0\n\ndef \"Sub\"\n{\n}\n");
    const auto withDrive = [](std::string path, bool upper) {
        if (path.size() >= 2 && path[1] == ':')
        {
            path[0] = static_cast<char>(upper ? std::toupper(static_cast<unsigned char>(path[0]))
                                              : std::tolower(static_cast<unsigned char>(path[0])));
        }
        return path;
    };
    const std::string upperRoot = withDrive(u8(directory / "layers.usda"), true);
    const std::string lowerSub = withDrive(u8(directory / "sublayers" / "sublayer.usda"), false);
    require(resolver.Resolve(lowerSub) == resolver.Resolve(withDrive(lowerSub, true)),
        "c: and C: spellings of an unrouted local file resolve to one string: " +
            resolver.Resolve(lowerSub).GetPathString());
    require(resolver.Resolve(lowerSub).GetPathString().rfind(withDrive(lowerSub, true).substr(0, 2), 0) == 0,
        "an unrouted local path resolves with an upper-case drive: " + resolver.Resolve(lowerSub).GetPathString());
    const UsdStageRefPtr stage = UsdStage::Open(upperRoot);
    require(static_cast<bool>(stage), "the stage opens by its C: spelling");
    if (!stage)
    {
        return;
    }
    const SdfLayerRefPtr sublayer = SdfLayer::FindOrOpen(lowerSub);
    require(static_cast<bool>(sublayer), "the sublayer opens by its c: spelling");
    bool inStack = false;
    for (const SdfLayerHandle& layer : stage->GetLayerStack())
    {
        inStack = inStack || layer == SdfLayerHandle(sublayer);
    }
    require(inStack, "the c: spelling finds the layer the C: stage holds, not a second copy");
    TfErrorMark mark;
    stage->SetEditTarget(UsdEditTarget(sublayer));
    require(mark.IsClean() && stage->GetEditTarget().GetLayer() == SdfLayerHandle(sublayer),
        "the c: spelling's layer is accepted as the edit target");
#else
    (void)scratch;
#endif
}

void checkFileUrlOnlyForRoutes(const std::filesystem::path& scratch)
{
    ArResolver& resolver = ArGetResolver();
    const auto directory = scratch / "only-for-routes";
    std::filesystem::create_directories(directory);
    writeFile(directory / "root.usda", "#usda 1.0\n(\n    subLayers = [@./sub.usda@]\n)\n\ndef \"Root\"\n{\n}\n");
    writeFile(directory / "sub.usda", "#usda 1.0\n\ndef \"Sub\"\n{\n}\n");
    const std::string root = u8(directory / "root.usda");
    const std::string fresh = u8(directory / "fresh.usda");

    auto objects = std::make_shared<ovsr::test_support::ObjectMap>();
    auto log = std::make_shared<BridgeLog>();
    const auto storage = makeRecordingStorage(objects, log);
    if (!storage)
    {
        return;
    }
    const ArResolverContext context = ovsr::makeOpenUsdResolverContext(storage, "only-for-routes");
    {
        ArResolverContextBinder binder(context);
        std::vector<std::string> results{ resolver.CreateIdentifier(root), resolver.CreateIdentifierForNewAsset(fresh),
            resolver.Resolve(root).GetPathString(), resolver.ResolveForNewAsset(fresh).GetPathString() };
        const ArResolvedPath resolved = resolver.Resolve(root);
        // Scoped, so the file is closed before the save below: Windows
        // cannot replace a file that still has an open handle.
        require(std::dynamic_pointer_cast<ArFilesystemAsset>(resolver.OpenAsset(resolved)) != nullptr,
            "with a storage bound, an unrouted native path still opens as an ArFilesystemAsset");
        require(resolver.GetModificationTimestamp(root, resolved).IsValid(), "an unrouted native path has a timestamp");
        std::string whyNot;
        require(resolver.CanWriteAssetToPath(resolved, &whyNot), "an unrouted native path is writable: " + whyNot);
        const UsdStageRefPtr stage = UsdStage::Open(root, context);
        require(definesPrims(stage, { "/Root", "/Sub" }), "a native stage composes with a storage bound");
        if (stage)
        {
            stage->GetRootLayer()->SetComment("saved locally");
            require(stage->GetRootLayer()->Save(), "a native layer saves with a storage bound");
            for (const SdfLayerHandle& used : stage->GetUsedLayers())
            {
                results.push_back(used->GetIdentifier());
                results.push_back(used->GetResolvedPath());
            }
        }
        const SdfLayerRefPtr created = SdfLayer::CreateNew(fresh);
        require(created && created->Save(), "a new native layer is created and saved with a storage bound");
        for (const std::string& result : results)
        {
            require(result.find("file:") == std::string::npos, "no file: URL becomes a result: " + result);
        }
        require(readFile(directory / "root.usda").find("file:") == std::string::npos,
            "no file: URL is written into the saved layer");
    }
    const auto queries = log->take(&BridgeLog::routeQueries);
    const std::string rootUrl = ovsr::test_support::fileUrl(directory / "root.usda");
    require(std::find(queries.begin(), queries.end(), rootUrl) != queries.end(),
        "the route is asked about the native path as its file: URL, " + rootUrl);
    for (const std::string& query : queries)
    {
        require(startsWith(query, "file:///"), "a native path is asked of a route only as a file: URL: " + query);
    }
    for (const std::string& call : log->take(&BridgeLog::otherCalls))
    {
        require(false, "an unrouted native path makes no other bridge call: " + call);
    }

    // Routed: a root claims the directory's URL. The storage serves the
    // URL's bytes, which differ from the file on disk, and the caller keeps
    // the native form. A relative sublayer is joined in that form. On POSIX
    // the directory's name holds a backslash, a filename byte there, which
    // the join must keep.
#if defined(_WIN32)
    const auto routedDirectory = scratch / "routed native";
#else
    const auto routedDirectory = scratch / "routed a\\b native";
#endif
    std::filesystem::create_directories(routedDirectory);
    writeFile(routedDirectory / "routed.usda", "#usda 1.0\n\ndef \"FromDisk\"\n{\n}\n");
    writeFile(routedDirectory / "routed_sub.usda", "#usda 1.0\n\ndef \"FromDiskSub\"\n{\n}\n");
    const std::string routedRoot = ovsr::test_support::fileRootUrl(routedDirectory);
    const std::string routedUrl = ovsr::test_support::fileUrl(routedDirectory / "routed.usda");
    const std::string routedSubUrl = ovsr::test_support::fileUrl(routedDirectory / "routed_sub.usda");
    (*objects)[routedUrl] = ovsr::test_support::bytes(
        "#usda 1.0\n(\n    subLayers = [@./routed_sub.usda@]\n)\n\ndef \"FromStorage\"\n{\n}\n");
    (*objects)[routedSubUrl] = ovsr::test_support::bytes("#usda 1.0\n\ndef \"FromStorageSub\"\n{\n}\n");
    {
        std::lock_guard<std::mutex> lock(log->mutex);
        log->roots.push_back(routedRoot);
    }
    const std::string routedNative = u8(routedDirectory / "routed.usda");
    {
        ArResolverContextBinder binder(context);
        require(resolver.CreateIdentifier(routedNative) == TfNormPath(routedNative),
            "a routed native path keeps the caller's form");
        const ArResolvedPath resolved = resolver.Resolve(routedNative);
        require(sameFile(resolved.GetPathString(), routedDirectory / "routed.usda") && !startsWith(resolved, "file:"),
            "a routed native path resolves to the caller's native form: " + resolved.GetPathString());
        const auto asset = resolver.OpenAsset(resolved);
        require(asset && readAssetText(asset).find("FromStorage") != std::string::npos,
            "a routed native path opens with the storage's bytes for its file: URL");
        const std::string sub = TfNormPath(u8(routedDirectory / "routed_sub.usda"));
        require(resolver.CreateIdentifier("./routed_sub.usda", resolved) == sub &&
                resolver.CreateIdentifierForNewAsset("./routed_sub.usda", resolved) == sub,
            "a relative path under a routed native anchor is joined in its form: " +
                resolver.CreateIdentifier("./routed_sub.usda", resolved));
    }
#if defined(_WIN32)
    // A route rooted at a lower-case drive (`file:///c:/...`) keeps claiming
    // what it resolves (#394): a routed native path keeps the caller's drive
    // case, so OpenAsset, which classifies the resolved path again, still
    // asks this route and opens the storage's bytes, not the file on disk.
    {
        const auto lowerDirectory = scratch / "routed lower drive";
        std::filesystem::create_directories(lowerDirectory);
        writeFile(lowerDirectory / "lower.usda", "#usda 1.0\n\ndef \"FromDisk\"\n{\n}\n");
        // `C:/x` or `C:\\x` with the drive letter in lower case.
        const auto lowered = [](std::string path) {
            if (path.size() >= 2 && path[1] == ':')
            {
                path[0] = static_cast<char>(std::tolower(static_cast<unsigned char>(path[0])));
            }
            return path;
        };
        const std::string lowerRoot = lowered(ovsr::test_support::fileRootUrl(lowerDirectory).substr(8));
        const std::string lowerUrl = "file:///" + lowerRoot + "lower.usda";
        (*objects)[lowerUrl] = ovsr::test_support::bytes("#usda 1.0\n\ndef \"FromStorage\"\n{\n}\n");
        {
            std::lock_guard<std::mutex> lock(log->mutex);
            log->roots.push_back("file:///" + lowerRoot);
        }
        const std::string lowerNative = lowered(u8(lowerDirectory / "lower.usda"));
        ArResolverContextBinder binder(context);
        const ArResolvedPath resolved = resolver.Resolve(lowerNative);
        require(!resolved.empty() && std::tolower(static_cast<unsigned char>(resolved.GetPathString()[0])) ==
                                         static_cast<unsigned char>(resolved.GetPathString()[0]),
            "a native path a lower-case-drive route claims resolves with the caller's drive: " +
                resolved.GetPathString());
        const auto asset = resolver.OpenAsset(resolved);
        require(asset && readAssetText(asset).find("FromStorage") != std::string::npos,
            "the lower-case-drive route still serves the resolved path's bytes");
    }
    // Kit's `file` layer has a `file:///` root, which claims both drive
    // spellings (#394). A routed native path then resolves with an upper-case
    // drive, so `c:` and `C:` spellings are one string and one Sdf layer: a
    // stage opened as `C:/...` has its sublayer found by a `c:` FindOrOpen,
    // and that layer is the edit target. The route still serves the bytes.
    {
        const auto bothDirectory = scratch / "routed both drives";
        std::filesystem::create_directories(bothDirectory / "sublayers");
        writeFile(bothDirectory / "layers.usda", "#usda 1.0\n\ndef \"FromDisk\"\n{\n}\n");
        writeFile(bothDirectory / "sublayers" / "sublayer.usda", "#usda 1.0\n\ndef \"FromDiskSub\"\n{\n}\n");
        const auto withDrive = [](std::string path, bool upper) {
            if (path.size() >= 2 && path[1] == ':')
            {
                path[0] = static_cast<char>(upper ? std::toupper(static_cast<unsigned char>(path[0]))
                                                  : std::tolower(static_cast<unsigned char>(path[0])));
            }
            return path;
        };
        const std::string rootPath = ovsr::test_support::fileRootUrl(bothDirectory).substr(8);
        for (const bool upper : { false, true })
        {
            const std::string root = "file:///" + withDrive(rootPath, upper);
            (*objects)[root + "layers.usda"] = ovsr::test_support::bytes(
                "#usda 1.0\n(\n    subLayers = [@./sublayers/sublayer.usda@]\n)\n\ndef \"FromStorage\"\n{\n}\n");
            (*objects)[root + "sublayers/sublayer.usda"] =
                ovsr::test_support::bytes("#usda 1.0\n\ndef \"FromStorageSub\"\n{\n}\n");
            std::lock_guard<std::mutex> lock(log->mutex);
            log->roots.push_back(root);
        }
        const std::string upperRoot = withDrive(u8(bothDirectory / "layers.usda"), true);
        const std::string lowerSub = withDrive(u8(bothDirectory / "sublayers" / "sublayer.usda"), false);
        ArResolverContextBinder binder(context);
        const ArResolvedPath resolved = resolver.Resolve(lowerSub);
        require(!resolved.empty() && resolved == resolver.Resolve(withDrive(lowerSub, true)),
            "c: and C: spellings of a file a both-drive route claims resolve to one string: " +
                resolved.GetPathString());
        require(resolved.GetPathString().rfind(withDrive(lowerSub, true).substr(0, 2), 0) == 0,
            "a routed native path resolves with an upper-case drive when the route claims it: " +
                resolved.GetPathString());
        const auto asset = resolver.OpenAsset(resolved);
        require(asset && readAssetText(asset).find("FromStorageSub") != std::string::npos,
            "the route still serves the upper-case resolved path's bytes");
        const UsdStageRefPtr stage = UsdStage::Open(upperRoot);
        require(static_cast<bool>(stage) && static_cast<bool>(stage->GetPrimAtPath(SdfPath("/FromStorageSub"))),
            "the routed stage opens by its C: spelling and composes the storage's sublayer");
        if (stage)
        {
            const SdfLayerRefPtr sublayer = SdfLayer::FindOrOpen(lowerSub);
            bool inStack = false;
            for (const SdfLayerHandle& layer : stage->GetLayerStack())
            {
                inStack = inStack || (sublayer && layer == SdfLayerHandle(sublayer));
            }
            require(inStack, "under a both-drive route, the c: spelling finds the C: stage's layer, not a second copy");
            if (sublayer)
            {
                TfErrorMark mark;
                stage->SetEditTarget(UsdEditTarget(sublayer));
                require(mark.IsClean() && stage->GetEditTarget().GetLayer() == SdfLayerHandle(sublayer),
                    "under a both-drive route, the c: spelling's layer is accepted as the edit target");
            }
        }
    }
#endif
    // A routed `file:` URL resolves to the native path too (D-0019 item 8):
    // the route answers for existence with the URL as written, and opening
    // the native result asks the route the same URL, so the storage still
    // serves the bytes. Both spellings name the same file, and resolve to the
    // same string, which hosts compare (#370).
    {
        ArResolverContextBinder binder(context);
        log->take(&BridgeLog::routeQueries);
        const ArResolvedPath resolved = resolver.Resolve(routedUrl);
        require(sameFile(resolved.GetPathString(), routedDirectory / "routed.usda") && !startsWith(resolved, "file:"),
            "a routed file: URL resolves to the native path: " + resolved.GetPathString());
        require(resolved == resolver.Resolve(routedNative),
            "a routed file: URL and its native path resolve to the same string");
        const auto queries = log->take(&BridgeLog::routeQueries);
        require(std::find(queries.begin(), queries.end(), routedUrl) != queries.end(),
            "the route is asked about the file: URL as written");
        const auto asset = resolver.OpenAsset(resolved);
        require(asset && readAssetText(asset).find("FromStorage") != std::string::npos,
            "the native result of a routed file: URL opens with the storage's bytes");
        require(resolver.CreateIdentifier(routedUrl) == routedUrl, "a routed file: URL keeps its form as an identifier");
        // Calls that take the resolved path pair it with the URL as Ar
        // does, and still reach the route: the timestamp and asset info are
        // the storage's, and a new asset resolves to the native path too.
        // This fake storage reports no modification time, so the check is
        // that the call reaches the route under the URL (with #370's first
        // cut it stat'ed the native path, which no route holds).
        log->take(&BridgeLog::otherCalls);
        resolver.GetModificationTimestamp(routedUrl, resolved);
        const auto statCalls = log->take(&BridgeLog::otherCalls);
        require(std::find(statCalls.begin(), statCalls.end(), "stat " + routedUrl) != statCalls.end(),
            "a routed file: URL's timestamp is asked of the route under its file: URL");
        require(!resolver.GetAssetInfo(routedUrl, resolved).version.empty(),
            "a routed file: URL with its native resolved path has the storage's asset info");
        const ArResolvedPath forNew = resolver.ResolveForNewAsset(routedUrl);
        require(forNew == resolved, "a routed file: URL resolves for a new asset to the same native path: " +
            forNew.GetPathString());
        // Existence is the route's answer, as for the native spelling: this
        // storage claims without verifying (resolveVerifiesExistence off).
        const std::string missingUrl = ovsr::test_support::fileUrl(routedDirectory / "missing.usda");
        require(resolver.Resolve(missingUrl) == resolver.Resolve(u8(routedDirectory / "missing.usda")),
            "a routed file: URL the route does not hold resolves as its native spelling does");

        const auto verifying = makeRecordingStorage(objects, log, /*verifiesExistence=*/true);
        ArResolverContextBinder verifyingBinder(ovsr::makeOpenUsdResolverContext(verifying, "verifying"));
        ScopedResolveWarningCheck warnings;
        log->take(&BridgeLog::otherCalls);
        for (const auto& spelling : { u8(routedDirectory / "missing.usda"), missingUrl })
        {
            require(!resolver.Resolve(spelling), "the verifying route reports a miss for " + spelling);
            const auto calls = log->take(&BridgeLog::otherCalls);
            require(std::find(calls.begin(), calls.end(), "stat " + missingUrl) != calls.end(),
                "resolving " + spelling + " asks the route to stat " + missingUrl);
        }
    }
    // An MDL module named by a search-path form (#369) follows
    // look-here-first under routed and unrouted anchors: joined when it exists
    // next to the layer, otherwise bare, resolving through the default search
    // path. A local module is checked on disk, then asked of the route; a
    // routed remote one only of a storage that verifies existence, through
    // Resolve's cached probe. Only NotFound means missing. Under the remote
    // anchor every other name (a sublayer, a texture, a UDIM pattern) is
    // joined and never probed. Under the routed local anchor a sublayer or a
    // texture follows look-here-first too (#417): one route probe each, then
    // bare when missing; a UDIM pattern is still joined unprobed.
    {
        const auto searchDir = scratch / "search-path";
        std::filesystem::create_directories(searchDir);
        writeFile(searchDir / "OmniPBR.mdl", "mdl 1.0;\n");
        require(ovsr::setDefaultSearchPath({ u8(searchDir) }).ok(), "the default search path is set");
        (*objects)[ovsr::test_support::fileUrl(routedDirectory / "Here.mdl")] = ovsr::test_support::bytes("mdl 1.0;\n");
        const std::string remoteRoot = "s3://bucket-369/dir/";
        {
            std::lock_guard<std::mutex> lock(log->mutex);
            log->roots.push_back(remoteRoot);
        }
        (*objects)[remoteRoot + "Here.mdl"] = ovsr::test_support::bytes("mdl 1.0;\n");
        const auto statCount = [&log]() {
            const auto calls = log->take(&BridgeLog::otherCalls);
            return std::count_if(calls.begin(), calls.end(), [](const std::string& call) { return call.rfind("stat ", 0) == 0; });
        };
        const ArResolvedPath local(TfNormPath(u8(routedDirectory / "routed.usda")));
        const ArResolvedPath remote(remoteRoot + "root.usda");
        const std::string joinedLocal = TfNormPath(u8(routedDirectory / "OmniPBR.mdl"));

        // Without verification: a local module missing on disk is asked of
        // the route once; a remote one is joined unprobed.
        {
            ArResolverContextBinder binder(context);
            log->take(&BridgeLog::otherCalls);
            const std::string missingLocal = resolver.CreateIdentifier("OmniPBR.mdl", local);
            require(missingLocal == "OmniPBR.mdl" && statCount() == 1,
                "without existence verification a local MDL name missing on disk and through the route is bare, "
                "asked of the route once: " + missingLocal);
            require(resolver.CreateIdentifier("Here.mdl", local) == TfNormPath(u8(routedDirectory / "Here.mdl")),
                "without existence verification a local MDL name the route serves is joined");
            {
                std::lock_guard<std::mutex> lock(log->mutex);
                log->statOverride = ovsr::StorageStatus::error(ovsr::StorageErrorCode::Unavailable, "flaky");
            }
            require(resolver.CreateIdentifier("OmniPBR.mdl", local) == joinedLocal,
                "without existence verification a route that cannot say keeps the local join");
            {
                std::lock_guard<std::mutex> lock(log->mutex);
                log->statOverride.reset();
            }
            log->take(&BridgeLog::otherCalls);
            require(resolver.CreateIdentifier("OmniPBR.mdl", remote) == remoteRoot + "OmniPBR.mdl" && statCount() == 0,
                "without existence verification a remote MDL name is joined and nothing is probed");
        }
        const auto verifying = makeRecordingStorage(objects, log, /*verifiesExistence=*/true);
        ArResolverContextBinder binder(ovsr::makeOpenUsdResolverContext(verifying, "verifying"));
        log->take(&BridgeLog::otherCalls);
        for (const auto& [anchor, here] : std::vector<std::pair<ArResolvedPath, std::string>>{
                 { local, TfNormPath(u8(routedDirectory / "Here.mdl")) }, { remote, remoteRoot + "Here.mdl" } })
        {
            const std::string where = " under " + anchor.GetPathString();
            require(resolver.CreateIdentifier("OmniPBR.mdl", anchor) == "OmniPBR.mdl",
                "an MDL name the route lacks is bare" + where + ": " + resolver.CreateIdentifier("OmniPBR.mdl", anchor));
            require(sameFile(resolver.Resolve("OmniPBR.mdl"), searchDir / "OmniPBR.mdl"),
                "the bare name resolves through the default search path");
            require(resolver.CreateIdentifier("Here.mdl", anchor) == here, "an MDL name the route holds is joined" + where);
            require(resolver.CreateIdentifier("nvidia/missing.mdl", anchor) == "nvidia/missing.mdl",
                "a nested MDL name the route lacks is bare" + where);
            log->take(&BridgeLog::otherCalls);
            if (anchor == local)
            {
                require(resolver.CreateIdentifier("sub.usda", anchor) == "sub.usda" &&
                        resolver.CreateIdentifier("textures/a.png", anchor) == "textures/a.png" && statCount() == 2,
                    "a missing sublayer or texture is bare after one route probe each" + where);
                require(resolver.CreateIdentifier("textures/t.<UDIM>.png", anchor) != "textures/t.<UDIM>.png" &&
                        statCount() == 0,
                    "a missing UDIM pattern is joined and never probed" + where);
            }
            else
            {
                require(resolver.CreateIdentifier("sub.usda", anchor) != "sub.usda" &&
                        resolver.CreateIdentifier("textures/t.<UDIM>.png", anchor) != "textures/t.<UDIM>.png" &&
                        resolver.CreateIdentifier("textures/a.png", anchor) != "textures/a.png" && statCount() == 0,
                    "a missing sublayer, UDIM pattern or texture is joined and never probed" + where);
            }
            require(resolver.CreateIdentifierForNewAsset("OmniPBR.mdl", anchor) != "OmniPBR.mdl" &&
                    resolver.CreateIdentifier("./OmniPBR.mdl", anchor) != "OmniPBR.mdl",
                "a new asset and a ./ form always join" + where);
            {
                std::lock_guard<std::mutex> lock(log->mutex);
                log->statOverride = ovsr::StorageStatus::error(ovsr::StorageErrorCode::Unavailable, "flaky");
            }
            require(resolver.CreateIdentifier("Flaky.mdl", anchor) != "Flaky.mdl",
                "a route that cannot say keeps the join" + where);
            {
                std::lock_guard<std::mutex> lock(log->mutex);
                log->statOverride.reset();
            }
        }
        // The probe is Resolve's cached one: repeating a name does not stat again.
        log->take(&BridgeLog::otherCalls);
        resolver.CreateIdentifier("Cached.mdl", remote);
        resolver.CreateIdentifier("Cached.mdl", remote);
        resolver.CreateIdentifier("Cached.mdl", remote);
        require(statCount() == 1, "repeated MDL names under one anchor are probed once");

        // A scheme the build does not advertise but the stack routes (Kit's
        // storage-service roots) reaches the primary type's Routed branch.
        const std::string serviceRoot = "omniverse://routed-369/dir/";
        {
            std::lock_guard<std::mutex> lock(log->mutex);
            log->roots.push_back(serviceRoot);
        }
        (*objects)[serviceRoot + "Here.mdl"] = ovsr::test_support::bytes("mdl 1.0;\n");
        const ArResolvedPath service(serviceRoot + "root.usda");
        require(resolver.CreateIdentifier("OmniPBR.mdl", service) == "OmniPBR.mdl",
            "an MDL name a routed storage-service root lacks is bare: " + resolver.CreateIdentifier("OmniPBR.mdl", service));
        require(resolver.CreateIdentifier("Here.mdl", service) == serviceRoot + "Here.mdl" &&
                resolver.CreateIdentifier("sub.usda", service) == serviceRoot + "sub.usda",
            "under a routed storage-service root a present MDL name and a sublayer name are joined");
        // The URI type answers for the primary type's Routed branch: one probe,
        // even when the route errors and nothing is cached.
        {
            std::lock_guard<std::mutex> lock(log->mutex);
            log->statOverride = ovsr::StorageStatus::error(ovsr::StorageErrorCode::Unavailable, "flaky");
        }
        log->take(&BridgeLog::otherCalls);
        require(resolver.CreateIdentifier("Erroring.mdl", service) == serviceRoot + "Erroring.mdl" && statCount() == 1,
            "a routed storage-service root is probed once for an MDL name");
        {
            std::lock_guard<std::mutex> lock(log->mutex);
            log->statOverride.reset();
        }

        // A route that claims the layer but not its directory: the joined
        // module is a local file, so the file system decides.
        const auto soloDirectory = scratch / "solo-369";
        std::filesystem::create_directories(soloDirectory);
        writeFile(soloDirectory / "Present.mdl", "mdl 1.0;\n");
        {
            std::lock_guard<std::mutex> lock(log->mutex);
            log->roots.push_back(ovsr::test_support::fileUrl(soloDirectory / "layer.usda"));
        }
        const ArResolvedPath solo(TfNormPath(u8(soloDirectory / "layer.usda")));
        require(resolver.CreateIdentifier("OmniPBR.mdl", solo) == "OmniPBR.mdl" &&
                resolver.CreateIdentifier("Present.mdl", solo) == TfNormPath(u8(soloDirectory / "Present.mdl")),
            "when the joined module is local, the file system decides: missing bare, present joined");
        // The file: URL spelling of the same anchors gives the same answers
        // (#370), with and without verification: the disk first, then the
        // route that claims the module.
        const ArResolvedPath soloUrl(ovsr::test_support::fileUrl(soloDirectory / "layer.usda"));
        const ArResolvedPath localUrl(ovsr::test_support::fileUrl(routedDirectory / "routed.usda"));
        for (const bool verified : { true, false })
        {
            std::optional<ArResolverContextBinder> unverified;
            if (!verified)
            {
                unverified.emplace(context);
            }
            const std::string where = verified ? " (verified)" : " (unverified)";
            const std::string present = resolver.CreateIdentifier("Present.mdl", soloUrl);
            require(present != "Present.mdl" &&
                    sameFile(resolver.Resolve(present), soloDirectory / "Present.mdl"),
                "an on-disk MDL module beside a routed file: URL anchor stays anchored" + where + ": " + present);
            require(resolver.CreateIdentifier("OmniPBR.mdl", soloUrl) == "OmniPBR.mdl" &&
                    resolver.CreateIdentifier("OmniPBR.mdl", localUrl) == "OmniPBR.mdl",
                "an MDL module missing beside a routed file: URL anchor is bare" + where);
            require(resolver.CreateIdentifier("Here.mdl", localUrl) != "Here.mdl",
                "an MDL module the route serves beside a routed file: URL anchor stays anchored" + where);
        }

        // Unrouted, nothing can say: an MDL name is bare with ArDefaultResolver
        // downstream; other names keep the join.
        const ArResolvedPath unrouted("omniverse://unrouted-369.invalid/dir/layer.usd");
        require(resolver.CreateIdentifier("OmniPBR.mdl", unrouted) == "OmniPBR.mdl" &&
                resolver.CreateIdentifier("nvidia/searchpath_mat.mdl", unrouted) == "nvidia/searchpath_mat.mdl",
            "under an unrouted scheme:// anchor an MDL search-path name is bare");
        require(resolver.CreateIdentifier("sub.usda", unrouted) == "omniverse://unrouted-369.invalid/dir/sub.usda",
            "under an unrouted scheme:// anchor a sublayer name is joined as a URL");
        // OpenUSD sends an advertised scheme's anchor straight to the URI
        // type; unrouted there, the same rule holds.
        const ArResolvedPath unroutedS3("s3://unrouted-369/dir/layer.usd");
        require(resolver.CreateIdentifier("OmniPBR.mdl", unroutedS3) == "OmniPBR.mdl" &&
                resolver.CreateIdentifier("sub.usda", unroutedS3) == "s3://unrouted-369/dir/sub.usda",
            "under an unrouted advertised-scheme anchor an MDL name is bare and a sublayer joined: " +
                resolver.CreateIdentifier("OmniPBR.mdl", unroutedS3));
        {
            // Without verification nothing is asked: the route's absence decides.
            ArResolverContextBinder unverified(context);
            log->take(&BridgeLog::otherCalls);
            const std::string bare = resolver.CreateIdentifier("OmniPBR.mdl", unroutedS3);
            require(bare == "OmniPBR.mdl" && statCount() == 0,
                "without existence verification an MDL name under an unrouted advertised-scheme anchor is bare, "
                "unprobed: " + bare);
        }
        // A bare name keeps its Sdf format arguments as written; only the
        // path is normalized.
        for (const ArResolvedPath& anchor : { unrouted, unroutedS3, ArResolvedPath(remoteRoot + "root.usda") })
        {
            const std::string named = "x/../OmniPBR.mdl:SDF_FORMAT_ARGS:foo=a/../b";
            require(resolver.CreateIdentifier(named, anchor) == "OmniPBR.mdl:SDF_FORMAT_ARGS:foo=a/../b",
                "a bare MDL name keeps its format arguments under " + anchor.GetPathString() + ": " +
                    resolver.CreateIdentifier(named, anchor));
        }
        require(ovsr::setDefaultSearchPath({}).ok(), "the default search path is cleared");
        log->take(&BridgeLog::otherCalls);
    }

    // An Sdf variable expression is not a path: Sdf and Pcp evaluate it
    // before anything resolves, so identifier creation returns it unchanged
    // under every anchor (#393). Kit's default StackConfig routes every local
    // file through a `file:///` root, and joined in the routed native anchor's
    // form the expression became `<dir>/`...``, which Kit's
    // `omni.kit.usd.layers` `move_layer` (`ComputeAbsolutePath`, then
    // `make_relative_url`) wrote back into the root layer as `./`...``.
    {
        const std::string remoteRoot = "s3://bucket-393/dir/";
        {
            std::lock_guard<std::mutex> lock(log->mutex);
            log->roots.push_back(remoteRoot);
        }
        const std::string expressionRoot = u8(routedDirectory / "expression.usda");
        (*objects)[ovsr::test_support::fileUrl(routedDirectory / "expression.usda")] = ovsr::test_support::bytes(
            "#usda 1.0\n(\n    expressionVariables = {\n        bool ROS = 1\n        bool EXTRA = 0\n    }\n"
            "    subLayers = [\n        @`if(${ROS}, \"./routed_sub.usda\")`@,\n"
            "        @`if(${EXTRA}, \"./extra.usda\")`@\n    ]\n)\n");
        const std::vector<std::string> expressions{ "`if(${ROS}, \"./ros.usda\")`", "`\"./a/../b.usda\"`",
            "`if(${ROS}, \"ros.usda\")`", "`${SUB}`", "` `" };
        const std::vector<ArResolvedPath> anchors{ ArResolvedPath(TfNormPath(routedNative)), ArResolvedPath(routedUrl),
            ArResolvedPath(remoteRoot + "root.usda"), ArResolvedPath("omniverse://unrouted-393.invalid/dir/root.usda"),
            ArResolvedPath(root), ArResolvedPath(ovsr::test_support::fileUrl(directory / "root.usda")),
            ArResolvedPath() };
        ArResolverContextBinder binder(context);
        for (const std::string& expression : expressions)
        {
            require(SdfVariableExpression::IsExpression(expression), "Sdf reads " + expression + " as an expression");
            for (const ArResolvedPath& anchor : anchors)
            {
                const std::string where = expression + " under '" + anchor.GetPathString() + "'";
                const std::string identifier = resolver.CreateIdentifier(expression, anchor);
                require(identifier == expression, "an expression's identifier is the expression: " + where + " gave " +
                        identifier);
                const std::string forNew = resolver.CreateIdentifierForNewAsset(expression, anchor);
                require(forNew == expression, "an expression's new-asset identifier is the expression: " + where +
                        " gave " + forNew);
            }
        }
        // Not expressions (Sdf needs more than two characters, opening and
        // closing with a backtick): one or two backticks, a name with only one
        // end quoted, and backticks inside a name, are joined as any relative
        // path is. Each is next to the layer, since a search-path name missing
        // there stays bare under a routed local anchor too (#417), which would
        // look the same as an expression kept unchanged.
        for (const std::string& name : { std::string("`"), std::string("``"), std::string("`open.usda"),
                 std::string("close`.usda"), std::string("close.usda`"), std::string("a`b`.usda") })
        {
            writeFile(routedDirectory / name, "#usda 1.0\n");
        }
        for (const std::string& name : { std::string("`"), std::string("``"), std::string("`open.usda"),
                 std::string("close`.usda"), std::string("close.usda`") })
        {
            require(!SdfVariableExpression::IsExpression(name) &&
                    resolver.CreateIdentifier(name, ArResolvedPath(TfNormPath(routedNative))) ==
                        TfNormPath(u8(routedDirectory / name)),
                "a name that is no expression, " + name + ", is joined to its anchor");
        }
        require(resolver.CreateIdentifier("a`b`.usda", ArResolvedPath(TfNormPath(routedNative))) ==
                TfNormPath(u8(routedDirectory / "a`b`.usda")),
            "a name holding backticks is joined to its anchor");

        // Kit's calls on a routed native root layer: the absolute path of an
        // expression sublayer is the expression, and the layer composes the
        // layer it evaluates to.
        const SdfLayerRefPtr layer = SdfLayer::FindOrOpen(expressionRoot);
        require(static_cast<bool>(layer), "a routed native layer with expression sublayers opens");
        if (layer)
        {
            const std::vector<std::string> sublayers = layer->GetSubLayerPaths();
            require(sublayers.size() == 2, "the layer keeps both expression sublayers");
            for (const std::string& sublayer : sublayers)
            {
                const std::string absolute = layer->ComputeAbsolutePath(sublayer);
                require(absolute == sublayer, "ComputeAbsolutePath keeps an expression sublayer: " + absolute);
                require(SdfComputeAssetPathRelativeToLayer(layer, sublayer) == sublayer,
                    "SdfComputeAssetPathRelativeToLayer keeps an expression sublayer");
            }
        }
        const UsdStageRefPtr stage = UsdStage::Open(expressionRoot, context);
        require(definesPrims(stage, { "/FromStorageSub" }),
            "a routed native layer composes the sublayer its expression evaluates to");
        log->take(&BridgeLog::otherCalls);
    }

    // A routed native file whose name only looks like package syntax is a
    // file, not a package member, and stays writable through the route; a
    // valid package member is refused before the route is asked the outer
    // archive's URL.
    {
        ArResolverContextBinder binder(context);
        for (const char* name : { "shot[01].usda", "bad[.usda" })
        {
            const std::string bracketed = u8(routedDirectory / name);
            std::string whyNot;
            require(resolver.CanWriteAssetToPath(ArResolvedPath(bracketed), &whyNot),
                std::string("a routed file named ") + name + " is writable: " + whyNot);
            require(static_cast<bool>(resolver.OpenAssetForWrite(ArResolvedPath(bracketed), ArResolver::WriteMode::Replace)),
                std::string("a routed file named ") + name + " opens for write");
        }
        const std::string member = u8(routedDirectory / "pkg.usdz") + "[inner.usda]:SDF_FORMAT_ARGS:target=default";
        std::string whyNot;
        require(!resolver.CanWriteAssetToPath(ArResolvedPath(member), &whyNot) &&
                whyNot.find("package-inner") != std::string::npos,
            "a routed package member is not writable: " + whyNot);
        log->take(&BridgeLog::otherCalls);
    }
    require(definesPrims(UsdStage::Open(routedUrl, context), { "/FromStorage", "/FromStorageSub" }),
        "a stage opened by a routed file: URL composes the storage's layer and its relative sublayer");
    log->take(&BridgeLog::otherCalls);
#if !defined(_WIN32)
    // On POSIX a drive spelling (`C:/x`) is a path under the working
    // directory, for local I/O and for the route alike: under a routed
    // working directory it is served through the storage.
    {
        std::filesystem::create_directories(routedDirectory / "C:");
        writeFile(routedDirectory / "C:" / "drive.usda", "#usda 1.0\n\ndef \"DriveFromDisk\"\n{\n}\n");
        (*objects)[ovsr::test_support::fileUrl(routedDirectory / "C:" / "drive.usda")] =
            ovsr::test_support::bytes("#usda 1.0\n\ndef \"DriveFromStorage\"\n{\n}\n");
        (*objects)[ovsr::test_support::fileUrl(routedDirectory / "C:" / "runtime-only.usda")] =
            ovsr::test_support::bytes("#usda 1.0\n");
        const auto previous = std::filesystem::current_path();
        std::filesystem::current_path(routedDirectory);
        {
            ArResolverContextBinder binder(context);
            require(resolver.CreateIdentifier("C:/drive.usda") == "C:/drive.usda", "a drive spelling keeps its form");
            const ArResolvedPath resolved = resolver.Resolve("C:/drive.usda");
            require(sameFile(resolved, routedDirectory / "C:" / "drive.usda"),
                "a drive spelling resolves to the file under the working directory: " + resolved.GetPathString());
            const auto asset = resolver.OpenAsset(resolved);
            require(asset && readAssetText(asset).find("DriveFromStorage") != std::string::npos,
                "a drive spelling under a routed working directory opens with the storage's bytes");
            // Routed at resolution, not only at open: a file the storage
            // holds and the disk does not resolves.
            require(static_cast<bool>(resolver.Resolve("C:/runtime-only.usda")),
                "a drive spelling of a file only the route holds resolves through the route");
        }
        std::filesystem::current_path(previous);
        log->take(&BridgeLog::otherCalls);
    }
#endif
#if defined(_WIN32)
    // A path with no drive (`/x`) is on the working directory's drive, and
    // is asked of a route with that drive, so the same file is routed whether
    // it is named with its drive or without, at resolution and at open.
    const std::string driveless = nativeRootedForm(routedDirectory / "routed.usda");
    if (driveless.empty())
    {
        skip("the routed directory is not on the working directory's drive, so it has no /x spelling");
    }
    else
    {
        ArResolverContextBinder binder(context);
        log->take(&BridgeLog::routeQueries);
        const ArResolvedPath resolved = resolver.Resolve(driveless);
        require(sameFile(resolved, routedDirectory / "routed.usda"), "a /x path resolves: " + resolved.GetPathString());
        const auto asset = resolver.OpenAsset(resolved);
        require(asset && readAssetText(asset).find("FromStorage") != std::string::npos,
            "a /x path under a routed root opens with the storage's bytes");
        const auto queries = log->take(&BridgeLog::routeQueries);
        require(!queries.empty() && std::all_of(queries.begin(), queries.end(),
                    [](const std::string& query) { return query.size() > 10 && query[9] == ':'; }),
            "a /x path is asked of a route with its drive, file:///C:/...");
    }
#endif
    require(definesPrims(UsdStage::Open(routedNative, context), { "/FromStorage", "/FromStorageSub" }),
        "a stage opened by a routed native path composes the storage's layer and its relative sublayer");
    const auto routedCalls = log->take(&BridgeLog::otherCalls);
    require(std::find(routedCalls.begin(), routedCalls.end(), "materialize " + routedUrl) != routedCalls.end() &&
            std::find(routedCalls.begin(), routedCalls.end(), "materialize " + routedSubUrl) != routedCalls.end(),
        "the storage receives the same file: URLs the route was asked about");
    for (const std::string& call : routedCalls)
    {
        require(call.find(" " + routedRoot) != std::string::npos,
            "every routed bridge call names a file: URL under the routed root: " + call);
    }
}

// D-0019 item 8: a local file resolves to its native path, and `.usdc` opens
// as an ArFilesystemAsset whose file handle lets the crate reader map it.
void checkNativeIo(const std::filesystem::path& scratch)
{
    ArResolver& resolver = ArGetResolver();
    const auto directory = scratch / "native-io";
    std::filesystem::create_directories(directory);
    const auto modelPath = directory / "model.usdc";
    {
        const SdfLayerRefPtr layer = SdfLayer::CreateNew(u8(modelPath));
        require(static_cast<bool>(layer), "a .usdc layer is created");
        if (!layer)
        {
            return;
        }
        SdfPrimSpec::New(layer, "Model", SdfSpecifierDef);
        require(layer->Save(), "the .usdc layer saves");
    }
    const std::string url = ovsr::test_support::fileUrl(modelPath);
    const ArResolvedPath resolved = resolver.Resolve(url);
    require(sameFile(resolved.GetPathString(), modelPath) && !startsWith(resolved, "file:"),
        "a file: URL resolves to the native path: " + resolved.GetPathString());
    {
        const auto asset = resolver.OpenAsset(resolved);
        require(std::dynamic_pointer_cast<ArFilesystemAsset>(asset) != nullptr, "a local .usdc opens as an ArFilesystemAsset");
        require(asset && asset->GetFileUnsafe().first != nullptr,
            "the local .usdc exposes its file handle, so the crate reader memory-maps it");
        require(asset && asset->GetBuffer() != nullptr, "the local .usdc maps its buffer");
    }
    const ArTimestamp timestamp = resolver.GetModificationTimestamp(url, resolved);
    require(timestamp.IsValid() && timestamp == ArFilesystemAsset::GetModificationTimestamp(resolved),
        "a file: URL's timestamp is its native file's");
    require(resolver.GetAssetInfo(url, resolved) == ArAssetInfo(), "a local file has ArDefaultResolver's empty asset info");
    require(resolver.GetExtension(url) == "usdc", "a file: URL's extension is its own");
    require(!resolver.IsContextDependentPath(url), "a local form depends on no context");
    const SdfLayerRefPtr layer = SdfLayer::FindOrOpen(url);
    require(layer && layer->GetPrimAtPath(SdfPath("/Model")), "the .usdc layer opens by its file: URL");
}

// D-0019 item 8: a save goes through ArFilesystemWritableAsset, which writes
// a sibling file and replaces the original only on Close, so a save that
// fails leaves the original intact.
void checkAtomicSave(const std::filesystem::path& scratch)
{
    ArResolver& resolver = ArGetResolver();
    const auto directory = scratch / "atomic";
    std::filesystem::create_directories(directory);
    const auto path = directory / "atomic.usda";
    const std::string original = "#usda 1.0\n# original\n";
    writeFile(path, original);
    const std::string url = ovsr::test_support::fileUrl(path);
    const ArResolvedPath target = resolver.ResolveForNewAsset(url);
    require(sameFile(target.GetPathString(), path), "a file: URL resolves for a new asset to its native path");
    {
        const auto writable = resolver.OpenAssetForWrite(target, ArResolver::WriteMode::Replace);
        require(std::dynamic_pointer_cast<ArFilesystemWritableAsset>(writable) != nullptr,
            "a local path opens for write as an ArFilesystemWritableAsset");
        if (writable)
        {
            const std::string replaced = "#usda 1.0\n# replaced\n";
            require(writable->Write(replaced.data(), replaced.size(), 0) == replaced.size(), "the new bytes are written");
            require(readFile(path) == original, "until Close the original file is intact");
            require(writable->Close() && readFile(path) == replaced, "Close replaces the file");
        }
    }

    if (runningAsRoot())
    {
        skip("a failed save needs a directory the process cannot write; running as root");
        return;
    }
    const auto lockedDirectory = directory / "locked";
    std::filesystem::create_directories(lockedDirectory);
    const auto lockedPath = lockedDirectory / "kept.usda";
    writeFile(lockedPath, "#usda 1.0\n(\n    doc = \"original\"\n)\n");
    const std::string kept = readFile(lockedPath);
    const SdfLayerRefPtr layer = SdfLayer::FindOrOpen(ovsr::test_support::fileUrl(lockedPath));
    require(static_cast<bool>(layer), "the layer to fail saving opens");
#if defined(_WIN32)
    const std::string deny = "icacls \"" + u8(lockedDirectory) + "\" /deny *S-1-1-0:(W) >NUL";
    const std::string undeny = "icacls \"" + u8(lockedDirectory) + "\" /remove:d *S-1-1-0 >NUL";
    const bool locked = std::system(deny.c_str()) == 0;
#else
    std::filesystem::permissions(lockedDirectory,
        std::filesystem::perms::owner_write | std::filesystem::perms::group_write | std::filesystem::perms::others_write,
        std::filesystem::perm_options::remove);
    const bool locked = true;
#endif
    if (!locked)
    {
        skip("could not deny writes to a directory");
        return;
    }
    if (layer)
    {
        layer->SetDocumentation("lost");
        TfErrorMark mark;
        require(!layer->Save(), "a save that cannot write its sibling file fails");
        mark.Clear();
        require(readFile(lockedPath) == kept, "the failed save leaves the original intact");
    }
    std::string whyNot;
    const ArResolvedPath newInLocked = resolver.ResolveForNewAsset(ovsr::test_support::fileUrl(lockedDirectory / "new.usda"));
    require(!resolver.CanWriteAssetToPath(newInLocked, &whyNot) && whyNot.find("not writable") != std::string::npos,
        "a new file in a read-only directory is not writable, with a reason: " + whyNot);
#if defined(_WIN32)
    std::system(undeny.c_str());
#else
    std::filesystem::permissions(lockedDirectory, std::filesystem::perms::owner_all, std::filesystem::perm_options::add);
#endif
}

// D-0019 item 8 and #313's local case: the write check reads the file's
// permissions, or its directory's for a new file. ArDefaultResolver always
// says yes.
void checkWriteChecks(const std::filesystem::path& scratch)
{
    ArResolver& resolver = ArGetResolver();
    const auto directory = scratch / "write-checks";
    std::filesystem::create_directories(directory / "sub");
    const auto writablePath = directory / "writable.usda";
    const auto readOnlyPath = directory / "read-only.usda";
    writeFile(writablePath, "#usda 1.0\n");
    writeFile(readOnlyPath, "#usda 1.0\n");
    std::string whyNot = "untouched";
    require(resolver.CanWriteAssetToPath(resolver.Resolve(u8(writablePath)), &whyNot),
        "a writable local file is writable: " + whyNot);
    require(resolver.CanWriteAssetToPath(resolver.ResolveForNewAsset(u8(directory / "new.usda")), &whyNot),
        "a new file in a writable directory is writable: " + whyNot);
    require(resolver.CanWriteAssetToPath(resolver.ResolveForNewAsset(u8(directory / "missing" / "deeper" / "new.usda")), &whyNot),
        "a new file under missing directories in a writable one is writable: " + whyNot);
    whyNot.clear();
    // A directory resolves to itself, as with ArDefaultResolver (an Asset
    // Converter output folder); the parity matrix covers every local form.
    require(sameFile(resolver.Resolve(u8(directory / "sub")).GetPathString(), directory / "sub"),
        "a directory resolves to its path");
    // A writable directory is writable, as ArDefaultResolver says of every path.
    require(resolver.CanWriteAssetToPath(ArResolvedPath(u8(directory / "sub")), &whyNot),
        "a writable directory is writable: " + whyNot);
    // Refused for a superuser too: the file's permissions decide, as
    // OmniUsdResolver and the ovstorage file backend decide.
    std::filesystem::permissions(readOnlyPath,
        std::filesystem::perms::owner_write | std::filesystem::perms::group_write | std::filesystem::perms::others_write,
        std::filesystem::perm_options::remove);
    whyNot.clear();
    const ArResolvedPath readOnly = resolver.Resolve(ovsr::test_support::fileUrl(readOnlyPath));
    require(!resolver.CanWriteAssetToPath(readOnly, &whyNot) && whyNot.find("not writable") != std::string::npos,
        "a local file without write permission is not writable, with a reason: " + whyNot);
    std::filesystem::permissions(readOnlyPath, std::filesystem::perms::owner_write, std::filesystem::perm_options::add);
}

// `url` is refused at every Ar entry point. OpenUSD's dispatcher is used
// throughout, so a package path takes the same split-and-join route a
// composition does. (#271's `checkRejectedEverywhere`.)
void checkRejectedEverywhere(const std::string& url, const std::string& what)
{
    ArResolver& resolver = ArGetResolver();
    const auto staysUrl = [](const std::string& path) { return startsWith(path, "file:"); };
    require(staysUrl(resolver.CreateIdentifier(url)), what + ": CreateIdentifier keeps the URL");
    const std::string newIdentifier = resolver.CreateIdentifierForNewAsset(url);
    require(staysUrl(newIdentifier), what + ": CreateIdentifierForNewAsset keeps the URL");
    require(!resolver.Resolve(url), what + ": Resolve is empty");
    const ArResolvedPath newResolved = resolver.ResolveForNewAsset(newIdentifier);
    require(staysUrl(newResolved.GetPathString()), what + ": ResolveForNewAsset keeps the URL: " + newResolved.GetPathString());
    std::string whyNot;
    require(!resolver.CanWriteAssetToPath(newResolved, &whyNot) &&
            (ArIsPackageRelativePath(newResolved) || !whyNot.empty()),
        what + ": CanWriteAssetToPath refuses it with a reason");
    require(!resolver.OpenAssetForWrite(newResolved, ArResolver::WriteMode::Replace), what + ": OpenAssetForWrite refuses it");
    const ArResolvedPath asResolved(url);
    require(!resolver.OpenAsset(asResolved), what + ": OpenAsset refuses it");
    require(!resolver.GetModificationTimestamp(url, asResolved).IsValid(), what + ": no timestamp");
    require(resolver.GetAssetInfo(url, asResolved) == ArAssetInfo(), what + ": no asset info");
    // OpenUSD answers a package path's extension from its inner path without
    // calling the primary type; the open above still fails.
    const std::string extension =
        ArIsPackageRelativePath(url) ? TfGetExtension(ArSplitPackageRelativePathInner(url).second) : std::string();
    require(resolver.GetExtension(url) == extension, what + ": GetExtension");
}

// The rejections reused from #271 (D-0019 item 9's "still rejected" list),
// one named case each, alone and as a package's outer path naming an existing
// inner file that must never be reached in its place.
void checkRejections(const std::filesystem::path& scratch)
{
    ArResolver& resolver = ArGetResolver();
    const auto directory = scratch / "rejections";
    std::filesystem::create_directories(directory);
    writeFile(directory / "scene.usda", "#usda 1.0\n");
    writeFile(directory / "sub.usda", "#usda 1.0\n");
    writeFile(directory / "probe.usda", "#usda 1.0\ndef \"Probe\"\n{\n}\n");
    const std::string base = ovsr::test_support::fileRootUrl(directory);
    const std::string probe = u8(directory / "probe.usda");
    const std::string newInner = u8(directory / "new-in-rejected-package.usda");

    struct Case
    {
        std::string name;
        // The URL is before + extension + after.
        std::string before;
        std::string after;
    };
    std::vector<Case> cases{
        { "query", base + "scene", "?x=1" },
        { "fragment", base + "scene", "#frag" },
        { "invalid escape", base + "bad%zz", "" },
        { "NUL escape", base + "no%00", "" },
        { "escape decoding to package brackets", base + "a%5Binner%5D", "" },
        { "escape decoding to SDF arguments", base + "a.usda%3ASDF_FORMAT_ARGS%3Ax=1", "" },
        { "relative file: URL", "file:relative/scene", "" },
        { "network share while shares are denied", "file://elsewhere/share/scene", "" },
    };
#if defined(_WIN32)
    cases.push_back({ "Windows file: URL with no drive", "file:///tmp/scene", "" });
    cases.push_back({ "Windows drive-relative file: URL", "file:/C:scene", "" });
#endif
    for (const Case& rejected : cases)
    {
        checkRejectedEverywhere(rejected.before + ".usda" + rejected.after, rejected.name);
        for (const std::string& inner : { probe, newInner })
        {
            const std::string packaged = rejected.before + ".usdz" + rejected.after + "[" + inner + "]";
            checkRejectedEverywhere(packaged, rejected.name + " (package outer)");
            require(!SdfLayer::FindOrOpen(packaged), rejected.name + ": a rejected package does not open: " + packaged);
        }
    }
    require(!std::filesystem::exists(directory / "new-in-rejected-package.usda"),
        "nothing was written through a rejected package");
    {
        TfErrorMark mark;
        require(!SdfLayer::CreateNew("file://elsewhere/new.usda"), "no layer is created at a refused URL");
        mark.Clear();
    }

    // A relative path under a rejected anchor is joined to the URL and
    // refused with it; distinct relative paths keep distinct identifiers.
    const ArResolvedPath rejectedAnchor(std::string("file://elsewhere/scene.usda"));
    std::vector<std::string> anchored;
    for (const std::string& relative : { std::string("./sub.usda"), std::string("./ref.usda"), std::string("pkg.usdz[" + probe + "]") })
    {
        const std::string identifier = resolver.CreateIdentifier(relative, rejectedAnchor);
        require(startsWith(identifier, "file://elsewhere/"), "anchored to a refused URL, a join stays under it: " + identifier);
        require(!resolver.Resolve(identifier), "the join does not resolve: " + identifier);
        require(std::find(anchored.begin(), anchored.end(), identifier) == anchored.end(),
            "distinct anchored paths keep distinct identifiers: " + identifier);
        anchored.push_back(identifier);
    }
    // An absolute path does not depend on its anchor, refused or not.
    require(resolver.CreateIdentifier(probe, rejectedAnchor) == resolver.CreateIdentifier(probe),
        "an absolute path anchored to a refused URL keeps its own identifier");
    // An anchor's authority is never part of its path (RFC 3986 section
    // 5.2.3): `localhost/...` under `file://elsewhere` stays under it.
    for (const std::string anchor : { "file://elsewhere", "file://elsewhere/" })
    {
        const std::string identifier = resolver.CreateIdentifier("localhost/tmp/x.usda", ArResolvedPath(anchor));
        require(startsWith(identifier, "file://elsewhere/localhost/"),
            "the authority survives the join under " + anchor + ": " + identifier);
        require(!resolver.Resolve(identifier) && !resolver.OpenAsset(ArResolvedPath(identifier)),
            "the join under " + anchor + " neither resolves nor opens");
    }
    // A join is checked again: under a URL rejected only for its query, the
    // join drops the query, a `/` inside it included, and names a local file
    // in the anchor's `file:` form.
    for (const std::string query : { "?x=1", "?x=a/b" })
    {
        const std::string identifier =
            resolver.CreateIdentifier("sub.usda", ArResolvedPath(base + "scene.usda" + query));
        require(identifier == base + "sub.usda" && sameFile(resolver.Resolve(identifier), directory / "sub.usda"),
            "under a URL with the query " + query + ", the join names the local file: " + identifier);
    }
}

// D-0019 item 6: a relative path under a valid `file:` anchor is joined in
// the anchor's form, with ArDefaultResolver's two rules: CreateIdentifier
// looks here first, CreateIdentifierForNewAsset always joins.
void checkFileUrlAnchors(const std::filesystem::path& scratch)
{
    ArResolver& resolver = ArGetResolver();
    const auto directory = scratch / "file anchors";
    std::filesystem::create_directories(directory / "nested");
    writeFile(directory / "root.usda", "#usda 1.0\n");
    writeFile(directory / "my sub.usda", "#usda 1.0\n");
    writeFile(directory / "nested" / "child.usda", "#usda 1.0\n");
    const std::string base = ovsr::test_support::fileRootUrl(directory);
    for (const std::string& anchorUrl : { base + "root.usda", fileSingleSlashForm(directory / "root.usda") })
    {
        const ArResolvedPath anchor(anchorUrl);
        const std::string prefix = anchorUrl.substr(0, anchorUrl.size() - std::string("root.usda").size());
        require(resolver.CreateIdentifier("./my sub.usda", anchor) == prefix + "my%20sub.usda",
            "a relative path under " + anchorUrl + " is joined in its form, encoded: " +
                resolver.CreateIdentifier("./my sub.usda", anchor));
        require(resolver.CreateIdentifier("nested/../my sub.usda", anchor) == prefix + "my%20sub.usda",
            "dot segments are removed from the join");
        require(resolver.CreateIdentifier("nested/child.usda", anchor) == prefix + "nested/child.usda",
            "a search-path form whose anchored file exists is joined");
        require(resolver.CreateIdentifier("missing.usda", anchor) == "missing.usda",
            "a search-path form whose anchored file does not exist stays unanchored (look here first)");
        require(resolver.CreateIdentifierForNewAsset("missing.usda", anchor) == prefix + "missing.usda",
            "a new asset is always joined to the anchor");
        require(sameFile(resolver.Resolve(prefix + "my%20sub.usda"), directory / "my sub.usda"),
            "the joined URL resolves to the native file");
    }
}

// D-0019 item 13 and #319: a local UDIM tile-set pattern resolves to itself
// when a tile exists, else empty, for each tag, raw or percent-encoded, as a
// native path or a `file:` URL, with no storage and with existence
// verification on and off.
void checkUdim(const std::filesystem::path& scratch)
{
    ArResolver& resolver = ArGetResolver();
    const auto directory = scratch / "udim";
    std::filesystem::create_directories(directory);
    for (const char* tile : { "tex.1001.png", "tex.1002.png", "zb.u0_v0.png", "mb.u10_v1.png", "wrong.1000.png",
             "wrong.abcd.png" })
    {
        writeFile(directory / tile, "png");
    }
    const std::string base = ovsr::test_support::fileRootUrl(directory);
    const auto native = [&directory](const char* name) { return u8(directory / name); };
    const auto pattern = [&directory](const char* name) { return TfAbsPath(u8(directory / name)); };
    struct Expectation
    {
        std::string assetPath;
        std::string resolved;
    };
    const std::vector<Expectation> expectations{
        { native("tex.<UDIM>.png"), pattern("tex.<UDIM>.png") },
        { base + "tex.<UDIM>.png", pattern("tex.<UDIM>.png") },
        { base + "tex.%3CUDIM%3E.png", pattern("tex.<UDIM>.png") },
        { base + "tex.%3cUDIM%3e.png", pattern("tex.<UDIM>.png") },
        { native("zb.<UVTILE0>.png"), pattern("zb.<UVTILE0>.png") },
        { native("mb.<UVTILE1>.png"), pattern("mb.<UVTILE1>.png") },
        { base + "mb.%3CUVTILE1%3E.png", pattern("mb.<UVTILE1>.png") },
        { native("zb.<UVTILE1>.png"), "" },
        { native("wrong.<UDIM>.png"), "" },
        { native("none.<UDIM>.png"), "" },
        { base + "none.%3CUDIM%3E.png", "" },
    };
    const auto check = [&](const std::string& when) {
        for (const Expectation& expected : expectations)
        {
            const std::string resolved = resolver.Resolve(expected.assetPath).GetPathString();
            require(resolved == expected.resolved,
                when + ": " + expected.assetPath + " resolves to '" + expected.resolved + "', got '" + resolved + "'");
        }
    };
    check("no storage");
    for (const bool verifies : { true, false })
    {
        auto options = ovsr::defaultResolverOptions();
        options.resolveVerifiesExistence = verifies;
        options.storageBridgeFactory = []() {
            return std::make_unique<ovsr::test_support::FakeStorageBridge>(
                std::make_shared<ovsr::test_support::ObjectMap>());
        };
        auto created = ovsr::createResolverStorage(std::move(options));
        require(created.ok() && created.storage, "a storage for the UDIM check is created");
        if (!created.ok())
        {
            continue;
        }
        ArResolverContextBinder binder(ovsr::makeOpenUsdResolverContext(created.storage, "udim"));
        check(std::string("resolveVerifiesExistence ") + (verifies ? "on" : "off"));
    }
}

void localFormsScenario(const std::filesystem::path& scratch)
{
    ArSetPreferredResolver(kPrimaryTypeName);
    ArGetResolver();
    require(TfType::Find(ArGetUnderlyingResolver()) == TfType::FindByName(kPrimaryTypeName),
        "the chained type is OpenUSD's primary resolver");

    const std::vector<Form> forms{
        { "/x", nativeRootedForm },
        { "C:/x", nativeDriveForm },
        { "file:/x", fileSingleSlashForm },
        { "file:///x", fileTripleSlashForm },
    };
    for (std::size_t index = 0; index < forms.size(); ++index)
    {
        checkRoundTrip(scratch / ("round-trip-" + std::to_string(index)), forms[index]);
    }
    // A percent-encoded `file:` URL (a space, `%25`, non-ASCII) keeps its
    // exact spelling, lowercase escapes included.
    const auto encodedDirectory = scratch / fromU8("encoded dir 100% caf\xC3\xA9");
    checkRoundTrip(encodedDirectory, { "percent-encoded file:///x", fileTripleSlashForm });
    checkRoundTrip(encodedDirectory / "lower", { "lowercase-escaped file:///x", [](const std::filesystem::path& path) {
                       std::string url = ovsr::test_support::fileUrl(path);
                       const std::string upper = "%C3%A9";
                       const auto found = url.find(upper);
                       return found == std::string::npos ? url : url.replace(found, upper.size(), "%c3%a9");
                   } });
    {
        const std::string url = ovsr::test_support::fileUrl(encodedDirectory / "new layer.usda");
        require(url.find("%20") != std::string::npos && url.find("%25") != std::string::npos &&
                url.find("%C3%A9") != std::string::npos,
            "the encoded URL holds a space, a %25 and a non-ASCII escape: " + url);
        require(ArGetResolver().CreateIdentifier(url) == url, "CreateIdentifier keeps the encoded URL exactly");
        const SdfLayerRefPtr created = SdfLayer::CreateNew(url);
        require(created && created->GetIdentifier() == url && created->Save() &&
                std::filesystem::exists(encodedDirectory / "new layer.usda"),
            "a new layer by the encoded URL keeps it as its identifier and saves at the decoded path");
    }

    checkDriveCaseIdentity(scratch);
    checkFileUrlOnlyForRoutes(scratch);
    checkNativeIo(scratch);
    checkAtomicSave(scratch);
    checkWriteChecks(scratch);
    checkRejections(scratch);
    checkFileUrlAnchors(scratch);
    checkUdim(scratch);
}

} // namespace

// A recording fake downstream for the network-share scenarios: it answers a
// bare name that starts with `share-` with a UNC path, as a search path on a
// share would, and records every call.
namespace
{
std::mutex g_callsMutex;
std::vector<std::string> g_calls;

void record(std::string call)
{
    std::lock_guard<std::mutex> lock(g_callsMutex);
    g_calls.push_back(std::move(call));
}

std::vector<std::string> takeCalls()
{
    std::lock_guard<std::mutex> lock(g_callsMutex);
    return std::exchange(g_calls, {});
}
} // namespace

class OvsTestShareRecordingDownstream final : public ArResolver
{
protected:
    std::string _CreateIdentifier(const std::string& assetPath, const ArResolvedPath& anchorAssetPath) const override
    {
        record("CreateIdentifier " + assetPath + " @" + anchorAssetPath.GetPathString());
        return "downstream-id:" + assetPath;
    }
    std::string _CreateIdentifierForNewAsset(const std::string& assetPath, const ArResolvedPath& anchorAssetPath) const override
    {
        record("CreateIdentifierForNewAsset " + assetPath + " @" + anchorAssetPath.GetPathString());
        return "downstream-new-id:" + assetPath;
    }
    ArResolvedPath _Resolve(const std::string& assetPath) const override
    {
        record("Resolve " + assetPath);
        return ArResolvedPath(startsWith(assetPath, "share-") ? "\\\\server\\share\\" + assetPath : "downstream:/" + assetPath);
    }
    ArResolvedPath _ResolveForNewAsset(const std::string& assetPath) const override
    {
        record("ResolveForNewAsset " + assetPath);
        return ArResolvedPath("downstream-new:/" + assetPath);
    }
    ArAssetInfo _GetAssetInfo(const std::string& assetPath, const ArResolvedPath& resolvedPath) const override
    {
        record("GetAssetInfo " + assetPath + " " + resolvedPath.GetPathString());
        ArAssetInfo info;
        info.version = "downstream-version";
        return info;
    }
    ArTimestamp _GetModificationTimestamp(const std::string& assetPath, const ArResolvedPath& resolvedPath) const override
    {
        record("GetModificationTimestamp " + assetPath + " " + resolvedPath.GetPathString());
        return ArTimestamp(42.0);
    }
    std::shared_ptr<ArAsset> _OpenAsset(const ArResolvedPath& resolvedPath) const override
    {
        record("OpenAsset " + resolvedPath.GetPathString());
        return nullptr;
    }
    bool _CanWriteAssetToPath(const ArResolvedPath& resolvedPath, std::string* whyNot) const override
    {
        record("CanWriteAssetToPath " + resolvedPath.GetPathString());
        return true;
    }
    std::shared_ptr<ArWritableAsset> _OpenAssetForWrite(const ArResolvedPath& resolvedPath, WriteMode) const override
    {
        record("OpenAssetForWrite " + resolvedPath.GetPathString());
        return nullptr;
    }
};

AR_DEFINE_RESOLVER(OvsTestShareRecordingDownstream, ArResolver);

namespace
{

void writeDownstreamPlugInfo(const std::filesystem::path& directory)
{
    std::filesystem::create_directories(directory);
    writeFile(directory / "plugInfo.json",
        "{\n  \"Plugins\": [\n    {\n"
        "      \"Info\": { \"Types\": { \"OvsTestShareRecordingDownstream\": { \"bases\": [ \"ArResolver\" ] } } },\n"
        "      \"LibraryPath\": \"\",\n      \"Name\": \"ovs test share recording downstream\",\n"
        "      \"ResourcePath\": \".\",\n      \"Root\": \".\",\n      \"Type\": \"library\"\n    }\n  ]\n}\n");
}

// `unc` is refused at every entry point and never reaches the downstream;
// `twin`, a local file the spelling would reach if it were opened as a path,
// is untouched.
void checkRefusedEverywhere(const std::string& unc, const std::string& expectedReason)
{
    ArResolver& resolver = ArGetResolver();
    takeCalls();
    require(resolver.CreateIdentifier(unc) == unc && resolver.CreateIdentifierForNewAsset(unc) == unc,
        unc + ": identifier creation returns it unchanged");
    require(!resolver.Resolve(unc), unc + ": Resolve is empty");
    require(resolver.ResolveForNewAsset(unc).GetPathString() == unc, unc + ": ResolveForNewAsset returns it unchanged");
    const ArResolvedPath asResolved(unc);
    std::string whyNot;
    require(!resolver.CanWriteAssetToPath(asResolved, &whyNot) && whyNot.find(expectedReason) != std::string::npos,
        unc + ": CanWriteAssetToPath refuses it, saying why: " + whyNot);
    require(!resolver.OpenAssetForWrite(asResolved, ArResolver::WriteMode::Replace), unc + ": OpenAssetForWrite refuses it");
    require(!resolver.OpenAsset(asResolved), unc + ": OpenAsset refuses it");
    require(!resolver.GetModificationTimestamp(unc, asResolved).IsValid(), unc + ": no timestamp");
    require(resolver.GetAssetInfo(unc, asResolved) == ArAssetInfo(), unc + ": no asset info");
    require(resolver.GetExtension(unc).empty(), unc + ": no extension");
    for (const std::string& call : takeCalls())
    {
        require(false, unc + ": the downstream never receives it: " + call);
    }
}

// Every UNC spelling D-0019 item 9 lists, refused while shares are denied.
std::vector<std::string> uncSpellings()
{
    return { "\\\\server\\share\\x.usda", "//server/share/x.usda", "\\\\/server\\share\\x.usda", "/\\server/share/x.usda",
        "\\\\.\\C:\\x.usda", "//?/C:/x.usda", "\\\\.\\C:\\..\\UNC\\attacker\\share\\x.usda",
        "//./C:/../UNC/attacker/share/x.usda", "\\\\?\\UNC\\server\\share\\x.usda", "\\\\?\\GLOBALROOT\\x.usda",
        "\\\\.\\pipe\\x.usda", "\\\\?\\C:\\a\\..\\x.usda", "\\\\?\\C:\\.\\x.usda", "\\\\?\\C:/x.usda",
        "file://server/share/x.usda", "file:////server/share/x.usda", "file:/%5C%5Cserver/share/x.usda",
        "\\??\\UNC\\server\\share\\x.usda", "/?\?/UNC/server/share/x.usda", "\\?\?/C:/x.usda",
        "\\GLOBAL??\\UNC\\server\\share\\x.usda", "/global?\?/UNC/server/x.usda",
        "\\Device\\Mup\\server\\share\\x.usda" };
}

// The same file spelled as a share, so a refused spelling would reach it if
// it were opened: on Linux and macOS `//x` names `/x`; on Windows the
// administrative share of the file's drive.
std::string uncTwin(const std::filesystem::path& path)
{
#if defined(_WIN32)
    const std::string native = u8(path);
    if (native.size() < 3 || native[1] != ':')
    {
        return {};
    }
    return "\\\\localhost\\" + native.substr(0, 1) + "$" + native.substr(2);
#else
    return "/" + u8(path);
#endif
}

void sharesDeniedScenario(const std::filesystem::path& scratch)
{
    const ovsr::StorageStatus chosen = ovsr::setPrimaryDownstreamResolver("OvsTestShareRecordingDownstream");
    require(chosen.ok(), "the host API chooses the recording downstream: " + chosen.message);
    ArSetPreferredResolver(kPrimaryTypeName);
    ArResolver& resolver = ArGetResolver();
    require(TfType::Find(ArGetUnderlyingResolver()) == TfType::FindByName(kPrimaryTypeName),
        "the chained type is OpenUSD's primary resolver");
#if defined(_WIN32)
    const std::string reason = "network shares are denied";
#else
    const std::string reason = "not opened on this platform";
#endif

    // The default is deny, and a setting after the first resolve is refused.
    const ovsr::StorageStatus late = ovsr::setPrimaryNetworkShareAccess(ovsr::NetworkShareAccess::Allow);
    require(late.code == ovsr::StorageErrorCode::Unavailable && late.message.find("denied") != std::string::npos,
        "a setting after the first resolve is Unavailable and names the setting kept: " + late.message);

    for (const std::string& unc : uncSpellings())
    {
        checkRefusedEverywhere(unc, reason);
    }
    // A refused spelling of an existing file: no read, and no write lands.
    std::filesystem::create_directories(scratch / "twin");
    writeFile(scratch / "twin" / "existing.usda", "#usda 1.0\n\ndef \"Existing\"\n{\n}\n");
    writeFile(scratch / "twin" / "bad[.usda", "#usda 1.0\n\ndef \"Bad\"\n{\n}\n");
    const std::string twin = uncTwin(scratch / "twin" / "existing.usda");
    const std::string twinNew = uncTwin(scratch / "twin" / "new.usda");
    if (!twin.empty())
    {
        checkRefusedEverywhere(twin, reason);
        require(!SdfLayer::FindOrOpen(twin), "a share spelling of an existing file does not open");
        TfErrorMark mark;
        require(!SdfLayer::CreateNew(twinNew), "no layer is created at a share spelling");
        mark.Clear();
        require(!std::filesystem::exists(scratch / "twin" / "new.usda"), "nothing is written through a share spelling");

        // Malformed spellings of the same share stay owned and refused, never
        // forwarded: a NUL byte and a suffix a filesystem API would cut off,
        // and an unmatched bracket, which is no package to Ar. Composition
        // through a local layer naming them reaches neither file.
        const std::string nulSuffix("\0suffix.usda", 12);
        const std::string badTwin = uncTwin(scratch / "twin" / "bad[.usda");
        checkRefusedEverywhere(twin + nulSuffix, "NUL byte");
        checkRefusedEverywhere(badTwin, reason);
        const auto composing = scratch / "twin" / "composing.usda";
        writeFile(composing,
            "#usda 1.0\n(\n    subLayers = [\n        @" + twin + nulSuffix + "@,\n        @" + badTwin +
                "@\n    ]\n)\n\ndef \"Composing\"\n{\n}\n");
        TfErrorMark composeMark;
        const UsdStageRefPtr stage = UsdStage::Open(u8(composing));
        composeMark.Clear();
        require(definesPrims(stage, { "/Composing" }) && !stage->GetPrimAtPath(SdfPath("/Existing")) &&
                !stage->GetPrimAtPath(SdfPath("/Bad")),
            "a local layer naming malformed share spellings composes neither shared file");
    }
    {
        // Not a share: a local path with a NUL byte is refused too, and one
        // with an unmatched bracket is one local file, as ArDefaultResolver
        // reads it.
        const std::string nulSuffix("\0suffix.usda", 12);
        checkRefusedEverywhere(u8(scratch / "twin" / "existing.usda") + nulSuffix, "NUL byte");
        const std::string bad = u8(scratch / "twin" / "bad[.usda");
        const ArResolvedPath badResolved = resolver.Resolve(bad);
        require(sameFile(badResolved, scratch / "twin" / "bad[.usda") &&
                std::dynamic_pointer_cast<ArFilesystemAsset>(resolver.OpenAsset(badResolved)) != nullptr,
            "a local path with an unmatched bracket resolves and opens as one local file");
        require(takeCalls().empty(), "neither reaches the downstream");
    }

    // A relative path under a UNC anchor is joined in the anchor's form,
    // without a filesystem call, and never forwarded; `..` cannot climb out
    // of the share's two leading separators.
    takeCalls();
    const ArResolvedPath anchor(std::string("\\\\server\\share\\dir\\root.usda"));
    require(resolver.CreateIdentifier("sub.usda", anchor) == "\\\\server\\share\\dir\\sub.usda" &&
            resolver.CreateIdentifierForNewAsset("./new.usda", anchor) == "\\\\server\\share\\dir\\new.usda",
        "a relative path under a UNC anchor is joined in the anchor's form: " +
            resolver.CreateIdentifier("sub.usda", anchor));
    const std::string climbed = resolver.CreateIdentifier("../../../../x.usda", anchor);
    require(startsWith(climbed, "\\\\") && !resolver.Resolve(climbed), "a climbing join stays UNC and refused: " + climbed);
    // An NT object-manager anchor keeps its namespace prefix (and `UNC` and
    // the server) the same way.
    const ArResolvedPath ntAnchor(std::string("\\?\?\\UNC\\server\\share\\dir\\root.usda"));
    require(resolver.CreateIdentifier("sub.usda", ntAnchor) == "\\?\?\\UNC\\server\\share\\dir\\sub.usda" &&
            resolver.CreateIdentifier("../../../../../x.usda", ntAnchor) == "\\?\?\\UNC\\server\\x.usda" &&
            resolver.CreateIdentifierForNewAsset("../../../y.usda", ArResolvedPath(std::string("/?\?/a/b/root.usda"))) ==
                "/?\?/y.usda",
        "a relative path under an NT object-manager anchor stays in its namespace: " +
            resolver.CreateIdentifier("../../../../../x.usda", ntAnchor));
    require(!resolver.Resolve(resolver.CreateIdentifier("../../../../../x.usda", ntAnchor)),
        "a climbing join under an NT object-manager anchor stays refused");
    // Under an NT drive anchor the drive is kept too: `..` cannot climb from
    // `\??\C:\` into the object-manager namespace root.
    const ArResolvedPath ntDriveAnchor(std::string("\\?\?\\C:\\a\\root.usda"));
    require(resolver.CreateIdentifier("../../../../x.usda", ntDriveAnchor) == "\\?\?\\C:\\x.usda" &&
            resolver.CreateIdentifierForNewAsset("../b/y.usda", ntDriveAnchor) == "\\?\?\\C:\\b\\y.usda",
        "a relative path under an NT drive anchor stays on the drive: " +
            resolver.CreateIdentifier("../../../../x.usda", ntDriveAnchor));
    require(takeCalls().empty(), "a relative path under a UNC anchor never reaches the downstream");

    // A forwarded result that names a share is refused like the share.
    require(!resolver.Resolve("share-x.usda"), "a forwarded resolve whose result names a share is refused");
    require(resolver.Resolve("plain.usda").GetPathString() == "downstream:/plain.usda",
        "another forwarded resolve keeps the downstream's result");
    const auto resolveCalls = takeCalls();
    require(std::count(resolveCalls.begin(), resolveCalls.end(), "Resolve share-x.usda") == 1 &&
            std::count(resolveCalls.begin(), resolveCalls.end(), "Resolve plain.usda") == 1,
        "both resolves are forwarded");
    // Metadata calls with a forwarded asset path but a share resolved path
    // are refused before classifying.
    const ArResolvedPath shareResolved(std::string("\\\\server\\share\\plain.usda"));
    require(!resolver.GetModificationTimestamp("plain.usda", shareResolved).IsValid() &&
            resolver.GetAssetInfo("plain.usda", shareResolved) == ArAssetInfo(),
        "a forwarded asset path with a share resolved path gets no timestamp or asset info");
    require(takeCalls().empty(), "the downstream never sees the share resolved path");

    // A local form is ours whatever the downstream: resolution, opening,
    // timestamps, the write check and writing never reach it, and use Ar's
    // filesystem assets (D-0019 item 8).
    {
        const auto localPath = scratch / "twin" / "local.usda";
        writeFile(localPath, "#usda 1.0\n");
        takeCalls();
        const std::string local = ovsr::test_support::fileUrl(localPath);
        const ArResolvedPath resolved = resolver.Resolve(local);
        require(sameFile(resolved, localPath), "a local form resolves without the downstream");
        require(std::dynamic_pointer_cast<ArFilesystemAsset>(resolver.OpenAsset(resolved)) != nullptr,
            "a local form opens as an ArFilesystemAsset whatever the downstream");
        require(resolver.GetModificationTimestamp(local, resolved).IsValid() &&
                resolver.GetAssetInfo(local, resolved) == ArAssetInfo(),
            "a local form's metadata is its file's");
        std::string localWhyNot;
        require(resolver.CanWriteAssetToPath(resolver.ResolveForNewAsset(local), &localWhyNot),
            "a writable local form is writable whatever the downstream: " + localWhyNot);
        const auto writable = resolver.OpenAssetForWrite(resolved, ArResolver::WriteMode::Replace);
        require(std::dynamic_pointer_cast<ArFilesystemWritableAsset>(writable) != nullptr,
            "a local form opens for write as an ArFilesystemWritableAsset whatever the downstream");
        if (writable)
        {
            writable->Close();
        }
        for (const std::string& call : takeCalls())
        {
            require(false, "a local form never reaches the downstream: " + call);
        }
    }

    // A local-drive device path is not UNC: the share setting does not
    // refuse it.
    std::string whyNot;
    resolver.CanWriteAssetToPath(ArResolvedPath(std::string("\\\\?\\C:\\no-such-dir\\x.usda")), &whyNot);
    require(whyNot.find(reason) == std::string::npos, "a local-drive device path is not refused as a share: " + whyNot);
#if !defined(_WIN32)
    // On POSIX a device spelling is a file name under the working directory,
    // as its route URL is: it resolves, for an existing and a new asset, to
    // that file's absolute path, as `C:/x` does, so the resolved path does
    // not depend on the working directory at open time.
    {
        const std::string spelling = "\\\\?\\C:\\device.usda";
        writeFile(scratch / "twin" / spelling, "#usda 1.0\n");
        const auto previous = std::filesystem::current_path();
        std::filesystem::current_path(scratch / "twin");
        const ArResolvedPath resolved = resolver.Resolve(spelling);
        const ArResolvedPath forNew = resolver.ResolveForNewAsset(spelling);
        std::filesystem::current_path(previous);
        require(startsWith(resolved, "/") && sameFile(resolved, scratch / "twin" / spelling),
            "a POSIX device spelling resolves to its absolute path under the working directory: " +
                resolved.GetPathString());
        require(forNew == resolved, "a POSIX device spelling resolves for a new asset to the same absolute path: " +
                forNew.GetPathString());
        require(std::dynamic_pointer_cast<ArFilesystemAsset>(resolver.OpenAsset(resolved)) != nullptr,
            "the absolute path opens with the working directory changed back");
    }
#endif
    // A relative path under one is joined in its form, backslashes only and
    // never above its drive, and never forwarded: the downstream would join
    // it with forward slashes, a UNC spelling (`//?/C:/a/sub.usda`).
    takeCalls();
    const ArResolvedPath deviceAnchor(std::string("\\\\?\\C:\\a\\root.usda"));
    require(resolver.CreateIdentifierForNewAsset("./sub.usda", deviceAnchor) == "\\\\?\\C:\\a\\sub.usda" &&
            resolver.CreateIdentifier("./nested/../sub.usda", deviceAnchor) == "\\\\?\\C:\\a\\sub.usda" &&
            resolver.CreateIdentifierForNewAsset("nested/x.usda", deviceAnchor) == "\\\\?\\C:\\a\\nested\\x.usda" &&
            resolver.CreateIdentifierForNewAsset("../../../x.usda", deviceAnchor) == "\\\\?\\C:\\x.usda",
        "a relative path under a local-drive device anchor is joined in its form: " +
            resolver.CreateIdentifierForNewAsset("./sub.usda", deviceAnchor));
    require(takeCalls().empty(), "a relative path under a local-drive device anchor never reaches the downstream");
#if defined(_WIN32)
    const std::string device = "\\\\?\\" + u8(scratch / "twin" / "existing.usda");
    require(resolver.CreateIdentifier(device) == device && resolver.Resolve(device).GetPathString() == device &&
            resolver.ResolveForNewAsset(device).GetPathString() == device,
        "a local-drive device path of an existing file resolves to itself with shares denied: " +
            resolver.Resolve(device).GetPathString());
    require(static_cast<bool>(resolver.OpenAsset(resolver.Resolve(device))),
        "a local-drive device path of an existing file opens with shares denied");
    const std::string deviceSibling = resolver.CreateIdentifier("./bad[.usda", ArResolvedPath(device));
    require(deviceSibling == "\\\\?\\" + u8(scratch / "twin" / "bad[.usda") &&
            static_cast<bool>(resolver.Resolve(deviceSibling)),
        "a relative path under an existing local-drive device anchor resolves with shares denied: " + deviceSibling);
#endif
}

void sharesAllowedScenario(const std::filesystem::path& scratch)
{
    require(ovsr::setPrimaryNetworkShareAccess(ovsr::NetworkShareAccess::Deny).ok() &&
            ovsr::setPrimaryNetworkShareAccess(ovsr::NetworkShareAccess::Allow).ok(),
        "before the first resolve the setting can change, and the last call stands");
    ArSetPreferredResolver(kPrimaryTypeName);
    ArGetResolver();
    const ovsr::StorageStatus late = ovsr::setPrimaryNetworkShareAccess(ovsr::NetworkShareAccess::Deny);
    require(late.code == ovsr::StorageErrorCode::Unavailable && late.message.find("allowed") != std::string::npos,
        "a setting after the first resolve is Unavailable and names the setting kept: " + late.message);

#if defined(_WIN32)
    // Allowed on Windows: a layer on a share round-trips in its UNC form.
    const auto directory = scratch / "share-round-trip";
    std::filesystem::create_directories(directory);
    const std::string probe = uncTwin(directory);
    std::error_code error;
    if (probe.empty() || !std::filesystem::is_directory(fromU8(probe), error))
    {
        skip("the administrative share " + probe + " is not reachable; the UNC round trip needs it");
        return;
    }
    checkRoundTrip(directory, { "\\\\server\\share\\x", uncTwin });
    ArResolver& resolver = ArGetResolver();
    const std::string root = uncTwin(directory / "root.usda");
    require(resolver.CreateIdentifier("./sub.usda", resolver.Resolve(root)) == uncTwin(directory / "sub.usda"),
        "a relative path under a share is joined in the share's form");
    std::string whyNot;
    require(resolver.CanWriteAssetToPath(resolver.Resolve(root), &whyNot), "a writable share file is writable: " + whyNot);

    // A routed share URL in a spelling that does not round-trip through its
    // native path (`file:////server/share/x`) is served under that spelling
    // throughout (#370 keeps share URLs Routed): it resolves to itself, and
    // resolving and opening ask the route the same URL, never the
    // `file://server/share/x` its native path would ask.
    {
        std::string slashed = uncTwin(directory / "routed-share.usda");
        std::replace(slashed.begin(), slashed.end(), '\\', '/');
        const std::string shareUrl = "file://" + slashed;
        const std::string shareRoot = shareUrl.substr(0, shareUrl.rfind('/') + 1);
        auto objects = std::make_shared<ovsr::test_support::ObjectMap>();
        auto log = std::make_shared<BridgeLog>();
        (*objects)[shareUrl] = ovsr::test_support::bytes("#usda 1.0\n\ndef \"FromShareRoute\"\n{\n}\n");
        log->roots.push_back(shareRoot);
        ArResolverContextBinder binder(ovsr::makeOpenUsdResolverContext(makeRecordingStorage(objects, log), "share"));
        const ArResolvedPath resolved = resolver.Resolve(shareUrl);
        require(resolved == ArResolvedPath(shareUrl),
            "a routed share URL resolves to itself: " + resolved.GetPathString());
        const auto asset = resolver.OpenAsset(resolved);
        require(asset && readAssetText(asset).find("FromShareRoute") != std::string::npos,
            "a routed share URL opens with the route's bytes");
        for (const std::string& query : log->take(&BridgeLog::routeQueries))
        {
            require(query == shareUrl, "the route is asked only the share URL as written: " + query);
        }
    }
#else
    // Linux and macOS have no UNC namespace: refused whatever the setting.
    std::filesystem::create_directories(scratch / "twin");
    writeFile(scratch / "twin" / "existing.usda", "#usda 1.0\n");
    for (const std::string& unc : uncSpellings())
    {
        checkRefusedEverywhere(unc, "not opened on this platform");
    }
    checkRefusedEverywhere(uncTwin(scratch / "twin" / "existing.usda"), "not opened on this platform");
    // With ArDefaultResolver downstream, which would open them if they were
    // forwarded: malformed share spellings of existing files (a NUL byte and
    // suffix, an unmatched bracket) are refused, alone and through
    // composition.
    writeFile(scratch / "twin" / "existing.usda", "#usda 1.0\n\ndef \"Existing\"\n{\n}\n");
    writeFile(scratch / "twin" / "bad[.usda", "#usda 1.0\n\ndef \"Bad\"\n{\n}\n");
    const std::string nulTwin = uncTwin(scratch / "twin" / "existing.usda") + std::string("\0suffix.usda", 12);
    const std::string badTwin = uncTwin(scratch / "twin" / "bad[.usda");
    checkRefusedEverywhere(nulTwin, "NUL byte");
    checkRefusedEverywhere(badTwin, "not opened on this platform");
    const auto composing = scratch / "twin" / "composing.usda";
    writeFile(composing, "#usda 1.0\n(\n    subLayers = [\n        @" + nulTwin + "@,\n        @" + badTwin +
            "@\n    ]\n)\n\ndef \"Composing\"\n{\n}\n");
    TfErrorMark composeMark;
    const UsdStageRefPtr stage = UsdStage::Open(u8(composing));
    composeMark.Clear();
    require(definesPrims(stage, { "/Composing" }) && !stage->GetPrimAtPath(SdfPath("/Existing")) &&
            !stage->GetPrimAtPath(SdfPath("/Bad")),
        "a local layer naming malformed share spellings composes neither file");
#endif
}

} // namespace

int main(int argc, char** argv)
{
    const std::string scenario = argc == 3 ? argv[2] : "";
    if (scenario != "local-forms" && scenario != "shares-denied" && scenario != "shares-allowed")
    {
        std::cerr << "usage: " << argv[0] << " <plugin-resource-directory> local-forms|shares-denied|shares-allowed\n";
        return EXIT_FAILURE;
    }
    const auto scratch = std::filesystem::temp_directory_path() /
        ("ovstorage-usd-resolver-primary-local-" + scenario + "-" + std::to_string(ovsr::test_support::processId()));
    std::filesystem::remove_all(scratch);
    std::filesystem::create_directories(scratch);
    // Canonical, so native forms compare equal to resolved paths.
    const auto root = std::filesystem::canonical(scratch);

    PlugRegistry::GetInstance().RegisterPlugins(argv[1]);
    require(ovsr::setPrimaryLocalFormRouting(ovsr::LocalFormRouting::Route).ok(),
        "the host routes local forms (not the default, #439)");
    writeDownstreamPlugInfo(root / "downstream-plugin");
    PlugRegistry::GetInstance().RegisterPlugins(u8(root / "downstream-plugin"));

    if (scenario == "local-forms")
    {
        localFormsScenario(root);
    }
    else if (scenario == "shares-denied")
    {
        sharesDeniedScenario(root);
    }
    else
    {
        sharesAllowedScenario(root);
    }

    std::error_code error;
    std::filesystem::remove_all(scratch, error);
    if (g_failures != 0)
    {
        std::cerr << g_failures << " primary_local " << scenario << " failure(s)\n";
        return EXIT_FAILURE;
    }
    std::cout << "primary_local " << scenario << " passed\n";
    return EXIT_SUCCESS;
}
