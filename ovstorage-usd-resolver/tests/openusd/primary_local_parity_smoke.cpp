// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Local-path parity matrix: for every local path form, the chained primary
// type gives the answer `ArDefaultResolver` gives, compared cell by cell
// against a stock `ArDefaultResolver` created in the same process. The only
// differences are the ones D-0019 records, each asserted here as its own row:
//   - a `file:` URL resolves to its native path (item 8), so its expected
//     answer is stock's for that native path;
//   - a search-path name skips a folder (#400): next to a same-named folder it
//     stays bare and does not resolve to the folder, an MDL module name too,
//     under a native or `file:` anchor whether a route claims the folder or not;
//   - on Windows a resolved path has its drive letter in upper case (#394);
//   - a UNC path resolves to its own spelling (item 9), so its row checks that
//     it resolves exactly when stock resolves it;
//   - CanWriteAssetToPath refuses a path the process cannot write (item 8,
//     #330), where stock always says yes: a read-only file, a folder with no
//     write permission and, on POSIX, one with no search permission (POSIX
//     rows skip as root).
//
// The process is shaped like Kit: a storage whose route claims every
// `file:///` URL (Kit's default StackConfig's `file` layer) is the process
// default for unbound calls, network shares are allowed, and ArDefaultResolver
// is downstream. One scenario per process, since the routing is fixed with the
// primary type:
//   `keep-local`: `LocalFormRouting::KeepLocal` (Kit's keepLocalPaths=true).
//   `routed`: `LocalFormRouting::Route` (keepLocalPaths=false). The route
//     answers stats from the disk, as ovstorage's file provider does, a folder
//     included, and says yes to every write check, as a writable file route
//     does. A path it claims has its timestamps, asset info and writes served
//     by the route (D-0019 #370), so those rows and the permission rows run
//     under `keep-local` only; the CanWriteAssetToPath rows run in both, under
//     `routed` against the route's answer. The route claims no name holding
//     `unclaimed`, for a sibling it leaves local. A UNC path's
//     `file://host/...` URL is not under `file:///`, so no route claims it and
//     it stays local in both scenarios.
//
// Probes never change what a later row sees: OpenAssetForWrite runs only on
// existing targets (ArFilesystemWritableAsset creates a missing parent), the
// permission rows use their own folder, and the end of the run checks that the
// missing targets are still missing.
//
// UNC rows need `\\localhost\<drive>$`. When it is unreachable they are
// skipped and counted in the summary line; with OVS_REQUIRE_UNC_PARITY=1 (the
// Windows CI jobs) a skip is a failure.
//
// Path forms: a file, a folder, a folder with a trailing separator, a symlink
// to each, a non-ASCII file and folder, a missing path, each as a native path
// and as a `file:` URL; on Windows also backslash spellings and UNC
// (`\\localhost\C$\...`) when the share is reachable. Relative forms: `./`,
// `../` and search-path names under a native anchor, and `./`/`../` against
// the working directory. Calls: Resolve, ResolveForNewAsset,
// CreateIdentifier, CreateIdentifierForNewAsset, CanWriteAssetToPath,
// GetModificationTimestamp, GetAssetInfo, OpenAssetForWrite (whether it opens;
// nothing is written), GetExtension and IsContextDependentPath.

#if !defined(_WIN32)
#include <unistd.h>
#endif

#include "../support/platform.hpp"
#include "../../src/local_identifier.hpp"

#include "ovstorage_usd_resolver/configuration.hpp"
#include "ovstorage_usd_resolver/openusd_context.hpp"
#include "ovstorage_usd_resolver/openusd_host.hpp"
#include "ovstorage_usd_resolver/storage.hpp"
#include "ovstorage_usd_resolver/storage_bridge.hpp"

#include <pxr/pxr.h>
#include <pxr/base/plug/registry.h>
#include <pxr/base/tf/errorMark.h>
#include <pxr/base/tf/type.h>
#include <pxr/usd/ar/defaultResolver.h>
#include <pxr/usd/ar/resolvedPath.h>
#include <pxr/usd/ar/assetInfo.h>
#include <pxr/usd/ar/resolver.h>
#include <pxr/usd/ar/timestamp.h>
#include <pxr/usd/ar/writableAsset.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <string>
#include <string_view>
#include <system_error>
#include <vector>

PXR_NAMESPACE_USING_DIRECTIVE

namespace ovsr = ovstorage::usd_resolver;
namespace fs = std::filesystem;

namespace
{

int g_failures = 0;
int g_uncSkips = 0;
// Route: a local path a route claims is served by the route (D-0019 #370).
bool g_routed = false;
int g_checks = 0;

void require(bool condition, const std::string& message)
{
    ++g_checks;
    if (!condition)
    {
        ++g_failures;
        std::cerr << "FAIL: " << message << '\n';
    }
}

std::string u8(const fs::path& path)
{
    return ovsr::test_support::pathToUtf8(path);
}

fs::path fromU8(const std::string& text)
{
#if defined(_WIN32)
    return fs::path(ovsr::test_support::wide(text));
#else
    return fs::path(text);
#endif
}

void writeFile(const fs::path& path, const std::string& text)
{
    fs::create_directories(path.parent_path());
    std::ofstream(path, std::ios::binary) << text;
}

// Stock's resolved path as the primary type spells it: the drive letter in
// upper case on Windows (D-0019 item 8, #394). Unchanged elsewhere.
std::string asPrimarySpells(const std::string& stockResolved)
{
    return ovsr::detail::withUpperCaseDrive(stockResolved, ovsr::detail::kHostLocalPlatform);
}

// A route shaped like Kit's `file:///` connection: it claims every `file:///`
// URL and answers stats from the disk, a folder included, as ovstorage's file
// provider does. Nothing in this test reads through it.
class DiskFileRouteBridge final : public ovsr::StorageBridge
{
public:
    ovsr::StorageCapabilities capabilities() const override
    {
        ovsr::StorageCapabilities caps;
        caps.canStat = true;
        caps.canWrite = true;
        return caps;
    }
    bool routesIdentifier(std::string_view identifier) const override
    {
        return identifier.substr(0, 8) == "file:///" && identifier.find("unclaimed") == std::string_view::npos;
    }
    bool canWriteRoute(std::string_view identifier) const override
    {
        return routesIdentifier(identifier);
    }
    ovsr::StorageStatResult stat(std::string_view identifier) override
    {
        const auto local = ovsr::detail::classifyLocalForm(identifier);
        std::error_code error;
        const fs::path path = fromU8(local.nativePath);
        if (!local.isLocal() || local.rejected || !fs::exists(path, error))
        {
            return { ovsr::StorageStatus::error(ovsr::StorageErrorCode::NotFound, "not on disk"), std::nullopt };
        }
        ovsr::StorageObjectMetadata metadata;
        if (fs::is_regular_file(path, error))
        {
            metadata.size = fs::file_size(path, error);
        }
        return { ovsr::StorageStatus::success(), metadata };
    }
    ovsr::StorageReadResult read(const ovsr::StorageReadRequest&) override
    {
        return { ovsr::StorageStatus::error(ovsr::StorageErrorCode::Unsupported, "stat only"), {}, std::nullopt };
    }
    ovsr::StorageMaterializeResult materialize(std::string_view) override
    {
        return { ovsr::StorageStatus::error(ovsr::StorageErrorCode::Unsupported, "stat only"), {}, nullptr,
            std::nullopt };
    }
    ovsr::StorageWriteResult write(const ovsr::StorageWriteRequest&) override
    {
        ovsr::StorageWriteResult result;
        result.status = ovsr::StorageStatus::error(ovsr::StorageErrorCode::Unsupported, "stat only");
        return result;
    }
};

struct Fixture
{
    fs::path root;   // canonical scratch root
    fs::path dir;    // <root>/d: the anchor layer's directory and the working directory
    fs::path anchor; // <root>/d/root.usda
};

Fixture makeFixture(const fs::path& root)
{
    Fixture fixture{ root, root / "d", root / "d" / "root.usda" };
    writeFile(fixture.anchor, "#usda 1.0\n");
    writeFile(fixture.dir / "f.usda", "#usda 1.0\n");
    writeFile(fixture.dir / "sub" / "f2.usda", "#usda 1.0\n");
    fs::create_directories(fixture.dir / "empty-folder");
    writeFile(fixture.dir / fs::u8path("\xc3\xbcn\xc3\xaf.usda"), "#usda 1.0\n");
    fs::create_directories(fixture.dir / fs::u8path("f\xc3\xb6lder"));
    // Folders named like MDL modules next to the anchor layer: one the route
    // claims, one it leaves local.
    fs::create_directories(fixture.dir / "Wood.mdl");
    fs::create_directories(fixture.dir / "unclaimed-Wood.mdl");
    return fixture;
}

// One Resolve cell: the primary type against stock, for a path both read the
// same way.
void checkResolve(ArResolver& primary, ArResolver& stock, const std::string& path, const std::string& label)
{
    const std::string expected = asPrimarySpells(stock.Resolve(path).GetPathString());
    const std::string actual = primary.Resolve(path).GetPathString();
    require(actual == expected,
        "Resolve(" + label + "): primary '" + actual + "', ArDefaultResolver '" + expected + "' for '" + path + "'");
}

// A `file:` URL resolves as stock resolves its native path (D-0019 item 8).
void checkResolveFileUrl(ArResolver& primary, ArResolver& stock, const fs::path& path, const std::string& label)
{
    const std::string url = ovsr::test_support::fileUrl(path);
    const std::string expected = asPrimarySpells(stock.Resolve(u8(path)).GetPathString());
    const std::string actual = primary.Resolve(url).GetPathString();
    require(actual == expected,
        "Resolve(file: URL, " + label + "): primary '" + actual + "', ArDefaultResolver on the native path '" +
            expected + "' for '" + url + "'");
}

void checkResolveForNewAsset(ArResolver& primary, ArResolver& stock, const std::string& path, const std::string& label)
{
    const std::string expected = asPrimarySpells(stock.ResolveForNewAsset(path).GetPathString());
    const std::string actual = primary.ResolveForNewAsset(path).GetPathString();
    require(actual == expected,
        "ResolveForNewAsset(" + label + "): primary '" + actual + "', ArDefaultResolver '" + expected + "'");
}

// CreateIdentifier and CreateIdentifierForNewAsset under a native anchor, and
// Resolve of what each returns.
void checkAnchored(ArResolver& primary, ArResolver& stock, const std::string& assetPath, const ArResolvedPath& anchor,
    const std::string& label)
{
    const std::string expectedId = stock.CreateIdentifier(assetPath, anchor);
    const std::string actualId = primary.CreateIdentifier(assetPath, anchor);
    require(actualId == expectedId,
        "CreateIdentifier(" + label + "): primary '" + actualId + "', ArDefaultResolver '" + expectedId + "'");
    checkResolve(primary, stock, expectedId, label + ", its identifier");
    const std::string expectedNew = stock.CreateIdentifierForNewAsset(assetPath, anchor);
    const std::string actualNew = primary.CreateIdentifierForNewAsset(assetPath, anchor);
    require(actualNew == expectedNew, "CreateIdentifierForNewAsset(" + label + "): primary '" + actualNew +
            "', ArDefaultResolver '" + expectedNew + "'");
    checkResolveForNewAsset(primary, stock, expectedNew, label + ", its new-asset identifier");
}

// The calls that take a resolved path, for one asset path form. `stockPath` is
// the same path as stock reads it (the native path for a `file:` URL). The
// resolved path is Resolve's, or ResolveForNewAsset's for a missing path.
void checkResolvedPathCalls(ArResolver& primary, ArResolver& stock, const std::string& assetPath,
    const std::string& stockPath, const std::string& label)
{
    ArResolvedPath ours = primary.Resolve(assetPath);
    ArResolvedPath theirs = stock.Resolve(stockPath);
    const bool exists = static_cast<bool>(theirs);
    if (!ours)
    {
        ours = primary.ResolveForNewAsset(assetPath);
    }
    if (!theirs)
    {
        theirs = stock.ResolveForNewAsset(stockPath);
    }
    std::string whyNot;
    const bool canWrite = primary.CanWriteAssetToPath(ours, &whyNot);
    require(canWrite == stock.CanWriteAssetToPath(theirs, nullptr),
        "CanWriteAssetToPath(" + label + "): primary " + (canWrite ? "true" : "false (" + whyNot + ")") +
            ", ArDefaultResolver true");
    // Under Route the route serves timestamps, asset info and writes for a
    // path it claims (D-0019 #370), so those rows are KeepLocal's.
    if (g_routed)
    {
        return;
    }
    if (exists)
    {
        const ArTimestamp ourTime = primary.GetModificationTimestamp(assetPath, ours);
        const ArTimestamp theirTime = stock.GetModificationTimestamp(stockPath, theirs);
        require(ourTime.IsValid() == theirTime.IsValid() &&
                (!ourTime.IsValid() || ourTime.GetTime() == theirTime.GetTime()),
            "GetModificationTimestamp(" + label + ") matches ArDefaultResolver's");
    }
    require(primary.GetAssetInfo(assetPath, ours) == stock.GetAssetInfo(stockPath, theirs),
        "GetAssetInfo(" + label + ") matches ArDefaultResolver's");
    // Whether it opens; dropped unclosed, so nothing is written. Only for an
    // existing target: ArFilesystemWritableAsset creates a missing parent
    // folder, which later rows would see. Update mode fails for a folder on
    // both sides, with a Tf error each.
    if (!exists)
    {
        return;
    }
    TfErrorMark expectedErrors;
    const bool ourOpen = static_cast<bool>(primary.OpenAssetForWrite(ours, ArResolver::WriteMode::Update));
    const bool theirOpen = static_cast<bool>(stock.OpenAssetForWrite(theirs, ArResolver::WriteMode::Update));
    require(ourOpen == theirOpen, "OpenAssetForWrite(" + label + "): primary " + (ourOpen ? "opens" : "fails") +
            ", ArDefaultResolver " + (theirOpen ? "opens" : "fails"));
    expectedErrors.Clear();
}

void checkPathCalls(ArResolver& primary, ArResolver& stock, const std::string& assetPath, const std::string& label)
{
    require(primary.GetExtension(assetPath) == stock.GetExtension(assetPath),
        "GetExtension(" + label + "): primary '" + primary.GetExtension(assetPath) + "', ArDefaultResolver '" +
            stock.GetExtension(assetPath) + "'");
    require(primary.IsContextDependentPath(assetPath) == stock.IsContextDependentPath(assetPath),
        "IsContextDependentPath(" + label + ") matches ArDefaultResolver's");
}

// A symlink, when this host lets the test make one (Windows needs a privilege
// or developer mode).
bool makeSymlink(const fs::path& target, const fs::path& link, bool directory)
{
    std::error_code error;
    if (directory)
    {
        fs::create_directory_symlink(target, link, error);
    }
    else
    {
        fs::create_symlink(target, link, error);
    }
    if (error)
    {
        std::cout << "SKIP: cannot create symlink '" << u8(link) << "': " << error.message() << '\n';
    }
    return !error;
}

#if defined(_WIN32)
// `\\localhost\C$\rest` for `C:\rest`, when stock can see the file through the
// administrative share; empty otherwise.
std::string uncSpelling(ArResolver& stock, const fs::path& path, const fs::path& probe)
{
    const std::string native = u8(path.lexically_normal().make_preferred());
    const std::string probeNative = u8(probe.lexically_normal().make_preferred());
    if (native.size() < 3 || native[1] != ':' || probeNative.size() < 3)
    {
        return {};
    }
    const auto unc = [](const std::string& p) { return std::string("\\\\localhost\\") + p[0] + "$" + p.substr(2); };
    return stock.Resolve(unc(probeNative)) ? unc(native) : std::string();
}
#endif

// Recorded difference (item 8, #330): CanWriteAssetToPath refuses a path the
// process cannot write, where ArDefaultResolver always says yes. KeepLocal
// only: under Route the route decides. In a folder of their own, so no other
// row sees them.
void checkPermissionRows(ArResolver& primary, ArResolver& stock, const fs::path& directory)
{
    fs::create_directories(directory);
    const fs::path readOnly = directory / "read-only.usda";
    writeFile(readOnly, "#usda 1.0\n");
    fs::permissions(readOnly, fs::perms::owner_write | fs::perms::group_write | fs::perms::others_write,
        fs::perm_options::remove);
    std::string whyNot;
    require(!primary.CanWriteAssetToPath(primary.Resolve(u8(readOnly)), &whyNot) && !whyNot.empty(),
        "a read-only local file is not writable (item 8, #330)");
    require(stock.CanWriteAssetToPath(stock.Resolve(u8(readOnly)), nullptr),
        "ArDefaultResolver says yes to a read-only file");
    fs::permissions(readOnly, fs::perms::owner_write, fs::perm_options::add);
#if defined(_WIN32)
    std::cout << "SKIP: folder permission rows are POSIX only\n";
#else
    if (::geteuid() == 0)
    {
        std::cout << "SKIP: folder permission rows; root may write any folder\n";
        return;
    }
    // A folder with no write permission, and one with write but no search
    // permission (a file cannot be created by name in it): each existing
    // folder, and a new file inside it, is refused.
    for (const auto& [name, mode] : { std::make_pair(std::string("no-write"), fs::perms::owner_read | fs::perms::owner_exec),
             std::make_pair(std::string("no-search"), fs::perms::owner_read | fs::perms::owner_write) })
    {
        const fs::path folder = directory / name;
        fs::create_directories(folder);
        fs::permissions(folder, mode, fs::perm_options::replace);
        whyNot.clear();
        const ArResolvedPath resolved = primary.Resolve(u8(folder));
        require(static_cast<bool>(resolved), "the " + name + " folder resolves");
        require(!primary.CanWriteAssetToPath(resolved, &whyNot) && whyNot.find("directory") != std::string::npos,
            "an existing " + name + " folder is not writable (#330): '" + whyNot + "'");
        whyNot.clear();
        require(!primary.CanWriteAssetToPath(primary.ResolveForNewAsset(u8(folder / "new.usda")), &whyNot) &&
                !whyNot.empty(),
            "a new file in a " + name + " folder is not writable (#330): '" + whyNot + "'");
        require(stock.CanWriteAssetToPath(stock.Resolve(u8(folder)), nullptr),
            "ArDefaultResolver says yes to a " + name + " folder");
        fs::permissions(folder, fs::perms::owner_all, fs::perm_options::replace);
    }
#endif
}

void runMatrix(ArResolver& primary, ArResolver& stock, const Fixture& fx)
{
    const std::string sep(1, static_cast<char>(fs::path::preferred_separator));
    struct Target
    {
        fs::path path;
        std::string label;
        bool folder;
    };
    std::vector<Target> targets = {
        { fx.dir / "f.usda", "file", false },
        { fx.dir / "sub", "folder", true },
        { fx.dir / "empty-folder", "empty folder", true },
        { fx.dir / fs::u8path("\xc3\xbcn\xc3\xaf.usda"), "non-ASCII file", false },
        { fx.dir / fs::u8path("f\xc3\xb6lder"), "non-ASCII folder", true },
        { fx.dir / "missing.usda", "missing path", false },
        { fx.dir / "missing-folder" / "x.usda", "path under a missing folder", false },
    };
    if (makeSymlink(fx.dir / "f.usda", fx.dir / "link-to-file.usda", false))
    {
        targets.push_back({ fx.dir / "link-to-file.usda", "symlink to a file", false });
    }
    if (makeSymlink(fx.dir / "sub", fx.dir / "link-to-folder", true))
    {
        targets.push_back({ fx.dir / "link-to-folder", "symlink to a folder", true });
    }

    for (const auto& target : targets)
    {
        const std::string native = u8(target.path);
        checkResolve(primary, stock, native, "native " + target.label);
        checkResolve(primary, stock, u8(target.path.lexically_normal().make_preferred()),
            "preferred-separator " + target.label);
        if (target.folder)
        {
            checkResolve(primary, stock, native + "/", target.label + " with a trailing '/'");
            checkResolve(primary, stock, native + sep, target.label + " with a trailing separator");
        }
        checkResolveFileUrl(primary, stock, target.path, target.label);
        checkResolveForNewAsset(primary, stock, native, "native " + target.label);
        checkResolvedPathCalls(primary, stock, native, native, "native " + target.label);
        checkResolvedPathCalls(
            primary, stock, ovsr::test_support::fileUrl(target.path), native, "file: URL, " + target.label);
        checkPathCalls(primary, stock, native, "native " + target.label);
#if defined(_WIN32)
        if (const std::string unc = uncSpelling(stock, target.path, fx.dir / "f.usda"); !unc.empty())
        {
            for (const std::string& form : target.folder ? std::vector<std::string>{ unc, unc + "\\" }
                                                         : std::vector<std::string>{ unc })
            {
                const bool expected = static_cast<bool>(stock.Resolve(form));
                const std::string actual = primary.Resolve(form).GetPathString();
                require(actual == (expected ? form : std::string()),
                    "Resolve(UNC " + target.label + "): primary '" + actual + "', ArDefaultResolver " +
                        (expected ? "resolves" : "does not resolve") + " '" + form + "'");
            }
            require(primary.ResolveForNewAsset(unc).GetPathString() == unc,
                "ResolveForNewAsset(UNC " + target.label + ") keeps the UNC spelling");
            // No route claims a UNC path, so the local write check answers in
            // both scenarios: yes for a writable folder or file, as stock.
            ArResolvedPath uncResolved = primary.Resolve(unc);
            if (!uncResolved)
            {
                uncResolved = primary.ResolveForNewAsset(unc);
            }
            std::string whyNot;
            const bool canWrite = primary.CanWriteAssetToPath(uncResolved, &whyNot);
            require(canWrite == stock.CanWriteAssetToPath(ArResolvedPath(unc), nullptr),
                "CanWriteAssetToPath(UNC " + target.label + "): primary " +
                    (canWrite ? "true" : "false (" + whyNot + ")") + ", ArDefaultResolver true");
        }
        else
        {
            ++g_uncSkips;
            std::cout << "SKIP: \\\\localhost\\<drive>$ is not reachable; no UNC rows for " << target.label << '\n';
        }
#endif
    }

    // Relative forms under a native anchor: explicit `./` and `../` keep
    // ArDefaultResolver's anchoring and resolution, folders included.
    const ArResolvedPath anchor = stock.Resolve(u8(fx.anchor));
    require(static_cast<bool>(anchor), "the anchor layer resolves");
    for (const std::string& relative : { std::string("./f.usda"), std::string("./sub"), std::string("./sub/"),
             std::string("../d/sub"), std::string("./sub/f2.usda"), std::string("./missing.usda"),
             std::string("./missing-folder/x.usda"), std::string("./f\xc3\xb6lder"),
             std::string("./\xc3\xbcn\xc3\xaf.usda") })
    {
        checkAnchored(primary, stock, relative, anchor, "'" + relative + "' under a native anchor");
    }
    // Search-path names that name a file next to the layer, or nothing.
    for (const std::string& name : { std::string("f.usda"), std::string("sub/f2.usda"), std::string("missing.usda") })
    {
        checkAnchored(primary, stock, name, anchor, "search-path '" + name + "' under a native anchor");
    }

    // Relative paths against the working directory (fx.dir).
    for (const std::string& relative :
        { std::string("./f.usda"), std::string("./sub"), std::string("../d/sub"), std::string("./missing.usda"),
            std::string("f.usda") })
    {
        checkResolve(primary, stock, relative, "'" + relative + "' against the working directory");
    }

    // Recorded difference (item 8, #330): a file the process cannot write is
    // refused, where ArDefaultResolver always says yes. Under Route the route
    // decides.
    if (!g_routed)
    {
        checkPermissionRows(primary, stock, fx.root / "write-checks");
    }

    // Recorded difference (#400): a search-path name skips a folder. Next to a
    // same-named folder it stays bare, and with no file of that name anywhere
    // it resolves to nothing, where ArDefaultResolver anchors it and returns
    // the folder.
    const std::string bare = primary.CreateIdentifier("sub", anchor);
    require(bare == "sub", "search-path 'sub' next to a folder 'sub' stays bare (#400): '" + bare + "'");
    require(!primary.Resolve(bare), "search-path 'sub' resolves to no folder (#400): '" +
            primary.Resolve(bare).GetPathString() + "'");
    require(!primary.Resolve("sub"), "search-path 'sub' against the working directory resolves to no folder (#400)");
    // The bare file next to it resolves, as with ArDefaultResolver.
    require(!primary.Resolve("f.usda").GetPathString().empty(), "search-path 'f.usda' in the working directory resolves");

    // MDL module names (#369's look-here-first) skip a folder too (#400): under
    // a native and a `file:` anchor, next to a folder the route claims
    // (`Wood.mdl`, routed in `routed`) and one it leaves local
    // (`unclaimed-Wood.mdl`), the name stays bare and resolves to no folder.
    const ArResolvedPath fileUrlAnchor(ovsr::test_support::fileUrl(fx.anchor));
    for (const std::string& module : { std::string("Wood.mdl"), std::string("unclaimed-Wood.mdl") })
    {
        for (const auto& [anchorPath, anchorLabel] :
            { std::make_pair(anchor, std::string("native")), std::make_pair(fileUrlAnchor, std::string("file:")) })
        {
            const std::string identifier = primary.CreateIdentifier(module, anchorPath);
            require(identifier == module, "MDL '" + module + "' next to a same-named folder under a " + anchorLabel +
                    " anchor stays bare (#400): '" + identifier + "'");
            require(!primary.Resolve(identifier), "MDL '" + module + "' under a " + anchorLabel +
                    " anchor resolves to no folder (#400): '" + primary.Resolve(identifier).GetPathString() + "'");
        }
    }

    // No probe changed what another row saw.
    std::error_code error;
    require(!fs::exists(fx.dir / "missing.usda", error) && !fs::exists(fx.dir / "missing-folder", error),
        "the missing targets are still missing after every row");
}

} // namespace

int main(int argc, char** argv)
{
    const std::string scenario = argc == 3 ? argv[2] : "";
    if (scenario != "keep-local" && scenario != "routed")
    {
        std::cerr << "usage: " << argv[0] << " <plugin-resource-directory> keep-local|routed\n";
        return EXIT_FAILURE;
    }
    const auto scratch = fs::temp_directory_path() /
        ("ovstorage-usd-resolver-local-parity-" + scenario + "-" + std::to_string(ovsr::test_support::processId()));
    fs::remove_all(scratch);
    fs::create_directories(scratch);
    const Fixture fx = makeFixture(fs::canonical(scratch));
    g_routed = scenario == "routed";

    // Kit's choices, made before OpenUSD constructs the primary type.
    require(ovsr::setPrimaryLocalFormRouting(
                scenario == "routed" ? ovsr::LocalFormRouting::Route : ovsr::LocalFormRouting::KeepLocal)
                .ok(),
        "the host chooses local-form routing");
    require(ovsr::setPrimaryNetworkShareAccess(ovsr::NetworkShareAccess::Allow).ok(), "the host allows network shares");
    auto options = ovsr::defaultResolverOptions();
    // Kit's stack verifies existence on Resolve (omni.storage.stack).
    options.resolveVerifiesExistence = true;
    options.storageBridgeFactory = []() { return std::make_unique<DiskFileRouteBridge>(); };
    auto created = ovsr::createResolverStorage(std::move(options));
    require(created.ok() && static_cast<bool>(created.storage), "the Kit-shaped storage is created");
    if (!created.ok() || !created.storage)
    {
        return EXIT_FAILURE;
    }
    ovsr::setDefaultResolverStorage(created.storage);
    require(created.storage->routesIdentifier(ovsr::test_support::fileUrl(fx.anchor)),
        "the route claims a local layer's file: URL, as Kit's file layer does");

    PlugRegistry::GetInstance().RegisterPlugins(argv[1]);
    ArSetPreferredResolver(ovsr::kPrimaryResolverTypeName);
    ArResolver& primary = ArGetResolver();
    require(TfType::Find(ArGetUnderlyingResolver()).GetTypeName() == ovsr::kPrimaryResolverTypeName,
        "the chained primary type is OpenUSD's primary resolver");
    const std::unique_ptr<ArResolver> stock = ArCreateResolver(TfType::Find<ArDefaultResolver>());

    const auto originalDirectory = fs::current_path();
    fs::current_path(fx.dir);
    runMatrix(primary, *stock, fx);
    fs::current_path(originalDirectory);

    ovsr::setDefaultResolverStorage(nullptr);
    std::error_code error;
    fs::remove_all(scratch, error);
#if defined(_WIN32)
    const std::string uncSummary = std::to_string(g_uncSkips) + " UNC target(s) skipped";
#else
    const std::string uncSummary = "UNC rows n/a on this platform";
#endif
    const char* requireUnc = std::getenv("OVS_REQUIRE_UNC_PARITY");
    if (requireUnc != nullptr && std::string(requireUnc) == "1")
    {
#if defined(_WIN32)
        require(g_uncSkips == 0, "OVS_REQUIRE_UNC_PARITY=1: every UNC row runs (\\\\localhost\\<drive>$ reachable)");
#else
        require(false, "OVS_REQUIRE_UNC_PARITY=1 is set, but UNC rows run only on Windows");
#endif
    }
    std::cout << g_checks << " parity checks, " << g_failures << " failure(s), " << uncSummary << " (" << scenario
              << ")\n";
    return g_failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
