// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// The chained primary resolver type (D-0019). It declares no `uriSchemes`, so
// a host can make it OpenUSD's primary resolver with `ArSetPreferredResolver`
// before the first `ArGetResolver()`. It delegates routed identifiers to its
// internal engine, handles local forms and forwards other calls to a downstream
// resolver it owns and creates with `ArCreateResolver`. The call-site
// inventory in D-0019 says which calls are ours and which are forwarded.
//
// The downstream's type is the host's choice (`setPrimaryDownstreamResolver`
// in openusd_host.hpp), `ArDefaultResolver` without one. The choice is read,
// and fixed for the life of the process, when the first instance of this type
// creates its downstream: OpenUSD constructs that instance at its first
// `ArGetResolver()`, which every resolve makes, so a choice made after the
// first resolve is refused (D-0019 item 2).
//
// Read-side calls classify with the serving storage for reads, readStorage();
// the write-side calls (new-asset identifiers and resolution, the write
// check and opening for write) use writeStorage(), as D-0018 requires.
// Each call pins its snapshot immediately before delegating a storage operation
// to the routed engine. The engine consumes the pin once, so an in-flight call
// uses the storage that classified it and reentrant calls see the current default.
//
// "Routed" is D-0019's strict claiming (items 3 to 7): a live route of the
// serving storage's bridge claims the identifier, or a package identifier's
// outer path (`routesIdentifier`). Any scheme can be routed. The primary asks the
// route on every call, so a root added after startup routes at once. A drive letter (`C:/x`) is never
// a scheme. Identifier creation adds three rules: a `scheme://` identifier no
// route claims stays absolute, a relative path under such an anchor is joined
// as a URL and stays absolute too, and any other relative path takes its
// anchor's class. With ArDefaultResolver as the downstream, an unrouted
// `scheme://` URL never reaches it at all (see unservedUrl()).
//
// Local forms (D-0019 items 8, 9 and 13, `local_identifier.hpp`) include
// `/x`, `C:/x`, UNC forms and `file:` URLs. By default they stay local
// without a route query (#439). A host can opt into `Route` with
// `setPrimaryLocalFormRouting`. Each accepted local form is then queried
// as its `file:` URL. Storage serves a claimed form under that URL while
// the caller keeps the original form. A form that stays local resolves to
// its native path when the file exists (a UDIM tile-set pattern when a tile
// does), and is read, written and timestamped with Ar's filesystem assets, so `.usdc` stays
// memory-mapped and saves stay atomic. Its write check reads the file's or
// directory's permissions. A rejected `file:` URL, and a UNC form while
// network shares are denied (`setPrimaryNetworkShareAccess`, and always on
// Linux and macOS), are refused at every entry point with no filesystem call.

#include "../local_identifier.hpp"
#include "default_storage.hpp"
#include "ovstorage_usd_resolver/identifier.hpp"
#include "ovstorage_usd_resolver/openusd_context.hpp"
#include "ovstorage_usd_resolver/openusd_host.hpp"
#include "ovstorage_usd_resolver/storage.hpp"
#include "ovstorage_usd_resolver/storage_bridge.hpp"
#include "primary_resolver.hpp"

#include <pxr/pxr.h>
#include <pxr/base/arch/fileSystem.h>
#include <pxr/base/arch/systemInfo.h>
#include <pxr/base/js/value.h>
#include <pxr/base/plug/registry.h>
#include <pxr/base/tf/diagnostic.h>
#include <pxr/base/tf/fileUtils.h>
#include <pxr/base/tf/pathUtils.h>
#include <pxr/base/tf/stringUtils.h>
#include <pxr/base/tf/type.h>
#include <pxr/base/vt/value.h>
#include <pxr/usd/ar/asset.h>
#include <pxr/usd/ar/assetInfo.h>
#include <pxr/usd/ar/defaultResolver.h>
#include <pxr/usd/ar/defaultResolverContext.h>
#include <pxr/usd/ar/defineResolver.h>
#include <pxr/usd/ar/filesystemAsset.h>
#include <pxr/usd/ar/filesystemWritableAsset.h>
#include <pxr/usd/ar/resolvedPath.h>
#include <pxr/usd/ar/resolver.h>
#include <pxr/usd/ar/resolverContext.h>
#include <pxr/usd/ar/timestamp.h>
#include <pxr/usd/ar/writableAsset.h>

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>

PXR_NAMESPACE_USING_DIRECTIVE

namespace
{
// The host's choice of downstream type. `type` is unknown until a host
// chooses one, which means the default, `ArDefaultResolver`. `fixed` is set
// when the first primary-type instance creates its downstream from the
// choice; from then on every instance uses the same type and the host API
// refuses to change it.
struct DownstreamSelection
{
    std::mutex mutex;
    TfType type;
    bool fixed = false;
};

DownstreamSelection& downstreamSelection()
{
    static DownstreamSelection selection;
    return selection;
}

TfType defaultDownstreamType()
{
    return TfType::Find<ArDefaultResolver>();
}

// The downstream type for a new primary-type instance. Fixes the selection.
TfType takeDownstreamType()
{
    auto& selection = downstreamSelection();
    std::lock_guard<std::mutex> lock(selection.mutex);
    selection.fixed = true;
    return selection.type.IsUnknown() ? defaultDownstreamType() : selection.type;
}

// The host's network-share setting (D-0019 item 9), fixed like the
// downstream choice when the first primary-type instance reads it.
struct NetworkShareSelection
{
    std::mutex mutex;
    ovstorage::usd_resolver::NetworkShareAccess access = ovstorage::usd_resolver::NetworkShareAccess::Deny;
    bool fixed = false;
};

NetworkShareSelection& networkShareSelection()
{
    static NetworkShareSelection selection;
    return selection;
}

// Whether a new primary-type instance opens network shares: only on Windows,
// where UNC paths exist, and only when the host allowed them. Fixes the
// setting.
bool takeNetworkSharesAllowed()
{
    auto& selection = networkShareSelection();
    std::lock_guard<std::mutex> lock(selection.mutex);
    selection.fixed = true;
    return ovstorage::usd_resolver::detail::kHostLocalPlatform == ovstorage::usd_resolver::detail::LocalPlatform::Windows &&
        selection.access == ovstorage::usd_resolver::NetworkShareAccess::Allow;
}

// Local forms stay local unless the host opts into routing (#439). The first
// primary-type instance fixes the choice, as it does for the downstream.
struct LocalFormRoutingSelection
{
    std::mutex mutex;
    ovstorage::usd_resolver::LocalFormRouting routing = ovstorage::usd_resolver::LocalFormRouting::KeepLocal;
    bool fixed = false;
};

LocalFormRoutingSelection& localFormRoutingSelection()
{
    static LocalFormRoutingSelection selection;
    return selection;
}

// Fix the choice at construction. Only an explicit Route enables route
// queries for local forms.
bool takeLocalFormsStayLocal()
{
    auto& selection = localFormRoutingSelection();
    std::lock_guard<std::mutex> lock(selection.mutex);
    selection.fixed = true;
    return selection.routing == ovstorage::usd_resolver::LocalFormRouting::KeepLocal;
}

void setWhyNot(std::string* whyNot, std::string reason)
{
    if (whyNot != nullptr)
    {
        *whyNot = std::move(reason);
    }
}

// Whether the process may write `path`, an existing file or directory. A
// regular file is also refused by its own permissions: on Windows its
// read-only attribute (`ArchFileAccess` reads only the ACL there, which a
// read-only file still allows), elsewhere a mode with no write bit, which
// `access` ignores for a superuser. OmniUsdResolver and the ovstorage file
// backend refuse such a file for every user, and so does a local path a
// route serves; a host keeping local paths local gets the same answer. A
// directory is decided by `ArchFileAccess` alone, so a superuser may still
// create a file in one without write bits; on POSIX it needs search (`X_OK`)
// as well as write permission, since a file is created by name inside it.
bool isWritableLocalPath(const std::string& path)
{
    std::error_code error;
    const auto status = std::filesystem::status(
        ovstorage::usd_resolver::host_detail::pathFromUtf8(path), error);
#if defined(_WIN32)
    constexpr auto kWriteBits = std::filesystem::perms::owner_write;
#else
    constexpr auto kWriteBits =
        std::filesystem::perms::owner_write | std::filesystem::perms::group_write | std::filesystem::perms::others_write;
#endif
    if (!error && std::filesystem::is_regular_file(status) &&
        (status.permissions() & kWriteBits) == std::filesystem::perms::none)
    {
        return false;
    }
#if !defined(_WIN32)
    if (!error && std::filesystem::is_directory(status))
    {
        return ArchFileAccess(path.c_str(), W_OK | X_OK) == 0;
    }
#endif
    return ArchFileAccess(path.c_str(), W_OK) == 0;
}

// The write check of a local path (D-0019 item 8): an existing path's own
// permissions, a directory's included, or for a new file those of its nearest
// existing directory, which ArFilesystemWritableAsset creates the missing
// directories in. ArDefaultResolver always says yes; the only difference is a
// path the process cannot write, so a writable folder is writable here too.
bool canWriteLocalPath(const std::string& path, std::string* whyNot)
{
    if (TfPathExists(path, /*resolveSymlinks=*/true))
    {
        if (!isWritableLocalPath(path))
        {
            setWhyNot(whyNot,
                std::string(TfIsDir(path, /*resolveSymlinks=*/true) ? "the local directory '" : "the local file '") +
                    path + "' is not writable");
            return false;
        }
        return true;
    }
    std::string directory = path;
    while (true)
    {
        while (directory.size() > 1 && (directory.back() == '/' || directory.back() == '\\'))
        {
            directory.pop_back();
        }
        std::string parent = TfGetPathName(directory);
        if (parent.empty() || parent == directory)
        {
            setWhyNot(whyNot, "no existing directory holds '" + path + "'");
            return false;
        }
        directory = std::move(parent);
        if (TfPathExists(directory, /*resolveSymlinks=*/true))
        {
            break;
        }
    }
    if (!TfIsDir(directory, /*resolveSymlinks=*/true))
    {
        setWhyNot(whyNot, "'" + directory + "' is not a directory");
        return false;
    }
    if (!isWritableLocalPath(directory))
    {
        setWhyNot(whyNot, "the local directory '" + directory + "' is not writable");
        return false;
    }
    return true;
}

// Whether a tile of the UDIM tile-set pattern `path` exists (D-0019 item 13):
// one scan of the pattern's directory.
bool hasUdimTile(const std::string& path, const ovstorage::usd_resolver::detail::UdimTag& tag, std::size_t nameStart)
{
    const std::string directory = path.substr(0, nameStart);
    const std::string fileName = path.substr(nameStart);
    // Windows names files case-insensitively, and the scan gets one
    // separator spelling there.
    constexpr bool kWindows =
        ovstorage::usd_resolver::detail::kHostLocalPlatform == ovstorage::usd_resolver::detail::LocalPlatform::Windows;
    std::string scanned = directory.empty() ? std::string(".") : directory;
    if (kWindows)
    {
        std::replace(scanned.begin(), scanned.end(), '/', '\\');
    }
    std::vector<std::string> directories;
    std::vector<std::string> files;
    std::vector<std::string> symlinks;
    if (!TfReadDir(scanned, &directories, &files, &symlinks))
    {
        return false;
    }
    for (const std::vector<std::string>* names : { &files, &symlinks })
    {
        for (const std::string& name : *names)
        {
            if (ovstorage::usd_resolver::detail::isUdimTileOf(name, fileName, tag, /*ignoreCase=*/kWindows) &&
                TfIsFile(directory + name, /*resolveSymlinks=*/true))
            {
                return true;
            }
        }
    }
    return false;
}

// The absolute native path of a local form, as `ArDefaultResolver` resolves
// one with `TfAbsPath`. A UNC path is already absolute and keeps its spelling,
// and so does a local-drive device path on Windows: there `TfAbsPath` goes
// through `GetFullPathNameW` with a `MAX_PATH` buffer, which a `\\?\` path
// exists to exceed, and a rewritten spelling would no longer classify as the
// same form. On POSIX a device spelling is a relative path under the working
// directory, as its route URL is, so it is made absolute like `C:/x`.
//
// A routed native path resolves to this, with its drive upper-cased only when
// a route still claims the upper-cased spelling (routedNativeResolvedPath): a
// resolved path is classified again by OpenAsset, CanWriteAssetToPath and
// OpenAssetForWrite, and a route rooted at `file:///c:/...` must still claim
// it there.
std::string absoluteLocalPath(const std::string& path)
{
    const bool absoluteDevicePath = ovstorage::usd_resolver::detail::kHostLocalPlatform ==
            ovstorage::usd_resolver::detail::LocalPlatform::Windows &&
        ovstorage::usd_resolver::detail::isLocalDriveDevicePath(path);
    return ovstorage::usd_resolver::detail::isUncPath(path) || absoluteDevicePath ? path : TfAbsPath(path);
}

// The resolved path of a local path no route claims: its absolute native path
// with the drive letter in upper case on Windows (#394). `c:\x` and `C:\x`
// name one file, and Sdf's registry holds one layer per resolved path: Kit
// opens its root layer as `C:/...` (the Client Library's URL normalization)
// while a script's `Sdf.Layer.FindOrOpen("c:\\...")` keeps `c:`, and
// OmniUsdResolver gave both one spelling. This is the one way unrouted local
// resolution differs from `ArDefaultResolver`, which keeps the caller's drive
// case. The identifier keeps the caller's form (D7). A routed native path gets
// the upper-case drive only where its route claims that spelling too
// (routedNativeResolvedPath).
std::string unroutedLocalResolvedPath(const std::string& path)
{
    return ovstorage::usd_resolver::detail::withUpperCaseDrive(
        absoluteLocalPath(path), ovstorage::usd_resolver::detail::kHostLocalPlatform);
}

// Whether a local path no route claims names something: an existing path of
// any kind, a directory included, as ArDefaultResolver's TfPathExists check,
// or a UDIM tile-set pattern with a tile (D-0019 item 13). Only the file name
// can hold a tag. With `filesOnly`, a directory does not count: the
// search-path rules (#400) use that to keep a bare name off a folder.
bool localPathExists(const std::string& path, bool filesOnly)
{
    const std::size_t separator = path.find_last_of(
        ovstorage::usd_resolver::detail::kHostLocalPlatform == ovstorage::usd_resolver::detail::LocalPlatform::Windows
            ? "/\\"
            : "/");
    const std::size_t nameStart = separator == std::string::npos ? 0 : separator + 1;
    if (const auto tag = ovstorage::usd_resolver::detail::findUdimTag(std::string_view(path).substr(nameStart)))
    {
        return hasUdimTile(path, *tag, nameStart);
    }
    return TfPathExists(path) && !(filesOnly && TfIsDir(path, /*resolveSymlinks=*/true));
}

// Resolve a local path no route claims (D-0019 items 8 and 13): its absolute
// native path when the path exists, a directory included, as with
// ArDefaultResolver, or when it is a UDIM tile-set pattern and a tile exists;
// otherwise empty, as ArDefaultResolver resolves a missing path. Only a
// search-path name skips a folder (#400), and it does so where its identifier
// or search result is chosen, never here: an absolute path, a `file:` URL,
// `./name` or `../name` that names a folder resolves to it.
PXR_NS::ArResolvedPath resolveLocalPath(const std::string& path)
{
    return localPathExists(path, /*filesOnly=*/false) ? PXR_NS::ArResolvedPath(unroutedLocalResolvedPath(path))
                                                      : PXR_NS::ArResolvedPath();
}

// Whether a search-path name joined to a local directory finds an asset there
// (#400): a file, or a UDIM pattern with a tile; never a folder.
bool localSearchCandidateExists(const std::string& path)
{
    return localPathExists(path, /*filesOnly=*/true);
}

// Whether the file name of `path` holds a UDIM tile tag.
bool hasUdimTagInName(const std::string& path)
{
    const std::size_t separator = path.find_last_of("/\\");
    return ovstorage::usd_resolver::detail::findUdimTag(
               std::string_view(path).substr(separator == std::string::npos ? 0 : separator + 1))
        .has_value();
}

// `relative` under the directory of `anchor`, a native local path, without a
// filesystem call: ArDefaultResolver's anchor step, with a backslash a
// separator only on Windows, where it is one. For an anchor that starts with
// two separators (a UNC or device path), the two separators and the first
// segment after them are kept in the anchor's spelling, so `..` cannot turn
// the result into a path that no longer starts with two separators; an NT
// object-manager anchor keeps its namespace prefix the same way. A
// local-drive device path (`\\?\C:\x`) also keeps its drive, and is joined
// with backslashes only, so it stays one.
std::string joinNativePath(const std::string& anchor, const std::string& relative)
{
    const auto isSeparator = [](char c) { return c == '/' || c == '\\'; };
    const bool ntNamespace = ovstorage::usd_resolver::detail::isNtNamespacePath(anchor);
    if (!ntNamespace && (anchor.size() < 2 || !isSeparator(anchor[0]) || !isSeparator(anchor[1])))
    {
        std::string forward = anchor;
        if (ovstorage::usd_resolver::detail::kHostLocalPlatform ==
            ovstorage::usd_resolver::detail::LocalPlatform::Windows)
        {
            std::replace(forward.begin(), forward.end(), '\\', '/');
        }
        return TfNormPath(TfStringCatPaths(TfGetPathName(forward), relative));
    }
    // An NT object-manager anchor (`\??\UNC\server\share\x`) has one leading
    // separator; its namespace segment is kept, with `UNC` or `Mup` and the
    // server after it, or with a drive (`\??\C:\x`), so `..` cannot leave the
    // share or the drive.
    const std::size_t prefixLength = ntNamespace ? 1 : 2;
    std::size_t kept = ovstorage::usd_resolver::detail::isLocalDriveDevicePath(anchor) ? 2 : 1;
    if (ntNamespace)
    {
        const std::size_t first = anchor.find_first_of("/\\", 1);
        const std::size_t second = first == std::string::npos ? first : anchor.find_first_of("/\\", first + 1);
        const std::string next = TfStringToLower(first == std::string::npos
                ? std::string()
                : anchor.substr(first + 1, (second == std::string::npos ? anchor.size() : second) - first - 1));
        kept = next == "unc" || next == "mup" ? 3 : ovstorage::usd_resolver::detail::isDriveDesignator(next) ? 2 : 1;
    }
    // `\\server\share\dir\a.usd` + `..\..\x.usd`: segments after the two
    // leading separators, `.` dropped and `..` stopping at the server.
    std::vector<std::string> segments;
    const auto append = [&segments, &isSeparator, kept](std::string_view text, bool dropLast) {
        std::size_t start = 0;
        std::vector<std::string> parts;
        while (start <= text.size())
        {
            std::size_t end = start;
            while (end < text.size() && !isSeparator(text[end]))
            {
                ++end;
            }
            parts.emplace_back(text.substr(start, end - start));
            start = end + 1;
        }
        if (dropLast && !parts.empty())
        {
            parts.pop_back();
        }
        for (std::string& part : parts)
        {
            if (part.empty() || part == ".")
            {
                continue;
            }
            if (part == "..")
            {
                if (segments.size() > kept)
                {
                    segments.pop_back();
                }
                continue;
            }
            segments.push_back(std::move(part));
        }
    };
    append(std::string_view(anchor).substr(prefixLength), /*dropLast=*/true);
    append(relative, /*dropLast=*/false);
    std::string joined = anchor.substr(0, prefixLength);
    const char separator = anchor[0];
    for (std::size_t index = 0; index < segments.size(); ++index)
    {
        joined += (index == 0 ? "" : std::string(1, separator)) + segments[index];
    }
    return joined;
}

// RFC 3986 section 5.2.4: remove `.` and `..` segments from a URL path.
std::string removeDotSegments(std::string_view input)
{
    std::string output;
    while (!input.empty())
    {
        if (input.substr(0, 3) == "../")
        {
            input.remove_prefix(3);
        }
        else if (input.substr(0, 2) == "./")
        {
            input.remove_prefix(2);
        }
        else if (input.substr(0, 3) == "/./")
        {
            input.remove_prefix(2);
        }
        else if (input == "/.")
        {
            input = "/";
        }
        else if (input.substr(0, 4) == "/../" || input == "/..")
        {
            input = input.size() == 3 ? std::string_view("/") : input.substr(3);
            const std::size_t last = output.rfind('/');
            output.erase(last == std::string::npos ? 0 : last);
        }
        else if (input == "." || input == "..")
        {
            input = {};
        }
        else
        {
            const std::size_t next = input.find('/', input.front() == '/' ? 1 : 0);
            const std::size_t length = next == std::string_view::npos ? input.size() : next;
            output.append(input.substr(0, length));
            input.remove_prefix(length);
        }
    }
    return output;
}

// `path`, a URL path reference, encoded as percentEncodePath encodes a native
// path, except that each valid escape (`%` and two hex digits) is kept as
// written. A `%` that starts no valid escape is a literal character, so it is
// encoded (`%25`) instead of producing a URL that no parser accepts.
std::string encodeUrlPathReference(std::string_view path)
{
    const auto hex = [](char c) { return std::isxdigit(static_cast<unsigned char>(c)) != 0; };
    std::string out;
    out.reserve(path.size());
    std::size_t run = 0;
    for (std::size_t i = 0; i < path.size(); ++i)
    {
        if (path[i] == '%' && i + 2 < path.size() && hex(path[i + 1]) && hex(path[i + 2]))
        {
            out += ovstorage::usd_resolver::detail::percentEncodePath(path.substr(run, i - run));
            out.append(path.substr(i, 3));
            i += 2;
            run = i + 1;
        }
    }
    out += ovstorage::usd_resolver::detail::percentEncodePath(path.substr(run));
    return out;
}

// `path`, a URL path reference, decoded as encodeUrlPathReference reads it:
// each valid escape (`%` and two hex digits) is the byte it names, and a `%`
// that starts no valid escape is a literal character. `a%20b.usda` is
// `a b.usda`; `100%.usda` stays `100%.usda`.
std::string decodeUrlPathReference(std::string_view path)
{
    const auto hexValue = [](char c) {
        return std::isdigit(static_cast<unsigned char>(c)) != 0
            ? c - '0'
            : std::tolower(static_cast<unsigned char>(c)) - 'a' + 10;
    };
    const auto hex = [](char c) { return std::isxdigit(static_cast<unsigned char>(c)) != 0; };
    std::string out;
    out.reserve(path.size());
    for (std::size_t i = 0; i < path.size(); ++i)
    {
        if (path[i] == '%' && i + 2 < path.size() && hex(path[i + 1]) && hex(path[i + 2]))
        {
            out.push_back(static_cast<char>(hexValue(path[i + 1]) * 16 + hexValue(path[i + 2])));
            i += 2;
            continue;
        }
        out.push_back(path[i]);
    }
    return out;
}

// `relative` joined to the `file:` URL `anchor` as RFC 3986 section 5.2
// merges a path reference: the anchor's query and fragment take no part, an
// authority with an empty path merges as `/`, and dot segments are removed
// from the path only. `relative` is a file path, so its bytes are
// percent-encoded as `fileUrlFromNativePath` encodes a native path (a
// backslash is a separator on Windows); SDF arguments and a package's inner
// path are kept verbatim. The result is a URL again, valid or rejected, and
// is classified again on every call. With `relativeIsUrlPath`, `relative` is
// a URL path reference instead, as the routed engine joins one under a routed
// anchor: a valid escape (`%` and two hex digits) keeps its meaning, so
// `a%20b.usda` names `a b.usda`, and only the other bytes are encoded, a `%`
// that starts no valid escape (`100%.usda`) among them (encodeUrlPathReference).
// Its empty segments are then dropped before dot segments are removed, as
// the routed engine's join and TfNormPath drop them: `sub//../x.usda` is
// `x.usda` next to the anchor, never `sub/x.usda` as RFC 3986 alone counts it.
std::string joinFileUrl(const std::string& anchor, const std::string& relative, bool relativeIsUrlPath = false)
{
    using namespace ovstorage::usd_resolver;
    std::string url = splitSdfFormatArgs(anchor).assetPath;
    if (const auto package = parsePackageIdentifier(url); package.isPackage)
    {
        url = package.outerAsset;
    }
    const std::size_t schemeEnd = url.find(':') + 1;
    url.resize(std::min(url.find_first_of("?#", schemeEnd), url.size()));
    std::size_t pathStart = schemeEnd;
    if (url.compare(schemeEnd, 2, "//") == 0)
    {
        pathStart = std::min(url.find('/', schemeEnd + 2), url.size());
    }
    std::string base;
    if (pathStart == url.size() && pathStart != schemeEnd)
    {
        base = "/";
    }
    else
    {
        const std::size_t slash = url.rfind('/');
        base = slash == std::string::npos || slash < pathStart ? std::string() : url.substr(pathStart, slash + 1 - pathStart);
    }

    const SdfFormatArgsSplit arguments = splitSdfFormatArgs(relative);
    std::string path = arguments.assetPath;
    std::string inner;
    if (const auto package = parsePackageIdentifier(path); package.isPackage && package.valid)
    {
        inner = path.substr(package.outerAsset.size());
        path = package.outerAsset;
    }
    if (detail::kHostLocalPlatform == detail::LocalPlatform::Windows)
    {
        std::replace(path.begin(), path.end(), '\\', '/');
    }
    if (relativeIsUrlPath)
    {
        // `relative` never starts with a separator, so the anchor's root is untouched.
        std::size_t kept = 0;
        for (const char c : path)
        {
            if (c != '/' || kept == 0 || path[kept - 1] != '/')
            {
                path[kept++] = c;
            }
        }
        path.resize(kept);
    }
    return url.substr(0, pathStart) +
        removeDotSegments(base + (relativeIsUrlPath ? encodeUrlPathReference(path) : detail::percentEncodePath(path))) +
        inner + arguments.suffix;
}

// Whether `path` names a member of a package (`x.usdz[inner.usda]`, Sdf
// format arguments ignored). Malformed package syntax (`shot[01].usda`,
// `bad[.usda`) names no package: the whole path is the file, as
// classifyLocalForm reads it.
bool namesPackageMember(const std::string& path)
{
    const auto package =
        ovstorage::usd_resolver::parsePackageIdentifier(ovstorage::usd_resolver::splitSdfFormatArgs(path).assetPath);
    return package.isPackage && package.valid;
}

// ArDefaultResolver's search-path test: relative, and not `./` or `../`.
bool isSearchPath(const std::string& path)
{
    return path.rfind("./", 0) != 0 && path.rfind("../", 0) != 0;
}

// Whether `type`'s plugInfo declares `implementsScopedCaches: true`, the
// declaration stock Ar reads to decide whether a resolver gets cache scopes.
bool declaresScopedCaches(const TfType& type)
{
    const JsValue value =
        PlugRegistry::GetInstance().GetDataFromPluginMetaData(type, "implementsScopedCaches");
    return value.IsBool() && value.GetBool();
}

// One cache scope's `Resolve` results: asset path to resolved path, no bytes.
// With them, the scope's stat results (#415): per provider object, one full
// stat that Resolve's existence check, asset info and modification
// timestamps share, and one existence-only stat for the MDL and search-root
// probes, for as long as the scope is open. The routed engine answers from them.
struct ResolveCache
{
    std::mutex mutex;
    std::unordered_map<std::string, ArResolvedPath> resolvedPaths;
    const std::shared_ptr<ovstorage::usd_resolver::StatScope> statScope =
        ovstorage::usd_resolver::createStatScope();
};

// The open scopes of one resolver's Resolve cache, per thread. It keeps
// ArThreadLocalScopedCache's semantics (scope data that already holds a cache
// reopens it, and a nested scope shares the enclosing one's cache) but uses
// the standard library only: that template's TBB storage would make the
// plugin link TBB directly.
class ScopedResolveCache
{
public:
    using CachePtr = std::shared_ptr<ResolveCache>;

    void BeginCacheScope(VtValue* scopeData)
    {
        if (!scopeData->IsEmpty() && !scopeData->IsHolding<CachePtr>())
        {
            TF_CODING_ERROR("Unexpected cache scope data");
            return;
        }
        std::vector<CachePtr>& stack = threadStacks()[m_id];
        if (scopeData->IsHolding<CachePtr>())
        {
            stack.push_back(scopeData->UncheckedGet<CachePtr>());
        }
        else
        {
            stack.push_back(stack.empty() ? std::make_shared<ResolveCache>() : stack.back());
        }
        // The routed engine reads stat results from the thread's innermost scope.
        ovstorage::usd_resolver::detail::pushCacheScope(stack.back()->statScope);
        *scopeData = VtValue(stack.back());
    }

    void EndCacheScope()
    {
        auto& stacks = threadStacks();
        const auto found = stacks.find(m_id);
        if (!TF_VERIFY(found != stacks.end() && !found->second.empty()))
        {
            return;
        }
        found->second.pop_back();
        ovstorage::usd_resolver::detail::popCacheScope();
        if (found->second.empty())
        {
            stacks.erase(found);
        }
    }

    CachePtr GetCurrentCache() const
    {
        const auto& stacks = threadStacks();
        const auto found = stacks.find(m_id);
        return found == stacks.end() ? CachePtr() : found->second.back();
    }

private:
    // Keyed by an instance id rather than the address, so an instance created
    // at a destroyed one's address never sees its scopes.
    using ThreadStacks = std::unordered_map<std::uint64_t, std::vector<CachePtr>>;

    static ThreadStacks& threadStacks()
    {
        thread_local ThreadStacks stacks;
        return stacks;
    }

    static std::uint64_t nextId()
    {
        static std::atomic<std::uint64_t> next{ 0 };
        return ++next;
    }

    const std::uint64_t m_id = nextId();
};

// What the primary type keeps in Ar's cache-scope data: its own Resolve
// cache's scope data, then the downstream's.
using CacheScopeData = std::vector<VtValue>;
constexpr size_t kCacheScopeDataSize = 2;

// A Windows drive: one ASCII letter, then `:`. It is a local form on every
// platform, never a URI scheme (D-0019 item 5), as `hasUriScheme` agrees.
bool startsWithDriveLetter(std::string_view path)
{
    const char letter = path.empty() ? '\0' : path.front();
    return path.size() >= 2 && path[1] == ':' &&
        ((letter >= 'A' && letter <= 'Z') || (letter >= 'a' && letter <= 'z'));
}

// A relative path, which takes its anchor's class (D-0019 item 6): no URI
// scheme, no drive letter and no leading separator.
bool isRelativePath(std::string_view path)
{
    return !path.empty() && path.front() != '/' && path.front() != '\\' && !startsWithDriveLetter(path) &&
        !ovstorage::usd_resolver::hasUriScheme(path);
}

// A `scheme://` identifier. A `name:x.usd` with no `//` is not one: it is a
// valid relative filename on POSIX, so D-0019 item 3 calls it ambiguous.
bool isSchemeAuthorityForm(std::string_view path)
{
    return ovstorage::usd_resolver::hasUriScheme(path) && path.substr(path.find(':') + 1, 2) == "//";
}

bool isHierarchicalUri(std::string_view path)
{
    return ovstorage::usd_resolver::hasUriScheme(path) && path.compare(path.find(':'), 2, ":/") == 0;
}
} // namespace

class OvStorageUsdPrimaryResolver final : public PXR_NS::ArResolver
{
public:
    OvStorageUsdPrimaryResolver()
        : m_routed(ovstorage::usd_resolver::detail::createRoutedResolver()),
          m_downstream(createDownstream()),
          m_downstreamImplementsScopedCaches(declaresScopedCaches(TfType::Find(*m_downstream))),
          m_downstreamIsDefault(TfType::Find(*m_downstream) == TfType::Find<PXR_NS::ArDefaultResolver>()),
          m_networkSharesAllowed(takeNetworkSharesAllowed()),
          m_localFormsStayLocal(takeLocalFormsStayLocal())
    {
        if (m_downstreamIsDefault)
        {
            ovstorage::usd_resolver::detail::primaryOwnsSearchPath(this, true);
        }
    }

    ~OvStorageUsdPrimaryResolver() override
    {
        if (m_downstreamIsDefault)
        {
            ovstorage::usd_resolver::detail::primaryOwnsSearchPath(this, false);
        }
    }

protected:
    std::string _CreateIdentifier(
        const std::string& assetPath,
        const PXR_NS::ArResolvedPath& anchorAssetPath) const override
    {
        return createIdentifier(readStorage(), assetPath, anchorAssetPath, /*forNewAsset=*/false);
    }

    // Snapshot the serving storage for the entire write-side call.
    std::string _CreateIdentifierForNewAsset(
        const std::string& assetPath,
        const PXR_NS::ArResolvedPath& anchorAssetPath) const override
    {
        const auto storage = writeStorage();
        return createIdentifier(storage, assetPath, anchorAssetPath, /*forNewAsset=*/true);
    }

    // Look up this scope's result before classification so a hit avoids the
    // root_info_for route query (#413). Only results this resolver stored can
    // hit. An unrouted miss forwarded to a downstream that declares scoped
    // caches is never stored here (D-0019 item 1). The key is the asset path
    // alone, so a stored answer stays pinned even if routes or the bound
    // context change within the scope.
    PXR_NS::ArResolvedPath _Resolve(const std::string& assetPath) const override
    {
        // Drop the previous Resolve's asset info before a cache hit or a
        // local, refused or forwarded path can bypass the routed engine (#483).
        ovstorage::usd_resolver::detail::dropKeptAssetInfoStat();
        const auto cache = m_resolveCache.GetCurrentCache();
        if (cache)
        {
            std::lock_guard<std::mutex> lock(cache->mutex);
            const auto found = cache->resolvedPaths.find(assetPath);
            if (found != cache->resolvedPaths.end())
            {
                return found->second;
            }
        }
        const auto storage = readStorage();
        const Classification classified = classify(storage, assetPath);
        const bool ours = classified.pathClass != PathClass::Unrouted;
        PXR_NS::ArResolvedPath resolved = resolveClassified(storage, classified, assetPath);
        if (cache && (ours || !m_downstreamImplementsScopedCaches))
        {
            // Concurrent misses use the first result stored.
            std::lock_guard<std::mutex> lock(cache->mutex);
            return cache->resolvedPaths.emplace(assetPath, std::move(resolved)).first->second;
        }
        return resolved;
    }

    // Snapshot the serving storage for the entire write-side call. A
    // local form resolves to its absolute native path, as ArDefaultResolver
    // resolves a new asset; a refused one stays the caller's path, so a
    // package path Ar joins to it is refused again (D-0019 item 7).
    PXR_NS::ArResolvedPath _ResolveForNewAsset(const std::string& assetPath) const override
    {
        // As in _Resolve, for every class of path.
        ovstorage::usd_resolver::detail::dropKeptAssetInfoStat();
        const auto storage = writeStorage();
        const Classification classified = classify(storage, assetPath);
        switch (servedAs(classified))
        {
        case PathClass::Routed:
        {
            const ovstorage::usd_resolver::detail::ScopedRoutedStoragePin pin(storage);
            return m_routed->ResolveForNewAsset(assetPath);
        }
        case PathClass::RoutedNative:
        {
            const ovstorage::usd_resolver::detail::ScopedRoutedStoragePin pin(storage);
            return m_routed->ResolveForNewAsset(classified.local.fileUrl)
                ? PXR_NS::ArResolvedPath(routedNativeResolvedPath(storage, classified.local.nativePath))
                : PXR_NS::ArResolvedPath();
        }
        case PathClass::Local:
            return PXR_NS::ArResolvedPath(unroutedLocalResolvedPath(classified.local.nativePath));
        case PathClass::Refused:
            return PXR_NS::ArResolvedPath(assetPath);
        case PathClass::Unrouted:
            if (unservedUrl(assetPath))
            {
                return PXR_NS::ArResolvedPath(assetPath);
            }
            break;
        }
        return m_downstream->ResolveForNewAsset(assetPath);
    }

    // Our part of a binding is read from Ar's thread stack of bound contexts,
    // so only the downstream keeps binding data, in Ar's slot for this type.
    void _BindContext(const PXR_NS::ArResolverContext& context, PXR_NS::VtValue* bindingData) override
    {
        m_downstream->BindContext(context, bindingData);
    }

    void _UnbindContext(const PXR_NS::ArResolverContext& context, PXR_NS::VtValue* bindingData) override
    {
        m_downstream->UnbindContext(context, bindingData);
    }

    // Each context creation merges ours (the routed engine's) with the
    // downstream's. Ours comes first, so it wins a context object type both
    // supply.
    PXR_NS::ArResolverContext _CreateDefaultContext() const override
    {
        return PXR_NS::ArResolverContext(std::vector<PXR_NS::ArResolverContext>{
            m_routed->CreateDefaultContext(), m_downstream->CreateDefaultContext() });
    }

    PXR_NS::ArResolverContext _CreateDefaultContextForAsset(const std::string& assetPath) const override
    {
        return PXR_NS::ArResolverContext(std::vector<PXR_NS::ArResolverContext>{
            m_routed->CreateDefaultContextForAsset(assetPath),
            m_downstream->CreateDefaultContextForAsset(assetPath) });
    }

    PXR_NS::ArResolverContext _CreateContextFromString(const std::string& contextStr) const override
    {
        return PXR_NS::ArResolverContext(std::vector<PXR_NS::ArResolverContext>{
            m_routed->CreateContextFromString(contextStr), m_downstream->CreateContextFromString(contextStr) });
    }

    // Ours has nothing to refresh.
    void _RefreshContext(const PXR_NS::ArResolverContext& context) override
    {
        m_downstream->RefreshContext(context);
    }

    // Ar merges this with its own thread stack, which already holds ours.
    PXR_NS::ArResolverContext _GetCurrentContext() const override
    {
        return m_downstream->GetCurrentContext();
    }

    // The routed engine determines context dependence for routed identifiers.
    // A local form is absolute, so it depends on no context.
    bool _IsContextDependentPath(const std::string& assetPath) const override
    {
        switch (classify(readStorage(), assetPath).pathClass)
        {
        case PathClass::Routed:
            return m_routed->IsContextDependentPath(assetPath);
        case PathClass::RoutedNative:
        case PathClass::Local:
        case PathClass::Refused:
            return false;
        case PathClass::Unrouted:
            if (m_downstreamIsDefault && ovstorage::usd_resolver::isRemoteIdentifier(assetPath))
            {
                return m_routed->IsContextDependentPath(assetPath);
            }
            break;
        }
        return m_downstream->IsContextDependentPath(assetPath);
    }

    // Routed: the routed engine's rule. Local: Ar's default rule on the caller's
    // form. A refused path has no extension, as #271 had it.
    std::string _GetExtension(const std::string& assetPath) const override
    {
        switch (classify(readStorage(), assetPath).pathClass)
        {
        case PathClass::Routed:
        case PathClass::RoutedNative:
            return m_routed->GetExtension(assetPath);
        case PathClass::Local:
            return PXR_NS::ArResolver::_GetExtension(assetPath);
        case PathClass::Refused:
            return {};
        case PathClass::Unrouted:
            if (m_downstreamIsDefault && ovstorage::usd_resolver::isRemoteIdentifier(assetPath))
            {
                return m_routed->GetExtension(assetPath);
            }
            break;
        }
        return m_downstream->GetExtension(assetPath);
    }

    // Classified by the asset path, as Ar dispatches. A refused resolved path
    // is refused first, whatever the asset path's class, so a forwarded call
    // never reaches a share (D-0019 item 9). A local form gets
    // ArDefaultResolver's empty asset info. Every call uses up what a
    // `Resolve` kept on this thread for asset info (#483). The routed engine
    // takes the result on delegated calls, and the primary drops it otherwise.
    PXR_NS::ArAssetInfo _GetAssetInfo(
        const std::string& assetPath,
        const PXR_NS::ArResolvedPath& resolvedPath) const override
    {
        // A host bridge can reenter Resolve while classifying either path.
        auto kept = ovstorage::usd_resolver::detail::takeKeptAssetInfoStat();
        if (refusesResolvedPath(resolvedPath))
        {
            return {};
        }
        const auto storage = readStorage();
        const auto routedInfo = [&](const std::string& path, const PXR_NS::ArResolvedPath& resolved) {
            ovstorage::usd_resolver::detail::restoreKeptAssetInfoStat(std::move(kept));
            const ovstorage::usd_resolver::detail::ScopedRoutedStoragePin pin(storage);
            return m_routed->GetAssetInfo(path, resolved);
        };
        const Classification classified = classifyForStat(storage, assetPath, resolvedPath);
        switch (servedAs(classified))
        {
        case PathClass::Routed:
            return routedInfo(assetPath, resolvedPath);
        case PathClass::RoutedNative:
            return routedInfo(classified.local.fileUrl, resolvedAsFileUrl(resolvedPath));
        case PathClass::Local:
        case PathClass::Refused:
            ovstorage::usd_resolver::detail::dropKeptAssetInfoStat();
            return {};
        case PathClass::Unrouted:
            if (foundUnderRemoteRoot(storage, assetPath, resolvedPath))
            {
                return routedInfo(resolvedPath.GetPathString(), resolvedPath);
            }
            break;
        }
        ovstorage::usd_resolver::detail::dropKeptAssetInfoStat();
        return m_downstream->GetAssetInfo(assetPath, resolvedPath);
    }

    // Classified by the asset path, as Ar dispatches; a refused resolved path
    // is refused first, as in _GetAssetInfo. A local form's timestamp is its
    // file's, read at the native resolved path `Resolve` returned, so a
    // `file:` asset path pairs with it.
    PXR_NS::ArTimestamp _GetModificationTimestamp(
        const std::string& assetPath,
        const PXR_NS::ArResolvedPath& resolvedPath) const override
    {
        if (refusesResolvedPath(resolvedPath))
        {
            return {};
        }
        const auto storage = readStorage();
        const auto routedTimestamp = [&](const std::string& path, const PXR_NS::ArResolvedPath& resolved) {
            const ovstorage::usd_resolver::detail::ScopedRoutedStoragePin pin(storage);
            return m_routed->GetModificationTimestamp(path, resolved);
        };
        const Classification classified = classifyForStat(storage, assetPath, resolvedPath);
        switch (servedAs(classified))
        {
        case PathClass::Routed:
            return routedTimestamp(assetPath, resolvedPath);
        case PathClass::RoutedNative:
            return routedTimestamp(classified.local.fileUrl, resolvedAsFileUrl(resolvedPath));
        case PathClass::Local:
            return PXR_NS::ArFilesystemAsset::GetModificationTimestamp(nativeResolvedPath(resolvedPath));
        case PathClass::Refused:
            return {};
        case PathClass::Unrouted:
            if (foundUnderRemoteRoot(storage, assetPath, resolvedPath))
            {
                return routedTimestamp(resolvedPath.GetPathString(), resolvedPath);
            }
            break;
        }
        return m_downstream->GetModificationTimestamp(assetPath, resolvedPath);
    }

    // Classified by the resolved path. A local one opens as an
    // ArFilesystemAsset, so `.usdc` stays memory-mapped (D-0019 item 8).
    std::shared_ptr<PXR_NS::ArAsset> _OpenAsset(const PXR_NS::ArResolvedPath& resolvedPath) const override
    {
        ovstorage::usd_resolver::detail::NoStorageCause cause;
        const auto storage = readStorage(&cause);
        const Classification classified = classify(storage, resolvedPath.GetPathString(), RouteSpelling::Exact);
        switch (servedAs(classified))
        {
        case PathClass::Routed:
        {
            const ovstorage::usd_resolver::detail::ScopedRoutedStoragePin pin(storage);
            return m_routed->OpenAsset(resolvedPath);
        }
        case PathClass::RoutedNative:
        {
            const ovstorage::usd_resolver::detail::ScopedRoutedStoragePin pin(storage);
            return m_routed->OpenAsset(PXR_NS::ArResolvedPath(classified.local.fileUrl));
        }
        case PathClass::Local:
            return PXR_NS::ArFilesystemAsset::Open(PXR_NS::ArResolvedPath(classified.local.nativePath));
        case PathClass::Refused:
            return nullptr;
        case PathClass::Unrouted:
            if (unservedUrl(resolvedPath.GetPathString()))
            {
                if (!storage)
                {
                    ovstorage::usd_resolver::detail::postNoStorageDiagnostic(cause, resolvedPath.GetPathString());
                }
                else if (storage->supportsRemoteIdentifier(resolvedPath.GetPathString()))
                {
                    if (storage->isClosed())
                    {
                        TF_RUNTIME_ERROR("ovstorage-usd-resolver: could not open '%s': storage is closed",
                            ovstorage::usd_resolver::redactIdentifierForDiagnostics(resolvedPath.GetPathString()).c_str());
                    }
                    else
                    {
                        ovstorage::usd_resolver::detail::postNoRouteDiagnostic(resolvedPath.GetPathString());
                    }
                }
                return nullptr;
            }
            break;
        }
        return m_downstream->OpenAsset(resolvedPath);
    }

    // Snapshot the serving storage for the entire write-side call. A
    // local path is checked against its file's or directory's permissions.
    bool _CanWriteAssetToPath(const PXR_NS::ArResolvedPath& resolvedPath, std::string* whyNot) const override
    {
        const auto storage = writeStorage();
        const Classification classified = classify(storage, resolvedPath.GetPathString());
        switch (servedAs(classified))
        {
        case PathClass::Routed:
        {
            const ovstorage::usd_resolver::detail::ScopedRoutedStoragePin pin(storage);
            return m_routed->CanWriteAssetToPath(resolvedPath, whyNot);
        }
        case PathClass::RoutedNative:
        {
            // The route is asked the outer file's URL, so refuse a package
            // member here, as the routed engine would for the full path.
            if (namesPackageMember(resolvedPath.GetPathString()))
            {
                setWhyNot(whyNot, "package-inner identifiers are not writable storage objects");
                return false;
            }
            const ovstorage::usd_resolver::detail::ScopedRoutedStoragePin pin(storage);
            return m_routed->CanWriteAssetToPath(PXR_NS::ArResolvedPath(classified.local.fileUrl), whyNot);
        }
        case PathClass::Local:
            return canWriteLocalPath(classified.local.nativePath, whyNot);
        case PathClass::Refused:
            setWhyNot(whyNot, refusalReason(classified.local));
            return false;
        case PathClass::Unrouted:
            if (unservedUrl(resolvedPath.GetPathString()))
            {
                setWhyNot(whyNot,
                    "no storage route serves " +
                        ovstorage::usd_resolver::redactIdentifierForDiagnostics(resolvedPath.GetPathString()));
                return false;
            }
            break;
        }
        return m_downstream->CanWriteAssetToPath(resolvedPath, whyNot);
    }

    // Snapshot the serving storage for the entire write-side call. A
    // local path is written with an ArFilesystemWritableAsset, so a save
    // replaces the file atomically (D-0019 item 8).
    std::shared_ptr<PXR_NS::ArWritableAsset> _OpenAssetForWrite(
        const PXR_NS::ArResolvedPath& resolvedPath,
        WriteMode writeMode) const override
    {
        // As in _Resolve, for every class of path.
        ovstorage::usd_resolver::detail::dropKeptAssetInfoStat();
        const auto storage = writeStorage();
        const Classification classified = classify(storage, resolvedPath.GetPathString());
        switch (servedAs(classified))
        {
        case PathClass::Routed:
        {
            const ovstorage::usd_resolver::detail::ScopedRoutedStoragePin pin(storage);
            return m_routed->OpenAssetForWrite(resolvedPath, writeMode);
        }
        case PathClass::RoutedNative:
        {
            // As in _CanWriteAssetToPath: never let a package member's write
            // reach the outer archive.
            if (namesPackageMember(resolvedPath.GetPathString()))
            {
                return nullptr;
            }
            const ovstorage::usd_resolver::detail::ScopedRoutedStoragePin pin(storage);
            return m_routed->OpenAssetForWrite(PXR_NS::ArResolvedPath(classified.local.fileUrl), writeMode);
        }
        case PathClass::Local:
            return PXR_NS::ArFilesystemWritableAsset::Create(
                PXR_NS::ArResolvedPath(classified.local.nativePath), writeMode);
        case PathClass::Refused:
            return nullptr;
        case PathClass::Unrouted:
            if (unservedUrl(resolvedPath.GetPathString()))
            {
                return nullptr;
            }
            break;
        }
        return m_downstream->OpenAssetForWrite(resolvedPath, writeMode);
    }

    void _BeginCacheScope(PXR_NS::VtValue* cacheScopeData) override
    {
        // Reusing scope data from an earlier BeginCacheScope shares that
        // scope, for our cache and for the downstream's.
        CacheScopeData scopeData;
        if (cacheScopeData->IsHolding<CacheScopeData>())
        {
            cacheScopeData->UncheckedSwap(scopeData);
        }
        else
        {
            scopeData.resize(kCacheScopeDataSize);
        }
        if (!TF_VERIFY(scopeData.size() == kCacheScopeDataSize))
        {
            scopeData.resize(kCacheScopeDataSize);
        }
        m_resolveCache.BeginCacheScope(&scopeData[0]);
        // Stock Ar opens scopes only for a resolver that declares scoped
        // caches, so the downstream gets them only then.
        if (m_downstreamImplementsScopedCaches)
        {
            m_downstream->BeginCacheScope(&scopeData[1]);
        }
        cacheScopeData->Swap(scopeData);
    }

    void _EndCacheScope(PXR_NS::VtValue* cacheScopeData) override
    {
        if (!TF_VERIFY(cacheScopeData->IsHolding<CacheScopeData>()))
        {
            return;
        }
        CacheScopeData scopeData;
        cacheScopeData->UncheckedSwap(scopeData);
        // Repaired as in _BeginCacheScope, so every scope that began is
        // still ended, ours and the downstream's.
        if (!TF_VERIFY(scopeData.size() == kCacheScopeDataSize))
        {
            scopeData.resize(kCacheScopeDataSize);
        }
        m_resolveCache.EndCacheScope();
        if (m_downstreamImplementsScopedCaches)
        {
            m_downstream->EndCacheScope(&scopeData[1]);
        }
        cacheScopeData->Swap(scopeData);
    }

    // Deprecated in OpenUSD. A routed identifier gets the routed engine's answer;
    // a local form is not a repository path.
    bool _IsRepositoryPath(const std::string& path) const override
    {
        switch (classify(readStorage(), path).pathClass)
        {
        case PathClass::Routed:
            return m_routed->IsRepositoryPath(path);
        case PathClass::RoutedNative:
        case PathClass::Local:
        case PathClass::Refused:
            return false;
        case PathClass::Unrouted:
            break;
        }
        return m_downstream->IsRepositoryPath(path);
    }

private:
    // The host's chosen type (setPrimaryDownstreamResolver refuses this type
    // itself, which would recurse here), or ArDefaultResolver.
    static std::unique_ptr<PXR_NS::ArResolver> createDownstream()
    {
        return ArCreateResolver(takeDownstreamType());
    }

    enum class RouteSpelling { Canonical, Exact };

    static bool isRouted(
        const std::shared_ptr<ovstorage::usd_resolver::ResolverStorage>& storage,
        const std::string& identifier,
        RouteSpelling spelling = RouteSpelling::Canonical)
    {
        if (!storage)
        {
            return false;
        }
        // Resolve and write-target creation normalize core URLs. A read of an
        // already-resolved provider object can depend on its exact spelling.
        if (spelling == RouteSpelling::Canonical && ovstorage::usd_resolver::isRemoteIdentifier(identifier))
        {
            return storage->routesIdentifier(ovstorage::usd_resolver::normalizeIdentifier(identifier));
        }
        return storage->routesIdentifier(identifier);
    }

    // The resolved path of a routed native path: its absolute native path,
    // with the drive letter in upper case on Windows when a route also claims
    // the upper-cased path's `file:` URL (#394). Kit's `file` layer has a
    // `file:///` root, which claims `c:` and `C:` alike, so both spellings
    // resolve to one string and Sdf holds one layer. A route that claims only
    // the caller's drive case (a `file:///c:/...` root) keeps it: OpenAsset
    // and the write calls classify the resolved path again, and that route
    // must still claim it. Known limit: "a route" is any route, not necessarily
    // the one that claimed the caller's spelling. With overlapping roots, such
    // as `file:///` plus `file:///c:/data/`, `c:/data/x` is claimed by the
    // narrower route but resolves to `C:/data/x`, which only `file:///`
    // claims, so reads and writes then go to that route. A same-root check
    // needs ResolverStorage to expose the matched root.
    static std::string routedNativeResolvedPath(
        const std::shared_ptr<ovstorage::usd_resolver::ResolverStorage>& storage,
        const std::string& nativePath)
    {
        std::string resolved = absoluteLocalPath(nativePath);
        std::string upper = ovstorage::usd_resolver::detail::withUpperCaseDrive(
            resolved, ovstorage::usd_resolver::detail::kHostLocalPlatform);
        if (upper == resolved)
        {
            return resolved;
        }
        const auto local = ovstorage::usd_resolver::detail::classifyLocalForm(upper);
        return local.isLocal() && !local.rejected && isRouted(storage, local.fileUrl) ? upper : resolved;
    }

    // Who serves a path for one call (D-0019 items 3, 8 and 9).
    enum class PathClass
    {
        // The routed engine, with the path verbatim: a route claims it. That
        // includes a `file:` URL a route claims, which still resolves to its
        // native path (#370).
        Routed,
        // The routed engine, with the `file:` URL a route claims: a native local
        // form. The caller keeps their form.
        RoutedNative,
        // Ar's filesystem assets: a local form no route claims.
        Local,
        // Nobody: a rejected `file:` URL, or a UNC form while network shares
        // are denied. No route is asked and no filesystem call is made.
        Refused,
        // The downstream, verbatim: everything else.
        Unrouted,
    };

    struct Classification
    {
        PathClass pathClass = PathClass::Unrouted;
        ovstorage::usd_resolver::detail::LocalForm local;
    };

    // A local form is asked of the routes as its `file:` URL, the only use of
    // that URL (D-0019 item 8); any other path is asked verbatim. A host that
    // keeps local forms local (`setPrimaryLocalFormRouting`, #392) has no
    // local form asked at all, so each is Local, as with no serving storage.
    // Everything downstream of the class follows from that: identifier
    // creation forwards a relative path under a native local anchor, so
    // ArDefaultResolver's look-here-first applies to it, and Resolve, reads,
    // writes, timestamps and asset info take the local branch.
    Classification classify(
        const std::shared_ptr<ovstorage::usd_resolver::ResolverStorage>& storage,
        const std::string& path,
        RouteSpelling spelling = RouteSpelling::Canonical) const
    {
        Classification classified;
        classified.local = ovstorage::usd_resolver::detail::classifyLocalForm(path);
        if (!classified.local.isLocal())
        {
            classified.pathClass = isRouted(storage, path, spelling) ? PathClass::Routed : PathClass::Unrouted;
        }
        else if (refuses(classified.local))
        {
            classified.pathClass = PathClass::Refused;
        }
        else if (!m_localFormsStayLocal && isRouted(storage, classified.local.fileUrl))
        {
            classified.pathClass =
                classified.local.kind == ovstorage::usd_resolver::detail::LocalFormKind::FileUrl
                ? PathClass::Routed
                : PathClass::RoutedNative;
        }
        else
        {
            classified.pathClass = PathClass::Local;
        }
        return classified;
    }

    Classification classifyForStat(
        const std::shared_ptr<ovstorage::usd_resolver::ResolverStorage>& storage,
        const std::string& assetPath,
        const PXR_NS::ArResolvedPath& resolvedPath) const
    {
        const auto& object = resolvedPath.GetPathString();
        using namespace ovstorage::usd_resolver;
        if (isRemoteIdentifier(assetPath) && !detail::hasActiveStatScope() &&
            (assetPath == object || storageProviderIdentifier(assetPath) == storageProviderIdentifier(object)))
        {
            // An unscoped stat of an already-resolved object uses its exact
            // spelling. A scoped stat uses its canonical key. When the asset
            // names a different object, Ar dispatches by the asset path.
            return classify(storage, object, RouteSpelling::Exact);
        }
        return classify(storage, assetPath);
    }

    // How a call that resolves, takes a resolved path, opens or writes serves
    // a classified path. A local `file:` URL a route claims is served as a
    // routed native form (#370): it resolves to its native path, as every
    // local identifier does (D-0019 item 8), and the route is asked its
    // canonical `file:` URL, the same one opening that native path asks, so
    // existence, timestamps, asset info, reads and writes come from one route,
    // one URL and one existence-cache key. Identifier creation keeps the
    // caller's `file:` form (it switches on the class itself). A share (UNC)
    // URL stays Routed: it keeps its own spelling (classifyLocalForm), and
    // its native path would be asked of routes under another URL, so it
    // resolves to itself and is served under that URL throughout.
    static PathClass servedAs(const Classification& classified)
    {
        return classified.pathClass == PathClass::Routed &&
                classified.local.kind == ovstorage::usd_resolver::detail::LocalFormKind::FileUrl &&
                !classified.local.unc
            ? PathClass::RoutedNative
            : classified.pathClass;
    }

    bool refuses(const ovstorage::usd_resolver::detail::LocalForm& local) const
    {
        return local.rejected || (local.unc && !m_networkSharesAllowed);
    }

    // Whether a resolved path, from any resolver, is a UNC form while network
    // shares are denied, or a rejected `file:` URL.
    bool refusesResolvedPath(const PXR_NS::ArResolvedPath& resolvedPath) const
    {
        const auto local = ovstorage::usd_resolver::detail::classifyLocalForm(resolvedPath.GetPathString());
        return local.isLocal() && refuses(local);
    }

    std::string refusalReason(const ovstorage::usd_resolver::detail::LocalForm& local) const
    {
        if (local.rejected)
        {
            return local.kind == ovstorage::usd_resolver::detail::LocalFormKind::FileUrl
                ? "the file: URL names no local path"
                : "the path names no local file: it holds a NUL byte";
        }
        return ovstorage::usd_resolver::detail::kHostLocalPlatform ==
                ovstorage::usd_resolver::detail::LocalPlatform::Windows
            ? "network shares are denied; a host allows them with setPrimaryNetworkShareAccess"
            : "network shares are not opened on this platform";
    }

    // A local resolved path as local I/O reads it: a `file:` URL decoded.
    static PXR_NS::ArResolvedPath nativeResolvedPath(const PXR_NS::ArResolvedPath& resolvedPath)
    {
        const auto local = ovstorage::usd_resolver::detail::classifyLocalForm(resolvedPath.GetPathString());
        return local.isLocal() && !local.rejected ? PXR_NS::ArResolvedPath(local.nativePath) : resolvedPath;
    }

    // A local resolved path as a route is asked about it.
    static PXR_NS::ArResolvedPath resolvedAsFileUrl(const PXR_NS::ArResolvedPath& resolvedPath)
    {
        const auto local = ovstorage::usd_resolver::detail::classifyLocalForm(resolvedPath.GetPathString());
        return local.isLocal() && !local.rejected ? PXR_NS::ArResolvedPath(local.fileUrl) : resolvedPath;
    }

    // ArDefaultResolver's `_Resolve` for a relative path (OpenUSD 25.11), with
    // the default search path read from the resolver's locked copy instead of
    // ArDefaultResolver's static, which `setDefaultSearchPath` no longer
    // touches while this type is constructed (#389): the working directory,
    // then for a search-path form (not `./` or `../`) the bound context's
    // ArDefaultResolverContext and the default search path, the first
    // existing path, absolute. A remote root in the default search path is
    // searched in its place in the list (resolveUnderRemoteRoot, #391).
    // Unlike ArDefaultResolver, a directory is no match for a search-path
    // name (#400): a bare asset name never resolves to a folder of the same
    // name in the working directory or a search directory, and the search
    // goes on past it, as OmniUsdResolver's did. A `./` or `../` form names
    // its path explicitly and resolves to a folder, as with ArDefaultResolver.
    PXR_NS::ArResolvedPath resolveRelativeAsDefault(
        const std::shared_ptr<ovstorage::usd_resolver::ResolverStorage>& storage,
        const std::string& path) const
    {
        const bool searchPathName = isSearchPath(path);
        const auto anchored = [&path, searchPathName](const std::string& anchor) {
            const std::string candidate = anchor.empty() ? path : TfStringCatPaths(anchor, path);
            return TfPathExists(candidate) && !(searchPathName && TfIsDir(candidate, /*resolveSymlinks=*/true))
                ? PXR_NS::ArResolvedPath(TfAbsPath(candidate))
                : PXR_NS::ArResolvedPath();
        };
        if (PXR_NS::ArResolvedPath resolved = anchored(ArchGetCwd()))
        {
            return resolved;
        }
        if (path.rfind("./", 0) == 0 || path.rfind("../", 0) == 0)
        {
            return {};
        }
        if (const auto* bound = _GetCurrentContextObject<PXR_NS::ArDefaultResolverContext>())
        {
            for (const auto& directory : bound->GetSearchPath())
            {
                if (PXR_NS::ArResolvedPath resolved = anchored(directory))
                {
                    return resolved;
                }
            }
        }
        // Held for the loop: the range-for would keep only the vector, not the
        // pointer that owns it, and a concurrent setter frees the old list.
        const auto searchPath = ovstorage::usd_resolver::detail::defaultSearchPathSnapshot();
        for (const auto& entry : *searchPath)
        {
            if (!entry.remote)
            {
                if (PXR_NS::ArResolvedPath resolved = anchored(entry.location))
                {
                    return resolved;
                }
                continue;
            }
            if (PXR_NS::ArResolvedPath resolved = resolveUnderRemoteRoot(storage, entry, path))
            {
                return resolved;
            }
        }
        return {};
    }

    // A search-path name under one remote root of the default search path
    // (#391): the name joined to the root as a URL, as a relative path is
    // joined to a routed anchor, and found when the serving storage's route
    // says it exists. The result is what Resolve returns for that routed
    // identifier, so OpenAsset, timestamps and asset info are the route's.
    // Every other answer moves on to the next entry, so no root can fail a
    // later one:
    // - a root no route of the serving storage claims (no storage, not signed
    //   in yet, route removed) is skipped with no bridge call;
    // - NotFound is a miss. A storage that verifies existence answers from
    //   its existence cache, which keeps a miss for its negative TTL (unlike
    //   Resolve's own check, the walk reuses it); otherwise, or with that TTL
    //   at 0, each lookup probes the provider once, as for a local MDL module
    //   a route claims (routeSaysMissing). The probe is an existence-only stat, so a
    //   listing-backed metadata cache in the host's stack can answer it (#422).
    //   Inside a cache scope the scope's existence result for the joined
    //   identifier answers either kind of storage (#415); a failure replayed
    //   from it is still not a hit, and starts no backoff;
    // - any other status is not a hit either: an unproven root is never
    //   returned, unlike an identifier the caller named (D-0010), because a
    //   bare name missing everywhere would then resolve to an offline server
    //   and stall every open. `Unavailable` and `Timeout` also start the
    //   root's backoff (kUnreachableSearchRootBackoff): lookups skip it with
    //   no bridge call until the window ends, the host replaces the list, or
    //   the host reports changed address roots (refreshAddressRoots).
    // A probe itself is as bounded as the route's own request timeouts; the
    // resolver cannot interrupt a bridge call. Concurrent first lookups of one
    // name under a verifying storage share one probe.
    PXR_NS::ArResolvedPath resolveUnderRemoteRoot(
        const std::shared_ptr<ovstorage::usd_resolver::ResolverStorage>& storage,
        const ovstorage::usd_resolver::detail::DefaultSearchPathEntry& root,
        const std::string& path) const
    {
        const std::string joined = ovstorage::usd_resolver::joinIdentifier(root.location, path);
        if (!isRouted(storage, joined))
        {
            return {};
        }
        if (root.remote->skipped(storage, std::chrono::steady_clock::now()))
        {
            storage->emitTrace("search_path.root_skipped", joined,
                ovstorage::usd_resolver::StorageStatus::error(
                    ovstorage::usd_resolver::StorageErrorCode::Unavailable, "remote search root is backing off"),
                "remote search root was unreachable recently; not probed");
            return {};
        }
        bool replayed = false;
        const auto existence =
            ovstorage::usd_resolver::detail::routeExistence(storage.get(), joined, &replayed);
        if (existence.status.ok())
        {
            // A candidate can disappear before the routed engine verifies it.
            const ovstorage::usd_resolver::detail::ScopedRoutedStoragePin pin(storage);
            return ovstorage::usd_resolver::detail::resolveForExistenceCheck(*m_routed, joined);
        }
        // Only a failure this lookup observed starts a backoff. One a cache
        // scope replays is as old as the scope, and the server may have
        // recovered since: restarting the window from it would keep every
        // scope and every name off the root (#415).
        const auto code = existence.status.code;
        if (!replayed &&
            (code == ovstorage::usd_resolver::StorageErrorCode::Unavailable ||
                code == ovstorage::usd_resolver::StorageErrorCode::Timeout))
        {
            root.remote->backOff(storage, std::chrono::steady_clock::now());
            storage->emitTrace("search_path.root_unreachable", joined, existence.status,
                "remote search root is skipped for its backoff window");
        }
        return {};
    }

    // Whether `resolvedPath` is what resolveUnderRemoteRoot found for
    // `assetPath`: a search-path name with ArDefaultResolver downstream whose
    // resolved path is a routed URL. Calls that Ar dispatches by the asset path
    // then go to the route with that URL, as for any routed identifier; the
    // downstream would stat the URL as a file and find nothing.
    bool foundUnderRemoteRoot(
        const std::shared_ptr<ovstorage::usd_resolver::ResolverStorage>& storage,
        const std::string& assetPath,
        const PXR_NS::ArResolvedPath& resolvedPath) const
    {
        if (!m_downstreamIsDefault || !resolvedPath ||
            !isRelativePath(ovstorage::usd_resolver::splitSdfFormatArgs(assetPath).assetPath) || !isSearchPath(assetPath))
        {
            return false;
        }
        const Classification resolved = classifyForStat(storage, resolvedPath.GetPathString(), resolvedPath);
        return resolved.pathClass == PathClass::Routed && !resolved.local.isLocal();
    }

    PXR_NS::ArResolvedPath resolveClassified(
        const std::shared_ptr<ovstorage::usd_resolver::ResolverStorage>& storage,
        const Classification& classified,
        const std::string& assetPath) const
    {
        switch (servedAs(classified))
        {
        case PathClass::Routed:
        {
            const ovstorage::usd_resolver::detail::ScopedRoutedStoragePin pin(storage);
            return m_routed->Resolve(assetPath);
        }
        case PathClass::RoutedNative:
        {
            // The route answers for existence; the result is the absolute
            // native path, as a local path's is (D-0019 item 8), whether the
            // caller wrote a native path or a `file:` URL (servedAs()).
            // Asset info and the timestamp are then asked for under the
            // `file:` URL of that path (resolvedAsFileUrl()), which can spell
            // the object differently from the caller's URL: a `c:` path
            // resolves to `C:` where the route claims both. The routed engine
            // prepares asset info for the object as it will be asked for,
            // so the layer's `GetAssetInfo` finds it (#483).
            PXR_NS::ArResolvedPath resolved(routedNativeResolvedPath(storage, classified.local.nativePath));
            const std::string assetInfoObject =
                ovstorage::usd_resolver::storageProviderIdentifier(resolvedAsFileUrl(resolved).GetPathString());
            const ovstorage::usd_resolver::detail::ScopedAssetInfoObject named(assetInfoObject);
            const ovstorage::usd_resolver::detail::ScopedRoutedStoragePin pin(storage);
            return m_routed->Resolve(classified.local.fileUrl) ? resolved : PXR_NS::ArResolvedPath();
        }
        case PathClass::Local:
            return resolveLocalPath(classified.local.nativePath);
        case PathClass::Refused:
            return {};
        case PathClass::Unrouted:
            if (unservedUrl(assetPath))
            {
                // Keep enabled core identifiers resolvable so composition reaches
                // OpenAsset and reports which storage or route was missing.
                if (storage ? storage->supportsRemoteIdentifier(assetPath)
                            : ovstorage::usd_resolver::isRemoteIdentifier(assetPath))
                {
                    return PXR_NS::ArResolvedPath(ovstorage::usd_resolver::normalizeIdentifier(assetPath));
                }
                return {};
            }
            break;
        }
        // A forwarded result that names a share is refused like the share
        // itself (D-0019 item 9), so a downstream search path cannot reach it.
        // A relative path is resolved here as ArDefaultResolver would, against
        // the locked default search path (#389).
        const bool relative = !assetPath.empty() && TfIsRelativePath(assetPath);
        PXR_NS::ArResolvedPath resolved =
            m_downstreamIsDefault && relative && ovstorage::usd_resolver::detail::hostSetsDefaultSearchPath()
            ? resolveRelativeAsDefault(storage, assetPath)
            : m_downstream->Resolve(assetPath);
        if (refusesResolvedPath(resolved))
        {
            return {};
        }
        // ArDefaultResolver's own search (no host search path) can still find
        // a directory for a search-path name; it is no asset there
        // (resolveRelativeAsDefault). A `./` or `../` form keeps its folder.
        if (relative && resolved && m_downstreamIsDefault && isSearchPath(assetPath) &&
            TfIsDir(resolved.GetPathString(), /*resolveSymlinks=*/true))
        {
            return {};
        }
        return resolved;
    }

    // Who creates an identifier, and how (D-0019 items 3 to 9).
    //   - A relative path takes its anchor's class: joined as the routed engine
    //     joins under a routed anchor; joined in the anchor's form under a
    //     `file:`, UNC or local-drive device (`\\?\C:\x`) local anchor, or a
    //     native one a route claims; joined as a URL under an unrouted
    //     `scheme://` anchor or single-slash core-scheme anchor; and forwarded
    //     with its anchor under any other.
    //     With ArDefaultResolver downstream, a search-path name under a local
    //     anchor looks here first whether or not a route claims the anchor
    //     (#417; a UDIM pattern under a routed one stays joined).
    //   - A local form keeps the caller's form: a `file:` URL its exact
    //     spelling, a native path ArDefaultResolver's normalization (a UNC or
    //     device path none). A refused one is returned unchanged.
    //   - A `scheme://` identifier no route claims stays absolute, never
    //     anchored or normalized: the downstream would anchor it as a relative
    //     path, as ArDefaultResolver turns `dasset://h/a.usd` into
    //     `<anchor directory>/dasset:/h/a.usd`.
    //   - A relative path under an unrouted `scheme://` anchor is joined to it
    //     as a URL and stays absolute; forwarding it lost the anchor, and Sdf
    //     then anchored the bare path to the working directory.
    //   - Everything else is forwarded with its anchor: a bare relative path,
    //     one under any other unrouted anchor, and an ambiguous `name:x.usd`.
    //   - An Sdf variable expression (`` `if(${X}, "./x.usda")` ``) is
    //     returned unchanged under every anchor (#393). Sdf and Pcp evaluate
    //     it before anything resolves, so it is not a path: joined to a
    //     routed or local anchor it became `<dir>/`...``, which Kit then wrote
    //     back as `./`...``, a path that names no file.
    // Ar sends a relative path to its anchor's resolver, and only the outer
    // path of a package asset path or anchor. The form is read with SDF
    // arguments removed, since they would make `sub.usda:SDF_FORMAT_ARGS:...`
    // look like a `sub.usda:` scheme; the caller's whole asset path is still
    // what is joined, forwarded or kept.
    std::string createIdentifier(
        const std::shared_ptr<ovstorage::usd_resolver::ResolverStorage>& storage,
        const std::string& assetPath,
        const PXR_NS::ArResolvedPath& anchorAssetPath,
        bool forNewAsset) const
    {
        const auto forward = [&]() {
            return forNewAsset ? m_downstream->CreateIdentifierForNewAsset(assetPath, anchorAssetPath)
                               : m_downstream->CreateIdentifier(assetPath, anchorAssetPath);
        };
        // ArDefaultResolver anchors a search-path form when the anchored path
        // exists, a directory included; a directory is no asset (#400), so the
        // name stays bare and resolves through the search path, as it does
        // when nothing of that name is next to the layer.
        const auto forwardRelative = [&]() {
            std::string identifier = forward();
            if (forNewAsset || !m_downstreamIsDefault || !isSearchPath(assetPath))
            {
                return identifier;
            }
            if (identifier != assetPath && isLocalDirectory(identifier))
            {
                return TfNormPath(assetPath);
            }
            // ArDefaultResolver anchors a search-path form only when the
            // anchored path exists, which a UDIM tile-set pattern never does.
            // Like resolveLocalPath, a pattern counts as present when a tile
            // does: anchored next to its layer, as OmniUsdResolver and a
            // routed local anchor keep it (D-0019 item 13).
            if (anchorAssetPath && hasUdimTagInName(assetPath))
            {
                const std::string anchored = m_downstream->CreateIdentifierForNewAsset(assetPath, anchorAssetPath);
                const auto local = ovstorage::usd_resolver::detail::classifyLocalForm(anchored);
                if (local.isLocal() && !refuses(local) && localSearchCandidateExists(local.nativePath))
                {
                    return anchored;
                }
            }
            return identifier;
        };
        const auto viaRouted = [&]() {
            const ovstorage::usd_resolver::detail::ScopedRoutedStoragePin pin(storage);
            if (!forNewAsset)
            {
                return m_routed->CreateIdentifier(assetPath, anchorAssetPath);
            }
            return m_routed->CreateIdentifierForNewAsset(assetPath, anchorAssetPath);
        };
        if (ovstorage::usd_resolver::detail::isVariableExpression(assetPath))
        {
            return assetPath;
        }
        const std::string path = ovstorage::usd_resolver::splitSdfFormatArgs(assetPath).assetPath;
        if (isRelativePath(path))
        {
            if (!anchorAssetPath)
            {
                return forwardRelative();
            }
            const Classification anchor = classify(storage, anchorAssetPath.GetPathString());
            const auto& local = anchor.local;
            switch (anchor.pathClass)
            {
            case PathClass::Routed:
                // The routed engine applies the MDL look-here-first itself (#369),
                // once, for every anchor OpenUSD sends it directly too. Under
                // a local `file:` anchor a route claims, every other
                // search-path name looks here first as well (#417); a remote
                // anchor keeps the routed engine's join.
                // A name with a raw `?` or `#` keeps that join too: in a URL
                // reference they start a query or fragment, never name data.
                return local.isLocal() && looksHereUnderRoutedLocalAnchor(assetPath, forNewAsset) &&
                        ovstorage::usd_resolver::splitSdfFormatArgs(assetPath).assetPath.find_first_of("?#") ==
                            std::string::npos
                    ? lookHereUnderRoutedLocalAnchor(
                          storage, anchorAssetPath.GetPathString(), /*fileUrlAnchor=*/true, assetPath)
                    : viaRouted();
            case PathClass::RoutedNative:
                // Joined as the routed engine joins a routed anchor, in the
                // anchor's native form, with look-here-first for MDL names
                // (#369) and every other search-path name (#417).
                return looksHereUnderRoutedLocalAnchor(assetPath, forNewAsset)
                    ? lookHereUnderRoutedLocalAnchor(
                          storage, anchorAssetPath.GetPathString(), /*fileUrlAnchor=*/false, assetPath)
                    : lookThroughRouteFirst(storage, joinNativePath(anchorAssetPath.GetPathString(), assetPath),
                          assetPath, forNewAsset);
            case PathClass::Refused:
                // Joined without a filesystem call: the result is refused
                // again (a rejected URL, or a share) on every later call.
                return local.kind == ovstorage::usd_resolver::detail::LocalFormKind::FileUrl
                    ? joinFileUrl(anchorAssetPath.GetPathString(), assetPath)
                    : joinNativePath(anchorAssetPath.GetPathString(), assetPath);
            case PathClass::Local:
                if (local.kind == ovstorage::usd_resolver::detail::LocalFormKind::FileUrl)
                {
                    return lookHereFirst(joinFileUrl(anchorAssetPath.GetPathString(), assetPath), assetPath,
                        forNewAsset);
                }
                // A UNC or local-drive device anchor: forwarded, the
                // downstream would join it with forward slashes, which is a
                // UNC spelling (`//?/C:/x`).
                if (local.unc || ovstorage::usd_resolver::detail::isLocalDriveDevicePath(local.nativePath))
                {
                    return lookHereFirst(joinNativePath(anchorAssetPath.GetPathString(), assetPath), assetPath,
                        forNewAsset);
                }
                return forwardRelative();
            case PathClass::Unrouted:
            {
                const auto& anchorPath = anchorAssetPath.GetPathString();
                const auto form = ovstorage::usd_resolver::splitSdfFormatArgs(anchorPath).assetPath;
                if (isSchemeAuthorityForm(form) || ovstorage::usd_resolver::isRemoteIdentifier(form))
                {
                    return lookThroughRouteFirst(storage,
                        ovstorage::usd_resolver::joinIdentifier(anchorPath, assetPath), assetPath, forNewAsset);
                }
                break;
            }
            }
            return forwardRelative();
        }
        // Core anchors retain URI joining for leading separators and for a
        // reference carrying only SDF arguments. UNC and device paths written
        // with backslashes keep the primary's native-path handling.
        const bool argsOnly = path.empty() && !assetPath.empty();
        const bool slashReference = !path.empty() && path.front() == '/';
        const bool backslashReference = !path.empty() && path.front() == '\\' &&
            !ovstorage::usd_resolver::detail::classifyLocalForm(path).isLocal();
        if (anchorAssetPath && (argsOnly || slashReference || backslashReference))
        {
            const auto& anchor = anchorAssetPath.GetPathString();
            if (isHierarchicalUri(anchor))
            {
                if (ovstorage::usd_resolver::isRemoteIdentifier(anchor))
                {
                    return isRouted(storage, anchor) ? viaRouted()
                                                     : ovstorage::usd_resolver::joinIdentifier(anchor, assetPath);
                }
                if (argsOnly && classify(storage, anchor).pathClass == PathClass::Routed)
                {
                    return viaRouted();
                }
            }
        }
        const Classification classified = classify(storage, assetPath);
        switch (classified.pathClass)
        {
        case PathClass::Routed:
            return viaRouted();
        case PathClass::RoutedNative:
        case PathClass::Local:
            if (classified.local.kind == ovstorage::usd_resolver::detail::LocalFormKind::FileUrl ||
                classified.local.unc || ovstorage::usd_resolver::detail::isLocalDriveDevicePath(path))
            {
                return assetPath;
            }
            return TfNormPath(assetPath);
        case PathClass::Refused:
            return assetPath;
        case PathClass::Unrouted:
            break;
        }
        return isSchemeAuthorityForm(path) || (m_downstreamIsDefault && ovstorage::usd_resolver::isRemoteIdentifier(path))
            ? assetPath : forward();
    }

    // Whether `identifier` names an existing local directory.
    bool isLocalDirectory(const std::string& identifier) const
    {
        const auto local = ovstorage::usd_resolver::detail::classifyLocalForm(identifier);
        return local.isLocal() && !refuses(local) && TfIsDir(local.nativePath, /*resolveSymlinks=*/true);
    }

    // ArDefaultResolver's two anchoring rules for a path joined to a local
    // anchor in the anchor's form (D-0019 item 6): `CreateIdentifier` keeps
    // a search-path form whose anchored file (not a directory, #400) does not
    // exist unanchored, and
    // `CreateIdentifierForNewAsset` always joins.
    std::string lookHereFirst(std::string joined, const std::string& assetPath, bool forNewAsset) const
    {
        if (forNewAsset || !isSearchPath(assetPath))
        {
            return joined;
        }
        const auto local = ovstorage::usd_resolver::detail::classifyLocalForm(joined);
        // A file, or a UDIM pattern with a tile; never a
        // directory (#400).
        if (!local.isLocal() || refuses(local) || localSearchCandidateExists(local.nativePath))
        {
            return joined;
        }
        return TfNormPath(assetPath);
    }

    // An MDL module named by a search-path form (relative, not `./` or `../`:
    // `OmniPBR.mdl`, `nvidia/core_definitions.mdl`) joined to a routed or
    // unrouted anchor, including a local anchor a route claims (#369). MDL
    // resolves such a name through its search path, so it follows
    // ArDefaultResolver's look-here-first: joined when the module exists next
    // to the layer, otherwise left bare to resolve through the default search
    // path. That is what OmniUsdResolver's host-published list of built-in
    // modules achieved. Every other name (`sub.usda`, `textures/a.png`, a
    // UDIM pattern) is joined here, as before: a remote layer's relative
    // sublayer or texture keeps its remote identifier even while it is
    // missing, and is never left to the working directory. Under a local
    // anchor a route claims, lookHereUnderRoutedLocalAnchor() decides a
    // search-path name other than a UDIM pattern instead (#417).
    // - Routed anchors: the route's answer, only when the storage verifies
    //   existence (`resolveVerifiesExistence`), through its existence cache,
    //   which keeps a missing answer for the negative TTL (Resolve's own
    //   check does not take one). NotFound means missing; any other status
    //   counts as present, so a transient failure never rewrites the
    //   identifier.
    //   Without verification the name is joined and no probe is made.
    // - A local result: the file system.
    // - An unrouted `scheme://` anchor: nothing can say, so the name is bare
    //   when the downstream is ArDefaultResolver, as ArDefaultResolver and
    //   OmniUsdResolver leave it; another downstream may serve the anchor's
    //   scheme and keeps the join.
    // `CreateIdentifierForNewAsset`, and `./`/`../` forms, always join.
    // A host that keeps local forms local (#392) has no local anchor routed,
    // so a module under one gets ArDefaultResolver's look-here-first from the
    // downstream, or lookHereFirst() under a `file:` or UNC anchor, instead.
    std::string lookThroughRouteFirst(
        const std::shared_ptr<ovstorage::usd_resolver::ResolverStorage>& storage,
        std::string joined,
        const std::string& assetPath,
        bool forNewAsset) const
    {
        if (forNewAsset || !ovstorage::usd_resolver::detail::isMdlSearchPathName(assetPath))
        {
            return joined;
        }
        const std::string bare = ovstorage::usd_resolver::detail::bareMdlIdentifier(assetPath);
        const Classification target = classify(storage, joined);
        switch (servedAs(target))
        {
        case PathClass::Routed:
            return ovstorage::usd_resolver::detail::mdlNameMissingThroughRoute(storage.get(), assetPath, joined)
                ? bare
                : joined;
        case PathClass::RoutedNative:
            // A local file: on disk it is present; otherwise the route says,
            // since an alias may serve the path from elsewhere. A folder of
            // that name is no module (#400), and the route is not asked.
            if (localSearchCandidateExists(target.local.nativePath))
            {
                return joined;
            }
            return !TfIsDir(target.local.nativePath, /*resolveSymlinks=*/true) &&
                    !ovstorage::usd_resolver::detail::routeSaysMissing(storage.get(), target.local.fileUrl)
                ? joined
                : bare;
        case PathClass::Local:
            return localSearchCandidateExists(target.local.nativePath) ? joined : bare;
        case PathClass::Refused:
            return joined;
        case PathClass::Unrouted:
            break;
        }
        return m_downstreamIsDefault ? bare : joined;
    }

    // Whether `assetPath` gets look-here-first under a local anchor a route
    // claims (#417): a search-path name (`shared.usda`, `textures/a.png`, not
    // `./` or `../`) for an existing asset, with ArDefaultResolver downstream,
    // other than an MDL module (lookThroughRouteFirst and the routed engine decide
    // those, #369) and a UDIM pattern, with its tag in any path component, as
    // the routed engine reads one (no route can answer for a pattern, and a bare one
    // resolves nowhere; D-0019 item 13). Every other name keeps the
    // join it had: a new asset, a `./` or `../` form, any name with another
    // downstream, and every name under a remote anchor, whose missing sublayer
    // keeps its remote identifier.
    bool looksHereUnderRoutedLocalAnchor(const std::string& assetPath, bool forNewAsset) const
    {
        return !forNewAsset && m_downstreamIsDefault && isSearchPath(assetPath) &&
            !ovstorage::usd_resolver::detail::isMdlSearchPathName(assetPath) &&
            !ovstorage::usd_resolver::detail::findUdimTag(
                ovstorage::usd_resolver::splitSdfFormatArgs(assetPath).assetPath)
                 .has_value();
    }

    // `assetPath`, a name looksHereUnderRoutedLocalAnchor() admits, under
    // `anchor`: a native local path or, with `fileUrlAnchor`, a local `file:`
    // URL that a route claims (#417). It gets the look-here-first an unrouted
    // local anchor gets (forwardRelative, lookHereFirst), so a host that routes
    // local files still composes a bare-name sublayer from its search path.
    // Kit's OVRTX `BuiltInMaterials.usda` sublayers its OpenPBR class layer by
    // bare name; joined, it never reached the search path (kit#6623).
    // - The name next to the layer is joined from its path alone, in the
    //   anchor's form: joinNativePath, or, under a `file:` anchor, joinFileUrl
    //   reading the name as a URL path reference, as the routed engine joined it
    //   before: a valid escape keeps its meaning (`a%20b.usda` names
    //   `a b.usda`), and every other byte that needs it is encoded, a `%` that
    //   starts no valid escape among them (`100%.usda` becomes `100%25.usda`).
    //   The result is classified like any `file:` URL, so a rejected one stays
    //   rejected. Sdf format arguments are reattached as written, never
    //   normalized.
    // - Joined when that name is next to the layer: a file on disk, or, when
    //   nothing is on disk, what the route serves there, since an alias may
    //   serve a local path from elsewhere (`routeSaysMissing`: the storage's
    //   existence cache, missing answers included, when it verifies existence,
    //   otherwise one stat, as for an MDL module, #369). Only NotFound counts
    //   as missing.
    // - Otherwise the bare name, its path normalized as ArDefaultResolver
    //   leaves it and its format arguments as written (bareMdlIdentifier), for
    //   Resolve to search the working directory, a bound
    //   ArDefaultResolverContext and the default search path. A name that
    //   normalizes to a `file:` URL or a core/routed identifier keeps the join;
    //   an unclaimed ambiguous POSIX filename still stays bare.
    //   Under a `file:` anchor the bare name is the file the name next to
    //   the layer meant:
    //   normalized with its escapes in place, then decoded (`a%20b.usda`
    //   searches for `a b.usda`). A name that decodes to anything but a plain
    //   search-path name (`%2Fx`, `%2E%2E%2Fx`, `file%3A/x`, `%23`, `%3F`), or
    //   to one with an escape still in it (`a%2520b.usda`), keeps the join.
    //   A folder of that
    //   name next to the layer is no asset (#400): the name stays bare and no
    //   route is asked.
    std::string lookHereUnderRoutedLocalAnchor(
        const std::shared_ptr<ovstorage::usd_resolver::ResolverStorage>& storage,
        const std::string& anchor,
        bool fileUrlAnchor,
        const std::string& assetPath) const
    {
        const auto split = ovstorage::usd_resolver::splitSdfFormatArgs(assetPath);
        const std::string here = fileUrlAnchor ? joinFileUrl(anchor, split.assetPath, /*relativeIsUrlPath=*/true)
                                               : joinNativePath(anchor, split.assetPath);
        const std::string joined = here + split.suffix;
        const auto target = ovstorage::usd_resolver::detail::classifyLocalForm(here);
        if (!target.isLocal() || refuses(target) || localSearchCandidateExists(target.nativePath))
        {
            return joined;
        }
        if (!TfIsDir(target.nativePath, /*resolveSymlinks=*/true) && isRouted(storage, target.fileUrl) &&
            !ovstorage::usd_resolver::detail::routeSaysMissing(storage.get(), target.fileUrl))
        {
            return joined;
        }
        if (!fileUrlAnchor)
        {
            // Normalizing can expose a `file:` URL or a core/routed
            // identifier: left bare it would name another asset. An unclaimed
            // ambiguous POSIX filename (`look:v2.usda`) still stays bare, as
            // createIdentifier forwards it to the downstream (D-0019 item 3).
            const std::string bare = ovstorage::usd_resolver::detail::bareMdlIdentifier(assetPath);
            const std::string path = ovstorage::usd_resolver::splitSdfFormatArgs(bare).assetPath;
            const bool relativeName = isRelativePath(path) ||
                (ovstorage::usd_resolver::hasUriScheme(path) && !isSchemeAuthorityForm(path) &&
                    !ovstorage::usd_resolver::isRemoteIdentifier(path) &&
                    classify(storage, bare).pathClass == PathClass::Unrouted);
            return relativeName ? bare : joined;
        }
        // Dot segments are removed while the escapes are still in place, as
        // the probe's join removes them (`a%2Fb/../x.usda` is `x.usda`), and
        // only then decoded. The result must be a plain search-path name that
        // decoding did not change the shape of: no NUL, no `?` or `#` (a
        // remote search root would read them as a query or fragment), no
        // scheme, no leading `/` or `../`, already normalized, and no escape
        // left to decode (`a%2520b.usda` is the file `a%20b.usda`, which a
        // remote search root would read as `a b.usda`).
        const std::string bare = decodeUrlPathReference(TfNormPath(split.assetPath));
        const bool plainName = bare.find_first_of(std::string_view("\0?#", 3)) == std::string::npos &&
            isRelativePath(bare) && isSearchPath(bare) && TfNormPath(bare) == bare &&
            decodeUrlPathReference(bare) == bare;
        return plainName ? bare + split.suffix : joined;
    }

    // An unrouted core identifier (including s3:name and s3:/name) or a
    // non-file `scheme://` URL, when the downstream is ArDefaultResolver,
    // which would take it as a relative file path under the
    // working directory. The primary handles these paths itself, including
    // the no-storage diagnostic for core identifiers on open.
    // Only the exact ArDefaultResolver type is covered. A type derived from it
    // is a downstream of the host's choice, like any other, and receives every
    // unrouted URL, since it may serve the scheme (D-0019 item 4).
    bool unservedUrl(const std::string& path) const
    {
        const std::string form = ovstorage::usd_resolver::splitSdfFormatArgs(path).assetPath;
        return m_downstreamIsDefault && (ovstorage::usd_resolver::isRemoteIdentifier(form) ||
            (isSchemeAuthorityForm(form) && ovstorage::usd_resolver::detail::classifyLocalForm(form).kind !=
                ovstorage::usd_resolver::detail::LocalFormKind::FileUrl));
    }

    // The serving storage (D-0018), as the routed engine chooses it: a bound
    // ovstorage context decides, including null; otherwise the process default
    // serves every read and write.
    std::shared_ptr<ovstorage::usd_resolver::ResolverStorage> readStorage(
        ovstorage::usd_resolver::detail::NoStorageCause* cause = nullptr) const
    {
        using namespace ovstorage::usd_resolver;
        return detail::storageForRead(_GetCurrentContextObject<OpenUsdResolverContext>(), cause);
    }

    // Write classification and delegated routed-engine execution must use one
    // storage, even when the default is replaced during the call
    // (`ScopedRoutedStoragePin`).
    std::shared_ptr<ovstorage::usd_resolver::ResolverStorage> writeStorage() const
    {
        if (const auto* context = _GetCurrentContextObject<ovstorage::usd_resolver::OpenUsdResolverContext>())
        {
            return context->storage();
        }
        return ovstorage::usd_resolver::getDefaultResolverStorage();
    }

    std::unique_ptr<PXR_NS::ArResolver> m_routed;
    std::unique_ptr<PXR_NS::ArResolver> m_downstream;
    bool m_downstreamImplementsScopedCaches;
    // ArDefaultResolver serves no `scheme://` URL (see unservedUrl()).
    bool m_downstreamIsDefault;
    // Read once, like the downstream: false on every platform but Windows.
    bool m_networkSharesAllowed;
    // Read once, like the downstream: no route is asked about a local form.
    bool m_localFormsStayLocal;
    ScopedResolveCache m_resolveCache;
};

AR_DEFINE_RESOLVER(OvStorageUsdPrimaryResolver, ArResolver);

namespace ovstorage::usd_resolver
{

StorageStatus setPrimaryDownstreamResolver(const TfType& type)
{
    if (type.IsUnknown())
    {
        return StorageStatus::error(StorageErrorCode::InvalidArgument,
            "the downstream resolver type is unknown to TfType; the plugin that declares it must be "
            "registered first");
    }
    const std::string& typeName = type.GetTypeName();
    if (!type.IsA<ArResolver>())
    {
        return StorageStatus::error(StorageErrorCode::InvalidArgument,
            "the downstream resolver type '" + typeName + "' does not derive from ArResolver");
    }
    if (type.IsA<OvStorageUsdPrimaryResolver>())
    {
        return StorageStatus::error(StorageErrorCode::InvalidArgument,
            "'" + typeName + "' is the chained primary resolver type itself; creating it as its own downstream "
            "would recurse");
    }
    // ArCreateResolver creates every type but the default one from its
    // plugin, and falls back to ArDefaultResolver with a coding error when
    // none declares it. Refuse that here instead.
    if (type != defaultDownstreamType() && !PlugRegistry::GetInstance().GetPluginForType(type))
    {
        return StorageStatus::error(StorageErrorCode::InvalidArgument,
            "no registered plugin declares the downstream resolver type '" + typeName
                + "', so ArCreateResolver cannot create it");
    }

    auto& selection = downstreamSelection();
    std::lock_guard<std::mutex> lock(selection.mutex);
    if (selection.fixed)
    {
        const TfType current = selection.type.IsUnknown() ? defaultDownstreamType() : selection.type;
        return StorageStatus::error(StorageErrorCode::Unavailable,
            "late downstream choice: OpenUSD has already constructed the chained primary resolver (its first "
            "ArGetResolver(), which the first resolve, context binding, stage open or verifyResolverDispatch() "
            "makes), so its downstream stays '" + current.GetTypeName() + "' for the life of the process; call "
            "setPrimaryDownstreamResolver before that");
    }
    selection.type = type;
    return StorageStatus::success();
}

StorageStatus setPrimaryDownstreamResolver(const std::string& typeName)
{
    if (typeName.empty())
    {
        return StorageStatus::error(StorageErrorCode::InvalidArgument,
            "setPrimaryDownstreamResolver needs the registered name of an ArResolver type");
    }
    const TfType type = TfType::FindByName(typeName);
    if (type.IsUnknown())
    {
        return StorageStatus::error(StorageErrorCode::InvalidArgument,
            "no registered type is named '" + typeName
                + "'; the plugin that declares the downstream resolver type must be registered first");
    }
    return setPrimaryDownstreamResolver(type);
}

StorageStatus setPrimaryNetworkShareAccess(NetworkShareAccess access)
{
    auto& selection = networkShareSelection();
    std::lock_guard<std::mutex> lock(selection.mutex);
    if (selection.fixed)
    {
        return StorageStatus::error(StorageErrorCode::Unavailable,
            std::string("late network-share setting: OpenUSD has already constructed the chained primary resolver "
                        "(its first ArGetResolver(), which the first resolve, context binding, stage open or "
                        "verifyResolverDispatch() makes), so network shares stay ")
                + (selection.access == NetworkShareAccess::Allow ? "allowed" : "denied")
                + " for the life of the process; call setPrimaryNetworkShareAccess before that");
    }
    selection.access = access;
    return StorageStatus::success();
}

StorageStatus setPrimaryLocalFormRouting(LocalFormRouting routing)
{
    auto& selection = localFormRoutingSelection();
    std::lock_guard<std::mutex> lock(selection.mutex);
    if (selection.fixed)
    {
        return StorageStatus::error(StorageErrorCode::Unavailable,
            std::string("late local-form routing choice: OpenUSD has already constructed the chained primary "
                        "resolver (its first ArGetResolver(), which the first resolve, context binding, stage open "
                        "or verifyResolverDispatch() makes), so local forms a route claims stay ")
                + (selection.routing == LocalFormRouting::KeepLocal ? "local" : "routed")
                + " for the life of the process; call setPrimaryLocalFormRouting before that");
    }
    selection.routing = routing;
    return StorageStatus::success();
}

} // namespace ovstorage::usd_resolver
