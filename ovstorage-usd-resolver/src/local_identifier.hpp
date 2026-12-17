// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Local identifier forms for the chained primary resolver (D-0019 items 8, 9
// and 13): which spellings name a local file, the native path that file is
// read and written at, and the `file:` URL a route is asked about. The
// `file:` parser and its rejection table come from PR #271's
// `localPathFromFileUri`, minus its network-share rejection: a UNC form is a
// local form here, and the caller decides whether network shares may be
// opened.
//
// Header-only + `inline` so the OpenUSD plugin and the no-SDK unit tests share
// one implementation, as `file_root.hpp` does. The platform is a parameter, so
// the unit tests exercise the Windows rules on every host.

#pragma once

#include "file_root.hpp"
#include "ovstorage_usd_resolver/identifier.hpp"

#include <algorithm>
#include <cstddef>
#include <filesystem>
#include <initializer_list>
#include <optional>
#include <string>
#include <string_view>

namespace ovstorage::usd_resolver::detail
{

// Which platform's rules apply to drive letters in `file:` URLs and to
// backslashes in native paths.
enum class LocalPlatform
{
    Posix,
    Windows,
};

#if defined(_WIN32)
inline constexpr LocalPlatform kHostLocalPlatform = LocalPlatform::Windows;
#else
inline constexpr LocalPlatform kHostLocalPlatform = LocalPlatform::Posix;
#endif

enum class LocalFormKind
{
    // Not a local form: a relative path, a drive-relative `C:x`, or a URI of
    // any scheme but `file`.
    NotLocal,
    // A native path: `/x`, `C:/x`, `C:\x`, a UNC path, or a local-drive
    // device path (`\\?\C:\x`).
    Native,
    // A `file:` URL.
    FileUrl,
};

struct LocalForm
{
    LocalFormKind kind = LocalFormKind::NotLocal;
    // Names a network share (D-0019 item 9). Still a local form.
    bool unc = false;
    // Names no local path: a `file:` URL in #271's rejection table, or any
    // local form with a NUL byte. Every entry point refuses it.
    bool rejected = false;
    // The path local I/O uses for the outer asset, `file:` URLs decoded. SDF
    // format arguments and a package's inner path are not part of it. Empty
    // when rejected.
    std::string nativePath;
    // The `file:` URL a route is asked about for the outer asset: for a local
    // path, its canonical URL (a native path converted with an exact
    // percent-encoding round trip, or a `file:` URL rebuilt from its decoded
    // path, #370); for a share (UNC) `file:` URL, its own spelling. Empty
    // when rejected.
    std::string fileUrl;

    bool isLocal() const { return kind != LocalFormKind::NotLocal; }
};

namespace local_identifier_detail
{

inline bool isSeparator(char c)
{
    return c == '/' || c == '\\';
}

inline bool isAsciiLetter(char c)
{
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

inline int hexValue(char c)
{
    if (c >= '0' && c <= '9')
    {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f')
    {
        return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F')
    {
        return c - 'A' + 10;
    }
    return -1;
}

inline bool equalsIgnoringAsciiCase(std::string_view left, std::string_view right)
{
    if (left.size() != right.size())
    {
        return false;
    }
    for (std::size_t index = 0; index < left.size(); ++index)
    {
        char a = left[index];
        char b = right[index];
        a = (a >= 'A' && a <= 'Z') ? static_cast<char>(a - 'A' + 'a') : a;
        b = (b >= 'A' && b <= 'Z') ? static_cast<char>(b - 'A' + 'a') : b;
        if (a != b)
        {
            return false;
        }
    }
    return true;
}

// Percent-decoding of a URL path. An escape that is incomplete, not hex or
// `%00` makes the whole path invalid.
inline std::optional<std::string> percentDecode(std::string_view path)
{
    std::string decoded;
    decoded.reserve(path.size());
    for (std::size_t index = 0; index < path.size(); ++index)
    {
        if (path[index] != '%')
        {
            decoded.push_back(path[index]);
            continue;
        }
        if (index + 2 >= path.size())
        {
            return std::nullopt;
        }
        const int high = hexValue(path[index + 1]);
        const int low = hexValue(path[index + 2]);
        if (high < 0 || low < 0 || (high == 0 && low == 0))
        {
            return std::nullopt;
        }
        decoded.push_back(static_cast<char>(high * 16 + low));
        index += 2;
    }
    return decoded;
}

} // namespace local_identifier_detail

// A drive designator alone: one ASCII letter, either case, then `:`.
inline bool isDriveDesignator(std::string_view segment)
{
    return segment.size() == 2 && local_identifier_detail::isAsciiLetter(segment[0]) && segment[1] == ':';
}

namespace local_identifier_detail
{

// A drive followed by a separator: `C:/` or `C:\`. A bare `C:` and `C:x`
// name the current directory on that drive, so they are relative.
inline bool startsWithDrivePath(std::string_view path)
{
    return path.size() >= 3 && isDriveDesignator(path.substr(0, 2)) && isSeparator(path[2]);
}

} // namespace local_identifier_detail

// The one device path that is not UNC (D-0019 item 9): the literal prefix
// `\\?\` with backslashes only, then a drive, `:` and `\`, with no `/` anywhere
// and no `.` or `..` segment. Win32 passes that form to the filesystem without
// normalizing it, so it cannot leave its drive.
inline bool isLocalDriveDevicePath(std::string_view path)
{
    using namespace local_identifier_detail;
    if (path.substr(0, 4) != R"(\\?\)" || path.size() < 7 || !isDriveDesignator(path.substr(4, 2)) ||
        path[6] != '\\' || path.find('/') != std::string_view::npos)
    {
        return false;
    }
    std::size_t start = 4;
    while (start <= path.size())
    {
        const std::size_t end = std::min(path.find('\\', start), path.size());
        const std::string_view segment = path.substr(start, end - start);
        if (segment == "." || segment == "..")
        {
            return false;
        }
        start = end + 1;
    }
    return true;
}

// An NT object-manager spelling: one leading separator, then `??` or
// `GLOBAL??` (any case, any separator mix), or a backslash then `Device`.
// Win32 passes `\??\` through to the object manager unchanged, so
// `\??\UNC\server\share\x` reaches a share although it starts with a single
// separator.
inline bool isNtNamespacePath(std::string_view path)
{
    using namespace local_identifier_detail;
    if (path.empty() || !isSeparator(path[0]) || (path.size() >= 2 && isSeparator(path[1])))
    {
        return false;
    }
    const std::size_t end = std::min(path.find_first_of("/\\", 1), path.size());
    const std::string_view first = path.substr(1, end - 1);
    return equalsIgnoringAsciiCase(first, "??") || equalsIgnoringAsciiCase(first, "GLOBAL??") ||
        (path[0] == '\\' && equalsIgnoringAsciiCase(first, "Device"));
}

// A UNC form (D-0019 item 9): a path whose first two characters are
// separators, `/` or `\` in any mix, device paths included, except a
// local-drive device path; and an NT object-manager spelling, which can name
// a share too. The same on every platform.
inline bool isUncPath(std::string_view path)
{
    using namespace local_identifier_detail;
    return (path.size() >= 2 && isSeparator(path[0]) && isSeparator(path[1]) && !isLocalDriveDevicePath(path)) ||
        isNtNamespacePath(path);
}

// A Windows path with its leading drive letter in upper case (`c:\x` becomes
// `C:\x`) (#394): the spelling an unrouted local path always resolves to, and
// a routed native path resolves to when a route also claims the upper-cased
// `file:` URL. Drive letters are case-insensitive, so `c:\x` and `C:\x` name
// one file, and one resolved string per file keeps Sdf's registry to one
// layer for it, not one per spelling. Upper case is how Windows
// spells the working directory's drive, and how the Client Library's URL
// normalization spells a drive, which Kit's stage open applies to the root
// layer. Only the drive letter changes; the rest of the path keeps its case,
// since a directory's case-sensitivity is per directory. Any other path, and
// every path on POSIX, where `c:` is a filename, is returned unchanged.
inline std::string withUpperCaseDrive(std::string path, LocalPlatform platform)
{
    if (platform == LocalPlatform::Windows && path.size() >= 2 &&
        isDriveDesignator(std::string_view(path).substr(0, 2)) && path[0] >= 'a' && path[0] <= 'z')
    {
        path[0] = static_cast<char>(path[0] - 'a' + 'A');
    }
    return path;
}

// The drive of the process's working directory (`C:`), which a Windows path
// with no drive (`/x`) is on; empty elsewhere, or when the working directory
// is not on a drive.
inline std::string hostCurrentDrive()
{
#if defined(_WIN32)
    std::error_code error;
    const std::filesystem::path root = std::filesystem::current_path(error).root_name();
    const auto text = root.u8string();
    const std::string drive = error ? std::string() : std::string(text.begin(), text.end());
    return isDriveDesignator(drive) ? drive : std::string();
#else
    return {};
#endif
}

// The working directory, which a POSIX path that does not start with `/` is
// under; empty on Windows, or when it cannot be read.
inline std::string hostWorkingDirectory()
{
#if defined(_WIN32)
    return {};
#else
    std::error_code error;
    const std::filesystem::path directory = std::filesystem::current_path(error);
    return error ? std::string() : directory.string();
#endif
}

// The `file:` URL a native local path is asked as. The path keeps every byte:
// percent-decoding the URL's path gives it back exactly. On Windows a
// backslash is a separator and becomes `/`; elsewhere it is a filename byte
// and is encoded. A UNC form's server becomes the URL's authority, with its
// backslashes read as separators on every platform, as its classification is;
// an NT object-manager spelling keeps its whole path. On Windows a path with
// no drive (`/x`) is on `currentDrive`, the working directory's (`C:`), so it
// is asked as `file:///C:/x`, the URL a route over that drive matches, and
// the URL decodes to the drive-qualified path.
inline std::string fileUrlFromNativePath(
    std::string_view native,
    LocalPlatform platform,
    std::string_view currentDrive = {})
{
    if (isNtNamespacePath(native))
    {
        std::string path(native);
        for (char& c : path)
        {
            c = c == '\\' ? '/' : c;
        }
        return "file://" + percentEncodePath(path);
    }
    if (isUncPath(native))
    {
        std::string rest(native.substr(2));
        for (char& c : rest)
        {
            c = c == '\\' ? '/' : c;
        }
        return "file://" + percentEncodePath(rest);
    }
    std::string path(isLocalDriveDevicePath(native) ? native.substr(4) : native);
    if (platform == LocalPlatform::Windows || isLocalDriveDevicePath(native))
    {
        for (char& c : path)
        {
            c = c == '\\' ? '/' : c;
        }
    }
    if (platform == LocalPlatform::Windows && !path.empty() && path.front() == '/' && !currentDrive.empty())
    {
        path.insert(0, currentDrive);
    }
    if (!path.empty() && path.front() != '/')
    {
        // A drive path: `C:/x` becomes `/C:/x`, the three-slash form.
        path.insert(path.begin(), '/');
    }
    return "file://" + percentEncodePath(path);
}

// The local path a `file:` URL names, by #271's rules minus the network-share
// rejection. Returns nullopt for a URL in the rejection table: a query or
// fragment; an invalid escape or a NUL byte, raw or `%00`; an escape that
// decodes to package brackets or SDF-argument syntax; an empty or relative
// path; and on Windows, a path with no drive (`file:///tmp/a.usd`) and a bare
// or drive-relative designator (`file:C:`, `file:/C:a.usd`). `file:/x`,
// `file:///x` and `file://localhost/x` name `/x`, and on Windows `file:/C:/x`,
// `file:///C:/x` and `file:C:/x` name `C:/x`. A network share is a path
// starting with `//`: another authority (`file://server/share/x` names
// `//server/share/x`), or a path that starts with two separators, raw or
// encoded (`file:////server/x`, `file:/%5C%5Cserver/x`). `url` is the outer
// asset alone, with no SDF arguments or package path.
inline std::optional<std::string> localPathFromFileUrl(std::string_view url, LocalPlatform platform)
{
    using namespace local_identifier_detail;
    if (uriScheme(url) != "file" || url.find('\0') != std::string_view::npos)
    {
        return std::nullopt;
    }
    const std::string_view rest = url.substr(url.find(':') + 1);
    if (rest.find_first_of("?#") != std::string_view::npos)
    {
        return std::nullopt;
    }

    std::string_view path = rest;
    std::string_view authority;
    if (rest.substr(0, 2) == "//")
    {
        const std::size_t pathStart = rest.find('/', 2);
        authority = rest.substr(2, pathStart == std::string_view::npos ? std::string_view::npos : pathStart - 2);
        path = pathStart == std::string_view::npos ? std::string_view() : rest.substr(pathStart);
        if (equalsIgnoringAsciiCase(authority, "localhost"))
        {
            authority = {};
        }
    }

    const auto decodedAuthority = percentDecode(authority);
    auto decoded = percentDecode(path);
    if (!decoded || !decodedAuthority)
    {
        return std::nullopt;
    }
    // Package and SDF-argument syntax was split off before decoding. Decoding
    // must not create it again (`a%5Binner.usd%5D`,
    // `a.usd%3ASDF_FORMAT_ARGS%3Ax=1`), or an encoded file name would name a
    // different asset.
    for (const std::string* text : std::initializer_list<const std::string*>{ &*decoded, &*decodedAuthority })
    {
        if (text->find_first_of("[]") != std::string::npos ||
            text->find(":SDF_FORMAT_ARGS:") != std::string::npos)
        {
            return std::nullopt;
        }
    }
    if (!decodedAuthority->empty())
    {
        return "//" + *decodedAuthority + *decoded;
    }
    if (decoded->empty())
    {
        return std::nullopt;
    }
    if (isUncPath(*decoded))
    {
        return *decoded;
    }
    if (platform == LocalPlatform::Windows)
    {
        // An absolute Windows path starts with a drive. `/tmp/a.usd` names a
        // directory on the process's current drive, and `/C:`, `/C:a`, `C:`
        // and `C:a` are drive-relative: all are relative.
        const std::string_view drivePath =
            decoded->front() == '/' ? std::string_view(*decoded).substr(1) : std::string_view(*decoded);
        if (!startsWithDrivePath(drivePath))
        {
            return std::nullopt;
        }
        return std::string(drivePath);
    }
    if (decoded->front() != '/')
    {
        return std::nullopt;
    }
    return *decoded;
}

// Classify `identifier` (SDF format arguments and a package's inner path are
// ignored: the outer asset decides). The local forms are `/x`, `C:/x`,
// `C:\x`, UNC forms, the local-drive device path and `file:` URLs, valid or
// rejected. A single leading backslash (`\x`) is not one: it is a relative
// filename on POSIX.
//
// Ownership is decided from the identifier's leading characters before
// anything else is checked, so a malformed identifier of a local form stays
// owned, and refused, rather than going downstream: a UNC spelling must never
// reach a resolver that would open it.
//   - A `file:` URL with a malformed package path is rejected, as in #271.
//   - A native path whose package syntax is malformed (`/x/bad[.usda`) is not
//     a package to Ar, so the whole path is the file, as ArDefaultResolver
//     reads it.
//   - A NUL byte anywhere, a package's inner path included, rejects every
//     local form: a filesystem API would truncate the path at it and open a
//     different file.
inline LocalForm classifyLocalForm(
    std::string_view identifier,
    LocalPlatform platform = kHostLocalPlatform,
    std::string_view currentDrive = {},
    std::string_view workingDirectory = {})
{
    using namespace local_identifier_detail;
    const std::string path = splitSdfFormatArgs(identifier).assetPath;
    const auto package = parsePackageIdentifier(path);
    const bool hasNul = identifier.find('\0') != std::string_view::npos;

    LocalForm form;
    if (uriScheme(path) == "file")
    {
        form.kind = LocalFormKind::FileUrl;
        const std::string outer = package.isPackage ? package.outerAsset : path;
        const auto native = hasNul || (package.isPackage && !package.valid)
            ? std::nullopt
            : localPathFromFileUrl(outer, platform);
        if (!native)
        {
            form.rejected = true;
            return form;
        }
        form.nativePath = *native;
        form.unc = isUncPath(form.nativePath);
        // A local path's canonical URL, not the caller's spelling: every
        // spelling of one file (`file:/x`, `file:///x`, `file://localhost/x`,
        // percent-encoded or not) asks routes, and keys the existence cache,
        // under the URL a native spelling of the file asks (#370). A share
        // URL keeps its own spelling: several spellings decode to native
        // forms that do not round-trip (`file:/%2F%2Fs/x` is `///s/x`).
        form.fileUrl = form.unc ? outer : fileUrlFromNativePath(form.nativePath, platform);
        return form;
    }
    const bool native = (!path.empty() && path.front() == '/') || isUncPath(path) ||
        isLocalDriveDevicePath(path) || startsWithDrivePath(path);
    if (!native)
    {
        return form;
    }
    form.kind = LocalFormKind::Native;
    const std::string outer = package.isPackage && package.valid ? package.outerAsset : path;
    form.unc = isUncPath(outer);
    if (hasNul)
    {
        form.rejected = true;
        return form;
    }
    form.nativePath = outer;
    // On POSIX a drive or device spelling (`C:/x`, `\\?\C:\x`) is not an
    // absolute path: local I/O reads it under the working directory, as
    // ArDefaultResolver does, so the route is asked about that same file, not
    // about a `C:` drive POSIX does not have. The host's working directory
    // when the caller names none.
    if (platform == LocalPlatform::Posix && !form.unc && outer.front() != '/')
    {
        std::string base = workingDirectory.empty() && platform == kHostLocalPlatform ? hostWorkingDirectory()
                                                                                      : std::string(workingDirectory);
        if (!base.empty())
        {
            if (base.back() != '/')
            {
                base += '/';
            }
            form.fileUrl = fileUrlFromNativePath(base + outer, platform);
            return form;
        }
    }
    // A Windows path with no drive is on the working directory's: the host's
    // when the caller names none.
    const bool driveless = platform == LocalPlatform::Windows && outer.front() == '/' && !form.unc;
    const std::string hostDrive =
        driveless && currentDrive.empty() && platform == kHostLocalPlatform ? hostCurrentDrive() : std::string();
    form.fileUrl = fileUrlFromNativePath(outer, platform, hostDrive.empty() ? currentDrive : hostDrive);
    return form;
}

// A UDIM tile-set tag in a local file name (D-0019 item 13): Mari `<UDIM>`,
// ZBrush `<UVTILE0>` or Mudbox `<UVTILE1>`, each delimiter raw or
// percent-encoded in either case, as D-0010's tags are. `begin` and `end`
// bound the tag with its delimiters.
struct UdimTag
{
    enum class Kind
    {
        Udim,
        UvTile0,
        UvTile1,
    };
    Kind kind = Kind::Udim;
    std::size_t begin = 0;
    std::size_t end = 0;
};

namespace local_identifier_detail
{

// The length of a tag delimiter at `position`: 1 for the raw `open`/`close`
// character, 3 for its `%3C`/`%3E` escape (hex digits in either case), 0 for
// none.
inline std::size_t delimiterLength(std::string_view text, std::size_t position, char raw, char escapeDigit)
{
    if (position < text.size() && text[position] == raw)
    {
        return 1;
    }
    const char lower = static_cast<char>(escapeDigit - 'A' + 'a');
    if (position + 3 <= text.size() && text[position] == '%' && text[position + 1] == '3' &&
        (text[position + 2] == escapeDigit || text[position + 2] == lower))
    {
        return 3;
    }
    return 0;
}

inline bool isDigits(std::string_view text)
{
    return !text.empty() &&
        std::all_of(text.begin(), text.end(), [](char c) { return c >= '0' && c <= '9'; });
}

// `text` without leading zeros, as a number from `low` to `high`.
inline bool isNumberInRange(std::string_view text, int low, int high)
{
    if (!isDigits(text) || text.size() > 4 || (text.size() > 1 && text.front() == '0'))
    {
        return false;
    }
    int value = 0;
    for (const char c : text)
    {
        value = value * 10 + (c - '0');
    }
    return value >= low && value <= high;
}

} // namespace local_identifier_detail

// The first tag in `fileName`, the last component of a path.
inline std::optional<UdimTag> findUdimTag(std::string_view fileName)
{
    using namespace local_identifier_detail;
    std::optional<UdimTag> first;
    for (const auto& [name, kind] : { std::pair<std::string_view, UdimTag::Kind>{ "UDIM", UdimTag::Kind::Udim },
                                      std::pair<std::string_view, UdimTag::Kind>{ "UVTILE0", UdimTag::Kind::UvTile0 },
                                      std::pair<std::string_view, UdimTag::Kind>{ "UVTILE1", UdimTag::Kind::UvTile1 } })
    {
        for (std::size_t position = fileName.find(name); position != std::string_view::npos;
             position = fileName.find(name, position + 1))
        {
            std::size_t open = 0;
            if (position >= 1 && fileName[position - 1] == '<')
            {
                open = 1;
            }
            else if (position >= 3 && delimiterLength(fileName, position - 3, '<', 'C') == 3)
            {
                open = 3;
            }
            const std::size_t close = delimiterLength(fileName, position + name.size(), '>', 'E');
            if (open == 0 || close == 0)
            {
                continue;
            }
            const UdimTag tag{ kind, position - open, position + name.size() + close };
            if (!first || tag.begin < first->begin)
            {
                first = tag;
            }
            break;
        }
    }
    return first;
}

// Whether `tile` names a tile as `kind` spells it: for `<UDIM>`, any
// four-digit number from `1001` to `9999` (Mari's `1001 + u + 10 * v`, with
// rows past `v = 9`: Kit's test textures start at 2002, and OmniUsdResolver
// counted them); zero-based `u0_v0` to `u9_v9`; one-based `u1_v1` to
// `u10_v10`.
inline bool isUdimTileName(std::string_view tile, UdimTag::Kind kind)
{
    using namespace local_identifier_detail;
    if (kind == UdimTag::Kind::Udim)
    {
        return tile.size() == 4 && isNumberInRange(tile, 1001, 9999);
    }
    const std::size_t underscore = tile.find("_v");
    if (tile.substr(0, 1) != "u" || underscore == std::string_view::npos)
    {
        return false;
    }
    const int low = kind == UdimTag::Kind::UvTile0 ? 0 : 1;
    return isNumberInRange(tile.substr(1, underscore - 1), low, low + 9) &&
        isNumberInRange(tile.substr(underscore + 2), low, low + 9);
}

// Whether `candidate` is a tile of the pattern `fileName` whose tag is `tag`:
// the pattern's text around the tag, with a tile name in the tag's place.
// `ignoreCase` compares the surrounding text ASCII-case-insensitively, as
// Windows names files.
inline bool isUdimTileOf(std::string_view candidate, std::string_view fileName, const UdimTag& tag, bool ignoreCase)
{
    using namespace local_identifier_detail;
    const std::string_view prefix = fileName.substr(0, tag.begin);
    const std::string_view suffix = fileName.substr(tag.end);
    if (candidate.size() <= prefix.size() + suffix.size())
    {
        return false;
    }
    const auto same = [ignoreCase](std::string_view left, std::string_view right) {
        return ignoreCase ? equalsIgnoringAsciiCase(left, right) : left == right;
    };
    return same(candidate.substr(0, prefix.size()), prefix) &&
        same(candidate.substr(candidate.size() - suffix.size()), suffix) &&
        isUdimTileName(candidate.substr(prefix.size(), candidate.size() - prefix.size() - suffix.size()), tag.kind);
}

} // namespace ovstorage::usd_resolver::detail
