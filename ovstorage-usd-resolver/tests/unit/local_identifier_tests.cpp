// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Unit coverage for the chained primary type's local identifier forms in
// `src/local_identifier.hpp` (D-0019 items 8, 9 and 13): which spellings are
// local, the native path and `file:` URL of each, the UNC grammar, PR #271's
// `file:` rejection table minus its network-share rule, and UDIM tile names.
// The platform is a parameter, so the Windows rules run on every host.
//
// Each rejection #271's table makes has its own named test, and a failure
// names the test it came from.

#include "local_identifier.hpp"

#include <cstdlib>
#include <functional>
#include <iostream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace
{

using namespace ovstorage::usd_resolver::detail;

int g_failures = 0;
std::string g_test;

void require(bool condition, const std::string& message)
{
    if (!condition)
    {
        ++g_failures;
        std::cerr << "FAIL [" << g_test << "]: " << message << '\n';
    }
}

void requireEq(const std::string& actual, const std::string& expected, const std::string& message)
{
    if (actual != expected)
    {
        ++g_failures;
        std::cerr << "FAIL [" << g_test << "]: " << message << "\n  expected: " << expected
                  << "\n  actual:   " << actual << '\n';
    }
}

std::string describe(std::string_view text)
{
    std::string printable;
    for (const char c : text)
    {
        printable += c == '\0' ? std::string("\\0") : std::string(1, c);
    }
    return printable;
}

// The native path of a valid local form, or `<not local>` / `<rejected>`.
std::string nativeOf(std::string_view identifier, LocalPlatform platform)
{
    const LocalForm form = classifyLocalForm(identifier, platform);
    if (!form.isLocal())
    {
        return "<not local>";
    }
    return form.rejected ? "<rejected>" : form.nativePath;
}

// `identifier` is a `file:` URL that #271's table rejects on `platform`: still
// a local form, so it is owned and refused, never forwarded.
void requireRejected(std::string_view identifier, LocalPlatform platform)
{
    const LocalForm form = classifyLocalForm(identifier, platform);
    require(form.kind == LocalFormKind::FileUrl && form.rejected && form.nativePath.empty() && form.fileUrl.empty(),
        "rejected, still a local file: form: " + describe(identifier));
}

void requireRejectedEverywhere(std::string_view identifier)
{
    requireRejected(identifier, LocalPlatform::Posix);
    requireRejected(identifier, LocalPlatform::Windows);
}

// D-0019 item 8's owned forms, on POSIX.
void testOwnedFormsPosix()
{
    const auto p = LocalPlatform::Posix;
    requireEq(nativeOf("/tmp/a.usd", p), "/tmp/a.usd", "/x is native");
    requireEq(nativeOf("C:/tmp/a.usd", p), "C:/tmp/a.usd", "C:/x is a local form on every platform");
    requireEq(nativeOf("c:\\tmp\\a.usd", p), "c:\\tmp\\a.usd", "c:\\x is a local form on every platform");
    requireEq(nativeOf("file:/tmp/a.usd", p), "/tmp/a.usd", "file:/x");
    requireEq(nativeOf("file:///tmp/a.usd", p), "/tmp/a.usd", "file:///x");
    requireEq(nativeOf("FILE:///tmp/a.usd", p), "/tmp/a.usd", "the scheme is case-insensitive");
    requireEq(nativeOf("file://localhost/tmp/a.usd", p), "/tmp/a.usd", "file://localhost/x");
    requireEq(nativeOf("file://LocalHost/tmp/a.usd", p), "/tmp/a.usd", "localhost is case-insensitive");
    requireEq(nativeOf("file:/C:/a.usd", p), "/C:/a.usd", "a drive in a file: URL is an ordinary segment on POSIX");
    requireEq(nativeOf("file:///tmp/my%20dir/a%25b%C3%A9.usd", p), "/tmp/my dir/a%b\xC3\xA9.usd",
        "percent-escapes are decoded for the native path");

    const LocalForm url = classifyLocalForm("file:///tmp/my%20dir/a.usd", p);
    require(url.kind == LocalFormKind::FileUrl && !url.unc && !url.rejected, "a file: URL is a FileUrl form");
    requireEq(url.fileUrl, "file:///tmp/my%20dir/a.usd", "a file: URL is asked of routes in its own spelling");
    const LocalForm native = classifyLocalForm("/tmp/a.usd", p);
    require(native.kind == LocalFormKind::Native && !native.unc, "/x is a Native form");
    requireEq(native.fileUrl, "file:///tmp/a.usd", "/x is asked as file:///x");
}

// The same forms with Windows rules (#271): a `file:` URL names a drive.
void testOwnedFormsWindows()
{
    const auto w = LocalPlatform::Windows;
    requireEq(nativeOf("C:/tmp/a.usd", w), "C:/tmp/a.usd", "C:/x");
    requireEq(nativeOf("C:\\tmp\\a.usd", w), "C:\\tmp\\a.usd", "C:\\x");
    requireEq(nativeOf("/tmp/a.usd", w), "/tmp/a.usd", "/x");
    requireEq(nativeOf("file:/C:/a.usd", w), "C:/a.usd", "file:/C:/x");
    requireEq(nativeOf("file:///C:/my%20dir/a.usd", w), "C:/my dir/a.usd", "file:///C:/x");
    requireEq(nativeOf("file:C:/a.usd", w), "C:/a.usd", "file:C:/x (RFC 8089 appendix E.2)");
    requireEq(nativeOf("file://localhost/C:/a.usd", w), "C:/a.usd", "file://localhost/C:/x");
    requireEq(classifyLocalForm("C:\\tmp\\a b.usd", w).fileUrl, "file:///C:/tmp/a%20b.usd",
        "a Windows native path is asked as file:///C:/..., its backslashes separators");
}

// Neither relative paths nor other schemes are local forms: they go
// downstream or stay with the routes.
void testNotLocal()
{
    for (const auto platform : { LocalPlatform::Posix, LocalPlatform::Windows })
    {
        for (const std::string_view path :
             { "sub.usda", "./sub.usda", "../sub.usda", "C:", "C:x.usd", "\\x.usd", "https://example.com/a.usd",
                 "dasset://foo/bar.usd", "name:x.usd", "omniverse://server/a.usd", "" })
        {
            require(!classifyLocalForm(path, platform).isLocal(), "not a local form: " + describe(path));
        }
    }
}

// D-0019 item 9's grammar: two leading separators in any mix, device paths
// included, except a local-drive device path.
void testUncGrammar()
{
    for (const std::string_view unc :
         { "\\\\server\\share\\x.usd", "//server/share/x.usd", "\\\\/server\\share\\x.usd", "/\\server/share/x.usd",
             "\\\\.\\C:\\x.usd", "//?/C:/x.usd", "\\\\.\\C:\\..\\UNC\\attacker\\share\\x.usd",
             "//./C:/../UNC/attacker/share/x.usd", "\\\\?\\UNC\\server\\share\\x.usd", "\\\\?\\GLOBALROOT\\x",
             "\\\\.\\pipe\\x", "\\\\?\\C:/x.usd", "\\\\?\\C:\\..\\x.usd", "\\\\?\\C:\\a\\.\\x.usd", "\\\\?\\C:" })
    {
        require(isUncPath(unc), "UNC: " + describe(unc));
        for (const auto platform : { LocalPlatform::Posix, LocalPlatform::Windows })
        {
            const LocalForm form = classifyLocalForm(unc, platform);
            require(form.kind == LocalFormKind::Native && form.unc && !form.rejected,
                "a UNC form is a local Native form on every platform: " + describe(unc));
        }
    }
    // NT object-manager spellings reach a share from a single leading
    // separator; `/Device/x` with a forward slash is an ordinary path.
    for (const std::string_view nt : { "\\??\\UNC\\server\\share\\x.usd", "/?\?/UNC/server/share/x.usd",
             "\\?\?/C:/x.usd", "\\GLOBAL??\\UNC\\server\\x.usd", "/global?\?/x.usd", "\\Device\\Mup\\server\\x.usd",
             "\\device\\x.usd" })
    {
        require(isNtNamespacePath(nt) && isUncPath(nt), "an NT object-manager spelling is UNC: " + describe(nt));
        for (const auto platform : { LocalPlatform::Posix, LocalPlatform::Windows })
        {
            const LocalForm form = classifyLocalForm(nt, platform);
            require(form.kind == LocalFormKind::Native && form.unc && !form.rejected,
                "an NT object-manager spelling is a local UNC form: " + describe(nt));
        }
    }
    for (const std::string_view ordinary : { "/Device/x.usd", "/??\?/x.usd", "/??x.usd", "/x/?\?/y.usd" })
    {
        require(!isUncPath(ordinary) && !classifyLocalForm(ordinary, LocalPlatform::Posix).unc,
            "not an NT object-manager spelling: " + describe(ordinary));
    }
    for (const std::string_view drive : { "\\\\?\\C:\\x.usd", "\\\\?\\c:\\dir\\x.usd", "\\\\?\\C:\\" })
    {
        require(!isUncPath(drive) && isLocalDriveDevicePath(drive), "a local-drive device path: " + describe(drive));
        const LocalForm form = classifyLocalForm(drive, LocalPlatform::Posix);
        require(form.kind == LocalFormKind::Native && !form.unc, "a local form like C:\\x: " + describe(drive));
    }
    requireEq(classifyLocalForm("\\\\?\\C:\\x y.usd", LocalPlatform::Windows).fileUrl, "file:///C:/x%20y.usd",
        "a local-drive device path is asked as its drive's file: URL");
    requireEq(classifyLocalForm("\\\\server\\share\\x y.usd", LocalPlatform::Posix).fileUrl,
        "file://server/share/x%20y.usd", "a UNC path is asked with its server as the URL's authority");

    // A local path's file: URL is asked in its canonical spelling, whatever
    // the caller wrote, so every spelling of one file shares the routes'
    // answers and the existence cache (#370).
    for (const auto& [url, canonical] : std::vector<std::pair<std::string_view, std::string_view>>{
             { "file:/x/a b.usd", "file:///x/a%20b.usd" },
             { "file:///x/a%20b.usd", "file:///x/a%20b.usd" },
             { "file://localhost/x/a%20b.usd", "file:///x/a%20b.usd" } })
    {
        requireEq(classifyLocalForm(url, LocalPlatform::Posix).fileUrl, std::string(canonical),
            "a local file: URL is asked as its canonical URL: " + std::string(url));
    }
    requireEq(classifyLocalForm("file:/C:/x/a b.usd", LocalPlatform::Windows).fileUrl, "file:///C:/x/a%20b.usd",
        "a drive file: URL is asked as its canonical URL");
    requireEq(classifyLocalForm("file:/x/./y/../a.usd", LocalPlatform::Posix).fileUrl,
        classifyLocalForm("/x/./y/../a.usd", LocalPlatform::Posix).fileUrl,
        "a file: URL with dot segments is asked as its native spelling is");

    // `file:` URLs that name a share, as #271's network-share rule detected
    // them: now local UNC forms, not rejected.
    for (const auto platform : { LocalPlatform::Posix, LocalPlatform::Windows })
    {
        for (const auto& [url, native] : std::vector<std::pair<std::string_view, std::string_view>>{
                 { "file://server/share/a.usd", "//server/share/a.usd" },
                 { "file://SERVER/share/a.usd", "//SERVER/share/a.usd" },
                 { "file:////server/share/a.usd", "//server/share/a.usd" },
                 { "file://localhost//server/share/a.usd", "//server/share/a.usd" },
                 { "file:/%2F%2Fserver/share/a.usd", "///server/share/a.usd" },
                 { "file:/%5C%5Cserver/share/a.usd", "/\\\\server/share/a.usd" },
                 { "file:/%5C/server/share/a.usd", "/\\/server/share/a.usd" },
                 { "file://server/C:/a.usd", "//server/C:/a.usd" },
                 { "file://server", "//server" } })
        {
            const LocalForm form = classifyLocalForm(url, platform);
            require(form.kind == LocalFormKind::FileUrl && form.unc && !form.rejected,
                "a share named by a file: URL is a UNC form: " + std::string(url));
            requireEq(form.nativePath, std::string(native), "the share's native path: " + std::string(url));
            requireEq(form.fileUrl, std::string(url), "a share URL is asked in its own spelling");
        }
    }
}

// A native path asked as a `file:` URL decodes back to exactly itself
// (D-0019 item 8): spaces, `%`, `#`, `?`, backslashes and non-ASCII bytes.
void testFileUrlRoundTrip()
{
    for (const auto& [platform, native] : std::vector<std::pair<LocalPlatform, std::string>>{
             { LocalPlatform::Posix, "/tmp/my dir/100%/a#b?c.usd" },
             { LocalPlatform::Posix, "/tmp/caf\xC3\xA9/\xE6\x97\xA5\xE6\x9C\xAC.usda" },
             { LocalPlatform::Posix, "/tmp/back\\slash.usd" },
             { LocalPlatform::Windows, "C:/my dir/100%/a#b?c.usd" },
             { LocalPlatform::Windows, "C:/caf\xC3\xA9/\xE6\x97\xA5\xE6\x9C\xAC.usda" } })
    {
        const std::string url = fileUrlFromNativePath(native, platform);
        require(url.find_first_of(" #?\\") == std::string::npos, "the URL encodes reserved bytes: " + url);
        requireEq(localPathFromFileUrl(url, platform).value_or("<rejected>"), native,
            "the URL decodes to exactly the native path: " + url);
    }
    requireEq(fileUrlFromNativePath("C:\\my dir\\a.usd", LocalPlatform::Windows), "file:///C:/my%20dir/a.usd",
        "a Windows backslash is a separator");
    // A Windows path with no drive is on the working directory's drive: it is
    // asked with that drive, and its URL decodes to the drive-qualified path.
    const std::string driveless = fileUrlFromNativePath("/proj/my scene.usda", LocalPlatform::Windows, "D:");
    requireEq(driveless, "file:///D:/proj/my%20scene.usda", "a Windows /x path is asked with the current drive");
    requireEq(localPathFromFileUrl(driveless, LocalPlatform::Windows).value_or("<rejected>"), "D:/proj/my scene.usda",
        "the URL decodes to the drive-qualified path");
    requireEq(classifyLocalForm("/proj/a.usd", LocalPlatform::Windows, "D:").fileUrl, "file:///D:/proj/a.usd",
        "classification passes the current drive on");
    requireEq(classifyLocalForm("/proj/a.usd", LocalPlatform::Posix, "D:").fileUrl, "file:///proj/a.usd",
        "a POSIX path has no drive to add");
}

// The rejections reused from #271, one named test each.
void testRejectsNulByte()
{
    requireRejectedEverywhere(std::string_view("file:/tmp/a\0b.usd", 17));
    requireRejectedEverywhere(std::string_view("file:/tmp/a.usd[in\0ner.usd]", 27));
    requireRejectedEverywhere("file:/tmp/nul%00.usd");
}

void testRejectsEscapeDecodingToPackageSyntax()
{
    for (const std::string_view url : { "file:/tmp/a%5Binner.usd%5D", "file:/tmp/a%5binner.usd%5d",
             "file:/tmp/pkg.usdz%5Bx%5D[scene.usd]", "file:/tmp/a%5D.usd" })
    {
        requireRejectedEverywhere(url);
    }
}

void testRejectsEscapeDecodingToSdfArguments()
{
    requireRejectedEverywhere("file:/tmp/a.usd%3ASDF_FORMAT_ARGS%3Atarget=x");
    requireRejectedEverywhere("file:/tmp/a.usd%3aSDF_FORMAT_ARGS%3atarget=x");
}

void testRejectsQueryOrFragment()
{
    requireRejectedEverywhere("file:/tmp/a.usd?x=1");
    requireRejectedEverywhere("file:/tmp/a.usd#frag");
    requireRejectedEverywhere("file://server/share/a.usd?x=1");
}

void testRejectsInvalidEscape()
{
    requireRejectedEverywhere("file:/tmp/bad%2");
    requireRejectedEverywhere("file:/tmp/bad%zz.usd");
    requireRejectedEverywhere("file://ser%zzver/share/a.usd");
}

void testRejectsRelativeFileUrl()
{
    for (const std::string_view url : { "file:", "file://", "file:relative/a.usd", "file:a.usd" })
    {
        requireRejectedEverywhere(url);
    }
}

void testRejectsMalformedPackage()
{
    requireRejectedEverywhere("file:/tmp/pkg.usdz[unterminated");
}

// On Windows a path with no drive names a directory on the current drive, and
// a bare or drive-relative designator names the current directory on that
// drive: both are relative. They name files on POSIX.
void testRejectsDrivelessWindowsFileUrl()
{
    for (const std::string_view url : { "file:/tmp/a.usd", "file:///tmp/a.usd", "file://localhost/tmp/a.usd" })
    {
        requireRejected(url, LocalPlatform::Windows);
        require(!classifyLocalForm(url, LocalPlatform::Posix).rejected, "valid on POSIX: " + std::string(url));
    }
}

void testRejectsDriveRelativeWindowsFileUrl()
{
    for (const std::string_view url : { "file:C:", "file:/C:", "file:///C:", "file:C:a.usd", "file:/C:a.usd" })
    {
        requireRejected(url, LocalPlatform::Windows);
    }
}

// The outer asset decides; SDF arguments and a package's inner path are not
// part of the native path or URL.
void testPackageAndArgumentsUseTheOuterAsset()
{
    const LocalForm packaged = classifyLocalForm("file:///tmp/my%20pkg.usdz[scene.usd]", LocalPlatform::Posix);
    require(packaged.kind == LocalFormKind::FileUrl && !packaged.rejected, "a packaged file: URL is local");
    requireEq(packaged.nativePath, "/tmp/my pkg.usdz", "a package's native path is its outer asset's");
    requireEq(packaged.fileUrl, "file:///tmp/my%20pkg.usdz", "a package is asked as its outer asset");
    const LocalForm withArguments = classifyLocalForm("/tmp/a.usd:SDF_FORMAT_ARGS:target=x", LocalPlatform::Posix);
    requireEq(withArguments.nativePath, "/tmp/a.usd", "SDF arguments are not part of the native path");
    requireEq(withArguments.fileUrl, "file:///tmp/a.usd", "SDF arguments are not asked of a route");
    require(!classifyLocalForm("sub.usda:SDF_FORMAT_ARGS:target=x", LocalPlatform::Posix).isLocal(),
        "SDF arguments do not make a relative path local");
}

// A NUL byte rejects every local form, native and UNC ones included, so it is
// refused rather than forwarded to a resolver that would truncate it.
void testNulByteRejectsNativeForms()
{
    using namespace std::string_view_literals;
    for (const auto platform : { LocalPlatform::Posix, LocalPlatform::Windows })
    {
        for (const std::string_view path : { "//server/share/x.usda\0y.usda"sv,
                 "\\\\server\\share\\pkg.usdz[in\0ner.usda]"sv,
                 "/tmp/a.usda\0b.usda"sv, "C:/a.usda\0"sv })
        {
            const LocalForm form = classifyLocalForm(path, platform);
            require(form.kind == LocalFormKind::Native && form.rejected && form.nativePath.empty() &&
                    form.fileUrl.empty(),
                "a native form with a NUL byte is owned and rejected: " + describe(path));
        }
        require(classifyLocalForm("//server/share/x.usda\0y"sv, platform).unc, "a NUL-bearing UNC form stays UNC");
        require(!classifyLocalForm("sub\0.usda"sv, platform).isLocal(),
            "a NUL byte does not make a relative path local");
    }
}

// Malformed package syntax is not a package to Ar (`ArIsPackageRelativePath`
// needs a closing bracket), so a native path that holds it is one file and
// stays owned: a UNC one stays UNC.
void testMalformedPackageNativePathIsOneFile()
{
    for (const auto platform : { LocalPlatform::Posix, LocalPlatform::Windows })
    {
        const LocalForm unc = classifyLocalForm("//server/share/bad[.usda", platform);
        require(unc.kind == LocalFormKind::Native && unc.unc && !unc.rejected, "a malformed-package UNC path is UNC");
        requireEq(unc.nativePath, "//server/share/bad[.usda", "the whole UNC path is the file");
        const LocalForm local = classifyLocalForm("/tmp/bad[.usda", platform);
        require(local.kind == LocalFormKind::Native && !local.unc && !local.rejected, "a malformed-package path is local");
        requireEq(local.nativePath, "/tmp/bad[.usda", "the whole path is the file");
        requireEq(classifyLocalForm("/tmp/pkg.usdz[inner.usda]", platform).nativePath, "/tmp/pkg.usdz",
            "a valid package's native path is its outer asset's");
    }
}

// On POSIX a drive or device spelling is a relative path, which local I/O
// reads under the working directory, so the route is asked about that file.
void testPosixDriveSpellingIsUnderWorkingDirectory()
{
    for (const auto& [path, url] : std::vector<std::pair<std::string_view, std::string_view>>{
             { "C:/x y.usd", "file:///work/C:/x%20y.usd" },
             { "c:\\x.usd", "file:///work/c:%5Cx.usd" },
             { "\\\\?\\C:\\x.usd", "file:///work/%5C%5C%3F%5CC:%5Cx.usd" } })
    {
        const LocalForm form = classifyLocalForm(path, LocalPlatform::Posix, {}, "/work/");
        require(form.kind == LocalFormKind::Native && !form.unc && !form.rejected, "a local form: " + describe(path));
        requireEq(form.nativePath, std::string(path), "local I/O reads the path as written");
        requireEq(form.fileUrl, std::string(url), "asked under the working directory: " + describe(path));
        requireEq(localPathFromFileUrl(form.fileUrl, LocalPlatform::Posix).value_or("<rejected>"),
            "/work/" + std::string(path), "the URL decodes to the file local I/O reads");
    }
    requireEq(classifyLocalForm("C:/x.usd", LocalPlatform::Posix, {}, "/").fileUrl, "file:///C:/x.usd",
        "under / the drive spelling is a top-level directory");
    requireEq(classifyLocalForm("C:/x.usd", LocalPlatform::Windows, {}, "/work").fileUrl, "file:///C:/x.usd",
        "on Windows a drive path is absolute");
}

// #394: the drive spelling of an unrouted local path's resolved path (and of a
// routed native path's, when a route also claims the upper-cased URL). On
// Windows only the drive letter is folded, to upper case, so `c:\x` and `C:\x`
// resolve to one string; the rest of the path, and every other form, keeps its
// case.
void testUpperCaseDrive()
{
    const auto w = LocalPlatform::Windows;
    requireEq(withUpperCaseDrive("c:\\Build\\9w8HAac\\a.usda", w), "C:\\Build\\9w8HAac\\a.usda",
        "a lower-case drive is upper-cased; the rest keeps its case");
    requireEq(withUpperCaseDrive("c:/actions-runner/9w8haac/a.usda", w), "C:/actions-runner/9w8haac/a.usda",
        "forward slashes too; a lower-case directory stays lower-case");
    requireEq(withUpperCaseDrive("C:\\x.usd", w), "C:\\x.usd", "an upper-case drive is unchanged");
    requireEq(withUpperCaseDrive("z:", w), "Z:", "a bare designator");
    for (const std::string_view path : { "\\\\server\\share\\x.usd", "\\\\?\\c:\\x.usd", "/c:/x.usd",
             "cc:/x.usd", "1:/x.usd", "c", "" })
    {
        requireEq(withUpperCaseDrive(std::string(path), w), std::string(path),
            "not a drive path, unchanged: " + describe(path));
    }
    requireEq(withUpperCaseDrive("c:/x.usd", LocalPlatform::Posix), "c:/x.usd", "on POSIX `c:` is a filename");
}

// D-0019 item 13: the tags, raw or percent-encoded, and their tile names.
void testUdimTags()
{
    const auto tag = findUdimTag("tex.<UDIM>.png");
    require(tag && tag->kind == UdimTag::Kind::Udim && tag->begin == 4 && tag->end == 10, "a raw <UDIM> tag");
    const auto encoded = findUdimTag("tex.%3CUDIM%3e.png");
    require(encoded && encoded->begin == 4 && encoded->end == 14, "a percent-encoded <UDIM> tag, either case");
    require(findUdimTag("tex.%3CUDIM>.png") && findUdimTag("tex.<UDIM%3E.png"), "delimiters encoded independently");
    require(findUdimTag("tex.<UVTILE0>.png")->kind == UdimTag::Kind::UvTile0, "<UVTILE0>");
    require(findUdimTag("tex.<UVTILE1>.png")->kind == UdimTag::Kind::UvTile1, "<UVTILE1>");
    for (const std::string_view none : { "tex.1001.png", "tex.<udim>.png", "tex.<UDIM.png", "tex.UDIM>.png",
             "tex.%3Cudim%3E.png" })
    {
        require(!findUdimTag(none), "not a tag: " + std::string(none));
    }

    for (const std::string_view tile : { "1001", "1002", "1100", "1101", "2002", "9999" })
    {
        require(isUdimTileName(tile, UdimTag::Kind::Udim), "a <UDIM> tile: " + std::string(tile));
    }
    for (const std::string_view tile : { "1000", "0101", "101", "10011", "u1_v1" })
    {
        require(!isUdimTileName(tile, UdimTag::Kind::Udim), "not a <UDIM> tile: " + std::string(tile));
    }
    for (const std::string_view tile : { "u0_v0", "u9_v9", "u3_v7" })
    {
        require(isUdimTileName(tile, UdimTag::Kind::UvTile0), "a <UVTILE0> tile: " + std::string(tile));
    }
    for (const std::string_view tile : { "u10_v1", "u1_v10", "1001", "u00_v0", "u0v0" })
    {
        require(!isUdimTileName(tile, UdimTag::Kind::UvTile0), "not a <UVTILE0> tile: " + std::string(tile));
    }
    for (const std::string_view tile : { "u1_v1", "u10_v10", "u10_v1" })
    {
        require(isUdimTileName(tile, UdimTag::Kind::UvTile1), "a <UVTILE1> tile: " + std::string(tile));
    }
    for (const std::string_view tile : { "u0_v0", "u11_v1", "u1_v0" })
    {
        require(!isUdimTileName(tile, UdimTag::Kind::UvTile1), "not a <UVTILE1> tile: " + std::string(tile));
    }

    require(isUdimTileOf("tex.1001.png", "tex.<UDIM>.png", *tag, false), "tex.1001.png is a tile of tex.<UDIM>.png");
    require(isUdimTileOf("tex.1002.png", "tex.%3CUDIM%3e.png", *encoded, false), "a tile of an encoded pattern");
    require(!isUdimTileOf("tex.1001.jpg", "tex.<UDIM>.png", *tag, false), "another suffix is not a tile");
    require(!isUdimTileOf("TEX.1001.PNG", "tex.<UDIM>.png", *tag, false), "case matters where names do");
    require(isUdimTileOf("TEX.1001.PNG", "tex.<UDIM>.png", *tag, true), "case is ignored where names ignore it");
}

} // namespace

int main()
{
    const std::vector<std::pair<const char*, std::function<void()>>> tests{
        { "owned_forms_posix", testOwnedFormsPosix },
        { "owned_forms_windows", testOwnedFormsWindows },
        { "not_local", testNotLocal },
        { "unc_grammar", testUncGrammar },
        { "file_url_round_trip", testFileUrlRoundTrip },
        { "rejects_nul_byte", testRejectsNulByte },
        { "rejects_escape_decoding_to_package_syntax", testRejectsEscapeDecodingToPackageSyntax },
        { "rejects_escape_decoding_to_sdf_arguments", testRejectsEscapeDecodingToSdfArguments },
        { "rejects_query_or_fragment", testRejectsQueryOrFragment },
        { "rejects_invalid_escape", testRejectsInvalidEscape },
        { "rejects_relative_file_url", testRejectsRelativeFileUrl },
        { "rejects_malformed_package", testRejectsMalformedPackage },
        { "rejects_driveless_windows_file_url", testRejectsDrivelessWindowsFileUrl },
        { "rejects_drive_relative_windows_file_url", testRejectsDriveRelativeWindowsFileUrl },
        { "package_and_arguments_use_the_outer_asset", testPackageAndArgumentsUseTheOuterAsset },
        { "nul_byte_rejects_native_forms", testNulByteRejectsNativeForms },
        { "malformed_package_native_path_is_one_file", testMalformedPackageNativePathIsOneFile },
        { "posix_drive_spelling_is_under_working_directory", testPosixDriveSpellingIsUnderWorkingDirectory },
        { "upper_case_drive", testUpperCaseDrive },
        { "udim_tags", testUdimTags },
    };
    for (const auto& [name, test] : tests)
    {
        g_test = name;
        const int before = g_failures;
        test();
        std::cout << (g_failures == before ? "PASS " : "FAIL ") << name << '\n';
    }
    if (g_failures != 0)
    {
        std::cerr << g_failures << " local identifier failure(s)\n";
        return EXIT_FAILURE;
    }
    std::cout << "local identifier tests passed\n";
    return EXIT_SUCCESS;
}
