// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "ovstorage_usd_resolver/identifier.hpp"

#include "ovstorage_usd_resolver/build_config.hpp"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <iostream>
#include <string>
#include <string_view>

namespace
{

int g_failures = 0;

void require(bool condition, const std::string& message)
{
    if (!condition)
    {
        ++g_failures;
        std::cerr << "FAIL: " << message << '\n';
    }
}

void requireEq(const std::string& actual, const std::string& expected, const std::string& message)
{
    if (actual != expected)
    {
        ++g_failures;
        std::cerr << "FAIL: " << message << "\n  expected: " << expected << "\n  actual:   " << actual << '\n';
    }
}

// Use the first scheme in the fixed core list for the remote URL fixtures.
const std::string kScheme{ovstorage::usd_resolver::kBuildTimeRemoteUriSchemes.front()};

std::string toUpper(std::string s)
{
    for (auto& c : s) { c = static_cast<char>(std::toupper(static_cast<unsigned char>(c))); }
    return s;
}

const std::string kSchemeUpper = toUpper(kScheme);

// Build a URL from a path suffix using the configured test scheme:
//   remoteUrl("example.com/a.usd") == "<scheme>://example.com/a.usd"
std::string remoteUrl(std::string_view suffix)
{
    return kScheme + "://" + std::string(suffix);
}

std::string remoteUrlUpper(std::string_view suffix)
{
    return kSchemeUpper + "://" + std::string(suffix);
}

void testUriSchemes()
{
    using namespace ovstorage::usd_resolver;
    // These literal examples exercise URI syntax independently of the core schemes.
    require(hasUriScheme("https://example.com/a.usd"), "https-shaped input has URI scheme");
    require(hasUriScheme("s3://bucket/a.usd"), "s3-shaped input has URI scheme");
    require(!hasUriScheme("C:/assets/a.usd"), "Windows drive with forward slash is not treated as URI scheme");
    require(!hasUriScheme("C:\\assets\\a.usd"), "Windows drive with backslash is not treated as URI scheme");
    require(!hasUriScheme("./a.usd"), "relative path is not URI scheme");
    requireEq(uriScheme("HTTPS://example.com/a.usd"), "https", "scheme is lower-cased");
    require(!isRemoteIdentifier("file:///tmp/a.usd"), "file is local behavior, not remote");

    // `isRemoteIdentifier` recognizes the fixed core remote schemes.
    for (const auto scheme : kBuildTimeRemoteUriSchemes)
    {
        const std::string url = std::string(scheme) + "://example.com/a.usd";
        require(
            isRemoteIdentifier(url),
            "core scheme '" + std::string(scheme) + "' is recognized as remote");
    }
}

void testSdfFormatArgs()
{
    using namespace ovstorage::usd_resolver;
    const auto split = splitSdfFormatArgs(remoteUrl("example.com/a.usd") + ":SDF_FORMAT_ARGS:target=default");
    require(split.hasArgs, "SDF args detected");
    requireEq(split.assetPath, remoteUrl("example.com/a.usd"), "SDF args asset path split");
    requireEq(split.suffix, ":SDF_FORMAT_ARGS:target=default", "SDF args suffix preserved");
    requireEq(
        normalizeIdentifier(remoteUrl("example.com/dir/../a.usd") + ":SDF_FORMAT_ARGS:target=default"),
        remoteUrl("example.com/a.usd") + ":SDF_FORMAT_ARGS:target=default",
        "normalization preserves SDF args");
}

void testPackageIdentifiers()
{
    using namespace ovstorage::usd_resolver;
    const auto package = parsePackageIdentifier(remoteUrl("example.com/pkg.usdz[scene.usd]"));
    require(package.isPackage, "package detected");
    require(package.valid, "simple package valid");
    requireEq(package.outerAsset, remoteUrl("example.com/pkg.usdz"), "package outer asset");
    requireEq(package.innerPath, "scene.usd", "package inner path");

    const auto nested = parsePackageIdentifier(remoteUrl("bucket/a.usdz[nested.usdz[scene.usd]]"));
    require(nested.valid, "nested package valid");
    requireEq(nested.outerAsset, remoteUrl("bucket/a.usdz"), "nested outer asset");
    requireEq(nested.innerPath, "nested.usdz[scene.usd]", "nested inner package retained");

    const auto invalid = parsePackageIdentifier(remoteUrl("example.com/pkg.usdz[scene.usd"));
    require(invalid.isPackage, "invalid package still classified as package");
    require(!invalid.valid, "invalid package rejected");
}

void testStorageProviderIdentifier()
{
    using namespace ovstorage::usd_resolver;
    const std::string outer = remoteUrl("example.com/pkg.usdz");
    requireEq(
        storageProviderIdentifier(outer + "[scene/root.usd]:SDF_FORMAT_ARGS:target=default"),
        outer,
        "provider identifier strips package inner path and SDF args");
    requireEq(
        storageProviderIdentifier(remoteUrl("example.com/root.usd") + ":SDF_FORMAT_ARGS:target=default"),
        remoteUrl("example.com/root.usd"),
        "provider identifier strips SDF args from a plain asset");
    requireEq(
        storageProviderIdentifier(remoteUrl("example.com/pkg.usdz[scene.usd")),
        remoteUrl("example.com/pkg.usdz[scene.usd"),
        "invalid package syntax is preserved for provider diagnostics");
}

void testStorageWriteTargetIdentifier()
{
    using namespace ovstorage::usd_resolver;

    const std::string target = remoteUrl("example.com/root.usd");
    const auto decorated = storageWriteTargetIdentifier(
        remoteUrlUpper("EXAMPLE.COM/scene/../root.usd") +
        ":SDF_FORMAT_ARGS:target=default");
    require(decorated.has_value(), "SDF-decorated whole object is a writable target");
    if (decorated.has_value())
    {
        requireEq(*decorated, target,
            "write target is normalized and strips SDF format arguments");
    }

    require(
        !storageWriteTargetIdentifier(
            target + "[scene/root.usd]:SDF_FORMAT_ARGS:target=default").has_value(),
        "package-inner identifier is not a whole-object write target");
    require(
        !storageWriteTargetIdentifier(target + "[scene/root.usd").has_value(),
        "malformed package identifier is not a whole-object write target");

    const std::string ipv6 = kScheme + "://[2001:db8::1]/root.usd";
    require(!parsePackageIdentifier(ipv6).isPackage,
        "IPv6 authority brackets are not package syntax");
    const auto ipv6Target = storageWriteTargetIdentifier(
        kSchemeUpper + "://[2001:db8::1]/scene/../root.usd:SDF_FORMAT_ARGS:target=default");
    require(ipv6Target.has_value(), "IPv6 URL remains writable");
    if (ipv6Target.has_value())
    {
        requireEq(*ipv6Target, ipv6,
            "IPv6 write target normalizes its path and strips SDF arguments");
    }

    const auto ipv6Package = parsePackageIdentifier(ipv6 + "[scene/root.usd]");
    require(ipv6Package.isPackage && ipv6Package.valid,
        "package syntax after an IPv6 authority remains detectable");

    const std::string authorityPackage =
        kScheme + "://archive.usdz[scene/root.usd]";
    const auto parsedAuthorityPackage = parsePackageIdentifier(authorityPackage);
    require(parsedAuthorityPackage.isPackage && parsedAuthorityPackage.valid,
        "authority-only custom identifier can retain package syntax");
    require(!storageWriteTargetIdentifier(authorityPackage).has_value(),
        "authority-only package identifier is not a whole-object write target");

    const std::string ipv6AuthorityPackage =
        kScheme + "://[2001:db8::1][scene/root.usd]";
    const auto parsedIpv6AuthorityPackage =
        parsePackageIdentifier(ipv6AuthorityPackage);
    require(parsedIpv6AuthorityPackage.isPackage && parsedIpv6AuthorityPackage.valid,
        "package syntax immediately after an IPv6 authority remains detectable");
}

void testRemoteNormalization()
{
    using namespace ovstorage::usd_resolver;
    // The resolver preserves caller-authored hosts exactly.
    // Provider-specific host aliases (AWS legacy dash-form
    // regional endpoints, Azure blob-storage aliases, MinIO path-style,
    // ...) are the responsibility of ovstorage plugin routing, not
    // resolver-level string rewriting. Host string is illustrative.
    requireEq(
        normalizeIdentifier(remoteUrl("bucket.s3-us-west-2.amazonaws.com/path/root.usd")),
        remoteUrl("bucket.s3-us-west-2.amazonaws.com/path/root.usd"),
        "provider-shaped host is preserved verbatim (no resolver-side rewrite)");
    requireEq(
        normalizeIdentifier(remoteUrl("example.com/a/./b/../c.usd")),
        remoteUrl("example.com/a/c.usd"),
        "remote dot segments normalized");
    requireEq(
        normalizeIdentifier(remoteUrl("bucket.s3-us-west-2.amazonaws.com/pkg.usdz[scene.usd]")),
        remoteUrl("bucket.s3-us-west-2.amazonaws.com/pkg.usdz[scene.usd]"),
        "package outer asset host is preserved verbatim");
    requireEq(
        normalizeIdentifier(remoteUrlUpper("BUCKET.s3-us-west-2.amazonaws.com/assets/./Robot.usd")),
        remoteUrl("bucket.s3-us-west-2.amazonaws.com/assets/Robot.usd"),
        "scheme + authority are lowercased; dot segments collapsed; path case preserved");
}

void testRelativeJoin()
{
    using namespace ovstorage::usd_resolver;
    requireEq(
        joinIdentifier(remoteUrl("example.com/assets/scene/root.usd"), "../textures/albedo.png"),
        remoteUrl("example.com/assets/textures/albedo.png"),
        "remote relative reference joins against containing asset");
    requireEq(
        joinIdentifier(remoteUrl("bucket/assets/scene/root.usd"), "./props/chair.usd"),
        remoteUrl("bucket/assets/scene/props/chair.usd"),
        "same-scheme different-authority relative reference joins against containing asset");
    requireEq(
        joinIdentifier(remoteUrl("example.com/assets/pkg.usdz[scene/root.usd]"), "../textures/a.png"),
        remoteUrl("example.com/assets/pkg.usdz[textures/a.png]"),
        "relative reference from package context stays inside package identifier");
    requireEq(
        joinIdentifier(remoteUrl("example.com/assets/outer.usdz[inner.usdz[scene/root.usd]]"), "../textures/a.png"),
        remoteUrl("example.com/assets/outer.usdz[inner.usdz[textures/a.png]]"),
        "relative reference from nested package context preserves nested package identifier");
    requireEq(
        joinIdentifier(remoteUrl("example.com/assets/root.usd") + ":SDF_FORMAT_ARGS:target=default", "../textures/a.png"),
        remoteUrl("example.com/textures/a.png"),
        "relative reference from SDF-arg base does not inherit base SDF args");
    requireEq(
        joinIdentifier(remoteUrl("example.com/assets/root.usd"), ""),
        remoteUrl("example.com/assets/root.usd"),
        "empty relative reference returns normalized base identifier");
    // An absolute reference keeps its own authority even under the same scheme.
    requireEq(
        joinIdentifier(remoteUrl("example.com/assets/root.usd"), remoteUrl("bucket/other.usd")),
        remoteUrl("bucket/other.usd"),
        "absolute remote asset path is not joined");
}

void testHierarchicalReferenceAnchoring()
{
    using namespace ovstorage::usd_resolver;
    const std::string base = remoteUrl("example.com/assets/root.usd?old=a/b#old");
    struct ReferenceCase
    {
        const char* reference;
        const char* expected;
    };
    const ReferenceCase cases[] = {
        {"/shared/child.usd", "example.com/shared/child.usd"},
        {"/shared/./props/../child.usd", "example.com/shared/child.usd"},
        {"/../../shared/child.usd", "example.com/shared/child.usd"},
        {"//other.example/child.usd", "other.example/child.usd"},
        {"//OTHER.EXAMPLE/child.usd", "other.example/child.usd"},
        {"//[2001:db8::1]:8080/a.usd", "[2001:db8::1]:8080/a.usd"},
        {"?rev=7", "example.com/assets/root.usd?rev=7"},
        {"#part", "example.com/assets/root.usd?old=a/b#part"},
        {"?rev=7#part", "example.com/assets/root.usd?rev=7#part"},
        {"child.usd", "example.com/assets/child.usd"},
        {"?", "example.com/assets/root.usd?"},
        {"#", "example.com/assets/root.usd?old=a/b#"},
        {"?#", "example.com/assets/root.usd?#"},
        {"#part?x/y", "example.com/assets/root.usd?old=a/b#part?x/y"},
        {"child.usd?q=../x#./y", "example.com/assets/child.usd?q=../x#./y"},
        {"../../../child.usd", "example.com/child.usd"},
        {"/../child.usd", "example.com/child.usd"},
        {"./", "example.com/assets/"},
        {".", "example.com/assets/"},
        {"..", "example.com/"},
        {"dir/..", "example.com/assets/"},
        {"%2e%2e/child%2Fname.usd", "example.com/assets/%2e%2e/child%2Fname.usd"},
        {"child%2Fname.usd?value=%2f%3F%23", "example.com/assets/child%2Fname.usd?value=%2f%3F%23"},
        {"//other.example?rev=7#part", "other.example?rev=7#part"},
        {"///child.usd", "/child.usd"},
    };
    const std::string args = ":SDF_FORMAT_ARGS:target=reference/value";
    for (const auto& entry : cases)
    {
        requireEq(joinIdentifier(base, entry.reference), remoteUrl(entry.expected),
            std::string("hierarchical reference: ") + entry.reference);
        requireEq(joinIdentifier(base + ":SDF_FORMAT_ARGS:target=anchor", entry.reference + args),
            remoteUrl(entry.expected) + args,
            std::string("hierarchical reference preserves only reference SDF args: ") + entry.reference);
    }
    requireEq(joinIdentifier(remoteUrl("example.com?old=a/b#old"), "child.usd"),
        remoteUrl("example.com/child.usd"), "empty anchor path merges at authority root");
    requireEq(joinIdentifier(remoteUrl("example.com"), "child.usd"),
        remoteUrl("example.com/child.usd"), "authority-only anchor merges at authority root");
    requireEq(joinIdentifier(remoteUrl("[2001:db8::1]:8080/dir/root.usd?old=1#old"), "../child.usd"),
        remoteUrl("[2001:db8::1]:8080/child.usd"), "IPv6 anchor retains its address brackets and port");
    requireEq(joinIdentifier(remoteUrlUpper("EXAMPLE.COM/dir/root.usd"), "child.usd"),
        remoteUrl("example.com/dir/child.usd"), "core anchor scheme and host normalize to lowercase");
    requireEq(joinIdentifier(remoteUrlUpper("EXAMPLE.COM/dir/../root.usd?old=1#old"), ""),
        remoteUrl("example.com/root.usd?old=1#old"), "empty reference normalizes the anchor and keeps its fragment");
    requireEq(joinIdentifier(remoteUrl("example.com/a%2Fb/root.usd?value=%2f%3F%23#old"), "#new"),
        remoteUrl("example.com/a%2Fb/root.usd?value=%2f%3F%23#new"),
        "inherited anchor path and query preserve percent escapes");
    requireEq(joinIdentifier("example-custom://host/dir/root.usd?old=a/b", "../child.usd?rev=7"),
        "example-custom://host/child.usd?rev=7", "URL shape enables joining a non-core scheme");
    requireEq(joinIdentifier("example-custom://host/dir/root.usd", "/shared/child.usd"),
        "example-custom://host/shared/child.usd", "non-core URL anchor supports root-relative references");
    requireEq(joinIdentifier("example-custom://host/dir/root.usd", "?v=1#f"),
        "example-custom://host/dir/root.usd?v=1#f", "non-core URL anchor supports query and fragment references");
    requireEq(joinIdentifier("file:///assets/root.usd", "child.usd"),
        "file:///assets/child.usd", "file URL anchor preserves empty authority and triple-slash form");
    // A path-absolute anchor with no authority joins by the same rule and
    // keeps its single-slash form.
    requireEq(joinIdentifier("file:/assets/scene/root.usd", "child.usd"),
        "file:/assets/scene/child.usd", "path-absolute file anchor joins a sibling in its own form");
    requireEq(joinIdentifier("file:/assets/scene/root.usd", "../tex/a.png"),
        "file:/assets/tex/a.png", "path-absolute anchor resolves parent segments");
    requireEq(joinIdentifier("file:/assets/scene/root.usd", "/other/b.usd"),
        "file:/other/b.usd", "path-absolute anchor supports root-relative references");
    requireEq(joinIdentifier("file:/assets/scene/root.usd", "/.//x/b.usd"),
        "file:/x/b.usd", "a joined path-absolute identifier never gains an authority");
    requireEq(joinIdentifier("file:/assets/root.usd" + std::string(":SDF_FORMAT_ARGS:target=anchor"),
                  "child.usd:SDF_FORMAT_ARGS:target=default"),
        "file:/assets/child.usd:SDF_FORMAT_ARGS:target=default",
        "path-absolute anchor keeps only the reference SDF args");
    requireEq(joinIdentifier("example-custom:/dir/root.usd", "pkg.usdz[a/../b.usd]"),
        "example-custom:/dir/pkg.usdz[a/../b.usd]", "path-absolute anchor joins only a package's outer asset");
    requireEq(joinIdentifier("file:/assets/root.usd", "//server/share/x.usd"),
        "//server/share/x.usd", "a network-path reference against a path-absolute anchor is only normalized");
    requireEq(joinIdentifier(base, "anon:layer.usd" + args), "anon:layer.usd" + args,
        "own-scheme reference retains its own SDF args");
    requireEq(joinIdentifier(base, "example-opaque:value"), "example-opaque:value",
        "opaque own-scheme reference is not anchored");
    requireEq(joinIdentifier(base, remoteUrlUpper("OTHER.EXAMPLE/dir/../child.usd?rev=7#part")),
        remoteUrl("other.example/child.usd?rev=7#part"), "own-scheme URL is normalized without inheriting the anchor");
    requireEq(joinIdentifier(base + args, ""), base + args,
        "empty reference retains anchor query, fragment and SDF args");
    const std::string anchorArgs = ":SDF_FORMAT_ARGS:target=anchor";
    const std::string referenceArgs = ":SDF_FORMAT_ARGS:target=default";
    requireEq(joinIdentifier(base + anchorArgs, "/child.usd"), remoteUrl("example.com/child.usd"),
        "root-relative reference does not inherit anchor SDF args");
    requireEq(joinIdentifier(base + anchorArgs, "?v=1"), remoteUrl("example.com/assets/root.usd?v=1"),
        "query-only reference drops anchor fragment and SDF args");
    requireEq(joinIdentifier(base + anchorArgs, referenceArgs),
        remoteUrl("example.com/assets/root.usd?old=a/b") + referenceArgs,
        "args-only URL reference inherits path and query, drops anchor fragment and uses only reference SDF args");
    requireEq(joinIdentifier(base + anchorArgs, "child.usd" + referenceArgs),
        remoteUrl("example.com/assets/child.usd") + referenceArgs,
        "SDF suffix on a relative filename is not mistaken for a URI scheme");

    for (const auto anchor : {"anon:dir/root.usd", "example-opaque:value", "/local/root.usd",
             "local/root.usd", "C:/local/root.usd", "C:\\local\\root.usd"})
    {
        for (const auto& entry : cases)
        {
            const std::string reference = entry.reference;
            const std::string message = std::string("conservative anchor ") + anchor + " with reference " + reference;
            requireEq(joinIdentifier(anchor, reference), reference, message);
            requireEq(joinIdentifier(anchor, reference + args), reference + args, message + " with SDF args");
        }
        // Empty references retain the normalized base for every anchor kind.
        requireEq(joinIdentifier(anchor, ""), anchor,
            std::string("empty reference retains local or opaque anchor: ") + anchor);
    }
    for (const auto outer : {"./pkg.usdz", "example-opaque:pkg.usdz"})
    {
        const std::string package(outer);
        requireEq(joinIdentifier(package + "[scene.usd]", "child.usd"),
            package + "[child.usd]",
            "local or opaque package anchor joins a sibling member: " + package);
        requireEq(joinIdentifier(package + "[dir/scene.usd]", "child.usd"),
            package + "[dir/child.usd]",
            "local or opaque package anchor joins relative to its member directory: " + package);
        requireEq(joinIdentifier(package + "[dir/scene.usd]", "/child.usd"),
            package + "[child.usd]",
            "local or opaque package anchor joins from its root: " + package);
    }
    for (const auto inner : {"dir/root.usd", "nested.usdz[dir/root.usd]"})
    {
        const std::string package = remoteUrl("example.com/pkg.usdz[") + inner + "]";
        const std::string expectedInner = std::string_view(inner).find('[') == std::string_view::npos
            ? "child.usd" : "nested.usdz[child.usd]";
        requireEq(joinIdentifier(package + ":SDF_FORMAT_ARGS:target=anchor", "/../child.usd" + args),
            remoteUrl("example.com/pkg.usdz[") + expectedInner + "]" + args,
            "root-relative reference stays at the innermost package root");
        requireEq(joinIdentifier(package, "../child.usd" + args),
            remoteUrl("example.com/pkg.usdz[") + expectedInner + "]" + args,
            "package path joining preserves reference SDF args outside brackets");
        requireEq(joinIdentifier(package + anchorArgs, "/child.usd"),
            remoteUrl("example.com/pkg.usdz[") + expectedInner + "]",
            "root-relative package reference stays at the innermost root without anchor SDF args");
        const std::string expectedRelativeInner = std::string_view(inner).find('[') == std::string_view::npos
            ? "dir/child.usd" : "nested.usdz[dir/child.usd]";
        requireEq(joinIdentifier(package + anchorArgs, "child.usd" + referenceArgs),
            remoteUrl("example.com/pkg.usdz[") + expectedRelativeInner + "]" + referenceArgs,
            "relative package reference appends its SDF suffix after all package brackets");
        for (const auto reference : {"/", "/..", "/a/..", "/./", "/a/../.."})
        {
            requireEq(joinIdentifier(package + anchorArgs, reference), reference,
                std::string("package root without a member stays unanchored: ") + reference);
            requireEq(joinIdentifier(package + anchorArgs, reference + referenceArgs),
                reference + referenceArgs,
                std::string("unanchored package root preserves only reference SDF args: ") + reference);
        }
        for (const auto reference : {"//host/a.usd", "?v=1", "#f", "?v=1#f"})
        {
            requireEq(joinIdentifier(package + anchorArgs, reference), reference,
                std::string("package boundary drops anchor SDF args and leaves reference unchanged: ") + reference);
            requireEq(joinIdentifier(package, reference + args), reference + args,
                "package boundary leaves non-path references unanchored");
        }
    }
}

void testPackageAnchorPathSuffixes()
{
    using namespace ovstorage::usd_resolver;
    const std::string base = remoteUrl("example.com/pkg.usdz[dir/root.usd]");
    const std::string anchorArgs = ":SDF_FORMAT_ARGS:target=anchor";
    const std::string referenceArgs = ":SDF_FORMAT_ARGS:value=a/../b";
    struct ReferenceCase
    {
        const char* reference;
        const char* expectedInner;
    };
    const ReferenceCase cases[] = {
        {"child.usd?rev=7", "dir/child.usd?rev=7"},
        {"child.usd#part", "dir/child.usd#part"},
        {"child.usd?value=a/../b", "dir/b"},
        {"child.usd#value=a/../b", "dir/b"},
        {"/child.usd?value=a/../b", "b"},
        {"/child.usd#value=a/../b", "b"},
    };
    for (const auto& entry : cases)
    {
        const std::string expected = remoteUrl("example.com/pkg.usdz[") + entry.expectedInner + "]";
        requireEq(joinIdentifier(base, entry.reference), expected,
            std::string("package path suffix is normalized as member bytes: ") + entry.reference);
        requireEq(joinIdentifier(base + anchorArgs, entry.reference + referenceArgs),
            expected + referenceArgs,
            "package member normalization excludes SDF format arguments");
    }
}

void testHierarchicalPackageReferences()
{
    using namespace ovstorage::usd_resolver;
    const std::string base = remoteUrl("example.com/assets/root.usd?old=a/b#old");
    const std::string anchorArgs = ":SDF_FORMAT_ARGS:target=anchor";
    const std::string referenceArgs = ":SDF_FORMAT_ARGS:target=reference/value";
    struct PackageReferenceCase
    {
        const char* outerReference;
        const char* expectedOuter;
    };
    const PackageReferenceCase cases[] = {
        {"pkg.usdz", "example.com/assets/pkg.usdz"},
        {"../packs/./other/../pkg.usdz", "example.com/packs/pkg.usdz"},
        {"/shared/./other/../pkg.usdz", "example.com/shared/pkg.usdz"},
        {"//other.example/./packs/../pkg.usdz", "other.example/pkg.usdz"},
        {"//[2001:db8::1]:8080/./packs/../pkg.usdz", "[2001:db8::1]:8080/pkg.usdz"},
    };
    for (const auto& entry : cases)
    {
        for (const auto inner : {"dir/../x.usd", "a//b.usd",
                 "nested.usdz[dir/../a//b.usd]", "dir/../x.usd?value=a/../b#part"})
        {
            const std::string packageSuffix = std::string("[") + inner + "]";
            const std::string reference = entry.outerReference + packageSuffix;
            const std::string expected = remoteUrl(entry.expectedOuter) + packageSuffix;
            requireEq(joinIdentifier(base, reference), expected,
                "hierarchical package reference preserves inner bytes: " + reference);
            requireEq(joinIdentifier(base + anchorArgs, reference), expected,
                "hierarchical package reference does not inherit anchor SDF args: " + reference);
            requireEq(joinIdentifier(base + anchorArgs, reference + referenceArgs),
                expected + referenceArgs,
                "hierarchical package reference preserves its SDF args outside brackets: " + reference);
        }
    }
    requireEq(
        joinIdentifier("example-custom://host/dir/root.usd", "../packs/./pkg.usdz[dir/../a//b.usd]"),
        "example-custom://host/packs/pkg.usdz[dir/../a//b.usd]",
        "non-core URL anchor normalizes the package outer path and preserves inner bytes");
}

void testPackageReferencesWithoutMembers()
{
    using namespace ovstorage::usd_resolver;
    const std::string anchorArgs = ":SDF_FORMAT_ARGS:target=anchor";
    const std::string referenceArgs = ":SDF_FORMAT_ARGS:k=v";
    struct ReferenceCase
    {
        const char* anchorInner;
        const char* reference;
    };
    const ReferenceCase cases[] = {
        {"root.usd", "."},
        {"root.usd", "a/.."},
        {"dir/root.usd", ".."},
        {"dir/root.usd", "../."},
        {"dir/root.usd", "a/../.."},
        {"nested.usdz[root.usd]", "."},
        {"nested.usdz[dir/root.usd]", ".."},
        {"nested.usdz[deeper.usdz[dir/root.usd]]", ".."},
    };
    for (const auto& entry : cases)
    {
        const std::string package = remoteUrl("example.com/pkg.usdz[") + entry.anchorInner + "]";
        const std::string reference = entry.reference;
        const std::string context = package + " with reference " + reference;
        requireEq(joinIdentifier(package + anchorArgs, reference), reference,
            "relative package root without a member stays unanchored: " + context);
        requireEq(joinIdentifier(package + anchorArgs, reference + referenceArgs),
            reference + referenceArgs,
            "unanchored relative package root preserves only reference SDF args: " + context);
        requireEq(joinIdentifier(package + anchorArgs, referenceArgs), referenceArgs,
            "args-only reference does not name or inherit a package member: " + package);
        requireEq(joinIdentifier(package + anchorArgs, ""), package + anchorArgs,
            "genuinely empty reference retains the package anchor and its SDF args: " + package);
    }
}

void testMdlIdentifiers()
{
    using namespace ovstorage::usd_resolver;
    require(!hasUriScheme("::base"), "built-in MDL module name is not a URI scheme");
    require(!isRemoteIdentifier("::base"), "built-in MDL module name is not remote storage");
    require(!hasUriScheme("::nvidia::core_definitions"), "namespaced MDL module is not a URI scheme");
    require(!isRemoteIdentifier("::nvidia::core_definitions"), "namespaced MDL module is not remote storage");

    require(isRemoteIdentifier(remoteUrl("example.com/materials/wood.mdl")), "remote MDL URL is remote storage");
    requireEq(
        normalizeIdentifier(remoteUrl("example.com/materials/../mdl/wood.mdl")),
        remoteUrl("example.com/mdl/wood.mdl"),
        "remote MDL URL normalizes like other remote assets");

    const auto package = parsePackageIdentifier(remoteUrl("example.com/assets/materials.usdz[materials/wood.mdl]"));
    require(package.isPackage, "MDL package path is a package identifier");
    require(package.valid, "MDL package path is valid");
    requireEq(package.outerAsset, remoteUrl("example.com/assets/materials.usdz"), "MDL package outer asset");
    requireEq(package.innerPath, "materials/wood.mdl", "MDL package inner path is preserved");
    requireEq(
        normalizeIdentifier(remoteUrl("example.com/assets/../materials.usdz[materials/wood.mdl]")),
        remoteUrl("example.com/materials.usdz[materials/wood.mdl]"),
        "MDL package normalization preserves inner MDL path");

    requireEq(
        joinIdentifier(remoteUrl("example.com/assets/scene/root.usd"), "../materials/wood.mdl"),
        remoteUrl("example.com/assets/materials/wood.mdl"),
        "relative MDL reference joins against containing remote USD asset");
    requireEq(
        joinIdentifier(remoteUrl("example.com/assets/pkg.usdz[scene/root.usd]"), "../materials/wood.mdl"),
        remoteUrl("example.com/assets/pkg.usdz[materials/wood.mdl]"),
        "relative MDL reference from package context stays inside package identifier");
}

void testLegacyPortableIdentifierCases()
{
    using namespace ovstorage::usd_resolver;

    requireEq(
        normalizeIdentifier(remoteUrl("example.com/assets/test%20test.usd")),
        remoteUrl("example.com/assets/test%20test.usd"),
        "raw percent-encoded bytes are preserved in remote paths");
    requireEq(
        joinIdentifier(remoteUrl("example.com/assets/root.usd"), "textures/test%20test.usd"),
        remoteUrl("example.com/assets/textures/test%20test.usd"),
        "raw percent-encoded bytes are preserved when joining relative references");

    require(!isRemoteIdentifier("anon:0x12345678910:test.testff"), "anonymous layer identifier is not remote storage");
    requireEq(
        normalizeIdentifier("anon:0x12345678910:test.testff"),
        "anon:0x12345678910:test.testff",
        "anonymous layer identifier passes through unchanged");
    requireEq(
        joinIdentifier(remoteUrl("example.com/assets/root.usd"), "anon:0x12345678910:test.testff"),
        "anon:0x12345678910:test.testff",
        "anonymous layer references are not anchored to remote parents");

    requireEq(identifierExtension(""), "", "empty identifier has no extension");
    requireEq(identifierExtension("something"), "", "extensionless identifier has no extension");
    requireEq(identifierExtension("file:something.usd"), "usd", "file URL extension is extracted");
    requireEq(identifierExtension(remoteUrl("example.com/assets/robot.usda")), "usda", "remote URL extension is extracted");
    requireEq(identifierExtension(remoteUrl("example.com/assets/model.abc")), "abc", "non-USD remote URL extension is extracted");
    requireEq(
        identifierExtension("anon:0x12345678910:test.testff"),
        "testff",
        "anonymous layer file-format extension is extracted");
    requireEq(
        identifierExtension(remoteUrl("example.com/assets/pkg.usdz[scene/root.usd]")),
        "usdz",
        "package identifier extension comes from the outer package");
    requireEq(
        identifierExtension(remoteUrl("example.com/assets/root.usd") + ":SDF_FORMAT_ARGS:target=default"),
        "usd",
        "extension extraction ignores SDF format argument suffix");
}

void testConservativeNormalizer()
{
    // The "conservative" normalizer invariant: only the path region of
    // a URI is touched. Scheme is lowercased, host is lowercased,
    // userinfo/port/IPv6-brackets/query/fragment/percent-escapes are
    // preserved byte-for-byte. All URI-shape assertions; the specific
    // scheme is the configured one.
    using namespace ovstorage::usd_resolver;

    // Query preserved verbatim; path still dot-segment normalized.
    requireEq(
        normalizeIdentifier(remoteUrl("host/path/./a.usd?v=1&x=2")),
        remoteUrl("host/path/a.usd?v=1&x=2"),
        "query string preserved; path dot-segments still collapsed");
    // Query with a dot-segment shape must NOT be re-normalized. The `..`
    // inside `?ref=..` is opaque to us; it belongs to the query producer.
    requireEq(
        normalizeIdentifier(remoteUrl("host/a.usd?ref=../b")),
        remoteUrl("host/a.usd?ref=../b"),
        "dot segments inside the query are not collapsed");

    // Fragment preserved; path still normalized.
    requireEq(
        normalizeIdentifier(remoteUrl("host/path/./a.usd#anchor")),
        remoteUrl("host/path/a.usd#anchor"),
        "fragment preserved; path dot-segments still collapsed");
    // Fragment containing a '?' — the '?' is part of the fragment, not a
    // query delimiter.
    requireEq(
        normalizeIdentifier(remoteUrl("host/a.usd#frag?not-query")),
        remoteUrl("host/a.usd#frag?not-query"),
        "'?' inside a fragment is not a query delimiter");

    // Query and fragment together.
    requireEq(
        normalizeIdentifier(remoteUrl("host/x/./y.usd?a=1#top")),
        remoteUrl("host/x/y.usd?a=1#top"),
        "both query and fragment preserved when present together");

    // Userinfo case preserved (host still lowercased).
    requireEq(
        normalizeIdentifier(remoteUrl("User:Pass@Host.Example.COM/path")),
        remoteUrl("User:Pass@host.example.com/path"),
        "userinfo case preserved verbatim; host lowercased");

    // IPv6 host with port preserved. NOTE: bracketed IPv6 authorities
    // confuse `parsePackageIdentifier` (which sees `[` and
    // scans for a matching `]`, then treats the trailing path as
    // "unexpected characters after package identifier" and returns
    // isPackage=true / valid=false). `normalizeIdentifierWithoutSdfArgs`
    // then treats that as opaque and returns the identifier verbatim,
    // which accidentally satisfies the "IPv6 host bytes preserved"
    // invariant but ALSO skips path normalization on IPv6-hosted URIs.
    // Fixing that would require touching the package parser, whose
    // load-bearing SDF-args interaction is documented by the
    // package-path investigation smoke. This test pins the current
    // externally-visible shape so a future package-parser fix cannot
    // silently regress the "host bytes preserved" invariant.
    requireEq(
        normalizeIdentifier(remoteUrl("[::1]:8080/path")),
        remoteUrl("[::1]:8080/path"),
        "IPv6 bracketed host and port preserved byte-for-byte");

    // Percent-escape case preserved in path.
    requireEq(
        normalizeIdentifier(remoteUrl("host/a%20b.usd")),
        remoteUrl("host/a%20b.usd"),
        "percent-escape bytes in path preserved (no case-fold of %20)");
    requireEq(
        normalizeIdentifier(remoteUrl("host/a%2Fb.usd?x=%3D")),
        remoteUrl("host/a%2Fb.usd?x=%3D"),
        "percent-escapes in both path and query preserved verbatim");

    // Authority-only shape (no path, no trailing slash) — no query/fragment.
    requireEq(
        normalizeIdentifier(remoteUrl("Host.Example.COM")),
        remoteUrl("host.example.com"),
        "authority-only URI: scheme+host lowercased");

    // Authority followed directly by query (empty path).
    requireEq(
        normalizeIdentifier(remoteUrl("Host.Example.COM?v=1")),
        remoteUrl("host.example.com?v=1"),
        "empty path with query preserved; host lowercased");

    // Authority followed directly by fragment (empty path).
    requireEq(
        normalizeIdentifier(remoteUrl("Host.Example.COM#top")),
        remoteUrl("host.example.com#top"),
        "empty path with fragment preserved; host lowercased");

    // Extension extraction ignores query.
    requireEq(
        identifierExtension(remoteUrl("host/a.usd?v=1")),
        "usd",
        "identifierExtension strips query before dot-search");
    // Extension extraction ignores fragment.
    requireEq(
        identifierExtension(remoteUrl("host/a.usd#x")),
        "usd",
        "identifierExtension strips fragment before dot-search");
    // No dot in the path even though query has one.
    requireEq(
        identifierExtension(remoteUrl("host/a?v=1.0")),
        "",
        "dot in query does not count as extension");
    // No dot in the path even though fragment has one.
    requireEq(
        identifierExtension(remoteUrl("host/a#v.1")),
        "",
        "dot in fragment does not count as extension");
    // No extension at all with a query.
    requireEq(
        identifierExtension(remoteUrl("host/a?v=1")),
        "",
        "extension is empty when path has no dot and query is present");
    // Extension with both query and fragment.
    requireEq(
        identifierExtension(remoteUrl("host/a.usd?v=1#x")),
        "usd",
        "identifierExtension strips both query and fragment");

    // Authority dots must never be treated as a file extension.
    // `identifierExtension` used to strip only query/fragment and then
    // run `find_last_of('.')` on `<scheme>://<authority>`, so an
    // authority-only URL with a dotted host returned the TLD (`"com"`).
    // The correct answer is the extension of the *path*, which is empty
    // when the path itself is empty.
    requireEq(
        identifierExtension(remoteUrl("assets.example.com?v=1")),
        "",
        "authority-only URL with query: dotted host is not an extension");
    requireEq(
        identifierExtension(remoteUrl("assets.example.com")),
        "",
        "authority-only URL without query: dotted host is not an extension");
    requireEq(
        identifierExtension(remoteUrl("assets.example.com/")),
        "",
        "authority + trailing slash: empty path segment has no extension");
    requireEq(
        identifierExtension(remoteUrl("assets.example.com#top")),
        "",
        "authority-only URL with fragment: dotted host is not an extension");
    requireEq(
        identifierExtension(remoteUrl("assets.example.com/a.usd?v=1")),
        "usd",
        "dotted host + real path: extension comes from the path (query stripped)");
    requireEq(
        identifierExtension(remoteUrl("assets.example.com/a.usd#anchor")),
        "usd",
        "dotted host + real path: extension comes from the path (fragment stripped)");
    requireEq(
        identifierExtension(remoteUrl("cdn.assets.example.co.uk/scene.usda")),
        "usda",
        "multi-dot host with real path: extension is the path extension");
    requireEq(
        identifierExtension(remoteUrl("cdn.assets.example.co.uk/")),
        "",
        "multi-dot host with empty path segment: still no extension");
}

void testDiagnosticRedaction()
{
    using namespace ovstorage::usd_resolver;

    requireEq(
        redactIdentifierForDiagnostics(
            "https://user:password@example.com/a%20b.usd?token=secret#private"),
        "https://example.com/a%20b.usd?<redacted>#<redacted>",
        "diagnostic identifiers remove userinfo and query/fragment values");
    requireEq(
        redactIdentifierForDiagnostics("https://[2001:db8::1]:8443/a.usd"),
        "https://[2001:db8::1]:8443/a.usd",
        "diagnostic identifiers preserve a non-sensitive IPv6 authority and path");
    requireEq(
        redactIdentifierForDiagnostics(
            "custom://user@host/pkg.usdz?signature=secret[scene/root.usd]"
            ":SDF_FORMAT_ARGS:target=private"),
        "custom://host/pkg.usdz?<redacted>[scene/root.usd]"
        ":SDF_FORMAT_ARGS:<redacted>",
        "diagnostic identifiers redact package outers and SDF arguments");
    requireEq(
        redactIdentifierForDiagnostics("custom:value?token=secret#private"),
        "custom:value?<redacted>#<redacted>",
        "diagnostic identifiers redact opaque-scheme query and fragment values");
    requireEq(
        redactIdentifierForDiagnostics("C:\\assets\\scene.usd"),
        "C:\\assets\\scene.usd",
        "diagnostic redaction leaves Windows paths unchanged");
    requireEq(
        redactIdentifierForDiagnostics(
            "../child.usd?X-Amz-Signature=relative-secret#private"),
        "../child.usd?<redacted>#<redacted>",
        "diagnostic redaction hides query and fragment values on relative identifiers");

    const std::string message =
        "request for 'https://alice:pw@example.com/a.usd?sig=012345#debug' "
        "redirected to s3://bucket/a.usd?credential=topsecret";
    const std::string redacted = redactDiagnosticMessage(message);
    require(redacted.find("alice") == std::string::npos,
        "diagnostic messages remove URI userinfo");
    require(redacted.find("012345") == std::string::npos,
        "diagnostic messages remove query values");
    require(redacted.find("topsecret") == std::string::npos,
        "diagnostic messages redact every URI token");
    require(redacted.find("https://example.com/a.usd?<redacted>#<redacted>")
            != std::string::npos,
        "diagnostic messages retain useful redacted URI structure");
    requireEq(
        redactDiagnosticMessage("backend failed without an address"),
        "backend failed without an address",
        "diagnostic messages preserve non-URI text");
    requireEq(
        redactDiagnosticMessage("GET '/scene.usda?X-Amz-Signature=test-signature' returned 404; retry?"),
        "GET '/scene.usda?<redacted>' returned 404; retry?",
        "diagnostic messages mask a signed request target and preserve the surrounding prose");
    requireEq(
        redactDiagnosticMessage("request=/scene.usda?X-Amz-Signature=test-signature returned 404"),
        "request=/scene.usda?<redacted> returned 404",
        "a request target in a log field retains its field name and path");
    requireEq(
        redactDiagnosticMessage("GET /O'Brien.usda?X-Amz-Signature=test'signature HTTP/1.1"),
        "GET /O'Brien.usda?<redacted> HTTP/1.1",
        "an apostrophe in an unquoted path or signature does not end the target");
    requireEq(
        redactDiagnosticMessage("request='/O'Brien.usda#private' returned 404"),
        "request='/O'Brien.usda#<redacted>' returned 404",
        "a quoted field preserves the apostrophe in its path and its closing quote");
    for (const std::string separator : { ";", ",", "|", "&", "||" })
    {
        const std::string request = "request='/foo:bar'" + separator;
        for (const auto& prefix : { request + "url=", request + "status=404" + separator + "url=" })
        {
            for (const std::string quote : { "", "'" })
            {
                requireEq(
                    redactDiagnosticMessage(prefix + quote + "https://alice:pw@example.com/scene.usda" + quote),
                    prefix + quote + "https://example.com/scene.usda" + quote,
                    "an adjacent URL field loses its userinfo in " + prefix + quote);
            }
        }
    }
    requireEq(
        redactDiagnosticMessage("https://o'brien:pw@host/x"),
        "https://host/x",
        "userinfo redaction includes an apostrophe in the username");
    requireEq(
        redactDiagnosticMessage("https://alice:pass#word@host/x"),
        "https://<redacted>",
        "a '#' in the password does not hide the userinfo from redaction");
    requireEq(
        redactDiagnosticMessage("could not open 'https://host?user=a@b.com&sig=SECRET': not_found"),
        "could not open 'https://<redacted> not_found",
        "an '@' in the query of a pathless URL does not remove the '?' and expose the query");
    requireEq(
        redactDiagnosticMessage("https://host?user=a@b.com&path=/x&sig=SECRET"),
        "https://<redacted>",
        "an ambiguous query stays redacted past a later slash");
    requireEq(
        redactDiagnosticMessage("https://host?next=a@b&to=s3://u:p@bucket/x?sig=SECRET tail"),
        "https://<redacted> tail",
        "a URL inside a redacted query is not scanned again");
    requireEq(
        redactDiagnosticMessage("https://host#frag=a@b&sig=SECRET"),
        "https://<redacted>",
        "an '@' in the fragment of a pathless URL does not expose the fragment");
    requireEq(
        redactDiagnosticMessage("https://alice:pw@host?sig=SECRET"),
        "https://host?<redacted>",
        "a query after the userinfo of a pathless URL keeps the host and redacts the query");
    requireEq(
        redactDiagnosticMessage("url='https://host';request='/O'Brien.usda?sig=secret'"),
        "url='https://host';request='/O'Brien.usda?<redacted>'",
        "a host-only URL leaves the next field's signed request target to the token scan");
    requireEq(
        redactDiagnosticMessage("url='https://host';cause='NoSuchBucket';principal=reader@example.org"),
        "url='https://example.org",
        "userinfo redaction runs through the last '@' before a slash or whitespace and over-redacts by design");
    requireEq(
        redactDiagnosticMessage("@omniverse://host/dir/a.usd@"),
        "@omniverse://host/dir/a.usd@",
        "USD asset delimiters preserve the host and path");
    requireEq(
        redactDiagnosticMessage("url='https://host';time=12:34:56"),
        "url='https://host';time=12:34:56",
        "a host-only URL preserves the adjacent time field");
    requireEq(
        redactDiagnosticMessage("url='https://host';cause='NoSuchBucket': HTTP 404"),
        "url='https://host';cause='NoSuchBucket': HTTP 404",
        "a provider cause with no later '@' survives userinfo redaction");
    requireEq(
        redactDiagnosticMessage("request='/part';version=2?sig=secret'"),
        "request='/part';version=2?<redacted>'",
        "an apostrophe and semicolon within the path preserve request-target redaction");
    requireEq(
        redactDiagnosticMessage("request='/part';version='2'?sig=secret#private' returned 404"),
        "request='/part';version='2'?<redacted>#<redacted>' returned 404",
        "a quoted matrix value preserves redaction of the following query and fragment");
    requireEq(
        redactDiagnosticMessage(
            "address:https://bob:password@example.com/a.usd?token=secret"),
        "address:https://example.com/a.usd?<redacted>",
        "diagnostic messages redact nested URI-shaped values without whitespace");
    requireEq(
        redactDiagnosticMessage(redacted),
        redacted,
        "diagnostic message redaction is idempotent");
}

} // namespace

int main()
{
    testUriSchemes();
    testSdfFormatArgs();
    testPackageIdentifiers();
    testStorageProviderIdentifier();
    testStorageWriteTargetIdentifier();
    testRemoteNormalization();
    testRelativeJoin();
    testHierarchicalReferenceAnchoring();
    testPackageAnchorPathSuffixes();
    testHierarchicalPackageReferences();
    testPackageReferencesWithoutMembers();
    testMdlIdentifiers();
    testLegacyPortableIdentifierCases();
    testConservativeNormalizer();
    testDiagnosticRedaction();

    if (g_failures != 0)
    {
        std::cerr << g_failures << " identifier test failure(s)\n";
        return EXIT_FAILURE;
    }

    std::cout << "identifier tests passed\n";
    return EXIT_SUCCESS;
}
