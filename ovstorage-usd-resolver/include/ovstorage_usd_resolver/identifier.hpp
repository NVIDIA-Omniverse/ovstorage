// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "ovstorage_usd_resolver/export.hpp"

#include <optional>
#include <string>
#include <string_view>

namespace ovstorage::usd_resolver
{

struct SdfFormatArgsSplit
{
    std::string assetPath;
    std::string suffix;
    bool hasArgs = false;
};

struct PackageIdentifier
{
    bool isPackage = false;
    bool valid = true;
    std::string outerAsset;
    std::string innerPath;
    std::string error;
};

OVS_USD_RESOLVER_CORE_API bool hasUriScheme(std::string_view identifier);
OVS_USD_RESOLVER_CORE_API std::string uriScheme(std::string_view identifier);
OVS_USD_RESOLVER_CORE_API bool isRemoteIdentifier(std::string_view identifier);

OVS_USD_RESOLVER_CORE_API SdfFormatArgsSplit splitSdfFormatArgs(std::string_view identifier);
OVS_USD_RESOLVER_CORE_API PackageIdentifier parsePackageIdentifier(std::string_view identifier);

// Return the identifier understood by a storage provider: SDF format
// arguments and package-inner paths are removed, leaving the outer object.
OVS_USD_RESOLVER_CORE_API std::string storageProviderIdentifier(std::string_view identifier);

// Return the canonical whole-object target for a storage write. SDF format
// arguments do not identify a distinct provider object and are removed.
// Package-inner identifiers cannot be represented by a whole-object PUT and
// return nullopt; callers write the outer package only by naming it directly.
OVS_USD_RESOLVER_CORE_API std::optional<std::string> storageWriteTargetIdentifier(std::string_view identifier);

OVS_USD_RESOLVER_CORE_API std::string normalizeIdentifier(std::string_view identifier);

// Resolve URI references against URL-shaped (<scheme>://) anchors using RFC
// 3986 section 5.2 component inheritance and the existing path normalization,
// including collapsing repeated path slashes, regardless of whether the scheme
// is advertised. Percent escapes stay intact.
// References with their own scheme are only normalized. Non-package scheme-less
// paths, Windows drive-letter paths, and opaque-scheme anchors also only
// normalize the reference. Non-package file:// anchors follow the URL-shaped
// rule without granting resolver ownership of file. Path-absolute anchors with
// no authority (`<scheme>:/path`, such as `file:/x`) follow the same rule and
// keep that form; a network-path reference (`//host/x`) against one is only
// normalized. Valid package anchors
// preserve the package and join paths against its innermost member. Relative
// joins may retain leading '..' segments; member containment is not guaranteed.
// Root-relative paths start at that package's root and clamp parent traversal.
// In package path references, '?' and '#' are member-path bytes; following
// slashes and dot segments also participate in path normalization.
// For valid package anchors, references naming only the root, references
// containing only SDF arguments, and '//', '?' and '#' references are only
// normalized. Valid package references from URL anchors resolve only their outer
// asset; the inner identifier is preserved byte-for-byte. Package validity is
// determined by parsePackageIdentifier; malformed package-shaped text has no
// such preservation guarantee. Reference SDF arguments are preserved and anchor
// arguments are not inherited. Against a non-package URL anchor, a
// reference containing only SDF arguments inherits the anchor path and query,
// drops its fragment, and keeps only the reference arguments.
// An empty reference is the exception: it returns the normalized anchor,
// including its fragment and SDF arguments.
OVS_USD_RESOLVER_CORE_API std::string joinIdentifier(std::string_view baseIdentifier, std::string_view assetPath);
OVS_USD_RESOLVER_CORE_API std::string identifierExtension(std::string_view identifier);

// Return an identifier suitable for passive diagnostics. URI userinfo is
// removed, query and fragment values are replaced with markers, and SDF format
// arguments are hidden. The result is for display only and must never be sent
// to a storage provider.
OVS_USD_RESOLVER_CORE_API std::string redactIdentifierForDiagnostics(std::string_view identifier);

// Redact URI-shaped tokens and query/fragment values in origin-form HTTP
// request targets in a diagnostic message. Preserve surrounding prose.
OVS_USD_RESOLVER_CORE_API std::string redactDiagnosticMessage(std::string_view message);

} // namespace ovstorage::usd_resolver
