// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "build_info.hpp"
#include "json_subset.hpp"

#include <algorithm>
#include <fstream>
#include <utility>

namespace ovstorage::usd_resolver::capi
{
namespace
{
namespace fs = std::filesystem;

bool fail(const fs::path& path, const std::string& reason, std::string& error)
{
    error = path.u8string() + ": " + reason + ". Expected layout: <runtime>/build-info.json, "
            "<runtime>/lib/<core>, <runtime>/lib/<plug-in>, <runtime>/plugin/plugInfo.json";
    return false;
}

bool readManifest(const fs::path& path, JsonValue& document, std::string& error)
{
    // Bound the allocation before reading, using parseJson's input limit.
    std::error_code ec;
    const auto size = fs::file_size(path, ec);
    if (ec)
        return fail(path, "cannot read manifest: " + ec.message(), error);
    if (size > 1024 * 1024)
        return fail(path, "manifest exceeds the 1 MiB JSON limit", error);
    std::ifstream stream(path, std::ios::binary);
    std::string bytes(static_cast<std::size_t>(size), '\0');
    if (!stream.read(bytes.data(), static_cast<std::streamsize>(size)) ||
        stream.peek() != std::char_traits<char>::eof())
        return fail(path, "could not read complete manifest", error);

    std::string reason;
    if (!parseJson(bytes, document, reason))
        return fail(path, reason, error);
    return true;
}

const std::uint64_t* integerField(const JsonValue& object, const char* key)
{
    const auto* field = object.find(key);
    return field ? field->asInteger() : nullptr;
}

bool readString(const JsonValue& object, const char* key, std::string& value)
{
    const auto* field = object.find(key);
    if (!field || !field->asString())
        return false;
    value = *field->asString();
    return true;
}

bool validRelativePath(const std::string& name, const fs::path& path)
{
    // Manifest paths are portable, so also recognize Windows drives on POSIX.
    const bool drive = name.size() >= 2 && name[1] == ':' &&
        ((name[0] >= 'a' && name[0] <= 'z') || (name[0] >= 'A' && name[0] <= 'Z'));
    return !name.empty() && !drive && name.find('\\') == std::string::npos && !path.has_root_path() &&
           std::find(path.begin(), path.end(), "..") == path.end();
}
} // namespace

bool readRuntimeBuildInfo(const fs::path& core, BuildInfo& out, std::string& error)
{
    if (!core.is_absolute())
        return fail(core, "expected an absolute loader path for the core library", error);
    if (core.filename().empty() || core.parent_path().filename() != "lib")
        return fail(core, "expected the core library in lib/", error);

    BuildInfo info;
    info.runtimeDirectory = core.parent_path().parent_path();
    const auto manifest = info.runtimeDirectory / "build-info.json";
    JsonValue document;
    if (!readManifest(manifest, document, error))
        return false;

    const auto* schema = integerField(document, "schema");
    if (!schema || *schema != 1)
        return fail(manifest, "expected schema 1", error);
    const auto* apiVersion = integerField(document, "api_version");
    if (!apiVersion || *apiVersion != 1)
        return fail(manifest, "expected api_version 1", error);
    info.apiVersion = *apiVersion;

    const auto* usd = document.find("openusd");
    if (!usd || !readString(*usd, "package", info.openusdPackage) ||
        !readString(*usd, "version", info.openusdVersion) ||
        !readString(*usd, "library_name", info.openusd.name) ||
        !readString(*usd, "build_id", info.openusd.buildId))
        return fail(manifest, "expected openusd object with package, version, library_name and build_id strings", error);

    const auto* layout = usd->find("layout");
    if (layout && (!layout->asString() || (*layout->asString() != "split" && *layout->asString() != "monolithic")))
        return fail(manifest, "expected openusd.layout to be split or monolithic", error);
    std::string flavour;
    const bool legacySplit = !layout && readString(document, "flavour", flavour) && flavour == "kit-stock";
    if (legacySplit)
        return fail(manifest, "split Kit runtime needs openusd.layout and openusd.ar", error);
    const bool split = layout && *layout->asString() == "split";
#if defined(OVS_USD_RESOLVER_REQUIRE_SPLIT_AR)
    if (!split)
        return fail(manifest, "this core requires openusd.layout split and openusd.ar", error);
#endif
    const auto* ar = usd->find("ar");
    if (split)
    {
        OpenUsdLibrary library;
        if (!ar || !readString(*ar, "library_name", library.name) || library.name.empty() ||
            !readString(*ar, "build_id", library.buildId) || library.buildId.empty() || library.name == info.openusd.name)
            return fail(manifest, "expected openusd.ar with a distinct library_name and a build_id", error);
        info.openusdAr = std::move(library);
    }
    else if (ar)
        return fail(manifest, "openusd.ar requires openusd.layout split", error);

    const auto* storage = document.find("ovstorage");
    if (!storage || !readString(*storage, "version", info.ovstorageVersion))
        return fail(manifest, "expected ovstorage.version string", error);
    const auto* pluginAbi = integerField(*storage, "plugin_abi");
    if (!pluginAbi)
        return fail(manifest, "expected ovstorage.plugin_abi integer", error);
    info.ovstoragePluginAbi = *pluginAbi;

    const auto* files = document.find("runtime_files");
    const auto* entries = files ? std::get_if<JsonValue::Array>(&files->value) : nullptr;
    if (!entries)
        return fail(manifest, "expected runtime_files array", error);
    std::error_code ec;
    for (const auto& entry : *entries)
    {
        std::string name;
        if (!readString(entry, "path", name))
            return fail(manifest, "expected runtime_files entry with a path string", error);
        if (const auto nul = name.find('\0'); nul != std::string::npos)
            return fail(manifest, "runtime_files path contains a NUL byte after '" + name.substr(0, nul) + "'", error);
        const auto path = fs::u8path(name);
        if (!validRelativePath(name, path))
            return fail(manifest, "invalid relative runtime_files path '" + name + "'", error);

        const auto file = info.runtimeDirectory / path;
        if (!fs::is_regular_file(file, ec))
            return fail(file, "missing or not a regular runtime file", error);
        // A relative spelling can still leave the tree through a symlink.
        const auto relative = fs::relative(file, info.runtimeDirectory, ec);
        if (ec || relative.empty() || *relative.begin() == "..")
            return fail(file, "runtime file does not resolve under the runtime directory", error);
        info.runtimeFiles.push_back(std::move(name));
    }

    out = std::move(info);
    error.clear();
    return true;
}

} // namespace ovstorage::usd_resolver::capi
