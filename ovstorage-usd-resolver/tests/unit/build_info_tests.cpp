// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "capi/build_info.hpp"
#include "platform.hpp"

#include <fstream>
#include <iostream>
#include <stdexcept>

namespace
{
namespace fs = std::filesystem;
using ovstorage::usd_resolver::capi::BuildInfo;
using ovstorage::usd_resolver::capi::readRuntimeBuildInfo;

const std::string goodManifest = R"({
    "schema": 1,
    "api_version": 1,
    "openusd": {"package":"kit.test","version":"25.11","library_name":"usd","build_id":"elf:abcd"},
    "ovstorage": {"version":"0.5","plugin_abi":42},
    "runtime_files": [{"path":"lib/core","sha256":"ignored"},{"path":"lib/plug"},{"path":"plugin/plugInfo.json"}],
    "future": {"enabled":true}
})";

void require(bool condition, const std::string& message)
{
    if (!condition)
        throw std::runtime_error(message);
}

void write(const fs::path& path, const std::string& bytes)
{
    std::ofstream stream(path, std::ios::binary);
    stream << bytes;
    stream.close();
    require(stream.good(), "failed to write " + path.u8string());
}

struct ScratchDirectory
{
    fs::path path = fs::current_path() /
        ("build-info-reader-" + std::to_string(ovstorage::usd_resolver::detail::processId()));

    ScratchDirectory() { require(fs::create_directory(path), "could not create fresh scratch directory"); }
    ~ScratchDirectory()
    {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }
};

void reject(const fs::path& core, const fs::path& expectedPath, const std::string& detail)
{
    BuildInfo info;
    info.openusd.buildId = "previous";
    std::string error;
    require(!readRuntimeBuildInfo(core, info, error), "accepted invalid build info for " + detail);
    require(info.openusd.buildId == "previous", "failure replaced the previous BuildInfo");
    require(error.find(expectedPath.u8string()) != std::string::npos && error.find(detail) != std::string::npos,
            "expected " + expectedPath.u8string() + " and '" + detail + "' in: " + error);
    for (const auto* part : {"<runtime>/build-info.json", "<runtime>/lib/<core>",
                             "<runtime>/lib/<plug-in>", "<runtime>/plugin/plugInfo.json"})
        require(error.find(part) != std::string::npos, "missing expected layout in: " + error);
}

std::string change(const std::string& from, const std::string& to)
{
    auto manifest = goodManifest;
    manifest.replace(manifest.find(from), from.size(), to);
    return manifest;
}

void testReader()
{
    ScratchDirectory scratch;
    const auto runtime = scratch.path / "runtime";
    const auto core = runtime / "lib" / "core";
    const auto manifest = runtime / "build-info.json";
    fs::create_directories(core.parent_path());
    fs::create_directory(runtime / "plugin");
    write(core, "core");
    write(runtime / "lib/plug", "plugin");
    write(runtime / "plugin/plugInfo.json", "{}");

    const auto misplaced = runtime / "core";
    reject(misplaced, misplaced, "lib/");
    reject(core, manifest, "manifest");
    write(manifest, goodManifest);
    const auto relativeCore = fs::relative(core, fs::current_path());
    reject(relativeCore, relativeCore, "absolute loader path");
    BuildInfo info;
    std::string error = "stale error";
    const bool ok = readRuntimeBuildInfo(core, info, error);
    require(ok && error.empty(), "valid manifest failed: " + error);
    require(info.runtimeDirectory == runtime && info.apiVersion == 1 && info.openusdPackage == "kit.test" &&
            info.openusdVersion == "25.11" && info.openusd.name == "usd" && info.openusd.buildId == "elf:abcd" &&
            info.ovstorageVersion == "0.5" && info.ovstoragePluginAbi == 42, "incorrect build info");
    require(info.runtimeFiles == std::vector<std::string>{"lib/core", "lib/plug", "plugin/plugInfo.json"},
            "incorrect runtime file list");

    require(!info.openusdAr, "legacy monolithic manifest unexpectedly requires Ar");
    const auto ar = R"("layout":"split","ar":{"library_name":"ar","build_id":"elf:1234"},"package")";
    write(manifest, change(R"("package")", ar));
    require(readRuntimeBuildInfo(core, info, error) && info.openusdAr &&
            info.openusdAr->name == "ar" && info.openusdAr->buildId == "elf:1234", "incorrect split library info");

    write(manifest, "{");
    reject(core, manifest, "byte");
    const auto rejectChange = [&](const std::string& from, const std::string& to, const std::string& detail) {
        write(manifest, change(from, to));
        reject(core, manifest, detail);
    };
    rejectChange(R"("schema": 1)", R"("schema": 2)", "schema");
    rejectChange(R"("api_version": 1)", R"("api_version": 2)", "api_version");
    rejectChange(R"("package")", R"("other")", "openusd");
    rejectChange(R"("package")", R"("layout":"split","package")", "openusd.ar");
    rejectChange(R"("package")", R"("layout":"split","ar":{"library_name":"ar"},"package")", "build_id");
    rejectChange(R"("package")", R"("layout":"split","ar":{"library_name":"usd","build_id":"wrong"},"package")",
                 "distinct library_name");
    rejectChange(R"("package")", R"("layout":"monolithic","ar":{},"package")", "openusd.ar");
    rejectChange(R"("package")", R"("layout":"other","package")", "openusd.layout");
    rejectChange(R"("schema")", R"("flavour":"kit-stock","schema")", "openusd.layout");
    rejectChange(R"("elf:abcd")", "42", "build_id");
    rejectChange(R"("0.5")", "false", "ovstorage.version");
    rejectChange("42", R"("42")", "plugin_abi");
    rejectChange(R"("runtime_files")", R"("files")", "runtime_files");
    rejectChange(R"({"path":"lib/plug"})", R"("lib/plug")", "path");
    for (const auto* path : {"lib/../lib/core", "/lib/core", "C:/lib/core"})
        rejectChange("lib/core", path, path);
    rejectChange("lib/core", R"(lib\\core)", R"(lib\core)");
    rejectChange("lib/core", R"(lib/core\u0000suffix)", "NUL");

    write(manifest, change("lib/core", "plugin"));
    reject(core, runtime / "plugin", "regular");
#ifndef _WIN32
    // Windows does not grant all test processes permission to create symlinks.
    write(scratch.path / "outside", "outside");
    fs::create_symlink(scratch.path / "outside", runtime / "link");
    write(manifest, change("lib/core", "link"));
    reject(core, runtime / "link", "runtime directory");
#endif
    fs::remove(runtime / "lib/plug");
    fs::remove(runtime / "plugin/plugInfo.json");
    write(manifest, goodManifest);
    reject(core, runtime / "lib/plug", "missing");
}
} // namespace

int main()
try
{
    testReader();
    return 0;
}
catch (const std::exception& e)
{
    std::cerr << e.what() << '\n';
    return 1;
}
