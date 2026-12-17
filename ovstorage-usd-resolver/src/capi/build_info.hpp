// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>
#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace ovstorage::usd_resolver::capi
{

struct OpenUsdLibrary
{
    std::string name;
    std::string buildId;
};

struct BuildInfo
{
    std::filesystem::path runtimeDirectory;
    std::string openusdPackage;
    std::string openusdVersion;
    OpenUsdLibrary openusd;
    std::optional<OpenUsdLibrary> openusdAr;
    std::string ovstorageVersion;
    std::uint64_t ovstoragePluginAbi = 0;
    std::uint64_t apiVersion = 0;
    std::vector<std::string> runtimeFiles;
};

// On failure, out retains its previous value.
bool readRuntimeBuildInfo(const std::filesystem::path& coreLibraryPath, BuildInfo& out, std::string& error);

} // namespace ovstorage::usd_resolver::capi
