// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <filesystem>
#include <optional>
#include <string>
#include <vector>

namespace ovstorage::usd_resolver::capi
{

struct LoadedModule
{
    std::filesystem::path path;
    std::string name;
    const void* baseAddress;
};

std::vector<LoadedModule> loadedModules();
std::string normalizedModuleName(const std::string& name);
std::optional<std::filesystem::path> modulePathOf(const void* address);

// Returns an owned native loader handle, or nullptr with a diagnostic.
void* loadLibraryByFullPath(const std::filesystem::path& path, std::string& error);
void* findSymbol(void* library, const char* name);

} // namespace ovstorage::usd_resolver::capi
