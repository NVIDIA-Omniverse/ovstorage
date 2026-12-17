// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <filesystem>
#include <string>

namespace ovstorage::usd_resolver::capi
{

struct LoadedModule;

struct BuildIdentityResult
{
    std::string identity;
    std::string reason;
};

// Returns an empty identity if the file records none. I/O errors carry a reason.
BuildIdentityResult readBuildIdentity(const std::filesystem::path& path);

// Read the mapped ELF notes or the file proven to back the loaded Windows image.
BuildIdentityResult readLoadedBuildIdentity(const LoadedModule& module);

} // namespace ovstorage::usd_resolver::capi
