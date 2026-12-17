// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <optional>
#include <string>

namespace ovstorage::usd_resolver::detail
{

// Snapshot the thread override if engaged, otherwise the process default.
// An empty string yields nullopt. Implementation-only: not exported.
std::optional<std::string> effectiveWriteMessage();

} // namespace ovstorage::usd_resolver::detail
