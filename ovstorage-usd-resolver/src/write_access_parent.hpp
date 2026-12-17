// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <optional>
#include <string>
#include <string_view>

namespace ovstorage::usd_resolver::detail
{

// Derive only a URI path parent. Query/fragment data belongs to the original
// object, not its ancestors. Route containment is checked separately through
// ovstorage so equivalent URI spellings retain the provider's meaning.
inline std::optional<std::string> parentWriteAccessPrefix(std::string_view address)
{
    const auto schemeEnd = address.find(':');
    if (schemeEnd == std::string_view::npos)
    {
        return std::nullopt;
    }
    const auto suffix = address.find_first_of("?#", schemeEnd + 1);
    const auto pathEnd = suffix == std::string_view::npos ? address.size() : suffix;
    const auto pathStart = address.substr(schemeEnd + 1, 2) == "//"
        ? address.find('/', schemeEnd + 3) : schemeEnd + 1;
    if (pathStart == std::string_view::npos || pathStart >= pathEnd
        || address[pathStart] != '/' || pathEnd - pathStart <= 1)
    {
        return std::nullopt;
    }
    const auto last = address[pathEnd - 1] == '/' ? pathEnd - 2 : pathEnd - 1;
    const auto slash = address.rfind('/', last);
    return std::string(address.substr(0, slash + 1));
}

} // namespace ovstorage::usd_resolver::detail
