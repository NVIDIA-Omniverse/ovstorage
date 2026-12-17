// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>

namespace ovstorage::usd_resolver::detail
{

// Check the C ABI's text requirements without depending on wrapper internals.
// Checkpoint text is optional: malformed text must not prevent the object write.
inline bool isValidWriteMessage(std::string_view message)
{
    if (message.empty())
        return false;
    for (std::size_t i = 0; i < message.size();)
    {
        const auto first = static_cast<unsigned char>(message[i++]);
        if (first == 0)
            return false;
        if (first < 0x80)
            continue;

        std::size_t remaining;
        std::uint32_t codePoint;
        std::uint32_t minimum;
        if (first >= 0xc2 && first <= 0xdf)
        {
            remaining = 1;
            codePoint = first & 0x1f;
            minimum = 0x80;
        }
        else if (first >= 0xe0 && first <= 0xef)
        {
            remaining = 2;
            codePoint = first & 0x0f;
            minimum = 0x800;
        }
        else if (first >= 0xf0 && first <= 0xf4)
        {
            remaining = 3;
            codePoint = first & 0x07;
            minimum = 0x10000;
        }
        else
            return false;

        if (remaining > message.size() - i)
            return false;
        while (remaining--)
        {
            const auto next = static_cast<unsigned char>(message[i++]);
            if ((next & 0xc0) != 0x80)
                return false;
            codePoint = (codePoint << 6) | (next & 0x3f);
        }
        if (codePoint < minimum || codePoint > 0x10ffff ||
            (codePoint >= 0xd800 && codePoint <= 0xdfff))
            return false;
    }
    return true;
}

} // namespace ovstorage::usd_resolver::detail
