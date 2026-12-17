// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <variant>
#include <vector>

namespace ovstorage::usd_resolver::capi
{

struct JsonMember;

struct JsonValue
{
    using Object = std::vector<JsonMember>;
    using Array = std::vector<JsonValue>;
    std::variant<std::monostate, Object, Array, std::string, std::uint64_t, bool> value;

    // A missing member or a type mismatch returns nullptr.
    const JsonValue* find(std::string_view key) const;
    const std::string* asString() const;
    const std::uint64_t* asInteger() const;
};

struct JsonMember
{
    std::string key;
    JsonValue value;
};

// On failure, out retains its value and error includes a zero-based byte offset.
bool parseJson(std::string_view text, JsonValue& out, std::string& error);

} // namespace ovstorage::usd_resolver::capi
