// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "capi/json_subset.hpp"

#include <cstdlib>
#include <iostream>
#include <limits>

namespace
{

using ovstorage::usd_resolver::capi::JsonValue;
using ovstorage::usd_resolver::capi::parseJson;

void require(bool ok, const std::string& message)
{
    if (!ok)
    {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(EXIT_FAILURE);
    }
}

JsonValue parse(std::string_view text)
{
    JsonValue root;
    std::string error = "previous error";
    const bool ok = parseJson(text, root, error);
    require(ok, error);
    require(error.empty(), "successful parse clears the previous diagnostic");
    return root;
}

void reject(std::string_view text, std::size_t offset)
{
    JsonValue root{true};
    std::string error;
    require(!parseJson(text, root, error), "unexpectedly accepted " + std::string(text.substr(0, 80)));
    const auto prefix = "byte " + std::to_string(offset) + ": ";
    require(error.compare(0, prefix.size(), prefix) == 0 && error.size() > prefix.size(),
            "expected diagnostic at " + prefix + "got '" + error + "'");
    require(std::get<bool>(root.value), "failed parse preserves the previous result");
}

void testBuildInfo()
{
    const auto root = parse(R"({
  "extra": [true, false, null, [], {}],
  "openusd": {
    "build_id": "abcdef"
  },
  "runtime_files": {"plugin/plugInfo.json": "0123456789"},
  "schema_version": 1
})");
    const auto& members = std::get<JsonValue::Object>(root.value);
    require(members.size() == 4 && members.front().key == "extra" && members.back().key == "schema_version",
            "object keeps source order");
    const auto* usd = root.find("openusd");
    require(usd && usd->find("build_id"), "nested build_id present");
    const auto* id = usd->find("build_id")->asString();
    require(id && *id == "abcdef", "build_id string matches");
    const auto* schema = root.find("schema_version");
    require(schema && schema->asInteger() && *schema->asInteger() == 1, "schema_version integer matches");
    require(!root.find("absent") && !schema->asString() && !schema->find("key") && !usd->asInteger(),
            "lookup distinguishes missing members and incorrect types");
    const auto& extras = std::get<JsonValue::Array>(members.front().value.value);
    require(extras.size() == 5 && std::get<bool>(extras[0].value) && !std::get<bool>(extras[1].value)
                && std::holds_alternative<std::monostate>(extras[2].value)
                && std::get<JsonValue::Array>(extras[3].value).empty()
                && std::get<JsonValue::Object>(extras[4].value).empty(), "extra values retain their types");

    const auto unordered = parse(R"({"z":1,"a":2})");
    require(std::get<JsonValue::Object>(unordered.value).front().key == "z", "keys are never re-sorted");
}

void testStrings()
{
    const auto escaped = parse(R"("\"\\\/\b\f\n\r\t\u0000\u0041\u00e9\u20AC\uD83d\uDE03")");
    const std::string expected = std::string("\"\\/\b\f\n\r\t") + '\0' + u8"A\u00e9\u20ac\U0001f603";
    require(escaped.asString() && *escaped.asString() == expected, "all escapes decode to UTF-8 bytes");

    const std::string raw = u8"\u00e9\u20ac\U0001f603";
    const auto utf8 = parse("\"" + raw + "\"");
    require(utf8.asString() && *utf8.asString() == raw, "raw UTF-8 bytes are preserved");

    reject(R"("\x")", 2);
    reject("\"\\", 2);
    reject("\"a\nb\"", 2);
    reject(std::string("\"a\0b\"", 5), 2);
    reject(R"("\u12xy")", 5);
    reject(R"("\uDc00")", 2);
    reject(R"("\uD800")", 7);
    reject(R"("\uD800\uE000")", 9);
    reject("\"\x80\"", 1);
    reject("\"\xc0\xaf\"", 1);
    reject("\"\xe0\x80\x80\"", 2);
    reject("\"\xed\xa0\x80\"", 2);
    reject("\"\xf0\x80\x80\x80\"", 2);
    reject("\"\xf4\x90\x80\x80\"", 2);
    reject("\"\xf5\x80\x80\x80\"", 1);
    reject("\"\xc3x\"", 2);
    reject("\"\xe2\x82", 3);
}

void testGrammar()
{
    const auto maximum = parse(" \t\r\n18446744073709551615\n");
    require(maximum.asInteger() && *maximum.asInteger() == std::numeric_limits<std::uint64_t>::max(),
            "uint64 maximum parses exactly");
    require(*parse("0").asInteger() == 0, "zero parses exactly");

    reject("-1", 0);
    reject("+1", 0);
    reject("01", 1);
    reject("1.0", 1);
    reject("[2e3]", 2);
    reject("1E-3", 1);
    reject("18446744073709551616", 0);
    reject(R"({"a":1,"a":2})", 7);
    reject(R"({"a":1,"\u0061":2})", 7);
    reject(u8"{\"\u00e9\":0,\"\\u00e9\":1}", 8);
    reject("null \ttrue", 6);
    reject(std::string("[]\0", 3), 2);
    reject("", 0);
    reject("   ", 3);
    reject("fals", 4);
    reject("Null", 0);
    reject("\"abc", 4);
    reject(R"("\u123)", 6);
    reject("[1", 2);
    reject("[1,]", 3);
    reject("[1 2]", 3);
    reject("{\"k\"", 4);
    reject("{\"k\":", 5);
    reject("{\"k\":0,}", 7);
}

void testLimits()
{
    // Mix arrays and objects so the depth limit counts them together.
    std::string prefix;
    std::string suffix;
    for (unsigned i = 0; i < 16; ++i)
    {
        prefix += R"([{"key":)";
        suffix += "}]";
    }
    parse(prefix + "null" + suffix);
    reject(prefix + "[]" + suffix, prefix.size());
    reject(prefix + "{}" + suffix, prefix.size());

    constexpr std::size_t limit = 1024 * 1024;
    std::string padded(limit - 1, ' ');
    padded += '0';
    parse(padded);
    padded += '\n';
    reject(padded, limit);
}

} // namespace

int main()
{
    testBuildInfo();
    testStrings();
    testGrammar();
    testLimits();
    return EXIT_SUCCESS;
}
