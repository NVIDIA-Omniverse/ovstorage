// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include <cstdlib>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>

namespace
{

int g_failures = 0;

std::string readTextFile(const char* path)
{
    std::ifstream stream(path);
    if (!stream)
    {
        ++g_failures;
        std::cerr << "FAIL: could not open " << path << '\n';
        return {};
    }

    std::ostringstream buffer;
    buffer << stream.rdbuf();
    return buffer.str();
}

bool contains(const std::string& text, const std::string& needle)
{
    return text.find(needle) != std::string::npos;
}

std::size_t countOccurrences(const std::string& text, const std::string& needle)
{
    std::size_t count = 0;
    std::size_t offset = 0;

    while ((offset = text.find(needle, offset)) != std::string::npos)
    {
        ++count;
        offset += needle.size();
    }

    return count;
}

void require(bool condition, const std::string& message)
{
    if (!condition)
    {
        ++g_failures;
        std::cerr << "FAIL: " << message << '\n';
    }
}

// The body of one type's declaration: the text between the braces after
// `"<typeName>":`. Type declarations hold no nested objects. Empty when the
// type is not declared.
std::string typeDeclaration(const std::string& text, const std::string& typeName)
{
    const auto key = text.find("\"" + typeName + "\":");
    if (key == std::string::npos)
    {
        return {};
    }
    const auto open = text.find('{', key);
    const auto close = text.find('}', open);
    if (open == std::string::npos || close == std::string::npos)
    {
        return {};
    }
    return text.substr(open + 1, close - open - 1);
}

void validatePlugInfo(const std::string& text, const std::string& label)
{
    require(contains(text, "\"Plugins\""), label + " declares OpenUSD plugin list");
    require(contains(text, "\"Types\""), label + " declares plugin types");
    require(countOccurrences(text, "\"OvStorageUsdResolver\"") == 0, label + " omits the URI resolver type");
    require(
        countOccurrences(text, "\"OvStorageUsdPrimaryResolver\"") == 1,
        label + " declares exactly one primary resolver type");
    require(countOccurrences(text, "\"bases\"") == 1, label + " declares exactly one resolver base list");
    require(!contains(text, "uriSchemes"), label + " omits uriSchemes");
    require(!contains(text, "OVS_USD_RESOLVER_URI_SCHEMES"), label + " omits the removed build option");

    const std::string primaryType = typeDeclaration(text, "OvStorageUsdPrimaryResolver");
    require(
        contains(primaryType, "\"bases\": [ \"ArResolver\" ]"),
        label + " declares the primary type's ArResolver base");
    require(
        contains(primaryType, "\"implementsContexts\": true"),
        label + " advertises the primary type's implemented context support");
    require(
        contains(primaryType, "\"implementsScopedCaches\": true"),
        label + " advertises the primary type's scoped cache support");

    require(!contains(text, "\"implementsPrimaryResolver\""), label + " does not advertise primary-resolver mode");
    require(!contains(text, "\"resolverPriority\""), label + " does not advertise primary-resolver priority");
    require(contains(text, "\"LibraryPath\""), label + " has a LibraryPath entry");
    require(contains(text, "\"Type\": \"library\""), label + " is a library plugin");
}

} // namespace

int main()
{
    validatePlugInfo(readTextFile(OVS_USD_RESOLVER_PLUG_INFO_TEMPLATE), "template plugInfo");
    validatePlugInfo(readTextFile(OVS_USD_RESOLVER_PLUG_INFO_CONFIGURED), "configured plugInfo");

    if (g_failures != 0)
    {
        std::cerr << g_failures << " plugInfo test failure(s)\n";
        return EXIT_FAILURE;
    }

    std::cout << "plugInfo tests passed\n";
    return EXIT_SUCCESS;
}
