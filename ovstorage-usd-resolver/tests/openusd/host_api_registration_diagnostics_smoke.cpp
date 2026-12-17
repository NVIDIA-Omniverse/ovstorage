// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Host-owned stack API: registration diagnostics. One scenario per process,
// because OpenUSD's resolver is a process-wide singleton.

#include "ovstorage_usd_resolver/openusd_host.hpp"

#include "support/platform.hpp"

#include <pxr/pxr.h>
#include <pxr/base/plug/registry.h>
#include <pxr/usd/ar/resolver.h>

#include <algorithm>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <string>

PXR_NAMESPACE_USING_DIRECTIVE

namespace
{

namespace ovsr = ovstorage::usd_resolver;

int g_failures = 0;

void require(bool condition, const std::string& message)
{
    if (!condition)
    {
        ++g_failures;
        std::cerr << "FAIL: " << message << '\n';
    }
    else
    {
        std::cout << "PASS: " << message << '\n';
    }
}

bool contains(const std::string& haystack, const std::string& needle)
{
    return haystack.find(needle) != std::string::npos;
}

// A plugInfo.json for one library plugin, never built, declaring `typesJson`.
void writePlugInfo(const std::filesystem::path& directory, const std::string& pluginName, const std::string& typesJson)
{
    std::filesystem::create_directories(directory);
    std::ofstream stream(directory / "plugInfo.json", std::ios::binary | std::ios::trunc);
    stream << "{\n"
              "  \"Plugins\": [\n"
              "    {\n"
              "      \"Info\": { \"Types\": " << typesJson << " },\n"
              "      \"LibraryPath\": \"libovs_test_resolver_not_built.so\",\n"
              "      \"Name\": \"" << pluginName << "\",\n"
              "      \"ResourcePath\": \".\",\n"
              "      \"Root\": \".\",\n"
              "      \"Type\": \"library\"\n"
              "    }\n"
              "  ]\n"
              "}\n";
}

void writePrimaryPlugInfo(const std::filesystem::path& directory, const std::string& pluginName)
{
    writePlugInfo(directory, pluginName,
        "{ \"" + std::string(ovsr::kPrimaryResolverTypeName) + "\": { \"bases\": [ \"ArResolver\" ] } }");
}

void registrationDiagnostics(const std::string& resources, const std::filesystem::path& scratch)
{
    const auto unregistered = ovsr::verifyResolverDispatch();
    require(unregistered.code == ovsr::StorageErrorCode::Unavailable
            && contains(unregistered.message, "registerResolverPlugin"),
        "an unregistered primary resolver prompts registration: " + unregistered.message);

    // A host that opened something through OpenUSD before wiring the resolver.
    ArSetPreferredResolver("ArDefaultResolver");
    (void)ArGetResolver();

    const auto late = ovsr::registerResolverPlugin(resources, /*verifyDispatch=*/true);
    require(late.code == ovsr::StorageErrorCode::Unavailable,
        "registration after the first ArGetResolver() is reported as Unavailable");
    require(contains(late.message, "ArDefaultResolver") && contains(late.message, ovsr::kPrimaryResolverTypeName)
            && contains(late.message, "ArSetPreferredResolver") && contains(late.message, "before the first ArGetResolver()"),
        "the diagnostic names both types and the startup ordering: " + late.message);

    const auto deferred = ovsr::registerResolverPlugin(resources, /*verifyDispatch=*/false);
    require(deferred.ok(), "registration itself succeeds when the dispatch check is deferred");
    ArSetPreferredResolver(ovsr::kPrimaryResolverTypeName);
    const auto verified = ovsr::verifyResolverDispatch();
    require(verified.code == ovsr::StorageErrorCode::Unavailable,
        "verifyResolverDispatch reports the same late registration");

    // The resolver plugin is registered, but not from these directories.
    std::filesystem::create_directories(scratch / "empty");
    const auto empty = ovsr::registerResolverPlugin(ovsr::test_support::pathToUtf8(scratch / "empty"), false);
    require(empty.code == ovsr::StorageErrorCode::InvalidArgument,
        "a directory without the resolver plugin is InvalidArgument even though another directory registered it");
    require(contains(empty.message, "already registered"),
        "the diagnostic says where the registered plugin came from: " + empty.message);
    writePrimaryPlugInfo(scratch / "copy", ovsr::kResolverPluginName);
    const auto copy = ovsr::registerResolverPlugin(ovsr::test_support::pathToUtf8(scratch / "copy"), false);
    require(copy.code == ovsr::StorageErrorCode::InvalidArgument,
        "a second copy of the resolver plugin, which OpenUSD ignores, is InvalidArgument");
    const auto notUtf8 = ovsr::registerResolverPlugin("\xff\xfe-not-utf-8", false);
    require(notUtf8.code == ovsr::StorageErrorCode::InvalidArgument,
        "a directory that is not valid UTF-8 is InvalidArgument, not an exception");
    require(ovsr::registerResolverPlugin(resources, false).ok(),
        "registering the plugin's own directory again still succeeds");
}

void competitorBeforeVerify(const std::string& resources, const std::filesystem::path& scratch)
{
    require(ovsr::registerResolverPlugin(resources, /*verifyDispatch=*/false).ok(),
        "registration with the dispatch check deferred succeeds");

    // The ovstorage plugin claims no URI schemes, so another resolver can claim s3.
    writePlugInfo(scratch / "competitor", "ovs test competing resolver",
        R"({ "OvsTestCompetingResolver": { "bases": [ "ArResolver" ], "uriSchemes": [ "s3" ] } })");
    PlugRegistry::GetInstance().RegisterPlugins(ovsr::test_support::pathToUtf8(scratch / "competitor"));

    ArSetPreferredResolver(ovsr::kPrimaryResolverTypeName);
    const auto verified = ovsr::verifyResolverDispatch();
    require(verified.ok(), "dispatch to the selected primary verifies alongside a URI resolver: " + verified.message);
    const auto& schemes = ArGetRegisteredURISchemes();
    require(std::find(schemes.begin(), schemes.end(), "s3") != schemes.end(),
        "OpenUSD registered the competing resolver's s3 scheme");
    const auto repeated = ovsr::registerResolverPlugin(resources, /*verifyDispatch=*/true);
    require(repeated.ok(), "registration still verifies after another plugin claims s3: " + repeated.message);
}

void unloadableLibrary(const std::filesystem::path& scratch)
{
    // The resolver's own plugin name and type, with a library that is not there.
    writePrimaryPlugInfo(scratch / "unloadable", ovsr::kResolverPluginName);
    require(ovsr::registerResolverPlugin(ovsr::test_support::pathToUtf8(scratch / "unloadable"), false).ok(),
        "a plugInfo naming a missing library still registers");

    const auto verified = ovsr::verifyResolverDispatch();
    require(verified.code == ovsr::StorageErrorCode::Unavailable,
        "a resolver plugin whose library does not load is Unavailable at the dispatch check");
    require(contains(verified.message, "does not load") && contains(verified.message, "libovs_test_resolver_not_built.so"),
        "the diagnostic names the unloadable library: " + verified.message);
}

void typeFromAnotherPlugin(const std::filesystem::path& scratch)
{
    // Another plugin declares the resolver's type; the directory's plugin,
    // under the resolver's name, declares no types at all.
    writePrimaryPlugInfo(scratch / "impostor", "ovs test impostor");
    PlugRegistry::GetInstance().RegisterPlugins(ovsr::test_support::pathToUtf8(scratch / "impostor"));
    writePlugInfo(scratch / "named", ovsr::kResolverPluginName, "{}");

    const auto registered = ovsr::registerResolverPlugin(ovsr::test_support::pathToUtf8(scratch / "named"), false);
    require(registered.code == ovsr::StorageErrorCode::InvalidArgument,
        "a plugin that does not declare the resolver type is InvalidArgument even when another plugin does");
    require(contains(registered.message, "does not declare")
            && contains(registered.message, ovsr::kPrimaryResolverTypeName)
            && contains(registered.message, "ovs test impostor"),
        "the diagnostic identifies the primary type and the plugin that declares it: " + registered.message);
}

} // namespace

int main(int argc, char** argv)
{
    const std::string scenario = argc == 3 ? argv[2] : "";
    if (scenario != "diagnostics" && scenario != "competitor" && scenario != "unloadable" && scenario != "impostor")
    {
        std::cerr << "usage: " << argv[0]
                  << " <resolver-plugin-resource-dir> diagnostics|competitor|unloadable|impostor\n";
        return EXIT_FAILURE;
    }
    const std::string resources = argv[1];
    const auto scratch = std::filesystem::temp_directory_path()
        / ("ovstorage-usd-resolver-registration-" + scenario + "-"
            + std::to_string(ovsr::test_support::processId()));
    std::filesystem::remove_all(scratch);

    if (scenario == "diagnostics")
    {
        registrationDiagnostics(resources, scratch);
    }
    else if (scenario == "competitor")
    {
        competitorBeforeVerify(resources, scratch);
    }
    else if (scenario == "unloadable")
    {
        unloadableLibrary(scratch);
    }
    else
    {
        typeFromAnotherPlugin(scratch);
    }
    std::filesystem::remove_all(scratch);

    if (g_failures != 0)
    {
        std::cerr << g_failures << " check(s) failed\n";
        return EXIT_FAILURE;
    }
    std::cout << "host_api_registration_diagnostics_smoke " << scenario << ": all checks passed\n";
    return EXIT_SUCCESS;
}
