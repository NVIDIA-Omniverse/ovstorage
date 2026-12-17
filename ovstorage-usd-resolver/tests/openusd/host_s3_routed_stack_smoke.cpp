// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "ovstorage_usd_resolver/ovstorage_stack_bridge.hpp"
#include "support/host_stack_builder.hpp"

#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <utility>

namespace
{

int failures = 0;

void require(bool condition, const std::string& message)
{
    if (condition)
    {
        std::cout << "PASS: " << message << '\n';
    }
    else
    {
        std::cerr << "FAIL: " << message << '\n';
        ++failures;
    }
}

} // namespace

int main(int argc, char** argv)
{
    if (argc != 2)
    {
        std::cerr << "usage: " << argv[0] << " <ovstorage-plugin-directory>\n";
        return EXIT_FAILURE;
    }

    namespace support = ovstorage::usd_resolver::test_support;
    constexpr const char* kBucket = "ovstorage-usd-resolver-smoke";
    constexpr const char* kS3Address =
        "s3://ovstorage-usd-resolver-smoke/scene.usda";
    constexpr const char* kHttpRoot =
        "https://resolver-s3-stack.invalid/dependencies/";
    constexpr const char* kHttpAddress =
        "https://resolver-s3-stack.invalid/dependencies/material.usda";

    ovstorage_cxx17::Stack handle;
    std::string buildMessage;
    {
        auto registry = ovstorage::usd_resolver::test_support::createHostRegistry(buildMessage);
        if (!registry.valid())
        {
            std::cerr << "host registry creation failed: " << buildMessage << '\n';
            return EXIT_FAILURE;
        }
        support::HostS3Connection connection;
        connection.bucket = kBucket;
        connection.region = "us-east-1";
        handle = support::buildHostS3Stack(
            registry,
            std::filesystem::path(argv[1]),
            { connection },
            buildMessage,
            { kHttpRoot });
        require(
            registry.loaded().size() == 3,
            "loads the core, HTTP, and S3 plugins into the registry");
    }

    require(
        handle.valid(),
        "builds a routed S3 and HTTP stack: " + buildMessage);
    // The registry and builder are destroyed before routing through the surviving stack.
    if (handle.valid())
    {
        ovstorage::usd_resolver::OvStorageBridgeOptions options;
        options.layerHandle = std::move(handle);
        auto bridge = ovstorage::usd_resolver::createOvStorageBridge(
            std::move(options));

        const auto s3Owner = bridge->resolveOwningTargetForIdentifier(kS3Address);
        require(
            s3Owner.has_value() && *s3Owner == "s3",
            "routes native s3:// ownership through the live router");
        const auto httpOwner = bridge->resolveOwningTargetForIdentifier(kHttpAddress);
        require(
            httpOwner.has_value() && *httpOwner == "web",
            "routes HTTPS dependency ownership through the live router (owner: "
                + httpOwner.value_or("<none>") + ")");
    }

    return failures == 0 ? EXIT_SUCCESS : EXIT_FAILURE;
}
