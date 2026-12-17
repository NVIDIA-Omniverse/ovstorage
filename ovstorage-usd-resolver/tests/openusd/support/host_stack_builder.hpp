// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
//
// The resolver no longer composes an ovstorage Stack itself. Tests
// that need a working bridge now build the Stack on the test side
// (the "host composes its own Stack" scenario) and hand an `ovstorage_cxx17::Stack`
// to `OvStorageBridgeOptions::layerHandle`.
//
// These helpers mirror the shape of what a real host (Kit, downstream
// tooling, ovstorage's own CLI) would do. They deliberately do NOT
// live inside the resolver — that would reintroduce composition
// knowledge the resolver has intentionally shed. They live here, in
// test support, because tests are one of the hosts. The Registry owns loaded
// plugins; ovstorage.h specifies that Stacks keep factory clones. Callers
// keep the Registry alive for clarity, without a separate pinnedPlugins vector.

#pragma once

#include "../../support/platform.hpp"

#include "ovstorage_cxx17.hpp"

#include <cstdlib>
#include <filesystem>
#include <string>
#include <utility>
#include <vector>

namespace ovstorage::usd_resolver::test_support
{

namespace ov = ovstorage_cxx17;

// Callers use `auto` and keep the registry alongside their stacks for clarity.
inline ov::Registry createHostRegistry(std::string& outMessage)
{
    outMessage.clear();
    auto created = ov::Registry::create();
    if (!created)
    {
        outMessage = "host stack: " + created.status().to_string();
        return {};
    }
    return std::move(created).value();
}

// Build a Stack with a single `file` backend rooted at `fileRoot`.
// Returns an empty Stack on failure; a diagnostic goes to `outMessage`.
inline ov::Stack buildHostFileStack(
    ov::Registry& registry,
    const std::filesystem::path& fileRoot,
    std::string& outMessage)
{
    const std::string rootUrl = fileRootUrl(fileRoot);
    ov::StackBuilder builder;
    builder.add_layer(registry, "files", "file")
        .add_connection("files", ov::ConnectionRequest("file").config("root", rootUrl))
        .set_root("files");
    auto built = builder.build();
    if (!built)
    {
        outMessage = "host stack: " + built.status().to_string();
        return {};
    }
    return std::move(built).value();
}

// Build a Stack with a single `http` backend. `httpRootUrls` names the
// URL prefixes the backend will claim (typically `{"http://",
// "https://"}` for a broad HTTP client; `{"http://127.0.0.1:PORT/"}`
// for a fixture). `pluginDir` must contain the http provider cdylib.
// The Registry owns the loaded plugin.
inline ov::Stack buildHostHttpStack(
    ov::Registry& registry,
    const std::filesystem::path& pluginDir,
    const std::vector<std::string>& httpRootUrls,
    std::string& outMessage)
{
    const auto pluginPath = (pluginDir / providerLibraryName("http")).string();
    auto loaded = registry.load_plugin(pluginPath);
    if (!loaded.ok())
    {
        outMessage = "host stack: Registry::load_plugin(http) failed: " + loaded.to_string();
        return {};
    }

    ov::StackBuilder builder;
    builder.add_layer(registry, "web", "http");
    for (const auto& rootUrl : httpRootUrls)
    {
        builder.add_connection("web", ov::ConnectionRequest("http").config("root_url", rootUrl));
    }
    builder.set_root("web");
    auto built = builder.build();
    if (!built)
    {
        outMessage = "host stack: " + built.status().to_string();
        return {};
    }
    return std::move(built).value();
}

// S3 connection descriptor (fields mirror the ovstorage S3 backend's
// connection config; the test-side shape stays here so the resolver's
// public surface doesn't have to carry it).
struct HostS3Connection
{
    std::string bucket;
    std::string region;
    std::string endpoint;
    std::string compatibilityProfile;
    std::string accessKeyId;
    std::string secretAccessKey;
    std::string sessionToken;
    std::string credentialFile;
    std::string credentialProfile;
    bool requesterPays = false;
};

// Populate a test-side S3 descriptor from the AWS credential sources these
// live smokes support. Explicit key variables take precedence over a shared
// credentials file/profile.
// The host must attach these values to ConnectionRequest::credentials;
// plugin schema defaults are descriptive and are not expanded by the C++
// request builder.
inline bool applyAwsTestCredentials(
    HostS3Connection& connection,
    std::string& outMessage)
{
    const char* accessKey = std::getenv("AWS_ACCESS_KEY_ID");
    const char* secretKey = std::getenv("AWS_SECRET_ACCESS_KEY");
    const char* sessionToken = std::getenv("AWS_SESSION_TOKEN");
    const bool hasAccessKey = accessKey != nullptr && *accessKey != '\0';
    const bool hasSecretKey = secretKey != nullptr && *secretKey != '\0';
    const bool hasSessionToken = sessionToken != nullptr && *sessionToken != '\0';
    if (hasAccessKey != hasSecretKey || (hasSessionToken && !hasAccessKey))
    {
        outMessage = "AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY must be set together; "
            "AWS_SESSION_TOKEN requires both";
        return false;
    }
    if (hasAccessKey)
    {
        connection.accessKeyId = accessKey;
        connection.secretAccessKey = secretKey;
        if (hasSessionToken)
        {
            connection.sessionToken = sessionToken;
        }
        return true;
    }

    if (const char* file = std::getenv("AWS_SHARED_CREDENTIALS_FILE");
        file != nullptr && *file != '\0')
    {
        connection.credentialFile = file;
    }
    if (connection.credentialProfile.empty())
    {
        if (const char* profile = std::getenv("AWS_PROFILE");
            profile != nullptr && *profile != '\0')
        {
            connection.credentialProfile = profile;
        }
    }
    if (!connection.credentialProfile.empty() && connection.credentialFile.empty())
    {
        connection.credentialFile = "~/.aws/credentials";
    }
    return true;
}

// Load one plugin cdylib into the owning Registry. Kept as a small helper
// so `buildHostS3Stack` can assemble the exact plugin closure required by
// its generated graph without duplicating boilerplate.
inline bool loadAndRegisterPlugin(
    const std::filesystem::path& pluginPath,
    ov::Registry& registry,
    std::string& outMessage)
{
    auto loaded = registry.load_plugin(pluginPath.string());
    if (!loaded.ok())
    {
        outMessage = "host stack: Registry::load_plugin(" + pluginPath.filename().string()
            + ") failed: " + loaded.to_string();
        return false;
    }
    return true;
}

// Build a Stack with an `s3` backend and one connection per entry in
// `connections`. Optional HTTP roots add a sibling HTTP backend under a
// router, allowing native-S3 roots to compose HTTPS dependencies. Wraps the
// selected backend/router in a `redirect_follower`. Requires
// `libovstorage_plugin_s3.so` (the backend) and
// `libovstorage_plugin_http.so` (the HTTP backend and `redirect_follower`
// wrapper) to be present in `pluginDir`. A routed S3+HTTP graph also requires
// `libovstorage_plugin_core.so`, which provides the `router` factory.
inline ov::Stack buildHostS3Stack(
    ov::Registry& registry,
    const std::filesystem::path& pluginDir,
    const std::vector<HostS3Connection>& connections,
    std::string& outMessage,
    const std::vector<std::string>& httpRootUrls = {})
{
    if (!httpRootUrls.empty() &&
        !loadAndRegisterPlugin(pluginDir / providerLibraryName("core"),
            registry, outMessage))
    {
        return {};
    }
    if (!loadAndRegisterPlugin(pluginDir / providerLibraryName("http"),
            registry, outMessage))
    {
        return {};
    }
    if (!loadAndRegisterPlugin(pluginDir / providerLibraryName("s3"),
            registry, outMessage))
    {
        return {};
    }

    ov::StackBuilder builder;
    builder.add_layer(registry, "s3", "s3");
    if (!builder.ok())
    {
        outMessage = "host stack: " + builder.status().to_string();
        return {};
    }

    auto addStringConfig = [](ov::ConnectionRequest& request,
        const char* key,
        const std::string& value) -> bool {
        if (value.empty())
        {
            return true;
        }
        request.config(key, value);
        return request.status().ok();
    };
    auto addSecretCredential = [](ov::ConnectionRequest& request,
        const char* key,
        const std::string& value) -> bool {
        if (value.empty())
        {
            return true;
        }
        request.credential(key, value);
        return request.status().ok();
    };

    for (const auto& c : connections)
    {
        ov::ConnectionRequest request("s3");
        if (!addStringConfig(request, "bucket", c.bucket) ||
            !addStringConfig(request, "region", c.region) ||
            !addStringConfig(request, "endpoint", c.endpoint) ||
            !addStringConfig(request, "compatibility_profile", c.compatibilityProfile) ||
            // Keep the profile in provider config as declared by the S3
            // descriptor. For shared-file authentication, the same profile
            // is attached to the credential bundle below.
            !addStringConfig(request, "profile", c.credentialProfile))
        {
            outMessage = "host stack: add_config(s3.*) rejected a value";
            return {};
        }
        const bool hasAccessKey = !c.accessKeyId.empty();
        const bool hasSecretKey = !c.secretAccessKey.empty();
        if (hasAccessKey != hasSecretKey ||
            (!hasAccessKey && !c.sessionToken.empty()))
        {
            outMessage = "host stack: S3 credentials are incomplete";
            return {};
        }
        if (hasAccessKey)
        {
            if (!addSecretCredential(request, "aws_access_key_id", c.accessKeyId) ||
                !addSecretCredential(request, "aws_secret_access_key", c.secretAccessKey) ||
                !addSecretCredential(request, "aws_session_token", c.sessionToken))
            {
                outMessage = "host stack: add_credential(s3 static/session) rejected a value";
                return {};
            }
        }
        else if (!c.credentialFile.empty())
        {
            if (!addSecretCredential(request, "file_path", c.credentialFile) ||
                !addSecretCredential(request, "profile", c.credentialProfile))
            {
                outMessage = "host stack: add_credential(s3 credentials file) rejected a value";
                return {};
            }
        }
        if (c.requesterPays)
        {
            request.config("force_request_payer", true);
            if (!request.status().ok())
            {
                outMessage = "host stack: add_config(force_request_payer) rejected";
                return {};
            }
        }
        builder.add_connection("s3", std::move(request));
        if (!builder.ok())
        {
            outMessage = "host stack: " + builder.status().to_string();
            return {};
        }
    }

    std::string redirectInner = "s3";
    if (!httpRootUrls.empty())
    {
        builder.add_layer(registry, "web", "http");
        for (const auto& rootUrl : httpRootUrls)
        {
            builder.add_connection("web", ov::ConnectionRequest("http").config("root_url", rootUrl));
        }
        builder.add_layer(registry, "routes", "router")
            .set_children("routes", { "s3", "web" });
        redirectInner = "routes";
    }

    // Wrap the routed providers in a redirect_follower to handle the
    // presigned-URL redirects the S3 plugin emits on some operations.
    builder.add_layer(registry, "redirects", "redirect_follower")
        .set_inner("redirects", redirectInner)
        .set_root("redirects");
    auto built = builder.build();
    if (!built)
    {
        outMessage = "host stack: " + built.status().to_string();
        return {};
    }
    return std::move(built).value();
}

} // namespace ovstorage::usd_resolver::test_support
