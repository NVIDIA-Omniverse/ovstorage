// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
// Test-only save oracle. Python sets the message through the real bootstrap.
#include "ovstorage_usd_resolver/openusd_context.hpp"
#include "../openusd/support/fake_storage_bridge.hpp"

#include <pxr/usd/sdf/layer.h>

#include <exception>
#include <iostream>
#include <memory>
#include <optional>
#include <string>

#if defined(_WIN32)
#define PROBE_API extern "C" __declspec(dllexport)
#else
#define PROBE_API extern "C" __attribute__((visibility("default")))
#endif

PROBE_API int ovs_test_save_write_message(const char* expectedMessage)
{
    namespace ovsr = ovstorage::usd_resolver;
    try
    {
        auto objects = std::make_shared<ovsr::test_support::ObjectMap>();
        auto fixture = ovsr::test_support::makeStorageCapturingBridge(objects, true);
        if (!fixture.ok())
        {
            std::cerr << "write-message storage creation failed\n";
            return 0;
        }

        ovsr::ScopedDefaultContext binding(fixture.result.storage);
        const std::string url = ovsr::defaultResolverOptions().remoteUriSchemes.front()
            + "://example.com/python-write-message.usda";
        auto layer = PXR_NS::SdfLayer::CreateNew(url);
        if (!layer)
        {
            std::cerr << "write-message layer creation failed\n";
            return 0;
        }
        layer->SetComment("save driven by the Python public API");
        fixture.bridge->clearWriteRequests();
        if (!layer->IsDirty() || !layer->Save())
        {
            std::cerr << "write-message layer save failed\n";
            return 0;
        }
        const auto& requests = fixture.bridge->writeRequests();
        const std::optional<std::string> expected = expectedMessage
            ? std::optional<std::string>(expectedMessage) : std::nullopt;
        if (requests.size() != 1 || requests.front().identifier != url
            || requests.front().message != expected)
        {
            std::cerr << "saved layer did not carry the expected checkpoint message\n";
            return 0;
        }
        return 1;
    }
    catch (const std::exception& error)
    {
        std::cerr << "write-message save failed: " << error.what() << '\n';
        return 0;
    }
}
