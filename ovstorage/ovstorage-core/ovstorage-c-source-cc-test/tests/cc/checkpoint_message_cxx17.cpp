// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Carry `WriteOptions::checkpoint_message` from the C++17 wrapper into a loaded
// plugin. The test backend keeps the message as `x_ov_message` user metadata,
// so a full-metadata stat reads back what the plugin received.

#include "ovstorage_cxx17.hpp"

#include <cstdio>
#include <cstdlib>
#include <optional>
#include <string>
#include <utility>

namespace ov = ovstorage_cxx17;

namespace {

const char* const kMessageKey = "x_ov_message";

template <class T>
bool succeeded(const char* label, const ov::Result<T>& result)
{
    if (result.ok()) {
        return true;
    }
    std::fprintf(stderr, "%s failed: %s\n", label, result.status().to_string().c_str());
    return false;
}

bool stored_message_is(const ov::Stack& stack, const std::string& address,
                       const std::optional<std::string>& expected)
{
    ov::StatOptions options;
    options.fields = ov::InfoFields::all;
    auto stated = stack.stat(address, options);
    if (!succeeded("stat", stated)) {
        return false;
    }
    std::optional<std::string> actual;
    for (const auto& entry : stated->user_metadata()) {
        if (entry.first == kMessageKey) {
            actual = entry.second;
        }
    }
    if (actual != expected) {
        std::fprintf(stderr, "%s carries message \"%s\", not \"%s\"\n", address.c_str(),
                     actual.value_or("<none>").c_str(), expected.value_or("<none>").c_str());
        return false;
    }
    return true;
}

bool refused_for(const char* label, const ov::Result<ov::Info>& result, const std::string& reason)
{
    if (result.ok()) {
        std::fprintf(stderr, "%s succeeded; expected InvalidArgument\n", label);
        return false;
    }
    if (!result.status().is(OvStorage_Status_InvalidArgument) ||
        result.status().message.find(reason) == std::string::npos) {
        std::fprintf(stderr, "%s failed with %s\n", label, result.status().to_string().c_str());
        return false;
    }
    return true;
}

bool messages_cross(const ov::Stack& stack)
{
    static const char payload[] = "layer contents";
    const std::size_t size = sizeof(payload) - 1;

    ov::WriteOptions annotated;
    annotated.checkpoint_message = "layer saved";
    if (!succeeded("write with a checkpoint message",
                   stack.write("test://demo/annotated.bin", payload, size, annotated)) ||
        !stored_message_is(stack, "test://demo/annotated.bin", std::string("layer saved"))) {
        return false;
    }
    if (!succeeded("write without a checkpoint message", stack.write("test://demo/plain.bin", payload, size)) ||
        !stored_message_is(stack, "test://demo/plain.bin", std::nullopt)) {
        return false;
    }

    // The wrapper refuses what cannot cross the C ABI before calling into it.
    ov::WriteOptions embedded_nul;
    embedded_nul.checkpoint_message = std::string("layer\0saved", 11);
    ov::WriteOptions not_utf8;
    not_utf8.checkpoint_message = std::string("\xff\xfe");
    if (!refused_for("write with an embedded NUL in the checkpoint message",
                     stack.write("test://demo/refused.bin", payload, size, embedded_nul),
                     "checkpoint_message contains an embedded NUL") ||
        !refused_for("write with a non-UTF-8 checkpoint message",
                     stack.write("test://demo/refused.bin", payload, size, not_utf8),
                     "checkpoint_message is not valid UTF-8")) {
        return false;
    }
    auto refused = stack.stat("test://demo/refused.bin");
    if (refused.ok() || !refused.status().is(OvStorage_Status_NotFound)) {
        std::fputs("a refused write left an object behind\n", stderr);
        return false;
    }
    return true;
}

} // namespace

extern "C" int ovstorage_c_source_checkpoint_message_cxx17(const char* plugin_path);

extern "C" int ovstorage_c_source_checkpoint_message_cxx17(const char* plugin_path)
{
    auto registry = ov::Registry::create();
    if (!succeeded("create a registry", registry)) {
        return EXIT_FAILURE;
    }
    const ov::Status loaded = registry->load_plugin(plugin_path, true);
    if (!loaded.ok()) {
        std::fprintf(stderr, "load the test plugin failed: %s\n", loaded.to_string().c_str());
        return EXIT_FAILURE;
    }
    ov::StackBuilder builder;
    builder.add_layer(*registry, "test", "test")
        .add_connection("test", ov::ConnectionRequest("test").config("test_root", "test://demo/"))
        .set_root("test");
    auto built = builder.build();
    if (!succeeded("build the test-plugin Stack", built)) {
        return EXIT_FAILURE;
    }
    return messages_cross(*built) ? EXIT_SUCCESS : EXIT_FAILURE;
}
