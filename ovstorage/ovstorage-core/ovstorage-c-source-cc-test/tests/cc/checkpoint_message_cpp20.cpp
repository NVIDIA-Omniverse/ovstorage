// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Carry `WriteOptions::checkpoint_message` from the C++20 wrapper into a loaded
// plugin. The test backend keeps the message as `x_ov_message` user metadata,
// so a full-metadata stat reads back what the plugin received.

#include "ovstorage.hpp"

#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace {

constexpr std::string_view kMessageKey = "x_ov_message";

template <class T>
bool succeeded(const char* label, const ovstorage::Result<T>& result)
{
    if (result) {
        return true;
    }
    std::cerr << label << " failed: status " << static_cast<int>(result.error().code())
              << ": " << result.error().message() << "\n";
    return false;
}

std::optional<std::string> stored_message(const ovstorage::Info& info)
{
    for (auto& [key, value] : info.user_metadata()) {
        if (key == kMessageKey) {
            return value;
        }
    }
    return std::nullopt;
}

bool stored_message_is(const ovstorage::LayerHandle& layer,
                       const std::string& address,
                       std::optional<std::string> expected)
{
    auto stated = ovstorage::sync_wait(layer.stat(address, ovstorage::InfoFields::all));
    if (!succeeded("stat", stated)) {
        return false;
    }
    auto actual = stored_message(stated.value());
    if (actual != expected) {
        std::cerr << address << " carries message \"" << actual.value_or("<none>")
                  << "\", not \"" << expected.value_or("<none>") << "\"\n";
        return false;
    }
    return true;
}

template <class T>
bool refused_for(const char* label, const ovstorage::Result<T>& result, std::string_view reason)
{
    if (result) {
        std::cerr << label << " succeeded; expected InvalidArgument\n";
        return false;
    }
    if (result.error().code() != OvStorage_Status_InvalidArgument ||
        result.error().message().find(reason) == std::string::npos) {
        std::cerr << label << " failed with status " << static_cast<int>(result.error().code())
                  << ": " << result.error().message() << "\n";
        return false;
    }
    return true;
}

struct ChunkSource {
    std::size_t index = 0;
    int drops = 0;
};

OvStorage_WriteStreamStep chunk_source_next(
    void* opaque,
    OvStorage_Bytes* out_chunk,
    OvStorage_Status* /* out_status */,
    const char** /* out_error_message */)
{
    static const std::string_view chunks[] = {"streamed ", "layer"};
    auto& source = *static_cast<ChunkSource*>(opaque);
    *out_chunk = OvStorage_Bytes{};
    if (source.index == 2) {
        return OvStorage_WriteStreamStep_End;
    }
    out_chunk->data = reinterpret_cast<const std::uint8_t*>(chunks[source.index].data());
    out_chunk->len = chunks[source.index].size();
    ++source.index;
    return OvStorage_WriteStreamStep_Chunk;
}

void chunk_source_drop(void* opaque)
{
    ++static_cast<ChunkSource*>(opaque)->drops;
}

bool messages_cross(const ovstorage::LayerHandle& layer)
{
    static constexpr std::string_view payload = "layer contents";
    const auto bytes = std::as_bytes(std::span(payload.data(), payload.size()));

    ovstorage::WriteOptions annotated;
    annotated.checkpoint_message = "layer saved";
    auto written = ovstorage::sync_wait(layer.write("test://demo/annotated.bin", bytes, annotated));
    if (!succeeded("write with a checkpoint message", written) ||
        !stored_message_is(layer, "test://demo/annotated.bin", "layer saved")) {
        return false;
    }

    auto plain = ovstorage::sync_wait(layer.write("test://demo/plain.bin", bytes, ovstorage::WriteOptions{}));
    if (!succeeded("write without a checkpoint message", plain) ||
        !stored_message_is(layer, "test://demo/plain.bin", std::nullopt)) {
        return false;
    }

    ChunkSource source;
    ovstorage::WriteOptions streamed_options;
    streamed_options.checkpoint_message = "streamed checkpoint";
    auto streamed = ovstorage::sync_wait(layer.write_stream(
        "test://demo/streamed.bin",
        ovstorage::WriteStream(&source, chunk_source_next, chunk_source_drop),
        std::move(streamed_options)));
    if (!succeeded("write_stream with a checkpoint message", streamed) || source.drops != 1 ||
        !stored_message_is(layer, "test://demo/streamed.bin", "streamed checkpoint")) {
        return false;
    }

    // The wrapper refuses what cannot cross the C ABI before calling into it.
    ovstorage::WriteOptions embedded_nul;
    embedded_nul.checkpoint_message = std::string("layer\0saved", 11);
    ovstorage::WriteOptions not_utf8;
    not_utf8.checkpoint_message = std::string("\xff\xfe");
    ChunkSource refused_source;
    if (!refused_for("write with an embedded NUL in the checkpoint message",
                     ovstorage::sync_wait(layer.write("test://demo/refused.bin", bytes, embedded_nul)),
                     "checkpoint_message contains an embedded NUL") ||
        !refused_for("write_stream with a non-UTF-8 checkpoint message",
                     ovstorage::sync_wait(layer.write_stream(
                         "test://demo/refused.bin",
                         ovstorage::WriteStream(&refused_source, chunk_source_next, chunk_source_drop),
                         not_utf8)),
                     "checkpoint_message is not valid UTF-8") ||
        !refused_for("write_redirect with a non-UTF-8 checkpoint message",
                     ovstorage::sync_wait(layer.write_redirect("test://demo/refused.bin", not_utf8)),
                     "checkpoint_message is not valid UTF-8")) {
        return false;
    }
    auto refused = ovstorage::sync_wait(layer.stat("test://demo/refused.bin"));
    if (refused || refused.error().code() != OvStorage_Status_NotFound) {
        std::cerr << "a refused write left an object behind\n";
        return false;
    }
    return true;
}

} // namespace

extern "C" int ovstorage_c_source_checkpoint_message_cpp20(const char* plugin_path);

extern "C" int ovstorage_c_source_checkpoint_message_cpp20(const char* plugin_path)
{
    auto loaded = ovstorage::Plugin::load(plugin_path, true);
    if (!succeeded("load the test plugin", loaded)) {
        return EXIT_FAILURE;
    }
    ovstorage::Registry registry;
    if (!succeeded("register the test plugin", registry.add_plugin(loaded.value()))) {
        return EXIT_FAILURE;
    }
    ovstorage::Stack builder;
    ovstorage::ConnectionRequest connection("test");
    if (!builder.add_layer(registry, "test", "test") || !builder.set_root("test") ||
        !connection.add_config("test_root", ovstorage::ConfigValue::string_("test://demo/")) ||
        !builder.add_connection("test", std::move(connection))) {
        std::cerr << "configure the test-plugin Stack failed\n";
        return EXIT_FAILURE;
    }
    auto built = ovstorage::sync_wait(builder.build());
    if (!succeeded("build the test-plugin Stack", built)) {
        return EXIT_FAILURE;
    }
    return messages_cross(built.value()) ? EXIT_SUCCESS : EXIT_FAILURE;
}
