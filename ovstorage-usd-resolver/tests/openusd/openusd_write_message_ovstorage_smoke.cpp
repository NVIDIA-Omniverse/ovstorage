// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0
//
// Check checkpoint messages through a real, same-copy ovstorage stack, both
// directly and through an alias-routed SdfLayer::Save when providers exist.
// The recording passthrough layer above the host's stack is the oracle: it
// sees OvStoragePlugin_WriteOptions::message. ovstorage documents that the
// shipped file backend drops checkpoint messages by contract, so x_ov_message
// cannot be read back with stat to verify these writes.

#include "ovstorage_usd_resolver/host.hpp"
#include "ovstorage_usd_resolver/openusd_context.hpp"

#include "support/counting_layer.h"
#include "support/platform.hpp"

#include <ovstorage_cxx17.hpp>

#include <pxr/base/arch/fileSystem.h>
#include <pxr/base/plug/registry.h>
#include <pxr/usd/ar/resolverContextBinder.h>
#include <pxr/usd/sdf/layer.h>
#include <pxr/usd/sdf/primSpec.h>

#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>

PXR_NAMESPACE_USING_DIRECTIVE

namespace
{
namespace fs = std::filesystem;
namespace storage = ovstorage_cxx17;
namespace ovsr = ovstorage::usd_resolver;

void require(bool condition, const std::string& message)
{
    if (!condition)
    {
        throw std::runtime_error(message);
    }
    std::cout << "PASS: " << message << '\n';
}

std::string readText(const fs::path& path)
{
    std::ifstream stream(path, std::ios::binary);
    require(stream.is_open(), "written file can be opened");
    return { std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>() };
}

void requireMessage(bool expectedPresent, const std::string& expected)
{
    OvsCountingStats stats{};
    ovs_counting_snapshot(&stats);
    require(stats.write > 0, "write reached the recording layer");
    int present = -1;
    char message[1025]{};
    ovs_counting_last_write_message(&present, message, sizeof(message));
    require(present == (expectedPresent ? 1 : 0) && message == expected,
        expectedPresent ? "recorder saw exact message: " + expected : "recorder saw no message");
}

std::shared_ptr<ovsr::ResolverStorage> buildStorage(
    const storage::Registry& registry, const std::string& toml, ovstorage_layer_handle_t*& handle)
{
    auto config = storage::StackConfig::from_toml_str(toml);
    require(config.ok(), "parse stack config: " + config.status().to_string());
    auto built = storage::Stack::build(config.value(), registry);
    require(built.ok(), "build same-copy stack: " + built.status().to_string());
    handle = built.value().release();

    ovstorage_error_t error{};
    const auto status = ovs_counting_wrap_handle(&handle, &error);
    const std::string message = error.message ? error.message : "";
    ovstorage_clear_error(&error);
    require(status == OVSTORAGE_STATUS_OK, "wrap host stack with recorder: " + message);

    auto options = ovsr::defaultResolverOptions();
    auto created = ovsr::createStorageForStack(handle, std::move(options));
    require(created.ok() && created.storage, "create storage for host stack: " + created.status.message);
    return std::move(created.storage);
}

void checkDirectWrites(ovsr::ResolverStorage& storage, const fs::path& scratch)
{
    const auto path = scratch / "a.usda";
    ovsr::StorageWriteRequest request;
    request.identifier = ovsr::test_support::fileUrl(path);
    const std::string payload = "#usda 1.0\n# checkpoint message smoke\n";
    request.bytes.assign(payload.begin(), payload.end());

    auto write = [&] {
        ovs_counting_reset();
        const auto result = storage.write(request);
        require(result.status.ok(), "storage write succeeds: " + result.status.message);
        require(readText(path) == payload, "file holds exact written bytes");
    };
    request.message = "real-msg-1";
    write();
    requireMessage(true, "real-msg-1");
    request.message.reset();
    write();
    requireMessage(false, "");
    request.message = "";
    write();
    requireMessage(false, "");

    const std::string unicode = u8"checkpoint \u0080\u07ff\u0800\ud7ff\ue000\uffff\U00010000\U0010ffff";
    request.message = unicode;
    write();
    requireMessage(true, unicode);

    // All malformed messages are optional metadata, not reasons to lose bytes.
    for (const auto& message : {
             std::string("embedded\0NUL", 12),
             std::string("latin-1 \xe9"),
             std::string("\x80"),
             std::string("\xc2"),
             std::string("\xe2\x82"),
             std::string("\xf0\x90\x80"),
             std::string("\xc2!"),
             std::string("\xc0\x80"),
             std::string("\xe0\x80\x80"),
             std::string("\xf0\x80\x80\x80"),
             std::string("\xed\xa0\x80"),
             std::string("\xed\xbf\xbf"),
             std::string("\xf4\x90\x80\x80"),
             std::string("\xf5\x80\x80\x80"),
             std::string("\xff") })
    {
        request.message = message;
        write();
        requireMessage(false, "");
    }
}

void checkLayerSaves(const std::shared_ptr<ovsr::ResolverStorage>& storage,
    const char* pluginResources, const fs::path& assets)
{
    PlugRegistry::GetInstance().RegisterPlugins(pluginResources);
    ArResolverContextBinder binder(ovsr::makeOpenUsdResolverContext(storage));
    const std::string url = "http://write-message.invalid/layer.usda";
    require(storage->canWriteRoute(url), "alias route supports writes");
    ovsr::setDefaultWriteMessage("real-save-msg");
    const auto layer = SdfLayer::CreateNew(url);
    require(static_cast<bool>(layer), "create alias-routed layer");
    require(static_cast<bool>(SdfPrimSpec::New(layer, "Root", SdfSpecifierDef)), "author first prim");
    ovs_counting_reset();
    require(layer->Save(), "save layer with host message");
    requireMessage(true, "real-save-msg");
    require(fs::is_regular_file(assets / "layer.usda"), "alias save created file under scratch root");

    ovsr::clearDefaultWriteMessage();
    require(static_cast<bool>(SdfPrimSpec::New(layer, "AfterClear", SdfSpecifierDef)), "edit layer after clear");
    ovs_counting_reset();
    require(layer->Save(), "save edited layer after clearing host message");
    requireMessage(false, "");
}
} // namespace

int main(int argc, char** argv)
{
    if (argc != 3)
    {
        std::cerr << "usage: openusd_write_message_ovstorage_smoke "
                     "<plugin-resource-directory> <ovstorage-plugin-directory-or-empty>\n";
        return EXIT_FAILURE;
    }

    fs::path scratch;
    // The registry owns provider libraries and outlives both storage and handle.
    storage::Registry registry;
    ovstorage_layer_handle_t* handle = nullptr;
    std::shared_ptr<ovsr::ResolverStorage> storage;
    auto closeStack = [&] {
        if (storage)
        {
            storage->close();
            storage.reset();
        }
        ovstorage_destroy_layer_handle(handle);
        handle = nullptr;
    };
    auto cleanup = [&] {
        ovsr::clearDefaultWriteMessage();
        // checkLayerSaves has already dropped its layer and context binder.
        closeStack();
        if (!scratch.empty())
        {
            std::error_code error;
            fs::remove_all(scratch, error);
        }
    };

    try
    {
        scratch = ArchMakeTmpSubdir(ArchGetTmpDir(), "ovstorage-usd-write-message");
        require(!scratch.empty(), "create exclusive scratch directory");
        auto created = storage::Registry::create();
        require(created.ok(), "create ovstorage registry: " + created.status().to_string());
        registry = std::move(created).value();
        storage = buildStorage(registry,
            "[ovstorage]\n"
            "root = \"file\"\n\n"
            "[ovstorage.layers.file]\n\n"
            "[[ovstorage.connections]]\n"
            "backend_kind = \"file\"\n"
            "config = { root = \"" + ovsr::test_support::fileRootUrl(scratch) + "\" }\n", handle);
        checkDirectWrites(*storage, scratch);
        closeStack();

        if (argv[2][0] != '\0')
        {
            const auto plugin = fs::path(argv[2]) / ovsr::test_support::providerLibraryName("core");
            const auto loaded = registry.load_plugin(plugin.string());
            require(loaded.ok(), "load core provider: " + loaded.to_string());
            const auto assets = scratch / "assets";
            fs::create_directory(assets);
            const auto fileRoot = ovsr::test_support::fileRootUrl(assets);
            storage = buildStorage(registry,
                "[ovstorage]\n"
                "root = \"alias\"\n\n"
                "[ovstorage.layers.alias]\n"
                "inner = \"file\"\n\n"
                "[[ovstorage.layers.alias.aliases]]\n"
                "from = \"http://write-message.invalid/\"\n"
                "to = \"" + fileRoot + "\"\n\n"
                "[ovstorage.layers.file]\n\n"
                "[[ovstorage.connections]]\n"
                "backend_kind = \"file\"\n"
                "config = { root = \"" + fileRoot + "\" }\n", handle);
            checkLayerSaves(storage, argv[1], assets);
        }
        else
        {
            std::cout << "Alias-routed save case was not requested in this layout.\n";
        }
        cleanup();
        return EXIT_SUCCESS;
    }
    catch (const std::exception& error)
    {
        std::cerr << "FAIL: " << error.what() << '\n';
        cleanup();
        return EXIT_FAILURE;
    }
}
