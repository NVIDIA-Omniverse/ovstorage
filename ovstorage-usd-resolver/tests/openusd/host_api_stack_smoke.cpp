// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Host-owned stack API, storage half. Compiled at C++17 against host.hpp and
// ovstorage's C header only, the way a C++17 host consumes it.
//
//   1. Same C-runtime copy: the host builds one stack, puts a counting layer
//      on top, lends `ovstorage_layer_handle_t*` to `createStorageForStack`.
//      Resolver traffic shows up in the host stack's counters; the host can
//      destroy its handle and the storage keeps working; dropping the storage
//      releases the last reference.
//   2. Different C-runtime copy: a shared library that embeds its own
//      compiled ovstorage C runtime (symbols hidden) builds the stack and
//      exports it; `createStorageForSharedStack` imports it into the
//      resolver's copy. Same counting, lifetime and release checks, plus
//      proof the two copies really are distinct.
//   3. Contract edges: null stack, host-supplied factory ignored (no second
//      stack), option validation, and the documented disposal of null,
//      malformed (undersized vtable) and ABI-mismatched exports.
//   4. Explicit close, same copy: report live leases and release the stack
//      while a stray storage reference survives and fails closed.
//   5. Explicit close, foreign copy: release and shut down the foreign host
//      before using and destroying the surviving closed storage reference.

#include "ovstorage_usd_resolver/host.hpp"

#include "support/counting_layer.h"
#include "support/foreign_host/foreign_host.h"
#include "support/platform.hpp"

#include "ovstorage.h"

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <string>
#include <utility>
#include <vector>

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

void writeTextFile(const std::filesystem::path& path, const std::string& text)
{
    std::filesystem::create_directories(path.parent_path());
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream << text;
}

std::string readTextFile(const std::string& path)
{
    std::ifstream stream(path, std::ios::binary);
    return { std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>() };
}

std::string fileStackToml(const std::filesystem::path& root)
{
    return "[ovstorage]\n"
           "root = \"file\"\n\n"
           "[ovstorage.layers.file]\n\n"
           "[[ovstorage.connections]]\n"
           "backend_kind = \"file\"\n"
           "config = { root = \""
        + std::filesystem::absolute(root).generic_string() + "\" }\n";
}

// Build a file stack with THIS executable's copy of the C runtime (the copy
// the resolver bridge links), then put the counting layer on top.
ovstorage_layer_handle_t* buildSameCopyStack(const std::filesystem::path& root, std::string& message)
{
    ovstorage_error_t error{};
    ovstorage_stack_config_t* config = nullptr;
    ovstorage_layer_handle_t* handle = nullptr;
    ovstorage_registry_t* registry = ovstorage_create_registry();
    const std::string toml = fileStackToml(root);
    auto status = ovstorage_create_stack_config_from_toml_string(toml.c_str(), &config, &error);
    if (status == OVSTORAGE_STATUS_OK)
    {
        status = ovstorage_build_stack_from_config_sync(config, registry, nullptr, &handle, &error);
    }
    if (status == OVSTORAGE_STATUS_OK)
    {
        ovs_counting_reset();
        status = ovs_counting_wrap_handle(&handle, &error);
    }
    if (status != OVSTORAGE_STATUS_OK)
    {
        message = error.message != nullptr ? error.message : "stack build failed";
        ovstorage_destroy_layer_handle(handle);
        handle = nullptr;
    }
    ovstorage_clear_error(&error);
    ovstorage_destroy_stack_config(config);
    ovstorage_destroy_registry(registry);
    return handle;
}

OvsCountingStats sameCopyCounts()
{
    OvsCountingStats stats{};
    ovs_counting_snapshot(&stats);
    return stats;
}

OvsForeignHostCounts foreignCounts()
{
    OvsForeignHostCounts stats{};
    ovs_foreign_host_counts(&stats);
    return stats;
}

void checkWriteMessageRecorder()
{
    // Exercise raw ABI options without a provider normalizing their shape.
    // The inner slot only observes forwarding; it retains no request memory.
    const OvStoragePlugin_WriteRequest* forwarded = nullptr;
    OvStoragePlugin_LayerVTableV1 innerVtable{};
    innerVtable.drop = [](void*) {};
    innerVtable.write = [](void* state, const OvStoragePlugin_WriteRequest* request,
        const OvStoragePlugin_CancelTokenFFI*, OvStoragePlugin_OnComplete, void*) {
        *static_cast<const OvStoragePlugin_WriteRequest**>(state) = request;
    };
    OvStoragePlugin_LayerHandle wrapped{};
    const auto status = ovs_counting_wrap_exported({ &forwarded, &innerVtable }, &wrapped);
    require(status == OVSTORAGE_STATUS_OK, "wrap counting layer for message recording");
    if (status != OVSTORAGE_STATUS_OK)
    {
        return;
    }

    auto expectMessage = [](int expectedPresent, const std::string& expected, const std::string& label) {
        int present = -1;
        char out[2048];
        std::memset(out, '!', sizeof(out));
        ovs_counting_last_write_message(&present, out, sizeof(out));
        require(present == expectedPresent
                && std::memcmp(out, expected.data(), expected.size()) == 0
                && out[expected.size()] == '\0', label);
    };
    ovs_counting_reset();
    expectMessage(0, "", "reset recorder is absent and NUL-terminated");

    OvStoragePlugin_WriteRequest request{};
    const auto optionsEnd = offsetof(OvStoragePlugin_WriteOptions, message)
        + sizeof(OvStoragePlugin_Optional_Str);
    const auto requestEnd = offsetof(OvStoragePlugin_WriteRequest, options) + optionsEnd;
    request.struct_size = requestEnd;
    request.options.struct_size = optionsEnd;
    char bytes[] = { 'a', '\0', '\xc3', '\xa9' }; // No trailing NUL; includes UTF-8.
    const std::string expected(bytes, sizeof(bytes));
    request.options.message = { true, { bytes, sizeof(bytes) } };
    auto write = [&] {
        wrapped.vtable->write(wrapped.state, &request, nullptr, nullptr, nullptr);
    };
    write();
    require(forwarded == &request && sameCopyCounts().write == 1,
        "message recording preserves request forwarding and write count");
    bytes[0] = 'z';
    expectMessage(1, expected, "recorder owns exact non-NUL-terminated message bytes");

    int present = -1;
    char small[] = { '!', '!', '!', '!' };
    ovs_counting_last_write_message(&present, small, 2);
    require(present == 1 && small[0] == 'a' && small[1] == '\0' && small[2] == '!',
        "small output is bounded and NUL-terminated");
    ovs_counting_last_write_message(&present, small, 1);
    require(present == 1 && small[0] == '\0', "capacity one returns only a terminator");
    small[0] = '!';
    ovs_counting_last_write_message(&present, small, 0);
    require(present == 1 && small[0] == '!', "capacity zero does not touch output");
    ovs_counting_last_write_message(&present, nullptr, 0);
    require(present == 1, "presence can be queried without an output buffer");

    request.struct_size = requestEnd - 1;
    write();
    expectMessage(0, "", "outer ABI size must cover the whole message member");
    request.struct_size = requestEnd;
    write();
    request.options.struct_size = optionsEnd - 1;
    write();
    expectMessage(0, "", "options ABI size must cover the whole message member");
    request.options.struct_size = optionsEnd;
    write();
    request.options.message.present = false;
    write();
    expectMessage(0, "", "absent message replaces the previous record");
    request.options.message.present = true;
    request.options.message.value.ptr = nullptr;
    write();
    expectMessage(0, "", "present message with null bytes is recorded as absent");
    request.options.message.value = { bytes, 0 };
    write();
    expectMessage(1, "", "present empty message remains distinct from absent");

    std::string longMessage(4096, 'x');
    request.options.message.value = { longMessage.data(), longMessage.size() };
    write();
    expectMessage(1, longMessage.substr(0, 1024), "long message is bounded by recorder storage");
    ovs_counting_reset();
    expectMessage(0, "", "reset clears a populated message record");
    require(sameCopyCounts().write == 0, "reset still clears the write counter");
    wrapped.vtable->drop(wrapped.state);
    ovs_counting_reset();
}

// Exercise a storage against one object; returns true when stat, read (via
// materialize lease) and the payload all line up.
bool storageServes(ovsr::ResolverStorage& storage, const std::string& address, const std::string& payload,
    const std::string& label)
{
    const auto stat = storage.stat(address);
    require(stat.status.ok(), label + ": storage stat succeeds: " + stat.status.message);
    require(stat.metadata && stat.metadata->size == payload.size(), label + ": stat reports the payload size");

    auto materialized = storage.materialize(address);
    require(materialized.status.ok(), label + ": storage materialize succeeds: " + materialized.status.message);
    const bool bytesMatch =
        materialized.status.ok() && readTextFile(materialized.asset.path().string()) == payload;
    require(bytesMatch, label + ": materialized bytes match the host stack's object");
    return stat.status.ok() && materialized.status.ok() && bytesMatch;
}

} // namespace

int main(int argc, char** /*argv*/)
{
    if (argc != 1)
    {
        std::cerr << "usage: host_api_stack_smoke (no arguments)\n";
        return EXIT_FAILURE;
    }

    const auto root = std::filesystem::temp_directory_path()
        / ("ovstorage-usd-resolver-host-api-" + std::to_string(ovsr::test_support::processId()));
    std::filesystem::remove_all(root);

    checkWriteMessageRecorder();

    // ------------------------------------------------------------------
    // Contract edges that need no stack.
    // ------------------------------------------------------------------
    {
        auto result = ovsr::createStorageForStack(nullptr);
        require(!result.ok() && !result.storage, "null borrowed stack is rejected");
        require(result.status.code == ovsr::StorageErrorCode::InvalidArgument,
            "null borrowed stack is InvalidArgument");
    }
    {
        auto result = ovsr::createStorageForSharedStack(OvStoragePlugin_LayerHandle{ nullptr, nullptr });
        require(!result.ok() && !result.storage, "null exported handle is rejected");
        require(result.status.code == ovsr::StorageErrorCode::InvalidArgument,
            "null exported handle is InvalidArgument");
    }

    // ------------------------------------------------------------------
    // 1. Same C-runtime copy, borrowed ovstorage_layer_handle_t*.
    // ------------------------------------------------------------------
    {
        const auto assets = root / "same-copy";
        const std::string payload = "#usda 1.0\n# same-copy host stack\n";
        writeTextFile(assets / "scene.usda", payload);
        const std::string address = ovsr::test_support::fileUrl(assets / "scene.usda");

        std::string message;
        ovstorage_layer_handle_t* hostStack = buildSameCopyStack(assets, message);
        require(hostStack != nullptr, "host builds its one stack (same copy): " + message);
        if (hostStack == nullptr)
        {
            return EXIT_FAILURE;
        }

        // A host-supplied factory must never be consulted: the host stack is
        // the only storage the storage may use.
        std::atomic<int> hostFactoryCalls{ 0 };
        auto options = ovsr::defaultResolverOptions();
        options.storageBridgeFactory = [&hostFactoryCalls]() -> std::unique_ptr<ovsr::StorageBridge> {
            ++hostFactoryCalls;
            return std::make_unique<ovsr::UnavailableStorageBridge>("second stack must not be built");
        };
        auto created = ovsr::createStorageForStack(hostStack, std::move(options));
        require(created.ok() && created.storage, "createStorageForStack adopts the host stack: "
            + created.status.message);
        require(hostFactoryCalls.load() == 0, "options.storageBridgeFactory is ignored (no second stack)");
        if (!created.storage)
        {
            return EXIT_FAILURE;
        }

        const auto before = sameCopyCounts();
        storageServes(*created.storage, address, payload, "same-copy");
        const auto after = sameCopyCounts();
        require(after.stat > before.stat, "resolver stat went through the host stack's counting layer");
        require(after.materialize > before.materialize,
            "resolver materialize went through the host stack's counting layer");

        const auto caps = created.storage->storageCapabilities();
        require(caps.canStat && caps.canWrite, "capabilities come from the host stack's address roots");
        require(created.storage->canWriteRoute(address), "per-address write route answers from the host stack");

        // Host drops its own handle: the storage holds its own reference.
        ovstorage_destroy_layer_handle(hostStack);
        hostStack = nullptr;
        require(sameCopyCounts().drops == 0, "host stack stays alive while the storage references it");
        storageServes(*created.storage, address, payload, "same-copy after host release");

        created.storage.reset();
        require(sameCopyCounts().drops == 1, "dropping the storage releases the last reference exactly once");
    }

    // Option validation still applies on the host path.
    {
        const auto assets = root / "same-copy-validation";
        writeTextFile(assets / "x.usda", "#usda 1.0\n");
        std::string message;
        ovstorage_layer_handle_t* hostStack = buildSameCopyStack(assets, message);
        auto options = ovsr::defaultResolverOptions();
        options.remoteUriSchemes = { "notadvertised" };
        auto created = ovsr::createStorageForStack(hostStack, std::move(options));
        require(!created.ok() && created.status.code == ovsr::StorageErrorCode::InvalidArgument,
            "an unadvertised scheme is still rejected on the host path");
        ovstorage_destroy_layer_handle(hostStack);
        require(sameCopyCounts().drops == 1, "a rejected adoption does not leak the host stack reference");
    }

    // ------------------------------------------------------------------
    // 2. Different C-runtime copy, exported OvStoragePlugin_LayerHandle.
    // ------------------------------------------------------------------
    {
        require(ovs_foreign_host_capi_identity() != reinterpret_cast<const void*>(&ovstorage_export_handle),
            "the foreign host embeds a separate copy of the ovstorage C runtime");

        const auto assets = root / "foreign-copy";
        const std::string payload = "#usda 1.0\n# foreign-copy host stack\n";
        writeTextFile(assets / "scene.usda", payload);
        const std::string address = ovsr::test_support::fileUrl(assets / "scene.usda");

        char error[512] = {};
        const std::string toml = fileStackToml(assets);
        require(ovs_foreign_host_build(toml.c_str(), nullptr, 0, error, sizeof(error)) == 1,
            std::string("foreign host builds its one stack: ") + error);

        std::uint64_t hostSize = 0;
        require(ovs_foreign_host_stat(address.c_str(), &hostSize, error, sizeof(error)) == 1
                && hostSize == payload.size(),
            std::string("foreign host reads through its own stack: ") + error);

        OvStoragePlugin_LayerHandle exported{};
        require(ovs_foreign_host_export(&exported, error, sizeof(error)) == 1,
            std::string("foreign host exports its stack: ") + error);

        std::atomic<int> hostFactoryCalls{ 0 };
        auto options = ovsr::defaultResolverOptions();
        options.storageBridgeFactory = [&hostFactoryCalls]() -> std::unique_ptr<ovsr::StorageBridge> {
            ++hostFactoryCalls;
            return nullptr;
        };
        auto created = ovsr::createStorageForSharedStack(exported, std::move(options));
        require(created.ok() && created.storage,
            "createStorageForSharedStack imports the foreign stack: " + created.status.message);
        require(hostFactoryCalls.load() == 0, "shared path ignores options.storageBridgeFactory");
        if (!created.storage)
        {
            ovs_foreign_host_shutdown();
            return EXIT_FAILURE;
        }

        const auto before = foreignCounts();
        storageServes(*created.storage, address, payload, "foreign-copy");
        const auto after = foreignCounts();
        require(after.stat > before.stat, "resolver stat was served by the foreign host's stack instance");
        require(after.materialize > before.materialize,
            "resolver materialize was served by the foreign host's stack instance");
        const bool canWrite = created.storage->canWriteRoute(address);
        require(canWrite, "per-address write route answers from the foreign stack");
        require(foreignCounts().root_info_for > after.root_info_for,
            "canWriteRoute consulted the foreign stack's router");

        ovs_foreign_host_release();
        require(foreignCounts().drops == 0, "foreign stack stays alive while the resolver holds its import");
        storageServes(*created.storage, address, payload, "foreign-copy after host release");

        created.storage.reset();
        require(foreignCounts().drops == 1, "dropping the storage releases the foreign export exactly once");
        ovs_foreign_host_shutdown();
    }

    // Malformed export, invalid options, then ABI mismatch, on one exported
    // handle. A vtable smaller than this copy's carries no trustworthy drop
    // slot, and options are validated before the import, so both are
    // InvalidArgument and leave the handle the caller's; an unsupported
    // abi_version is AbiMismatch and consumed (dropped once).
    {
        const auto assets = root / "foreign-abi";
        writeTextFile(assets / "x.usda", "#usda 1.0\n");
        char error[512] = {};
        const std::string toml = fileStackToml(assets);
        require(ovs_foreign_host_build(toml.c_str(), nullptr, 0, error, sizeof(error)) == 1,
            std::string("foreign host rebuilds for the ABI check: ") + error);
        OvStoragePlugin_LayerHandle exported{};
        require(ovs_foreign_host_export(&exported, error, sizeof(error)) == 1, "foreign export for ABI check");

        static OvStoragePlugin_LayerVTableV1 undersizedVtable;
        undersizedVtable = *exported.vtable;
        undersizedVtable.struct_size = sizeof(undersizedVtable) - 1;
        auto undersized = ovsr::createStorageForSharedStack(
            OvStoragePlugin_LayerHandle{ exported.state, &undersizedVtable });
        require(!undersized.ok() && undersized.status.code == ovsr::StorageErrorCode::InvalidArgument,
            "an undersized vtable is InvalidArgument: " + undersized.status.message);
        const auto& message = undersized.status.message;
        require(message.find("abi_version " + std::to_string(undersizedVtable.abi_version)) != std::string::npos
                && message.find("OVSTORAGE_PLUGIN_ABI_VERSION " + std::to_string(OVSTORAGE_PLUGIN_ABI_VERSION))
                    != std::string::npos,
            "the undersized vtable diagnostic names both plugin ABIs: " + message);
        ovs_foreign_host_release();
        require(foreignCounts().drops == 0, "the undersized export was left untouched (not consumed)");

        auto noSchemes = ovsr::defaultResolverOptions();
        noSchemes.remoteUriSchemes.clear();
        auto invalidOptions = ovsr::createStorageForSharedStack(exported, noSchemes);
        require(!invalidOptions.ok() && invalidOptions.status.code == ovsr::StorageErrorCode::InvalidArgument,
            "options that fail validation are InvalidArgument: " + invalidOptions.status.message);
        require(foreignCounts().drops == 0, "options that fail validation leave the export untouched");

        static OvStoragePlugin_LayerVTableV1 futureVtable;
        futureVtable = *exported.vtable;
        futureVtable.abi_version = exported.vtable->abi_version + 1000;
        OvStoragePlugin_LayerHandle future{ exported.state, &futureVtable };

        auto created = ovsr::createStorageForSharedStack(future);
        require(!created.ok() && created.status.code == ovsr::StorageErrorCode::AbiMismatch,
            "an unsupported abi_version is AbiMismatch: " + created.status.message);
        require(foreignCounts().drops == 1, "the mismatched export was dropped exactly once (consumed)");
        ovs_foreign_host_shutdown();
    }

    // ------------------------------------------------------------------
    // 4. Explicit close, same copy.
    // ------------------------------------------------------------------
    {
        const auto assets = root / "close-same-copy";
        const std::string payload = "#usda 1.0\n# close same-copy host stack\n";
        writeTextFile(assets / "scene.usda", payload);
        const std::string address = ovsr::test_support::fileUrl(assets / "scene.usda");

        std::string message;
        ovstorage_layer_handle_t* hostStack = buildSameCopyStack(assets, message);
        require(hostStack != nullptr, "host builds stack for same-copy close: " + message);
        if (hostStack == nullptr)
        {
            return EXIT_FAILURE;
        }
        auto created = ovsr::createStorageForStack(hostStack);
        require(created.ok() && created.storage, "adopt stack for same-copy close: " + created.status.message);
        if (!created.storage)
        {
            ovstorage_destroy_layer_handle(hostStack);
            return EXIT_FAILURE;
        }
        std::shared_ptr<ovsr::ResolverStorage> stray = created.storage;

        auto materialized = created.storage->materialize(address);
        require(materialized.ok(), "materialize before same-copy close: " + materialized.status.message);
        require(created.storage->close() == 1, "same-copy close reports one still-live asset lease");
        materialized.asset = ovsr::MaterializedAsset{};
        require(created.storage->close() == 0, "same-copy repeated close reports no leases after asset drop");
        require(stray->isClosed(), "stray same-copy storage observes closure");
        require(sameCopyCounts().drops == 0, "closed storage leaves the host's own stack handle alive");

        ovstorage_destroy_layer_handle(hostStack);
        hostStack = nullptr;
        require(sameCopyCounts().drops == 1, "host destroy drops the closed stack while stray storage survives");

        const auto before = sameCopyCounts();
        const auto stat = stray->stat(address);
        require(stat.status.code == ovsr::StorageErrorCode::Unavailable
                && stat.status.message.find("storage closed") != std::string::npos,
            "stray same-copy stat fails closed after host destroy");
        const auto closedMaterialized = stray->materialize(address);
        require(closedMaterialized.status.code == ovsr::StorageErrorCode::Unavailable
                && closedMaterialized.status.message.find("storage closed") != std::string::npos,
            "stray same-copy materialize fails closed after host destroy");
        require(!stray->canWriteRoute(address), "stray same-copy storage advertises no writable route");
        const auto after = sameCopyCounts();
        require(after.stat == before.stat && after.materialize == before.materialize
                && after.root_info_for == before.root_info_for,
            "closed same-copy operations never reach the host stack");

        created.storage.reset();
        stray.reset();
        require(sameCopyCounts().drops == 1, "destroying closed storage references does not drop the stack twice");
    }

    // ------------------------------------------------------------------
    // 5. Explicit close, foreign copy.
    // ------------------------------------------------------------------
    {
        const auto assets = root / "close-foreign-copy";
        const std::string payload = "#usda 1.0\n# close foreign-copy host stack\n";
        writeTextFile(assets / "scene.usda", payload);
        const std::string address = ovsr::test_support::fileUrl(assets / "scene.usda");

        char error[512] = {};
        const std::string toml = fileStackToml(assets);
        const bool built = ovs_foreign_host_build(toml.c_str(), nullptr, 0, error, sizeof(error)) == 1;
        require(built, std::string("foreign host builds stack for close: ") + error);
        if (!built)
        {
            ovs_foreign_host_shutdown();
            return EXIT_FAILURE;
        }
        OvStoragePlugin_LayerHandle exported{};
        const bool didExport = ovs_foreign_host_export(&exported, error, sizeof(error)) == 1;
        require(didExport, std::string("foreign host exports stack for close: ") + error);
        if (!didExport)
        {
            ovs_foreign_host_shutdown();
            return EXIT_FAILURE;
        }
        auto created = ovsr::createStorageForSharedStack(exported);
        require(created.ok() && created.storage, "adopt foreign stack for close: " + created.status.message);
        if (!created.storage)
        {
            ovs_foreign_host_shutdown();
            return EXIT_FAILURE;
        }
        std::shared_ptr<ovsr::ResolverStorage> stray = created.storage;
        storageServes(*created.storage, address, payload, "foreign-copy before close");
        require(created.storage->close() == 0, "foreign-copy close reports no live leases");
        created.storage.reset();

        ovs_foreign_host_release();
        require(foreignCounts().drops == 1, "foreign host release drops stack while stray storage survives");
        // storageServes dropped its LocalDelegate lease before host shutdown.
        ovs_foreign_host_shutdown();

        const auto before = foreignCounts();
        const auto stat = stray->stat(address);
        require(stat.status.code == ovsr::StorageErrorCode::Unavailable
                && stat.status.message.find("storage closed") != std::string::npos,
            "stray foreign-copy stat fails closed after host shutdown");
        require(stray->close() == 0, "stray foreign-copy close remains safe after host shutdown");
        require(foreignCounts().stat == before.stat, "closed foreign-copy stat never reaches the host stack");
        stray.reset();
        require(foreignCounts().drops == 1, "destroying stray foreign storage does not drop the stack twice");
    }

    std::filesystem::remove_all(root);
    if (g_failures != 0)
    {
        std::cerr << g_failures << " check(s) failed\n";
        return EXIT_FAILURE;
    }
    std::cout << "host_api_stack_smoke: all checks passed\n";
    return EXIT_SUCCESS;
}
