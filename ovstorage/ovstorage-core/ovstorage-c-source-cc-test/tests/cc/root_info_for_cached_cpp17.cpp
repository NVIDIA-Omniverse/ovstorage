// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "ovstorage_cxx17.hpp"

#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <thread>

#if defined(__linux__)
#include <cerrno>
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>
#if __has_include(<linux/openat2.h>)
#include <linux/openat2.h>
#endif
#endif

namespace {
using namespace ovstorage_cxx17;

bool equal(const char* a, const char* b)
{
    return a && b ? std::strcmp(a, b) == 0 : a == b;
}

// Compare the public result for the same address through the two paths. The
// native file result has no metadata entries, icon, or services. Both C
// capability structs are zero-initialized before their fields are written.
void assert_equal(const OvStorage_RootInfo& a, const OvStorage_RootInfo& b)
{
    assert(equal(a.root, b.root));
    assert(equal(a.layer_kind, b.layer_kind));
    assert(equal(a.display_name, b.display_name));
    assert(a.has_connection_id == b.has_connection_id);
    assert(equal(a.connection_id, b.connection_id));
    assert(a.visible == b.visible && a.visibility == b.visibility);
    assert(std::memcmp(&a.capabilities, &b.capabilities, sizeof(a.capabilities)) == 0);
    assert(a.source_kind == b.source_kind && a.source_static_layer == b.source_static_layer);
    assert(equal(a.source_connection_id, b.source_connection_id));
    assert(equal(a.source_broker_principal, b.source_broker_principal));
    assert(equal(a.source_alias_to, b.source_alias_to));
    assert(a.source_alias_source_kind == b.source_alias_source_kind);
    assert(a.source_alias_source_static_layer == b.source_alias_source_static_layer);
    assert(a.source_alias_source_runtime_persisted == b.source_alias_source_runtime_persisted);
    assert(equal(a.source_alias_source_broker_principal, b.source_alias_source_broker_principal));
    assert(a.has_alias_state == b.has_alias_state && a.alias_state_kind == b.alias_state_kind);
    assert(equal(a.alias_state_chain_too_long_reason, b.alias_state_chain_too_long_reason));
    assert(a.user_metadata_len == 0 && b.user_metadata_len == 0);
    assert(!a.has_icon && !b.has_icon && a.icon_len == 0 && b.icon_len == 0);
    assert(equal(a.owning_target, b.owning_target));
    assert(a.range_read_strategy == b.range_read_strategy);
    assert(a.services_len == 0 && b.services_len == 0);
    assert(a.services_refreshed_at_unix_nanos == b.services_refreshed_at_unix_nanos);
    // The last public field, decoded from the plugin's flag word on both the
    // synchronous and the asynchronous path: one route must not claim the
    // in-place read to one caller and deny it to the other.
    assert(a.reads_in_place == b.reads_in_place);
}

Stack build(Registry& registry, const char* cache_path, const char* scoped_file_url)
{
    // On POSIX file:/// is the native filesystem root. On Windows it is a
    // synthetic root above the drives. The test address stays under the
    // scratch directory on both platforms.
    const std::string scoped(scoped_file_url);
    const std::string parent = scoped.substr(0, scoped.rfind('/', scoped.size() - 2) + 1);
    const std::string local_alias = parent + "alias/";
    const std::string toml = std::string(R"toml(
[ovstorage]
root = 'alias'
[ovstorage.layers.alias]
kind = 'alias'
inner = 'byte_cache'
[[ovstorage.layers.alias.aliases]]
from = ')toml") + local_alias + "'\nto = '" + scoped + "'\n" + R"toml(
[ovstorage.layers.byte_cache]
kind = 'byte_cache'
inner = 'redirect_follower'
cache_root = ')toml" + cache_path + R"toml('
[ovstorage.layers.redirect_follower]
kind = 'redirect_follower'
inner = 'router'
[ovstorage.layers.router]
kind = 'router'
children = ['files']
[ovstorage.layers.files]
kind = 'file'
[[ovstorage.connections]]
target = 'files'
backend_kind = 'file'
config = { root = 'file:///' }
[[ovstorage.connections]]
target = 'files'
backend_kind = 'file'
config = { root = ')toml" + scoped_file_url + "', confine_to_root = true }\n";
    auto config = StackConfig::from_toml_str(toml);
    if (!config) {
        detail::fail_fast(config.status().message.c_str());
    }
    auto stack = Stack::build(config.value(), registry, 2);
    if (!stack) {
        detail::fail_fast(stack.status().message.c_str());
    }
    return std::move(stack).value();
}

#if defined(__linux__)
// Whether this kernel, sandbox and scratch filesystem can prove a warm path
// with a cache-only, no-symlink walk. It uses the UAPI header's constants, not
// the backend's, so a wrong flag in the backend still fails the inline check.
// Returns false with a reason when the inline assertion cannot run here.
bool cache_only_walk_supported(const char* path, std::string& why)
{
#if defined(SYS_openat2) && defined(RESOLVE_CACHED)
    open_how how{};
    how.flags = O_PATH | O_CLOEXEC;
    how.resolve = RESOLVE_CACHED | RESOLVE_NO_SYMLINKS;
    int error = 0;
    for (unsigned attempt = 0; attempt < 32; ++attempt) {
        (void)access(path, F_OK); // Warm the dentries with a normal lookup.
        const long fd = syscall(SYS_openat2, AT_FDCWD, path, &how, sizeof(how));
        if (fd >= 0) {
            close(static_cast<int>(fd));
            return true;
        }
        error = errno;
        if (error != EAGAIN) {
            break;
        }
    }
    why = std::string("openat2(RESOLVE_CACHED|RESOLVE_NO_SYMLINKS) failed: ") + std::strerror(error);
    return false;
#else
    (void)path;
    why = "this build has no openat2 RESOLVE_CACHED support";
    return false;
#endif
}
#endif

void assert_contract(Stack& stack, const char* scoped_file_url, [[maybe_unused]] const char* scratch_path)
{
    const std::string scoped = scoped_file_url;
    const std::string parent = scoped.substr(0, scoped.rfind('/', scoped.size() - 2) + 1);
    const std::string address = parent + "test.usd";
    const std::string scoped_address = scoped + "test.usd";
    const std::string alias_address = parent + "alias/test.usd";
    enum class Completion { Inline, Worker, Either };
#if defined(__linux__)
    std::string why;
    const std::string scoped_file = std::string(scratch_path) + "/scope/test.usd";
    const bool cached_walk = cache_only_walk_supported(scoped_file.c_str(), why);
    if (!cached_walk) {
        std::fprintf(stderr,
                     "SKIPPED root_info_for inline assertion: %s; checking results and forced async fallback\n",
                     why.c_str());
    }
    const auto scoped_completion = cached_walk ? Completion::Inline : Completion::Either;
#else
    constexpr auto scoped_completion = Completion::Worker;
#endif
    // file:/// does not set confine_to_root, so no path is checked against it
    // and its answer is in memory on every platform. The scoped root sets it:
    // its answer waits for the canonical-path check above.
    constexpr auto native_completion = Completion::Inline;
    // Count root_info_for spawns, not background route/connection watcher
    // tasks. The Rust harness runs this contract in its own process because
    // plugin logging is process-wide.
    std::atomic<unsigned> spawns{0};
    const OvStorage_PluginLogOptions log = {
        OvStorage_PluginLogLevel_Trace,
        [](void* state, OvStorage_PluginLogLevel, const char*, size_t,
           const char* message, size_t len) {
            if (std::string_view(message, len) == "spawning root_info_for task") {
                ++*static_cast<std::atomic<unsigned>*>(state);
            }
        },
        &spawns,
    };
    assert(ovstorage_set_plugin_log_options(&log, nullptr) == OvStorage_Status_Ok);
    const auto caller = std::this_thread::get_id();
    assert(!ovstorage_is_runtime_thread());

    struct QueryResult {
        Result<RootInfo> info;
        bool on_caller;
        unsigned spawned;
    };
    auto query = [&](Stack& queried_stack, const std::string& url, unsigned async_spawns) {
        const unsigned before = spawns;
        bool on_caller = false;
        auto info = detail::run_blocking<RootInfo>([&](auto done) {
            queried_stack.root_info_for_async(url, [&, done](Result<RootInfo> result) {
                on_caller = std::this_thread::get_id() == caller;
                assert(ovstorage_is_runtime_thread());
                done(std::move(result));
            });
        });
        assert(!ovstorage_is_runtime_thread());
        const unsigned spawned = spawns - before;
        assert(spawned == (on_caller ? 0 : async_spawns));
        return QueryResult{std::move(info), on_caller, spawned};
    };

    // Disable only the optional slot on an exported view of the same stack.
    // Declare the copied vtable first so it outlives both handles that use it.
    OvStoragePlugin_LayerVTableV1 async_vtable;
    auto shared = stack.share();
    assert(shared);
    auto exported = shared.value().release();
    async_vtable = *exported.vtable;
    async_vtable.root_info_for_cached = nullptr;
    exported.vtable = &async_vtable;
    auto async_stack = Stack::adopt(SharedStack::from_raw(exported));
    assert(async_stack);

    auto compare = [&](const std::string& url, const Result<RootInfo>& fast, unsigned hops) {
        auto slow = query(async_stack.value(), url, hops);
        assert(!slow.on_caller);
        assert(fast && slow.info);
        assert_equal(*fast.value().raw(), *slow.info.value().raw());
    };

    auto positive = [&](const std::string& url, Completion expected, unsigned hops) {
        constexpr unsigned attempts = 32;
        for (unsigned attempt = 0; attempt < attempts; ++attempt) {
            assert(async_stack.value().root_info_for(url)); // Warm through canonical validation.
            auto measured = query(stack, url, hops);
            assert(measured.info);
            if (expected == Completion::Worker) {
                assert(!measured.on_caller);
            }
            if (expected != Completion::Inline || measured.on_caller) {
                return std::move(measured.info);
            }
            std::fprintf(stderr, "root_info_for attempt %u: worker callback, %u spawns (%s)\n",
                         attempt + 1, measured.spawned, url.c_str());
            std::this_thread::sleep_for(std::chrono::milliseconds(1));
        }
        detail::fail_fast("expected an inline root_info_for callback with zero spawns; "
                          "Linux requires cache-only openat2 support");
    };

    auto native = positive(address, native_completion, 4);
    assert(native && native.value().root() == "file:///");
    // End to end: the flag the Rust file backend set on its plugin RootInfo is
    // what the C host decodes for an application, through the real plugin
    // cdylib and the dispatcher.
    assert(native && native.value().reads_in_place());
    compare(address, native, 4);

    auto scoped_info = positive(scoped_address, scoped_completion, 4);
    assert(scoped_info && scoped_info.value().root() == scoped);
    assert(scoped_info && scoped_info.value().reads_in_place());
    compare(scoped_address, scoped_info, 4);

#if !defined(_WIN32)
    // A symlink loop declines even when it is cached. The worker performs
    // canonical validation and reports the same error as an async-only stack.
    auto loop_query = query(stack, scoped + "loop/child.usd", 4);
    assert(!loop_query.on_caller);
    auto loop = std::move(loop_query.info);
    assert(!loop && loop.status().code == OvStorage_Status_InvalidArgument);
    auto async_loop = async_stack.value().root_info_for(scoped + "loop/child.usd");
    assert(!async_loop && async_loop.status().code == loop.status().code);
    assert(async_loop.status().message == loop.status().message);
#endif

    // The alias source would use file:/// but the destination is in the
    // scoped connection. The async walk probes the source and destination.
    auto alias = positive(alias_address, scoped_completion, 7);
    assert(alias && alias.value().root() == parent + "alias/");
    const auto* alias_root = alias.value().raw();
    const auto* scoped_root = scoped_info.value().raw();
    assert(alias_root->has_connection_id && scoped_root->has_connection_id);
    assert(equal(alias_root->connection_id, scoped_root->connection_id));
    assert(!equal(alias_root->connection_id, native.value().raw()->connection_id));
    compare(alias_address, alias, 7);

    const unsigned before_cancel = spawns;
    CancelToken cancelled;
    assert(cancelled.valid());
    cancelled.cancel();
    assert(stack.root_info_for(address, &cancelled).status().code == OvStorage_Status_Cancelled);
    assert(stack.root_info_for(scoped + "test.usd", &cancelled).status().code == OvStorage_Status_Cancelled);
    assert(spawns == before_cancel);
    assert(ovstorage_set_plugin_log_options(nullptr, nullptr) == OvStorage_Status_Ok);
}
} // namespace

extern "C" int ovstorage_c_source_root_info_for_cached_contract(
    const char* core, const char* http, const char* cache, const char* cache_path,
    const char* scoped_file_url, const char* scratch_path)
{
    auto registry = Registry::create();
    assert(registry);
    for (const char* path : {core, http, cache}) {
        const Status loaded = registry.value().load_plugin(path);
        if (!loaded.ok()) {
            detail::fail_fast(loaded.message.c_str());
        }
    }
    auto stack = build(registry.value(), cache_path, scoped_file_url);
    assert_contract(stack, scoped_file_url, scratch_path);
    return 0;
}
