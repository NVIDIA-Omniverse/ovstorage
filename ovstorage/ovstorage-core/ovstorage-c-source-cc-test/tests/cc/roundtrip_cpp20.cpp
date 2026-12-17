// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// End-to-end round trip driven through the shipped C++20 wrapper against
// the pure-C implementation this crate compiles and links — the shipped
// configuration, wrapper over C source.
//
// The whole round trip runs inside one coroutine driven by a single
// `sync_wait`, so every op is reached by `co_await`: that exercises the
// wrapper's awaiter handshake, its trampolines, and chained resumption,
// not just the C ABI underneath.

#include "ovstorage.hpp"

#include "../../../../ovstorage-c-source/src/temp_dir.h"

// The auth-event fixture Layer, minted in C next to the other stub Layers.
extern "C" {
OvStoragePlugin_LayerHandle ovstorage_c_source_auth_stub_root(void);
OvStoragePlugin_LayerHandle ovstorage_c_source_new_ops_stub_root(void);
void ovstorage_c_source_new_ops_stub_arm_connection_script(int script);
void ovstorage_c_source_new_ops_stub_push_connection_snapshot(int shared_ids);
void ovstorage_c_source_new_ops_stub_push_connection_change(
    int kind, const char* id, const char* target, int64_t expires_at_unix_ms);
void ovstorage_c_source_new_ops_stub_wait_connection_idle(void);
int ovstorage_c_source_auth_stub_wait_emitted(void);
void ovstorage_c_source_auth_stub_release(void);
void ovstorage_c_source_auth_stub_set_failed(int enabled);
const char* ovstorage_c_source_auth_stub_user_code(void);
const char* ovstorage_c_source_auth_stub_verification_url(void);
}

#include <cerrno>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <future>
#include <mutex>
#include <optional>
#include <span>
#include <stdexcept>
#include <thread>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>
#include <utility>

#if defined(_WIN32)
#include <windows.h>
#else
#include <unistd.h>
#endif

// The `file://` encoding rule and the Windows POSIX shims live next to this
// driver and are shared with the C drivers and the shipped examples, so every
// driver builds addresses and removes paths the same way.
#include "file_url.h"
#if defined(_WIN32)
#include "windows_posix_compat.h"
#endif

namespace {

static_assert(std::is_same_v<
    decltype(std::declval<const ovstorage::Error&>().code_name()),
    std::optional<std::string>>);

template <class Fields>
concept StatAcceptsFields = requires(const ovstorage::LayerHandle& layer, Fields fields) {
    layer.stat("file:///object", fields);
};

template <class Fields>
concept ListAcceptsFields = requires(const ovstorage::LayerHandle& layer, Fields fields) {
    layer.list("file:///", false, fields);
};

static_assert(!StatAcceptsFields<bool>);
static_assert(!ListAcceptsFields<bool>);
static_assert(((ovstorage::InfoFields::etag | ovstorage::InfoFields::size) &
               ovstorage::InfoFields::etag) == ovstorage::InfoFields::etag);

// The `file://` address for a temp root.
//
// The RFC-3986 encoding rule, the `\` -> `/` rewrite and the UNC refusal all
// live in `file_url.h`, which the shipped C examples use too, so this driver
// addresses a root exactly as a customer's example does.
//
// `ovc_temp_dir_create` hands back a NATIVE path and the caller owns the
// encoding (see src/temp_dir.h). It matters: a temp root holding `#`, `?` or
// `%` changes how the address parses, or is rejected outright, and the default
// Windows temp root sits under `C:\Users\<username>\...` where spaces are
// routine.
//
// Returns an empty string for a UNC root, which has no `file://` spelling this
// backend accepts.
std::string test_root_address(const std::string& directory)
{
    // Worst case every byte escapes to three, plus the leading `/` on Windows
    // and the terminator.
    std::vector<char> encoded(directory.size() * 3 + 3);

    if (test_file_url_path(directory.c_str(), encoded.data(), encoded.size()) !=
        0) {
        return std::string{};
    }
    return "file://" + std::string(encoded.data()) + "/";
}

#if defined(_WIN32)
// Removal and error formatting come from `windows_posix_compat.h`, the same
// helpers the C drivers use, so an absent path reports `ENOENT` here exactly
// as it does there — best-effort cleanup keys on that.
int test_unlink(const std::string& path)
{
    return ovc_test_remove_file(path.c_str());
}

int test_rmdir(const std::string& path)
{
    return ovc_test_remove_dir(path.c_str());
}

std::string test_error_message(int error)
{
    return ovc_test_strerror(error);
}
#else
int test_unlink(const std::string& path)
{
    return unlink(path.c_str());
}

int test_rmdir(const std::string& path)
{
    return rmdir(path.c_str());
}

std::string test_error_message(int error)
{
    return std::strerror(error);
}
#endif


template <class T>
bool succeeded(const char* operation, const ovstorage::Result<T>& result)
{
    if (result) {
        return true;
    }
    std::cerr << operation << " failed with status "
              << static_cast<int>(result.error().code());
    if (!result.error().message().empty()) {
        std::cerr << ": " << result.error().message();
    }
    std::cerr << '\n';
    return false;
}

template <class T>
bool failed_with(const char* operation,
                 const ovstorage::Result<T>& result,
                 OvStorage_Status expected)
{
    if (!result && result.error().code() == expected) {
        return true;
    }
    if (result) {
        std::cerr << operation << " unexpectedly succeeded\n";
    } else {
        std::cerr << operation << " failed with status "
                  << static_cast<int>(result.error().code())
                  << " instead of " << static_cast<int>(expected);
        if (!result.error().message().empty()) {
            std::cerr << ": " << result.error().message();
        }
        std::cerr << '\n';
    }
    return false;
}

// The reason must be the one named, not merely the status. Status alone is
// too weak: the C implementation independently answers InvalidArgument for
// several unrelated inputs (a truncated list page token, for one), so a
// status-only assertion would pass even with the checked guard removed.
template <class T>
bool failed_with_message(const char* operation,
                         const ovstorage::Result<T>& result,
                         OvStorage_Status expected,
                         const char* expected_reason)
{
    if (!failed_with(operation, result, expected)) {
        return false;
    }
    if (result.error().message().find(expected_reason) == std::string::npos) {
        std::cerr << operation << " was rejected with \""
                  << result.error().message() << "\" rather than for \""
                  << expected_reason << "\"\n";
        return false;
    }
    return true;
}

template <class T>
bool rejected_by_input_guard(const char* operation,
                             const ovstorage::Result<T>& result,
                             const char* expected_reason)
{
    return failed_with_message(
        operation, result, OvStorage_Status_InvalidArgument, expected_reason);
}

template <class T>
bool rejected_by_nul_guard(const char* operation,
                           const ovstorage::Result<T>& result)
{
    return rejected_by_input_guard(operation, result, "embedded NUL");
}

std::span<const std::byte> as_bytes(std::string_view text)
{
    return std::span<const std::byte>(
        reinterpret_cast<const std::byte*>(text.data()), text.size());
}

std::string_view as_text(const std::vector<std::byte>& bytes)
{
    return std::string_view(
        reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

// A ranged read must return the named slice AT the length that slice has.
// Both halves matter: a read that dropped the range comes back whole, which
// this rejects on length, and a read that mis-seeks comes back the right
// length with the wrong bytes, which it rejects on content.
bool window_equals(const char* operation,
                   std::string_view actual,
                   std::string_view expected)
{
    if (actual == expected) {
        return true;
    }
    std::cerr << operation << " returned " << actual.size() << " bytes (\""
              << actual << "\") instead of the " << expected.size()
              << "-byte window \"" << expected << "\"\n";
    return false;
}

// Drive `ovstorage_write` directly, bypassing the C++ wrapper entirely.
//
// The wrapper refuses a `no_overwrite` + `if_match_etag` combination before
// the C layer ever sees it, which is exactly why the C implementation's own
// copy of that check needs a test that does not go through the wrapper: a C
// caller reaches `ovc_dispatch_write_options` with no wrapper in front of it.
struct RawWriteOutcome {
    std::mutex mutex;
    std::condition_variable done;
    bool fired = false;
    OvStorage_Status status = OvStorage_Status_Ok;
    std::string message;
};

void raw_write_complete(OvStorage_Status status,
                        OvStorage_Info* info,
                        const OvStorage_Error* error,
                        void* user_data)
{
    auto& outcome = *static_cast<RawWriteOutcome*>(user_data);
    {
        std::lock_guard<std::mutex> lock(outcome.mutex);
        outcome.status = status;
        if (error != nullptr && ovstorage_error_message(error) != nullptr) {
            outcome.message = ovstorage_error_message(error);
        }
        outcome.fired = true;
    }
    ovstorage_info_destroy(info);
    outcome.done.notify_one();
}

bool raw_write_is_rejected(const char* operation,
                           const ovstorage::LayerHandle& layer,
                           const std::string& address,
                           const OvStorage_WriteOptions& options,
                           const char* expected_reason)
{
    static const std::uint8_t body[] = {'x'};
    RawWriteOutcome outcome;

    ovstorage_write(layer.get(), address.c_str(), body, sizeof(body), &options,
                    nullptr, &raw_write_complete, &outcome);
    {
        std::unique_lock<std::mutex> lock(outcome.mutex);
        outcome.done.wait(lock, [&] { return outcome.fired; });
    }
    if (outcome.status != OvStorage_Status_InvalidArgument) {
        std::cerr << operation << " through the raw C entry point reported "
                  << static_cast<int>(outcome.status)
                  << " instead of InvalidArgument ("
                  << static_cast<int>(OvStorage_Status_InvalidArgument)
                  << "): " << outcome.message << '\n';
        return false;
    }
    if (outcome.message.find(expected_reason) == std::string::npos) {
        std::cerr << operation << " through the raw C entry point was "
                  << "rejected with \"" << outcome.message
                  << "\" rather than for \"" << expected_reason << "\"\n";
        return false;
    }
    return true;
}

struct CppWriteSource {
    std::size_t index = 0;
    int drops = 0;
};

OvStorage_WriteStreamStep cpp_write_source_next(
    void* opaque,
    OvStorage_Bytes* out_chunk,
    OvStorage_Status* /* out_status */,
    const char** /* out_error_message */)
{
    static const std::string_view chunks[] = {"streamed ", "write"};
    auto& source = *static_cast<CppWriteSource*>(opaque);
    *out_chunk = OvStorage_Bytes{};
    if (source.index == 2) {
        return OvStorage_WriteStreamStep_End;
    }
    out_chunk->data = reinterpret_cast<const std::uint8_t*>(
        chunks[source.index].data());
    out_chunk->len = chunks[source.index].size();
    ++source.index;
    return OvStorage_WriteStreamStep_Chunk;
}

void cpp_write_source_drop(void* opaque)
{
    ++static_cast<CppWriteSource*>(opaque)->drops;
}

ovstorage::task<bool> exercise_new_operations(
    const ovstorage::LayerHandle& layer)
{
    CppWriteSource source;
    auto streamed = co_await layer.write_stream(
        "test://streamed-write",
        ovstorage::WriteStream(
            &source, cpp_write_source_next, cpp_write_source_drop),
        false,
        std::uint64_t{14});
    if (!succeeded("LayerHandle::write_stream", streamed) ||
        !streamed.value().has_size() || streamed.value().size() != 14 ||
        source.index != 2 || source.drops != 1) {
        std::cerr << "write_stream did not preserve content or ownership\n";
        co_return ovstorage::Result<bool>::success(false);
    }

    // The stub asserts that this message reaches its write_redirect slot.
    ovstorage::WriteOptions redirect_options;
    redirect_options.size_hint = std::uint64_t{5};
    redirect_options.checkpoint_message = "redirect checkpoint";
    auto initial = co_await layer.write_redirect(
        "test://redirect-write", std::move(redirect_options));
    if (!succeeded("LayerHandle::write_redirect", initial) ||
        initial.value().size() != 1 ||
        initial.value().continuation().size() != 4 ||
        initial.value().at(0) == nullptr ||
        std::string(initial.value().at(0)->method) != "PUT") {
        std::cerr << "write_redirect returned the wrong plan\n";
        co_return ovstorage::Result<bool>::success(false);
    }

    ovstorage::RedirectResult response;
    response.status_code = 201;
    response.captured_headers.push_back({"etag", "\"abc\""});
    response.captured_body = {'s', 'a', 'v', 'e', 'd'};
    std::vector<ovstorage::RedirectResult> first_results;
    first_results.push_back(response);
    auto continued = co_await layer.continue_write(
        "test://redirect-write", initial.value(), std::move(first_results));
    if (!succeeded("LayerHandle::continue_write redirects", continued) ||
        continued.value().is_done() ||
        continued.value().redirects().size() != 1) {
        std::cerr << "continue_write did not return the next redirect plan\n";
        co_return ovstorage::Result<bool>::success(false);
    }

    auto next = continued.value().take_redirects();
    std::vector<ovstorage::RedirectResult> second_results;
    second_results.push_back(std::move(response));
    auto finished = co_await layer.continue_write(
        "test://redirect-write", next, std::move(second_results));
    if (!succeeded("LayerHandle::continue_write done", finished) ||
        !finished.value().is_done() ||
        !finished.value().info().has_size() ||
        finished.value().info().size() != 5) {
        std::cerr << "continue_write did not return the final object info\n";
        co_return ovstorage::Result<bool>::success(false);
    }

    ovstorage::ReadOptions latest_options;
    latest_options.range_start = 2;
    latest_options.range_end_inclusive = 4;
    auto latest = co_await layer.get_latest_version(
        "test://latest-version", latest_options);
    if (!succeeded("LayerHandle::get_latest_version", latest) ||
        !latest.value().has_size() || latest.value().size() != 777) {
        std::cerr << "get_latest_version did not reach its dedicated slot\n";
        co_return ovstorage::Result<bool>::success(false);
    }

    ovstorage::WatchDirectoryOptions watch_options;
    watch_options.recursive = true;
    watch_options.include_metadata_changes = true;
    watch_options.poll_interval_ms = 25;
    std::vector<ovstorage::BackendChangeEvent> directory_events;
    auto directory_watch = co_await layer.watch_directory(
        "test://watched/", std::move(watch_options), nullptr,
        [&](const ovstorage::BackendChangeEvent& event) {
            directory_events.push_back(event);
        });
    if (!succeeded("LayerHandle::watch_directory", directory_watch) ||
        directory_events.size() != 3 ||
        directory_events[0].kind() !=
            OvStorage_BackendChangeEventKind_Opened ||
        directory_events[1].kind() !=
            OvStorage_BackendChangeEventKind_Object ||
        directory_events[2].kind() !=
            OvStorage_BackendChangeEventKind_Lapsed) {
        std::cerr << "watch_directory did not preserve the event stream\n";
        co_return ovstorage::Result<bool>::success(false);
    }

    // The options carry the poll cadence the stub asserts on; there is no
    // resume position on this surface, so a default watch and an explicit
    // one differ only in cadence and filters.
    auto watched_defaults =
        co_await layer.watch_directory("test://watched-default/");
    if (!succeeded("LayerHandle::watch_directory defaults", watched_defaults)) {
        std::cerr << "watch_directory defaults diverged from the C API\n";
        co_return ovstorage::Result<bool>::success(false);
    }

    int throwing_observer_calls = 0;
    auto throwing_watch = co_await layer.watch_directory(
        "test://throwing-watch/", {}, nullptr,
        [&](const ovstorage::BackendChangeEvent&) {
            ++throwing_observer_calls;
            throw std::runtime_error("watch observer blew up");
        });
    if (throwing_watch ||
        throwing_watch.error().code() != OvStorage_Status_Internal ||
        throwing_watch.error().message().find("watch observer blew up") ==
            std::string::npos ||
        throwing_observer_calls != 1) {
        std::cerr << "a throwing watch observer was not cancelled and "
                     "preserved as the first Internal failure\n";
        co_return ovstorage::Result<bool>::success(false);
    }

    ovstorage::CancelToken shared_cancel;
    std::mutex throwing_watch_mutex;
    std::condition_variable throwing_watch_seen;
    bool shared_observer_fired = false;
    int shared_observer_calls = 0;
    auto shared_throwing_watch = layer.watch_directory(
        "test://throwing-watch/", {}, &shared_cancel,
        [&](const ovstorage::BackendChangeEvent&) {
            {
                std::lock_guard<std::mutex> lock(throwing_watch_mutex);
                shared_observer_fired = true;
                ++shared_observer_calls;
            }
            throwing_watch_seen.notify_all();
            throw std::runtime_error("shared-token watch observer blew up");
        });
    {
        std::unique_lock<std::mutex> lock(throwing_watch_mutex);
        if (!throwing_watch_seen.wait_for(
                lock, std::chrono::seconds(5),
                [&] { return shared_observer_fired; })) {
            shared_cancel.cancel();
            auto abandoned_watch = co_await shared_throwing_watch;
            (void)abandoned_watch;
            std::cerr << "the shared-token watch observer never fired\n";
            co_return ovstorage::Result<bool>::success(false);
        }
    }

    ovstorage::ReadOptions shared_latest_options;
    shared_latest_options.range_start = 2;
    shared_latest_options.range_end_inclusive = 4;
    auto shared_latest = co_await layer.get_latest_version(
        "test://latest-version", shared_latest_options, &shared_cancel);
    const bool observer_cancelled_shared_token = shared_cancel.is_canceled();
    shared_cancel.cancel();
    auto shared_watch_result = co_await shared_throwing_watch;
    if (observer_cancelled_shared_token ||
        !succeeded("operation sharing a watch cancel token", shared_latest) ||
        shared_watch_result ||
        shared_watch_result.error().code() != OvStorage_Status_Internal ||
        shared_watch_result.error().message().find(
            "shared-token watch observer blew up") == std::string::npos ||
        shared_observer_calls != 1) {
        std::cerr << "a throwing watch observer cancelled a caller-owned "
                     "shared token or lost its Internal failure\n";
        co_return ovstorage::Result<bool>::success(false);
    }

    {
        ovstorage_c_source_new_ops_stub_arm_connection_script(0);
        std::vector<ovstorage::ConnectionChange> observed;
        auto watched = co_await layer.watch_connections(
            nullptr, [&](ovstorage::ConnectionChange& change) {
                observed.push_back(std::move(change));
            });
        // Inspect adopted payloads after terminal delivery, outside the callback.
        if (!succeeded("LayerHandle::watch_connections", watched) ||
            observed.size() != 5 ||
            observed[0].kind() != OvStorage_ConnectionChangeKind_Snapshot ||
            observed[0].snapshot().size() != 2 ||
            observed[1].kind() != OvStorage_ConnectionChangeKind_Added ||
            observed[1].connection().id() != "gamma" ||
            observed[1].connection().owning_target() != "a" ||
            observed[1].connection().auth_state_kind() !=
                OvStorage_ConnectionAuthStateKind_AwaitingAuth ||
            observed[1].connection().awaiting_auth_reason() !=
                OvStorage_AuthReason_NeverAuthenticated ||
            observed[2].kind() != OvStorage_ConnectionChangeKind_Updated ||
            observed[2].connection().id() != "gamma" ||
            observed[2].connection().owning_target() != "a" ||
            observed[2].connection().auth_state_kind() !=
                OvStorage_ConnectionAuthStateKind_Authenticated ||
            observed[2].connection().authenticated_expires_at_unix_nanos() !=
                std::uint64_t{1700000000123000000} ||
            observed[3].kind() != OvStorage_ConnectionChangeKind_Updated ||
            observed[3].connection().id() != "gamma" ||
            observed[3].connection().owning_target() != "a" ||
            observed[3].connection().auth_state_kind() !=
                OvStorage_ConnectionAuthStateKind_AwaitingAuth ||
            observed[3].connection().awaiting_auth_reason() !=
                OvStorage_AuthReason_RefreshTokenRevoked ||
            observed[4].kind() != OvStorage_ConnectionChangeKind_Removed ||
            observed[4].removed_id() != "beta" ||
            observed[4].removed_owning_target() != "b") {
            std::cerr << "watch_connections lost the scripted sequence or payloads\n";
            co_return ovstorage::Result<bool>::success(false);
        }

        ovstorage_c_source_new_ops_stub_arm_connection_script(1);
        observed.clear();
        auto snapshot_only = co_await layer.watch_connections(
            nullptr, [&](ovstorage::ConnectionChange& change) {
                observed.push_back(std::move(change));
            });
        if (!succeeded("snapshot-only stub connection watch", snapshot_only) ||
            observed.size() != 1 ||
            observed[0].kind() != OvStorage_ConnectionChangeKind_Snapshot ||
            observed[0].snapshot().size() != 2) {
            std::cerr << "snapshot-only connection watch did not terminate Ok\n";
            co_return ovstorage::Result<bool>::success(false);
        }

        ovstorage_c_source_new_ops_stub_arm_connection_script(0);
        int observer_calls = 0;
        auto throwing = co_await layer.watch_connections(
            nullptr, [&](ovstorage::ConnectionChange&) {
                ++observer_calls;
                throw std::runtime_error("connection watch observer blew up");
            });
        if (throwing || throwing.error().code() != OvStorage_Status_Internal ||
            throwing.error().message().find("connection watch observer blew up") ==
                std::string::npos || observer_calls != 1) {
            std::cerr << "connection watch lost the observer's first failure\n";
            co_return ovstorage::Result<bool>::success(false);
        }

        ovstorage_c_source_new_ops_stub_arm_connection_script(0);
        ovstorage::CancelToken cancel;
        observed.clear();
        auto cancelled = co_await layer.watch_connections(
            &cancel, [&](ovstorage::ConnectionChange& change) {
                observed.push_back(std::move(change));
                cancel.cancel();
            });
        if (!failed_with("connection watch cancelled from snapshot", cancelled,
                         OvStorage_Status_Cancelled) ||
            observed.size() != 1 ||
            observed[0].kind() != OvStorage_ConnectionChangeKind_Snapshot ||
            observed[0].snapshot().size() != 2) {
            std::cerr << "cancelled connection watch delivered events after snapshot\n";
            co_return ovstorage::Result<bool>::success(false);
        }
    }

    static const std::uint8_t secret[] = {1, 2, 3, 4};
    ovstorage::ConnectionRequest request("stub-kind");
    request.set_display_name("Probe Display");
    request.set_persist(true);
    if (!request.add_config(
            "endpoint",
            ovstorage::ConfigValue::string_("test://config-value")) ||
        !request.add_credential(
            "token",
            ovstorage::SecretValue::bytes(secret, 4))) {
        std::cerr << "could not build the probe request\n";
        co_return ovstorage::Result<bool>::success(false);
    }
    auto probed =
        co_await layer.probe("test://probe-target", request);
    if (!succeeded("LayerHandle::probe", probed) ||
        probed.value().id() != "probe-sentinel") {
        std::cerr << "probe did not preserve its borrowed request\n";
        co_return ovstorage::Result<bool>::success(false);
    }
    if (!request.add_config(
            "after-probe", ovstorage::ConfigValue::string_("still-live"))) {
        std::cerr << "probe consumed its borrowed request\n";
        co_return ovstorage::Result<bool>::success(false);
    }

    ovstorage::UpdateMetadataOptions metadata;
    if (!metadata.set("owner", "integration-test") ||
        !metadata.remove("obsolete")) {
        std::cerr << "could not build the connection metadata patch\n";
        co_return ovstorage::Result<bool>::success(false);
    }
    ovstorage::ConnectionAttributePatch patch;
    patch.display_name = "Updated Display";
    patch.access_mode = "read-write";
    patch.visible = false;
    patch.user_metadata = &metadata;
    auto updated = co_await layer.update_connection_attributes(
        "test://attributes-target", "connection-394", std::move(patch));
    if (!succeeded("LayerHandle::update_connection_attributes", updated) ||
        updated.value().id() != "attributes-sentinel") {
        std::cerr << "update_connection_attributes returned the wrong result\n";
        co_return ovstorage::Result<bool>::success(false);
    }

    co_return ovstorage::Result<bool>::success(true);
}

bool owned_error_code_names_remain_distinct(
    const ovstorage::Error& not_found)
{
    char not_configured_name[] = "NotConfigured";
    // This synthetic error tests wrapper ownership, not C-side status folding.
    OvStorage_Error raw_not_configured{};
    raw_not_configured.code = OvStorage_Status_NotFound;
    raw_not_configured.code_name = not_configured_name;

    ovstorage::Error not_configured(raw_not_configured);
    std::memset(not_configured_name, 'x', sizeof(not_configured_name) - 1);

    ovstorage::Error copied = not_configured;
    ovstorage::Error moved = std::move(copied);
    ovstorage::Error copy_assigned;
    copy_assigned = not_configured;
    ovstorage::Error move_assigned;
    move_assigned = std::move(copy_assigned);
    const ovstorage::Error status_only(
        OvStorage_Status_NotFound, "synthesized from a coarse status");

    if (not_found.code() != OvStorage_Status_NotFound ||
        !not_found.code_name().has_value() ||
        *not_found.code_name() != "NotFound" ||
        !not_configured.code_name().has_value() ||
        *not_configured.code_name() != "NotConfigured" ||
        !moved.code_name().has_value() ||
        *moved.code_name() != "NotConfigured" ||
        !move_assigned.code_name().has_value() ||
        *move_assigned.code_name() != "NotConfigured" ||
        status_only.code_name().has_value()) {
        std::cerr << "C++ Error did not preserve distinct owned code names "
                     "over the shared NotFound status\n";
        return false;
    }
    return true;
}

bool error_code_name_outlives_temporary_result()
{
    char code_name[] = "AuthorizationLeaseExpired";
    OvStorage_Error raw{};
    raw.code = OvStorage_Status_PermissionDenied;
    raw.code_name = code_name;

    const auto owned_name =
        ovstorage::Result<void>::failure(ovstorage::Error(raw))
            .error()
            .code_name();
    std::memset(code_name, 'x', sizeof(code_name) - 1);

    if (!owned_name.has_value() ||
        *owned_name != "AuthorizationLeaseExpired") {
        std::cerr << "C++ Error code name did not outlive a temporary Result\n";
        return false;
    }
    return true;
}

// Every object-I/O op below is reached with `co_await` on the coroutine
// `sync_wait` drives, so the awaiter handshake runs once per op.
ovstorage::task<bool> exercise_layer(const ovstorage::LayerHandle& layer,
                                     std::string root_address,
                                     std::string object_address)
{
    constexpr std::string_view payload = "ovstorage C++20 cc-test round trip";

    auto written = co_await layer.write(object_address, as_bytes(payload));
    if (!succeeded("LayerHandle::write", written)) {
        co_return ovstorage::Result<bool>::success(false);
    }
    if (!written.value().has_size() || written.value().size() != payload.size()) {
        std::cerr << "write returned unexpected object metadata\n";
        co_return ovstorage::Result<bool>::success(false);
    }

    auto stated = co_await layer.stat(object_address);
    if (!succeeded("LayerHandle::stat", stated)) {
        co_return ovstorage::Result<bool>::success(false);
    }
    if (!stated.value().has_size() || stated.value().size() != payload.size()) {
        std::cerr << "stat returned unexpected object metadata\n";
        co_return ovstorage::Result<bool>::success(false);
    }
    if (stated.value().etag_strength() !=
        OVSTORAGE_ETAG_STRENGTH_WEAK) {
        std::cerr << "the pure-C file backend did not declare its etag weak\n";
        co_return ovstorage::Result<bool>::success(false);
    }
    if (stated.value().has_versioned_address()) {
        std::cerr << "the pure-C file backend versions nothing, yet reported a "
                     "versioned address\n";
        co_return ovstorage::Result<bool>::success(false);
    }

    auto read = co_await layer.read_bytes(object_address);
    if (!succeeded("LayerHandle::read_bytes", read)) {
        co_return ovstorage::Result<bool>::success(false);
    }
    if (read.value().first.string() != payload) {
        std::cerr << "read_bytes returned unexpected data\n";
        co_return ovstorage::Result<bool>::success(false);
    }

    // Read preconditions reach the C host and the pure-C file backend.
    ovstorage::ReadOptions pinned;
    pinned.if_match_etag = stated.value().etag();
    auto pinned_bytes = co_await layer.read_bytes(object_address, pinned);
    auto pinned_stream = co_await layer.read_stream(object_address, pinned);
    auto pinned_local = co_await layer.read_local_file(object_address, pinned);
    if (!succeeded("pinned read_bytes", pinned_bytes) ||
        !succeeded("pinned read_stream", pinned_stream) ||
        !succeeded("pinned read_local_file", pinned_local)) {
        co_return ovstorage::Result<bool>::success(false);
    }
    if (pinned_bytes.value().first.string() != payload || as_text(pinned_stream.value()) != payload) {
        std::cerr << "pinned reads returned unexpected bytes\n";
        co_return ovstorage::Result<bool>::success(false);
    }
    pinned.if_match_etag = "stale-etag";
    auto stale_bytes = co_await layer.read_bytes(object_address, pinned);
    auto stale_stream = co_await layer.read_stream(object_address, pinned);
    auto stale_local = co_await layer.read_local_file(object_address, pinned);
    auto stale_latest = co_await layer.get_latest_version(object_address, pinned);
    if (stale_bytes.has_value() || stale_stream.has_value() || stale_local.has_value() || stale_latest.has_value() ||
        stale_bytes.error().code() != OvStorage_Status_PreconditionFailed ||
        stale_stream.error().code() != OvStorage_Status_PreconditionFailed ||
        stale_local.error().code() != OvStorage_Status_PreconditionFailed ||
        stale_latest.error().code() != OvStorage_Status_PreconditionFailed) {
        std::cerr << "a stale read validator did not fail with PreconditionFailed\n";
        co_return ovstorage::Result<bool>::success(false);
    }
    pinned.if_match_etag = std::string("prefix\0suffix", 13);
    auto nul_bytes = co_await layer.read_bytes(object_address, pinned);
    auto nul_stream = co_await layer.read_stream(object_address, pinned);
    auto nul_local = co_await layer.read_local_file(object_address, pinned);
    auto nul_latest = co_await layer.get_latest_version(object_address, pinned);
    if (nul_bytes.has_value() || nul_stream.has_value() || nul_local.has_value() || nul_latest.has_value() ||
        nul_bytes.error().code() != OvStorage_Status_InvalidArgument ||
        nul_stream.error().code() != OvStorage_Status_InvalidArgument ||
        nul_local.error().code() != OvStorage_Status_InvalidArgument ||
        nul_latest.error().code() != OvStorage_Status_InvalidArgument) {
        std::cerr << "a read validator with NUL was not rejected\n";
        co_return ovstorage::Result<bool>::success(false);
    }

    // ------------------------------------------------------------------
    // Ranged reads. The two shapes `OvStorage_ReadOptions` can carry are
    // both covered: a bounded window, and a start with no end (read to the
    // object's end). Windows are derived from `payload` rather than spelled
    // as literals, so they stay correct if the payload changes.
    // ------------------------------------------------------------------
    constexpr std::size_t window_start = 10;
    constexpr std::size_t window_end_inclusive = 14;
    const std::string_view bounded_window =
        payload.substr(window_start, window_end_inclusive - window_start + 1);
    const std::string_view trailing_window = payload.substr(window_start);

    ovstorage::ReadOptions bounded;
    bounded.range_start = window_start;
    bounded.range_end_inclusive = window_end_inclusive;

    ovstorage::ReadOptions from_offset;
    from_offset.range_start = window_start;

    auto bounded_bytes = co_await layer.read_bytes(object_address, bounded);
    if (!succeeded("LayerHandle::read_bytes with a bounded range",
                   bounded_bytes) ||
        !window_equals("read_bytes with a bounded range",
                       bounded_bytes.value().first.string(), bounded_window)) {
        co_return ovstorage::Result<bool>::success(false);
    }

    auto offset_bytes = co_await layer.read_bytes(object_address, from_offset);
    if (!succeeded("LayerHandle::read_bytes from an offset", offset_bytes) ||
        !window_equals("read_bytes from an offset",
                       offset_bytes.value().first.string(), trailing_window)) {
        co_return ovstorage::Result<bool>::success(false);
    }

    auto bounded_stream = co_await layer.read_stream(object_address, bounded);
    if (!succeeded("LayerHandle::read_stream with a bounded range",
                   bounded_stream) ||
        !window_equals("read_stream with a bounded range",
                       as_text(bounded_stream.value()), bounded_window)) {
        co_return ovstorage::Result<bool>::success(false);
    }

    auto offset_stream = co_await layer.read_stream(object_address, from_offset);
    if (!succeeded("LayerHandle::read_stream from an offset", offset_stream) ||
        !window_equals("read_stream from an offset",
                       as_text(offset_stream.value()), trailing_window)) {
        co_return ovstorage::Result<bool>::success(false);
    }

    // Read caps measure the returned window, including for whole-object reads.
    ovstorage::ReadOptions capped;
    capped.max_bytes = payload.size() - 1;
    auto over_cap_bytes = co_await layer.read_bytes(object_address, capped);
    auto over_cap_stream = co_await layer.read_stream(object_address, capped);
    if (!failed_with("read_bytes over max_bytes", over_cap_bytes,
                     OvStorage_Status_ReadCapExceeded) ||
        !failed_with("read_stream over max_bytes", over_cap_stream,
                     OvStorage_Status_ReadCapExceeded)) {
        co_return ovstorage::Result<bool>::success(false);
    }

    capped.max_bytes = payload.size();
    auto at_cap_bytes = co_await layer.read_bytes(object_address, capped);
    auto at_cap_stream = co_await layer.read_stream(object_address, capped);
    if (!succeeded("read_bytes at max_bytes", at_cap_bytes) ||
        !succeeded("read_stream at max_bytes", at_cap_stream) ||
        !window_equals("read_bytes at max_bytes",
                       at_cap_bytes.value().first.string(), payload) ||
        !window_equals("read_stream at max_bytes",
                       as_text(at_cap_stream.value()), payload)) {
        co_return ovstorage::Result<bool>::success(false);
    }

    bounded.max_bytes = bounded_window.size();
    auto at_cap_window = co_await layer.read_bytes(object_address, bounded);
    if (!succeeded("ranged read_bytes at max_bytes", at_cap_window) ||
        !window_equals("ranged read_bytes at max_bytes",
                       at_cap_window.value().first.string(), bounded_window)) {
        co_return ovstorage::Result<bool>::success(false);
    }
    bounded.max_bytes = bounded_window.size() - 1;
    auto over_cap_window = co_await layer.read_bytes(object_address, bounded);
    if (!failed_with("ranged read_bytes over max_bytes", over_cap_window,
                     OvStorage_Status_ReadCapExceeded)) {
        co_return ovstorage::Result<bool>::success(false);
    }
    bounded.max_bytes.reset();

    // `read_into` fills a caller-owned buffer: whole and ranged reads, a short
    // read into a larger buffer, the buffer size and `max_bytes` as caps, and
    // a stale etag.
    {
        auto view = [](const std::vector<std::byte>& buffer, std::size_t len) {
            return std::string_view(
                reinterpret_cast<const char*>(buffer.data()), len);
        };
        std::vector<std::byte> into(payload.size() + 8, std::byte{0});
        auto whole_into = co_await layer.read_into(object_address, into);
        if (!succeeded("read_into", whole_into) ||
            !window_equals("read_into",
                           view(into, whole_into.value().first), payload) ||
            !whole_into.value().second.has_size()) {
            co_return ovstorage::Result<bool>::success(false);
        }
        auto window_into = co_await layer.read_into(
            object_address, std::span(into).first(bounded_window.size()), bounded);
        if (!succeeded("ranged read_into", window_into) ||
            !window_equals("ranged read_into",
                           view(into, window_into.value().first), bounded_window)) {
            co_return ovstorage::Result<bool>::success(false);
        }
        auto short_into = co_await layer.read_into(
            object_address,
            std::span(into).first(bounded_window.size() - 1),
            bounded);
        auto short_whole = co_await layer.read_into(
            object_address, std::span(into).first(payload.size() - 1));
        ovstorage::ReadOptions into_capped;
        into_capped.max_bytes = payload.size() - 1;
        auto capped_into = co_await layer.read_into(object_address, into, into_capped);
        if (!failed_with("ranged read_into over the buffer", short_into,
                         OvStorage_Status_ReadCapExceeded) ||
            !failed_with("read_into over the buffer", short_whole,
                         OvStorage_Status_ReadCapExceeded) ||
            !failed_with("read_into over max_bytes", capped_into,
                         OvStorage_Status_ReadCapExceeded)) {
            co_return ovstorage::Result<bool>::success(false);
        }
        ovstorage::ReadOptions stale_into;
        stale_into.if_match_etag = std::string("stale-etag");
        auto stale_into_result = co_await layer.read_into(object_address, into, stale_into);
        if (!failed_with("read_into with a stale etag", stale_into_result,
                         OvStorage_Status_PreconditionFailed)) {
            co_return ovstorage::Result<bool>::success(false);
        }
    }

    // The host forwards caps for materialization and latest-version lookup;
    // the file backend permits both operations regardless of the cap.
    capped.max_bytes = 1;
    auto capped_local = co_await layer.read_local_file(object_address, capped);
    auto capped_latest = co_await layer.get_latest_version(object_address, capped);
    if (!succeeded("read_local_file with max_bytes", capped_local) ||
        !succeeded("get_latest_version with max_bytes", capped_latest)) {
        co_return ovstorage::Result<bool>::success(false);
    }

    // `read_local_file` materializes, and the `file://` backend's materialize
    // refuses a window (`ovc_file_materialize_result`). That refusal is what
    // proves the option reached the backend: an unranged materialize of the
    // same object succeeds, so a wrapper that dropped the range would answer
    // with a local path here instead of an error.
    ovstorage::Info materialized_snapshot;
    {
        auto materialized = co_await layer.read_local_file(object_address);
        if (!succeeded("LayerHandle::read_local_file", materialized)) {
            co_return ovstorage::Result<bool>::success(false);
        }
        if (materialized.value().path().empty()) {
            std::cerr << "read_local_file returned no local path\n";
            co_return ovstorage::Result<bool>::success(false);
        }
        const ovstorage::InfoView materialized_info = materialized.value().info();
        if (materialized_info.get() == nullptr ||
            !materialized_info.has_size() ||
            materialized_info.size() != payload.size()) {
            std::cerr << "read_local_file returned no usable metadata snapshot\n";
            co_return ovstorage::Result<bool>::success(false);
        }
        materialized_snapshot = materialized_info.clone();
        if (materialized_snapshot.get() == nullptr) {
            std::cerr << "LocalDelegate metadata clone failed\n";
            co_return ovstorage::Result<bool>::success(false);
        }

        ovstorage::LocalDelegate moved = std::move(materialized.value());
        if (!materialized.value().path().empty() ||
            materialized.value().info().get() != nullptr ||
            moved.path().empty() ||
            materialized_info.size() != payload.size()) {
            std::cerr << "LocalDelegate move did not transfer view ownership\n";
            co_return ovstorage::Result<bool>::success(false);
        }
    }
    if (!materialized_snapshot.has_size() ||
        materialized_snapshot.size() != payload.size()) {
        std::cerr << "cloned LocalDelegate metadata did not outlive its owner\n";
        co_return ovstorage::Result<bool>::success(false);
    }
    auto materialized_window =
        co_await layer.read_local_file(object_address, bounded);
    if (!failed_with_message("read_local_file with a byte range",
                             materialized_window,
                             OvStorage_Status_InvalidArgument,
                             "materialize does not accept a byte range")) {
        co_return ovstorage::Result<bool>::success(false);
    }

    // `OvStorage_ReadOptions` gates both endpoints behind one `has_range`
    // flag, so an end with no start would marshal to "no range at all" and
    // read the whole object. Every read verb refuses it in the wrapper, ahead
    // of the C ABI — pinned by the reason, since the backend answers
    // InvalidArgument for its own unrelated reasons.
    ovstorage::ReadOptions end_without_start;
    end_without_start.range_end_inclusive = window_end_inclusive;
    constexpr const char* range_reason = "a range end requires a range start";

    auto bad_bytes = co_await layer.read_bytes(object_address, end_without_start);
    if (!rejected_by_input_guard("read_bytes with a range end and no start",
                                 bad_bytes, range_reason)) {
        co_return ovstorage::Result<bool>::success(false);
    }
    auto bad_stream =
        co_await layer.read_stream(object_address, end_without_start);
    if (!rejected_by_input_guard("read_stream with a range end and no start",
                                 bad_stream, range_reason)) {
        co_return ovstorage::Result<bool>::success(false);
    }
    auto bad_local =
        co_await layer.read_local_file(object_address, end_without_start);
    if (!rejected_by_input_guard("read_local_file with a range end and no start",
                                 bad_local, range_reason)) {
        co_return ovstorage::Result<bool>::success(false);
    }
    if (bad_bytes.error().code_name().has_value() ||
        bad_stream.error().code_name().has_value() ||
        bad_local.error().code_name().has_value()) {
        std::cerr << "wrapper range rejection unexpectedly supplied a code name\n";
        co_return ovstorage::Result<bool>::success(false);
    }

    // An inverted window is the sibling of the shape above. It marshals
    // faithfully, so the wrapper refuses it for diagnostics rather than
    // expressibility: the C layer answers every malformed read with one
    // catch-all string that names neither the range nor the endpoint.
    ovstorage::ReadOptions inverted;
    inverted.range_start = window_end_inclusive;
    inverted.range_end_inclusive = window_start;
    constexpr const char* inverted_reason = "a range end precedes its start";

    auto inverted_bytes = co_await layer.read_bytes(object_address, inverted);
    if (!rejected_by_input_guard("read_bytes with an inverted range",
                                 inverted_bytes, inverted_reason)) {
        co_return ovstorage::Result<bool>::success(false);
    }
    auto inverted_stream = co_await layer.read_stream(object_address, inverted);
    if (!rejected_by_input_guard("read_stream with an inverted range",
                                 inverted_stream, inverted_reason)) {
        co_return ovstorage::Result<bool>::success(false);
    }
    auto inverted_local =
        co_await layer.read_local_file(object_address, inverted);
    if (!rejected_by_input_guard("read_local_file with an inverted range",
                                 inverted_local, inverted_reason)) {
        co_return ovstorage::Result<bool>::success(false);
    }

    // ------------------------------------------------------------------
    // Capabilities, asserted in BOTH polarities against one backend.
    //
    // A test that only checked the true fields would pass just as well
    // against a copy that hard-coded true, and one that only checked the
    // false fields would pass against a struct nobody wrote to. The bundled
    // C file backend happens to give both from one answer: it implements
    // write, delete, create_directory and delete_directory, and leaves its
    // write_stream and write_redirect vtable slots on the unsupported stubs
    // (`ovc_file_test_namespace_slots` pins that), so those two must read
    // false while the other four read true.
    // ------------------------------------------------------------------
    auto roots = co_await layer.list_address_roots();
    if (!succeeded("LayerHandle::list_address_roots", roots)) {
        co_return ovstorage::Result<bool>::success(false);
    }
    const OvStorage_RootInfo* root_info = roots.value().item_at(0);
    if (root_info == nullptr) {
        std::cerr << "list_address_roots returned no root to inspect\n";
        co_return ovstorage::Result<bool>::success(false);
    }
    auto routed_root = co_await layer.root_info_for(object_address);
    if (!succeeded("LayerHandle::root_info_for", routed_root)) {
        co_return ovstorage::Result<bool>::success(false);
    }
    const auto expected_owning_target =
        root_info->owning_target == nullptr
        ? std::nullopt
        : std::optional<std::string>(root_info->owning_target);
    if (routed_root.value().root() != root_info->root ||
        routed_root.value().layer_kind() != root_info->layer_kind ||
        routed_root.value().owning_target() != expected_owning_target) {
        std::cerr << "root_info_for disagreed with the routed root snapshot\n";
        co_return ovstorage::Result<bool>::success(false);
    }
    // The same property the C++17 contract pins through the Rust plugin,
    // asserted in BOTH polarities: the bundled C file backend must claim it,
    // and the layer must not hand a bare zero tail to the application.
    if (!root_info->reads_in_place) {
        std::cerr << "the C file backend's scheme root did not claim to read "
                     "in place\n";
        co_return ovstorage::Result<bool>::success(false);
    }
    if (!routed_root.value().reads_in_place()) {
        std::cerr << "root_info_for lost the scheme root's reads-in-place claim\n";
        co_return ovstorage::Result<bool>::success(false);
    }
    ovstorage::Capabilities caps;
    *caps.raw() = root_info->capabilities;

    struct CapabilityCase {
        const char* name;
        bool actual;
        bool expected;
    };
    const CapabilityCase capability_cases[] = {
        {"supports_write", caps.supports_write(), true},
        {"supports_delete", caps.supports_delete(), true},
        {"supports_if_match_delete", caps.supports_if_match_delete(), true},
        {"supports_create_directory", caps.supports_create_directory(), true},
        {"supports_delete_directory", caps.supports_delete_directory(), true},
        {"supports_write_stream", caps.supports_write_stream(), false},
        {"supports_write_redirect", caps.supports_write_redirect(), false},
    };
    for (const auto& c : capability_cases) {
        if (c.actual != c.expected) {
            std::cerr << "capability " << c.name << " read "
                      << (c.actual ? "true" : "false")
                      << " from the file backend, which reports "
                      << (c.expected ? "true" : "false") << '\n';
            co_return ovstorage::Result<bool>::success(false);
        }
    }

    // `owning_target` is the connection-op target, and it is NOT the root
    // URL: here it is the Layer instance name the Stack was built with.
    if (root_info->owning_target == nullptr ||
        std::string_view(root_info->owning_target) != "files") {
        std::cerr << "root owning_target read \""
                  << (root_info->owning_target == nullptr
                          ? "<null>"
                          : root_info->owning_target)
                  << "\" instead of the owning Layer instance \"files\"\n";
        co_return ovstorage::Result<bool>::success(false);
    }
    // Pinned as Native specifically, not merely "some value": a dropped
    // field would read as Native's own discriminant 0 only if Native were
    // the zero variant — which it is, so the assertion below is paired with
    // the `owning_target` one above, whose absent value is a null pointer.
    if (root_info->range_read_strategy !=
        OvStorage_RangeReadStrategy_Native) {
        std::cerr << "root range_read_strategy read "
                  << static_cast<int>(root_info->range_read_strategy)
                  << " instead of Native\n";
        co_return ovstorage::Result<bool>::success(false);
    }
    // The file backend associates no services with its roots.
    if (root_info->services_len != 0 || root_info->services != nullptr ||
        root_info->services_refreshed_at_unix_nanos != 0 ||
        !routed_root.value().services().empty()) {
        std::cerr << "file root reported " << root_info->services_len
                  << " services\n";
        co_return ovstorage::Result<bool>::success(false);
    }

    // ------------------------------------------------------------------
    // If-match preconditions on write. `supports_if_match_write` has been
    // advertised by this backend all along; until now no C or C++ caller
    // could act on it.
    // ------------------------------------------------------------------
    auto before_cas = co_await layer.stat(object_address);
    if (!succeeded("stat before a compare-and-swap write", before_cas)) {
        co_return ovstorage::Result<bool>::success(false);
    }
    const std::string current_etag = before_cas.value().etag();
    if (current_etag.empty()) {
        std::cerr << "the file backend reported no etag, so an if-match "
                     "precondition cannot be exercised\n";
        co_return ovstorage::Result<bool>::success(false);
    }

    constexpr std::string_view cas_payload = "compare-and-swap";
    ovstorage::WriteOptions match_current;
    match_current.if_match_etag = current_etag;
    auto cas_ok =
        co_await layer.write(object_address, as_bytes(cas_payload), match_current);
    if (!succeeded("write with a matching if_match_etag", cas_ok)) {
        co_return ovstorage::Result<bool>::success(false);
    }
    // "Reported ok" is not "wrote": read the object back.
    auto after_cas = co_await layer.read_bytes(object_address);
    if (!succeeded("read after a matching if_match_etag write", after_cas) ||
        !window_equals("write with a matching if_match_etag",
                       after_cas.value().first.string(), cas_payload)) {
        co_return ovstorage::Result<bool>::success(false);
    }

    // `current_etag` named the object BEFORE the write above, so it is
    // stale by construction rather than by an invented string — which is
    // the case a compare-and-swap actually has to detect.
    ovstorage::WriteOptions match_stale;
    match_stale.if_match_etag = current_etag;
    auto cas_stale =
        co_await layer.write(object_address, as_bytes(payload), match_stale);
    if (!failed_with_message("write with a stale if_match_etag", cas_stale,
                             OvStorage_Status_PreconditionFailed,
                             "write destination etag does not match")) {
        co_return ovstorage::Result<bool>::success(false);
    }
    // A refused precondition must leave the object untouched.
    auto after_stale = co_await layer.read_bytes(object_address);
    if (!succeeded("read after a stale if_match_etag write", after_stale) ||
        !window_equals("object after a refused if_match_etag write",
                       after_stale.value().first.string(), cas_payload)) {
        co_return ovstorage::Result<bool>::success(false);
    }

    // The two preconditions are mutually exclusive, refused rather than
    // given a precedence.
    ovstorage::WriteOptions both_preconditions;
    both_preconditions.no_overwrite = true;
    both_preconditions.if_match_etag = current_etag;
    auto refused_both = co_await layer.write(
        object_address, as_bytes(payload), both_preconditions);
    if (!rejected_by_input_guard(
            "write with both no_overwrite and if_match_etag", refused_both,
            "set both no_overwrite and if_match_etag")) {
        co_return ovstorage::Result<bool>::success(false);
    }

    // An empty etag is refused rather than read as "no precondition",
    // which is what a caller propagating an absent `Info::etag()` would
    // otherwise get: an unconditional overwrite where they asked for a
    // compare-and-swap.
    ovstorage::WriteOptions empty_etag;
    empty_etag.if_match_etag = std::string{};
    auto refused_empty =
        co_await layer.write(object_address, as_bytes(payload), empty_etag);
    if (!rejected_by_input_guard("write with an empty if_match_etag",
                                 refused_empty, "empty if_match_etag")) {
        co_return ovstorage::Result<bool>::success(false);
    }

    // The etag routes through the same string chokepoint every other
    // caller-supplied string does, so a non-UTF-8 one is refused by the
    // wrapper rather than reaching the C ABI.
    ovstorage::WriteOptions non_utf8_etag;
    non_utf8_etag.if_match_etag = std::string("\xff\xfe");
    auto refused_non_utf8 =
        co_await layer.write(object_address, as_bytes(payload), non_utf8_etag);
    if (!rejected_by_input_guard("write with a non-UTF-8 if_match_etag",
                                 refused_non_utf8,
                                 "if_match_etag is not valid UTF-8")) {
        co_return ovstorage::Result<bool>::success(false);
    }

    // Every one of the three refusals above is answered by the wrapper
    // before the C layer sees it, so the C layer's own copies are reachable
    // only from C — which is how a pure-C caller reaches them. Drive the raw
    // entry point at each.
    OvStorage_WriteOptions raw_both{};
    raw_both.no_overwrite = true;
    raw_both.if_match_etag = current_etag.c_str();
    if (!raw_write_is_rejected("write with both no_overwrite and if_match_etag",
                               layer, object_address, raw_both,
                               "set both no_overwrite and if_match_etag")) {
        co_return ovstorage::Result<bool>::success(false);
    }
    OvStorage_WriteOptions raw_empty{};
    static const char empty_c_etag[] = "";
    raw_empty.if_match_etag = empty_c_etag;
    if (!raw_write_is_rejected("write with an empty if_match_etag", layer,
                               object_address, raw_empty,
                               "empty if_match_etag")) {
        co_return ovstorage::Result<bool>::success(false);
    }
    OvStorage_WriteOptions raw_non_utf8{};
    static const char non_utf8_c_etag[] = "\xff\xfe";
    raw_non_utf8.if_match_etag = non_utf8_c_etag;
    if (!raw_write_is_rejected("write with a non-UTF-8 if_match_etag", layer,
                               object_address, raw_non_utf8,
                               "non-UTF-8 if_match_etag")) {
        co_return ovstorage::Result<bool>::success(false);
    }

    auto listed = co_await layer.list(root_address, true, ovstorage::InfoFields::none, 16);
    if (!succeeded("LayerHandle::list", listed)) {
        co_return ovstorage::Result<bool>::success(false);
    }
    if (listed.value().size() != 1 || listed.value().truncated() ||
        listed.value().address(0) != object_address) {
        std::cerr << "list did not return the round-trip object\n";
        co_return ovstorage::Result<bool>::success(false);
    }

    // The streamed form delivers the same entry without buffering: one
    // borrowed view per entry, then success.
    std::vector<std::string> streamed;
    auto streamed_listing = co_await layer.list_stream(
        root_address, OvStorage_ListOptions{}, nullptr,
        [&](const ovstorage::InfoView& entry) {
            streamed.push_back(entry.address());
        });
    if (!succeeded("LayerHandle::list_stream", streamed_listing)) {
        co_return ovstorage::Result<bool>::success(false);
    }
    if (streamed.size() != 1 || streamed[0] != object_address) {
        std::cerr << "list_stream did not deliver the round-trip object\n";
        co_return ovstorage::Result<bool>::success(false);
    }

    // A bound below the entry count is reported, not passed off as the
    // whole directory: the collection stops and says so.
    auto bounded_listing = co_await layer.list(root_address, true, ovstorage::InfoFields::none, 1);
    if (!succeeded("LayerHandle::list bounded", bounded_listing)) {
        co_return ovstorage::Result<bool>::success(false);
    }
    if (bounded_listing.value().size() != 1 ||
        bounded_listing.value().truncated()) {
        std::cerr << "a bound equal to the entry count must not report "
                     "truncation\n";
        co_return ovstorage::Result<bool>::success(false);
    }

    const std::string second_object_address =
        root_address + "cpp20-roundtrip-second.bin";
    auto second_written =
        co_await layer.write(second_object_address, as_bytes("second"));
    if (!succeeded("write of a second listing entry", second_written)) {
        co_return ovstorage::Result<bool>::success(false);
    }

    auto internally_bounded =
        co_await layer.list(root_address, true, ovstorage::InfoFields::none, 1);
    if (!succeeded("LayerHandle::list internally bounded", internally_bounded) ||
        internally_bounded.value().size() != 1 ||
        !internally_bounded.value().truncated()) {
        std::cerr << "an exceeded collection bound must report truncation\n";
        co_return ovstorage::Result<bool>::success(false);
    }

    ovstorage::CancelToken shared_listing_token;
    auto caller_bounded = co_await layer.list(
        root_address, true, ovstorage::InfoFields::none, 1, &shared_listing_token);
    if (!succeeded("LayerHandle::list with a shared token", caller_bounded) ||
        caller_bounded.value().size() != 1 ||
        !caller_bounded.value().truncated()) {
        std::cerr << "a caller-token collection must still report truncation\n";
        co_return ovstorage::Result<bool>::success(false);
    }
    if (shared_listing_token.is_canceled()) {
        std::cerr << "a bounded listing cancelled its caller-owned token\n";
        co_return ovstorage::Result<bool>::success(false);
    }
    auto sibling_read =
        co_await layer.read_bytes(object_address, &shared_listing_token);
    if (!succeeded("sibling read with the shared listing token", sibling_read)) {
        co_return ovstorage::Result<bool>::success(false);
    }

    auto second_deleted = co_await layer.delete_object(second_object_address);
    if (!succeeded("delete of the second listing entry", second_deleted)) {
        co_return ovstorage::Result<bool>::success(false);
    }

    // Error-path pins: exercise the wrapper's error -> Result marshaling
    // (detail::*_awaiter::on_complete), which the happy path never hits.
    auto missing = co_await layer.stat(root_address + "never-written.bin");
    if (!failed_with("stat of a missing address", missing,
                     OvStorage_Status_NotFound) ||
        !owned_error_code_names_remain_distinct(missing.error()) ||
        !error_code_name_outlives_temporary_result()) {
        co_return ovstorage::Result<bool>::success(false);
    }

    auto create_only = co_await layer.write(
        object_address, as_bytes(payload), /*no_overwrite=*/true);
    if (!failed_with("create-only write onto an existing object", create_only,
                     OvStorage_Status_AlreadyExists)) {
        co_return ovstorage::Result<bool>::success(false);
    }

    ovstorage::CancelToken cancelled_token;
    cancelled_token.cancel();
    auto cancelled = co_await layer.read_bytes(object_address, &cancelled_token);
    if (!failed_with("read_bytes with a pre-cancelled token", cancelled,
                     OvStorage_Status_Cancelled)) {
        co_return ovstorage::Result<bool>::success(false);
    }

    // An embedded NUL cannot cross the C ABI's char* boundary, so the
    // wrapper rejects it rather than letting `c_str()` truncate it. Pin
    // the guard on an address...
    const std::string nul_address("file:///tmp/a\0b.bin", 19);
    auto embedded_nul = co_await layer.stat(nul_address);
    if (!rejected_by_nul_guard("stat of an address with an embedded NUL",
                              embedded_nul)) {
        co_return ovstorage::Result<bool>::success(false);
    }

    // ...and on a non-address string input, so what is pinned is the
    // chokepoint every entry point routes through, not one verb's address.
    ovstorage::UpdateMetadataOptions nul_patch;
    const std::string nul_key("meta\0key", 8);
    auto nul_key_set = nul_patch.set(nul_key, "value");
    if (!rejected_by_nul_guard("metadata key carrying an embedded NUL",
                              nul_key_set)) {
        co_return ovstorage::Result<bool>::success(false);
    }

    // Delete through the wrapper, then pin that the object is gone.
    auto deleted = co_await layer.delete_object(object_address);
    if (!succeeded("LayerHandle::delete_object", deleted)) {
        co_return ovstorage::Result<bool>::success(false);
    }
    auto stat_after_delete = co_await layer.stat(object_address);
    if (!failed_with("stat after delete", stat_after_delete,
                     OvStorage_Status_NotFound)) {
        co_return ovstorage::Result<bool>::success(false);
    }

    co_return ovstorage::Result<bool>::success(true);
}

bool connection_watches_own_payloads_and_contain_exceptions(
    ovstorage::LayerHandle& file_layer, ovstorage::LayerHandle& stub_layer)
{
    using ovstorage::ConnectionChange;
    using ovstorage::sync_wait;

    // The file Layer offers only the initial snapshot and terminates Ok.
    ovstorage::ConnectionList snapshot;
    int snapshots = 0;
    bool payload_taken = false;
    auto snapshot_only = sync_wait(file_layer.watch_connections(
        nullptr, [&](ConnectionChange& change) {
            ++snapshots;
            if (change.kind() != OvStorage_ConnectionChangeKind_Snapshot) {
                throw std::runtime_error("expected the initial snapshot");
            }
            snapshot = change.take_snapshot();
            payload_taken = change.snapshot().size() == 0;
        }));
    if (!succeeded("snapshot-only connection watch", snapshot_only) ||
        snapshots != 1 || !payload_taken || snapshot.size() == 0) {
        return false;
    }

    // Retain entire events past terminal, then extract individual payloads.
    std::vector<ConnectionChange> events;
    auto watched = sync_wait(stub_layer.watch_connections(
        nullptr, [&](ConnectionChange& change) {
            events.push_back(std::move(change));
        }));
    if (!succeeded("scripted connection watch", watched) || events.size() != 5 ||
        events[0].kind() != OvStorage_ConnectionChangeKind_Snapshot ||
        events[1].kind() != OvStorage_ConnectionChangeKind_Added ||
        events[2].kind() != OvStorage_ConnectionChangeKind_Updated ||
        events[3].kind() != OvStorage_ConnectionChangeKind_Updated ||
        events[4].kind() != OvStorage_ConnectionChangeKind_Removed) {
        return false;
    }
    auto initial = events[0].take_snapshot();
    auto added = events[1].take_connection();
    if (initial.size() != 2 || initial.item_at(0) == nullptr ||
        std::string(initial.item_at(0)->id) != "alpha" ||
        events[0].snapshot().size() != 0 || events[1].connection().get() != nullptr ||
        added.id() != "gamma" || added.owning_target() != "a" ||
        events[2].connection().auth_state_kind() !=
            OvStorage_ConnectionAuthStateKind_Authenticated ||
        events[3].connection().auth_state_kind() !=
            OvStorage_ConnectionAuthStateKind_AwaitingAuth ||
        events[4].removed_id() != "beta" ||
        events[4].removed_owning_target() != "b") {
        return false;
    }

    // The removal strings must not borrow the callback's frame storage.
    char id[] = "removed";
    char target[] = "owner";
    OvStorage_ConnectionChangeEvent raw{};
    raw.kind = OvStorage_ConnectionChangeKind_Removed;
    raw.removed_id = id;
    raw.removed_owning_target = target;
    ConnectionChange copied(raw);
    id[0] = 'x';
    target[0] = 'x';
    raw.removed_owning_target = nullptr;
    ConnectionChange ambiguous(raw);
    if (copied.removed_id() != "removed" || copied.removed_owning_target() != "owner" ||
        ambiguous.removed_owning_target().has_value()) {
        return false;
    }
    ambiguous = std::move(copied);
    if (ambiguous.removed_id() != "removed") {
        return false;
    }

    // Throw with each owned payload type. A caller token stays untouched,
    // and the watch ends without invoking the observer again.
    for (bool caller_token : {false, true}) {
        for (int throw_on : {1, 2}) {
            ovstorage::CancelToken cancel;
            int calls = 0;
            auto failed = sync_wait(stub_layer.watch_connections(
                caller_token ? &cancel : nullptr, [&](ConnectionChange&) {
                    if (++calls == throw_on) {
                        throw std::runtime_error("connection observer blew up");
                    }
                }));
            if (failed || failed.error().code() != OvStorage_Status_Internal ||
                failed.error().message().find("connection observer blew up") ==
                    std::string::npos || calls != throw_on || cancel.is_canceled()) {
                std::cerr << "connection observer failure or cancellation was lost\n";
                return false;
            }
        }
    }

    // The watch retains cancellation state after the caller destroys its
    // token wrapper, including while terminal delivery removes the forwarding
    // registration.
    std::optional<ovstorage::CancelToken> temporary_cancel(std::in_place);
    int retained_calls = 0;
    auto retained_parent = sync_wait(stub_layer.watch_connections(
        &*temporary_cancel, [&](ConnectionChange&) {
            ++retained_calls;
            temporary_cancel.reset();
        }));
    if (!succeeded("connection watch after caller token destruction", retained_parent) ||
        temporary_cancel.has_value() || retained_calls != 5) {
        return false;
    }

    // Observer failure ends a live watch without cancelling the caller's
    // token. Other operations can still use that shared token.
    ovstorage_c_source_new_ops_stub_arm_connection_script(-1);
    ovstorage::CancelToken shared_cancel;
    int live_calls = 0;
    std::promise<void> live_observer;
    auto observer_seen = live_observer.get_future();
    auto live_failure = std::async(std::launch::async, [&] {
        return sync_wait(stub_layer.watch_connections(
            &shared_cancel, [&](ConnectionChange&) {
                ++live_calls;
                live_observer.set_value();
                throw std::runtime_error("live connection observer blew up");
            }));
    });
    const bool observer_arrived = observer_seen.wait_for(std::chrono::seconds(5)) ==
                                 std::future_status::ready;
    const bool live_finished = live_failure.wait_for(std::chrono::seconds(5)) ==
                               std::future_status::ready;
    const bool caller_was_cancelled = shared_cancel.is_canceled();
    auto shared_listing = sync_wait(file_layer.list_connections(&shared_cancel));
    if (!live_finished) {
        shared_cancel.cancel();
    }
    auto live_result = live_failure.get();
    ovstorage_c_source_new_ops_stub_arm_connection_script(0);
    if (!observer_arrived || !live_finished || caller_was_cancelled || live_result ||
        live_result.error().code() != OvStorage_Status_Internal ||
        live_result.error().message().find("live connection observer blew up") ==
            std::string::npos || live_calls != 1 ||
        !succeeded("operation sharing a connection watch cancel token",
                   shared_listing)) {
        std::cerr << "a live throwing connection observer did not preserve "
                     "the caller's token or its first failure\n";
        return false;
    }

    // Cancel through the caller's token while the stream waits for an event.
    ovstorage_c_source_new_ops_stub_arm_connection_script(-1);
    ovstorage::CancelToken forward_cancel;
    std::promise<void> live_snapshot;
    auto snapshot_seen = live_snapshot.get_future();
    auto live_cancelled = std::async(std::launch::async, [&] {
        return sync_wait(stub_layer.watch_connections(
            &forward_cancel,
            [&](ConnectionChange&) { live_snapshot.set_value(); }));
    });
    const bool snapshot_arrived = snapshot_seen.wait_for(std::chrono::seconds(5)) ==
                                  std::future_status::ready;
    ovstorage_cancel_token_cancel(forward_cancel.get());
    auto live_cancel_result = live_cancelled.get();
    ovstorage_c_source_new_ops_stub_arm_connection_script(0);
    if (!snapshot_arrived ||
        !failed_with("caller-cancelled live connection watch", live_cancel_result,
                     OvStorage_Status_Cancelled)) {
        return false;
    }

    auto unknown = sync_wait(stub_layer.watch_connections(
        nullptr, [](ConnectionChange&) { throw 7; }));
    if (unknown || unknown.error().code() != OvStorage_Status_Internal ||
        unknown.error().message().find("unknown exception") == std::string::npos) {
        return false;
    }
    if (!succeeded("connection watch without observer", sync_wait(stub_layer.watch_connections()))) {
        return false;
    }
    ovstorage::CancelToken cancelled;
    cancelled.cancel();
    int cancelled_calls = 0;
    auto cancelled_result = sync_wait(stub_layer.watch_connections(
        &cancelled, [&](ConnectionChange&) { ++cancelled_calls; }));
    if (!failed_with("pre-cancelled connection watch", cancelled_result,
                     OvStorage_Status_Cancelled) || cancelled_calls != 0) {
        return false;
    }
    ovstorage::LayerHandle empty;
    auto null_result = sync_wait(empty.watch_connections());
    return !null_result;
}

// Keep callback payloads and terminal completion independently observable:
// handle destruction must finish the coroutine before returning to its owner.
struct ConnectionWatchTrace {
    std::mutex mutex;
    std::condition_variable changed;
    std::vector<ovstorage::ConnectionChange> events;
    int completions = 0;
    OvStorage_Status status = OvStorage_Status_Internal;
    bool change_after_terminal = false;

    void observe(ovstorage::ConnectionChange& event)
    {
        std::lock_guard<std::mutex> lock(mutex);
        change_after_terminal = change_after_terminal || completions != 0;
        events.push_back(std::move(event));
        changed.notify_all();
    }

    template <class Predicate>
    bool wait(Predicate predicate)
    {
        std::unique_lock<std::mutex> lock(mutex);
        return changed.wait_for(lock, std::chrono::seconds(60), predicate);
    }

    // The caller holds mutex while callbacks can still append events.
    std::uint64_t last_expiry(const std::string& id) const
    {
        for (auto it = events.rbegin(); it != events.rend(); ++it) {
            if (it->kind() == OvStorage_ConnectionChangeKind_Updated &&
                it->connection().id() == id) {
                return it->connection().authenticated_expires_at_unix_nanos().value_or(0);
            }
        }
        return 0;
    }

    std::size_t size()
    {
        std::lock_guard<std::mutex> lock(mutex);
        return events.size();
    }

    bool has_snapshot(std::size_t rows, const char* first_id, std::size_t start) const
    {
        for (std::size_t index = start; index < events.size(); ++index) {
            const auto& event = events[index];
            if (event.kind() == OvStorage_ConnectionChangeKind_Snapshot &&
                event.snapshot().size() == rows && rows != 0 &&
                std::string(event.snapshot().item_at(0)->id) == first_id) {
                return true;
            }
        }
        return false;
    }
};

ovstorage::task<void> record_connection_watch_completion(
    ovstorage::task<void> watch, ConnectionWatchTrace& trace)
{
    auto result = co_await watch;
    {
        std::lock_guard<std::mutex> lock(trace.mutex);
        ++trace.completions;
        trace.status = result ? OvStorage_Status_Ok : result.error().code();
        trace.changed.notify_all();
    }
    co_return std::move(result);
}

bool connection_watch_stack_drop()
{
    for (bool caller_token : {false, true}) {
        auto imported = ovstorage::LayerHandle::import_handle(
            ovstorage_c_source_new_ops_stub_root());
        if (!succeeded("import for connection watch teardown", imported)) return false;
        std::optional<ovstorage::LayerHandle> layer(std::move(imported).value());
        ovstorage_c_source_new_ops_stub_arm_connection_script(-1);
        ovstorage::CancelToken cancel;
        ConnectionWatchTrace trace;
        auto watch = record_connection_watch_completion(layer->watch_connections(
            caller_token ? &cancel : nullptr,
            [&](ovstorage::ConnectionChange& event) { trace.observe(event); }), trace);
        bool ok = trace.wait([&] { return !trace.events.empty(); });
        if (ok) ovstorage_c_source_new_ops_stub_wait_connection_idle();
        layer.reset();
        {
            std::lock_guard<std::mutex> lock(trace.mutex);
            ok = ok && trace.completions == 1 && trace.status == OvStorage_Status_Ok &&
                 trace.events.size() == 1 &&
                 trace.events.front().kind() == OvStorage_ConnectionChangeKind_Snapshot &&
                 !trace.change_after_terminal && !cancel.is_canceled();
        }
        // A producer cannot invoke the retired observer after destruction.
        ovstorage_c_source_new_ops_stub_push_connection_change(1, "p", "a", 2000);
        auto result = ovstorage::sync_wait(std::move(watch));
        {
            std::lock_guard<std::mutex> lock(trace.mutex);
            ok = ok && trace.events.size() == 1 && trace.completions == 1 &&
                 !trace.change_after_terminal;
        }
        if (!succeeded("connection watch after LayerHandle destruction", result) || !ok) {
            std::cerr << "connection watch teardown did not complete exactly once before return\n";
            return false;
        }
    }
    return true;
}

bool connection_watch_merged_targets()
{
    auto imported = ovstorage::LayerHandle::import_handle(
        ovstorage_c_source_new_ops_stub_root());
    if (!succeeded("import for merged connection watch", imported)) return false;
    std::optional<ovstorage::LayerHandle> layer(std::move(imported).value());
    ovstorage_c_source_new_ops_stub_arm_connection_script(-1);
    ConnectionWatchTrace trace;
    auto watch = record_connection_watch_completion(layer->watch_connections(
        nullptr, [&](ovstorage::ConnectionChange& event) { trace.observe(event); }), trace);
    bool ok = trace.wait([&] { return !trace.events.empty(); });
    const auto initial_events = trace.size();
    ovstorage_c_source_new_ops_stub_push_connection_snapshot(1);
    ok = trace.wait([&] { return trace.has_snapshot(3, "shared", initial_events); }) && ok;
    ovstorage_c_source_new_ops_stub_push_connection_change(2, "unique", "c", 0);
    ok = trace.wait([&] {
        for (const auto& event : trace.events) {
            if (event.kind() == OvStorage_ConnectionChangeKind_Removed &&
                event.removed_id() == "unique") return true;
        }
        return false;
    }) && ok;
    const auto before_collision = trace.size();
    ovstorage_c_source_new_ops_stub_push_connection_change(2, "shared", "a", 0);
    ok = trace.wait([&] { return trace.has_snapshot(1, "shared", before_collision); }) && ok;
    layer.reset();
    auto result = ovstorage::sync_wait(std::move(watch));
    bool merged_snapshot = false, unique_removed = false;
    bool ambiguous_removed = false, refreshed = false;
    for (const auto& event : trace.events) {
        if (event.kind() == OvStorage_ConnectionChangeKind_Snapshot &&
            event.snapshot().size() == 3) {
            const auto* first = event.snapshot().item_at(0);
            const auto* second = event.snapshot().item_at(1);
            const auto* unique = event.snapshot().item_at(2);
            merged_snapshot = std::string(first->id) == "shared" &&
                std::string(first->owning_target) == "a" &&
                std::string(second->id) == "shared" &&
                std::string(second->owning_target) == "b" &&
                std::string(unique->id) == "unique" &&
                std::string(unique->owning_target) == "c";
        } else if (event.kind() == OvStorage_ConnectionChangeKind_Removed) {
            if (event.removed_id() == "unique") {
                unique_removed = event.removed_owning_target() == "c";
            } else if (event.removed_id() == "shared") {
                ambiguous_removed = unique_removed && !event.removed_owning_target().has_value();
            }
        } else if (ambiguous_removed &&
                   event.kind() == OvStorage_ConnectionChangeKind_Snapshot) {
            refreshed = event.snapshot().size() == 1 &&
                std::string(event.snapshot().item_at(0)->id) == "shared" &&
                std::string(event.snapshot().item_at(0)->owning_target) == "b";
        }
    }
    return succeeded("merged connection watch", result) && ok && merged_snapshot && unique_removed &&
        ambiguous_removed && refreshed && trace.completions == 1 &&
        !trace.change_after_terminal;
}

bool connection_watch_ordering()
{
    auto imported = ovstorage::LayerHandle::import_handle(
        ovstorage_c_source_new_ops_stub_root());
    if (!succeeded("import for connection watch ordering", imported)) return false;
    std::optional<ovstorage::LayerHandle> layer(std::move(imported).value());
    ovstorage_c_source_new_ops_stub_arm_connection_script(-1);
    ConnectionWatchTrace trace;
    auto watch = record_connection_watch_completion(layer->watch_connections(
        nullptr, [&](ovstorage::ConnectionChange& event) { trace.observe(event); }), trace);
    bool ok = trace.wait([&] { return !trace.events.empty(); });
    const auto initial_events = trace.size();
    ovstorage_c_source_new_ops_stub_push_connection_snapshot(0);
    ok = trace.wait([&] { return trace.has_snapshot(2, "p", initial_events); }) && ok;
    std::thread producer([] {
        for (std::int64_t step = 1; step <= 25; ++step) {
            ovstorage_c_source_new_ops_stub_push_connection_change(1, "p", "a", 1000 + step);
            ovstorage_c_source_new_ops_stub_push_connection_change(1, "q", "a", 2000 + step);
        }
    });
    producer.join();
    const bool delivered = trace.wait([&] {
        return trace.last_expiry("p") == 1025000000 && trace.last_expiry("q") == 2025000000;
    });
    layer.reset();
    auto result = ovstorage::sync_wait(std::move(watch));
    std::uint64_t last_p = 1000000000, last_q = 1000000000;
    int updates_p = 0, updates_q = 0;
    for (const auto& event : trace.events) {
        if (event.kind() != OvStorage_ConnectionChangeKind_Updated) continue;
        const auto& connection = event.connection();
        const auto expiry = connection.authenticated_expires_at_unix_nanos();
        const bool is_p = connection.id() == "p";
        auto& previous = is_p ? last_p : last_q;
        ok = ok && (is_p || connection.id() == "q") && connection.owning_target() == "a" &&
             expiry.has_value() && *expiry > previous;
        previous = expiry.value_or(0);
        ++(is_p ? updates_p : updates_q);
    }
    return succeeded("ordered connection watch", result) && ok && delivered &&
        !trace.events.empty() && trace.events.front().kind() == OvStorage_ConnectionChangeKind_Snapshot &&
        updates_p >= 1 && updates_p <= 25 && updates_q >= 1 && updates_q <= 25 &&
        last_p == 1025000000 && last_q == 2025000000 &&
        trace.completions == 1 && !trace.change_after_terminal;
}

bool connection_watch_back_pressure()
{
    auto imported = ovstorage::LayerHandle::import_handle(
        ovstorage_c_source_new_ops_stub_root());
    if (!succeeded("import for connection watch back-pressure", imported)) return false;
    std::optional<ovstorage::LayerHandle> layer(std::move(imported).value());
    ovstorage_c_source_new_ops_stub_arm_connection_script(-1);
    ConnectionWatchTrace trace;
    bool blocked = false, released = false;
    auto watch = record_connection_watch_completion(layer->watch_connections(
        nullptr, [&](ovstorage::ConnectionChange& event) {
            const bool block = event.kind() == OvStorage_ConnectionChangeKind_Updated &&
                event.connection().id() == "p" &&
                event.connection().authenticated_expires_at_unix_nanos() == 2000000000;
            trace.observe(event);
            if (block) {
                std::unique_lock<std::mutex> lock(trace.mutex);
                blocked = true;
                trace.changed.notify_all();
                trace.changed.wait(lock, [&] { return released; });
            }
        }), trace);
    bool ok = trace.wait([&] { return !trace.events.empty(); });
    const auto initial_events = trace.size();
    ovstorage_c_source_new_ops_stub_push_connection_snapshot(0);
    ok = trace.wait([&] { return trace.has_snapshot(2, "p", initial_events); }) && ok;
    ovstorage_c_source_new_ops_stub_push_connection_change(1, "p", "a", 2000);
    ok = trace.wait([&] { return blocked; }) && ok;
    for (std::int64_t step = 1; step <= 25; ++step) {
        ovstorage_c_source_new_ops_stub_push_connection_change(1, "p", "a", 3000 + step);
        ovstorage_c_source_new_ops_stub_push_connection_change(1, "q", "a", 4000 + step);
    }
    ovstorage_c_source_new_ops_stub_wait_connection_idle();
    // Listing the same Layer completes while delivery is held in the
    // observer, and returns the producer's final state before release.
    auto listing = std::async(std::launch::async, [&] {
        return ovstorage::sync_wait(layer->list_connections());
    });
    const bool listing_ready = listing.wait_for(std::chrono::seconds(60)) ==
                               std::future_status::ready;
    {
        std::lock_guard<std::mutex> lock(trace.mutex);
        ok = ok && blocked && !released && listing_ready && trace.completions == 0;
        released = true;
        trace.changed.notify_all();
    }
    auto listed = listing.get();
    if (listed && listed.value().size() == 2) {
        const auto* p = listed.value().item_at(0);
        const auto* q = listed.value().item_at(1);
        ok = ok && std::string(p->id) == "p" && std::string(q->id) == "q" &&
             std::string(p->owning_target) == "a" && std::string(q->owning_target) == "a" &&
             p->auth_state_kind == OvStorage_ConnectionAuthStateKind_Authenticated &&
             q->auth_state_kind == OvStorage_ConnectionAuthStateKind_Authenticated &&
             p->has_authenticated_expires_at && q->has_authenticated_expires_at &&
             p->authenticated_expires_at_unix_nanos == 3025000000 &&
             q->authenticated_expires_at_unix_nanos == 4025000000;
    } else {
        ok = false;
    }
    ok = trace.wait([&] {
        return trace.last_expiry("p") == 3025000000 && trace.last_expiry("q") == 4025000000;
    }) && ok;
    layer.reset();
    auto result = ovstorage::sync_wait(std::move(watch));
    int updates = 0;
    for (const auto& event : trace.events) {
        if (event.kind() == OvStorage_ConnectionChangeKind_Updated) ++updates;
    }
    return succeeded("listing during a blocked connection observer", listed) &&
        succeeded("connection watch after back-pressure", result) && ok && updates == 3 &&
        trace.completions == 1 && !trace.change_after_terminal;
}

bool connection_watch_concurrency_contracts()
{
    const bool ok = connection_watch_stack_drop() && connection_watch_merged_targets() &&
        connection_watch_ordering() && connection_watch_back_pressure();
    ovstorage_c_source_new_ops_stub_arm_connection_script(0);
    return ok;
}

// `authenticate_connection`'s observer must see each event AS IT ARRIVES,
// which is the entire reason the observer exists: a device-code flow emits
// its URL and user code and then waits for the user, so a host that only
// learns of them when the task resolves learns too late to act.
//
// The fixture is a Layer whose authenticate slot emits one DeviceCode event
// and then PARKS (`auth_event_stub_c.c`), imported through the handoff verbs.
// The park is what makes the ordering observable rather than assumed: this
// thread waits for the observer to fire, checks the driving task has NOT
// resolved, and only then releases the flow.
bool auth_observer_sees_events_while_the_flow_is_still_running()
{
    auto imported =
        ovstorage::LayerHandle::import_handle(ovstorage_c_source_auth_stub_root());
    if (!succeeded("import of the auth stub root", imported)) {
        return false;
    }
    ovstorage::LayerHandle layer = std::move(imported).value();

    std::mutex mutex;
    std::condition_variable seen;
    std::vector<OvStorage_AuthEventKind> observed;
    std::string observed_user_code;
    std::string observed_url;
    std::atomic<bool> resolved{false};
    ovstorage::Result<std::vector<ovstorage::AuthEvent>> outcome =
        ovstorage::Result<std::vector<ovstorage::AuthEvent>>::failure(
            ovstorage::Error{});

    std::thread worker([&] {
        outcome = ovstorage::sync_wait(layer.authenticate_connection(
            "files", "connection", OvStorage_InteractiveAuthCapability_None,
            /*auto_open_browser=*/false, nullptr,
            [&](const ovstorage::AuthEvent& event) {
                std::lock_guard<std::mutex> lock(mutex);
                observed.push_back(event.kind());
                observed_user_code =
                    event.device_code_user_code().value_or(std::string{});
                observed_url =
                    event.device_code_verification_url().value_or(std::string{});
                seen.notify_all();
            }));
        resolved.store(true, std::memory_order_release);
    });

    // Rendezvous with the stub's own signal, then with the observer's. BOTH
    // waits are bounded: "the flow never reached the Layer" and "the
    // observer never fired" are both regressions this pins, and either
    // should be reported here rather than wedge the test binary until the
    // job times out.
    bool ok = true;
    if (!ovstorage_c_source_auth_stub_wait_emitted()) {
        std::cerr << "the Layer's authenticate slot never ran, so the flow "
                     "never reached the point where an event is emitted\n";
        ovstorage_c_source_auth_stub_release();
        worker.join();
        return false;
    }
    bool observer_fired = false;
    {
        std::unique_lock<std::mutex> lock(mutex);
        observer_fired = seen.wait_for(lock, std::chrono::seconds(30),
            [&] { return !observed.empty(); });
    }

    if (!observer_fired) {
        std::cerr << "the observer never fired, though the Layer had already "
                     "emitted its DeviceCode event: events are not being "
                     "delivered as they arrive\n";
        ok = false;
    }
    if (ok && resolved.load(std::memory_order_acquire)) {
        std::cerr << "the auth task resolved before the observer ran, so the "
                     "observer proves nothing about delivery timing\n";
        ok = false;
    }
    if (ok) {
        if (observed.size() != 1 ||
            observed[0] != OvStorage_AuthEventKind_DeviceCode) {
            std::cerr << "observer did not see exactly one DeviceCode event\n";
            ok = false;
        } else if (observed_user_code !=
                       ovstorage_c_source_auth_stub_user_code() ||
                   observed_url !=
                       ovstorage_c_source_auth_stub_verification_url()) {
            std::cerr << "the observed DeviceCode event lacked the fields a "
                         "host needs to render the prompt: user_code=\""
                      << observed_user_code << "\" url=\"" << observed_url
                      << "\"\n";
            ok = false;
        }
    }

    ovstorage_c_source_auth_stub_release();
    worker.join();

    if (!succeeded("authenticate_connection", outcome)) {
        return false;
    }
    if (outcome.value().size() != 1) {
        std::cerr << "the resolved task delivered " << outcome.value().size()
                  << " events, want 1\n";
        ok = false;
    }
    return ok;
}

// Every LayerHandle verb that takes a string must route it through the
// wrapper's string-input chokepoint. A table rather than a handful of spot
// checks, because the failure this pins is a guard that is PRESENT but
// UNREACHABLE — a guard sitting inside the null-handle branch, after an
// unconditional `co_return`, is one spelling of that. That
// compiles, and a sibling verb's passing assertion covers for it. Only a
// per-verb sweep turns "every entry point is guarded" into something the
// build checks rather than something a comment claims.
//
// Each entry substitutes the bad value for ONE string parameter, so a verb
// taking two strings appears twice.

template <class T>
ovstorage::Error outcome_error(const ovstorage::Result<T>& result)
{
    if (result) {
        return ovstorage::Error(OvStorage_Status_Ok, "unexpectedly succeeded");
    }
    return result.error();
}

using GuardedVerb =
    std::function<ovstorage::Error(const ovstorage::LayerHandle&, const std::string&)>;

std::vector<std::pair<const char*, GuardedVerb>> guarded_verbs()
{
    using L = ovstorage::LayerHandle;
    const auto payload = as_bytes("x");
    return {
        {"stat(address)", [](const L& l, const std::string& b) {
             return outcome_error(ovstorage::sync_wait(l.stat(b))); }},
        {"read_bytes(address)", [](const L& l, const std::string& b) {
             return outcome_error(ovstorage::sync_wait(l.read_bytes(b))); }},
        {"read_stream(address)", [](const L& l, const std::string& b) {
             return outcome_error(ovstorage::sync_wait(l.read_stream(b))); }},
        {"read_local_file(address)", [](const L& l, const std::string& b) {
             return outcome_error(ovstorage::sync_wait(l.read_local_file(b))); }},
        {"write(address)", [payload](const L& l, const std::string& b) {
             return outcome_error(ovstorage::sync_wait(l.write(b, payload))); }},
        {"write_stream(address)", [](const L& l, const std::string& b) {
             return outcome_error(ovstorage::sync_wait(
                 l.write_stream(b, ovstorage::WriteStream{}))); }},
        {"write_redirect(address)", [](const L& l, const std::string& b) {
             return outcome_error(ovstorage::sync_wait(l.write_redirect(b))); }},
        {"continue_write(address)", [](const L& l, const std::string& b) {
             ovstorage::WriteRedirectBatch redirects;
             return outcome_error(ovstorage::sync_wait(
                 l.continue_write(b, redirects, {}))); }},
        {"delete_object(address)", [](const L& l, const std::string& b) {
             return outcome_error(ovstorage::sync_wait(l.delete_object(b))); }},
        {"list(prefix)", [](const L& l, const std::string& b) {
             return outcome_error(ovstorage::sync_wait(l.list(b))); }},
        {"list_stream(prefix)", [](const L& l, const std::string& b) {
             return outcome_error(ovstorage::sync_wait(l.list_stream(b))); }},
        {"list_versions(address)", [](const L& l, const std::string& b) {
             return outcome_error(ovstorage::sync_wait(l.list_versions(b))); }},
        {"list_versions_stream(address)", [](const L& l, const std::string& b) {
             return outcome_error(
                 ovstorage::sync_wait(l.list_versions_stream(b))); }},
        {"get_latest_version(address)", [](const L& l, const std::string& b) {
             return outcome_error(
                 ovstorage::sync_wait(l.get_latest_version(b))); }},
        {"watch_directory(prefix)", [](const L& l, const std::string& b) {
             return outcome_error(
                 ovstorage::sync_wait(l.watch_directory(b))); }},
        {"copy(src)", [](const L& l, const std::string& b) {
             return outcome_error(ovstorage::sync_wait(l.copy(b, "file:///tmp/b"))); }},
        {"copy(dest)", [](const L& l, const std::string& b) {
             return outcome_error(ovstorage::sync_wait(l.copy("file:///tmp/a", b))); }},
        {"rename(src)", [](const L& l, const std::string& b) {
             return outcome_error(ovstorage::sync_wait(l.rename(b, "file:///tmp/b"))); }},
        {"rename(dest)", [](const L& l, const std::string& b) {
             return outcome_error(ovstorage::sync_wait(l.rename("file:///tmp/a", b))); }},
        {"create_directory(address)", [](const L& l, const std::string& b) {
             return outcome_error(ovstorage::sync_wait(l.create_directory(b))); }},
        {"delete_directory(address)", [](const L& l, const std::string& b) {
             return outcome_error(ovstorage::sync_wait(l.delete_directory(b))); }},
        {"update_metadata(address)", [](const L& l, const std::string& b) {
             ovstorage::UpdateMetadataOptions options;
             return outcome_error(
                 ovstorage::sync_wait(l.update_metadata(b, options))); }},
        {"check_access(address)", [](const L& l, const std::string& b) {
             return outcome_error(ovstorage::sync_wait(l.check_access(b, true))); }},
        {"probe(target)", [](const L& l, const std::string& b) {
             ovstorage::ConnectionRequest request("file");
             return outcome_error(
                 ovstorage::sync_wait(l.probe(b, request))); }},
        {"add_connection(target)", [](const L& l, const std::string& b) {
             ovstorage::ConnectionRequest request("file");
             return outcome_error(
                 ovstorage::sync_wait(l.add_connection(b, std::move(request)))); }},
        {"replace_connection(target)", [](const L& l, const std::string& b) {
             ovstorage::ConnectionRequest request("file");
             return outcome_error(ovstorage::sync_wait(
                 l.replace_connection(b, "id", std::move(request)))); }},
        {"replace_connection(connection_id)", [](const L& l, const std::string& b) {
             ovstorage::ConnectionRequest request("file");
             return outcome_error(ovstorage::sync_wait(
                 l.replace_connection("files", b, std::move(request)))); }},
        {"remove_connection(target)", [](const L& l, const std::string& b) {
             return outcome_error(
                 ovstorage::sync_wait(l.remove_connection(b, "id"))); }},
        {"remove_connection(connection_id)", [](const L& l, const std::string& b) {
             return outcome_error(
                 ovstorage::sync_wait(l.remove_connection("files", b))); }},
        {"update_connection_credentials(target)", [](const L& l, const std::string& b) {
             ovstorage::SecretBundle bundle;
             return outcome_error(ovstorage::sync_wait(
                 l.update_connection_credentials(b, "id", std::move(bundle)))); }},
        {"update_connection_credentials(connection_id)",
         [](const L& l, const std::string& b) {
             ovstorage::SecretBundle bundle;
             return outcome_error(ovstorage::sync_wait(
                 l.update_connection_credentials("files", b, std::move(bundle)))); }},
        {"update_connection_attributes(target)",
         [](const L& l, const std::string& b) {
             return outcome_error(ovstorage::sync_wait(
                 l.update_connection_attributes(
                     b, "id", ovstorage::ConnectionAttributePatch{}))); }},
        {"update_connection_attributes(connection_id)",
         [](const L& l, const std::string& b) {
             return outcome_error(ovstorage::sync_wait(
                 l.update_connection_attributes(
                     "files", b, ovstorage::ConnectionAttributePatch{}))); }},
        {"update_connection_attributes(display_name)",
         [](const L& l, const std::string& b) {
             ovstorage::ConnectionAttributePatch patch;
             patch.display_name = b;
             return outcome_error(ovstorage::sync_wait(
                 l.update_connection_attributes(
                     "files", "id", std::move(patch)))); }},
        {"update_connection_attributes(access_mode)",
         [](const L& l, const std::string& b) {
             ovstorage::ConnectionAttributePatch patch;
             patch.access_mode = b;
             return outcome_error(ovstorage::sync_wait(
                 l.update_connection_attributes(
                     "files", "id", std::move(patch)))); }},
        {"authenticate_connection(target)", [](const L& l, const std::string& b) {
             return outcome_error(ovstorage::sync_wait(
                 l.authenticate_connection(b, "id"))); }},
        {"authenticate_connection(connection_id)", [](const L& l, const std::string& b) {
             return outcome_error(ovstorage::sync_wait(
                 l.authenticate_connection("files", b))); }},
    };
}

bool every_string_verb_is_guarded(const ovstorage::LayerHandle& layer)
{
    // "file:///tmp/a\0b" truncates to a valid address; "\x80" is a lone UTF-8
    // continuation byte. Both are ordinary `std::string` values.
    const std::pair<std::string, const char*> bad_inputs[] = {
        {std::string("file:///tmp/a\0b.bin", 19), "embedded NUL"},
        {std::string("file:///tmp/a\x80", 14), "not valid UTF-8"},
    };

    bool ok = true;
    for (const auto& [name, invoke] : guarded_verbs()) {
        for (const auto& [bad, reason] : bad_inputs) {
            const ovstorage::Error error = invoke(layer, bad);
            if (error.code() != OvStorage_Status_InvalidArgument ||
                error.code_name().has_value() ||
                error.message().find(reason) == std::string::npos) {
                std::cerr << name << " did not reject a " << reason
                          << " input through the wrapper's guard: status "
                          << static_cast<int>(error.code()) << " \""
                          << error.message() << "\"\n";
                ok = false;
            }
        }
    }
    return ok;
}

// A `std::string` can hold bytes that are not UTF-8, and the C ABI rejects
// those in the same prologue that decides whether it consumed a handed-over
// handle. Two things are pinned here.
//
// First: the wrapper's own guard is what rejects them, so that prologue is
// unreachable for a reason a caller controls.
//
// Second, and the point of the exercise: the connection request is STILL
// OWNED afterwards, so the caller can correct the target and retry with the
// same builder. The wrapper's guard runs before it releases the raw pointer,
// which is what keeps a caller-attributable rejection retryable; past that
// point the request is spent whichever way the C call goes, because the C
// side reports what it took by clearing the slot rather than by status.
bool non_utf8_input_never_orphans_a_request(const ovstorage::LayerHandle& layer)
{
    // 0x80 is a stray UTF-8 continuation byte: a perfectly good
    // `std::string`, and not valid UTF-8.
    const std::string not_utf8("files", 6);

    ovstorage::ConnectionRequest request("file");
    if (request.raw() == nullptr) {
        std::cerr << "failed to create the connection request\n";
        return false;
    }
    auto outcome = ovstorage::sync_wait(
        layer.add_connection(not_utf8, std::move(request)));
    if (!rejected_by_input_guard("add_connection with a non-UTF-8 target",
                                 outcome, "not valid UTF-8")) {
        return false;
    }
    if (request.raw() == nullptr) {
        std::cerr << "add_connection released the request into a call that "
                     "never consumed it\n";
        return false;
    }

    const std::string embedded_nul("id\0suffix", 9);
    for (const auto& bad : {not_utf8, embedded_nul}) {
        const char* reason = bad == not_utf8 ? "not valid UTF-8" : "embedded NUL";
        auto bad_target = ovstorage::sync_wait(
            layer.replace_connection(bad, "incumbent", std::move(request)));
        if (!rejected_by_input_guard("replace_connection target", bad_target, reason) ||
            request.raw() == nullptr) return false;
        auto bad_id = ovstorage::sync_wait(
            layer.replace_connection("files", bad, std::move(request)));
        if (!rejected_by_input_guard("replace_connection id", bad_id, reason) ||
            request.raw() == nullptr) return false;
    }

    ovstorage::LayerHandle null_layer;
    auto null_handle = ovstorage::sync_wait(
        null_layer.replace_connection("files", "incumbent", std::move(request)));
    if (!failed_with("replace_connection null handle", null_handle,
                     OvStorage_Status_InvalidArgument) || request.raw() == nullptr) {
        return false;
    }

    // A valid request reaches the file backend's Unsupported default, after
    // the C host has consumed the builder and cleared the ownership slot.
    ovstorage::ConnectionRequest unsupported_request("file");
    auto unsupported = ovstorage::sync_wait(
        layer.replace_connection("files", "incumbent", std::move(unsupported_request)));
    if (!failed_with("replace_connection file backend", unsupported,
                     OvStorage_Status_Unsupported) || unsupported_request.raw() != nullptr) {
        return false;
    }

    // The same guard on an ordinary object verb, which owns no handle.
    auto stated = ovstorage::sync_wait(layer.stat(not_utf8));
    return rejected_by_input_guard("stat of a non-UTF-8 address", stated,
                                   "not valid UTF-8");
}

// `task<T>` is eager: the operation is submitted by the call, not by the
// await. The header says so; this checks it, because a caller who believes
// otherwise can construct a destructive operation thinking it inert.
//
// The stub Layer makes it observable without an await: it signals the moment
// its slot runs, so waiting on that signal while never touching the task
// proves the call alone started the work.
bool tasks_are_eager()
{
    auto imported =
        ovstorage::LayerHandle::import_handle(ovstorage_c_source_auth_stub_root());
    if (!succeeded("import of the auth stub root", imported)) {
        return false;
    }
    ovstorage::LayerHandle layer = std::move(imported).value();

    bool started = false;
    {
        // Constructed and never awaited.
        auto pending = layer.authenticate_connection("files", "connection");
        started = ovstorage_c_source_auth_stub_wait_emitted() != 0;
        ovstorage_c_source_auth_stub_release();
        // `pending` is abandoned here, which is the drop-before-await path
        // the standalone task-drop regressions cover under ASan.
    }
    if (!started) {
        std::cerr << "an un-awaited task never reached the Layer, so the task "
                     "is not eager and the header's guidance is wrong\n";
        return false;
    }
    return true;
}

// The observer is user code invoked from a C callback, so an exception
// escaping it would unwind through the C stream pump — undefined, and it
// would skip the pump's own cleanup. Without the catch this aborts the
// process (`terminate called after throwing an instance of ...`), so the
// assertion is simply that the program is still here to make it.
bool a_throwing_auth_observer_does_not_escape(bool failed_ending)
{
    auto imported =
        ovstorage::LayerHandle::import_handle(ovstorage_c_source_auth_stub_root());
    if (!succeeded("import of the auth stub root", imported)) {
        return false;
    }
    ovstorage::LayerHandle layer = std::move(imported).value();
    ovstorage_c_source_auth_stub_set_failed(failed_ending);
    // No park: the flow should reach its terminal on its own.
    ovstorage_c_source_auth_stub_release();

    int observer_calls = 0;
    auto outcome = ovstorage::sync_wait(layer.authenticate_connection(
        "files", "connection", OvStorage_InteractiveAuthCapability_None,
        /*auto_open_browser=*/false, nullptr,
        [&](const ovstorage::AuthEvent&) {
            ++observer_calls;
            throw std::runtime_error("observer blew up");
        }));

    if (outcome) {
        std::cerr << "a throwing observer left the task successful; the "
                     "failure was swallowed rather than reported\n";
        return false;
    }
    if (outcome.error().code() != OvStorage_Status_Internal ||
        outcome.error().message().find("observer blew up") == std::string::npos) {
        std::cerr << "a throwing observer did not surface as an Internal "
                     "failure naming what was thrown: status "
                  << static_cast<int>(outcome.error().code()) << " \""
                  << outcome.error().message() << "\"\n";
        return false;
    }
    if (observer_calls != 1) {
        std::cerr << "the auth observer was called again after throwing\n";
        return false;
    }
    return true;
}

bool a_failed_last_event_fails_the_auth_task()
{
    auto imported =
        ovstorage::LayerHandle::import_handle(ovstorage_c_source_auth_stub_root());
    if (!succeeded("import of the auth stub root", imported)) {
        return false;
    }
    ovstorage::LayerHandle layer = std::move(imported).value();
    ovstorage_c_source_auth_stub_set_failed(1);
    ovstorage_c_source_auth_stub_release();

    auto outcome = ovstorage::sync_wait(
        layer.authenticate_connection("files", "connection"));
    if (outcome) {
        std::cerr << "a Failed last auth event left the task successful\n";
        return false;
    }
    if (outcome.error().code() != OvStorage_Status_PermissionDenied ||
        outcome.error().code_name() != "AuthRequired" ||
        outcome.error().message().find("stub sign-in denied") == std::string::npos) {
        std::cerr << "a Failed last auth event did not preserve its error details\n";
        return false;
    }
    return true;
}

// The embedded-NUL chokepoint also covers the non-coroutine builders,
// whose failure channels differ per entry point: a Result for the Stack
// verbs, a null handle for `ConfigValue`, `false` for the request setters.
bool builders_reject_embedded_nul()
{
    // "files" is a declared instance, so without the guard the truncated
    // id would be ACCEPTED — the guard is the only reason this fails.
    const std::string nul_id("files\0shadow", 12);

    ovstorage::Registry registry;
    ovstorage::Stack stack;
    if (!succeeded("Stack::add_layer", stack.add_layer(registry, "files", "file"))) {
        return false;
    }
    auto rooted = stack.set_root(nul_id);
    if (!rejected_by_nul_guard("Stack::set_root with an embedded NUL", rooted)) {
        return false;
    }

    if (ovstorage::ConfigValue::string_(std::string("a\0b", 3)).raw() != nullptr) {
        std::cerr << "ConfigValue::string_ accepted an embedded NUL\n";
        return false;
    }

    ovstorage::ConnectionRequest request("file");
    if (request.add_config(std::string("ro\0ot", 5),
                           ovstorage::ConfigValue::string_("file:///tmp/"))) {
        std::cerr << "ConnectionRequest::add_config accepted an embedded NUL key\n";
        return false;
    }

    return true;
}

bool stack_persistence_id_validates_inputs()
{
    ovstorage::Stack stack;
    if (!succeeded("Stack::set_persistence_id", stack.set_persistence_id("app-a")) ||
        !succeeded("Stack::set_persistence_id empty", stack.set_persistence_id("")) ||
        !succeeded("Stack::set_persistence_id reset", stack.set_persistence_id("app-a")) ||
        !succeeded("Stack::set_persistence_id absent", stack.set_persistence_id())) {
        return false;
    }

    auto padded = stack.set_persistence_id(" app-a ");
    if (!failed_with("Stack::set_persistence_id with surrounding whitespace",
                     padded, OvStorage_Status_InvalidArgument)) {
        return false;
    }
    auto embedded_nul = stack.set_persistence_id(std::string("app-a\0shadow", 12));
    return rejected_by_nul_guard(
        "Stack::set_persistence_id with an embedded NUL", embedded_nul);
}

bool layer_config_retains_value_on_failure()
{
    ovstorage::Registry registry;
    ovstorage::Stack stack;
    if (!succeeded("Stack::add_layer for Layer config",
                   stack.add_layer(registry, "files", "file"))) {
        return false;
    }

    auto accepted = ovstorage::ConfigValue::string_("accepted");
    auto configured =
        stack.add_layer_config("files", "mode", std::move(accepted));
    if (!succeeded("Stack::add_layer_config", configured) ||
        accepted.raw() != nullptr) {
        std::cerr << "successful Layer config did not consume its value\n";
        return false;
    }

    auto retained = ovstorage::ConfigValue::string_("first");
    auto rejected =
        stack.add_layer_config("missing", "mode", std::move(retained));
    const char* retained_text =
        retained.raw() == nullptr
            ? nullptr
            : ovstorage_config_value_as_string(retained.raw());
    if (rejected || retained_text == nullptr ||
        std::string(retained_text) != "first") {
        std::cerr << "rejected Layer config did not retain a usable value\n";
        return false;
    }
    return true;
}

// A default-constructed LayerHandle is null. The wrapper short-circuits
// before entering the C ABI so a coroutine caller still sees the ordinary
// failed-Result shape rather than an inline C callback.
bool null_handle_short_circuits()
{
    ovstorage::LayerHandle empty;
    auto outcome = ovstorage::sync_wait(empty.stat("file:///nowhere.bin"));
    return failed_with("stat through a null LayerHandle", outcome,
                       OvStorage_Status_InvalidArgument) &&
        !outcome.error().code_name().has_value();
}

bool host_setup_error_keeps_coarse_name(const std::string& directory)
{
    const auto malformed_config = ovstorage::StackConfig::from_toml_str("[ovstorage");
    if (!failed_with("parsing malformed configuration", malformed_config,
                     OvStorage_Status_InvalidArgument) ||
        malformed_config.error().code_name() != "InvalidArgument") {
        std::cerr << "C-side invalid argument did not carry its coarse name\n";
        return false;
    }
    const auto missing_config = ovstorage::StackConfig::from_toml_path(
        directory + "/absent-ovstorage.toml");
    if (!failed_with("loading an absent configuration file", missing_config,
                     OvStorage_Status_NotFound)) {
        return false;
    }
    if (missing_config.error().code_name() != "NotFound") {
        std::cerr << "host setup failure did not retain its coarse code name\n";
        return false;
    }
    return true;
}

bool run_roundtrip(const std::string& root_address,
                   const std::string& object_address)
{
    ovstorage::Registry registry;
    if (registry.get() == nullptr) {
        std::cerr << "failed to create the registry\n";
        return false;
    }

    const std::string config_toml =
        "[ovstorage]\n"
        "root = \"files\"\n"
        "[ovstorage.layers.files]\n"
        "kind = \"file\"\n"
        "[[ovstorage.connections]]\n"
        "target = \"files\"\n"
        "backend_kind = \"file\"\n"
        "config = { root = \"" + root_address + "\" }\n";
    auto parsed = ovstorage::StackConfig::from_toml_str(config_toml);
    if (!succeeded("StackConfig::from_toml_str", parsed)) {
        return false;
    }
    ovstorage::StackConfig config = std::move(parsed).value();
    // No Plugin exists or is registered. Config-driven success proves that a
    // fresh Registry resolves the seeded built-in file factory.
    auto built = ovstorage::sync_wait(config.build(registry));
    if (!succeeded("StackConfig::build", built)) {
        return false;
    }
    ovstorage::LayerHandle layer = std::move(built).value();

    auto outcome = ovstorage::sync_wait(
        exercise_layer(layer, root_address, object_address));
    if (!succeeded("round-trip coroutine", outcome)) {
        return false;
    }
    if (!outcome.value() || !null_handle_short_circuits() ||
        !builders_reject_embedded_nul() ||
        !stack_persistence_id_validates_inputs() ||
        !layer_config_retains_value_on_failure() ||
        !non_utf8_input_never_orphans_a_request(layer) ||
        !every_string_verb_is_guarded(layer)) {
        return false;
    }

    auto imported_new_ops = ovstorage::LayerHandle::import_handle(
        ovstorage_c_source_new_ops_stub_root());
    if (!succeeded("import of the new-operation stub root", imported_new_ops)) {
        return false;
    }
    ovstorage::LayerHandle new_ops_layer =
        std::move(imported_new_ops).value();
    auto new_operations =
        ovstorage::sync_wait(exercise_new_operations(new_ops_layer));
    return succeeded("new C++ operation wrappers", new_operations) &&
        new_operations.value() &&
        connection_watches_own_payloads_and_contain_exceptions(layer, new_ops_layer) &&
        connection_watch_concurrency_contracts() &&
        auth_observer_sees_events_while_the_flow_is_still_running() &&
        a_throwing_auth_observer_does_not_escape(false) &&
        a_throwing_auth_observer_does_not_escape(true) &&
        a_failed_last_event_fails_the_auth_task() && tasks_are_eager();
}

} // namespace

extern "C" int ovstorage_c_source_roundtrip_cpp20(void)
{
    char directory[OVC_TEMP_DIR_PATH_MAX];
    if (ovc_temp_dir_create("ovstorage-c-source-cc-test-cpp",
                            directory,
                            sizeof(directory)) != 0) {
        std::cerr << "creating a temporary directory failed: "
                  << test_error_message(errno) << '\n';
        return EXIT_FAILURE;
    }

    const std::string root_address = test_root_address(directory);
    const std::string object_address = root_address + "cpp20-roundtrip.bin";
    const std::string native_object =
        std::string(directory) + "/cpp20-roundtrip.bin";

    // Empty means the root has no addressable `file://` form -- a UNC
    // temporary root on Win32. Skip the round trip, but fall through to the
    // cleanup below, which still has a directory to remove.
    bool roundtrip_ok = false;
    if (root_address.empty()) {
        std::fprintf(stderr,
                     "the temporary root is a UNC path (%s); this contract "
                     "needs a local-drive TMP/TEMP\n",
                     directory);
    } else {
        roundtrip_ok = host_setup_error_keeps_coarse_name(directory) &&
            run_roundtrip(root_address, object_address);
    }
    bool cleanup_ok = true;
    // The round trip deletes the object through LayerHandle::delete_object;
    // this ENOENT-tolerant unlink only clears the object if the round trip
    // failed before deleting, so the directory can still be removed.
    if (test_unlink(native_object) != 0 && errno != ENOENT) {
        std::cerr << "file removal failed: " << test_error_message(errno) << '\n';
        cleanup_ok = false;
    }
    if (test_rmdir(directory) != 0) {
        std::cerr << "directory removal failed: " << test_error_message(errno)
                  << '\n';
        cleanup_ok = false;
    }

    return roundtrip_ok && cleanup_ok ? EXIT_SUCCESS : EXIT_FAILURE;
}

extern "C" int ovstorage_c_source_plugin_log_cpp20_contract(void)
{
    ovstorage::PluginLogOptions options;
    options.level = OvStorage_PluginLogLevel_Info;
    auto configured = ovstorage::set_plugin_log_options(options);
    if (!configured) {
        return EXIT_FAILURE;
    }
    auto reset = ovstorage::reset_plugin_log_options();
    return reset ? EXIT_SUCCESS : EXIT_FAILURE;
}

// Product identity crosses TOML/imperative C builders and the loaded HTTP ABI.
extern "C" int ovstorage_c_source_product_identity_cpp20(const char* plugin_path, const char* endpoint);
extern "C" int ovstorage_c_source_product_identity_cpp20(const char* plugin_path, const char* endpoint)
{
    using namespace ovstorage;
    auto loaded = Plugin::load(plugin_path);
    if (!loaded) return 1;
    Registry registry;
    if (!registry.add_plugin(loaded.value())) return 2;
    for (bool toml : {true, false}) {
        std::string base(endpoint);
        auto config = StackConfig::from_toml_str(
            "[ovstorage]\nroot = \"redirect\"\nproduct_name = \"Kit\"\nproduct_version = \"107.1\"\n"
            "[ovstorage.layers.redirect]\nkind = \"redirect_follower\"\ninner = \"http\"\n"
            "[ovstorage.layers.http]\n[[ovstorage.connections]]\nbackend_kind = \"http\"\n"
            "[ovstorage.connections.config]\nroot_url = \"" + base + "/declared/\"\n");
        if (!config) return 3;
        Stack builder;
        if (!builder.set_product_info("Kit", "107.1") ||
            !builder.add_layer(registry, "http", "http") ||
            !builder.add_layer(registry, "redirect", "redirect_follower") ||
            !builder.set_inner("redirect", "http") || !builder.set_root("redirect")) return 4;
        ConnectionRequest declared("http");
        if (!declared.add_config("root_url", ConfigValue::string_(base + "/declared/")) ||
            !builder.add_connection("http", std::move(declared))) return 5;
        auto built = toml ? sync_wait(config.value().build(registry)) : sync_wait(builder.build());
        if (!built) {
            std::cerr << built.error().message() << std::endl;
            return 6;
        }
        auto layer = std::move(built).value();
        ConnectionRequest runtime("http");
        if (!runtime.add_config("root_url", ConfigValue::string_(base + "/runtime/")) ||
            !runtime.add_config("ovstorage_product_name", ConfigValue::string_("CallerOverride")) ||
            !runtime.add_config("default_headers", ConfigValue::string_("User-Agent=legacy"))) return 7;
        const std::uint8_t token[] = "synthetic-token";
        if (!runtime.add_credential("bearer_token", SecretValue::bytes(token, sizeof(token) - 1))) return 8;
        if (!sync_wait(layer.probe("http", runtime))) return 9;
        if (!sync_wait(layer.add_connection("http", std::move(runtime)))) return 10;
        for (const char* path : {"/declared/object", "/runtime/object"}) {
            if (!sync_wait(layer.stat(base + path))) return 11;
        }
    }
    for (const char* mode : {"name-only", "cleared"}) {
        Stack builder;
        if (!builder.set_product_info("Kit", "107.1")) return 12;
        if (std::string(mode) == "name-only") {
            if (!builder.set_product_info("Kit")) return 13;
        } else if (!builder.set_product_info()) return 14;
        if (!builder.add_layer(registry, "http", "http") || !builder.set_root("http")) return 15;
        ConnectionRequest request("http");
        std::string root = std::string(endpoint) + "/" + mode + "/";
        if (!request.add_config("root_url", ConfigValue::string_(root)) ||
            !request.add_config("ovstorage_product_name", ConfigValue::string_("Fallback")) ||
            !request.add_config("ovstorage_product_version", ConfigValue::string_("1")) ||
            !builder.add_connection("http", std::move(request))) return 16;
        auto layer = sync_wait(builder.build());
        if (!layer) return 17;
        if (!sync_wait(layer.value().stat(root + "object"))) return 18;
    }
    return 0;
}

extern "C" int ovstorage_c_source_plugin_read_caps_cpp20(
    const char* plugin_path, const char* endpoint);
extern "C" int ovstorage_c_source_plugin_read_caps_cpp20(
    const char* plugin_path, const char* endpoint)
{
    auto loaded = ovstorage::Plugin::load(plugin_path);
    if (!succeeded("load Hugging Face plugin", loaded)) {
        return EXIT_FAILURE;
    }
    ovstorage::Registry registry;
    if (!succeeded("register Hugging Face plugin",
                   registry.add_plugin(loaded.value()))) {
        return EXIT_FAILURE;
    }
    ovstorage::Stack builder;
    ovstorage::ConnectionRequest connection("huggingface");
    if (!builder.add_layer(registry, "hf", "huggingface") ||
        !builder.set_root("hf") ||
        !connection.add_config("repo_id", ovstorage::ConfigValue::string_("acme/demo")) ||
        !connection.add_config("endpoint", ovstorage::ConfigValue::string_(endpoint)) ||
        !builder.add_connection("hf", std::move(connection))) {
        std::cerr << "configure Hugging Face read-cap fixture failed\n";
        return EXIT_FAILURE;
    }
    auto built = ovstorage::sync_wait(builder.build());
    if (!succeeded("build Hugging Face read-cap fixture", built)) {
        return EXIT_FAILURE;
    }
    auto layer = std::move(built).value();
    const std::string address = "hf://models/acme/demo/data.bin";
    const std::string_view payload = "hello";
    ovstorage::ReadOptions capped;
    capped.max_bytes = payload.size() - 1;
    auto over_cap_bytes = ovstorage::sync_wait(layer.read_bytes(address, capped));
    auto over_cap_stream = ovstorage::sync_wait(layer.read_stream(address, capped));
    // This reason is emitted by the plugin before it returns a stream. The
    // host's own cap guard cannot satisfy these assertions.
    const char* plugin_reason =
        "Hugging Face object is 5 bytes, over the caller-supplied max_bytes 4";
    if (!failed_with_message("plugin read_bytes over max_bytes", over_cap_bytes,
                             OvStorage_Status_ReadCapExceeded, plugin_reason) ||
        !failed_with_message("plugin read_stream over max_bytes", over_cap_stream,
                             OvStorage_Status_ReadCapExceeded, plugin_reason)) {
        return EXIT_FAILURE;
    }
    if (ovstorage_status_is_retryable(over_cap_bytes.error().code()) ||
        ovstorage_status_is_retryable(over_cap_stream.error().code())) {
        std::cerr << "plugin read-cap errors must not be retryable\n";
        return EXIT_FAILURE;
    }
    capped.max_bytes = payload.size();
    auto at_cap_bytes = ovstorage::sync_wait(layer.read_bytes(address, capped));
    auto at_cap_stream = ovstorage::sync_wait(layer.read_stream(address, capped));
    if (!succeeded("plugin read_bytes at max_bytes", at_cap_bytes) ||
        !succeeded("plugin read_stream at max_bytes", at_cap_stream) ||
        !window_equals("plugin read_bytes at max_bytes",
                       at_cap_bytes.value().first.string(), payload) ||
        !window_equals("plugin read_stream at max_bytes",
                       as_text(at_cap_stream.value()), payload)) {
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}
