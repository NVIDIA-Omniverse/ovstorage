// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#ifndef OVSTORAGE_HPP
#define OVSTORAGE_HPP

/*
 * Async-only C++20 wrapper around the ovstorage C ABI.
 *
 * Requires a C++20 toolchain with working coroutine support: GCC 13+,
 * Clang 17+, or MSVC 19.40+. Both shipped example build files probe the
 * compiler by compiling this header and fail with that message rather
 * than emitting template errors from inside it.
 *
 * Application surface (RFC-0066 layered model): build a `Stack`
 * incrementally and finalize it into a `LayerHandle` that the object-I/O
 * ops dispatch on.
 *
 *   1. `Registry` — seeded with the built-in Layer factories; extend it
 *      with `add_plugin(Plugin)` for plugin-provided kinds.
 *   2. `Plugin` — a loaded cdylib's factories. `Plugin::load(path)` keeps
 *      the cdylib mapped; `Plugin::inspect(path)` enumerates the kinds it
 *      advertises without composing them into a Stack.
 *   3. `Stack` — the mutable builder: declare named Layer instances of a
 *      `kind` resolved through a `Registry` (`add_layer`), name the root
 *      (`set_root`), wire wrapper/router edges (`set_inner` /
 *      `set_children`), attach connections (`add_connection`), then
 *      `build()` to get a `LayerHandle`. `build()` consumes the `Stack`.
 *   4. `LayerHandle` — the built, immutable root. Every long-running
 *      method returns `task<T>`, a C++20 coroutine type that carries an
 *      `ovstorage::Result<T>`. Trampolines hand a `std::coroutine_handle`
 *      to the C callback via `user_data` and resume the coroutine from
 *      the runtime worker thread when the callback fires.
 *
 * Top-level (non-coroutine) callers use `sync_wait(task<T>)` to drive
 * a task to completion on the calling thread.
 *
 * The async runtime is process-global and lazily built once on the first
 * `Stack::build`.
 *
 * Cancellation: `CancelToken` is a RAII wrapper around the C cancel
 * token. The same token can be passed to several in-flight operations
 * for group-cancel.
 *
 * Callback threading: the C ABI does NOT promise that `on_complete`
 * fires off the calling thread. The object/data verbs queue onto a
 * runtime worker, but `ovstorage_build_stack` fires every
 * prologue rejection inline on the caller (documented in
 * `ovstorage.h`), the connection/auth verbs invoke the root Layer's
 * slot on the calling thread — so a Layer that answers synchronously
 * completes inline — and every verb reports an allocation or
 * handle-closing failure inline. Each awaiter therefore tolerates both
 * orderings with a single atomic exchange (`state` in
 * `detail::awaiter_base`): `deliver` publishes 1 and `commit_suspend`
 * publishes 2, and whichever loses the exchange drives the resume.
 * `commit_suspend` returning false means the callback already ran, so
 * the body resumes inline instead of suspending.
 *
 * String-input guard: every string crosses the C ABI as a `const char*`
 * and must be valid UTF-8, so a value carrying an embedded NUL would
 * arrive truncated and one carrying non-UTF-8 bytes would be rejected by
 * the C ABI after the wrapper had already handed over any owned handle
 * alongside it. Every entry point screens both and fails with
 * `InvalidArgument` instead — see `detail::invalid_c_input`, the one
 * place the rule lives.
 *
 * Null-handle guard: each method short-circuits to a failed Result if
 * the underlying `ovstorage_layer_handle_t*` is null (moved-from
 * LayerHandle). The C ABI itself fires a supplied callback inline with
 * `InvalidArgument` for null handles, but the wrapper intercepts before
 * entering the C ABI so coroutine callers get the normal failed-Result
 * shape.
 *
 * Thread-safety caveat: do NOT destroy a `LayerHandle` inside the body
 * of a coroutine that is awaiting one of its tasks. Run the destructor
 * on the application thread (i.e., after `sync_wait` has returned).
 */

#include "ovstorage.h"

#include <cassert>
#include <atomic>
#include <condition_variable>
#include <coroutine>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <initializer_list>
#include <future>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace ovstorage {

// ---------------------------------------------------------------------------
// Error / Result
// ---------------------------------------------------------------------------

class Error {
public:
    Error() = default;

    Error(ovstorage_status_t code, std::string message)
        : code_(code)
        , message_(std::move(message))
    {
    }

    explicit Error(const ovstorage_error_t& error)
        : code_(error.code)
        , message_(error.message == nullptr ? "" : error.message)
    {
        if (error.code_name != nullptr) {
            code_name_ = error.code_name;
        }
    }

    ovstorage_status_t code() const noexcept { return code_; }
    const std::string& message() const noexcept { return message_; }

    /// The code name supplied by the C API, unchanged: a finer plugin name
    /// when supplied, otherwise the C host's coarse status name. Presence
    /// does not imply a finer identity or establish object absence.
    /// Returns `std::nullopt` when no name was supplied, including errors
    /// constructed from a status/message by the wrapper's preflight guards.
    /// Equivalent failures returned by the C ABI can carry a coarse name.
    /// The returned optional owns its name and outlives this `Error`, matching
    /// `AuthEvent::failed_error_code_name()`.
    /// Copying the name may allocate and throw; this accessor is not noexcept.
    std::optional<std::string> code_name() const
    {
        return code_name_;
    }

private:
    ovstorage_status_t code_ = OVSTORAGE_STATUS_OK;
    std::string message_;
    std::optional<std::string> code_name_;
};

template <class T>
class Result {
public:
    static Result success(T value) { return Result(std::move(value)); }
    static Result failure(Error error) { return Result(std::move(error)); }

    explicit operator bool() const noexcept { return ok_; }
    bool has_value() const noexcept { return ok_; }
    T& value() & { return value_; }
    const T& value() const& { return value_; }
    T&& value() && { return std::move(value_); }
    const Error& error() const& { return error_; }

private:
    explicit Result(T value)
        : ok_(true)
        , value_(std::move(value))
    {
    }

    explicit Result(Error&& error)
        : ok_(false)
        , error_(std::move(error))
    {
    }

    bool ok_ = false;
    T value_{};
    Error error_{};
};

template <>
class Result<void> {
public:
    static Result success() { return Result(true, Error{}); }
    static Result failure(Error error) { return Result(false, std::move(error)); }

    explicit operator bool() const noexcept { return ok_; }
    bool has_value() const noexcept { return ok_; }
    const Error& error() const& { return error_; }

private:
    Result(bool ok, Error&& error)
        : ok_(ok)
        , error_(std::move(error))
    {
    }

    bool ok_ = false;
    Error error_{};
};

inline Error take_error(ovstorage_error_t& error)
{
    Error out(error);
    ovstorage_clear_error(&error);
    return out;
}

// ---------------------------------------------------------------------------
// Plugin logging
// ---------------------------------------------------------------------------

struct PluginLogOptions {
    ovstorage_plugin_log_level_t level = OVSTORAGE_PLUGIN_LOG_LEVEL_WARN;
    ovstorage_plugin_log_sink_t sink = nullptr;
    void* sink_state = nullptr;
};

inline Result<void> set_plugin_log_options(const PluginLogOptions& options)
{
    ovstorage_plugin_log_options_t raw{
        options.level, options.sink, options.sink_state};
    ovstorage_error_t error{};
    auto status = ovstorage_set_plugin_log_options(&raw, &error);
    if (status != OVSTORAGE_STATUS_OK) {
        return Result<void>::failure(take_error(error));
    }
    return Result<void>::success();
}

/// Restore and sample the OVSTORAGE_LOG, then RUST_LOG, then Warn fallback policy.
inline Result<void> reset_plugin_log_options()
{
    ovstorage_error_t error{};
    auto status = ovstorage_set_plugin_log_options(nullptr, &error);
    if (status != OVSTORAGE_STATUS_OK) {
        return Result<void>::failure(take_error(error));
    }
    return Result<void>::success();
}

// ---------------------------------------------------------------------------
// Plugin metrics
// ---------------------------------------------------------------------------

/// The runtime copies the sink table; sink_state is borrowed until replaced or
/// reset. Callbacks run concurrently and must not call back into ovstorage.
/// See ovstorage.h for the full plugin metrics contract.
struct PluginMetricsOptions {
    const ovstorage_plugin_metrics_sink_t* sink = nullptr;
    void* sink_state = nullptr;
};

inline Result<void> set_plugin_metrics_options(const PluginMetricsOptions& options)
{
    ovstorage_plugin_metrics_options_t raw{options.sink, options.sink_state};
    ovstorage_error_t error{};
    auto status = ovstorage_set_plugin_metrics_options(&raw, &error);
    if (status != OVSTORAGE_STATUS_OK) {
        return Result<void>::failure(take_error(error));
    }
    return Result<void>::success();
}

/// Drop plugin metrics until a sink is installed again.
/// Waits for in-flight sink callbacks before returning.
inline Result<void> reset_plugin_metrics_options()
{
    ovstorage_error_t error{};
    auto status = ovstorage_set_plugin_metrics_options(nullptr, &error);
    if (status != OVSTORAGE_STATUS_OK) {
        return Result<void>::failure(take_error(error));
    }
    return Result<void>::success();
}

// ---------------------------------------------------------------------------
// String inputs crossing the C ABI
// ---------------------------------------------------------------------------
//
// Two properties every string must have before it can cross.
//
// No embedded NUL: it crosses as a `const char*`, and a C string ends at
// its first NUL, so a value carrying one would arrive truncated — a
// different address, a different config key.
//
// Valid UTF-8: the C ABI validates it (`ovc_dispatch_address_valid`) and
// rejects anything else. `std::string` is a byte string and happily holds
// bytes that are not UTF-8, so this is ordinary caller input, not an
// exotic case.
//
// Screening both here rather than letting the C ABI do it is what keeps
// the ownership rules simple. Several verbs hand an owned handle — a
// connection request, a credential bundle — to the C ABI, which consumes
// it only once its prologue has passed. A rejection inside that prologue
// arrives as an ordinary failed Result, indistinguishable from a
// layer-side error that DID consume the handle, so the wrapper cannot
// safely reclaim it. Rejecting before the call means those prologue
// checks cannot fire for any reason a caller controls.
//
// This is the single chokepoint: every entry point that reaches `c_str()`
// routes its string inputs through `invalid_c_input` first, and none
// tests for either property itself.

namespace detail {

/// Reject anything a strict UTF-8 decoder would: overlong encodings,
/// surrogate halves, scalar values above U+10FFFF, truncated sequences,
/// and stray continuation bytes.
inline bool valid_utf8(std::string_view value) noexcept
{
    const auto* bytes = reinterpret_cast<const unsigned char*>(value.data());
    const std::size_t size = value.size();
    for (std::size_t i = 0; i < size;) {
        const unsigned char lead = bytes[i];
        std::size_t length = 0;
        std::uint32_t code_point = 0;
        if (lead < 0x80) {
            i += 1;
            continue;
        } else if ((lead & 0xE0) == 0xC0) {
            length = 2;
            code_point = lead & 0x1Fu;
        } else if ((lead & 0xF0) == 0xE0) {
            length = 3;
            code_point = lead & 0x0Fu;
        } else if ((lead & 0xF8) == 0xF0) {
            length = 4;
            code_point = lead & 0x07u;
        } else {
            return false;  // continuation byte or 5+ byte lead
        }
        if (size - i < length) {
            return false;  // truncated sequence
        }
        for (std::size_t k = 1; k < length; ++k) {
            const unsigned char continuation = bytes[i + k];
            if ((continuation & 0xC0) != 0x80) {
                return false;
            }
            code_point = (code_point << 6) | (continuation & 0x3Fu);
        }
        // Shortest-form, surrogate and range checks.
        if (length == 2 && code_point < 0x80) return false;
        if (length == 3 && code_point < 0x800) return false;
        if (length == 4 && code_point < 0x10000) return false;
        if (code_point > 0x10FFFF) return false;
        if (code_point >= 0xD800 && code_point <= 0xDFFF) return false;
        i += length;
    }
    return true;
}

/// The first input that cannot cross the boundary, and why. Falsey when
/// every input is fine.
struct input_defect {
    const char* name = nullptr;
    bool not_utf8 = false;

    explicit operator bool() const noexcept { return name != nullptr; }
};

inline input_defect invalid_c_input(
    std::initializer_list<std::pair<const char*, std::string_view>> inputs) noexcept
{
    for (const auto& input : inputs) {
        if (input.second.find('\0') != std::string_view::npos) {
            return input_defect{input.first, false};
        }
        if (!valid_utf8(input.second)) {
            return input_defect{input.first, true};
        }
    }
    return input_defect{};
}

inline Error invalid_c_input_error(input_defect defect)
{
    return Error(
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        std::string(defect.name)
            + (defect.not_utf8
                   ? " is not valid UTF-8, which the C ABI requires"
                   : " contains an embedded NUL, which cannot cross the C ABI's"
                     " char* boundary"));
}

template <class T>
Result<T> invalid_c_input_result(input_defect defect)
{
    return Result<T>::failure(invalid_c_input_error(defect));
}

} // namespace detail

// ---------------------------------------------------------------------------
// RAII wrappers around C result handles
// ---------------------------------------------------------------------------

class Info;

class InfoView {
public:
    InfoView() = default;
    explicit InfoView(const ovstorage_info_t* handle) : handle_(handle) {}

    const ovstorage_info_t* get() const noexcept { return handle_; }
    std::string address() const { return string_or_empty(handle_ == nullptr ? nullptr : handle_->address); }
    ovstorage_object_kind_t kind() const noexcept
    {
        return handle_ == nullptr ? OVSTORAGE_OBJECT_KIND_FILE : handle_->kind;
    }
    bool has_size() const noexcept { return handle_ != nullptr && handle_->has_size; }
    std::uint64_t size() const noexcept
    {
        return handle_ == nullptr || !handle_->has_size ? 0 : handle_->size;
    }
    std::string etag() const
    {
        return string_or_empty(handle_ == nullptr ? nullptr : handle_->etag);
    }
    ovstorage_etag_strength_t etag_strength() const noexcept
    {
        return handle_ == nullptr
            ? OVSTORAGE_ETAG_STRENGTH_UNSPECIFIED
            : handle_->etag_strength;
    }
    std::string version() const
    {
        return string_or_empty(handle_ == nullptr ? nullptr : handle_->version);
    }
    bool has_mtime_unix_nanos() const noexcept
    {
        return handle_ != nullptr && handle_->has_mtime_unix_nanos;
    }
    std::uint64_t mtime_unix_nanos() const noexcept
    {
        return handle_ == nullptr || !handle_->has_mtime_unix_nanos
            ? 0
            : handle_->mtime_unix_nanos;
    }

    std::vector<std::pair<std::string, std::string>> user_metadata() const
    {
        return metadata(
            handle_ == nullptr ? nullptr : handle_->user_metadata,
            handle_ == nullptr ? 0 : handle_->user_metadata_len);
    }

    /// Backend-owned metadata, distinct from `user_metadata`.
    std::vector<std::pair<std::string, std::string>> system_metadata() const
    {
        return metadata(
            handle_ == nullptr ? nullptr : handle_->system_metadata,
            handle_ == nullptr ? 0 : handle_->system_metadata_len);
    }

    /// The principal the backend says last modified the object;
    /// `std::nullopt` when the backend does not report one. Distinguished
    /// from an empty string, which is a backend that named nobody.
    std::optional<std::string> modified_by() const
    {
        if (handle_ == nullptr || handle_->modified_by == nullptr) {
            return std::nullopt;
        }
        return std::string(handle_->modified_by);
    }

    /// The address that names this version of the object, or
    /// `std::nullopt`. A pin, not an identity: reads through it serve this
    /// version while the backend retains it, and mutations through it are
    /// refused.
    ///
    /// On a `stat` or `list` answer, `std::nullopt` means the backend does
    /// not version the object, or the caller did not ask
    /// (`versioned_address` on `ovstorage_stat_options_t` and
    /// `ovstorage_list_options_t`) and the answer was not free.
    ///
    /// A `write` or `copy` result may carry the pin of the version that
    /// operation created. `std::nullopt` there means only that the result
    /// supplies no known pin. It does not establish that the object is
    /// unversioned, and a later `stat` reports the version current at that
    /// time, which another writer may have created.
    bool has_versioned_address() const noexcept
    {
        return handle_ != nullptr && handle_->versioned_address != nullptr;
    }
    std::optional<std::string> versioned_address() const
    {
        if (handle_ == nullptr || handle_->versioned_address == nullptr) {
            return std::nullopt;
        }
        return std::string(handle_->versioned_address);
    }

    /// The caller's permissions on this object, reported only by backends
    /// whose `populates_effective_permissions_on_stat` capability is true.
    /// `std::nullopt` is "not reported", which is not "nothing permitted".
    std::optional<ovstorage_access_ops_t> effective_permissions() const noexcept
    {
        if (handle_ == nullptr || !handle_->has_effective_permissions) {
            return std::nullopt;
        }
        return handle_->effective_permissions;
    }

    /// Checksums the backend reported, as `(algorithm, raw digest)`. The
    /// digest is raw bytes, not a hex or base64 rendering. An empty vector
    /// means this answer carries none, not that the object has none.
    std::vector<std::pair<std::string, std::vector<std::uint8_t>>>
    checksums() const
    {
        std::vector<std::pair<std::string, std::vector<std::uint8_t>>> out;
        if (handle_ == nullptr || handle_->checksums == nullptr) {
            return out;
        }
        out.reserve(handle_->checksums_len);
        for (std::size_t i = 0; i < handle_->checksums_len; ++i) {
            const auto& entry = handle_->checksums[i];
            out.emplace_back(
                string_or_empty(entry.algorithm),
                std::vector<std::uint8_t>(
                    entry.bytes, entry.bytes + entry.bytes_len));
        }
        return out;
    }

    /// Deep-copy this borrowed view into an independently owned snapshot.
    Info clone() const;

private:
    static std::string string_or_empty(const char* value)
    {
        return value == nullptr ? std::string{} : std::string(value);
    }

    static std::vector<std::pair<std::string, std::string>> metadata(
        const ovstorage_metadata_entry_t* entries,
        std::size_t len)
    {
        std::vector<std::pair<std::string, std::string>> out;
        if (entries == nullptr) {
            return out;
        }
        out.reserve(len);
        for (std::size_t i = 0; i < len; ++i) {
            out.emplace_back(
                string_or_empty(entries[i].key),
                string_or_empty(entries[i].value));
        }
        return out;
    }

    const ovstorage_info_t* handle_ = nullptr;
};

class Info {
public:
    Info() = default;
    explicit Info(ovstorage_info_t* handle) : handle_(handle) {}

    ~Info() { reset(); }
    Info(const Info&) = delete;
    Info& operator=(const Info&) = delete;

    Info(Info&& other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}
    Info& operator=(Info&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    const ovstorage_info_t* get() const noexcept { return handle_; }

    InfoView view() const noexcept { return InfoView(handle_); }
    std::string address() const { return view().address(); }
    ovstorage_object_kind_t kind() const noexcept { return view().kind(); }
    bool has_size() const noexcept { return view().has_size(); }
    std::uint64_t size() const noexcept { return view().size(); }
    std::string etag() const { return view().etag(); }
    ovstorage_etag_strength_t etag_strength() const noexcept
    {
        return view().etag_strength();
    }
    std::string version() const { return view().version(); }
    bool has_mtime_unix_nanos() const noexcept { return view().has_mtime_unix_nanos(); }
    std::uint64_t mtime_unix_nanos() const noexcept { return view().mtime_unix_nanos(); }
    std::vector<std::pair<std::string, std::string>> user_metadata() const
    {
        return view().user_metadata();
    }
    std::vector<std::pair<std::string, std::string>> system_metadata() const
    {
        return view().system_metadata();
    }
    std::optional<std::string> modified_by() const { return view().modified_by(); }
    bool has_versioned_address() const noexcept
    {
        return view().has_versioned_address();
    }
    std::optional<std::string> versioned_address() const
    {
        return view().versioned_address();
    }
    std::optional<ovstorage_access_ops_t> effective_permissions() const noexcept
    {
        return view().effective_permissions();
    }
    std::vector<std::pair<std::string, std::vector<std::uint8_t>>>
    checksums() const
    {
        return view().checksums();
    }

private:
    void reset()
    {
        if (handle_ != nullptr) {
            ovstorage_destroy_info(handle_);
            handle_ = nullptr;
        }
    }

    ovstorage_info_t* handle_ = nullptr;
};

inline Info InfoView::clone() const
{
    return Info(ovstorage_clone_info(handle_));
}

class Bytes {
public:
    Bytes() = default;
    explicit Bytes(ovstorage_bytes_t bytes) : bytes_(bytes) {}

    ~Bytes() { ovstorage_destroy_bytes(&bytes_); }
    Bytes(const Bytes&) = delete;
    Bytes& operator=(const Bytes&) = delete;

    Bytes(Bytes&& other) noexcept : bytes_(std::exchange(other.bytes_, ovstorage_bytes_t{})) {}
    Bytes& operator=(Bytes&& other) noexcept
    {
        if (this != &other) {
            ovstorage_destroy_bytes(&bytes_);
            bytes_ = std::exchange(other.bytes_, ovstorage_bytes_t{});
        }
        return *this;
    }

    std::span<const std::byte> span() const noexcept
    {
        return {reinterpret_cast<const std::byte*>(bytes_.data), bytes_.len};
    }

    std::string string() const
    {
        return std::string(reinterpret_cast<const char*>(bytes_.data), bytes_.len);
    }

private:
    ovstorage_bytes_t bytes_{};
};

/// Move-only owner for a C pull-stream producer. `next` and `drop` are called
/// from C frames and must not throw. Passing the stream to
/// `LayerHandle::write_stream` transfers it exactly once; an input rejection
/// drops it in this wrapper.
class WriteStream {
public:
    WriteStream() = default;
    WriteStream(
        void* state,
        ovstorage_write_stream_next_t next,
        ovstorage_write_stream_drop_t drop) noexcept
        : stream_{state, next, drop}
    {
    }

    ~WriteStream() { reset(); }
    WriteStream(const WriteStream&) = delete;
    WriteStream& operator=(const WriteStream&) = delete;
    WriteStream(WriteStream&& other) noexcept
        : stream_(std::exchange(other.stream_, ovstorage_write_stream_t{}))
    {
    }
    WriteStream& operator=(WriteStream&& other) noexcept
    {
        if (this != &other) {
            reset();
            stream_ = std::exchange(other.stream_, ovstorage_write_stream_t{});
        }
        return *this;
    }

    bool valid() const noexcept
    {
        return stream_.next != nullptr && stream_.drop != nullptr;
    }

    ovstorage_write_stream_t release() noexcept
    {
        return std::exchange(stream_, ovstorage_write_stream_t{});
    }

private:
    void reset() noexcept
    {
        if (stream_.drop != nullptr) {
            stream_.drop(stream_.state);
        }
        stream_ = ovstorage_write_stream_t{};
    }

    ovstorage_write_stream_t stream_{};
};

/// Move-only direct-upload plan. Every view returned by this object remains
/// valid only until it is moved or destroyed. Before executing a redirect,
/// apply the freshness, URL-scope, operation, credential-header, and body-range
/// checks documented on `ovstorage_write_redirect_t`.
class WriteRedirectBatch {
public:
    WriteRedirectBatch() = default;
    explicit WriteRedirectBatch(ovstorage_write_redirect_batch_t* handle)
        : handle_(handle)
    {
    }

    ~WriteRedirectBatch() { reset(); }
    WriteRedirectBatch(const WriteRedirectBatch&) = delete;
    WriteRedirectBatch& operator=(const WriteRedirectBatch&) = delete;
    WriteRedirectBatch(WriteRedirectBatch&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr))
    {
    }
    WriteRedirectBatch& operator=(WriteRedirectBatch&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    const ovstorage_write_redirect_batch_t* get() const noexcept { return handle_; }
    std::span<const std::byte> continuation() const noexcept
    {
        if (handle_ == nullptr || handle_->continuation == nullptr) {
            return {};
        }
        return {
            reinterpret_cast<const std::byte*>(handle_->continuation),
            handle_->continuation_len};
    }
    std::size_t size() const noexcept
    {
        return handle_ == nullptr ? 0 : handle_->redirects_len;
    }
    const ovstorage_write_redirect_t* at(std::size_t index) const noexcept
    {
        return handle_ == nullptr || index >= handle_->redirects_len
            ? nullptr
            : &handle_->redirects[index];
    }

private:
    void reset() noexcept
    {
        if (handle_ != nullptr) {
            ovstorage_destroy_write_redirect_batch(handle_);
            handle_ = nullptr;
        }
    }

    ovstorage_write_redirect_batch_t* handle_ = nullptr;
};

/// One captured HTTP response supplied to `LayerHandle::continue_write`.
struct RedirectResult {
    std::uint16_t status_code = 0;
    std::vector<std::pair<std::string, std::string>> captured_headers;
    std::vector<std::uint8_t> captured_body;
};

/// Fields requested by stat or for each listing entry. The backend may return
/// additional fields.
enum class InfoFields : std::uint32_t {
    none = 0,
    size = OVSTORAGE_INFO_FIELD_SIZE,
    mtime = OVSTORAGE_INFO_FIELD_MTIME,
    etag = OVSTORAGE_INFO_FIELD_ETAG,
    version = OVSTORAGE_INFO_FIELD_VERSION,
    content_type = OVSTORAGE_INFO_FIELD_CONTENT_TYPE,
    permissions = OVSTORAGE_INFO_FIELD_PERMISSIONS,
    user_metadata = OVSTORAGE_INFO_FIELD_USER_METADATA,
    system_metadata = OVSTORAGE_INFO_FIELD_SYSTEM_METADATA,
    checksums = OVSTORAGE_INFO_FIELD_CHECKSUMS,
    modified_by = OVSTORAGE_INFO_FIELD_MODIFIED_BY,
    all = OVSTORAGE_INFO_FIELDS_ALL,
};

constexpr InfoFields operator|(InfoFields lhs, InfoFields rhs) noexcept
{
    return static_cast<InfoFields>(static_cast<ovstorage_info_fields_t>(lhs) |
                                   static_cast<ovstorage_info_fields_t>(rhs));
}

constexpr InfoFields operator&(InfoFields lhs, InfoFields rhs) noexcept
{
    return static_cast<InfoFields>(static_cast<ovstorage_info_fields_t>(lhs) &
                                   static_cast<ovstorage_info_fields_t>(rhs));
}

struct ReadOptions {
    std::optional<std::uint64_t> range_start;
    std::optional<std::uint64_t> range_end_inclusive;
    /// Expected opaque ETag; a mismatch returns PreconditionFailed.
    std::optional<std::string> if_match_etag;
    /// Host-side cap measured on the ranged payload. `read_bytes` and the
    /// aggregating `read_stream` fail with ReadCapExceeded above the cap;
    /// this error is not retryable. Exactly at the cap succeeds.
    /// `read_into` applies the smaller of this cap and its buffer's size.
    /// `read_local_file` and `get_latest_version` forward the cap only.
    std::optional<std::uint64_t> max_bytes;
};

/// Options shared by `LayerHandle::copy` and `rename`.
///
/// `no_overwrite` and `if_match_etag` are the two spellings of a
/// destination precondition and are mutually exclusive, matching
/// `WriteOptions` exactly: `no_overwrite` means "fail if anything is
/// there", `if_match_etag` means "fail unless what is there is exactly
/// this". Setting both is refused with `InvalidArgument`.
struct CopyOptions {
    bool no_overwrite = false;
    std::optional<std::string> if_match_etag;
};

/// Options shared by `LayerHandle::write`, `write_stream` and
/// `write_redirect`.
///
/// `no_overwrite` and `if_match_etag` are the two spellings of a
/// destination precondition and are mutually exclusive: `no_overwrite`
/// means "fail if anything is there", `if_match_etag` means "fail unless
/// what is there is exactly this". Setting both is refused with
/// `InvalidArgument` rather than given a precedence, since either
/// precedence silently ignores half of what the caller asked for.
///
/// The etag is a precondition, never a key — it is compared against
/// whatever is at the address and does not name the object. Pass
/// `std::nullopt` for no precondition; an empty string is refused rather
/// than read as "no precondition", so propagating an absent
/// `Info::etag()` as `""` is an error instead of an unconditional
/// overwrite.
///
/// `size_hint` is honored by `write_stream` and `write_redirect`. `write`
/// knows the length of the buffer it was handed and uses that, so a hint
/// there is ignored.
///
/// `checkpoint_message` annotates the version the write creates; see
/// `ovstorage_write_options_t::checkpoint_message` for where each kind of
/// backend keeps it. `std::nullopt` sends none, and an empty string is sent
/// as an empty message.
struct WriteOptions {
    bool no_overwrite = false;
    std::optional<std::string> if_match_etag;
    std::optional<std::uint64_t> size_hint;
    std::optional<std::string> checkpoint_message;
};

/// One continuation turn: either final object metadata (`is_done()`) or a new
/// redirect batch to execute and feed back into `continue_write`.
class WriteStep {
public:
    static WriteStep done(Info info)
    {
        WriteStep step;
        step.done_ = true;
        step.info_ = std::move(info);
        return step;
    }

    static WriteStep redirects(WriteRedirectBatch batch)
    {
        WriteStep step;
        step.redirects_ = std::move(batch);
        return step;
    }

    bool is_done() const noexcept { return done_; }
    const Info& info() const noexcept { return info_; }
    const WriteRedirectBatch& redirects() const noexcept { return redirects_; }
    Info take_info() noexcept { return std::move(info_); }
    WriteRedirectBatch take_redirects() noexcept
    {
        return std::move(redirects_);
    }

private:
    bool done_ = false;
    Info info_;
    WriteRedirectBatch redirects_;
};

/// A subscription always starts from "now"; there is no resume position.
/// A backend that needs a reconnect token to keep one subscription alive
/// holds it privately and reports a `Lapsed` event when continuity cannot
/// be maintained, at which point the caller relists.
struct WatchDirectoryOptions {
    bool recursive = false;
    bool include_metadata_changes = true;
    std::uint64_t poll_interval_ms = 0;
};

class BackendChangeEvent {
public:
    explicit BackendChangeEvent(const ovstorage_backend_change_event_t& event)
        : kind_(event.kind)
        , address_(event.address == nullptr ? "" : event.address)
        , change_kind_(event.change_kind)
        , etag_(event.etag == nullptr ? "" : event.etag)
        , version_(event.version == nullptr ? "" : event.version)
        , has_size_(event.has_size)
        , size_(event.size)
        , has_mtime_unix_nanos_(event.has_mtime_unix_nanos)
        , mtime_unix_nanos_(event.mtime_unix_nanos)
        , at_unix_nanos_(event.at_unix_nanos)
        , has_since_unix_nanos_(event.has_since_unix_nanos)
        , since_unix_nanos_(event.since_unix_nanos)
    {
    }

    ovstorage_backend_change_event_kind_t kind() const noexcept { return kind_; }
    const std::string& address() const noexcept { return address_; }
    ovstorage_change_kind_t change_kind() const noexcept { return change_kind_; }
    const std::string& etag() const noexcept { return etag_; }
    const std::string& version() const noexcept { return version_; }
    bool has_size() const noexcept { return has_size_; }
    std::uint64_t size() const noexcept { return size_; }
    bool has_mtime_unix_nanos() const noexcept
    {
        return has_mtime_unix_nanos_;
    }
    std::uint64_t mtime_unix_nanos() const noexcept
    {
        return mtime_unix_nanos_;
    }
    std::uint64_t at_unix_nanos() const noexcept { return at_unix_nanos_; }
    bool has_since_unix_nanos() const noexcept
    {
        return has_since_unix_nanos_;
    }
    std::uint64_t since_unix_nanos() const noexcept
    {
        return since_unix_nanos_;
    }

private:
    ovstorage_backend_change_event_kind_t kind_ =
        OVSTORAGE_BACKEND_CHANGE_EVENT_KIND_LAPSED;
    std::string address_;
    ovstorage_change_kind_t change_kind_ = OVSTORAGE_CHANGE_KIND_MODIFIED;
    std::string etag_;
    std::string version_;
    bool has_size_ = false;
    std::uint64_t size_ = 0;
    bool has_mtime_unix_nanos_ = false;
    std::uint64_t mtime_unix_nanos_ = 0;
    std::uint64_t at_unix_nanos_ = 0;
    bool has_since_unix_nanos_ = false;
    std::uint64_t since_unix_nanos_ = 0;
};

class LocalDelegate {
public:
    LocalDelegate() = default;
    explicit LocalDelegate(ovstorage_local_delegate_t* handle) : handle_(handle) {}

    ~LocalDelegate() { reset(); }
    LocalDelegate(const LocalDelegate&) = delete;
    LocalDelegate& operator=(const LocalDelegate&) = delete;

    LocalDelegate(LocalDelegate&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr))
    {
    }
    LocalDelegate& operator=(LocalDelegate&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    std::string path() const
    {
        const char* p = ovstorage_get_local_delegate_path(handle_);
        return p == nullptr ? std::string{} : std::string(p);
    }

    /// Metadata snapshot delivered with `path()`. The view remains valid while
    /// the underlying handle is owned by a live `LocalDelegate`: moving the
    /// delegate transfers that ownership, while destroying or move-assigning
    /// over the current owner invalidates the view. Call `clone()` when the
    /// metadata must outlive the local-file lease. Rvalue access is disabled
    /// so a view cannot escape an unnamed delegate.
    InfoView info() const & noexcept
    {
        return InfoView(ovstorage_get_local_delegate_info(handle_));
    }
    InfoView info() const && = delete;

    /// Whether the producer attached a lease: the file at `path()` is then
    /// left unchanged by ovstorage, and may be mapped read-only, until this
    /// delegate is destroyed. The one exception is a `hub_cache` lease a hub
    /// reconnect dropped and that could not be re-acquired (logged at warn
    /// and counted in `ovstorage_hub_cache_lease_lost_total`): this still
    /// reports true, but the hub may evict the file. False means the path
    /// names the live source file (see `ovstorage_local_delegate_t` in
    /// ovstorage.h).
    bool is_pinned() const noexcept
    {
        return ovstorage_is_local_delegate_pinned(handle_);
    }

private:
    void reset()
    {
        if (handle_ != nullptr) {
            ovstorage_destroy_local_delegate(handle_);
            handle_ = nullptr;
        }
    }

    ovstorage_local_delegate_t* handle_ = nullptr;
};

class AccessDecision {
public:
    AccessDecision() = default;
    explicit AccessDecision(ovstorage_access_decision_t decision) : decision_(decision) {}

    ~AccessDecision() { ovstorage_clear_access_decision(&decision_); }
    AccessDecision(const AccessDecision&) = delete;
    AccessDecision& operator=(const AccessDecision&) = delete;

    AccessDecision(AccessDecision&& other) noexcept
        : decision_(std::exchange(other.decision_, ovstorage_access_decision_t{}))
    {
    }
    AccessDecision& operator=(AccessDecision&& other) noexcept
    {
        if (this != &other) {
            ovstorage_clear_access_decision(&decision_);
            decision_ = std::exchange(other.decision_, ovstorage_access_decision_t{});
        }
        return *this;
    }

    bool allowed() const noexcept { return decision_.allowed; }
    ovstorage_access_ops_t denied_ops() const noexcept { return decision_.denied_ops; }
    std::string reason() const
    {
        return decision_.reason == nullptr ? std::string{} : std::string(decision_.reason);
    }

private:
    ovstorage_access_decision_t decision_{};
};

/// A listing collected from the entry stream: the entries buffered so far
/// and whether the stream still had more when the requested bound was
/// reached. There is no continuation token; a truncated listing is a prefix
/// of the directory, never the whole of it, and `list_stream` is the way to
/// observe every entry without buffering.
class List {
public:
    List() = default;
    List(const List&) = delete;
    List& operator=(const List&) = delete;
    List(List&&) noexcept = default;
    List& operator=(List&&) noexcept = default;

    std::size_t size() const noexcept { return items_.size(); }

    /// `true` when the collection stopped at `max_results` with the stream
    /// still open. `size()` is then a prefix of the listing.
    bool truncated() const noexcept { return truncated_; }

    std::string address(std::size_t index) const
    {
        return index >= items_.size() ? std::string{} : items_[index].address();
    }

    InfoView info(std::size_t index) const noexcept
    {
        return InfoView(index >= items_.size() ? nullptr : items_[index].get());
    }

    /// Take ownership of the collected entries.
    std::vector<Info> take() noexcept { return std::move(items_); }

    void push(Info entry) { items_.push_back(std::move(entry)); }
    void mark_truncated() noexcept { truncated_ = true; }

private:
    std::vector<Info> items_;
    bool truncated_ = false;
};

/// `list_versions` collects into the same shape as `list`.
using VersionList = List;

class UpdateMetadataOptions {
public:
    UpdateMetadataOptions() : handle_(ovstorage_create_update_metadata_options()) {}

    ~UpdateMetadataOptions()
    {
        if (handle_ != nullptr) {
            ovstorage_destroy_update_metadata_options(handle_);
        }
    }

    UpdateMetadataOptions(const UpdateMetadataOptions&) = delete;
    UpdateMetadataOptions& operator=(const UpdateMetadataOptions&) = delete;

    UpdateMetadataOptions(UpdateMetadataOptions&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr))
    {
    }

    Result<void> set(std::string_view key, std::string_view value)
    {
        if (auto bad = detail::invalid_c_input({{"key", key}, {"value", value}})) {
            return detail::invalid_c_input_result<void>(bad);
        }
        std::string key_string(key);
        std::string value_string(value);
        ovstorage_error_t error{};
        auto status = ovstorage_set_metadata_option(
            handle_, key_string.c_str(), value_string.c_str(), &error);
        if (status != OVSTORAGE_STATUS_OK) {
            return Result<void>::failure(take_error(error));
        }
        return Result<void>::success();
    }

    Result<void> remove(std::string_view key)
    {
        if (auto bad = detail::invalid_c_input({{"key", key}})) {
            return detail::invalid_c_input_result<void>(bad);
        }
        std::string key_string(key);
        ovstorage_error_t error{};
        auto status =
            ovstorage_remove_metadata_option(handle_, key_string.c_str(), &error);
        if (status != OVSTORAGE_STATUS_OK) {
            return Result<void>::failure(take_error(error));
        }
        return Result<void>::success();
    }

    const ovstorage_update_metadata_options_t* get() const noexcept { return handle_; }

private:
    ovstorage_update_metadata_options_t* handle_ = nullptr;
};

struct ConnectionAttributePatch {
    std::optional<std::string> display_name;
    std::optional<std::string> access_mode;
    std::optional<bool> visible;
    const UpdateMetadataOptions* user_metadata = nullptr;
};

// ---------------------------------------------------------------------------
// Connection / auth / discovery surface
// ---------------------------------------------------------------------------
//
// Builder types (`ConfigValue`, `SecretValue`, `SecretBundle`,
// `ConnectionRequest`) wrap the opaque C builder handles. Their
// `release()` method extracts the raw `*mut` and transfers ownership to
// the consumer (the C ABI's `_add_connection` / `_replace_connection` /
// `_update_connection_credentials` / `stack_add_connection` thunks).
// After `release()`, the C++ wrapper does not own the handle and its
// destructor is a no-op.
//
// Read-side types (`Connection`, `ConnectionList`, `AuthEvent`,
// `RootInfo`, `RootInfoList`, `KindDescriptorList`) are RAII over their
// `_destroy` C functions. List items (`ConnectionList`, `RootInfoList`)
// are borrowed from the list — `item_at` returns a NON-owning pointer;
// only the list destructor frees them. Variant-specific accessors return
// `std::optional<T>` or empty strings for the wrong variant (matches the
// C-side null/0 semantics).
//
// `Capabilities` is a thin value wrapper over the flat
// `ovstorage_capabilities_t` struct. Default-constructs with all fields
// zeroed.

class Capabilities {
public:
    /// Every field zeroed, which is also the honest default: each `bool` is
    /// a claim a backend has to make, and the two optional fields read as
    /// absent. Nothing is seeded — a seeded `version_list_order` alongside a
    /// false `has_version_list_order` would assert an ordering no backend
    /// claimed, and an accessor cannot tell that apart from a real answer.
    Capabilities() noexcept { std::memset(&caps_, 0, sizeof(caps_)); }

    ovstorage_capabilities_t* raw() noexcept { return &caps_; }
    const ovstorage_capabilities_t& raw() const noexcept { return caps_; }

    // Write preconditions and mechanics.
    bool supports_if_match_write() const noexcept { return caps_.supports_if_match_write; }
    bool supports_no_overwrite_write() const noexcept { return caps_.supports_no_overwrite_write; }
    bool writes_are_atomic() const noexcept { return caps_.writes_are_atomic; }

    // Verb availability. Each answers "can this verb be attempted", not
    // "will it succeed for this object".
    bool supports_write() const noexcept { return caps_.supports_write; }
    bool supports_write_stream() const noexcept { return caps_.supports_write_stream; }
    bool supports_write_redirect() const noexcept { return caps_.supports_write_redirect; }
    bool supports_delete() const noexcept { return caps_.supports_delete; }
    bool supports_if_match_delete() const noexcept { return caps_.supports_if_match_delete; }
    bool supports_copy() const noexcept { return caps_.supports_copy; }
    bool supports_rename() const noexcept { return caps_.supports_rename; }
    bool supports_list() const noexcept { return caps_.supports_list; }
    bool supports_create_directory() const noexcept { return caps_.supports_create_directory; }
    bool supports_delete_directory() const noexcept { return caps_.supports_delete_directory; }
    bool supports_access_check() const noexcept { return caps_.supports_access_check; }
    bool supports_watch_directory() const noexcept { return caps_.supports_watch_directory; }
    bool supports_version_listing() const noexcept { return caps_.supports_version_listing; }

    // Mechanism, as distinct from availability: `supports_copy` says a copy
    // can be attempted, these say whether it stays on the server.
    bool supports_server_side_copy() const noexcept { return caps_.supports_server_side_copy; }
    bool supports_server_side_rename() const noexcept { return caps_.supports_server_side_rename; }
    bool supports_atomic_rename() const noexcept { return caps_.supports_atomic_rename; }

    // Metadata and listing behaviour.
    bool supports_native_metadata_patch() const noexcept { return caps_.supports_native_metadata_patch; }
    bool supports_metadata_rewrite_emulation() const noexcept { return caps_.supports_metadata_rewrite_emulation; }
    bool has_real_directories() const noexcept { return caps_.has_real_directories; }
    bool wants_list_backed_stat() const noexcept { return caps_.wants_list_backed_stat; }
    bool supports_recursive_list() const noexcept { return caps_.supports_recursive_list; }
    bool populates_subdirectory_metadata() const noexcept { return caps_.populates_subdirectory_metadata; }
    bool populates_effective_permissions_on_stat() const noexcept
    {
        return caps_.populates_effective_permissions_on_stat;
    }

    const ovstorage_change_kind_set_t& watch_directory_kinds() const noexcept
    {
        return caps_.watch_directory_kinds;
    }

    std::optional<ovstorage_version_list_order_t> version_list_order() const noexcept
    {
        return caps_.has_version_list_order
            ? std::optional<ovstorage_version_list_order_t>(caps_.version_list_order)
            : std::nullopt;
    }

    std::optional<std::uint64_t> watch_directory_max_lag_nanos() const noexcept
    {
        return caps_.has_watch_directory_max_lag
            ? std::optional<std::uint64_t>(caps_.watch_directory_max_lag_nanos)
            : std::nullopt;
    }

    std::optional<std::uint64_t> redirect_size_threshold() const noexcept
    {
        return caps_.has_redirect_size_threshold
            ? std::optional<std::uint64_t>(caps_.redirect_size_threshold)
            : std::nullopt;
    }

private:
    ovstorage_capabilities_t caps_{};
};

// ---------------------------------------------------------------------------
// ConfigValue / SecretValue / SecretBundle / ConnectionRequest builders
// ---------------------------------------------------------------------------

class ConfigValue {
public:
    /// A value carrying an embedded NUL yields a null ConfigValue
    /// (`raw() == nullptr`), the same failure shape as an allocation failure.
    static ConfigValue string_(std::string s)
    {
        if (detail::invalid_c_input({{"value", s}})) {
            return ConfigValue(nullptr);
        }
        auto* h = ovstorage_create_config_value_from_string(s.c_str());
        return ConfigValue(h);
    }
    static ConfigValue int_(std::int64_t v)
    {
        return ConfigValue(ovstorage_create_config_value_from_int(v));
    }
    static ConfigValue bool_(bool v)
    {
        return ConfigValue(ovstorage_create_config_value_from_bool(v));
    }
    static ConfigValue toml(std::string toml)
    {
        if (detail::invalid_c_input({{"toml", toml}})) {
            return ConfigValue(nullptr);
        }
        return ConfigValue(ovstorage_create_config_value_from_toml(toml.c_str()));
    }

    ~ConfigValue() { reset(); }
    ConfigValue(const ConfigValue&) = delete;
    ConfigValue& operator=(const ConfigValue&) = delete;
    ConfigValue(ConfigValue&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr))
    {
    }
    ConfigValue& operator=(ConfigValue&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    /// Transfer ownership to a consumer (e.g.
    /// `connection_request_add_config`). Caller is responsible for the
    /// returned pointer afterward.
    ovstorage_config_value_t* release() noexcept
    {
        return std::exchange(handle_, nullptr);
    }

    ovstorage_config_value_t* raw() const noexcept { return handle_; }

    /// Wrap a raw handle. Takes ownership.
    explicit ConfigValue(ovstorage_config_value_t* handle) : handle_(handle) {}

private:
    void reset()
    {
        if (handle_ != nullptr) {
            ovstorage_destroy_config_value(handle_);
            handle_ = nullptr;
        }
    }
    ovstorage_config_value_t* handle_ = nullptr;
};

class SecretValue {
public:
    static SecretValue bytes(const std::uint8_t* data, std::size_t len)
    {
        return SecretValue(ovstorage_create_secret_value_from_bytes(data, len));
    }
    static SecretValue file(const std::uint8_t* data, std::size_t len)
    {
        return SecretValue(ovstorage_create_secret_value_from_file(data, len));
    }
    static SecretValue oauth_token(
        const std::uint8_t* token, std::size_t token_len,
        const std::uint8_t* refresh = nullptr, std::size_t refresh_len = 0,
        std::optional<std::uint64_t> expires_at_unix_nanos = std::nullopt)
    {
        bool has_refresh = refresh != nullptr;
        bool has_expires_at = expires_at_unix_nanos.has_value();
        std::uint64_t expires_at = expires_at_unix_nanos.value_or(0);
        return SecretValue(ovstorage_create_secret_value_from_oauth_token(
            token, token_len,
            refresh, refresh_len, has_refresh,
            expires_at, has_expires_at));
    }
    static SecretValue mtls_cert_pair(
        const std::uint8_t* cert_pem, std::size_t cert_len,
        const std::uint8_t* key_pem, std::size_t key_len)
    {
        return SecretValue(ovstorage_create_secret_value_from_mtls_cert_pair(
            cert_pem, cert_len, key_pem, key_len));
    }
    static SecretValue system_identity()
    {
        return SecretValue(ovstorage_create_secret_value_for_system_identity());
    }

    ~SecretValue() { reset(); }
    SecretValue(const SecretValue&) = delete;
    SecretValue& operator=(const SecretValue&) = delete;
    SecretValue(SecretValue&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr))
    {
    }
    SecretValue& operator=(SecretValue&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    ovstorage_secret_value_t* release() noexcept
    {
        return std::exchange(handle_, nullptr);
    }
    ovstorage_secret_value_t* raw() const noexcept { return handle_; }

    /// Wrap a raw handle. Takes ownership.
    explicit SecretValue(ovstorage_secret_value_t* handle) : handle_(handle) {}

private:
    void reset()
    {
        if (handle_ != nullptr) {
            ovstorage_destroy_secret_value(handle_);
            handle_ = nullptr;
        }
    }
    ovstorage_secret_value_t* handle_ = nullptr;
};

class SecretBundle {
public:
    SecretBundle() : handle_(ovstorage_create_secret_bundle()) {}
    /// Wrap a raw, non-null handle. Takes ownership.
    explicit SecretBundle(ovstorage_secret_bundle_t* handle) : handle_(handle) {}
    ~SecretBundle() { reset(); }
    SecretBundle(const SecretBundle&) = delete;
    SecretBundle& operator=(const SecretBundle&) = delete;
    SecretBundle(SecretBundle&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr))
    {
    }
    SecretBundle& operator=(SecretBundle&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    /// Returns true on success. On failure, `value` is NOT consumed
    /// and remains owned by the caller.
    bool add(std::string_view key, SecretValue&& value)
    {
        if (detail::invalid_c_input({{"key", key}})) {
            return false;
        }
        std::string key_string(key);
        ovstorage_secret_value_t* raw = value.release();
        bool ok = ovstorage_add_secret_to_secret_bundle(handle_, key_string.c_str(), raw);
        if (!ok && raw != nullptr) {
            // Recover ownership so it gets destroyed normally.
            value = SecretValue(raw);
        }
        return ok;
    }

    ovstorage_secret_bundle_t* release() noexcept
    {
        return std::exchange(handle_, nullptr);
    }

    ovstorage_secret_bundle_t* raw() const noexcept { return handle_; }

private:
    void reset()
    {
        if (handle_ != nullptr) {
            ovstorage_destroy_secret_bundle(handle_);
            handle_ = nullptr;
        }
    }
    ovstorage_secret_bundle_t* handle_ = nullptr;
};

class ConnectionRequest {
public:
    /// A `backend_kind` carrying an embedded NUL leaves the request null,
    /// so every subsequent `add_config` / `add_credential` returns false and
    /// the consuming call rejects it.
    explicit ConnectionRequest(std::string backend_kind)
        : handle_(
              detail::invalid_c_input({{"backend_kind", backend_kind}})
                  ? nullptr
                  : ovstorage_create_connection_request(backend_kind.c_str()))
    {
    }
    ~ConnectionRequest() { reset(); }
    ConnectionRequest(const ConnectionRequest&) = delete;
    ConnectionRequest& operator=(const ConnectionRequest&) = delete;
    ConnectionRequest(ConnectionRequest&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr))
    {
    }
    ConnectionRequest& operator=(ConnectionRequest&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    /// A display name carrying an embedded NUL leaves the previous value in
    /// place: the setter has no failure channel, and a truncated label is
    /// worse than an unchanged one.
    void set_display_name(std::string display_name)
    {
        if (detail::invalid_c_input({{"display_name", display_name}})) {
            return;
        }
        ovstorage_set_connection_request_display_name(handle_, display_name.c_str());
    }
    void clear_display_name()
    {
        ovstorage_set_connection_request_display_name(handle_, nullptr);
    }
    void set_persist(bool persist)
    {
        ovstorage_set_connection_request_persist(handle_, persist);
    }
    bool add_config(std::string_view key, ConfigValue&& value)
    {
        if (detail::invalid_c_input({{"key", key}})) {
            return false;
        }
        std::string key_string(key);
        ovstorage_config_value_t* raw = value.release();
        bool ok = ovstorage_add_config_to_connection_request(handle_, key_string.c_str(), raw);
        if (!ok && raw != nullptr) {
            value = ConfigValue(raw);
        }
        return ok;
    }
    bool add_credential(std::string_view key, SecretValue&& value)
    {
        if (detail::invalid_c_input({{"key", key}})) {
            return false;
        }
        std::string key_string(key);
        ovstorage_secret_value_t* raw = value.release();
        bool ok = ovstorage_add_credential_to_connection_request(handle_, key_string.c_str(), raw);
        if (!ok && raw != nullptr) {
            value = SecretValue(raw);
        }
        return ok;
    }

    /// Transfer ownership of the underlying builder to the consuming call
    /// (`Stack::add_connection` / `LayerHandle::add_connection` /
    /// `LayerHandle::replace_connection`). After
    /// `release()`, this wrapper's destructor is a no-op; the consuming C
    /// function NULLs the slot it is passed through exactly when it takes
    /// the builder, so the raw pointer is only still live if it declined.
    ovstorage_connection_request_t* release() noexcept
    {
        return std::exchange(handle_, nullptr);
    }

    ovstorage_connection_request_t* raw() const noexcept { return handle_; }

    /// Adopt a raw builder. Used to recover ownership from a consuming call
    /// that the C ABI documents as NOT having consumed it.
    explicit ConnectionRequest(ovstorage_connection_request_t* handle) noexcept
        : handle_(handle)
    {
    }

private:
    void reset()
    {
        if (handle_ != nullptr) {
            ovstorage_destroy_connection_request(handle_);
            handle_ = nullptr;
        }
    }
    ovstorage_connection_request_t* handle_ = nullptr;
};

// ---------------------------------------------------------------------------
// Connection / ConnectionList (read-side)
// ---------------------------------------------------------------------------

class Connection {
public:
    Connection() = default;
    explicit Connection(ovstorage_connection_t* handle) : handle_(handle) {}
    ~Connection() { reset(); }
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;
    Connection(Connection&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr))
    {
    }
    Connection& operator=(Connection&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    const ovstorage_connection_t* get() const noexcept { return handle_; }

    std::string id() const { return cstring(handle_ == nullptr ? nullptr : handle_->id); }
    std::string backend_kind() const
    {
        return cstring(handle_ == nullptr ? nullptr : handle_->backend_kind);
    }
    std::string display_name() const
    {
        return cstring(handle_ == nullptr ? nullptr : handle_->display_name);
    }
    ovstorage_connection_source_kind_t source_kind() const noexcept
    {
        return handle_ == nullptr
            ? OVSTORAGE_CONNECTION_SOURCE_KIND_RUNTIME
            : handle_->source_kind;
    }
    ovstorage_connection_auth_state_kind_t auth_state_kind() const noexcept
    {
        return handle_ == nullptr
            ? OVSTORAGE_CONNECTION_AUTH_STATE_KIND_ANONYMOUS
            : handle_->auth_state_kind;
    }
    Capabilities capabilities() const
    {
        Capabilities caps;
        if (handle_ != nullptr) {
            *caps.raw() = handle_->capabilities;
        }
        return caps;
    }
    std::size_t address_count() const noexcept
    {
        return handle_ == nullptr ? 0 : handle_->addresses_len;
    }
    std::string address(std::size_t i) const
    {
        return cstring(
            handle_ == nullptr || handle_->addresses == nullptr ||
                    i >= handle_->addresses_len
                ? nullptr
                : handle_->addresses[i]);
    }

    /// Instance name of the Layer that owns this connection — the `target`
    /// that `authenticate_connection`, `update_connection_credentials` and
    /// `remove_connection` route by, paired with `id()`. Reported on the row
    /// so a connection that publishes no address (one parked in
    /// `AwaitingAuth` or refused into `AuthFailed`) can still be addressed.
    /// `std::nullopt` when the Layer reports none.
    std::optional<std::string> owning_target() const
    {
        if (handle_ == nullptr || handle_->owning_target == nullptr) {
            return std::nullopt;
        }
        return std::string(handle_->owning_target);
    }

    /// Access mode stored by the Layer; `std::nullopt` when it stores none.
    std::optional<std::string> access_mode() const
    {
        if (handle_ == nullptr || handle_->access_mode == nullptr) {
            return std::nullopt;
        }
        return std::string(handle_->access_mode);
    }

    /// Visibility stored by the Layer; `std::nullopt` when it stores none.
    std::optional<bool> visible() const
    {
        if (handle_ == nullptr || !handle_->has_visible) {
            return std::nullopt;
        }
        return handle_->visible;
    }

    // Auth-state payloads. Each returns a value only for the variant
    // `auth_state_kind()` names; the C snapshot may leave an inactive
    // variant's fields populated, so these gate on the kind rather than on
    // the field being non-zero.

    /// `AuthFailed`: the coarse status behind the failure. A permanent
    /// rejection reads `PermissionDenied` and a broker outage reads
    /// `Transient`, which is the distinction that decides whether retrying
    /// can help.
    std::optional<ovstorage_status_t> auth_failed_code() const noexcept
    {
        if (!is_auth_failed()) return std::nullopt;
        return handle_->auth_failed_code;
    }
    /// `AuthFailed`: the fine-grained plugin error-code name behind
    /// `auth_failed_code()`, for one `"CredentialExpired"` where the status
    /// only says `PermissionDenied`.
    /// `"AuthRequired"`, `"AuthExpired"`, and `"AuthCancelled"` are stable C ABI
    /// identifiers whose exact spellings will not change, as promised by
    /// `ovstorage_get_error_code_name` in `ovstorage.h`.
    std::optional<std::string> auth_failed_code_name() const
    {
        if (!is_auth_failed() || handle_->auth_failed_code_name == nullptr) {
            return std::nullopt;
        }
        return std::string(handle_->auth_failed_code_name);
    }
    std::optional<std::uint32_t> auth_failed_attempts() const noexcept
    {
        if (!is_auth_failed()) return std::nullopt;
        return handle_->auth_failed_attempts;
    }
    std::optional<std::string> auth_failed_message() const
    {
        if (!is_auth_failed() || handle_->auth_failed_message == nullptr) {
            return std::nullopt;
        }
        return std::string(handle_->auth_failed_message);
    }

    /// `Authenticated`: when the connection last authenticated.
    std::optional<std::uint64_t> authenticated_at_unix_nanos() const noexcept
    {
        if (!is_authenticated() || !handle_->has_authenticated_at) {
            return std::nullopt;
        }
        return handle_->authenticated_at_unix_nanos;
    }
    /// `Authenticated`: when the current credential expires, when the
    /// backend reports one. This is what lets a caller refresh before an
    /// operation fails rather than after.
    std::optional<std::uint64_t> authenticated_expires_at_unix_nanos() const noexcept
    {
        if (!is_authenticated() || !handle_->has_authenticated_expires_at) {
            return std::nullopt;
        }
        return handle_->authenticated_expires_at_unix_nanos;
    }

    /// `AwaitingAuth`: why authentication is pending. The remedies differ
    /// per variant, so a caller that collapses them to "needs auth" prompts
    /// a user who cannot fix anything.
    std::optional<ovstorage_auth_reason_t> awaiting_auth_reason() const noexcept
    {
        if (!is_awaiting_auth()) return std::nullopt;
        return handle_->awaiting_auth_reason;
    }
    /// `AwaitingAuth`: free-form detail, present only for
    /// `OVSTORAGE_AUTH_REASON_UNKNOWN`.
    std::optional<std::string> awaiting_auth_unknown_details() const
    {
        if (!is_awaiting_auth() ||
            handle_->awaiting_auth_unknown_details == nullptr) {
            return std::nullopt;
        }
        return std::string(handle_->awaiting_auth_unknown_details);
    }

private:
    bool is_auth_failed() const noexcept
    {
        return handle_ != nullptr &&
            handle_->auth_state_kind ==
                OVSTORAGE_CONNECTION_AUTH_STATE_KIND_AUTH_FAILED;
    }
    bool is_authenticated() const noexcept
    {
        return handle_ != nullptr &&
            handle_->auth_state_kind ==
                OVSTORAGE_CONNECTION_AUTH_STATE_KIND_AUTHENTICATED;
    }
    bool is_awaiting_auth() const noexcept
    {
        return handle_ != nullptr &&
            handle_->auth_state_kind ==
                OVSTORAGE_CONNECTION_AUTH_STATE_KIND_AWAITING_AUTH;
    }

    static std::string cstring(const char* p)
    {
        return p == nullptr ? std::string{} : std::string(p);
    }
    void reset()
    {
        if (handle_ != nullptr) {
            ovstorage_destroy_connection(handle_);
            handle_ = nullptr;
        }
    }
    ovstorage_connection_t* handle_ = nullptr;
};

class ConnectionList {
public:
    ConnectionList() = default;
    explicit ConnectionList(ovstorage_connection_list_t* handle) : handle_(handle) {}
    ~ConnectionList() { reset(); }
    ConnectionList(const ConnectionList&) = delete;
    ConnectionList& operator=(const ConnectionList&) = delete;
    ConnectionList(ConnectionList&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr))
    {
    }
    ConnectionList& operator=(ConnectionList&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    std::size_t size() const noexcept { return handle_ == nullptr ? 0 : handle_->len; }
    /// Returns a borrowed pointer to the i-th connection. Lifetime is
    /// tied to the list handle — do NOT delete or destroy it.
    const ovstorage_connection_t* item_at(std::size_t i) const noexcept
    {
        return handle_ == nullptr || handle_->items == nullptr ||
                i >= handle_->len
            ? nullptr
            : &handle_->items[i];
    }

private:
    void reset()
    {
        if (handle_ != nullptr) {
            ovstorage_destroy_connection_list(handle_);
            handle_ = nullptr;
        }
    }
    ovstorage_connection_list_t* handle_ = nullptr;
};

// ---------------------------------------------------------------------------
// ConnectionChange (owned connection-watch event)
// ---------------------------------------------------------------------------

/// Adopts the C event's owned payloads and copies its borrowed removal strings.
/// Move the value or take its payload to retain it beyond the observer call.
class ConnectionChange {
public:
    explicit ConnectionChange(const ovstorage_connection_change_event_t& event)
        : kind_(event.kind), snapshot_(event.snapshot), connection_(event.connection),
          removed_id_(event.removed_id != nullptr ? event.removed_id : ""),
          removed_owning_target_(event.removed_owning_target != nullptr
              ? std::optional<std::string>(event.removed_owning_target)
              : std::nullopt)
    {
    }
    ConnectionChange(const ConnectionChange&) = delete;
    ConnectionChange& operator=(const ConnectionChange&) = delete;
    ConnectionChange(ConnectionChange&&) noexcept = default;
    ConnectionChange& operator=(ConnectionChange&&) noexcept = default;

    ovstorage_connection_change_kind_t kind() const noexcept { return kind_; }
    const ConnectionList& snapshot() const noexcept { return snapshot_; }
    ConnectionList take_snapshot() noexcept { return std::move(snapshot_); }
    const Connection& connection() const noexcept { return connection_; }
    Connection take_connection() noexcept { return std::move(connection_); }
    const std::string& removed_id() const noexcept { return removed_id_; }
    const std::optional<std::string>& removed_owning_target() const noexcept
    {
        return removed_owning_target_;
    }

private:
    ovstorage_connection_change_kind_t kind_;
    // Adopt both owned pointers before copying any potentially allocating strings.
    ConnectionList snapshot_;
    Connection connection_;
    std::string removed_id_;
    std::optional<std::string> removed_owning_target_;
};

// ---------------------------------------------------------------------------
// AuthEvent (single-event handle for streaming authenticate_connection)
// ---------------------------------------------------------------------------

class AuthEvent {
public:
    AuthEvent() = default;
    explicit AuthEvent(ovstorage_auth_event_t* handle) : handle_(handle) {}
    ~AuthEvent() { reset(); }
    AuthEvent(const AuthEvent&) = delete;
    AuthEvent& operator=(const AuthEvent&) = delete;
    AuthEvent(AuthEvent&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr))
    {
    }
    AuthEvent& operator=(AuthEvent&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    ovstorage_auth_event_kind_t kind() const noexcept
    {
        return handle_ == nullptr
            ? OVSTORAGE_AUTH_EVENT_KIND_CANCELLED
            : handle_->kind;
    }

    std::optional<std::string> open_browser_url() const
    {
        const char* p =
            kind() == OVSTORAGE_AUTH_EVENT_KIND_OPEN_BROWSER
            ? handle_->as.open_browser.url
            : nullptr;
        return p == nullptr ? std::nullopt : std::optional<std::string>(p);
    }
    /// Nanoseconds since the Unix epoch at which an OpenBrowser prompt
    /// stops being usable. Zero when the C ABI reports no expiry.
    std::uint64_t open_browser_expires_at_unix_nanos() const noexcept
    {
        return kind() == OVSTORAGE_AUTH_EVENT_KIND_OPEN_BROWSER
            ? handle_->as.open_browser.expires_at_unix_nanos
            : 0;
    }

    // A device-code flow is unusable without all of these: the user needs
    // somewhere to go, something to type, how long it stays valid, and the
    // host needs the interval to pace its polling.
    std::optional<std::string> device_code_user_code() const
    {
        const char* p =
            kind() == OVSTORAGE_AUTH_EVENT_KIND_DEVICE_CODE
            ? handle_->as.device_code.user_code
            : nullptr;
        return p == nullptr ? std::nullopt : std::optional<std::string>(p);
    }
    std::optional<std::string> device_code_verification_url() const
    {
        const char* p =
            kind() == OVSTORAGE_AUTH_EVENT_KIND_DEVICE_CODE
            ? handle_->as.device_code.verification_url
            : nullptr;
        return p == nullptr ? std::nullopt : std::optional<std::string>(p);
    }
    std::uint64_t device_code_expires_at_unix_nanos() const noexcept
    {
        return kind() == OVSTORAGE_AUTH_EVENT_KIND_DEVICE_CODE
            ? handle_->as.device_code.expires_at_unix_nanos
            : 0;
    }
    std::uint64_t device_code_interval_nanos() const noexcept
    {
        return kind() == OVSTORAGE_AUTH_EVENT_KIND_DEVICE_CODE
            ? handle_->as.device_code.interval_nanos
            : 0;
    }
    std::optional<std::string> progress_message() const
    {
        const char* p =
            kind() == OVSTORAGE_AUTH_EVENT_KIND_PROGRESS
            ? handle_->as.progress.message
            : nullptr;
        return p == nullptr ? std::nullopt : std::optional<std::string>(p);
    }
    /// Returns a borrowed pointer to the inner Connection for the
    /// Succeeded variant. Null otherwise. Lifetime tied to the event.
    const ovstorage_connection_t* succeeded_connection() const noexcept
    {
        return kind() == OVSTORAGE_AUTH_EVENT_KIND_SUCCEEDED
            ? handle_->as.succeeded.connection
            : nullptr;
    }
    /// Take ownership of a Succeeded event's plugin-reported credentials,
    /// to push via `LayerHandle::update_connection_credentials` or persist
    /// elsewhere. `std::nullopt` if this is not a Succeeded event, the
    /// plugin reported none, or this has already been called on this
    /// event -- safe to call at most once per event.
    std::optional<SecretBundle> take_succeeded_credentials() noexcept
    {
        ovstorage_secret_bundle_t* taken =
            ovstorage_take_succeeded_credentials(handle_);
        return taken == nullptr ? std::nullopt
                                 : std::optional<SecretBundle>(
                                       std::in_place, taken);
    }
    std::optional<std::string> failed_error_message() const
    {
        const char* p =
            kind() == OVSTORAGE_AUTH_EVENT_KIND_FAILED
            ? handle_->as.failed.message
            : nullptr;
        return p == nullptr ? std::nullopt : std::optional<std::string>(p);
    }
    ovstorage_status_t failed_error_code() const noexcept
    {
        return kind() == OVSTORAGE_AUTH_EVENT_KIND_FAILED
            ? handle_->as.failed.code
            : OVSTORAGE_STATUS_OK;
    }
    /// The fine-grained plugin error-code name behind
    /// `failed_error_code()`. The coarse status folds an expired
    /// credential, a revoked one and a broker outage that never reached the
    /// identity provider onto neighbouring buckets; this names which it
    /// was, which is the difference between re-prompting a user and
    /// retrying.
    /// `"AuthRequired"`, `"AuthExpired"`, and `"AuthCancelled"` are stable C ABI
    /// identifiers whose exact spellings will not change, as promised by
    /// `ovstorage_get_error_code_name` in `ovstorage.h`.
    std::optional<std::string> failed_error_code_name() const
    {
        const char* p =
            kind() == OVSTORAGE_AUTH_EVENT_KIND_FAILED
            ? handle_->as.failed.code_name
            : nullptr;
        return p == nullptr ? std::nullopt : std::optional<std::string>(p);
    }

private:
    void reset()
    {
        if (handle_ != nullptr) {
            ovstorage_destroy_auth_event(handle_);
            handle_ = nullptr;
        }
    }
    ovstorage_auth_event_t* handle_ = nullptr;
};

// ---------------------------------------------------------------------------
// RootInfo / RootInfoList (address-root discovery, read-side)
// ---------------------------------------------------------------------------

class RootInfo {
public:
    RootInfo() = default;
    explicit RootInfo(ovstorage_root_info_t* handle) : handle_(handle) {}
    ~RootInfo() { reset(); }
    RootInfo(const RootInfo&) = delete;
    RootInfo& operator=(const RootInfo&) = delete;
    RootInfo(RootInfo&& other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}
    RootInfo& operator=(RootInfo&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    const ovstorage_root_info_t* get() const noexcept { return handle_; }

    std::string root() const { return cstring(handle_ == nullptr ? nullptr : handle_->root); }
    std::string layer_kind() const
    {
        return cstring(handle_ == nullptr ? nullptr : handle_->layer_kind);
    }
    std::string display_name() const
    {
        return cstring(handle_ == nullptr ? nullptr : handle_->display_name);
    }

    bool has_connection_id() const noexcept
    {
        return handle_ != nullptr && handle_->has_connection_id;
    }
    std::string connection_id() const
    {
        return cstring(
            handle_ == nullptr || !handle_->has_connection_id
                ? nullptr
                : handle_->connection_id);
    }

    bool visible() const noexcept { return handle_ != nullptr && handle_->visible; }
    ovstorage_address_visibility_t visibility() const noexcept
    {
        return handle_ == nullptr
            ? OVSTORAGE_ADDRESS_VISIBILITY_VISIBLE
            : handle_->visibility;
    }

    Capabilities capabilities() const
    {
        Capabilities caps;
        if (handle_ != nullptr) {
            *caps.raw() = handle_->capabilities;
        }
        return caps;
    }

    /// Instance name of the Layer that owns connections for this root — the
    /// `target` that `authenticate_connection`, `update_connection_credentials` and
    /// `remove_connection` route by. Not derivable from `root()`: a
    /// composite plugin's internal owning backend has a different name from
    /// the outer root. `std::nullopt` means there is no connection op to
    /// address here.
    std::optional<std::string> owning_target() const
    {
        if (handle_ == nullptr || handle_->owning_target == nullptr) {
            return std::nullopt;
        }
        return std::string(handle_->owning_target);
    }

    /// What a range read against this root actually costs.
    /// `MaterializeOnly` means a one-kilobyte window pulls the whole
    /// object, so a caller weighing `read_bytes` with a window against
    /// `read_local_file` needs this rather than guessing from the scheme.
    ovstorage_range_read_strategy_t range_read_strategy() const noexcept
    {
        return handle_ == nullptr
            ? OVSTORAGE_RANGE_READ_STRATEGY_UNSUPPORTED
            : handle_->range_read_strategy;
    }

    ovstorage_route_source_kind_t source_kind() const noexcept
    {
        return handle_ == nullptr
            ? OVSTORAGE_ROUTE_SOURCE_KIND_STATIC
            : handle_->source_kind;
    }
    ovstorage_config_layer_t source_static_layer() const noexcept
    {
        return handle_ == nullptr ||
                handle_->source_kind != OVSTORAGE_ROUTE_SOURCE_KIND_STATIC
            ? OVSTORAGE_CONFIG_LAYER_PROGRAMMATIC
            : handle_->source_static_layer;
    }
    std::string source_connection_id() const
    {
        return cstring(
            handle_ != nullptr &&
                    (handle_->source_kind ==
                         OVSTORAGE_ROUTE_SOURCE_KIND_CONNECTION_CONTRIBUTED ||
                     handle_->source_kind ==
                         OVSTORAGE_ROUTE_SOURCE_KIND_BROKER_DELIVERED)
                ? handle_->source_connection_id
                : nullptr);
    }
    std::string source_broker_principal() const
    {
        return cstring(
            handle_ != nullptr &&
                    handle_->source_kind ==
                        OVSTORAGE_ROUTE_SOURCE_KIND_BROKER_DELIVERED
                ? handle_->source_broker_principal
                : nullptr);
    }
    std::string source_alias_to() const
    {
        return cstring(
            handle_ != nullptr &&
                    handle_->source_kind == OVSTORAGE_ROUTE_SOURCE_KIND_ALIAS
                ? handle_->source_alias_to
                : nullptr);
    }
    ovstorage_alias_source_kind_t source_alias_source_kind() const noexcept
    {
        return handle_ != nullptr &&
                handle_->source_kind == OVSTORAGE_ROUTE_SOURCE_KIND_ALIAS
            ? handle_->source_alias_source_kind
            : OVSTORAGE_ALIAS_SOURCE_KIND_RUNTIME;
    }
    ovstorage_config_layer_t source_alias_source_static_layer() const noexcept
    {
        return handle_ != nullptr &&
                handle_->source_kind == OVSTORAGE_ROUTE_SOURCE_KIND_ALIAS &&
                handle_->source_alias_source_kind ==
                    OVSTORAGE_ALIAS_SOURCE_KIND_STATIC
            ? handle_->source_alias_source_static_layer
            : OVSTORAGE_CONFIG_LAYER_PROGRAMMATIC;
    }
    bool source_alias_source_runtime_persisted() const noexcept
    {
        return handle_ != nullptr &&
            handle_->source_kind == OVSTORAGE_ROUTE_SOURCE_KIND_ALIAS &&
            handle_->source_alias_source_kind ==
                OVSTORAGE_ALIAS_SOURCE_KIND_RUNTIME &&
            handle_->source_alias_source_runtime_persisted;
    }
    std::string source_alias_source_broker_principal() const
    {
        return cstring(
            handle_ != nullptr &&
                    handle_->source_kind == OVSTORAGE_ROUTE_SOURCE_KIND_ALIAS &&
                    handle_->source_alias_source_kind ==
                        OVSTORAGE_ALIAS_SOURCE_KIND_BROKER_DELIVERED
                ? handle_->source_alias_source_broker_principal
                : nullptr);
    }

    bool has_alias_state() const noexcept
    {
        return handle_ != nullptr && handle_->has_alias_state;
    }
    ovstorage_alias_state_kind_t alias_state_kind() const noexcept
    {
        return handle_ != nullptr && handle_->has_alias_state
            ? handle_->alias_state_kind
            : OVSTORAGE_ALIAS_STATE_KIND_LIVE;
    }
    std::string alias_state_chain_too_long_reason() const
    {
        return cstring(
            handle_ != nullptr && handle_->has_alias_state &&
                    handle_->alias_state_kind ==
                        OVSTORAGE_ALIAS_STATE_KIND_CHAIN_TOO_LONG
                ? handle_->alias_state_chain_too_long_reason
                : nullptr);
    }

    std::vector<std::pair<std::string, std::string>> user_metadata() const
    {
        std::vector<std::pair<std::string, std::string>> out;
        const auto len =
            handle_ == nullptr || handle_->user_metadata == nullptr
            ? 0
            : handle_->user_metadata_len;
        out.reserve(len);
        for (std::size_t i = 0; i < len; ++i) {
            out.emplace_back(
                cstring(handle_->user_metadata[i].key),
                cstring(handle_->user_metadata[i].value));
        }
        return out;
    }

    /// Borrowed view of the root's icon bytes. Empty if it has none.
    /// Valid only while this RootInfo (or the owning RootInfoList) lives.
    std::span<const std::byte> icon() const noexcept
    {
        const std::uint8_t* data =
            handle_ == nullptr || !handle_->has_icon ? nullptr : handle_->icon;
        std::size_t len =
            handle_ == nullptr || !handle_->has_icon ? 0 : handle_->icon_len;
        if (data == nullptr || len == 0) {
            return {};
        }
        return {reinterpret_cast<const std::byte*>(data), len};
    }

    /// Borrowed view of the services associated with this root; filter by
    /// `transport` and `kind`. Empty if it has none. Valid only while this
    /// RootInfo (or the owning RootInfoList) lives.
    std::span<const ovstorage_service_entry_t> services() const noexcept
    {
        if (handle_ == nullptr || handle_->services == nullptr) {
            return {};
        }
        return {handle_->services, handle_->services_len};
    }

    /// When the provider last obtained `services()`, in nanoseconds since
    /// the Unix epoch; 0 when it never did.
    std::uint64_t services_refreshed_at_unix_nanos() const noexcept
    {
        return handle_ == nullptr ? 0 : handle_->services_refreshed_at_unix_nanos;
    }

    /// True when a whole-object read of this root serves the object's own
    /// bytes in place, so the delegate a read hands back names the source
    /// file and a cache in front of the route has nothing to hold. Reported
    /// by the producer, never inferred, and false for a brokered or remote
    /// route.
    bool reads_in_place() const noexcept
    {
        return handle_ != nullptr && handle_->reads_in_place;
    }

    /// True when addresses match this root with ASCII case folding, as its
    /// provider reports it.
    bool case_insensitive() const noexcept
    {
        return handle_ != nullptr && handle_->case_insensitive;
    }

private:
    static std::string cstring(const char* p)
    {
        return p == nullptr ? std::string{} : std::string(p);
    }
    void reset()
    {
        if (handle_ != nullptr) {
            ovstorage_destroy_root_info(handle_);
            handle_ = nullptr;
        }
    }
    ovstorage_root_info_t* handle_ = nullptr;
};

class RootInfoList {
public:
    RootInfoList() = default;
    explicit RootInfoList(ovstorage_root_info_list_t* handle) : handle_(handle) {}
    ~RootInfoList() { reset(); }
    RootInfoList(const RootInfoList&) = delete;
    RootInfoList& operator=(const RootInfoList&) = delete;
    RootInfoList(RootInfoList&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr))
    {
    }
    RootInfoList& operator=(RootInfoList&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    std::size_t size() const noexcept { return handle_ == nullptr ? 0 : handle_->len; }
    /// Returns a borrowed pointer to the i-th root. Lifetime is tied to
    /// the list handle — do NOT delete or destroy it.
    const ovstorage_root_info_t* item_at(std::size_t i) const noexcept
    {
        return handle_ == nullptr || handle_->items == nullptr ||
                i >= handle_->len
            ? nullptr
            : &handle_->items[i];
    }

private:
    void reset()
    {
        if (handle_ != nullptr) {
            ovstorage_destroy_root_info_list(handle_);
            handle_ = nullptr;
        }
    }
    ovstorage_root_info_list_t* handle_ = nullptr;
};

// ---------------------------------------------------------------------------
// KindDescriptorList (plugin-kind discovery via ovstorage_inspect_plugin)
// ---------------------------------------------------------------------------
//
// The per-item `kind` / `display_name` accessors return a `(ptr, *len)`
// byte slice that is NOT NUL-terminated; this wrapper builds a
// `std::string` from `(ptr, len)` and never calls `strlen`.

class KindDescriptorList {
public:
    KindDescriptorList() = default;
    explicit KindDescriptorList(ovstorage_kind_descriptor_list_t* handle) : handle_(handle) {}
    ~KindDescriptorList() { reset(); }
    KindDescriptorList(const KindDescriptorList&) = delete;
    KindDescriptorList& operator=(const KindDescriptorList&) = delete;
    KindDescriptorList(KindDescriptorList&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr))
    {
    }
    KindDescriptorList& operator=(KindDescriptorList&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    std::size_t size() const noexcept { return ovstorage_get_kind_descriptor_list_len(handle_); }

    /// `layer_type` of item `i`: 0=Backend, 1=Wrapper, 2=Router, -1 if
    /// out of range.
    std::int32_t layer_type(std::size_t i) const noexcept
    {
        return ovstorage_get_kind_descriptor_list_item_layer_type(handle_, i);
    }

    /// The (non-NUL-terminated) `kind` slice of item `i`, copied into a
    /// `std::string`. Empty if out of range.
    std::string kind(std::size_t i) const { return slice(ovstorage_get_kind_descriptor_list_item_kind, i); }

    /// The (non-NUL-terminated) `display_name` slice of item `i`, copied
    /// into a `std::string`. Empty if out of range.
    std::string display_name(std::size_t i) const
    {
        return slice(ovstorage_get_kind_descriptor_list_item_display_name, i);
    }

private:
    std::string slice(
        const char* (*accessor)(const ovstorage_kind_descriptor_list_t*, std::size_t, std::size_t*),
        std::size_t i) const
    {
        std::size_t len = 0;
        const char* ptr = accessor(handle_, i, &len);
        if (ptr == nullptr || len == 0) {
            return std::string{};
        }
        return std::string(ptr, len);
    }
    void reset()
    {
        if (handle_ != nullptr) {
            ovstorage_destroy_kind_descriptor_list(handle_);
            handle_ = nullptr;
        }
    }
    ovstorage_kind_descriptor_list_t* handle_ = nullptr;
};

// ---------------------------------------------------------------------------
// CancelToken
// ---------------------------------------------------------------------------

class CancelToken {
public:
    CancelToken() : handle_(ovstorage_create_cancel_token()) {}

    ~CancelToken() { reset(); }
    CancelToken(const CancelToken&) = delete;
    CancelToken& operator=(const CancelToken&) = delete;

    CancelToken(CancelToken&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr))
    {
    }
    CancelToken& operator=(CancelToken&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    void cancel() const noexcept
    {
        if (handle_ != nullptr) {
            ovstorage_request_cancellation(handle_);
        }
    }

    bool is_canceled() const noexcept
    {
        return handle_ != nullptr && ovstorage_is_cancellation_requested(handle_);
    }

    const ovstorage_cancel_token_t* get() const noexcept { return handle_; }

    static const ovstorage_cancel_token_t* as_ptr(const CancelToken* token) noexcept
    {
        return token == nullptr ? nullptr : token->handle_;
    }

private:
    void reset()
    {
        if (handle_ != nullptr) {
            ovstorage_destroy_cancel_token(handle_);
            handle_ = nullptr;
        }
    }

    ovstorage_cancel_token_t* handle_ = nullptr;
};

// ---------------------------------------------------------------------------
// task<T> coroutine type
//
// Eager-start (initial_suspend = suspend_never) so that any caller-borrowed
// inputs (`std::span`, `&&` builders, `const UpdateMetadataOptions&`) are
// snapshotted into the awaiter frame before the call expression's
// temporaries die. Eager start means the body may already have completed
// by the time the consumer awaits, AND the body's final_suspend may run
// concurrently with the consumer's await_suspend on a different thread.
//
// To coordinate, promise_type carries an atomic `state`:
//   0 = initial, neither party has acted
//   1 = consumer's task::await_suspend ran first (continuation registered)
//   2 = body's final_awaiter ran first (body completed)
//   3 = consumer abandoned the task (`~task()` ran while body still
//       suspended). The body's eventual final_awaiter sees state==3 and,
//       rather than resuming a non-existent continuation, parks the frame
//       at final-suspend and asks the resumer to reclaim it. The in-flight
//       C callback still runs to completion (its leaked shared_ptr ref
//       keeps the per-awaiter state alive) and the orphaned frame is freed
//       by `detail::deliver` AFTER `resume()` has fully unwound.
// Whichever party arrives second observes the other's value via
// acq_rel exchange and routes accordingly.
//
// The final_awaiter deliberately does NOT `handle.destroy()` on the
// abandoned (state==3) path: freeing a coroutine's own frame from inside
// its final-suspend `await_suspend` is only safe if the compiler emits a
// guaranteed tail-call to the returned handle so nothing touches the frame
// afterward. AddressSanitizer's instrumented frame teardown breaks that
// invariant — it pokes the just-freed frame after the transfer point, so
// the worker thread's `resume()` never returns (a hang, not a diagnosed
// error). Instead the abandoned frame is parked and reclaimed externally by
// `detail::deliver` once resume() has returned (see `resume_owner`). The same
// handoff protects the completed (state==2) path: if `~task()` races any frame
// in the callback worker's symmetric-transfer chain, it requests deferred
// destruction instead of freeing that frame under the worker. Each task await
// registers its continuation with the active resume context, so ownership is
// propagated through user-authored wrapper coroutines as well as the directly
// resumed header-generated method task.
// ---------------------------------------------------------------------------

namespace detail {

// Ownership of a callback-driven call to body.resume(). The callback worker
// publishes `resuming` before entering the coroutine and returns the state to
// `inactive` only after resume() has fully unwound. A concurrent task destructor
// changes `resuming` to `destroy_requested`; whichever side wins the exchange
// owns the frame destruction.
enum class resume_ownership : unsigned char {
    inactive,
    resuming,
    destroy_requested,
};

struct resume_context;

struct resume_record {
    resume_record* previous = nullptr;
    std::coroutine_handle<> handle;
    std::atomic<resume_ownership>* owner = nullptr;
    resume_context** active_context = nullptr;
};

// One callback worker's complete symmetric-transfer chain. Records live in
// their coroutine promises and are linked newest-first, so unwind cleanup can
// release outer frames before the inner frames whose task awaiters they owned.
struct resume_context {
    resume_record* head = nullptr;

    void release() noexcept
    {
        while (head != nullptr) {
            resume_record* record = head;
            head = record->previous;
            auto handle = record->handle;
            auto* owner = record->owner;
            if (record->active_context != nullptr &&
                *record->active_context == this) {
                *record->active_context = nullptr;
            }
            record->active_context = nullptr;
            record->previous = nullptr;
            if (owner->exchange(
                    resume_ownership::inactive,
                    std::memory_order_acq_rel) ==
                resume_ownership::destroy_requested) {
                handle.destroy();
            }
        }
    }
};

template <class Promise>
concept resume_owned_promise = requires(Promise& p) {
    p.resume_owner;
    p.active_resume_context;
    p.resume_record;
};

template <class Promise>
inline void activate_resume(
    std::coroutine_handle<Promise> handle,
    resume_context& context) noexcept
{
    auto& promise = handle.promise();
    promise.resume_record.previous = context.head;
    promise.resume_record.handle = handle;
    promise.resume_record.owner = &promise.resume_owner;
    promise.resume_record.active_context = &promise.active_resume_context;
    promise.active_resume_context = &context;
    context.head = &promise.resume_record;
    [[maybe_unused]] auto ownership = promise.resume_owner.exchange(
        resume_ownership::resuming, std::memory_order_acq_rel);
    // A promise may participate in only one deliver-driven resume at a time.
    assert(ownership == resume_ownership::inactive);
}

// A resumed frame that suspends again must leave its current worker's unwind
// chain before another worker can publish ownership of the same promise. The
// caller must reacquire the returned context when the prospective await
// completes inline and the frame therefore did not suspend.
template <resume_owned_promise Promise>
inline resume_context* release_resume_before_suspend(Promise& promise) noexcept
{
    auto* context = promise.active_resume_context;
    if (context == nullptr) return nullptr;

    auto* record = &promise.resume_record;
    assert(context->head == record);
    context->head = record->previous;
    record->previous = nullptr;
    record->active_context = nullptr;
    promise.active_resume_context = nullptr;
    [[maybe_unused]] auto ownership = promise.resume_owner.exchange(
        resume_ownership::inactive, std::memory_order_acq_rel);
    assert(ownership == resume_ownership::resuming);
    return context;
}

using continuation_activator =
    void (*)(std::coroutine_handle<>, resume_context&) noexcept;

template <class Promise>
inline void activate_continuation(
    std::coroutine_handle<> erased,
    resume_context& context) noexcept
{
    auto typed = std::coroutine_handle<Promise>::from_address(erased.address());
    activate_resume(typed, context);
}

inline bool request_deferred_destroy(
    std::atomic<resume_ownership>& owner) noexcept
{
    auto expected = resume_ownership::resuming;
    return owner.compare_exchange_strong(
        expected,
        resume_ownership::destroy_requested,
        std::memory_order_acq_rel,
        std::memory_order_acquire);
}

// Shared `final_suspend` routing for both `task<T>` promise types. Kept in one
// place so the delicate abandon (state==3) decision cannot diverge between the
// `task<T>` and `task<void>` copies of `final_awaiter`. `Promise` supplies
// `state` (atomic<int>), `continuation`, and `resume_owner` (see the state note
// above). Never destroys the frame: on abandon it parks and asks `deliver` to
// reclaim after `resume()` unwinds.
template <class Promise>
inline std::coroutine_handle<> route_final_suspend(Promise& p) noexcept
{
    int prev = p.state.exchange(2, std::memory_order_acq_rel);
#ifdef OVSTORAGE_DETAIL_TASK_FINAL_SUSPEND_TEST_HOOK
    OVSTORAGE_DETAIL_TASK_FINAL_SUSPEND_TEST_HOOK(prev, p.state);
#endif
    if (prev == 1) {
        if (p.continuation && p.active_resume_context != nullptr &&
            p.continuation_activator != nullptr) {
            p.continuation_activator(
                p.continuation, *p.active_resume_context);
        }
        return p.continuation ? p.continuation : std::noop_coroutine();
    }
    if (prev == 3) {
        (void)request_deferred_destroy(p.resume_owner);
    }
    return std::noop_coroutine();
}

}  // namespace detail

template <class T>
class task {
public:
    struct promise_type;
    using handle_type = std::coroutine_handle<promise_type>;

    struct final_awaiter {
        bool await_ready() noexcept { return false; }
        std::coroutine_handle<> await_suspend(handle_type h) noexcept
        {
            // Shared abandon/route logic (see detail::route_final_suspend): on
            // state==3 it parks and requests deferred destroy rather than
            // self-destroying here (ASan-unsafe — see the state==3 note above).
            return detail::route_final_suspend(h.promise());
        }
        void await_resume() noexcept {}
    };

    struct promise_type {
        std::optional<Result<T>> value;
        std::coroutine_handle<> continuation;
        std::atomic<int> state{0};
        // Tracks whether detail::deliver is inside resume(), so destruction can
        // be handed back to that worker instead of racing or self-destroying.
        std::atomic<detail::resume_ownership> resume_owner{
            detail::resume_ownership::inactive};
        detail::resume_context* active_resume_context = nullptr;
        detail::resume_record resume_record;
        detail::continuation_activator continuation_activator = nullptr;

        task get_return_object() noexcept
        {
            return task(handle_type::from_promise(*this));
        }
        std::suspend_never initial_suspend() noexcept { return {}; }
        final_awaiter final_suspend() noexcept { return {}; }
        void return_value(Result<T> r) { value = std::move(r); }
        void unhandled_exception() noexcept { std::terminate(); }
    };

    task() = default;
    explicit task(handle_type h) : handle_(h) {}

    task(const task&) = delete;
    task& operator=(const task&) = delete;

    task(task&& other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}
    task& operator=(task&& other) noexcept
    {
        if (this != &other) {
            destroy_handle();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    ~task() { destroy_handle(); }

    bool await_ready() const noexcept
    {
        return !handle_ ||
            handle_.promise().state.load(std::memory_order_acquire) == 2;
    }

    template <class Promise>
    bool await_suspend(std::coroutine_handle<Promise> awaiter) noexcept
    {
        auto& p = handle_.promise();
        detail::resume_context* prior_context = nullptr;
        if constexpr (detail::resume_owned_promise<Promise>) {
            prior_context = detail::release_resume_before_suspend(
                awaiter.promise());
        }
        p.continuation = awaiter;
        if constexpr (detail::resume_owned_promise<Promise>) {
            p.continuation_activator =
                &detail::activate_continuation<Promise>;
        }
        int expected = 0;
        bool suspend = p.state.compare_exchange_strong(
            expected,
            1,
            std::memory_order_acq_rel,
            std::memory_order_acquire);
        if constexpr (detail::resume_owned_promise<Promise>) {
            if (!suspend && prior_context != nullptr) {
                detail::activate_resume(awaiter, *prior_context);
            }
        }
        return suspend;
    }

    Result<T> await_resume()
    {
        return std::move(*handle_.promise().value);
    }

    handle_type handle() const noexcept { return handle_; }

private:
    void destroy_handle() noexcept
    {
        if (!handle_) return;
        auto& p = handle_.promise();
        if (p.state.exchange(3, std::memory_order_acq_rel) == 2) {
            // A synchronous completion, or an async resume that has already
            // unwound, can be destroyed here. If the callback worker is still
            // inside resume(), it observes the request and destroys afterward.
            if (!detail::request_deferred_destroy(p.resume_owner)) {
                handle_.destroy();
            }
        }
    }

    handle_type handle_ = nullptr;
};

// task<void> specialization — promise carries Result<void> and uses
// return_value(Result<void>) just like the generic case.
template <>
class task<void> {
public:
    struct promise_type;
    using handle_type = std::coroutine_handle<promise_type>;

    struct final_awaiter {
        bool await_ready() noexcept { return false; }
        std::coroutine_handle<> await_suspend(handle_type h) noexcept
        {
            // Shared abandon/route logic (see detail::route_final_suspend): on
            // state==3 it parks and requests deferred destroy rather than
            // self-destroying here (ASan-unsafe — see the state==3 note above).
            return detail::route_final_suspend(h.promise());
        }
        void await_resume() noexcept {}
    };

    struct promise_type {
        std::optional<Result<void>> value;
        std::coroutine_handle<> continuation;
        std::atomic<int> state{0};
        // Tracks whether detail::deliver is inside resume(), so destruction can
        // be handed back to that worker instead of racing or self-destroying.
        std::atomic<detail::resume_ownership> resume_owner{
            detail::resume_ownership::inactive};
        detail::resume_context* active_resume_context = nullptr;
        detail::resume_record resume_record;
        detail::continuation_activator continuation_activator = nullptr;

        task get_return_object() noexcept
        {
            return task(handle_type::from_promise(*this));
        }
        std::suspend_never initial_suspend() noexcept { return {}; }
        final_awaiter final_suspend() noexcept { return {}; }
        void return_value(Result<void> r) { value = std::move(r); }
        void unhandled_exception() noexcept { std::terminate(); }
    };

    task() = default;
    explicit task(handle_type h) : handle_(h) {}

    task(const task&) = delete;
    task& operator=(const task&) = delete;

    task(task&& other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}
    task& operator=(task&& other) noexcept
    {
        if (this != &other) {
            destroy_handle();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    ~task() { destroy_handle(); }

    bool await_ready() const noexcept
    {
        return !handle_ ||
            handle_.promise().state.load(std::memory_order_acquire) == 2;
    }
    template <class Promise>
    bool await_suspend(std::coroutine_handle<Promise> awaiter) noexcept
    {
        auto& p = handle_.promise();
        detail::resume_context* prior_context = nullptr;
        if constexpr (detail::resume_owned_promise<Promise>) {
            prior_context = detail::release_resume_before_suspend(
                awaiter.promise());
        }
        p.continuation = awaiter;
        if constexpr (detail::resume_owned_promise<Promise>) {
            p.continuation_activator =
                &detail::activate_continuation<Promise>;
        }
        int expected = 0;
        bool suspend = p.state.compare_exchange_strong(
            expected,
            1,
            std::memory_order_acq_rel,
            std::memory_order_acquire);
        if constexpr (detail::resume_owned_promise<Promise>) {
            if (!suspend && prior_context != nullptr) {
                detail::activate_resume(awaiter, *prior_context);
            }
        }
        return suspend;
    }
    Result<void> await_resume()
    {
        return std::move(*handle_.promise().value);
    }

    handle_type handle() const noexcept { return handle_; }

private:
    void destroy_handle() noexcept
    {
        if (!handle_) return;
        auto& p = handle_.promise();
        if (p.state.exchange(3, std::memory_order_acq_rel) == 2) {
            if (!detail::request_deferred_destroy(p.resume_owner)) {
                handle_.destroy();
            }
        }
    }

    handle_type handle_ = nullptr;
};

// ---------------------------------------------------------------------------
// sync_wait — drives a task<T> to completion on the calling thread.
// ---------------------------------------------------------------------------

namespace detail {

// Eagerly-started fire-and-forget coroutine used as a runner for
// sync_wait. Does not own/destroy the task it runs — its promise's
// final_suspend returns suspend_never so the runner's coroutine state
// destroys itself on completion.
struct fire_and_forget {
    struct promise_type {
        fire_and_forget get_return_object() noexcept { return {}; }
        std::suspend_never initial_suspend() noexcept { return {}; }
        std::suspend_never final_suspend() noexcept { return {}; }
        void return_void() noexcept {}
        void unhandled_exception() noexcept { std::terminate(); }
    };
};

// The rendezvous between `sync_wait` and the thread that completes the task.
//
// It is heap-allocated and shared rather than kept in `sync_wait`'s frame,
// because the completing thread is whichever thread the C callback fired on
// and it keeps touching these primitives after publishing the result. If the
// waiter owned them, it could observe the result and destroy them out from
// under that thread: `wait(lk, pred)` evaluates the predicate BEFORE
// blocking, so a result published in the window between entering `sync_wait`
// and reaching `wait` lets the waiter return without ever blocking. Shared
// ownership keeps the mutex and condition variable alive until BOTH sides are
// finished with them — including the completing side's unlock, which a
// notify-under-lock alone would not cover.
template <class T>
struct sync_wait_state {
    std::mutex m;
    std::condition_variable cv;
    std::optional<Result<T>> slot;

    // Notify while still holding the lock so a waiter that is already
    // blocked cannot return until this thread is done with `cv`.
    void publish(Result<T> outcome)
    {
        std::lock_guard<std::mutex> lk(m);
        slot.emplace(std::move(outcome));
        cv.notify_all();
    }

    Result<T> wait()
    {
        std::unique_lock<std::mutex> lk(m);
        cv.wait(lk, [this] { return slot.has_value(); });
        return std::move(*slot);
    }
};

// `state` is taken by value, so the coroutine frame owns a reference for as
// long as the runner exists. `fire_and_forget`'s `final_suspend` returns
// `suspend_never`, so the frame — and that reference — is released only after
// the body has fully returned from `publish`.
template <class T>
fire_and_forget run_into_slot(
    task<T> work, std::shared_ptr<sync_wait_state<T>> state)
{
    Result<T> outcome = co_await std::move(work);
    state->publish(std::move(outcome));
}

inline fire_and_forget run_into_slot_void(
    task<void> work, std::shared_ptr<sync_wait_state<void>> state)
{
    Result<void> outcome = co_await std::move(work);
    state->publish(std::move(outcome));
}

} // namespace detail

/// Drive `t` to completion on the calling thread and return its result.
///
/// Blocks. Must NOT be called from a runtime worker thread — the same
/// constraint `ovstorage_build_stack_sync` documents, for the same reason: the
/// process-global runtime has a fixed-size pool whose workers run a task to
/// completion, so a worker that blocks here waiting on work that needs a
/// worker takes a thread out of the pool for the duration. Enough nested
/// calls and the pool has none left and nothing completes.
///
/// The thread that reaches this from `main`, or any thread the application
/// owns, is fine. A thread inside a callback the library invoked is not; use
/// `co_await` there, which suspends instead of blocking.
template <class T>
Result<T> sync_wait(task<T> t)
{
    auto state = std::make_shared<detail::sync_wait_state<T>>();
    detail::run_into_slot<T>(std::move(t), state);
    return state->wait();
}

/// `void` overload of `sync_wait`. The same worker-thread constraint
/// applies.
inline Result<void> sync_wait(task<void> t)
{
    auto state = std::make_shared<detail::sync_wait_state<void>>();
    detail::run_into_slot_void(std::move(t), state);
    return state->wait();
}

// ---------------------------------------------------------------------------
// Per-callback-shape awaiter base classes.
//
// Each base provides the synchronization plumbing shared across all
// async ops that use that callback shape: outcome storage, the
// continuation handle, an atomic state that coordinates the C callback
// (firing on a worker thread) against the consumer's `commit_suspend`
// tail (running on the caller's thread).
//
// The shared state lives in a heap-allocated `awaiter_state<Out>` and
// is referenced both by the awaiter sub-object on the coroutine frame
// and by the C callback's `user_data` (a leaked `shared_ptr` ref count
// that the static thunk reclaims). The leaked ref means the state
// outlives the awaiter sub-object even when the consumer drops the
// task while a callback is in flight: the C-side keeps using its
// reclaimed state to populate the outcome, then resumes the body's
// continuation. The body's promise carries the abandon-handling state
// machine (see the task<T> comment block above) so the resume is safe
// regardless of whether the consumer is still around.
//
// State machine (canonical cppcoro / asio atomic-exchange):
//
//   initial                       = 0
//   on_complete fires             -> exchange(1, ...).
//                                    prev=2 -> consumer suspended;
//                                              resume continuation.
//                                    prev=0 -> consumer hasn't suspended
//                                              yet; commit_suspend will
//                                              observe state=1 and
//                                              resume inline.
//   commit_suspend                -> exchange(2, ...).
//                                    prev=1 -> on_complete already fired;
//                                              return false (resume inline).
//                                    prev=0 -> first; return true (suspend).
// ---------------------------------------------------------------------------

namespace detail {

template <class Out>
struct awaiter_state {
    // What the caller receives when a boundary caught an allocation failure
    // and had nothing it could safely build. The thunks report that case by
    // LEAVING this value in place, so it has to name the failure on its own:
    // `Error{}` defaults to `OVSTORAGE_STATUS_OK` with an empty message, which
    // is a failed `Result` whose status claims success.
    //
    // `Internal` rather than `ResourceExhausted`: this ABI documents the
    // latter as a backend quota or capacity limit and reports it as
    // blind-retryable (`ovstorage_is_status_retryable`), and a host-side
    // allocation failure is neither. It is also what `fail_from_observer`
    // already reports for the other host-side failure in this header.
    //
    // The message is short enough to live in the string's inline buffer, so
    // seeding costs no allocation — asserted by the cc-test driver, because
    // this is the seed a boundary falls back to precisely when allocation is
    // what failed.
    Result<Out> outcome = Result<Out>::failure(
        Error(OVSTORAGE_STATUS_INTERNAL, "out of memory"));
    std::coroutine_handle<typename task<Out>::promise_type> continuation;
    std::atomic<int> state{0};
};

template <class Out, class State = awaiter_state<Out>>
struct awaiter_base {
    std::shared_ptr<State> s = std::make_shared<State>();

    // The coroutine that co_awaits an `awaiter_base<Out>` is always a
    // `task<Out>` body (each op is co_awaited via `co_return co_await` inside a
    // task<Out> method), so its promise is `task<Out>::promise_type`. Ops take
    // this TYPED handle in `await_suspend` (not the erased `coroutine_handle<>`)
    // so the invariant is enforced by the compiler: a mismatched awaiter/task
    // pairing fails to convert the enclosing-promise handle and won't compile,
    // rather than silently accessing the wrong promise layout.
    using body_handle = std::coroutine_handle<typename task<Out>::promise_type>;

    bool await_ready() const noexcept { return false; }
    Result<Out> await_resume() { return std::move(s->outcome); }

    awaiter_base() = default;
    awaiter_base(const awaiter_base&) = delete;
    awaiter_base& operator=(const awaiter_base&) = delete;
    awaiter_base(awaiter_base&&) noexcept = default;
    awaiter_base& operator=(awaiter_base&&) noexcept = default;

    // Hand off an owning ref of the state to the C callback as a void*
    // user_data. The static thunk reclaims via `reclaim_state`.
    void* release_user_data()
    {
        return new std::shared_ptr<State>(s);
    }

    static std::shared_ptr<State> reclaim_state(void* user_data) noexcept
    {
        auto* leaked = static_cast<std::shared_ptr<State>*>(user_data);
        std::shared_ptr<State> ref(std::move(*leaked));
        delete leaked;
        return ref;
    }

    // Borrow the state ref for an intermediate multi-fire callback.
    // Lifetime is tied to the leaked user_data, which the final fire
    // reclaims.
    static State* borrow_state(void* user_data) noexcept
    {
        auto* leaked = static_cast<std::shared_ptr<State>*>(user_data);
        return leaked->get();
    }

    // Drive the state machine after the static thunk has populated
    // `state->outcome`. Resumes the body's continuation if the body
    // suspended at this awaiter; otherwise the body's commit_suspend
    // will observe state=1 and resume inline.
    static void deliver(const std::shared_ptr<State>& ref) noexcept
    {
        int prev = ref->state.exchange(1, std::memory_order_acq_rel);
        if (prev == 2) {
            auto body = ref->continuation;
            resume_context context;
            activate_resume(body, context);
            body.resume();
            // Release only after the full symmetric-transfer chain has
            // unwound. Any destructor that raced a participating frame handed
            // its destruction request to this worker.
#ifdef OVSTORAGE_DETAIL_BEFORE_RESUME_CONTEXT_RELEASE_TEST_HOOK
            OVSTORAGE_DETAIL_BEFORE_RESUME_CONTEXT_RELEASE_TEST_HOOK();
#endif
            context.release();
        }
    }

    // The whole of a single-fire C callback: reclaim the leaked state ref,
    // let `populate` fill in the outcome, and drive the state machine.
    //
    // `noexcept` because the caller is a C frame — the runtime's dispatch pump
    // — and unwinding an exception through one is undefined and would skip the
    // pump's own cleanup. `populate` is where the throwing statement lives:
    // `Error(const ovstorage_error_t&)` copies the C message into a
    // `std::string`. Every payload type the success branches build is a
    // pointer/POD adopter, so only the error branch can throw.
    //
    // On a throw, `outcome` keeps the failed `Result` `awaiter_state`
    // initialises it to, and `deliver` still runs. Skipping `deliver` is not
    // an option: `reclaim_state` has already dropped the only reference the C
    // side held, so an un-delivered outcome strands the awaiting coroutine
    // permanently. Nothing on this path allocates, so the handler cannot throw
    // in turn.
    template <class Populate>
    static void complete(void* user_data, Populate&& populate) noexcept
    {
        auto state = reclaim_state(user_data);
        try {
            populate(*state);
        } catch (...) {
            // Reported through the pre-initialised failed `outcome` below.
        }
        deliver(state);
    }

    // Record a C error on a MULTI-fire callback's borrowed state. Those
    // thunks cannot use `complete`: an intermediate fire borrows the state and
    // returns without delivering, so reclaiming there would be wrong. This is
    // their shared equivalent, and the only part of them that can throw.
    //
    // `error_seen` is set BEFORE the copy. The terminal fire reads that flag
    // to choose between the accumulated payload and the failure, so a failed
    // copy must not be able to leave the operation resolving as a SUCCESS
    // carrying a truncated result.
    static void record_c_error(State& st, const ovstorage_error_t& error) noexcept
    {
        st.error_seen = true;
        try {
            st.outcome = Result<Out>::failure(Error(error));
        } catch (...) {
            // Reported through the seeded failed `outcome`.
        }
    }

    // Subclass calls this from await_suspend AFTER invoking the C API (so the
    // state fields are fully initialized when on_complete might dereference
    // them) and BEFORE returning, passing the typed body handle. `s->continuation`
    // must already be set to the body handle (before the C API call, so a
    // callback that fires immediately finds it).
    bool commit_suspend(body_handle body)
    {
        auto* prior_context = release_resume_before_suspend(body.promise());
        bool suspend = s->state.exchange(2, std::memory_order_acq_rel) != 1;
        if (!suspend && prior_context != nullptr) {
            activate_resume(body, *prior_context);
        }
        return suspend;
    }
};

// Status callback shape: status + error.
struct status_awaiter : awaiter_base<void> {
    static void on_complete(
        ovstorage_status_t /* status */,
        const ovstorage_error_t* error,
        void* user_data) noexcept
    {
        complete(user_data, [&](auto& state) {
            if (error != nullptr) {
                state.outcome = Result<void>::failure(Error(*error));
            } else {
                state.outcome = Result<void>::success();
            }
        });
    }
};

// Info callback shape: status + Info* + error.
struct info_awaiter : awaiter_base<Info> {
    static void on_complete(
        ovstorage_status_t /* status */,
        ovstorage_info_t* info,
        const ovstorage_error_t* error,
        void* user_data) noexcept
    {
        complete(user_data, [&](auto& state) {
            if (error != nullptr) {
                state.outcome = Result<Info>::failure(Error(*error));
            } else {
                state.outcome = Result<Info>::success(Info(info));
            }
        });
    }
};

struct write_redirect_awaiter : awaiter_base<WriteRedirectBatch> {
    static void on_complete(
        ovstorage_status_t /* status */,
        ovstorage_write_redirect_batch_t* redirects,
        const ovstorage_error_t* error,
        void* user_data) noexcept
    {
        complete(user_data, [&](auto& state) {
            if (error != nullptr) {
                ovstorage_destroy_write_redirect_batch(redirects);
                state.outcome =
                    Result<WriteRedirectBatch>::failure(Error(*error));
            } else {
                state.outcome = Result<WriteRedirectBatch>::success(
                    WriteRedirectBatch(redirects));
            }
        });
    }
};

struct write_step_awaiter : awaiter_base<WriteStep> {
    static void on_complete(
        ovstorage_status_t /* status */,
        ovstorage_info_t* info,
        ovstorage_write_redirect_batch_t* redirects,
        const ovstorage_error_t* error,
        void* user_data) noexcept
    {
        complete(user_data, [&](auto& state) {
            if (error != nullptr) {
                ovstorage_destroy_info(info);
                ovstorage_destroy_write_redirect_batch(redirects);
                state.outcome = Result<WriteStep>::failure(Error(*error));
            } else if ((info == nullptr) == (redirects == nullptr)) {
                ovstorage_destroy_info(info);
                ovstorage_destroy_write_redirect_batch(redirects);
                state.outcome = Result<WriteStep>::failure(Error(
                    OVSTORAGE_STATUS_INTERNAL,
                    "continue_write returned an invalid result shape"));
            } else if (info != nullptr) {
                state.outcome = Result<WriteStep>::success(
                    WriteStep::done(Info(info)));
            } else {
                state.outcome = Result<WriteStep>::success(
                    WriteStep::redirects(WriteRedirectBatch(redirects)));
            }
        });
    }
};

struct read_bytes_awaiter : awaiter_base<std::pair<Bytes, Info>> {
    static void on_complete(
        ovstorage_status_t /* status */,
        ovstorage_bytes_t bytes,
        ovstorage_info_t* info,
        const ovstorage_error_t* error,
        void* user_data) noexcept
    {
        complete(user_data, [&](auto& state) {
            if (error != nullptr) {
                // Free the bytes payload (if any was sent on the error path)
                // before the statement that can throw.
                ovstorage_bytes_t copy = bytes;
                ovstorage_destroy_bytes(&copy);
                state.outcome =
                    Result<std::pair<Bytes, Info>>::failure(Error(*error));
            } else {
                state.outcome = Result<std::pair<Bytes, Info>>::success(
                    std::pair<Bytes, Info>(Bytes(bytes), Info(info)));
            }
        });
    }
};

// Read-into callback shape: status + bytes written + Info* + error. The bytes
// themselves are already in the caller's buffer.
struct read_into_awaiter : awaiter_base<std::pair<std::size_t, Info>> {
    static void on_complete(
        ovstorage_status_t /* status */,
        std::size_t bytes_written,
        ovstorage_info_t* info,
        const ovstorage_error_t* error,
        void* user_data) noexcept
    {
        complete(user_data, [&](auto& state) {
            if (error != nullptr) {
                ovstorage_destroy_info(info);
                state.outcome =
                    Result<std::pair<std::size_t, Info>>::failure(Error(*error));
            } else {
                state.outcome = Result<std::pair<std::size_t, Info>>::success(
                    std::pair<std::size_t, Info>(bytes_written, Info(info)));
            }
        });
    }
};

struct local_delegate_awaiter : awaiter_base<LocalDelegate> {
    static void on_complete(
        ovstorage_status_t /* status */,
        ovstorage_local_delegate_t* delegate,
        const ovstorage_error_t* error,
        void* user_data) noexcept
    {
        complete(user_data, [&](auto& state) {
            if (error != nullptr) {
                state.outcome = Result<LocalDelegate>::failure(Error(*error));
            } else {
                state.outcome =
                    Result<LocalDelegate>::success(LocalDelegate(delegate));
            }
        });
    }
};

struct list_collect_state : awaiter_state<List> {
    List collected;
    /// Entries to keep; zero keeps every entry the stream yields.
    std::size_t max_entries = 0;
    bool error_seen = false;
    bool truncated = false;
    /// Non-null only when the wrapper owns the token and may cancel it.
    const ovstorage_cancel_token_t* cancel = nullptr;
};

/// Collects a streamed listing (`ovstorage_list` / `ovstorage_list_versions`)
/// into a `List`. Reaching `max_entries` marks the result truncated and
/// cancels the stream when the wrapper owns its token. A caller-owned token is
/// never cancelled, so that case drains without retaining further entries.
struct list_collect_awaiter : awaiter_base<List, list_collect_state> {
    static void on_entry(
        const ovstorage_info_t* entry,
        const ovstorage_error_t* error,
        bool done,
        void* user_data) noexcept
    {
        auto* st = borrow_state(user_data);
        if (!done) {
            if (entry == nullptr || st->error_seen || st->truncated) {
                return;
            }
            if (st->max_entries != 0 && st->collected.size() >= st->max_entries) {
                st->truncated = true;
                st->collected.mark_truncated();
                if (st->cancel != nullptr) {
                    ovstorage_request_cancellation(st->cancel);
                }
                return;
            }
            ovstorage_info_t* owned = ovstorage_clone_info(entry);
            if (owned == nullptr) {
                fail_collection(st);
                return;
            }
            try {
                st->collected.push(Info(owned));
            } catch (...) {
                // `Info` adopted `owned`, so the failed push released it.
                fail_collection(st);
            }
            return;
        }
        if (error != nullptr && !st->error_seen &&
            !(st->truncated && st->cancel != nullptr &&
              error->code == OVSTORAGE_STATUS_CANCELLED)) {
            record_c_error(*st, *error);
        }
        auto state = reclaim_state(user_data);
        if (!state->error_seen) {
            state->outcome = Result<List>::success(std::move(state->collected));
        }
        deliver(state);
    }

    /// The buffer this collection is assembling is now incomplete: keep the
    /// seeded out-of-memory outcome and stop keeping entries. A stream using a
    /// wrapper-owned token is also wound down.
    static void fail_collection(list_collect_state* st) noexcept
    {
        st->error_seen = true;
        if (st->cancel != nullptr) {
            ovstorage_request_cancellation(st->cancel);
        }
    }
};

struct list_stream_state : awaiter_state<void> {
    bool error_seen = false;
    std::function<void(const InfoView&)> observer;
    bool observer_failed = false;
    /// Non-null only when the wrapper owns the token and may cancel it.
    const ovstorage_cancel_token_t* cancel = nullptr;
};

/// Delivers every streamed entry to an observer as it arrives; nothing is
/// retained by the wrapper. The observer runs on the C callback thread and
/// sees a borrowed view valid only for the call (`InfoView::clone` retains).
struct list_stream_awaiter : awaiter_base<void, list_stream_state> {
    static void on_entry(
        const ovstorage_info_t* entry,
        const ovstorage_error_t* error,
        bool done,
        void* user_data) noexcept
    {
        auto* st = borrow_state(user_data);
        if (entry != nullptr && !done) {
            try {
                InfoView view(entry);
                if (st->observer && !st->observer_failed) {
                    st->observer(view);
                }
            } catch (const std::exception& thrown) {
                fail_from_observer(st, thrown.what());
            } catch (...) {
                fail_from_observer(st, "unknown exception");
            }
        }
        if (error != nullptr && !st->observer_failed) {
            record_c_error(*st, *error);
        }
        if (!done) {
            return;
        }
        auto state = reclaim_state(user_data);
        if (!state->error_seen) {
            state->outcome = Result<void>::success();
        }
        deliver(state);
    }

    static void fail_from_observer(
        list_stream_state* st, const char* what) noexcept
    {
        st->observer_failed = true;
        st->error_seen = true;
        try {
            st->outcome = Result<void>::failure(Error(
                    OVSTORAGE_STATUS_INTERNAL,
                    std::string("the list entry observer threw: ") + what));
        } catch (...) {
            st->outcome = Result<void>::failure(
                Error(OVSTORAGE_STATUS_INTERNAL, std::string{}));
        }
        if (st->cancel != nullptr) {
            ovstorage_request_cancellation(st->cancel);
        }
    }
};

struct check_access_awaiter : awaiter_base<AccessDecision> {
    static void on_complete(
        ovstorage_status_t /* status */,
        ovstorage_access_decision_t decision,
        const ovstorage_error_t* error,
        void* user_data) noexcept
    {
        complete(user_data, [&](auto& state) {
            if (error != nullptr) {
                // Released before the statement that can throw.
                ovstorage_access_decision_t copy = decision;
                ovstorage_clear_access_decision(&copy);
                state.outcome = Result<AccessDecision>::failure(Error(*error));
            } else {
                state.outcome =
                    Result<AccessDecision>::success(AccessDecision(decision));
            }
        });
    }
};

// Pre-flight failure used by LayerHandle methods when their handle is
// nullptr (e.g. a moved-from LayerHandle). The C ABI would fire
// on_complete inline with InvalidArgument for a null handle, but the
// C++ wrapper short-circuits with this Result before entering the C ABI
// so coroutine callers get the normal failed-Result shape. Lives in
// `detail` because it's implementation glue, not a public construction
// path.
template <class T>
inline Result<T> null_handle_result()
{
    return Result<T>::failure(Error(
        OVSTORAGE_STATUS_INVALID_ARGUMENT,
        "layer handle is null (moved-from or never built)"));
}

// `ovstorage_read_options_t` gates both endpoints behind a single `has_range`
// flag, so an end with no start has no faithful C spelling: marshalling it
// would send `has_range = false`, and the caller who asked for a bounded
// window would be handed the whole object. The read verbs reject it up front
// instead.
inline bool read_range_is_expressible(const ReadOptions& options) noexcept
{
    return options.range_start.has_value()
        || !options.range_end_inclusive.has_value();
}

inline Error unexpressible_read_range_error()
{
    return Error(
        OVSTORAGE_STATUS_INVALID_ARGUMENT, "a range end requires a range start");
}

// The sibling malformed shape. `ovstorage_read_options_t` *can* carry an
// inverted window, so unlike the case above this is not a marshalling
// limit — it is a diagnostics one. `ovc_dispatch_read_start` answers every
// malformed read with one catch-all `"read arguments are invalid"`, the same
// string a NULL or non-UTF-8 address gets, so a caller with an off-by-one in
// a computed window is told nothing about the window. Refusing it here names
// the endpoint. The file backend's own `"byte range end precedes start"` is
// unreachable for the same reason it was before this guard: dispatch rejects
// the request before any backend sees it.
inline bool read_range_is_ordered(const ReadOptions& options) noexcept
{
    return !options.range_start.has_value()
        || !options.range_end_inclusive.has_value()
        || *options.range_end_inclusive >= *options.range_start;
}

inline Error inverted_read_range_error()
{
    return Error(
        OVSTORAGE_STATUS_INVALID_ARGUMENT, "a range end precedes its start");
}

// Marshal to the C struct. Every read verb keeps the result in its awaiter
// rather than in a local, because the C entry point takes its address and the
// awaiter is the storage whose lifetime the wrapper controls.
inline ovstorage_read_options_t to_raw_read_options(
    const ReadOptions& options) noexcept
{
    ovstorage_read_options_t raw{};
    raw.has_range = options.range_start.has_value();
    raw.range_start = options.range_start.value_or(0);
    raw.has_range_end = options.range_end_inclusive.has_value();
    raw.range_end_inclusive = options.range_end_inclusive.value_or(0);
    raw.if_match_etag = options.if_match_etag ? options.if_match_etag->c_str() : nullptr;
    raw.has_max_bytes = options.max_bytes.has_value();
    raw.max_bytes = options.max_bytes.value_or(0);
    return raw;
}

// Streaming read: the C callback fires repeatedly. Accumulate chunks
// into a flat buffer and resume the coroutine when done==true. This
// loses chunk-level streaming; a chunk-by-chunk async-iterator surface
// is a follow-up.
struct read_stream_state : awaiter_state<std::vector<std::byte>> {
    std::vector<std::byte> accumulated;
    bool error_seen = false;
};

struct read_stream_awaiter
    : awaiter_base<std::vector<std::byte>, read_stream_state> {
    /// `noexcept` for the same reason as the single-fire thunks: the stream
    /// pump that invokes this is a C frame. Unlike them it cannot delegate to
    /// `awaiter_base::complete`, because an intermediate fire borrows the
    /// state rather than reclaiming it and returns without delivering.
    static void on_chunk(
        ovstorage_bytes_t chunk,
        const ovstorage_error_t* error,
        bool done,
        void* user_data) noexcept
    {
        auto* st = borrow_state(user_data);
        if (error != nullptr) {
            record_c_error(*st, *error);
        } else if (!done && chunk.data != nullptr) {
            // The chunk buffer is handed to this callback to release, and
            // `insert` allocates — so the release is tied to scope exit
            // rather than sequenced after the accumulate, which a throw
            // would skip. It cannot be sequenced BEFORE the accumulate
            // either: `ovstorage_destroy_bytes` uses `free_ctx` to release
            // the allocation `data` borrows from, so destroying first
            // would leave `insert` reading freed memory.
            Bytes owned(chunk);
            const auto payload = owned.span();
            try {
                st->accumulated.insert(
                    st->accumulated.end(), payload.begin(), payload.end());
            } catch (...) {
                // The buffer this read is assembling is now incomplete. Fail
                // it at the terminal rather than deliver a short success.
                st->error_seen = true;
            }
            return;
        } else if (!done) {
            return;
        }
        auto state = reclaim_state(user_data);
        if (!state->error_seen) {
            state->outcome = Result<std::vector<std::byte>>::success(
                std::move(state->accumulated));
        }
        deliver(state);
    }
};

// ---- Connection / auth / discovery awaiters --------------------------------

struct connection_awaiter : awaiter_base<Connection> {
    static void on_complete(
        ovstorage_status_t /* status */,
        ovstorage_connection_t* connection,
        const ovstorage_error_t* error,
        void* user_data) noexcept
    {
        complete(user_data, [&](auto& state) {
            if (error != nullptr) {
                state.outcome = Result<Connection>::failure(Error(*error));
            } else {
                state.outcome =
                    Result<Connection>::success(Connection(connection));
            }
        });
    }
};

struct connection_list_awaiter : awaiter_base<ConnectionList> {
    static void on_complete(
        ovstorage_status_t /* status */,
        ovstorage_connection_list_t* list,
        const ovstorage_error_t* error,
        void* user_data) noexcept
    {
        complete(user_data, [&](auto& state) {
            if (error != nullptr) {
                state.outcome = Result<ConnectionList>::failure(Error(*error));
            } else {
                state.outcome =
                    Result<ConnectionList>::success(ConnectionList(list));
            }
        });
    }
};

struct root_info_list_awaiter : awaiter_base<RootInfoList> {
    static void on_complete(
        ovstorage_status_t /* status */,
        ovstorage_root_info_list_t* list,
        const ovstorage_error_t* error,
        void* user_data) noexcept
    {
        complete(user_data, [&](auto& state) {
            if (error != nullptr) {
                state.outcome = Result<RootInfoList>::failure(Error(*error));
            } else {
                state.outcome =
                    Result<RootInfoList>::success(RootInfoList(list));
            }
        });
    }
};

struct root_info_awaiter : awaiter_base<RootInfo> {
    static void on_complete(
        ovstorage_status_t /* status */,
        ovstorage_root_info_t* root,
        const ovstorage_error_t* error,
        void* user_data) noexcept
    {
        complete(user_data, [&](auto& state) {
            if (error != nullptr) {
                state.outcome = Result<RootInfo>::failure(Error(*error));
            } else {
                state.outcome = Result<RootInfo>::success(RootInfo(root));
            }
        });
    }
};

/// Drain-to-vector for the multi-fire AuthEvent stream. Suitable for
/// auth flows that terminate (succeed/fail/cancel); not appropriate
/// for unbounded continuous streams.
///
/// `observer`, when set, is handed each event AS IT ARRIVES, before the
/// flow terminates. Interactive authentication does not work otherwise: a
/// device-code flow emits its verification URL and user code and then polls
/// until the user acts, so a host that only sees the events after the task
/// resolves shows the user what to do after it was needed.
struct auth_event_drain_state : awaiter_state<std::vector<AuthEvent>> {
    std::vector<AuthEvent> events;
    bool error_seen = false;
    std::function<void(const AuthEvent&)> observer;
    /// Set once the observer has thrown; it is not called again.
    bool observer_failed = false;
};

struct auth_event_drain_awaiter
    : awaiter_base<std::vector<AuthEvent>, auth_event_drain_state> {
    /// `noexcept` because this is a C callback: the stream pump that invokes
    /// it is a C frame, and unwinding an exception through one is undefined
    /// and would skip the pump's own stream and user-data cleanup. The body
    /// catches what it can and the qualifier makes anything it misses a
    /// diagnosable abort here rather than undefined behaviour there.
    static void on_event(
        ovstorage_auth_event_t* event,
        const ovstorage_error_t* error,
        bool done,
        void* user_data) noexcept
    {
        auto* st = borrow_state(user_data);
        if (event != nullptr) {
            // Both statements below can throw — `events` allocates, and the
            // observer is user code this wrapper cannot constrain. Turn
            // either into a failed Result rather than letting it escape.
            try {
                st->events.push_back(AuthEvent(event));
                if (st->observer && !st->observer_failed) {
                    // Runs on the thread the C callback fired on, while the
                    // flow is still in progress. The event stays owned by
                    // `events`.
                    st->observer(st->events.back());
                }
            } catch (const std::exception& thrown) {
                fail_from_observer(st, thrown.what());
            } catch (...) {
                fail_from_observer(st, "unknown exception");
            }
        }
        if (error != nullptr && !st->observer_failed) {
            record_c_error(*st, *error);
        }
        if (!done) {
            return;
        }
        auto state = reclaim_state(user_data);
        if (!state->error_seen) {
            state->outcome = Result<std::vector<AuthEvent>>::success(
                std::move(state->events));
        }
        deliver(state);
    }

    /// Record a host-side failure and stop calling the observer. The flow is
    /// left to run to its own terminal — there is no way to cancel it from
    /// inside the callback — but its result is now this failure.
    static void fail_from_observer(
        auth_event_drain_state* st, const char* what) noexcept
    {
        st->observer_failed = true;
        st->error_seen = true;
        try {
            st->outcome = Result<std::vector<AuthEvent>>::failure(Error(
                OVSTORAGE_STATUS_INTERNAL,
                std::string("the auth event observer threw: ") + what));
        } catch (...) {
            // Even building the message failed. Report without one rather
            // than let this escape into the C frame.
            st->outcome = Result<std::vector<AuthEvent>>::failure(
                Error(OVSTORAGE_STATUS_INTERNAL, std::string{}));
        }
    }
};

struct watch_event_state : awaiter_state<void> {
    bool error_seen = false;
    std::function<void(const BackendChangeEvent&)> observer;
    bool observer_failed = false;
    /// Non-null only when the wrapper owns the token and may cancel it.
    const ovstorage_cancel_token_t* cancel = nullptr;
};

struct watch_event_awaiter
    : awaiter_base<void, watch_event_state> {
    static void on_event(
        const ovstorage_backend_change_event_t* event,
        const ovstorage_error_t* error,
        bool done,
        void* user_data) noexcept
    {
        auto* st = borrow_state(user_data);
        if (event != nullptr) {
            try {
                BackendChangeEvent value(*event);
                if (st->observer && !st->observer_failed) {
                    st->observer(value);
                }
            } catch (const std::exception& thrown) {
                fail_from_observer(st, thrown.what());
            } catch (...) {
                fail_from_observer(st, "unknown exception");
            }
        }
        if (error != nullptr && !st->observer_failed) {
            record_c_error(*st, *error);
        }
        if (!done) {
            return;
        }
        auto state = reclaim_state(user_data);
        if (!state->error_seen) {
            state->outcome = Result<void>::success();
        }
        deliver(state);
    }

    static void fail_from_observer(
        watch_event_state* st, const char* what) noexcept
    {
        st->observer_failed = true;
        st->error_seen = true;
        try {
            st->outcome = Result<void>::failure(Error(
                    OVSTORAGE_STATUS_INTERNAL,
                    std::string("the watch event observer threw: ") + what));
        } catch (...) {
            st->outcome = Result<void>::failure(
                Error(OVSTORAGE_STATUS_INTERNAL, std::string{}));
        }
        if (st->cancel != nullptr) {
            ovstorage_request_cancellation(st->cancel);
        }
    }
};

// Private, unstable bridge to the matching C sources. These helpers belong
// to the connection-watch implementation, not the public C API.
extern "C" {
void* ovc_connection_watch_cancel_create(const ovstorage_cancel_token_t* parent);
const ovstorage_cancel_token_t* ovc_connection_watch_cancel_token(const void* owner);
void ovc_connection_watch_cancel_destroy(void* owner);
}

struct connection_watch_state : awaiter_state<void> {
    bool error_seen = false;
    std::function<void(ConnectionChange&)> observer;
    bool observer_failed = false;
    std::unique_ptr<void, decltype(&ovc_connection_watch_cancel_destroy)>
        cancel_scope{nullptr, &ovc_connection_watch_cancel_destroy};
    const ovstorage_cancel_token_t* cancel = nullptr;
};

struct connection_watch_awaiter
    : awaiter_base<void, connection_watch_state> {
    static void on_change(
        const ovstorage_connection_change_event_t* event,
        const ovstorage_error_t* error,
        bool done,
        void* user_data) noexcept
    {
        auto* st = borrow_state(user_data);
        if (event != nullptr) {
            try {
                ConnectionChange value(*event);
                if (st->observer && !st->observer_failed) {
                    st->observer(value);
                }
            } catch (const std::exception& thrown) {
                fail_from_observer(st, thrown.what());
            } catch (...) {
                fail_from_observer(st, "unknown exception");
            }
        }
        if (error != nullptr && !st->observer_failed) {
            record_c_error(*st, *error);
        }
        if (!done) {
            return;
        }
        auto state = reclaim_state(user_data);
        if (!state->error_seen) {
            state->outcome = Result<void>::success();
        }
        deliver(state);
    }

    static void fail_from_observer(
        connection_watch_state* st, const char* what) noexcept
    {
        if (st->observer_failed) {
            return;
        }
        st->observer_failed = true;
        st->error_seen = true;
        try {
            st->outcome = Result<void>::failure(Error(
                OVSTORAGE_STATUS_INTERNAL,
                std::string("the connection watch observer threw: ") + what));
        } catch (...) {
            st->outcome = Result<void>::failure(
                Error(OVSTORAGE_STATUS_INTERNAL, std::string{}));
        }
        if (st->cancel != nullptr) {
            ovstorage_request_cancellation(st->cancel);
        }
    }
};

// Every C-callback thunk in this header, one line each. The runtime invokes
// them from C frames, and unwinding an exception through one is undefined, so
// dropping a `noexcept` must be a compile failure rather than a silent
// weakening that looks identical in review. `stack_build_awaiter` is asserted
// beside its own definition, below `LayerHandle`.
static_assert(noexcept(status_awaiter::on_complete(
                  OVSTORAGE_STATUS_OK, nullptr, nullptr)),
              "status_awaiter::on_complete must be noexcept");
static_assert(noexcept(info_awaiter::on_complete(
                  OVSTORAGE_STATUS_OK, nullptr, nullptr, nullptr)),
              "info_awaiter::on_complete must be noexcept");
static_assert(noexcept(write_redirect_awaiter::on_complete(
                  OVSTORAGE_STATUS_OK, nullptr, nullptr, nullptr)),
              "write_redirect_awaiter::on_complete must be noexcept");
static_assert(noexcept(write_step_awaiter::on_complete(
                  OVSTORAGE_STATUS_OK, nullptr, nullptr, nullptr, nullptr)),
              "write_step_awaiter::on_complete must be noexcept");
static_assert(noexcept(read_bytes_awaiter::on_complete(
                  OVSTORAGE_STATUS_OK, ovstorage_bytes_t{}, nullptr, nullptr,
                  nullptr)),
              "read_bytes_awaiter::on_complete must be noexcept");
static_assert(noexcept(read_into_awaiter::on_complete(
                  OVSTORAGE_STATUS_OK, 0, nullptr, nullptr, nullptr)),
              "read_into_awaiter::on_complete must be noexcept");
static_assert(noexcept(local_delegate_awaiter::on_complete(
                  OVSTORAGE_STATUS_OK, nullptr, nullptr, nullptr)),
              "local_delegate_awaiter::on_complete must be noexcept");
static_assert(noexcept(list_collect_awaiter::on_entry(
                  nullptr, nullptr, true, nullptr)),
              "list_collect_awaiter::on_entry must be noexcept");
static_assert(noexcept(list_stream_awaiter::on_entry(
                  nullptr, nullptr, true, nullptr)),
              "list_stream_awaiter::on_entry must be noexcept");
static_assert(noexcept(check_access_awaiter::on_complete(
                  OVSTORAGE_STATUS_OK, ovstorage_access_decision_t{}, nullptr,
                  nullptr)),
              "check_access_awaiter::on_complete must be noexcept");
static_assert(noexcept(read_stream_awaiter::on_chunk(
                  ovstorage_bytes_t{}, nullptr, true, nullptr)),
              "read_stream_awaiter::on_chunk must be noexcept");
static_assert(noexcept(connection_awaiter::on_complete(
                  OVSTORAGE_STATUS_OK, nullptr, nullptr, nullptr)),
              "connection_awaiter::on_complete must be noexcept");
static_assert(noexcept(connection_list_awaiter::on_complete(
                  OVSTORAGE_STATUS_OK, nullptr, nullptr, nullptr)),
              "connection_list_awaiter::on_complete must be noexcept");
static_assert(noexcept(root_info_list_awaiter::on_complete(
                  OVSTORAGE_STATUS_OK, nullptr, nullptr, nullptr)),
              "root_info_list_awaiter::on_complete must be noexcept");
static_assert(noexcept(auth_event_drain_awaiter::on_event(
                  nullptr, nullptr, true, nullptr)),
              "auth_event_drain_awaiter::on_event must be noexcept");
static_assert(noexcept(watch_event_awaiter::on_event(
                  nullptr, nullptr, true, nullptr)),
              "watch_event_awaiter::on_event must be noexcept");
static_assert(noexcept(connection_watch_awaiter::on_change(
                  nullptr, nullptr, true, nullptr)),
              "connection_watch_awaiter::on_change must be noexcept");

} // namespace detail

// ---------------------------------------------------------------------------
// Registry — `kind` → factory map seeded with the built-in factories.
// ---------------------------------------------------------------------------

class Plugin; // fwd

class Registry {
public:
    Registry() : handle_(ovstorage_create_registry()) {}

    ~Registry() { reset(); }
    Registry(const Registry&) = delete;
    Registry& operator=(const Registry&) = delete;

    Registry(Registry&& other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}
    Registry& operator=(Registry&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    /// Register every kind the loaded plugin advertises. The plugin
    /// handle is borrowed (its factory Arcs are cloned), so the caller
    /// still owns and must keep the Plugin alive as long as the registry
    /// (and any Stack built from it) needs the plugin's kinds.
    Result<void> add_plugin(const Plugin& plugin);

    const ovstorage_registry_t* get() const noexcept { return handle_; }

private:
    void reset()
    {
        if (handle_ != nullptr) {
            ovstorage_destroy_registry(handle_);
            handle_ = nullptr;
        }
    }
    ovstorage_registry_t* handle_ = nullptr;
};

// ---------------------------------------------------------------------------
// Plugin — a loaded cdylib's factories.
// ---------------------------------------------------------------------------

class Plugin {
public:
    Plugin() = default;
    explicit Plugin(ovstorage_plugin_t* handle) : handle_(handle) {}

    ~Plugin() { reset(); }
    Plugin(const Plugin&) = delete;
    Plugin& operator=(const Plugin&) = delete;

    Plugin(Plugin&& other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}
    Plugin& operator=(Plugin&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    /// Load a plugin cdylib at `path`. Set `allow_test_plugins` only for
    /// tests. Caller must trust the path — `dlopen` runs platform loader
    /// hooks.
    static Result<Plugin> load(std::string path, bool allow_test_plugins = false)
    {
        if (auto bad = detail::invalid_c_input({{"path", path}})) {
            return detail::invalid_c_input_result<Plugin>(bad);
        }
        ovstorage_plugin_t* h = nullptr;
        ovstorage_error_t err{};
        auto status =
            ovstorage_load_plugin(path.c_str(), allow_test_plugins, &h, &err);
        if (status != OVSTORAGE_STATUS_OK) {
            return Result<Plugin>::failure(take_error(err));
        }
        return Result<Plugin>::success(Plugin(h));
    }

    /// Inspect the Layer kinds a plugin provides without composing them
    /// into a Stack. Each call permanently pins the cdylib for the rest
    /// of the process lifetime — inspect a given plugin once.
    static Result<KindDescriptorList> inspect(
        std::string path, bool allow_test_plugins = false)
    {
        if (auto bad = detail::invalid_c_input({{"path", path}})) {
            return detail::invalid_c_input_result<KindDescriptorList>(bad);
        }
        ovstorage_kind_descriptor_list_t* h = nullptr;
        ovstorage_error_t err{};
        auto status =
            ovstorage_inspect_plugin(path.c_str(), allow_test_plugins, &h, &err);
        if (status != OVSTORAGE_STATUS_OK) {
            return Result<KindDescriptorList>::failure(take_error(err));
        }
        return Result<KindDescriptorList>::success(KindDescriptorList(h));
    }

    const ovstorage_plugin_t* get() const noexcept { return handle_; }

private:
    void reset()
    {
        if (handle_ != nullptr) {
            ovstorage_destroy_plugin(handle_);
            handle_ = nullptr;
        }
    }
    ovstorage_plugin_t* handle_ = nullptr;
};

inline Result<void> Registry::add_plugin(const Plugin& plugin)
{
    ovstorage_error_t err{};
    auto status = ovstorage_add_plugin_to_registry(handle_, plugin.get(), &err);
    if (status != OVSTORAGE_STATUS_OK) {
        return Result<void>::failure(take_error(err));
    }
    return Result<void>::success();
}

// ---------------------------------------------------------------------------
// LayerHandle — the built, immutable Stack root (declared before Stack so
// Stack::build can return one).
// ---------------------------------------------------------------------------

class LayerHandle {
public:
    LayerHandle() = default;
    explicit LayerHandle(ovstorage_layer_handle_t* handle) : handle_(handle) {}

    ~LayerHandle() { reset(); }
    LayerHandle(const LayerHandle&) = delete;
    LayerHandle& operator=(const LayerHandle&) = delete;

    LayerHandle(LayerHandle&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr))
    {
    }
    LayerHandle& operator=(LayerHandle&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    ovstorage_layer_handle_t* get() const noexcept { return handle_; }

    // -----------------------------------------------------------------
    // Async object-I/O. Each returns task<T>, and the task is EAGER: the
    // operation is submitted by the call itself, not by the await. So
    //
    //     auto pending = layer.delete_object(address);
    //
    // has already asked for the delete; `co_await` (or `sync_wait`) only
    // collects the result, and dropping the task without awaiting does not
    // undo it. Do not construct one of these expecting it to be inert.
    // Object-I/O ops take a `const ovstorage_layer_handle_t*`.
    // -----------------------------------------------------------------

    // The positional stat and list overloads take the requested InfoFields.
    // Pass the C options struct to also request a versioned_address.

    task<Info> stat(
        std::string address,
        InfoFields fields = InfoFields::none,
        const CancelToken* cancel = nullptr) const
    {
        ovstorage_stat_options_t options{};
        options.fields = static_cast<ovstorage_info_fields_t>(fields);
        return stat(std::move(address), options, cancel);
    }

    task<Info> stat(
        std::string address,
        ovstorage_stat_options_t options,
        const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) co_return detail::null_handle_result<Info>();
        if (auto bad = detail::invalid_c_input({{"address", address}})) {
            co_return detail::invalid_c_input_result<Info>(bad);
        }
        struct op : detail::info_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string addr;
            ovstorage_stat_options_t opts;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_stat(handle, addr.c_str(), &opts, cancel,
                    &info_awaiter::on_complete, release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.addr = std::move(address);
        a.opts = options;
        a.cancel = CancelToken::as_ptr(cancel);
        co_return co_await a;
    }

    // Each read verb comes in two forms rather than one method with a
    // defaulted `options`. `cancel` is positional, so a parameter placed ahead
    // of it would change what `read_bytes(address, cancel)` means at every call
    // site that already spells it that way. The three-parameter form puts
    // `options` where `get_latest_version` and the Rust surface put it.
    //
    // A range is honoured by the backend, not by the wrapper: `read_local_file`
    // materializes, and a backend whose materialize refuses a window (the
    // `file://` one does) answers `InvalidArgument`.
    // `max_bytes` caps the ranged payload for `read_bytes` and the aggregating
    // `read_stream`: exceeding it returns ReadCapExceeded, which is not
    // retryable, while exactly at the cap succeeds. `read_local_file` and
    // `get_latest_version` forward it only.

    task<std::pair<Bytes, Info>> read_bytes(
        std::string address,
        const CancelToken* cancel = nullptr) const
    {
        return read_bytes(std::move(address), ReadOptions{}, cancel);
    }

    task<std::pair<Bytes, Info>> read_bytes(
        std::string address,
        ReadOptions options,
        const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) {
            co_return detail::null_handle_result<std::pair<Bytes, Info>>();
        }
        if (auto bad = detail::invalid_c_input({{"address", address}})) {
            co_return detail::invalid_c_input_result<std::pair<Bytes, Info>>(bad);
        }
        if (options.if_match_etag) {
            if (auto bad = detail::invalid_c_input({{"if_match_etag", *options.if_match_etag}})) {
                co_return detail::invalid_c_input_result<std::pair<Bytes, Info>>(bad);
            }
        }
        if (!detail::read_range_is_expressible(options)) {
            co_return Result<std::pair<Bytes, Info>>::failure(
                detail::unexpressible_read_range_error());
        }
        if (!detail::read_range_is_ordered(options)) {
            co_return Result<std::pair<Bytes, Info>>::failure(
                detail::inverted_read_range_error());
        }
        struct op : detail::read_bytes_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string addr;
            ovstorage_read_options_t raw_options;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_read_bytes(handle, addr.c_str(), &raw_options, cancel,
                    &read_bytes_awaiter::on_complete, release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.addr = std::move(address);
        a.raw_options = detail::to_raw_read_options(options);
        a.cancel = CancelToken::as_ptr(cancel);
        co_return co_await a;
    }

    task<std::vector<std::byte>> read_stream(
        std::string address,
        const CancelToken* cancel = nullptr) const
    {
        return read_stream(std::move(address), ReadOptions{}, cancel);
    }

    task<std::vector<std::byte>> read_stream(
        std::string address,
        ReadOptions options,
        const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) {
            co_return detail::null_handle_result<std::vector<std::byte>>();
        }
        if (auto bad = detail::invalid_c_input({{"address", address}})) {
            co_return detail::invalid_c_input_result<std::vector<std::byte>>(bad);
        }
        if (options.if_match_etag) {
            if (auto bad = detail::invalid_c_input({{"if_match_etag", *options.if_match_etag}})) {
                co_return detail::invalid_c_input_result<std::vector<std::byte>>(bad);
            }
        }
        if (!detail::read_range_is_expressible(options)) {
            co_return Result<std::vector<std::byte>>::failure(
                detail::unexpressible_read_range_error());
        }
        if (!detail::read_range_is_ordered(options)) {
            co_return Result<std::vector<std::byte>>::failure(
                detail::inverted_read_range_error());
        }
        struct op : detail::read_stream_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string addr;
            ovstorage_read_options_t raw_options;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_read_stream(handle, addr.c_str(), &raw_options, cancel,
                    &read_stream_awaiter::on_chunk, release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.addr = std::move(address);
        a.raw_options = detail::to_raw_read_options(options);
        a.cancel = CancelToken::as_ptr(cancel);
        co_return co_await a;
    }

    // `read_into` writes the payload into `dst`, which the caller owns, and
    // resolves to the number of bytes written and the read's Info. `dst` must
    // stay valid, and must not be touched, until the task completes. The cap
    // is `dst.size()`, or `max_bytes` when smaller: a longer payload fails
    // with ReadCapExceeded rather than truncating, and a shorter one reports
    // its length. On failure the contents of `dst` are unspecified.

    task<std::pair<std::size_t, Info>> read_into(
        std::string address,
        std::span<std::byte> dst,
        const CancelToken* cancel = nullptr) const
    {
        return read_into(std::move(address), dst, ReadOptions{}, cancel);
    }

    task<std::pair<std::size_t, Info>> read_into(
        std::string address,
        std::span<std::byte> dst,
        ReadOptions options,
        const CancelToken* cancel = nullptr) const
    {
        using Out = std::pair<std::size_t, Info>;
        if (handle_ == nullptr) {
            co_return detail::null_handle_result<Out>();
        }
        if (auto bad = detail::invalid_c_input({{"address", address}})) {
            co_return detail::invalid_c_input_result<Out>(bad);
        }
        if (options.if_match_etag) {
            if (auto bad = detail::invalid_c_input({{"if_match_etag", *options.if_match_etag}})) {
                co_return detail::invalid_c_input_result<Out>(bad);
            }
        }
        if (!detail::read_range_is_expressible(options)) {
            co_return Result<Out>::failure(detail::unexpressible_read_range_error());
        }
        if (!detail::read_range_is_ordered(options)) {
            co_return Result<Out>::failure(detail::inverted_read_range_error());
        }
        struct op : detail::read_into_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string addr;
            ovstorage_read_options_t raw_options;
            const ovstorage_cancel_token_t* cancel;
            void* dst;
            std::size_t dst_len;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_read_into(handle, addr.c_str(), &raw_options, cancel,
                    dst, dst_len, &read_into_awaiter::on_complete,
                    release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.addr = std::move(address);
        a.raw_options = detail::to_raw_read_options(options);
        a.cancel = CancelToken::as_ptr(cancel);
        a.dst = dst.data();
        a.dst_len = dst.size();
        co_return co_await a;
    }

    task<LocalDelegate> read_local_file(
        std::string address,
        const CancelToken* cancel = nullptr) const
    {
        return read_local_file(std::move(address), ReadOptions{}, cancel);
    }

    task<LocalDelegate> read_local_file(
        std::string address,
        ReadOptions options,
        const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) co_return detail::null_handle_result<LocalDelegate>();
        if (auto bad = detail::invalid_c_input({{"address", address}})) {
            co_return detail::invalid_c_input_result<LocalDelegate>(bad);
        }
        if (options.if_match_etag) {
            if (auto bad = detail::invalid_c_input({{"if_match_etag", *options.if_match_etag}})) {
                co_return detail::invalid_c_input_result<LocalDelegate>(bad);
            }
        }
        if (!detail::read_range_is_expressible(options)) {
            co_return Result<LocalDelegate>::failure(
                detail::unexpressible_read_range_error());
        }
        if (!detail::read_range_is_ordered(options)) {
            co_return Result<LocalDelegate>::failure(
                detail::inverted_read_range_error());
        }
        struct op : detail::local_delegate_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string addr;
            ovstorage_read_options_t raw_options;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_read_local_file(handle, addr.c_str(), &raw_options,
                    cancel, &local_delegate_awaiter::on_complete,
                    release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.addr = std::move(address);
        a.raw_options = detail::to_raw_read_options(options);
        a.cancel = CancelToken::as_ptr(cancel);
        co_return co_await a;
    }

    task<Info> write(
        std::string address,
        std::span<const std::byte> data,
        bool no_overwrite = false,
        const CancelToken* cancel = nullptr) const
    {
        WriteOptions options;
        options.no_overwrite = no_overwrite;
        return write(std::move(address), data, std::move(options), cancel);
    }

    task<Info> write(
        std::string address,
        std::span<const std::byte> data,
        WriteOptions options,
        const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) co_return detail::null_handle_result<Info>();
        if (auto bad = detail::invalid_c_input({{"address", address}})) {
            co_return detail::invalid_c_input_result<Info>(bad);
        }
        if (options.if_match_etag.has_value()) {
            if (auto bad = detail::invalid_c_input(
                    {{"if_match_etag", *options.if_match_etag}})) {
                co_return detail::invalid_c_input_result<Info>(bad);
            }
        }
        if (options.checkpoint_message.has_value()) {
            if (auto bad = detail::invalid_c_input(
                    {{"checkpoint_message", *options.checkpoint_message}})) {
                co_return detail::invalid_c_input_result<Info>(bad);
            }
        }
        struct op : detail::info_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string addr;
            const std::uint8_t* data_ptr;
            std::size_t data_len;
            std::string etag;
            bool has_etag;
            std::string message;
            bool has_message;
            ovstorage_write_options_t opts;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                // Points into this awaiter's own `etag`, taken here
                // alongside `addr.c_str()` for the same reason: the C entry
                // point borrows both only for the duration of the call.
                opts.if_match_etag = has_etag ? etag.c_str() : nullptr;
                opts.checkpoint_message = has_message ? message.c_str() : nullptr;
                ovstorage_write(handle, addr.c_str(), data_ptr, data_len, &opts, cancel,
                    &info_awaiter::on_complete, release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.addr = std::move(address);
        a.data_ptr = reinterpret_cast<const std::uint8_t*>(data.data());
        a.data_len = data.size();
        a.has_etag = options.if_match_etag.has_value();
        a.etag = options.if_match_etag.value_or(std::string{});
        a.has_message = options.checkpoint_message.has_value();
        a.message = options.checkpoint_message.value_or(std::string{});
        a.opts = ovstorage_write_options_t{};
        a.opts.no_overwrite = options.no_overwrite;
        a.cancel = CancelToken::as_ptr(cancel);
        co_return co_await a;
    }

    task<Info> write_stream(
        std::string address,
        WriteStream&& stream,
        bool no_overwrite = false,
        std::optional<std::uint64_t> size_hint = std::nullopt,
        const CancelToken* cancel = nullptr) const
    {
        WriteOptions options;
        options.no_overwrite = no_overwrite;
        options.size_hint = size_hint;
        return write_stream(
            std::move(address), std::move(stream), std::move(options), cancel);
    }

    task<Info> write_stream(
        std::string address,
        WriteStream&& stream,
        WriteOptions options,
        const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) co_return detail::null_handle_result<Info>();
        if (auto bad = detail::invalid_c_input({{"address", address}})) {
            co_return detail::invalid_c_input_result<Info>(bad);
        }
        if (options.if_match_etag.has_value()) {
            if (auto bad = detail::invalid_c_input(
                    {{"if_match_etag", *options.if_match_etag}})) {
                co_return detail::invalid_c_input_result<Info>(bad);
            }
        }
        if (options.checkpoint_message.has_value()) {
            if (auto bad = detail::invalid_c_input(
                    {{"checkpoint_message", *options.checkpoint_message}})) {
                co_return detail::invalid_c_input_result<Info>(bad);
            }
        }
        if (!stream.valid()) {
            co_return Result<Info>::failure(Error(
                OVSTORAGE_STATUS_INVALID_ARGUMENT,
                "write stream requires both next and drop callbacks"));
        }
        struct op : detail::info_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string addr;
            ovstorage_write_stream_t stream;
            std::string etag;
            bool has_etag;
            std::string message;
            bool has_message;
            ovstorage_write_options_t opts;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                opts.if_match_etag = has_etag ? etag.c_str() : nullptr;
                opts.checkpoint_message = has_message ? message.c_str() : nullptr;
                ovstorage_write_stream(
                    handle, addr.c_str(), &stream, &opts, cancel,
                    &info_awaiter::on_complete, release_user_data());
                if (stream.drop != nullptr) {
                    stream.drop(stream.state);
                    stream = ovstorage_write_stream_t{};
                }
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.addr = std::move(address);
        a.stream = stream.release();
        a.has_etag = options.if_match_etag.has_value();
        a.etag = options.if_match_etag.value_or(std::string{});
        a.has_message = options.checkpoint_message.has_value();
        a.message = options.checkpoint_message.value_or(std::string{});
        a.opts = ovstorage_write_options_t{};
        a.opts.no_overwrite = options.no_overwrite;
        a.opts.has_size_hint = options.size_hint.has_value();
        a.opts.size_hint = options.size_hint.value_or(0);
        a.cancel = CancelToken::as_ptr(cancel);
        co_return co_await a;
    }

    task<WriteRedirectBatch> write_redirect(
        std::string address,
        bool no_overwrite = false,
        std::optional<std::uint64_t> size_hint = std::nullopt,
        const CancelToken* cancel = nullptr) const
    {
        WriteOptions options;
        options.no_overwrite = no_overwrite;
        options.size_hint = size_hint;
        return write_redirect(
            std::move(address), std::move(options), cancel);
    }

    task<WriteRedirectBatch> write_redirect(
        std::string address,
        WriteOptions options,
        const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) {
            co_return detail::null_handle_result<WriteRedirectBatch>();
        }
        if (auto bad = detail::invalid_c_input({{"address", address}})) {
            co_return detail::invalid_c_input_result<WriteRedirectBatch>(bad);
        }
        if (options.if_match_etag.has_value()) {
            if (auto bad = detail::invalid_c_input(
                    {{"if_match_etag", *options.if_match_etag}})) {
                co_return detail::invalid_c_input_result<WriteRedirectBatch>(
                    bad);
            }
        }
        if (options.checkpoint_message.has_value()) {
            if (auto bad = detail::invalid_c_input(
                    {{"checkpoint_message", *options.checkpoint_message}})) {
                co_return detail::invalid_c_input_result<WriteRedirectBatch>(
                    bad);
            }
        }
        struct op : detail::write_redirect_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string addr;
            std::string etag;
            bool has_etag;
            std::string message;
            bool has_message;
            ovstorage_write_options_t opts;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                opts.if_match_etag = has_etag ? etag.c_str() : nullptr;
                opts.checkpoint_message = has_message ? message.c_str() : nullptr;
                ovstorage_write_redirect(
                    handle, addr.c_str(), &opts, cancel,
                    &write_redirect_awaiter::on_complete,
                    release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.addr = std::move(address);
        a.has_etag = options.if_match_etag.has_value();
        a.etag = options.if_match_etag.value_or(std::string{});
        a.has_message = options.checkpoint_message.has_value();
        a.message = options.checkpoint_message.value_or(std::string{});
        a.opts = ovstorage_write_options_t{};
        a.opts.no_overwrite = options.no_overwrite;
        a.opts.has_size_hint = options.size_hint.has_value();
        a.opts.size_hint = options.size_hint.value_or(0);
        a.cancel = CancelToken::as_ptr(cancel);
        co_return co_await a;
    }

    task<WriteStep> continue_write(
        std::string address,
        const WriteRedirectBatch& redirects,
        std::vector<RedirectResult> results,
        const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) {
            co_return detail::null_handle_result<WriteStep>();
        }
        if (auto bad = detail::invalid_c_input({{"address", address}})) {
            co_return detail::invalid_c_input_result<WriteStep>(bad);
        }
        if (redirects.get() == nullptr) {
            co_return Result<WriteStep>::failure(Error(
                OVSTORAGE_STATUS_INVALID_ARGUMENT,
                "redirect batch is null"));
        }
        if (results.size() != redirects.size()) {
            co_return Result<WriteStep>::failure(Error(
                OVSTORAGE_STATUS_INVALID_ARGUMENT,
                "redirect result count does not match redirect count"));
        }
        for (const auto& result : results) {
            for (const auto& header : result.captured_headers) {
                if (auto bad = detail::invalid_c_input(
                        {{"header name", header.first},
                         {"header value", header.second}})) {
                    co_return detail::invalid_c_input_result<WriteStep>(bad);
                }
            }
        }
        struct op : detail::write_step_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string addr;
            const ovstorage_write_redirect_batch_t* redirects;
            std::vector<RedirectResult> results;
            std::vector<std::vector<ovstorage_header_t>> headers;
            std::vector<ovstorage_redirect_result_t> raw_results;
            ovstorage_redirect_result_batch_t batch;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                headers.resize(results.size());
                raw_results.resize(results.size());
                for (std::size_t i = 0; i < results.size(); ++i) {
                    auto& raw_headers = headers[i];
                    raw_headers.reserve(results[i].captured_headers.size());
                    for (const auto& header : results[i].captured_headers) {
                        raw_headers.push_back(ovstorage_header_t{
                            header.first.c_str(), header.second.c_str()});
                    }
                    raw_results[i] = ovstorage_redirect_result_t{
                        results[i].status_code,
                        raw_headers.empty() ? nullptr : raw_headers.data(),
                        raw_headers.size(),
                        results[i].captured_body.empty()
                            ? nullptr
                            : results[i].captured_body.data(),
                        results[i].captured_body.size()};
                }
                batch = ovstorage_redirect_result_batch_t{
                    raw_results.empty() ? nullptr : raw_results.data(),
                    raw_results.size()};
                ovstorage_continue_write(
                    handle, addr.c_str(), redirects, &batch, cancel,
                    &write_step_awaiter::on_complete, release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.addr = std::move(address);
        a.redirects = redirects.get();
        a.results = std::move(results);
        a.batch = ovstorage_redirect_result_batch_t{};
        a.cancel = CancelToken::as_ptr(cancel);
        co_return co_await a;
    }

    task<Info> get_latest_version(
        std::string address,
        ReadOptions options = {},
        const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) co_return detail::null_handle_result<Info>();
        if (auto bad = detail::invalid_c_input({{"address", address}})) {
            co_return detail::invalid_c_input_result<Info>(bad);
        }
        if (options.if_match_etag) {
            if (auto bad = detail::invalid_c_input({{"if_match_etag", *options.if_match_etag}})) {
                co_return detail::invalid_c_input_result<Info>(bad);
            }
        }
        if (!detail::read_range_is_expressible(options)) {
            co_return Result<Info>::failure(
                detail::unexpressible_read_range_error());
        }
        if (!detail::read_range_is_ordered(options)) {
            co_return Result<Info>::failure(
                detail::inverted_read_range_error());
        }
        struct op : detail::info_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string addr;
            ovstorage_read_options_t raw_options;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_get_latest_version(
                    handle, addr.c_str(), &raw_options, cancel,
                    &info_awaiter::on_complete, release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.addr = std::move(address);
        a.raw_options = detail::to_raw_read_options(options);
        a.cancel = CancelToken::as_ptr(cancel);
        co_return co_await a;
    }

    /// Observe a continuous watch stream until it terminates or is cancelled.
    /// Events are delivered to `on_event` as they arrive and are not retained
    /// by the wrapper. The observer runs on the C callback thread; an exception
    /// is contained and returned as an Internal failure.
    task<void> watch_directory(
        std::string prefix,
        WatchDirectoryOptions options = {},
        const CancelToken* cancel = nullptr,
        std::function<void(const BackendChangeEvent&)> on_event = {}) const
    {
        if (handle_ == nullptr) {
            co_return detail::null_handle_result<void>();
        }
        if (auto bad = detail::invalid_c_input({{"prefix", prefix}})) {
            co_return detail::invalid_c_input_result<void>(bad);
        }
        struct op : detail::watch_event_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string prefix;
            WatchDirectoryOptions options;
            ovstorage_watch_directory_options_t raw_options;
            std::optional<CancelToken> owned_cancel;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                raw_options = ovstorage_watch_directory_options_t{};
                raw_options.recursive = options.recursive;
                raw_options.include_metadata_changes =
                    options.include_metadata_changes;
                raw_options.poll_interval_ms = options.poll_interval_ms;
                ovstorage_watch_directory(
                    handle, prefix.c_str(), &raw_options, cancel,
                    &watch_event_awaiter::on_event,
                    release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.prefix = std::move(prefix);
        a.options = std::move(options);
        a.raw_options = ovstorage_watch_directory_options_t{};
        a.cancel = CancelToken::as_ptr(cancel);
        if (a.cancel == nullptr) {
            a.owned_cancel.emplace();
            a.cancel = a.owned_cancel->get();
            a.s->cancel = a.cancel;
        }
        a.s->observer = std::move(on_event);
        co_return co_await a;
    }

    task<void> delete_object(
        std::string address,
        const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) co_return detail::null_handle_result<void>();
        if (auto bad = detail::invalid_c_input({{"address", address}})) {
            co_return detail::invalid_c_input_result<void>(bad);
        }
        struct op : detail::status_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string addr;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_delete(handle, addr.c_str(), cancel,
                    &status_awaiter::on_complete, release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.addr = std::move(address);
        a.cancel = CancelToken::as_ptr(cancel);
        co_return co_await a;
    }

    /// Drop every cached `stat` and `list` row at and below `address` in
    /// each `metadata_cache` layer the routed backend is reached through.
    /// Cached object bytes are left in place; a byte cache still serves them
    /// under a validator this call does not invalidate.
    task<void> invalidate_cached_metadata_subtree(
        std::string address,
        const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) co_return detail::null_handle_result<void>();
        if (auto bad = detail::invalid_c_input({{"address", address}})) {
            co_return detail::invalid_c_input_result<void>(bad);
        }
        struct op : detail::status_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string addr;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_invalidate_cached_metadata_subtree(
                    handle, addr.c_str(), cancel,
                    &status_awaiter::on_complete, release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.addr = std::move(address);
        a.cancel = CancelToken::as_ptr(cancel);
        co_return co_await a;
    }

    /// Collect the entries below `prefix`. `max_results` bounds the
    /// collection (zero keeps every entry); when the bound stops it early
    /// the result reports `truncated()` and is a prefix of the listing. A
    /// backend that pages natively follows its own continuation inside the
    /// stream, so no token is exposed.
    task<List> list(
        std::string prefix,
        bool recursive = false,
        InfoFields fields = InfoFields::none,
        std::size_t max_results = 0,
        const CancelToken* cancel = nullptr) const
    {
        ovstorage_list_options_t opts{};
        opts.recursive = recursive;
        opts.fields = static_cast<ovstorage_info_fields_t>(fields);
        return list(std::move(prefix), opts, max_results, cancel);
    }

    task<List> list(
        std::string prefix,
        ovstorage_list_options_t options,
        std::size_t max_results = 0,
        const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) co_return detail::null_handle_result<List>();
        if (auto bad = detail::invalid_c_input({{"prefix", prefix}})) {
            co_return detail::invalid_c_input_result<List>(bad);
        }
        struct op : detail::list_collect_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string prefix;
            ovstorage_list_options_t opts;
            std::optional<CancelToken> owned_cancel;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_list(handle, prefix.c_str(), &opts, cancel,
                    &list_collect_awaiter::on_entry, release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.prefix = std::move(prefix);
        a.opts = options;
        a.cancel = CancelToken::as_ptr(cancel);
        if (a.cancel == nullptr) {
            a.owned_cancel.emplace();
            a.cancel = a.owned_cancel->get();
            a.s->cancel = a.cancel;
        }
        a.s->max_entries = max_results;
        co_return co_await a;
    }

    /// Observe every entry below `prefix` as the backend produces it. The
    /// observer runs on the C callback thread with a borrowed view; an
    /// exception is contained and returned as an Internal failure.
    task<void> list_stream(
        std::string prefix,
        ovstorage_list_options_t options = {},
        const CancelToken* cancel = nullptr,
        std::function<void(const InfoView&)> on_entry = {}) const
    {
        if (handle_ == nullptr) co_return detail::null_handle_result<void>();
        if (auto bad = detail::invalid_c_input({{"prefix", prefix}})) {
            co_return detail::invalid_c_input_result<void>(bad);
        }
        struct op : detail::list_stream_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string prefix;
            ovstorage_list_options_t opts;
            std::optional<CancelToken> owned_cancel;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_list(handle, prefix.c_str(), &opts, cancel,
                    &list_stream_awaiter::on_entry, release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.prefix = std::move(prefix);
        a.opts = options;
        a.cancel = CancelToken::as_ptr(cancel);
        if (a.cancel == nullptr) {
            a.owned_cancel.emplace();
            a.cancel = a.owned_cancel->get();
            a.s->cancel = a.cancel;
        }
        a.s->observer = std::move(on_entry);
        co_return co_await a;
    }

    /// Collect the retained versions of `address`; `max_results` and
    /// `truncated()` behave as for `list`.
    task<VersionList> list_versions(
        std::string address,
        std::size_t max_results = 0,
        const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) co_return detail::null_handle_result<VersionList>();
        if (auto bad = detail::invalid_c_input({{"address", address}})) {
            co_return detail::invalid_c_input_result<VersionList>(bad);
        }
        struct op : detail::list_collect_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string addr;
            std::optional<CancelToken> owned_cancel;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_list_versions(handle, addr.c_str(), cancel,
                    &list_collect_awaiter::on_entry, release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.addr = std::move(address);
        a.cancel = CancelToken::as_ptr(cancel);
        if (a.cancel == nullptr) {
            a.owned_cancel.emplace();
            a.cancel = a.owned_cancel->get();
            a.s->cancel = a.cancel;
        }
        a.s->max_entries = max_results;
        co_return co_await a;
    }

    /// Observe every retained version of `address` as it arrives; the
    /// observer contract is `list_stream`'s.
    task<void> list_versions_stream(
        std::string address,
        const CancelToken* cancel = nullptr,
        std::function<void(const InfoView&)> on_entry = {}) const
    {
        if (handle_ == nullptr) co_return detail::null_handle_result<void>();
        if (auto bad = detail::invalid_c_input({{"address", address}})) {
            co_return detail::invalid_c_input_result<void>(bad);
        }
        struct op : detail::list_stream_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string addr;
            std::optional<CancelToken> owned_cancel;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_list_versions(handle, addr.c_str(), cancel,
                    &list_stream_awaiter::on_entry, release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.addr = std::move(address);
        a.cancel = CancelToken::as_ptr(cancel);
        if (a.cancel == nullptr) {
            a.owned_cancel.emplace();
            a.cancel = a.owned_cancel->get();
            a.s->cancel = a.cancel;
        }
        a.s->observer = std::move(on_entry);
        co_return co_await a;
    }

    // A `bool no_overwrite` convenience overload in this same slot would
    // silently capture callers of the pre-`CopyOptions` three-argument form
    // `copy(src, dest, &cancel)`: a `CancelToken*` converts to `bool`, so
    // that call would resolve to the bool overload with `no_overwrite =
    // true` and the cancel token dropped, rather than to a `CopyOptions`
    // overload it cannot convert to. Defaulting `CopyOptions` here instead
    // turns that stale call into a hard compile error (no conversion from
    // `CancelToken*` to `CopyOptions`) rather than a silent behavior change.
    task<Info> copy(
        std::string src,
        std::string dest,
        CopyOptions options = {},
        const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) co_return detail::null_handle_result<Info>();
        if (auto bad = detail::invalid_c_input({{"src", src}, {"dest", dest}})) {
            co_return detail::invalid_c_input_result<Info>(bad);
        }
        if (options.if_match_etag.has_value()) {
            if (auto bad = detail::invalid_c_input(
                    {{"if_match_etag", *options.if_match_etag}})) {
                co_return detail::invalid_c_input_result<Info>(bad);
            }
        }
        struct op : detail::info_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string src;
            std::string dest;
            std::string etag;
            bool has_etag;
            ovstorage_copy_options_t opts;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                // Points into this awaiter's own `etag`, taken here alongside
                // `src.c_str()`/`dest.c_str()` for the same reason: the C
                // entry point borrows all three only for the duration of the
                // call.
                opts.if_match_etag = has_etag ? etag.c_str() : nullptr;
                ovstorage_copy(handle, src.c_str(), dest.c_str(), &opts, cancel,
                    &info_awaiter::on_complete, release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.src = std::move(src);
        a.dest = std::move(dest);
        a.has_etag = options.if_match_etag.has_value();
        a.etag = options.if_match_etag.value_or(std::string{});
        a.opts = ovstorage_copy_options_t{};
        a.opts.no_overwrite = options.no_overwrite;
        a.cancel = CancelToken::as_ptr(cancel);
        co_return co_await a;
    }

    // See `copy` above for why this defaults `CopyOptions` rather than
    // carrying a separate `bool no_overwrite` overload.
    task<void> rename(
        std::string src,
        std::string dest,
        CopyOptions options = {},
        const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) co_return detail::null_handle_result<void>();
        if (auto bad = detail::invalid_c_input({{"src", src}, {"dest", dest}})) {
            co_return detail::invalid_c_input_result<void>(bad);
        }
        if (options.if_match_etag.has_value()) {
            if (auto bad = detail::invalid_c_input(
                    {{"if_match_etag", *options.if_match_etag}})) {
                co_return detail::invalid_c_input_result<void>(bad);
            }
        }
        struct op : detail::status_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string src;
            std::string dest;
            std::string etag;
            bool has_etag;
            ovstorage_copy_options_t opts;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                opts.if_match_etag = has_etag ? etag.c_str() : nullptr;
                ovstorage_rename(handle, src.c_str(), dest.c_str(), &opts, cancel,
                    &status_awaiter::on_complete, release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.src = std::move(src);
        a.dest = std::move(dest);
        a.has_etag = options.if_match_etag.has_value();
        a.etag = options.if_match_etag.value_or(std::string{});
        a.opts = ovstorage_copy_options_t{};
        a.opts.no_overwrite = options.no_overwrite;
        a.cancel = CancelToken::as_ptr(cancel);
        co_return co_await a;
    }

    task<Info> create_directory(
        std::string address,
        const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) co_return detail::null_handle_result<Info>();
        if (auto bad = detail::invalid_c_input({{"address", address}})) {
            co_return detail::invalid_c_input_result<Info>(bad);
        }
        struct op : detail::info_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string addr;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_create_directory(handle, addr.c_str(), cancel,
                    &info_awaiter::on_complete, release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.addr = std::move(address);
        a.cancel = CancelToken::as_ptr(cancel);
        co_return co_await a;
    }

    task<void> delete_directory(
        std::string address,
        const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) co_return detail::null_handle_result<void>();
        if (auto bad = detail::invalid_c_input({{"address", address}})) {
            co_return detail::invalid_c_input_result<void>(bad);
        }
        struct op : detail::status_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string addr;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_delete_directory(handle, addr.c_str(), cancel,
                    &status_awaiter::on_complete, release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.addr = std::move(address);
        a.cancel = CancelToken::as_ptr(cancel);
        co_return co_await a;
    }

    /// Update one runtime setting on a named Layer instance. The ConfigValue
    /// is borrowed only for the eager C call, which copies it before this
    /// method returns.
    task<void> update_layer_config(
        std::string target,
        std::string key,
        const ConfigValue& value,
        const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) co_return detail::null_handle_result<void>();
        if (auto bad = detail::invalid_c_input({{"target", target}, {"key", key}})) {
            co_return detail::invalid_c_input_result<void>(bad);
        }
        struct op : detail::status_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string target;
            std::string key;
            const ovstorage_config_value_t* value;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_update_layer_config(
                    handle, target.c_str(), key.c_str(), value, cancel,
                    &status_awaiter::on_complete, release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.target = std::move(target);
        a.key = std::move(key);
        a.value = value.raw();
        a.cancel = CancelToken::as_ptr(cancel);
        co_return co_await a;
    }

    task<Info> update_metadata(
        std::string address,
        const UpdateMetadataOptions& options,
        const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) co_return detail::null_handle_result<Info>();
        if (auto bad = detail::invalid_c_input({{"address", address}})) {
            co_return detail::invalid_c_input_result<Info>(bad);
        }
        struct op : detail::info_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string addr;
            const ovstorage_update_metadata_options_t* opts;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_update_metadata(handle, addr.c_str(), opts, cancel,
                    &info_awaiter::on_complete, release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.addr = std::move(address);
        a.opts = options.get();
        a.cancel = CancelToken::as_ptr(cancel);
        co_return co_await a;
    }

    task<AccessDecision> check_access(
        std::string address,
        bool read = false,
        bool write = false,
        bool delete_object = false,
        bool update_metadata = false,
        const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) co_return detail::null_handle_result<AccessDecision>();
        if (auto bad = detail::invalid_c_input({{"address", address}})) {
            co_return detail::invalid_c_input_result<AccessDecision>(bad);
        }
        struct op : detail::check_access_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string addr;
            ovstorage_access_ops_t ops;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_check_access(handle, addr.c_str(), ops, cancel,
                    &check_access_awaiter::on_complete, release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.addr = std::move(address);
        a.ops = ovstorage_access_ops_t{read, write, delete_object, update_metadata};
        a.cancel = CancelToken::as_ptr(cancel);
        co_return co_await a;
    }

    // -----------------------------------------------------------------
    // Connection management (keyed on the built Stack root).
    // -----------------------------------------------------------------

    // Validate a connection request against the Layer named `target`
    // without registering it. Unlike `add_connection`, this borrows the
    // builder: `ovstorage_probe` copies what it needs before dispatching
    // and never consumes the handle, so `request` is owned by the caller
    // throughout and is reusable afterwards — corrected and re-probed, or
    // handed to `add_connection` once it validates.
    task<Connection> probe(
        std::string target,
        const ConnectionRequest& request,
        const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) {
            co_return detail::null_handle_result<Connection>();
        }
        if (auto bad = detail::invalid_c_input({{"target", target}})) {
            co_return detail::invalid_c_input_result<Connection>(bad);
        }
        if (request.raw() == nullptr) {
            co_return Result<Connection>::failure(Error(
                OVSTORAGE_STATUS_INVALID_ARGUMENT,
                "connection request is null"));
        }
        struct op : detail::connection_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string target;
            const ovstorage_connection_request_t* request;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_probe(
                    handle, target.c_str(), request, cancel,
                    &connection_awaiter::on_complete, release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.target = std::move(target);
        a.request = request.raw();
        a.cancel = CancelToken::as_ptr(cancel);
        co_return co_await a;
    }

    task<Connection> add_connection(
        std::string target,
        ConnectionRequest&& request,
        const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) co_return detail::null_handle_result<Connection>();
        if (auto bad = detail::invalid_c_input({{"target", target}})) {
            co_return detail::invalid_c_input_result<Connection>(bad);
        }
        struct op : detail::connection_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string target;
            ovstorage_connection_request_t* request;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_add_connection(
                    handle, target.c_str(), &request, cancel,
                    &connection_awaiter::on_complete, release_user_data());
                // Unconditional: NULL once the C side took the request,
                // and the request itself on every path that declined it —
                // including the allocator and shutdown rejections inside
                // the C prologue, which no screening out here can see.
                ovstorage_destroy_connection_request(request);
                request = nullptr;
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.target = std::move(target);
        a.request = request.release();
        a.cancel = CancelToken::as_ptr(cancel);
        co_return co_await a;
    }

    /// Replace a connection through the C++20 coroutine interface.
    /// C++17 callers use `ovstorage_replace_connection` from `ovstorage.h`.
    task<Connection> replace_connection(
        std::string target,
        std::string connection_id,
        ConnectionRequest&& request,
        const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) co_return detail::null_handle_result<Connection>();
        if (auto bad = detail::invalid_c_input({{"target", target}, {"connection_id", connection_id}})) {
            co_return detail::invalid_c_input_result<Connection>(bad);
        }
        struct op : detail::connection_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string target;
            std::string connection_id;
            ovstorage_connection_request_t* request;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_replace_connection(
                    handle, target.c_str(), connection_id.c_str(), &request, cancel,
                    &connection_awaiter::on_complete, release_user_data());
                // Unconditional: NULL once the C side took the request,
                // and the request itself on every path that declined it —
                // including the allocator and shutdown rejections inside
                // the C prologue, which no screening out here can see.
                ovstorage_destroy_connection_request(request);
                request = nullptr;
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.target = std::move(target);
        a.connection_id = std::move(connection_id);
        a.request = request.release();
        a.cancel = CancelToken::as_ptr(cancel);
        co_return co_await a;
    }

    task<ConnectionList> list_connections(const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) co_return detail::null_handle_result<ConnectionList>();
        struct op : detail::connection_list_awaiter {
            const ovstorage_layer_handle_t* handle;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_list_connections(
                    handle, cancel,
                    &connection_list_awaiter::on_complete, release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.cancel = CancelToken::as_ptr(cancel);
        co_return co_await a;
    }

    /// Observe a full Snapshot followed by connection changes until termination.
    /// The observer runs on the C callback thread. Consume or move the
    /// ConnectionChange during the observer call, or take its owned payload.
    /// An observer exception is returned as an Internal failure at termination.
    /// After an exception, further observer calls are suppressed and the
    /// wrapper cancels its private subscription. Caller cancellation is
    /// forwarded to that subscription; observer failures do not cancel the
    /// caller's token or other operations sharing it.
    task<void> watch_connections(
        const CancelToken* cancel = nullptr,
        std::function<void(ConnectionChange&)> on_change = {}) const
    {
        if (handle_ == nullptr) {
            co_return detail::null_handle_result<void>();
        }
        struct op : detail::connection_watch_awaiter {
            const ovstorage_layer_handle_t* handle;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_watch_connections(
                    handle, cancel, &connection_watch_awaiter::on_change,
                    release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.s->cancel_scope.reset(
            detail::ovc_connection_watch_cancel_create(CancelToken::as_ptr(cancel)));
        if (!a.s->cancel_scope) {
            co_return Result<void>::failure(Error(
                OVSTORAGE_STATUS_INTERNAL,
                "could not create connection watch cancellation scope"));
        }
        a.cancel = detail::ovc_connection_watch_cancel_token(a.s->cancel_scope.get());
        a.s->cancel = a.cancel;
        a.s->observer = std::move(on_change);
        co_return co_await a;
    }

    /// Remove a registered connection owned by `target` by its id. The
    /// durable credential may remain if another live connection shares its
    /// stable id, or a durable delete failure is recorded without failing
    /// removal.
    /// When deletion runs and succeeds, the stored credential is gone from
    /// this machine. This does not revoke tokens already issued: they remain
    /// valid at the identity provider until they expire, and other processes
    /// on this machine may keep serving until their access tokens expire or the
    /// server rejects them. Use the provider's revocation or account tools to
    /// invalidate credentials there.
    task<void> remove_connection(
        std::string target,
        std::string connection_id,
        const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) co_return detail::null_handle_result<void>();
        if (auto bad = detail::invalid_c_input({{"target", target}, {"connection_id", connection_id}})) {
            co_return detail::invalid_c_input_result<void>(bad);
        }
        struct op : detail::status_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string target;
            std::string id;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_remove_connection(
                    handle, target.c_str(), id.c_str(), cancel,
                    &status_awaiter::on_complete, release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.target = std::move(target);
        a.id = std::move(connection_id);
        a.cancel = CancelToken::as_ptr(cancel);
        co_return co_await a;
    }

    // Refresh the credentials on an existing connection owned by
    // `target`. The bundle goes in through a slot that
    // `ovstorage_update_connection_credentials` NULLs exactly when it
    // consumes, and whatever survives in that slot is destroyed here —
    // which is what keeps credential material off the heap on the paths
    // where the C side declines the bundle.
    task<Connection> update_connection_credentials(
        std::string target,
        std::string connection_id,
        SecretBundle&& credentials,
        const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) co_return detail::null_handle_result<Connection>();
        if (auto bad = detail::invalid_c_input({{"target", target}, {"connection_id", connection_id}})) {
            co_return detail::invalid_c_input_result<Connection>(bad);
        }
        struct op : detail::connection_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string target;
            std::string id;
            ovstorage_secret_bundle_t* bundle;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_update_connection_credentials(
                    handle, target.c_str(), id.c_str(), &bundle, cancel,
                    &connection_awaiter::on_complete, release_user_data());
                // Unconditional: NULL once the C side took the bundle, and
                // the bundle itself on every path that declined it —
                // including the allocator and shutdown rejections inside
                // the C prologue, which no screening out here can see.
                // `_destroy` zeroes the secrets before freeing them.
                ovstorage_destroy_secret_bundle(bundle);
                bundle = nullptr;
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.target = std::move(target);
        a.id = std::move(connection_id);
        a.bundle = credentials.release();
        a.cancel = CancelToken::as_ptr(cancel);
        co_return co_await a;
    }

    task<Connection> update_connection_attributes(
        std::string target,
        std::string connection_id,
        ConnectionAttributePatch patch,
        const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) {
            co_return detail::null_handle_result<Connection>();
        }
        if (auto bad = detail::invalid_c_input(
                {{"target", target}, {"connection_id", connection_id}})) {
            co_return detail::invalid_c_input_result<Connection>(bad);
        }
        if (patch.display_name) {
            if (auto bad = detail::invalid_c_input(
                    {{"display_name", *patch.display_name}})) {
                co_return detail::invalid_c_input_result<Connection>(bad);
            }
        }
        if (patch.access_mode) {
            if (auto bad = detail::invalid_c_input(
                    {{"access_mode", *patch.access_mode}})) {
                co_return detail::invalid_c_input_result<Connection>(bad);
            }
        }
        struct op : detail::connection_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string target;
            std::string id;
            ConnectionAttributePatch patch;
            ovstorage_attribute_patch_t raw_patch;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                raw_patch = ovstorage_attribute_patch_t{};
                raw_patch.has_display_name = patch.display_name.has_value();
                raw_patch.display_name = patch.display_name
                    ? patch.display_name->c_str()
                    : nullptr;
                raw_patch.has_access_mode = patch.access_mode.has_value();
                raw_patch.access_mode = patch.access_mode
                    ? patch.access_mode->c_str()
                    : nullptr;
                raw_patch.has_visible = patch.visible.has_value();
                raw_patch.visible = patch.visible.value_or(false);
                raw_patch.user_metadata = patch.user_metadata == nullptr
                    ? nullptr
                    : patch.user_metadata->get();
                ovstorage_update_connection_attributes(
                    handle, target.c_str(), id.c_str(), &raw_patch, cancel,
                    &connection_awaiter::on_complete, release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.target = std::move(target);
        a.id = std::move(connection_id);
        a.patch = std::move(patch);
        a.raw_patch = ovstorage_attribute_patch_t{};
        a.cancel = CancelToken::as_ptr(cancel);
        co_return co_await a;
    }

    /// Drive the auth flow for `connection_id` owned by `target`.
    /// Multi-fire: drains every event the layer produces into a vector,
    /// in order, terminating on the final `done=true` fire. Suitable for
    /// flows that terminate (succeed/fail/cancel).
    /// If the stream ends normally and its last event was `Failed`, the task
    /// returns an error with that event's code, code_name and message; if its
    /// last event was `Cancelled`, it returns a Cancelled error.
    /// Stream errors, cancellation and event-conversion failures take
    /// precedence over the last event. A failed final fire makes this task
    /// return a failed Result instead of an event vector. A successful Result
    /// alone does not confirm sign-in: empty streams and streams ending with
    /// `Progress`, `DeviceCode` or `OpenBrowser` also return a successful
    /// Result, even if an earlier event was `Failed`. Confirm sign-in from a
    /// successful Result whose last event is `Succeeded`.
    ///
    /// Pass `on_event` to observe each event AS IT ARRIVES. Any interactive
    /// flow needs it: a device-code flow emits `DeviceCode` with the
    /// verification URL, user code, expiry and polling interval and then
    /// waits for the user, and an `OpenBrowser` prompt with
    /// `auto_open_browser = false` likewise expects the host to render the
    /// URL. The awaited vector only arrives once the flow has already
    /// finished, which is too late to show either.
    ///
    /// `on_event` is invoked on whichever thread the C ABI fires the
    /// callback on — a runtime worker, not the awaiting thread — so it must
    /// be thread-safe and must not block the flow. The `AuthEvent` reference
    /// is borrowed; copy anything that must outlive the call. The events are
    /// still collected into the returned vector either way.
    ///
    /// It may throw. The callback that invokes it is reached from a C frame,
    /// so the exception is caught at that boundary rather than unwinding
    /// through it: the task resolves to an `Internal` failure naming what was
    /// thrown, and the observer is not called again for the rest of the flow.
    task<std::vector<AuthEvent>> authenticate_connection(
        std::string target,
        std::string connection_id,
        ovstorage_interactive_auth_capability_t capability =
            OVSTORAGE_INTERACTIVE_AUTH_CAPABILITY_NONE,
        bool auto_open_browser = false,
        const CancelToken* cancel = nullptr,
        std::function<void(const AuthEvent&)> on_event = {}) const
    {
        if (handle_ == nullptr)
            co_return detail::null_handle_result<std::vector<AuthEvent>>();
        if (auto bad = detail::invalid_c_input({{"target", target}, {"connection_id", connection_id}})) {
            co_return detail::invalid_c_input_result<std::vector<AuthEvent>>(bad);
        }
        struct op : detail::auth_event_drain_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string target;
            std::string id;
            ovstorage_interactive_auth_capability_t capability;
            bool auto_open_browser;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_authenticate_connection(
                    handle, target.c_str(), id.c_str(), capability,
                    auto_open_browser, cancel,
                    &auth_event_drain_awaiter::on_event, release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.target = std::move(target);
        a.id = std::move(connection_id);
        a.capability = capability;
        a.auto_open_browser = auto_open_browser;
        a.cancel = CancelToken::as_ptr(cancel);
        // Install before the C call: an event can fire inline from it.
        a.s->observer = std::move(on_event);
        co_return co_await a;
    }

    // -----------------------------------------------------------------
    // Address-root discovery (keyed on the built Stack root).
    // -----------------------------------------------------------------

    /// Return the Stack route selected for `address`. Plugin-backed Layers
    /// parse and canonicalize absolute URLs at the plugin ABI boundary;
    /// native C Layers define their own accepted spelling and routing. Use
    /// this operation for per-address ownership or capability decisions; raw
    /// prefix matching against `list_address_roots()` is not
    /// routing-equivalent. Invalid plugin-backed URLs fail with
    /// `InvalidArgument`, and addresses without an owner fail with `NoRoute`.
    task<RootInfo> root_info_for(
        std::string address,
        const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) co_return detail::null_handle_result<RootInfo>();
        if (auto bad = detail::invalid_c_input({{"address", address}})) {
            co_return detail::invalid_c_input_result<RootInfo>(bad);
        }
        struct op : detail::root_info_awaiter {
            const ovstorage_layer_handle_t* handle;
            std::string address;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_get_root_info(
                    handle, address.c_str(), cancel,
                    &root_info_awaiter::on_complete, release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.address = std::move(address);
        a.cancel = CancelToken::as_ptr(cancel);
        co_return co_await a;
    }

    task<RootInfoList> list_address_roots(const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) co_return detail::null_handle_result<RootInfoList>();
        struct op : detail::root_info_list_awaiter {
            const ovstorage_layer_handle_t* handle;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_list_address_roots(
                    handle, cancel,
                    &root_info_list_awaiter::on_complete, release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.handle = handle_;
        a.cancel = CancelToken::as_ptr(cancel);
        co_return co_await a;
    }

    // -----------------------------------------------------------------
    // Cross-language live handoff. `export_handle` mints
    // one owned `OvStoragePlugin_LayerHandle` over this handle's root
    // Layer — a bare, vtable-bearing interchange struct that can be driven
    // directly through its vtable or handed to `import_handle` in this
    // process or any other. `import_handle` takes ownership of one (from a
    // same-binary export — fast path, Arc identity preserved — or a foreign
    // producer) and re-seats it as a driveable `LayerHandle`. See the
    // `ovstorage_import_handle` prose in `ovstorage.h` for the raw-vtable
    // consumption contract: callback shape, result/error reclaim rules,
    // drop obligations, and the concurrent-slot thread contract.
    //
    // Handles are move-only (the Layer vtable has no clone slot): each
    // `export_handle` mints exactly one owned reference. The returned
    // struct must be disposed once — by `import_handle` (which consumes it)
    // or by its own `vtable->drop(state)`. The producer must outlive it.
    // -----------------------------------------------------------------

    Result<OvStoragePlugin_LayerHandle> export_handle() const
    {
        OvStoragePlugin_LayerHandle out{};
        ovstorage_error_t err{};
        auto status = ovstorage_export_handle(handle_, &out, &err);
        if (status != OVSTORAGE_STATUS_OK) {
            return Result<OvStoragePlugin_LayerHandle>::failure(take_error(err));
        }
        return Result<OvStoragePlugin_LayerHandle>::success(out);
    }

    static Result<LayerHandle> import_handle(OvStoragePlugin_LayerHandle handle)
    {
        ovstorage_layer_handle_t* out = nullptr;
        ovstorage_error_t err{};
        auto status = ovstorage_import_handle(handle, &out, &err);
        if (status != OVSTORAGE_STATUS_OK) {
            return Result<LayerHandle>::failure(take_error(err));
        }
        // Consumed on success — the returned LayerHandle owns `out`.
        return Result<LayerHandle>::success(LayerHandle(out));
    }

private:
    void reset()
    {
        if (handle_ != nullptr) {
            ovstorage_destroy_layer_handle(handle_);
            handle_ = nullptr;
        }
    }

    ovstorage_layer_handle_t* handle_ = nullptr;
};

namespace detail {

// Stack-build callback shape: status + LayerHandle* + error. Mirrors
// info_awaiter but yields the built root LayerHandle, so it is defined here
// (after the LayerHandle class) rather than beside the other awaiters. On
// success the C ABI delivers an owned handle the wrapped LayerHandle adopts;
// on a build-phase error or cancellation it delivers a null handle with an
// error and leaves the builder intact, so only the error branch runs.
struct stack_build_awaiter : awaiter_base<LayerHandle> {
    static void on_complete(
        ovstorage_status_t /* status */,
        ovstorage_layer_handle_t* handle,
        const ovstorage_error_t* error,
        void* user_data) noexcept
    {
        complete(user_data, [&](auto& state) {
            if (error != nullptr) {
                state.outcome = Result<LayerHandle>::failure(Error(*error));
            } else {
                state.outcome =
                    Result<LayerHandle>::success(LayerHandle(handle));
            }
        });
    }
};

static_assert(noexcept(stack_build_awaiter::on_complete(
                  OVSTORAGE_STATUS_OK, nullptr, nullptr, nullptr)),
              "stack_build_awaiter::on_complete is invoked by a C frame and "
              "must be noexcept");

} // namespace detail

// ---------------------------------------------------------------------------
// Stack — the mutable builder accumulator.
// ---------------------------------------------------------------------------

class Stack {
public:
    Stack() : handle_(ovstorage_create_stack()) {}

    ~Stack() { reset(); }
    Stack(const Stack&) = delete;
    Stack& operator=(const Stack&) = delete;

    Stack(Stack&& other) noexcept : handle_(std::exchange(other.handle_, nullptr)) {}
    Stack& operator=(Stack&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    /// Declare a named Layer instance of `kind`, resolved through
    /// `registry`.
    Result<void> add_layer(
        const Registry& registry, std::string instance_id, std::string kind)
    {
        if (auto bad = detail::invalid_c_input(
                {{"instance_id", instance_id}, {"kind", kind}})) {
            return detail::invalid_c_input_result<void>(bad);
        }
        ovstorage_error_t err{};
        auto status = ovstorage_add_layer_to_stack(
            handle_, registry.get(), instance_id.c_str(), kind.c_str(), &err);
        if (status != OVSTORAGE_STATUS_OK) {
            return Result<void>::failure(take_error(err));
        }
        return Result<void>::success();
    }

    /// Add or replace one factory configuration value on a declared Layer.
    /// The value is consumed only on success.
    Result<void> add_layer_config(
        std::string instance_id, std::string key, ConfigValue&& value)
    {
        if (auto bad = detail::invalid_c_input(
                {{"instance_id", instance_id}, {"key", key}})) {
            return detail::invalid_c_input_result<void>(bad);
        }
        ovstorage_config_value_t* raw = value.release();
        ovstorage_error_t err{};
        auto status = ovstorage_add_layer_config_to_stack(
            handle_, instance_id.c_str(), key.c_str(), raw, &err);
        if (status != OVSTORAGE_STATUS_OK) {
            if (raw != nullptr) {
                value = ConfigValue(raw);
            }
            return Result<void>::failure(take_error(err));
        }
        return Result<void>::success();
    }

    /// Declare product identity for every backend, including future connections.
    /// Absent values pass NULL to C; both absent clears the declaration.
    Result<void> set_product_info(
        std::optional<std::string> name = std::nullopt,
        std::optional<std::string> version = std::nullopt)
    {
        if (auto bad = detail::invalid_c_input({{"product_name", name.value_or("")}, {"product_version", version.value_or("")}})) {
            return detail::invalid_c_input_result<void>(bad);
        }
        ovstorage_error_t err{};
        auto status = ovstorage_set_stack_product_info(
            handle_, name ? name->c_str() : nullptr, version ? version->c_str() : nullptr, &err);
        if (status != OVSTORAGE_STATUS_OK) {
            return Result<void>::failure(take_error(err));
        }
        return Result<void>::success();
    }

    /// Set a credential persistence ID for kinds declaring the config key.
    /// Explicit connection values win; absent or empty clears the declaration.
    /// Credential hygiene for in-process co-tenants, not a security boundary.
    Result<void> set_persistence_id(std::optional<std::string> value = std::nullopt)
    {
        if (auto bad = detail::invalid_c_input({{"persistence_id", value.value_or("")}})) {
            return detail::invalid_c_input_result<void>(bad);
        }
        ovstorage_error_t err{};
        auto status = ovstorage_set_stack_persistence_id(
            handle_, value ? value->c_str() : nullptr, &err);
        if (status != OVSTORAGE_STATUS_OK) {
            return Result<void>::failure(take_error(err));
        }
        return Result<void>::success();
    }

    /// Name the application-facing root Layer instance.
    Result<void> set_root(std::string instance_id)
    {
        if (auto bad = detail::invalid_c_input({{"instance_id", instance_id}})) {
            return detail::invalid_c_input_result<void>(bad);
        }
        ovstorage_error_t err{};
        auto status = ovstorage_set_stack_root(handle_, instance_id.c_str(), &err);
        if (status != OVSTORAGE_STATUS_OK) {
            return Result<void>::failure(take_error(err));
        }
        return Result<void>::success();
    }

    /// Record the `inner` edge of a wrapper Layer.
    Result<void> set_inner(std::string wrapper_id, std::string inner_id)
    {
        if (auto bad = detail::invalid_c_input(
                {{"wrapper_id", wrapper_id}, {"inner_id", inner_id}})) {
            return detail::invalid_c_input_result<void>(bad);
        }
        ovstorage_error_t err{};
        auto status = ovstorage_set_stack_inner(
            handle_, wrapper_id.c_str(), inner_id.c_str(), &err);
        if (status != OVSTORAGE_STATUS_OK) {
            return Result<void>::failure(take_error(err));
        }
        return Result<void>::success();
    }

    /// Record the `children` edges of a router Layer.
    Result<void> set_children(std::string router_id, std::vector<std::string> child_ids)
    {
        if (auto bad = detail::invalid_c_input({{"router_id", router_id}})) {
            return detail::invalid_c_input_result<void>(bad);
        }
        for (const auto& id : child_ids) {
            if (auto bad = detail::invalid_c_input({{"child_id", id}})) {
                return detail::invalid_c_input_result<void>(bad);
            }
        }
        std::vector<const char*> ptrs;
        ptrs.reserve(child_ids.size());
        for (const auto& id : child_ids) {
            ptrs.push_back(id.c_str());
        }
        ovstorage_error_t err{};
        auto status = ovstorage_set_stack_children(
            handle_, router_id.c_str(), ptrs.empty() ? nullptr : ptrs.data(),
            ptrs.size(), &err);
        if (status != OVSTORAGE_STATUS_OK) {
            return Result<void>::failure(take_error(err));
        }
        return Result<void>::success();
    }

    /// Record a connection owned by the Layer named `target`. Takes the
    /// request handle only if the C side does. On failure `request` is left
    /// holding the builder, so the caller can correct the target and try
    /// again, or simply let it destruct.
    Result<void> add_connection(std::string target, ConnectionRequest&& request)
    {
        if (auto bad = detail::invalid_c_input({{"target", target}})) {
            return detail::invalid_c_input_result<void>(bad);
        }
        // `ovstorage_add_connection_to_stack` NULLs the slot exactly when it
        // takes the builder, so what comes back is the answer: a pointer
        // means it declined — including on the ordinary undeclared-`target`
        // typo — and the wrapper re-adopts so the request, its config and
        // its credentials are not orphaned on a failed wiring attempt.
        ovstorage_connection_request_t* raw = request.release();
        ovstorage_error_t err{};
        auto status = ovstorage_add_connection_to_stack(handle_, target.c_str(), &raw, &err);
        if (raw != nullptr) {
            request = ConnectionRequest(raw);
        }
        if (status != OVSTORAGE_STATUS_OK) {
            return Result<void>::failure(take_error(err));
        }
        return Result<void>::success();
    }

    /// Finalize the Stack asynchronously and resolve to the root
    /// `LayerHandle`. Returns a `task<LayerHandle>`, and like every task here
    /// it is EAGER: the build is already under way when `build()` returns,
    /// and `co_await` (or `sync_wait`) collects its result. It drives
    /// `ovstorage_build_stack`, so a coroutine host never blocks a
    /// runtime thread. Awaiting yields a `Result<LayerHandle>`.
    ///
    /// The Stack is consumed only when the build succeeds: the wrapper drops
    /// its ownership of the builder without destroying it (the C side already
    /// freed it). A build that fails or is cancelled leaves the Stack owned
    /// by this wrapper, so it is always safe to destroy.
    ///
    /// Whether it is RETRYABLE is implementation-defined, and for the C
    /// implementation shipped alongside this header it generally is not: any
    /// path that reaches the build epilogue zeroes recorded credentials for
    /// secret hygiene, after which every connection that carried secrets is
    /// rejected with `InvalidArgument`. Connections without credentials
    /// retry unchanged, and a prologue rejection leaves the builder
    /// untouched. After a build-phase failure or cancellation, rebuild the
    /// Stack with fresh credentials rather than re-awaiting `build()`.
    ///
    /// The Stack object must outlive the await. The coroutine reads the
    /// builder pointer up front and, on success, clears it after the callback
    /// fires, so the Stack — and every request/config/secret handle recorded
    /// into it — must stay alive and untouched until the task resolves.
    task<LayerHandle> build(
        const ovstorage_stack_build_options_t* options = nullptr,
        const CancelToken* cancel = nullptr)
    {
        struct op : detail::stack_build_awaiter {
            ovstorage_stack_t* stack;
            const ovstorage_stack_build_options_t* options;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_build_stack(stack, options, cancel,
                    &stack_build_awaiter::on_complete, release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.stack = handle_;
        a.options = options;
        a.cancel = CancelToken::as_ptr(cancel);
        auto result = co_await a;
        if (result.has_value()) {
            // Consumed on success — the C side freed the builder, so drop our
            // ownership without destroying it. Error/cancel leaves it intact.
            handle_ = nullptr;
        }
        co_return std::move(result);
    }

    const ovstorage_stack_t* get() const noexcept { return handle_; }

private:
    void reset()
    {
        if (handle_ != nullptr) {
            ovstorage_destroy_stack(handle_);
            handle_ = nullptr;
        }
    }

    ovstorage_stack_t* handle_ = nullptr;
};

// ---------------------------------------------------------------------------
// StackConfig - immutable declarative [ovstorage] TOML plus build adapter.
// ---------------------------------------------------------------------------

class StackConfig {
public:
    explicit StackConfig(ovstorage_stack_config_t* handle) : handle_(handle) {}

    ~StackConfig() { reset(); }
    StackConfig(const StackConfig&) = delete;
    StackConfig& operator=(const StackConfig&) = delete;

    StackConfig(StackConfig&& other) noexcept
        : handle_(std::exchange(other.handle_, nullptr))
    {
    }
    StackConfig& operator=(StackConfig&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle_ = std::exchange(other.handle_, nullptr);
        }
        return *this;
    }

    /// Parse [ovstorage] from explicit TOML without reading the environment.
    static Result<StackConfig> from_toml_str(std::string toml)
    {
        if (auto bad = detail::invalid_c_input({{"toml", toml}})) {
            return detail::invalid_c_input_result<StackConfig>(bad);
        }
        ovstorage_stack_config_t* handle = nullptr;
        ovstorage_error_t error{};
        auto status = ovstorage_create_stack_config_from_toml_string(
            toml.c_str(), &handle, &error);
        if (status != OVSTORAGE_STATUS_OK) {
            return Result<StackConfig>::failure(take_error(error));
        }
        return Result<StackConfig>::success(StackConfig(handle));
    }

    /// Load TOML from a path and merge the OVSTORAGE__ environment overlay.
    static Result<StackConfig> from_toml_path(std::string path)
    {
        if (auto bad = detail::invalid_c_input({{"path", path}})) {
            return detail::invalid_c_input_result<StackConfig>(bad);
        }
        ovstorage_stack_config_t* handle = nullptr;
        ovstorage_error_t error{};
        auto status = ovstorage_create_stack_config_from_toml_path(
            path.c_str(), &handle, &error);
        if (status != OVSTORAGE_STATUS_OK) {
            return Result<StackConfig>::failure(take_error(error));
        }
        return Result<StackConfig>::success(StackConfig(handle));
    }

    /// Search the documented default paths. An empty optional means no
    /// candidate file exists; a present config has already received the
    /// OVSTORAGE__ environment overlay.
    static Result<std::optional<StackConfig>> from_default_path()
    {
        ovstorage_stack_config_t* handle = nullptr;
        ovstorage_error_t error{};
        auto status =
            ovstorage_create_stack_config_from_default_path(&handle, &error);
        if (status != OVSTORAGE_STATUS_OK) {
            return Result<std::optional<StackConfig>>::failure(
                take_error(error));
        }
        if (handle == nullptr) {
            return Result<std::optional<StackConfig>>::success(std::nullopt);
        }
        return Result<std::optional<StackConfig>>::success(
            std::optional<StackConfig>(StackConfig(handle)));
    }

    /// Build through the registry without exposing an imperative Stack
    /// builder. Config translation is complete before this call returns its
    /// eager task, so this object and the registry need not outlive the await.
    task<LayerHandle> build(
        const Registry& registry,
        const ovstorage_stack_build_options_t* options = nullptr,
        const CancelToken* cancel = nullptr) const
    {
        struct op : detail::stack_build_awaiter {
            const ovstorage_stack_config_t* config;
            const ovstorage_registry_t* registry;
            const ovstorage_stack_build_options_t* options;
            const ovstorage_cancel_token_t* cancel;
            bool await_suspend(body_handle h)
            {
                s->continuation = h;
                ovstorage_build_stack_from_config(
                    config, registry, options, cancel,
                    &stack_build_awaiter::on_complete, release_user_data());
                return commit_suspend(h);
            }
        };
        op a{};
        a.config = handle_;
        a.registry = registry.get();
        a.options = options;
        a.cancel = CancelToken::as_ptr(cancel);
        co_return co_await a;
    }

    const ovstorage_stack_config_t* get() const noexcept { return handle_; }

private:
    // `Result<StackConfig>` needs a null failure slot, but an application must
    // obtain a live config from one of the loaders above. Exposing this
    // constructor would make `StackConfig{}` look like Rust's valid empty
    // default while it actually carries no C handle.
    template <class T>
    friend class Result;
    StackConfig() = default;

    void reset()
    {
        if (handle_ != nullptr) {
            ovstorage_destroy_stack_config(handle_);
            handle_ = nullptr;
        }
    }

    ovstorage_stack_config_t* handle_ = nullptr;
};

} // namespace ovstorage

#endif
