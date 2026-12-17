// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// ovstorage_cxx17.hpp -- header-only C++17 RAII wrapper over ovstorage.h.
//
// For hosts that build at C++17 and so cannot use the C++20 coroutine
// wrapper `ovstorage.hpp`. It depends only on `ovstorage.h` and the C++17
// standard library, and it throws nothing itself: every fallible call
// returns a `Status` or a `Result<T>`, so it compiles and behaves the same
// under -fno-exceptions and -fno-rtti. A throwing callback terminates;
// allocation failure inside a completion thunk terminates in every build
// (the thunks are `noexcept`); elsewhere `std::bad_alloc` propagates with
// exceptions enabled and terminates without.
//
// Threading model
//   * Every operation starts an asynchronous C call. The `*_async` methods
//     hand the result to a callback (any callable taking the `Result<T>`:
//     a lambda, move-only captures included, a function pointer, or a
//     `std::function`); the blocking methods wait for that same completion.
//   * A single-result callback fires exactly once: on an ovstorage runtime
//     worker thread, or inline on the caller if the call is rejected before
//     dispatch or root_info_for can answer in memory.
//   * A listing is a stream: its entry callbacks, and the terminal callback
//     of a stream that opened, run on the stream's own pump thread. The
//     terminal can also run on a runtime worker or inline on the caller.
//     The pump pulls the next entry only after the entry callback returns.
//   * A callback must not throw, must not destroy the Stack it was issued
//     on, and must not call a blocking method: that parks a thread the
//     completion may need.
//   * `Stack`/`StackRef` methods are const and safe to call concurrently.
//     Destroying a Stack blocks until every operation in flight has
//     completed and fired its callback; destroying it from inside a
//     callback therefore deadlocks. Destroying it while other threads
//     still issue calls on it is a data race, as for any C++ object.
//
// Ownership, as ovstorage.h specifies it
//   * `Info` owns an `ovstorage_info_t*` delivered by a callback and releases
//     it with `ovstorage_destroy_info`. `InfoView` borrows one (a streamed
//     list entry or the delegate's snapshot) and must not outlive its owner.
//   * `Bytes` owns a read buffer (`ovstorage_destroy_bytes`) plus the `Info`
//     delivered with it.
//   * `LocalDelegate` owns a materialized-file lease
//     (`ovstorage_destroy_local_delegate`): the path stays valid until it is
//     destroyed, and `is_pinned()` says whether the file is pinned for that
//     long or names the live source file.
//   * `List` owns the entries a blocking listing retained (each one an
//     `ovstorage_clone_info` of a streamed entry).
//   * `AccessDecision` owns the `ovstorage_access_decision_t` a check-access
//     callback delivered, `reason` included, and releases it with
//     `ovstorage_clear_access_decision`.
//   * `Registry` owns the registry and every plugin it loaded. Built Stacks
//     keep their own factory references, so a Registry may be destroyed once
//     its Stacks are built.
//   * `SharedStack` owns one exported `OvStoragePlugin_LayerHandle`. It is
//     consumed by `Stack::adopt` (`ovstorage_import_handle`) or by
//     `release()`, and otherwise dropped exactly once through its vtable --
//     unless its vtable header fails the trust test `ovstorage_import_handle`
//     applies, in which case it is abandoned undropped, as import leaves it.
//     The process that exported it must outlive it.
//
// Symbols, and several copies in one process
//   * Everything here lives in `ovstorage_cxx17::OVSTORAGE_CXX17_ABI_NAMESPACE`,
//     an inline namespace spelled `v<MAJOR>_<MINOR>_<PATCH>_abi<ABI>` from
//     `OVSTORAGE_VERSION_*` and `OVSTORAGE_PLUGIN_ABI_VERSION`, the source
//     drop and plugin ABI this header belongs to. Callers spell
//     `ovstorage_cxx17::Stack`; never forward-declare wrapper types yourself.
//   * On GCC and Clang (ELF and Mach-O) that namespace carries
//     `OVSTORAGE_CXX17_VISIBILITY`, `__attribute__((visibility("hidden")))` by
//     default. Every inline function, template instantiation and static
//     local the wrapper emits therefore stays private to the shared library
//     or executable that compiled it, even in a translation unit built with
//     default visibility. Without that, two libraries that each embed their
//     own copy of the C runtime and include this header would export the
//     same weak definitions, and the dynamic loader would bind the second
//     library's wrapper calls to the first library's code and C runtime.
//   * Consequence: wrapper types are hidden types, and each library runs its
//     own copy of their code. Handing a wrapper object to another library is
//     sound only when both reach the same C-runtime copy (the object is plain
//     data over a C handle); across C-runtime copies hand over only
//     `SharedStack::release()`'s `OvStoragePlugin_LayerHandle`. GCC warns
//     (-Wattributes) when a class with default visibility has a field of a
//     wrapper type; build such code with -fvisibility=hidden, as the C
//     source README's section "Embedding ovstorage in a library" asks of
//     every component that embeds ovstorage, or give the class explicit
//     visibility.
//   * Define `OVSTORAGE_CXX17_VISIBILITY` (possibly empty) before including
//     this header to override the attribute, or `OVSTORAGE_CXX17_ABI_NAMESPACE`
//     to choose another inline namespace name. Both must be the same in every
//     translation unit of one library.

#ifndef OVSTORAGE_CXX17_HPP
#define OVSTORAGE_CXX17_HPP

#if defined(_MSVC_LANG)
#if _MSVC_LANG < 201703L
#error "ovstorage_cxx17.hpp requires C++17 or later"
#endif
#elif !defined(__cplusplus) || __cplusplus < 201703L
#error "ovstorage_cxx17.hpp requires C++17 or later"
#endif

#include "ovstorage.h"

#include <algorithm>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <functional>
#include <initializer_list>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <string_view>
#include <system_error>
#include <type_traits>
#include <utility>
#include <vector>

// The inline namespace every wrapper entity lives in: `v<MAJOR>_<MINOR>_<PATCH>_abi<ABI>`
// from `OVSTORAGE_VERSION_*` and `OVSTORAGE_PLUGIN_ABI_VERSION`. Two builds of
// different drops or ABIs never share a mangled name, even when linked into
// one image.
#if !defined(OVSTORAGE_CXX17_ABI_NAMESPACE)
#define OVSTORAGE_CXX17_PASTE_NS_(major, minor, patch, abi) v##major##_##minor##_##patch##_abi##abi
#define OVSTORAGE_CXX17_PASTE_NS(major, minor, patch, abi) OVSTORAGE_CXX17_PASTE_NS_(major, minor, patch, abi)
#if defined(OVSTORAGE_VERSION_MAJOR) && defined(OVSTORAGE_VERSION_MINOR) && defined(OVSTORAGE_VERSION_PATCH)
#define OVSTORAGE_CXX17_ABI_NAMESPACE                                                                         \
    OVSTORAGE_CXX17_PASTE_NS(OVSTORAGE_VERSION_MAJOR, OVSTORAGE_VERSION_MINOR, OVSTORAGE_VERSION_PATCH,      \
                             OVSTORAGE_PLUGIN_ABI_VERSION)
#else
// An `ovstorage.h` without version macros names the namespace by plugin ABI alone.
#define OVSTORAGE_CXX17_ABI_NAMESPACE OVSTORAGE_CXX17_PASTE_NS(x, x, x, OVSTORAGE_PLUGIN_ABI_VERSION)
#endif
#endif

// Visibility of that namespace. Hidden on GCC and Clang outside Windows (where
// a DLL exports only what it declares, and the attribute is not supported).
#if !defined(OVSTORAGE_CXX17_VISIBILITY)
#if (defined(__GNUC__) || defined(__clang__)) && !defined(_WIN32) && !defined(__CYGWIN__)
#define OVSTORAGE_CXX17_VISIBILITY __attribute__((visibility("hidden")))
#else
#define OVSTORAGE_CXX17_VISIBILITY
#endif
#endif

namespace ovstorage_cxx17 {
inline namespace OVSTORAGE_CXX17_ABI_NAMESPACE OVSTORAGE_CXX17_VISIBILITY {

// ---------------------------------------------------------------------------
// Status / Result
// ---------------------------------------------------------------------------

/// The coarse name of a status, spelled as the C host spells the code names it
/// mints. An undeclared value (from a newer library) reports "Unknown"; treat
/// it as `Internal`, per `ovstorage_status_t`.
inline const char* status_name(ovstorage_status_t status) noexcept
{
    switch (status) {
    case OVSTORAGE_STATUS_OK: return "Ok";
    case OVSTORAGE_STATUS_NOT_FOUND: return "NotFound";
    case OVSTORAGE_STATUS_ALREADY_EXISTS: return "AlreadyExists";
    case OVSTORAGE_STATUS_PERMISSION_DENIED: return "PermissionDenied";
    case OVSTORAGE_STATUS_PRECONDITION_FAILED: return "PreconditionFailed";
    case OVSTORAGE_STATUS_CONFLICT: return "Conflict";
    case OVSTORAGE_STATUS_DIRECTORY_NOT_EMPTY: return "DirectoryNotEmpty";
    case OVSTORAGE_STATUS_UNSUPPORTED: return "Unsupported";
    case OVSTORAGE_STATUS_INVALID_ARGUMENT: return "InvalidArgument";
    case OVSTORAGE_STATUS_OBJECT_MODIFIED: return "ObjectModified";
    case OVSTORAGE_STATUS_NO_ROUTE: return "NoRoute";
    case OVSTORAGE_STATUS_TRANSIENT: return "Transient";
    case OVSTORAGE_STATUS_CANCELLED: return "Cancelled";
    case OVSTORAGE_STATUS_INCOMPATIBLE_TYPE: return "IncompatibleType";
    case OVSTORAGE_STATUS_RESOURCE_EXHAUSTED: return "ResourceExhausted";
    case OVSTORAGE_STATUS_PARTIAL_COMPLETION: return "PartialCompletion";
    case OVSTORAGE_STATUS_PLUGIN_REJECTED: return "PluginRejected";
    case OVSTORAGE_STATUS_READ_CAP_EXCEEDED: return "ReadCapExceeded";
    case OVSTORAGE_STATUS_ALREADY_INITIALIZED: return "AlreadyInitialized";
    case OVSTORAGE_STATUS_INTERNAL: return "Internal";
    }
    return "Unknown";
}

/// Outcome of an ovstorage call.
///
/// `code_name` is the machine-readable name the C API supplied, unchanged
/// (as `ovstorage.hpp`'s `Error::code_name()`): the plugin's finer name when
/// there is one (e.g. "NotConfigured" under a coarse `NotFound`), otherwise
/// the C host's coarse status name. The wrapper never renames a C error. A
/// failure the wrapper mints itself carries a name only where the minting
/// call passes one: `Registry::load_plugin_dir` names its directory failures
/// "NotConfigured" as the C host does; every preflight rejection (an empty
/// Stack, a NUL byte or invalid UTF-8 in an input) carries none. The name is
/// also empty for `Ok` and for a C error that carries none.
struct Status {
    ovstorage_status_t code = OVSTORAGE_STATUS_OK;
    std::string code_name;
    std::string message;

    bool ok() const noexcept { return code == OVSTORAGE_STATUS_OK; }

    /// Whether a blind retry might succeed (`ovstorage_is_status_retryable`).
    bool retryable() const noexcept
    {
        return !ok() && ovstorage_is_status_retryable(code);
    }

    /// `code == status`.
    bool is(ovstorage_status_t status) const noexcept { return code == status; }

    /// A change is detected after the operation started:
    /// `code == ObjectModified`.
    bool is_object_modified() const noexcept { return code == OVSTORAGE_STATUS_OBJECT_MODIFIED; }

    /// Object absence, and only that: `code == NotFound` AND
    /// `code_name == "NotFound"`. The coarse `NotFound` status also carries
    /// missing configuration and unknown identities, and a status with no
    /// name says nothing about which; only an error whose code name is
    /// literally "NotFound" is evidence that the object does not exist, so
    /// apply this rule before caching a negative answer. A host minting its
    /// own absence says so: `Status::error(NotFound, msg, "NotFound")`.
    bool is_not_found() const noexcept
    {
        return code == OVSTORAGE_STATUS_NOT_FOUND && code_name == "NotFound";
    }

    /// "NotFound (NotConfigured): message" -- for logs, not for parsing.
    std::string to_string() const
    {
        if (ok()) {
            return "Ok";
        }
        std::string out = status_name(code);
        if (!code_name.empty() && code_name != out) {
            out += " (" + code_name + ")";
        }
        if (!message.empty()) {
            out += ": " + message;
        }
        return out;
    }

    static Status success() { return Status{}; }

    /// A failure minted outside the C API. It carries exactly the code name
    /// given, which is empty by default: pass "NotFound" to make an absence
    /// `is_not_found()`. `Ok` is coerced to `Internal`.
    static Status error(ovstorage_status_t status, std::string text, std::string name = std::string())
    {
        Status out;
        out.code = status == OVSTORAGE_STATUS_OK ? OVSTORAGE_STATUS_INTERNAL : status;
        out.code_name = std::move(name);
        out.message = std::move(text);
        return out;
    }

    /// Status of a failed C completion or call. `error` may be NULL. The
    /// name is `ovstorage_get_error_code_name(error)`, or empty when that is NULL.
    static Status from_c(ovstorage_status_t status, const ovstorage_error_t* error,
                         const char* fallback_message)
    {
        Status out;
        out.code = status;
        if (out.code == OVSTORAGE_STATUS_OK && error != nullptr) {
            out.code = error->code;
        }
        if (out.code == OVSTORAGE_STATUS_OK) {
            // A failure path that carries no code is still a failure.
            out.code = OVSTORAGE_STATUS_INTERNAL;
        }
        const char* name = ovstorage_get_error_code_name(error);
        out.code_name = name != nullptr ? std::string(name) : std::string();
        const char* text = ovstorage_get_error_message(error);
        out.message = text != nullptr && text[0] != '\0'
                          ? std::string(text)
                          : std::string(fallback_message != nullptr ? fallback_message : "");
        return out;
    }
};

namespace detail {

[[noreturn]] inline void fail_fast(const char* what) noexcept
{
    std::fprintf(stderr, "ovstorage_cxx17: %s\n", what);
    std::fflush(stderr);
    std::abort();
}

// Owns an ovstorage_error_t for one synchronous C call and clears it on exit.
struct ErrorSlot {
    ovstorage_error_t error{};
    ErrorSlot() = default;
    ErrorSlot(const ErrorSlot&) = delete;
    ErrorSlot& operator=(const ErrorSlot&) = delete;
    ~ErrorSlot() { ovstorage_clear_error(&error); }
    ovstorage_error_t* get() noexcept { return &error; }
};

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
            return false; // continuation byte or 5+ byte lead
        }
        if (size - i < length) {
            return false; // truncated sequence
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

/// One string bound for the C ABI, named for the message that rejects it.
using NamedInput = std::pair<const char*, std::string_view>;

/// The first input that cannot cross the boundary, and why. Falsey when
/// every input is fine.
struct InputDefect {
    const char* name = nullptr;
    bool not_utf8 = false;

    explicit operator bool() const noexcept { return name != nullptr; }
};

// Every string handed to C passes here: a NUL would truncate it at the
// char* boundary and non-UTF-8 bytes would be refused after the wrapper had
// already handed over any owned handle alongside them.
inline InputDefect invalid_c_input(const NamedInput* first, const NamedInput* last) noexcept
{
    for (; first != last; ++first) {
        if (first->second.find('\0') != std::string_view::npos) {
            return InputDefect{first->first, false};
        }
        if (!valid_utf8(first->second)) {
            return InputDefect{first->first, true};
        }
    }
    return InputDefect{};
}

inline InputDefect invalid_c_input(std::initializer_list<NamedInput> inputs) noexcept
{
    return invalid_c_input(inputs.begin(), inputs.end());
}

inline InputDefect invalid_c_input(const std::vector<NamedInput>& inputs) noexcept
{
    return invalid_c_input(inputs.data(), inputs.data() + inputs.size());
}

inline std::string invalid_c_input_message(InputDefect defect)
{
    return std::string(defect.name) + (defect.not_utf8 ? " is not valid UTF-8, which the C ABI requires"
                                                         : " contains an embedded NUL, which cannot cross the C "
                                                           "ABI's char* boundary");
}

/// `InvalidArgument` with no code name, as every preflight rejection.
inline Status invalid_c_input_status(InputDefect defect)
{
    return Status::error(OVSTORAGE_STATUS_INVALID_ARGUMENT, invalid_c_input_message(defect));
}

// The trust test `ovstorage_import_handle` applies before it will touch an
// exported handle: a non-NULL {state, vtable} whose vtable `struct_size`
// covers this build's whole Layer table. A handle failing it has no
// trustworthy `drop`; import leaves it undisposed, and so does SharedStack.
inline bool layer_handle_trusted(const OvStoragePlugin_LayerHandle& handle) noexcept
{
    return handle.state != nullptr && handle.vtable != nullptr &&
           handle.vtable->struct_size >= sizeof(OvStoragePlugin_LayerVTableV1);
}

// A C handle released by its `ovstorage_*_destroy` function: move-only, and
// NULL after a move.
template <class T, void (*Destroy)(T*)>
struct Destroyer {
    void operator()(T* value) const noexcept { Destroy(value); }
};
template <class T, void (*Destroy)(T*)>
using Owned = std::unique_ptr<T, Destroyer<T, Destroy>>;

} // namespace detail

/// A value or the `Status` that explains its absence. `value()` on a failed
/// Result is a programming error and aborts (it does not throw).
template <class T>
class Result {
public:
    Result(T held) : value_(std::move(held)) {}

    Result(Status failure) : status_(std::move(failure))
    {
        if (status_.ok()) {
            status_ = Status::error(OVSTORAGE_STATUS_INTERNAL,
                                    "a failed Result was built from an Ok status");
        }
    }

    bool ok() const noexcept { return value_.has_value(); }
    explicit operator bool() const noexcept { return ok(); }

    /// `Ok` when `ok()`; otherwise the failure.
    const Status& status() const& noexcept { return status_; }
    Status take_status() && { return std::move(status_); }

    T& value() &
    {
        require();
        return *value_;
    }
    const T& value() const&
    {
        require();
        return *value_;
    }
    T&& value() &&
    {
        require();
        return std::move(*value_);
    }
    T* operator->() { return &value(); }
    const T* operator->() const { return &value(); }
    T& operator*() & { return value(); }
    const T& operator*() const& { return value(); }

private:
    void require() const noexcept
    {
        if (!value_.has_value()) {
            detail::fail_fast("Result::value() called on a failed Result");
        }
    }

    Status status_;
    std::optional<T> value_;
};

// ---------------------------------------------------------------------------
// Object snapshots
// ---------------------------------------------------------------------------

class Info;

/// Borrowed read-only view of an `ovstorage_info_t`. Valid only while the
/// snapshot's owner lives. Accessors on an empty view return empty values.
class InfoView {
public:
    InfoView() noexcept = default;
    explicit InfoView(const ovstorage_info_t* borrowed) noexcept : raw_(borrowed) {}

    bool valid() const noexcept { return raw_ != nullptr; }
    explicit operator bool() const noexcept { return valid(); }
    const ovstorage_info_t* raw() const noexcept { return raw_; }

    std::string address() const { return str(raw_ ? raw_->address : nullptr); }
    /// The object kind, or `std::nullopt` on an empty view, so a `switch` on
    /// it cannot take a missing entry (`List::info` out of range, say) for a
    /// file. `is_file()` and `is_directory()` are both false on an empty view.
    std::optional<ovstorage_object_kind_t> kind() const noexcept
    {
        if (raw_) {
            return raw_->kind;
        }
        return std::nullopt;
    }
    bool is_file() const noexcept { return raw_ && raw_->kind == OVSTORAGE_OBJECT_KIND_FILE; }
    bool is_directory() const noexcept { return raw_ && raw_->kind != OVSTORAGE_OBJECT_KIND_FILE; }
    std::optional<std::uint64_t> size() const noexcept
    {
        if (raw_ && raw_->has_size) {
            return raw_->size;
        }
        return std::nullopt;
    }
    std::optional<std::uint64_t> mtime_unix_nanos() const noexcept
    {
        if (raw_ && raw_->has_mtime_unix_nanos) {
            return raw_->mtime_unix_nanos;
        }
        return std::nullopt;
    }
    std::optional<std::string> etag() const { return opt(raw_ ? raw_->etag : nullptr); }
    /// `UNSPECIFIED` must be treated as `WEAK` for trust decisions.
    ovstorage_etag_strength_t etag_strength() const noexcept
    {
        return raw_ ? raw_->etag_strength : OVSTORAGE_ETAG_STRENGTH_UNSPECIFIED;
    }
    bool etag_is_strong() const noexcept
    {
        return etag_strength() == OVSTORAGE_ETAG_STRENGTH_STRONG;
    }
    std::optional<std::string> version() const { return opt(raw_ ? raw_->version : nullptr); }
    /// The pin naming this version, when the backend supplied one (ask for it
    /// with `StatOptions::versioned_address`: `stat(address, {false, true})`).
    /// A write or copy result may carry the pin of the version that operation
    /// created. `std::nullopt` there means only that the result supplies no
    /// known pin. It does not establish that the object is unversioned, and a
    /// later `stat` reports the version current at that time, which another
    /// writer may have created.
    std::optional<std::string> versioned_address() const
    {
        return opt(raw_ ? raw_->versioned_address : nullptr);
    }
    std::optional<std::string> modified_by() const
    {
        return opt(raw_ ? raw_->modified_by : nullptr);
    }
    std::vector<std::pair<std::string, std::string>> user_metadata() const
    {
        std::vector<std::pair<std::string, std::string>> out;
        if (raw_ != nullptr) {
            out.reserve(raw_->user_metadata_len);
            for (std::size_t i = 0; i < raw_->user_metadata_len; ++i) {
                out.emplace_back(str(raw_->user_metadata[i].key),
                                 str(raw_->user_metadata[i].value));
            }
        }
        return out;
    }
    /// The caller's permissions on this object, reported only by backends
    /// whose `populates_effective_permissions_on_stat` capability is true.
    /// `std::nullopt` is "not reported", which is not "nothing permitted".
    std::optional<ovstorage_access_ops_t> effective_permissions() const noexcept
    {
        if (raw_ && raw_->has_effective_permissions) {
            return raw_->effective_permissions;
        }
        return std::nullopt;
    }

    /// Deep copy into an independently owned snapshot (empty on failure).
    inline Info clone() const;

protected:
    static std::string str(const char* s) { return s != nullptr ? std::string(s) : std::string(); }
    static std::optional<std::string> opt(const char* s)
    {
        if (s == nullptr) {
            return std::nullopt;
        }
        return std::string(s);
    }

    const ovstorage_info_t* raw_ = nullptr;
};

/// Owned `ovstorage_info_t*` (released with `ovstorage_destroy_info`). Move-only.
class Info : public InfoView {
public:
    Info() noexcept = default;
    /// Adopts an independently owned snapshot (a callback's `info`, or the
    /// result of `ovstorage_clone_info`). Never a streamed list entry or a
    /// delegate's.
    explicit Info(ovstorage_info_t* owned) noexcept : InfoView(owned), owned_(owned) {}
    Info(const Info&) = delete;
    Info& operator=(const Info&) = delete;
    Info(Info&& other) noexcept : InfoView(other.owned_), owned_(other.release()) {}
    Info& operator=(Info&& other) noexcept
    {
        if (this != &other) {
            reset(other.release());
        }
        return *this;
    }
    ~Info() { ovstorage_destroy_info(owned_); }

    void reset(ovstorage_info_t* owned = nullptr) noexcept
    {
        ovstorage_destroy_info(owned_);
        owned_ = owned;
        raw_ = owned;
    }
    ovstorage_info_t* release() noexcept
    {
        ovstorage_info_t* out = owned_;
        owned_ = nullptr;
        raw_ = nullptr;
        return out;
    }

private:
    ovstorage_info_t* owned_ = nullptr;
};

inline Info InfoView::clone() const
{
    return Info(raw_ ? ovstorage_clone_info(raw_) : nullptr);
}

/// Owned read buffer (`ovstorage_destroy_bytes`) plus the `Info` the read
/// delivered with it (empty when the backend supplied none). Move-only.
class Bytes {
public:
    Bytes() noexcept = default;
    explicit Bytes(ovstorage_bytes_t owned, ovstorage_info_t* snapshot = nullptr) noexcept
        : bytes_(owned), info_(snapshot)
    {
    }
    Bytes(const Bytes&) = delete;
    Bytes& operator=(const Bytes&) = delete;
    Bytes(Bytes&& other) noexcept : bytes_(other.bytes_), info_(std::move(other.info_))
    {
        other.bytes_ = ovstorage_bytes_t{};
    }
    Bytes& operator=(Bytes&& other) noexcept
    {
        if (this != &other) {
            ovstorage_destroy_bytes(&bytes_);
            bytes_ = other.bytes_;
            other.bytes_ = ovstorage_bytes_t{};
            info_ = std::move(other.info_);
        }
        return *this;
    }
    ~Bytes() { ovstorage_destroy_bytes(&bytes_); }

    const std::uint8_t* data() const noexcept { return bytes_.data; }
    std::size_t size() const noexcept { return bytes_.len; }
    bool empty() const noexcept { return bytes_.len == 0; }
    const std::uint8_t* begin() const noexcept { return bytes_.data; }
    /// `begin()` itself when empty: no arithmetic on a null pointer.
    const std::uint8_t* end() const noexcept { return bytes_.len == 0 ? bytes_.data : bytes_.data + bytes_.len; }
    std::string_view view() const noexcept
    {
        return bytes_.len == 0 ? std::string_view()
                               : std::string_view(reinterpret_cast<const char*>(bytes_.data), bytes_.len);
    }
    std::vector<std::uint8_t> to_vector() const { return std::vector<std::uint8_t>(begin(), end()); }

    const Info& info() const noexcept { return info_; }
    Info take_info() noexcept { return std::move(info_); }
    /// Hands the raw buffer to the caller, who must `ovstorage_destroy_bytes` it.
    ovstorage_bytes_t release() noexcept
    {
        ovstorage_bytes_t out = bytes_;
        bytes_ = ovstorage_bytes_t{};
        return out;
    }

private:
    ovstorage_bytes_t bytes_{};
    Info info_;
};

/// What `read_into` wrote into the caller's buffer: the payload's length and
/// the `Info` delivered with the read.
struct ReadInto {
    std::size_t bytes_written = 0;
    Info info;
};

/// Owned local-file lease from `read_local_file`. The path and the borrowed
/// `info()` stay valid until this object is destroyed; destroying it releases
/// the lease exactly once. Move-only.
class LocalDelegate {
public:
    LocalDelegate() noexcept = default;
    explicit LocalDelegate(ovstorage_local_delegate_t* owned) noexcept : delegate_(owned) {}

    bool valid() const noexcept { return delegate_ != nullptr; }
    explicit operator bool() const noexcept { return valid(); }
    std::string path() const
    {
        const char* p = ovstorage_get_local_delegate_path(delegate_.get());
        return p != nullptr ? std::string(p) : std::string();
    }
    /// Borrowed snapshot delivered with the path; do not outlive `*this`.
    InfoView info() const noexcept { return InfoView(ovstorage_get_local_delegate_info(delegate_.get())); }
    /// Whether the producer attached a lease: the file at `path()` is then
    /// left unchanged by ovstorage, and may be mapped read-only, until
    /// `*this` is destroyed. The one exception is a `hub_cache` lease a hub
    /// reconnect dropped and that could not be re-acquired (logged at warn
    /// and counted in `ovstorage_hub_cache_lease_lost_total`): this still
    /// reports true, but the hub may evict the file. False means the path
    /// names the live source file (see `ovstorage_local_delegate_t` in
    /// ovstorage.h).
    bool is_pinned() const noexcept { return ovstorage_is_local_delegate_pinned(delegate_.get()); }
    const ovstorage_local_delegate_t* raw() const noexcept { return delegate_.get(); }
    ovstorage_local_delegate_t* release() noexcept { return delegate_.release(); }

private:
    detail::Owned<ovstorage_local_delegate_t, ovstorage_destroy_local_delegate> delegate_;
};

/// Owned `ovstorage_root_info_t*`: the route an address resolves to. Move-only.
class RootInfo {
public:
    RootInfo() noexcept = default;
    explicit RootInfo(ovstorage_root_info_t* owned) noexcept : info_(owned) {}

    bool valid() const noexcept { return info_ != nullptr; }
    const ovstorage_root_info_t* raw() const noexcept { return info_.get(); }
    std::string root() const { return info_ && info_->root ? info_->root : ""; }
    std::string layer_kind() const { return info_ && info_->layer_kind ? info_->layer_kind : ""; }
    std::optional<std::string> owning_target() const
    {
        if (!info_ || info_->owning_target == nullptr) {
            return std::nullopt;
        }
        return std::string(info_->owning_target);
    }
    /// Flat capability bits (a zeroed struct for an empty RootInfo).
    const ovstorage_capabilities_t& capabilities() const noexcept
    {
        static const ovstorage_capabilities_t kNone{};
        return info_ ? info_->capabilities : kNone;
    }
    ovstorage_range_read_strategy_t range_read_strategy() const noexcept
    {
        return info_ ? info_->range_read_strategy : OVSTORAGE_RANGE_READ_STRATEGY_UNSUPPORTED;
    }
    /// The services associated with this root, borrowed from it; filter by
    /// `transport` and `kind`. `services_size()` entries, NULL when none.
    const ovstorage_service_entry_t* services() const noexcept
    {
        return info_ ? info_->services : nullptr;
    }
    std::size_t services_size() const noexcept { return info_ ? info_->services_len : 0; }
    /// When the provider last obtained `services()`, in nanoseconds since
    /// the Unix epoch; 0 when it never did.
    std::uint64_t services_refreshed_at_unix_nanos() const noexcept
    {
        return info_ ? info_->services_refreshed_at_unix_nanos : 0;
    }
    /// True when a whole-object read of this root serves the object's own
    /// bytes in place, so the delegate a read hands back names the source
    /// file and a cache in front of the route has nothing to hold. Reported
    /// by the producer, never inferred, and false for a brokered or remote
    /// route.
    bool reads_in_place() const noexcept { return info_ && info_->reads_in_place; }
    /// True when addresses match this root with ASCII case folding, as its
    /// provider reports it.
    bool case_insensitive() const noexcept { return info_ && info_->case_insensitive; }

private:
    detail::Owned<ovstorage_root_info_t, ovstorage_destroy_root_info> info_;
};

/// Owned `ovstorage_root_info_list_t*` snapshot. Items are borrowed from the
/// list: read them through `at()`, never wrap one in a `RootInfo`. Move-only.
class RootInfoList {
public:
    RootInfoList() noexcept = default;
    explicit RootInfoList(ovstorage_root_info_list_t* owned) noexcept : list_(owned) {}

    std::size_t size() const noexcept { return list_ ? list_->len : 0; }
    const ovstorage_root_info_t* at(std::size_t index) const noexcept
    {
        return index < size() ? &list_->items[index] : nullptr;
    }
    const ovstorage_root_info_list_t* raw() const noexcept { return list_.get(); }

private:
    detail::Owned<ovstorage_root_info_list_t, ovstorage_destroy_root_info_list> list_;
};

/// Owned connection-watch event. Move-only: move from the callback's
/// reference to retain the event. Payload pointers borrow from this value;
/// removal strings are copied from the C callback's borrowed frame.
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

    ovstorage_connection_change_kind_t kind() const noexcept { return kind_; }
    const ovstorage_connection_list_t* snapshot() const noexcept { return snapshot_.get(); }
    const ovstorage_connection_t* connection() const noexcept { return connection_.get(); }
    const std::string& removed_id() const noexcept { return removed_id_; }
    const std::optional<std::string>& removed_owning_target() const noexcept { return removed_owning_target_; }

private:
    ovstorage_connection_change_kind_t kind_;
    detail::Owned<ovstorage_connection_list_t, ovstorage_destroy_connection_list> snapshot_;
    detail::Owned<ovstorage_connection_t, ovstorage_destroy_connection> connection_;
    std::string removed_id_;
    std::optional<std::string> removed_owning_target_;
};

/// Owned verdict of `check_access` (`ovstorage_access_decision_t`): whether
/// every requested operation is permitted, which requested operations the
/// backend denied, and its reason when it gave one. `reason` is released
/// with `ovstorage_clear_access_decision` exactly once. Move-only.
class AccessDecision {
public:
    AccessDecision() noexcept = default;
    /// Adopts the decision a check-access callback delivered, `reason`
    /// included.
    explicit AccessDecision(ovstorage_access_decision_t owned) noexcept : decision_(owned) {}
    AccessDecision(const AccessDecision&) = delete;
    AccessDecision& operator=(const AccessDecision&) = delete;
    AccessDecision(AccessDecision&& other) noexcept : decision_(other.release()) {}
    AccessDecision& operator=(AccessDecision&& other) noexcept
    {
        if (this != &other) {
            ovstorage_clear_access_decision(&decision_);
            decision_ = other.release();
        }
        return *this;
    }
    ~AccessDecision() { ovstorage_clear_access_decision(&decision_); }

    /// Every requested operation is permitted.
    bool allowed() const noexcept { return decision_.allowed; }
    /// The requested operations the backend denied; all false when `allowed()`.
    ovstorage_access_ops_t denied_ops() const noexcept { return decision_.denied_ops; }
    /// The backend's explanation, when it gave one.
    std::optional<std::string> reason() const
    {
        if (decision_.reason == nullptr) {
            return std::nullopt;
        }
        return std::string(decision_.reason);
    }
    const ovstorage_access_decision_t& raw() const noexcept { return decision_; }
    /// Hands the raw decision to the caller, who must
    /// `ovstorage_clear_access_decision` it.
    ovstorage_access_decision_t release() noexcept
    {
        ovstorage_access_decision_t out = decision_;
        decision_ = ovstorage_access_decision_t{};
        return out;
    }

private:
    ovstorage_access_decision_t decision_{};
};

// ---------------------------------------------------------------------------
// Options
// ---------------------------------------------------------------------------

/// Cancellation for the operations that take one. Cancelling completes every
/// pending and later operation handed this token with `Cancelled`; a listing
/// ends between entries. The token is cloned into each operation, so it may
/// be destroyed once the calls that received it have returned. Move-only.
class CancelToken {
public:
    CancelToken() : token_(ovstorage_create_cancel_token()) {}

    bool valid() const noexcept { return token_ != nullptr; }
    /// Callable from any thread, including from inside a list entry callback.
    void cancel() const noexcept { ovstorage_request_cancellation(token_.get()); }
    bool is_cancelled() const noexcept { return ovstorage_is_cancellation_requested(token_.get()); }
    const ovstorage_cancel_token_t* raw() const noexcept { return token_.get(); }

private:
    detail::Owned<ovstorage_cancel_token_t, ovstorage_destroy_cancel_token> token_;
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

/// Stat options (`ovstorage_stat_options_t`).
struct StatOptions {
    InfoFields fields = InfoFields::none;
    /// Ask for `Info::versioned_address()` even when it costs extra work.
    bool versioned_address = false;
};

/// Read options. No range reads the whole object. A range end needs a start;
/// an end before its start is refused.
///
/// `if_match_etag` pins the read to the etag `stat` or `write` returned: a
/// stale etag completes with `PreconditionFailed`
/// (`Status::is(OVSTORAGE_STATUS_PRECONDITION_FAILED)`) and hands back no bytes.
/// Refused identity preconditions use the same code on every mutating verb.
/// `ObjectModified` is reserved for a change detected after the operation
/// started. An engaged empty etag is passed through and refused by ovstorage with
/// `InvalidArgument`, never read as "no precondition"; `std::nullopt` is the
/// unpinned read.
struct ReadOptions {
    std::optional<std::uint64_t> range_start;
    std::optional<std::uint64_t> range_end_inclusive;
    std::optional<std::string> if_match_etag;

    /// `[offset, offset + length)` as an inclusive range. A zero length is
    /// refused rather than widened to a whole-object read, as is a window that
    /// would wrap past UINT64_MAX.
    static Result<ReadOptions> window(std::uint64_t offset, std::uint64_t length)
    {
        if (length == 0) {
            return Status::error(OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                 "a range read needs a non-zero length");
        }
        if (length - 1 > UINT64_MAX - offset) {
            return Status::error(OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                 "range read offset + length overflows uint64");
        }
        return range(offset, length);
    }

    /// `[offset, offset + length)` for a range the caller has already
    /// validated: the unchecked form of `window()`. Precondition: `length`
    /// is non-zero and `offset + length - 1` does not wrap. A violation is a
    /// programming error and aborts; it is never widened to a whole-object
    /// read.
    static ReadOptions range(std::uint64_t offset, std::uint64_t length) noexcept
    {
        if (length == 0 || length - 1 > UINT64_MAX - offset) {
            detail::fail_fast("ReadOptions::range: zero length, or offset + length overflows uint64");
        }
        ReadOptions out;
        out.range_start = offset;
        out.range_end_inclusive = offset + (length - 1);
        return out;
    }
};

/// Write options. `no_overwrite` and `if_match_etag` are mutually exclusive
/// (ovstorage refuses both with `InvalidArgument`). `checkpoint_message`
/// annotates the version the write creates, as
/// `ovstorage_write_options_t::checkpoint_message` describes; an empty string is
/// sent as an empty message.
struct WriteOptions {
    bool no_overwrite = false;
    std::optional<std::string> if_match_etag;
    std::optional<std::uint64_t> size_hint;
    std::optional<std::string> checkpoint_message;
};

/// List options (`ovstorage_list_options_t`). The defaults list the immediate
/// children with basic metadata.
struct ListOptions {
    bool recursive = false;
    InfoFields fields = InfoFields::none;
    /// Ask for `Info::versioned_address()` on every entry even when the
    /// listing costs extra work.
    bool versioned_address = false;
};

/// A listing collected from the entry stream: the entries retained so far
/// and whether the stream still had more when the requested bound was
/// reached. There is no continuation token; a truncated listing is a prefix
/// of the directory, never the whole of it, and `list_async` is the way to
/// observe every entry without buffering. Move-only.
namespace detail {
struct ListState;
inline void list_collect_entry(ListState& state, const ovstorage_info_t* entry) noexcept;
} // namespace detail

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
        return index < items_.size() ? items_[index].address() : std::string();
    }

    /// Borrowed view of one entry; valid while this List owns it.
    InfoView info(std::size_t index) const noexcept
    {
        return index < items_.size() ? static_cast<const InfoView&>(items_[index]) : InfoView();
    }

    /// Take ownership of the collected entries.
    std::vector<Info> take() noexcept { return std::move(items_); }

private:
    // Only the wrapper's own collector grows or truncates a List.
    friend void detail::list_collect_entry(detail::ListState& state, const ovstorage_info_t* entry) noexcept;
    void push(Info entry) { items_.push_back(std::move(entry)); }
    void mark_truncated() noexcept { truncated_ = true; }

    std::vector<Info> items_;
    bool truncated_ = false;
};

// ---------------------------------------------------------------------------
// Registry / StackConfig
// ---------------------------------------------------------------------------

/// Options for `Registry::load_plugin_dir`.
struct PluginDirOptions {
    /// Load plugins that declare themselves `test_only`.
    bool allow_test_plugins = false;
    /// A plugin the host refuses by policy (`PluginRejected`, e.g. a
    /// `test_only` plugin when those are not allowed) is recorded in
    /// `Registry::skipped()` instead of failing the directory. Release plugin
    /// directories ship a test-only plugin, so this defaults to true.
    bool skip_rejected = true;
};

/// Owned registry plus every plugin loaded into it. Move-only.
class Registry {
public:
    Registry() noexcept = default;
    Registry(const Registry&) = delete;
    Registry& operator=(const Registry&) = delete;
    Registry(Registry&& other) noexcept
        : registry_(other.registry_),
          plugins_(std::move(other.plugins_)),
          loaded_(std::move(other.loaded_)),
          skipped_(std::move(other.skipped_))
    {
        other.registry_ = nullptr;
        other.plugins_.clear();
    }
    Registry& operator=(Registry&& other) noexcept
    {
        if (this != &other) {
            destroy();
            registry_ = other.registry_;
            plugins_ = std::move(other.plugins_);
            loaded_ = std::move(other.loaded_);
            skipped_ = std::move(other.skipped_);
            other.registry_ = nullptr;
            other.plugins_.clear();
        }
        return *this;
    }
    ~Registry() { destroy(); }

    /// A registry seeded with the built-in factories (the `file` backend).
    static Result<Registry> create()
    {
        Registry out;
        out.registry_ = ovstorage_create_registry();
        if (out.registry_ == nullptr) {
            return Status::error(OVSTORAGE_STATUS_INTERNAL, "ovstorage_create_registry failed");
        }
        return Result<Registry>(std::move(out));
    }

    bool valid() const noexcept { return registry_ != nullptr; }

    /// Load one plugin cdylib (`path` is UTF-8) and register every kind it
    /// advertises. Its init code runs here: only load trusted libraries.
    Status load_plugin(const std::string& path, bool allow_test_plugins = false)
    {
        if (registry_ == nullptr) {
            return Status::error(OVSTORAGE_STATUS_INVALID_ARGUMENT, "Registry is empty (moved-from)");
        }
        if (detail::InputDefect bad = detail::invalid_c_input({{"plugin path", path}})) {
            return detail::invalid_c_input_status(bad);
        }
        detail::ErrorSlot error;
        ovstorage_plugin_t* plugin = nullptr;
        ovstorage_status_t status =
            ovstorage_load_plugin(path.c_str(), allow_test_plugins, &plugin, error.get());
        if (status != OVSTORAGE_STATUS_OK) {
            Status out = Status::from_c(status, error.get(), "load failed");
            out.message = "load ovstorage plugin '" + path + "': " + out.message;
            return out;
        }
        plugins_.push_back(plugin);
        status = ovstorage_add_plugin_to_registry(registry_, plugin, error.get());
        if (status != OVSTORAGE_STATUS_OK) {
            Status out = Status::from_c(status, error.get(), "register failed");
            out.message = "register ovstorage plugin '" + path + "': " + out.message;
            return out;
        }
        loaded_.push_back(path);
        return Status::success();
    }

    /// Load every `libovstorage_plugin_*.so` (`.dylib` on macOS,
    /// `ovstorage_plugin_*.dll` on Windows) in `dir` (UTF-8), in sorted
    /// name order. The directory is a native-code trust boundary. Stops at
    /// the first failure (plugins before it stay registered). A directory
    /// with no plugin libraries is an error (`NotFound`/"NotConfigured"),
    /// not an empty registry, and one whose every plugin was refused by
    /// policy fails with `PluginRejected`, the refusals in `skipped()`.
    Status load_plugin_dir(const std::string& dir, const PluginDirOptions& options = {})
    {
        namespace fs = std::filesystem;
        if (detail::InputDefect bad = detail::invalid_c_input({{"plugin directory", dir}})) {
            return detail::invalid_c_input_status(bad);
        }
        std::error_code ec;
        const fs::path root = path_from_utf8(dir);
        if (!fs::is_directory(root, ec) || ec) {
            return Status::error(OVSTORAGE_STATUS_NOT_FOUND,
                                 "ovstorage plugin directory is not readable: " + dir +
                                     (ec ? ": " + ec.message() : std::string()),
                                 "NotConfigured");
        }
        std::vector<std::string> paths;
        fs::directory_iterator it(root, ec);
        for (; !ec && it != fs::directory_iterator(); it.increment(ec)) {
            const std::string name = path_to_utf8(it->path().filename());
            std::error_code file_ec;
            if (is_plugin_library_name(name) && it->is_regular_file(file_ec) && !file_ec) {
                paths.push_back(path_to_utf8(it->path()));
            }
        }
        if (ec) {
            return Status::error(OVSTORAGE_STATUS_NOT_FOUND,
                                 "enumerate ovstorage plugin directory '" + dir + "': " + ec.message(),
                                 "NotConfigured");
        }
        if (paths.empty()) {
            return Status::error(OVSTORAGE_STATUS_NOT_FOUND,
                                 "ovstorage plugin directory has no plugin libraries: " + dir,
                                 "NotConfigured");
        }
        std::sort(paths.begin(), paths.end());
        std::size_t loaded_count = 0;
        for (const std::string& path : paths) {
            Status status = load_plugin(path, options.allow_test_plugins);
            if (status.code == OVSTORAGE_STATUS_PLUGIN_REJECTED && options.skip_rejected) {
                skipped_.emplace_back(path, std::move(status));
                continue;
            }
            if (!status.ok()) {
                return status;
            }
            ++loaded_count;
        }
        if (loaded_count == 0) {
            return Status::error(OVSTORAGE_STATUS_PLUGIN_REJECTED,
                                 "every plugin in '" + dir + "' was refused by policy");
        }
        return Status::success();
    }

    /// Paths loaded and registered, in load order.
    const std::vector<std::string>& loaded() const noexcept { return loaded_; }
    /// Plugins `load_plugin_dir` skipped by policy, with the refusal.
    const std::vector<std::pair<std::string, Status>>& skipped() const noexcept { return skipped_; }

    const ovstorage_registry_t* raw() const noexcept { return registry_; }
    ovstorage_registry_t* raw() noexcept { return registry_; }

    static bool is_plugin_library_name(const std::string& name)
    {
#if defined(_WIN32)
        const std::string prefix = "ovstorage_plugin_";
        const std::string suffix = ".dll";
#elif defined(__APPLE__)
        const std::string prefix = "libovstorage_plugin_";
        const std::string suffix = ".dylib";
#else
        const std::string prefix = "libovstorage_plugin_";
        const std::string suffix = ".so";
#endif
        return name.size() > prefix.size() + suffix.size() &&
               name.compare(0, prefix.size(), prefix) == 0 &&
               name.compare(name.size() - suffix.size(), suffix.size(), suffix) == 0;
    }

private:
    // UTF-8 in both directions, whatever the platform's native path encoding.
    //
    // The gate is the language macro `__cpp_char8_t`, not the library's
    // `__cpp_lib_char8_t`: libstdc++ (`_GLIBCXX_USE_CHAR8_T`), libc++ and the
    // MSVC STL all switch `path`'s char8_t support (the char8_t range
    // constructor, `u8string()`'s return type) on the language macro, so
    // `-std=c++17 -fchar8_t` and `-std=c++20 -fno-char8_t` both match, while
    // libstdc++ defines `__cpp_lib_char8_t` only from C++20.
    static std::filesystem::path path_from_utf8(const std::string& utf8)
    {
#if defined(__cpp_char8_t)
        return std::filesystem::path(
            std::u8string_view(reinterpret_cast<const char8_t*>(utf8.data()), utf8.size()));
#else
        // C++20 without char8_t has no deprecation-free spelling of a UTF-8 path.
#if defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
#elif defined(_MSC_VER)
#pragma warning(push)
#pragma warning(disable : 4996)
#endif
        return std::filesystem::u8path(utf8);
#if defined(__GNUC__)
#pragma GCC diagnostic pop
#elif defined(_MSC_VER)
#pragma warning(pop)
#endif
#endif
    }
    static std::string path_to_utf8(const std::filesystem::path& path)
    {
        // `u8string()` returns std::u8string with char8_t and std::string
        // without; the same bytes either way, so this direction needs no gate.
        const auto text = path.u8string();
        return std::string(reinterpret_cast<const char*>(text.data()), text.size());
    }

    void destroy() noexcept
    {
        // Registries and Stacks hold their own factory references, so the
        // order is not load-bearing; registry first mirrors creation order.
        ovstorage_destroy_registry(registry_);
        registry_ = nullptr;
        for (ovstorage_plugin_t* plugin : plugins_) {
            ovstorage_destroy_plugin(plugin);
        }
        plugins_.clear();
    }

    ovstorage_registry_t* registry_ = nullptr;
    std::vector<ovstorage_plugin_t*> plugins_;
    std::vector<std::string> loaded_;
    std::vector<std::pair<std::string, Status>> skipped_;
};

/// Owned, reusable parsed `[ovstorage]` configuration. Move-only.
class StackConfig {
public:
    StackConfig() noexcept = default;
    explicit StackConfig(ovstorage_stack_config_t* owned) noexcept : config_(owned) {}

    /// Parse a TOML document. No `OVSTORAGE__` environment overlay.
    static Result<StackConfig> from_toml_str(const std::string& toml)
    {
        if (detail::InputDefect bad = detail::invalid_c_input({{"toml", toml}})) {
            return detail::invalid_c_input_status(bad);
        }
        return load([&](ovstorage_stack_config_t** out, ovstorage_error_t* error) {
            return ovstorage_create_stack_config_from_toml_string(toml.c_str(), out, error);
        });
    }

    /// Load a TOML file (`path` is UTF-8) and apply the `OVSTORAGE__`
    /// environment overlay.
    static Result<StackConfig> from_toml_path(const std::string& path)
    {
        if (detail::InputDefect bad = detail::invalid_c_input({{"config path", path}})) {
            return detail::invalid_c_input_status(bad);
        }
        return load([&](ovstorage_stack_config_t** out, ovstorage_error_t* error) {
            return ovstorage_create_stack_config_from_toml_path(path.c_str(), out, error);
        });
    }

    /// `./ovstorage.toml`, then the XDG user config (with the `OVSTORAGE__`
    /// overlay). Success with `std::nullopt` means neither file exists; a
    /// failure is a load or parse error of a file that does. The host-level
    /// `OVSTORAGE_CONFIG` selection is the caller's to resolve.
    static Result<std::optional<StackConfig>> from_default_path()
    {
        detail::ErrorSlot error;
        ovstorage_stack_config_t* config = nullptr;
        const ovstorage_status_t status = ovstorage_create_stack_config_from_default_path(&config, error.get());
        if (status != OVSTORAGE_STATUS_OK) {
            ovstorage_destroy_stack_config(config);
            return Status::from_c(status, error.get(), "load default ovstorage StackConfig failed");
        }
        if (config == nullptr) {
            return std::optional<StackConfig>();
        }
        return std::optional<StackConfig>(StackConfig(config));
    }

    bool valid() const noexcept { return config_ != nullptr; }
    const ovstorage_stack_config_t* raw() const noexcept { return config_.get(); }

private:
    template <class Loader>
    static Result<StackConfig> load(Loader&& loader)
    {
        detail::ErrorSlot error;
        ovstorage_stack_config_t* config = nullptr;
        const ovstorage_status_t status = loader(&config, error.get());
        if (status != OVSTORAGE_STATUS_OK) {
            ovstorage_destroy_stack_config(config);
            return Status::from_c(status, error.get(), "load ovstorage StackConfig failed");
        }
        if (config == nullptr) {
            return Status::error(OVSTORAGE_STATUS_INTERNAL, "StackConfig loader returned no config");
        }
        return StackConfig(config);
    }

    detail::Owned<ovstorage_stack_config_t, ovstorage_destroy_stack_config> config_;
};

// ---------------------------------------------------------------------------
// Completion plumbing
// ---------------------------------------------------------------------------

namespace detail {

// One-shot rendezvous for the blocking methods: the waiter parks until the
// single completion fires.
template <class T>
class CompletionSlot {
public:
    void set(T value)
    {
        // Notify under the mutex: the slot lives on the waiter's stack, which
        // may unwind as soon as the waiter observes the value.
        std::lock_guard<std::mutex> lock(mutex_);
        value_.emplace(std::move(value));
        cv_.notify_one();
    }
    T wait()
    {
        std::unique_lock<std::mutex> lock(mutex_);
        cv_.wait(lock, [this] { return value_.has_value(); });
        return std::move(*value_);
    }

private:
    std::mutex mutex_;
    std::condition_variable cv_;
    std::optional<T> value_;
};

template <class T>
using Callback = std::function<void(Result<T>)>;

template <class F>
struct is_std_function : std::false_type {};
template <class R, class... Args>
struct is_std_function<std::function<R(Args...)>> : std::true_type {};

// A callback whose result is discarded: an empty std::function or a NULL
// function pointer. Any other callable is invoked.
template <class F>
inline bool callback_empty(const F& callback) noexcept
{
    if constexpr (is_std_function<F>::value) {
        return !callback;
    } else if constexpr (std::is_pointer_v<F>) {
        return callback == nullptr;
    } else {
        (void)callback;
        return false;
    }
}

// What an async method accepts as its callback for `Result<T>`: anything
// invocable as an lvalue with a `Result<T>`, both as passed and once decayed,
// and constructible into the operation's heap state from how it was passed.
// An lvalue of a move-only lambda, or a const lvalue of a mutable one, falls
// through to the `std::function` overload instead.
template <class F, class T>
using EnableIfCallback =
    std::enable_if_t<std::is_invocable_v<std::decay_t<F>&, Result<T>> && std::is_invocable_v<F&, Result<T>> &&
                         std::is_constructible_v<std::decay_t<F>, F&&> &&
                         std::is_move_constructible_v<std::decay_t<F>>,
                     int>;

// Heap state for one in-flight operation (the C user_data): the callback
// itself, not a std::function around it, so one allocation per operation.
template <class T, class F>
struct Pending {
    F callback;
};

template <class T, class F>
inline Pending<T, std::decay_t<F>>* make_pending(F&& callback)
{
    return new Pending<T, std::decay_t<F>>{std::forward<F>(callback)};
}

template <class T, class F>
inline void finish(void* user_data, Result<T>&& result) noexcept
{
    std::unique_ptr<Pending<T, F>> pending(static_cast<Pending<T, F>*>(user_data));
    if (!callback_empty(pending->callback)) {
        pending->callback(std::move(result));
    }
}

inline bool succeeded(ovstorage_status_t status, const ovstorage_error_t* error) noexcept
{
    return status == OVSTORAGE_STATUS_OK && error == nullptr;
}

// C completions, one instantiation per callback type F. Each takes ownership
// of what it is handed before deciding anything, so every payload is
// released exactly once on every path.
template <class F>
inline void on_info(ovstorage_status_t status, ovstorage_info_t* info, const ovstorage_error_t* error,
                    void* user_data) noexcept
{
    Info owned(info);
    if (!succeeded(status, error)) {
        finish<Info, F>(user_data, Status::from_c(status, error, "ovstorage operation failed"));
    } else if (!owned.valid()) {
        finish<Info, F>(user_data, Status::error(OVSTORAGE_STATUS_INTERNAL, "operation completed without an Info"));
    } else {
        finish<Info, F>(user_data, std::move(owned));
    }
}

template <class F>
inline void on_read_bytes(ovstorage_status_t status, ovstorage_bytes_t bytes, ovstorage_info_t* info,
                          const ovstorage_error_t* error, void* user_data) noexcept
{
    Bytes owned(bytes, info);
    if (!succeeded(status, error)) {
        finish<Bytes, F>(user_data, Status::from_c(status, error, "ovstorage read failed"));
    } else {
        finish<Bytes, F>(user_data, std::move(owned));
    }
}

template <class F>
inline void on_read_into(ovstorage_status_t status, std::size_t bytes_written, ovstorage_info_t* info,
                         const ovstorage_error_t* error, void* user_data) noexcept
{
    Info owned(info);
    if (!succeeded(status, error)) {
        finish<ReadInto, F>(user_data, Status::from_c(status, error, "ovstorage read_into failed"));
    } else if (!owned.valid()) {
        finish<ReadInto, F>(user_data, Status::error(OVSTORAGE_STATUS_INTERNAL, "read_into completed without an Info"));
    } else {
        finish<ReadInto, F>(user_data, ReadInto{bytes_written, std::move(owned)});
    }
}

template <class F>
inline void on_local_file(ovstorage_status_t status, ovstorage_local_delegate_t* delegate,
                          const ovstorage_error_t* error, void* user_data) noexcept
{
    LocalDelegate owned(delegate);
    if (!succeeded(status, error)) {
        finish<LocalDelegate, F>(user_data, Status::from_c(status, error, "ovstorage read_local_file failed"));
    } else if (!owned.valid()) {
        finish<LocalDelegate, F>(user_data, Status::error(OVSTORAGE_STATUS_INTERNAL,
                                                          "read_local_file completed without a delegate"));
    } else {
        finish<LocalDelegate, F>(user_data, std::move(owned));
    }
}

inline Result<RootInfo> root_info_result(ovstorage_status_t status, ovstorage_root_info_t* root,
                                         const ovstorage_error_t* error)
{
    RootInfo owned(root);
    if (!succeeded(status, error)) {
        return Status::from_c(status, error, "ovstorage root_info_for failed");
    }
    if (!owned.valid()) {
        return Status::error(OVSTORAGE_STATUS_INTERNAL, "root_info_for completed without a RootInfo");
    }
    return owned;
}

template <class F>
inline void on_root_info(ovstorage_status_t status, ovstorage_root_info_t* root, const ovstorage_error_t* error,
                         void* user_data) noexcept
{
    finish<RootInfo, F>(user_data, root_info_result(status, root, error));
}

template <class F>
inline void on_root_list(ovstorage_status_t status, ovstorage_root_info_list_t* list, const ovstorage_error_t* error,
                         void* user_data) noexcept
{
    RootInfoList owned(list);
    if (!succeeded(status, error)) {
        finish<RootInfoList, F>(user_data, Status::from_c(status, error, "ovstorage list_address_roots failed"));
    } else {
        finish<RootInfoList, F>(user_data, std::move(owned));
    }
}

template <class F>
inline void on_access(ovstorage_status_t status, ovstorage_access_decision_t decision, const ovstorage_error_t* error,
                      void* user_data) noexcept
{
    AccessDecision owned(decision);
    if (!succeeded(status, error)) {
        finish<AccessDecision, F>(user_data, Status::from_c(status, error, "ovstorage check_access failed"));
    } else {
        finish<AccessDecision, F>(user_data, std::move(owned));
    }
}

// -- list streams -----------------------------------------------------------

// What `list_async` accepts: an entry observer invocable with a borrowed
// `const InfoView&` and a terminal observer invocable with a `Status`, each
// usable as an lvalue and constructible into the heap state as passed.
template <class OnEntry, class OnDone>
using EnableIfListCallbacks = std::enable_if_t<
    std::is_invocable_v<std::decay_t<OnEntry>&, const InfoView&> && std::is_invocable_v<OnEntry&, const InfoView&> &&
        std::is_constructible_v<std::decay_t<OnEntry>, OnEntry&&> &&
        std::is_invocable_v<std::decay_t<OnDone>&, Status> && std::is_invocable_v<OnDone&, Status> &&
        std::is_constructible_v<std::decay_t<OnDone>, OnDone&&>,
    int>;

// Bookkeeping a collecting listing keeps between fires. `owned_cancel` is
// non-null only when the wrapper owns the token and may cancel it; the token
// itself lives on the blocking caller's frame.
struct ListState {
    List collected;
    std::size_t max_results = 0;
    bool truncated = false;
    bool failed = false;
    const ovstorage_cancel_token_t* owned_cancel = nullptr;
};

// Heap state for one listing (the C user_data), alive until the terminal
// fire: the callables themselves plus the collection bookkeeping.
template <bool Collect, class OnEntry, class OnDone>
struct ListPending : ListState {
    template <class E, class D>
    ListPending(E&& entry, D&& done) : on_entry(std::forward<E>(entry)), on_done(std::forward<D>(done))
    {
    }

    OnEntry on_entry;
    OnDone on_done;
};

// Placeholder entry observer of a collecting listing, which retains entries
// itself instead of observing them.
struct NoEntry {
    void operator()(const InfoView&) const noexcept {}
};

// One streamed entry of a collecting listing: retained until the bound,
// where the result is marked truncated and only a wrapper-owned token is
// cancelled. A failed clone fails the collection and winds the stream down
// the same way.
inline void list_collect_entry(ListState& state, const ovstorage_info_t* entry) noexcept
{
    if (state.max_results != 0 && state.collected.size() >= state.max_results) {
        state.truncated = true;
        state.collected.mark_truncated();
        ovstorage_request_cancellation(state.owned_cancel);
        return;
    }
    ovstorage_info_t* owned = ovstorage_clone_info(entry);
    if (owned == nullptr) {
        state.failed = true;
        ovstorage_request_cancellation(state.owned_cancel);
        return;
    }
    state.collected.push(Info(owned));
}

// The terminal `Status`. A `Cancelled` the wrapper itself caused by
// truncating a listing over its own token is a successful bounded listing.
inline Status list_terminal_status(const ListState& state, const ovstorage_error_t* error)
{
    if (state.failed) {
        return Status::error(OVSTORAGE_STATUS_INTERNAL, "out of memory");
    }
    if (error == nullptr) {
        return Status::success();
    }
    if (state.truncated && state.owned_cancel != nullptr && error->code == OVSTORAGE_STATUS_CANCELLED) {
        return Status::success();
    }
    return Status::from_c(OVSTORAGE_STATUS_OK, error, "ovstorage listing failed");
}

// The one C callback of a listing: entry fires carry an entry and no error,
// the terminal fire carries `done` and at most an error. The state is freed
// after the terminal observer returns, and nothing else is touched then.
template <bool Collect, class OnEntry, class OnDone>
inline void on_list_event(const ovstorage_info_t* entry, const ovstorage_error_t* error, bool done,
                          void* user_data) noexcept
{
    using P = ListPending<Collect, OnEntry, OnDone>;
    P* pending = static_cast<P*>(user_data);
    if (!done) {
        if (entry == nullptr || pending->truncated || pending->failed) {
            return;
        }
        if constexpr (Collect) {
            list_collect_entry(*pending, entry);
        } else if (!callback_empty(pending->on_entry)) {
            const InfoView view(entry);
            pending->on_entry(view);
        }
        return;
    }
    // C frees `error` once this returns, so the Status is built first.
    Status status = list_terminal_status(*pending, error);
    std::unique_ptr<P> owned(pending);
    if constexpr (Collect) {
        if (status.ok()) {
            owned->on_done(Result<List>(std::move(owned->collected)));
        } else {
            owned->on_done(Result<List>(std::move(status)));
        }
    } else if (!callback_empty(owned->on_done)) {
        owned->on_done(std::move(status));
    }
}

// Start a streaming listing. `issue` receives the C callback and user_data
// and makes the C call; a failed preflight fires `on_done` inline instead.
template <class OnEntry, class OnDone, class Issue>
inline void start_list_stream(Status check, OnEntry&& on_entry, OnDone&& on_done, Issue&& issue)
{
    using E = std::decay_t<OnEntry>;
    using D = std::decay_t<OnDone>;
    if (!check.ok()) {
        if (!callback_empty(on_done)) {
            on_done(std::move(check));
        }
        return;
    }
    auto* pending = new ListPending<false, E, D>(std::forward<OnEntry>(on_entry), std::forward<OnDone>(on_done));
    issue(&on_list_event<false, E, D>, static_cast<void*>(pending));
}

// Start a collecting listing; `done` receives the `Result<List>`.
template <class Done, class Issue>
inline void start_list_collect(Status check, std::size_t max_results, const ovstorage_cancel_token_t* owned_cancel,
                               Done&& done, Issue&& issue)
{
    using D = std::decay_t<Done>;
    if (!check.ok()) {
        done(Result<List>(std::move(check)));
        return;
    }
    auto* pending = new ListPending<true, NoEntry, D>(NoEntry{}, std::forward<Done>(done));
    pending->max_results = max_results;
    pending->owned_cancel = owned_cancel;
    issue(&on_list_event<true, NoEntry, D>, static_cast<void*>(pending));
}

// -- connection watches ----------------------------------------------------

template <class OnChange, class OnDone>
using EnableIfConnectionWatchCallbacks = std::enable_if_t<
    std::is_invocable_v<std::decay_t<OnChange>&, ConnectionChange&> &&
        std::is_invocable_v<OnChange&, ConnectionChange&> &&
        std::is_constructible_v<std::decay_t<OnChange>, OnChange&&> &&
        std::is_invocable_v<std::decay_t<OnDone>&, Status> && std::is_invocable_v<OnDone&, Status> &&
        std::is_constructible_v<std::decay_t<OnDone>, OnDone&&>,
    int>;

template <class OnChange, class OnDone>
struct ConnectionWatchPending {
    OnChange on_change;
    OnDone on_done;
};

template <class OnChange, class OnDone>
inline void on_connection_change(const ovstorage_connection_change_event_t* event, const ovstorage_error_t* error,
                                 bool done, void* user_data) noexcept
{
    auto* pending = static_cast<ConnectionWatchPending<OnChange, OnDone>*>(user_data);
    if (event != nullptr) {
        ConnectionChange owned(*event);
        if (!callback_empty(pending->on_change)) {
            pending->on_change(owned);
        }
    }
    if (!done) {
        return;
    }
    Status result = error == nullptr ? Status::success()
                                    : Status::from_c(error->code, error, "ovstorage watch_connections failed");
    std::unique_ptr<ConnectionWatchPending<OnChange, OnDone>> owner(pending);
    if (!callback_empty(pending->on_done)) {
        pending->on_done(std::move(result));
    }
}

inline ovstorage_list_options_t to_c(const ListOptions& options) noexcept
{
    ovstorage_list_options_t out{};
    out.recursive = options.recursive;
    out.fields = static_cast<ovstorage_info_fields_t>(options.fields);
    out.versioned_address = options.versioned_address;
    return out;
}

// -- shared helpers ---------------------------------------------------------

// Park the calling thread until the one completion fires. `start` receives a
// callback (a small lambda, never a std::function) and must issue exactly one
// operation with it.
template <class T, class Start>
inline Result<T> run_blocking(Start&& start)
{
    CompletionSlot<Result<T>> slot;
    start([&slot](Result<T> result) { slot.set(std::move(result)); });
    return slot.wait();
}

inline const ovstorage_cancel_token_t* raw_cancel(const CancelToken* cancel) noexcept
{
    return cancel != nullptr ? cancel->raw() : nullptr;
}

inline Status empty_stack_status()
{
    return Status::error(OVSTORAGE_STATUS_INVALID_ARGUMENT,
                         "ovstorage_cxx17 Stack is empty (moved-from or never built)");
}

// Preflight shared by every verb: a live handle, then the string input.
inline Status check_call(const ovstorage_layer_handle_t* handle, const char* input_name, const std::string& text)
{
    if (handle == nullptr) {
        return empty_stack_status();
    }
    if (InputDefect bad = invalid_c_input({{input_name, text}})) {
        return invalid_c_input_status(bad);
    }
    return Status::success();
}

// Marshal ReadOptions. `raw` borrows `options.if_match_etag`, so `options`
// must outlive the C call (ovstorage copies it before the call returns).
inline Status to_raw(const ReadOptions& options, ovstorage_read_options_t& raw)
{
    raw = ovstorage_read_options_t{};
    // One `has_range` flag gates both endpoints, so an end with no start has
    // no faithful C spelling: sending it would read the whole object.
    if (options.range_end_inclusive && !options.range_start) {
        return Status::error(OVSTORAGE_STATUS_INVALID_ARGUMENT, "a range end requires a range start");
    }
    if (options.range_start && options.range_end_inclusive &&
        *options.range_end_inclusive < *options.range_start) {
        return Status::error(OVSTORAGE_STATUS_INVALID_ARGUMENT, "a range end precedes its start");
    }
    raw.has_range = options.range_start.has_value();
    raw.range_start = options.range_start.value_or(0);
    raw.has_range_end = options.range_end_inclusive.has_value();
    raw.range_end_inclusive = options.range_end_inclusive.value_or(0);
    if (options.if_match_etag) {
        if (InputDefect bad = invalid_c_input({{"if_match_etag", *options.if_match_etag}})) {
            return invalid_c_input_status(bad);
        }
    }
    raw.if_match_etag = options.if_match_etag ? options.if_match_etag->c_str() : nullptr;
    return Status::success();
}

// A call rejected before dispatch completes inline, on the calling thread.
template <class T, class F>
inline void fire_inline(F& callback, Status status)
{
    if (!callback_empty(callback)) {
        callback(Result<T>(std::move(status)));
    }
}

} // namespace detail

// ---------------------------------------------------------------------------
// SharedStack / StackRef / Stack
// ---------------------------------------------------------------------------

/// One owned exported root (`ovstorage_export_handle`) for handing a Stack to
/// another copy of the ovstorage C runtime (another DSO that compiled its own
/// `src/*.c`), or to any consumer of the plugin Layer ABI. Consume it with
/// `Stack::adopt` in the receiving copy, or `release()` it to raw code that
/// takes ownership. Otherwise it is dropped once through its vtable. The
/// exporting process (and its runtime) must outlive it. Move-only.
///
/// Disposal follows `ovstorage_import_handle`'s failure rules: a handle with
/// a NULL `state` or `vtable`, or a vtable whose `struct_size` is smaller
/// than this build's `OvStoragePlugin_LayerVTableV1`, has no trustworthy
/// `drop`, so `reset()` and the destructor abandon it without calling one
/// (import refuses such a handle and leaves it undisposed too). A caller that
/// knows how to dispose of it must `release()` it first.
class SharedStack {
public:
    SharedStack() noexcept = default;
    SharedStack(const SharedStack&) = delete;
    SharedStack& operator=(const SharedStack&) = delete;
    SharedStack(SharedStack&& other) noexcept : handle_(other.release()) {}
    SharedStack& operator=(SharedStack&& other) noexcept
    {
        if (this != &other) {
            reset();
            handle_ = other.release();
        }
        return *this;
    }
    ~SharedStack() { reset(); }

    /// Take ownership of a raw exported handle.
    static SharedStack from_raw(OvStoragePlugin_LayerHandle owned) noexcept
    {
        SharedStack out;
        out.handle_ = owned;
        return out;
    }

    bool valid() const noexcept { return handle_.state != nullptr && handle_.vtable != nullptr; }
    explicit operator bool() const noexcept { return valid(); }
    const OvStoragePlugin_LayerHandle& raw() const noexcept { return handle_; }

    /// Give up ownership; the receiver must import or drop it exactly once.
    OvStoragePlugin_LayerHandle release() noexcept
    {
        OvStoragePlugin_LayerHandle out = handle_;
        handle_ = OvStoragePlugin_LayerHandle{};
        return out;
    }

    /// Drop the handle now through `vtable->drop`, which sits right after the
    /// stable `{struct_size, abi_version}` header, when the header passes
    /// import's trust test (see the class comment); otherwise abandon it.
    /// Either way this SharedStack is empty afterwards.
    void reset() noexcept
    {
        if (detail::layer_handle_trusted(handle_) && handle_.vtable->drop != nullptr) {
            handle_.vtable->drop(handle_.state);
        }
        handle_ = OvStoragePlugin_LayerHandle{};
    }

private:
    OvStoragePlugin_LayerHandle handle_{};
};

/// Non-owning view of a built Stack root: every operation, no lifetime.
/// For code handed a borrowed `const ovstorage_layer_handle_t*` by its host
/// (same C-runtime copy). The owner must outlive the view. Copyable.
class StackRef {
public:
    StackRef() noexcept = default;
    explicit StackRef(const ovstorage_layer_handle_t* borrowed) noexcept : handle_(borrowed) {}

    bool valid() const noexcept { return handle_ != nullptr; }
    explicit operator bool() const noexcept { return valid(); }
    const ovstorage_layer_handle_t* raw() const noexcept { return handle_; }

    /// Mint one owned exported handle over this root (`ovstorage_export_handle`).
    /// Call once per consumer.
    Result<SharedStack> share() const
    {
        if (handle_ == nullptr) {
            return detail::empty_stack_status();
        }
        detail::ErrorSlot error;
        OvStoragePlugin_LayerHandle exported{};
        const ovstorage_status_t status = ovstorage_export_handle(handle_, &exported, error.get());
        if (status != OVSTORAGE_STATUS_OK) {
            return Status::from_c(status, error.get(), "ovstorage_export_handle failed");
        }
        return SharedStack::from_raw(exported);
    }

    // -- async ------------------------------------------------------------
    // The callback fires exactly once: on a runtime worker, or inline when
    // the operation can answer without dispatch. See the header comment.
    //
    // Each method takes any callable invocable with the `Result<T>`, moved
    // into the operation's one heap allocation: a lambda (move-only captures
    // allowed), a function pointer, a std::function. A NULL function pointer,
    // an empty std::function or `nullptr` still issues the operation and
    // discards its result.

    template <class F, detail::EnableIfCallback<F, Info> = 0>
    void stat_async(const std::string& address, const StatOptions& options, F&& callback,
                    const CancelToken* cancel = nullptr) const
    {
        Status check = detail::check_call(handle_, "address", address);
        if (!check.ok()) {
            return detail::fire_inline<Info>(callback, std::move(check));
        }
        ovstorage_stat_options_t c_options{};
        c_options.fields = static_cast<ovstorage_info_fields_t>(options.fields);
        c_options.versioned_address = options.versioned_address;
        ovstorage_stat(handle_, address.c_str(), &c_options, detail::raw_cancel(cancel),
                       &detail::on_info<std::decay_t<F>>, detail::make_pending<Info>(std::forward<F>(callback)));
    }
    void stat_async(const std::string& address, const StatOptions& options, detail::Callback<Info> callback,
                    const CancelToken* cancel = nullptr) const
    {
        stat_async<detail::Callback<Info>>(address, options, std::move(callback), cancel);
    }

    /// The Bytes carry the `Info` delivered with them (`Bytes::info()`).
    template <class F, detail::EnableIfCallback<F, Bytes> = 0>
    void read_bytes_async(const std::string& address, const ReadOptions& options, F&& callback,
                          const CancelToken* cancel = nullptr) const
    {
        Status check = detail::check_call(handle_, "address", address);
        ovstorage_read_options_t c_options{};
        if (check.ok()) {
            check = detail::to_raw(options, c_options);
        }
        if (!check.ok()) {
            return detail::fire_inline<Bytes>(callback, std::move(check));
        }
        ovstorage_read_bytes(handle_, address.c_str(), &c_options, detail::raw_cancel(cancel),
                             &detail::on_read_bytes<std::decay_t<F>>,
                             detail::make_pending<Bytes>(std::forward<F>(callback)));
    }
    void read_bytes_async(const std::string& address, const ReadOptions& options,
                          detail::Callback<Bytes> callback, const CancelToken* cancel = nullptr) const
    {
        read_bytes_async<detail::Callback<Bytes>>(address, options, std::move(callback), cancel);
    }

    /// Reads into `dst`, which the caller owns: `dst` must stay valid, and
    /// must not be touched, until the callback fires. The cap is `size`: a
    /// longer payload fails with `ReadCapExceeded` rather than truncating,
    /// and a shorter one reports its length in `ReadInto::bytes_written`. On
    /// failure the contents of `dst` are unspecified. A NULL `dst` is valid
    /// only with a zero `size`.
    template <class F, detail::EnableIfCallback<F, ReadInto> = 0>
    void read_into_async(const std::string& address, void* dst, std::size_t size, const ReadOptions& options,
                         F&& callback, const CancelToken* cancel = nullptr) const
    {
        Status check = detail::check_call(handle_, "address", address);
        if (check.ok() && dst == nullptr && size != 0) {
            check = Status::error(OVSTORAGE_STATUS_INVALID_ARGUMENT, "read_into destination is NULL");
        }
        ovstorage_read_options_t c_options{};
        if (check.ok()) {
            check = detail::to_raw(options, c_options);
        }
        if (!check.ok()) {
            return detail::fire_inline<ReadInto>(callback, std::move(check));
        }
        ovstorage_read_into(handle_, address.c_str(), &c_options, detail::raw_cancel(cancel), dst, size,
                            &detail::on_read_into<std::decay_t<F>>,
                            detail::make_pending<ReadInto>(std::forward<F>(callback)));
    }
    void read_into_async(const std::string& address, void* dst, std::size_t size, const ReadOptions& options,
                         detail::Callback<ReadInto> callback, const CancelToken* cancel = nullptr) const
    {
        read_into_async<detail::Callback<ReadInto>>(address, dst, size, options, std::move(callback), cancel);
    }

    template <class F, detail::EnableIfCallback<F, LocalDelegate> = 0>
    void read_local_file_async(const std::string& address, const ReadOptions& options, F&& callback,
                               const CancelToken* cancel = nullptr) const
    {
        Status check = detail::check_call(handle_, "address", address);
        ovstorage_read_options_t c_options{};
        if (check.ok()) {
            check = detail::to_raw(options, c_options);
        }
        if (!check.ok()) {
            return detail::fire_inline<LocalDelegate>(callback, std::move(check));
        }
        ovstorage_read_local_file(handle_, address.c_str(), &c_options, detail::raw_cancel(cancel),
                                  &detail::on_local_file<std::decay_t<F>>,
                                  detail::make_pending<LocalDelegate>(std::forward<F>(callback)));
    }
    void read_local_file_async(const std::string& address, const ReadOptions& options,
                               detail::Callback<LocalDelegate> callback,
                               const CancelToken* cancel = nullptr) const
    {
        read_local_file_async<detail::Callback<LocalDelegate>>(address, options, std::move(callback), cancel);
    }

    template <class F, detail::EnableIfCallback<F, Info> = 0>
    void write_async(const std::string& address, const void* data, std::size_t size, const WriteOptions& options,
                     F&& callback, const CancelToken* cancel = nullptr) const
    {
        Status check = detail::check_call(handle_, "address", address);
        if (check.ok() && data == nullptr && size != 0) {
            check = Status::error(OVSTORAGE_STATUS_INVALID_ARGUMENT, "write data is NULL");
        }
        if (check.ok() && options.if_match_etag) {
            if (detail::InputDefect bad = detail::invalid_c_input({{"if_match_etag", *options.if_match_etag}})) {
                check = detail::invalid_c_input_status(bad);
            }
        }
        if (check.ok() && options.checkpoint_message) {
            if (detail::InputDefect bad =
                    detail::invalid_c_input({{"checkpoint_message", *options.checkpoint_message}})) {
                check = detail::invalid_c_input_status(bad);
            }
        }
        if (!check.ok()) {
            return detail::fire_inline<Info>(callback, std::move(check));
        }
        ovstorage_write_options_t c_options{};
        c_options.no_overwrite = options.no_overwrite;
        c_options.has_size_hint = options.size_hint.has_value();
        c_options.size_hint = options.size_hint.value_or(0);
        c_options.if_match_etag = options.if_match_etag ? options.if_match_etag->c_str() : nullptr;
        c_options.checkpoint_message = options.checkpoint_message ? options.checkpoint_message->c_str() : nullptr;
        ovstorage_write(handle_, address.c_str(), static_cast<const std::uint8_t*>(data), size, &c_options,
                        detail::raw_cancel(cancel), &detail::on_info<std::decay_t<F>>,
                        detail::make_pending<Info>(std::forward<F>(callback)));
    }
    void write_async(const std::string& address, const void* data, std::size_t size, const WriteOptions& options,
                     detail::Callback<Info> callback, const CancelToken* cancel = nullptr) const
    {
        write_async<detail::Callback<Info>>(address, data, size, options, std::move(callback), cancel);
    }

    /// The authoritative route for one address: capabilities, range-read
    /// strategy, owning target. `NoRoute` when nothing owns it.
    template <class F, detail::EnableIfCallback<F, RootInfo> = 0>
    void root_info_for_async(const std::string& address, F&& callback, const CancelToken* cancel = nullptr) const
    {
        Status check = detail::check_call(handle_, "address", address);
        if (!check.ok()) {
            return detail::fire_inline<RootInfo>(callback, std::move(check));
        }
        ovstorage_get_root_info(handle_, address.c_str(), detail::raw_cancel(cancel),
                                &detail::on_root_info<std::decay_t<F>>,
                                detail::make_pending<RootInfo>(std::forward<F>(callback)));
    }
    void root_info_for_async(const std::string& address, detail::Callback<RootInfo> callback,
                             const CancelToken* cancel = nullptr) const
    {
        root_info_for_async<detail::Callback<RootInfo>>(address, std::move(callback), cancel);
    }

    /// Whether the caller may perform `ops` on `address`, as the owning
    /// backend judges it (`ovstorage_check_access`; backends that answer
    /// report `ovstorage_capabilities_t::supports_access_check`). A verdict,
    /// allowed or denied, is a successful `AccessDecision`; the failure is
    /// not reaching one: `NoRoute`, a backend error, `Cancelled`.
    template <class F, detail::EnableIfCallback<F, AccessDecision> = 0>
    void check_access_async(const std::string& address, ovstorage_access_ops_t ops, F&& callback,
                            const CancelToken* cancel = nullptr) const
    {
        Status check = detail::check_call(handle_, "address", address);
        if (!check.ok()) {
            return detail::fire_inline<AccessDecision>(callback, std::move(check));
        }
        ovstorage_check_access(handle_, address.c_str(), ops, detail::raw_cancel(cancel),
                               &detail::on_access<std::decay_t<F>>,
                               detail::make_pending<AccessDecision>(std::forward<F>(callback)));
    }
    void check_access_async(const std::string& address, ovstorage_access_ops_t ops,
                            detail::Callback<AccessDecision> callback, const CancelToken* cancel = nullptr) const
    {
        check_access_async<detail::Callback<AccessDecision>>(address, ops, std::move(callback), cancel);
    }

    /// Advisory snapshot of every address root. Per-address decisions use
    /// `root_info_for`.
    template <class F, detail::EnableIfCallback<F, RootInfoList> = 0>
    void list_address_roots_async(F&& callback, const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) {
            return detail::fire_inline<RootInfoList>(callback, detail::empty_stack_status());
        }
        ovstorage_list_address_roots(handle_, detail::raw_cancel(cancel), &detail::on_root_list<std::decay_t<F>>,
                                     detail::make_pending<RootInfoList>(std::forward<F>(callback)));
    }
    void list_address_roots_async(detail::Callback<RootInfoList> callback, const CancelToken* cancel = nullptr) const
    {
        list_address_roots_async<detail::Callback<RootInfoList>>(std::move(callback), cancel);
    }

    // -- list streams -----------------------------------------------------
    // A listing is a stream with no page window: one fire per entry, then
    // exactly one terminal fire. Threads: the entries, and the terminal of a
    // stream that opened, run on the stream's own pump thread; the terminal
    // can also run on a runtime worker, or inline on the caller for a call
    // rejected before dispatch (an empty Stack, a bad prefix, a closing
    // Stack). The pump pulls the next entry only after `on_entry` returns,
    // so a slow `on_entry` back-pressures the producer and delays
    // cancellation. Cancelling the token from inside `on_entry` is allowed
    // and ends the stream before the next entry. Destroying the Stack from
    // either callback deadlocks: the destructor waits for operations in
    // flight. A throwing callback terminates.

    /// Stream the entries below `prefix`. `on_entry` receives each entry as
    /// a borrowed `InfoView`, valid only during the call (`clone()` retains
    /// it); `on_done` receives the terminal `Status` exactly once, and no
    /// entry follows it. Entries arrive in producer order; a cancelled token
    /// ends the stream between entries with `Cancelled`, and the entries
    /// already delivered are a prefix of the listing. Both callables move
    /// into the operation's one heap allocation, which is freed after
    /// `on_done` returns. A call rejected before dispatch fires `on_done`
    /// inline and never fires `on_entry`.
    template <class OnEntry, class OnDone, detail::EnableIfListCallbacks<OnEntry, OnDone> = 0>
    void list_async(const std::string& prefix, const ListOptions& options, OnEntry&& on_entry, OnDone&& on_done,
                    const CancelToken* cancel = nullptr) const
    {
        const ovstorage_list_options_t c_options = detail::to_c(options);
        detail::start_list_stream(detail::check_call(handle_, "prefix", prefix), std::forward<OnEntry>(on_entry),
                                  std::forward<OnDone>(on_done),
                                  [&](ovstorage_list_entry_callback_t thunk, void* user_data) {
                                      ovstorage_list(handle_, prefix.c_str(), &c_options, detail::raw_cancel(cancel),
                                                     thunk, user_data);
                                  });
    }

    /// Stream the retained versions of `address`, in the order
    /// `ovstorage_capabilities_t::version_list_order` reports; the callback
    /// contract is `list_async`'s.
    template <class OnEntry, class OnDone, detail::EnableIfListCallbacks<OnEntry, OnDone> = 0>
    void list_versions_async(const std::string& address, OnEntry&& on_entry, OnDone&& on_done,
                             const CancelToken* cancel = nullptr) const
    {
        detail::start_list_stream(detail::check_call(handle_, "address", address), std::forward<OnEntry>(on_entry),
                                  std::forward<OnDone>(on_done),
                                  [&](ovstorage_list_entry_callback_t thunk, void* user_data) {
                                      ovstorage_list_versions(handle_, address.c_str(), detail::raw_cancel(cancel),
                                                              thunk, user_data);
                                  });
    }

    /// Observe a Snapshot first, then one ConnectionChange per event on a
    /// library thread. Move from the event reference to retain its payload.
    /// `on_done` fires exactly once; cancelling the token ends the stream
    /// with Cancelled. Stack destruction ends successfully, as does a Layer
    /// without an update stream after its Snapshot. A null Stack fires
    /// `on_done` inline without any events.
    /// Pending callbacks are freed after `on_done` returns. Destroying the
    /// Stack from either callback deadlocks. Callbacks must not throw; this
    /// header supports builds with -fno-exceptions.
    template <class OnChange, class OnDone, detail::EnableIfConnectionWatchCallbacks<OnChange, OnDone> = 0>
    void watch_connections_async(OnChange&& on_change, OnDone&& on_done,
                                 const CancelToken* cancel = nullptr) const
    {
        if (handle_ == nullptr) {
            if (!detail::callback_empty(on_done)) {
                on_done(detail::empty_stack_status());
            }
            return;
        }
        using C = std::decay_t<OnChange>;
        using D = std::decay_t<OnDone>;
        auto* pending = new detail::ConnectionWatchPending<C, D>{
            std::forward<OnChange>(on_change), std::forward<OnDone>(on_done)};
        ovstorage_watch_connections(handle_, detail::raw_cancel(cancel), &detail::on_connection_change<C, D>,
                                    pending);
    }

    // -- blocking ---------------------------------------------------------
    // Park the calling thread until the completion fires. Never call these
    // from an ovstorage callback.

    Result<Info> stat(const std::string& address, const StatOptions& options = {},
                      const CancelToken* cancel = nullptr) const
    {
        return detail::run_blocking<Info>(
            [&](auto done) { stat_async(address, options, std::move(done), cancel); });
    }

    /// The Bytes carry the `Info` delivered with them (`Bytes::info()`): the
    /// read's own size/etag/mtime, coherent with the bytes.
    Result<Bytes> read_bytes(const std::string& address, const ReadOptions& options = {},
                             const CancelToken* cancel = nullptr) const
    {
        return detail::run_blocking<Bytes>(
            [&](auto done) { read_bytes_async(address, options, std::move(done), cancel); });
    }

    /// Read into the caller's `size`-byte buffer at `dst`; see
    /// `read_into_async` for the cap and the buffer's lifetime.
    Result<ReadInto> read_into(const std::string& address, void* dst, std::size_t size,
                               const ReadOptions& options = {}, const CancelToken* cancel = nullptr) const
    {
        return detail::run_blocking<ReadInto>(
            [&](auto done) { read_into_async(address, dst, size, options, std::move(done), cancel); });
    }

    /// Materialize to a local file owned by the runtime. A root whose Layer
    /// cannot materialize (a bare http backend) reports `Unsupported`.
    Result<LocalDelegate> read_local_file(const std::string& address, const ReadOptions& options = {},
                                          const CancelToken* cancel = nullptr) const
    {
        return detail::run_blocking<LocalDelegate>(
            [&](auto done) { read_local_file_async(address, options, std::move(done), cancel); });
    }

    /// The bytes are copied before the C call returns.
    Result<Info> write(const std::string& address, const void* data, std::size_t size,
                       const WriteOptions& options = {}, const CancelToken* cancel = nullptr) const
    {
        return detail::run_blocking<Info>(
            [&](auto done) { write_async(address, data, size, options, std::move(done), cancel); });
    }

    Result<RootInfo> root_info_for(const std::string& address, const CancelToken* cancel = nullptr) const
    {
        Status check = detail::check_call(handle_, "address", address);
        if (!check.ok()) {
            return check;
        }
        // The C entry point probes inline, so the callback state can live on
        // the stack. Wait only if the backend needs asynchronous dispatch.
        detail::CompletionSlot<Result<RootInfo>> slot;
        ovstorage_get_root_info(
            handle_, address.c_str(), detail::raw_cancel(cancel),
            [](ovstorage_status_t status, ovstorage_root_info_t* root,
               const ovstorage_error_t* error, void* context) noexcept {
                auto& completion = *static_cast<detail::CompletionSlot<Result<RootInfo>>*>(context);
                completion.set(detail::root_info_result(status, root, error));
            },
            &slot);
        return slot.wait();
    }

    /// The backend's verdict on `ops` at `address`; see `check_access_async`.
    Result<AccessDecision> check_access(const std::string& address, ovstorage_access_ops_t ops,
                                        const CancelToken* cancel = nullptr) const
    {
        return detail::run_blocking<AccessDecision>(
            [&](auto done) { check_access_async(address, ops, std::move(done), cancel); });
    }

    Result<RootInfoList> list_address_roots(const CancelToken* cancel = nullptr) const
    {
        return detail::run_blocking<RootInfoList>(
            [&](auto done) { list_address_roots_async(std::move(done), cancel); });
    }

    /// Collect the entries below `prefix`, each retained with
    /// `ovstorage_clone_info`. `max_results` bounds the collection (zero
    /// keeps every entry): the entry after the bound marks the result
    /// `truncated()`, a prefix of the listing, so a bound equal to the entry
    /// count is not truncated. With no caller token the wrapper owns one for
    /// the call and cancels it at the bound; a caller-owned token is never
    /// cancelled, so that stream drains with further entries dropped. A
    /// failed clone fails the call with `Internal`.
    Result<List> list(const std::string& prefix, const ListOptions& options = {}, std::size_t max_results = 0,
                      const CancelToken* cancel = nullptr) const
    {
        // The owned token outlives the C call and the terminal fire: both
        // happen before `run_blocking` returns.
        std::optional<CancelToken> owned;
        if (cancel == nullptr) {
            owned.emplace();
        }
        const ovstorage_cancel_token_t* owned_raw = owned ? owned->raw() : nullptr;
        const ovstorage_cancel_token_t* token = cancel != nullptr ? cancel->raw() : owned_raw;
        const ovstorage_list_options_t c_options = detail::to_c(options);
        return detail::run_blocking<List>([&](auto done) {
            detail::start_list_collect(detail::check_call(handle_, "prefix", prefix), max_results, owned_raw,
                                       std::move(done), [&](ovstorage_list_entry_callback_t thunk, void* user_data) {
                                           ovstorage_list(handle_, prefix.c_str(), &c_options, token, thunk,
                                                          user_data);
                                       });
        });
    }

    /// Collect the retained versions of `address`; `max_results` and
    /// `truncated()` behave as for `list`.
    Result<List> list_versions(const std::string& address, std::size_t max_results = 0,
                               const CancelToken* cancel = nullptr) const
    {
        std::optional<CancelToken> owned;
        if (cancel == nullptr) {
            owned.emplace();
        }
        const ovstorage_cancel_token_t* owned_raw = owned ? owned->raw() : nullptr;
        const ovstorage_cancel_token_t* token = cancel != nullptr ? cancel->raw() : owned_raw;
        return detail::run_blocking<List>([&](auto done) {
            detail::start_list_collect(detail::check_call(handle_, "address", address), max_results, owned_raw,
                                       std::move(done), [&](ovstorage_list_entry_callback_t thunk, void* user_data) {
                                           ovstorage_list_versions(handle_, address.c_str(), token, thunk,
                                                                   user_data);
                                       });
        });
    }

protected:
    const ovstorage_layer_handle_t* handle_ = nullptr;
};

/// Owned built Stack root (`ovstorage_destroy_layer_handle`). Move-only; use
/// `ref()` (or slice to `StackRef`) to lend it out.
class Stack : public StackRef {
public:
    Stack() noexcept = default;
    Stack(const Stack&) = delete;
    Stack& operator=(const Stack&) = delete;
    Stack(Stack&& other) noexcept : StackRef(other.release()) {}
    Stack& operator=(Stack&& other) noexcept
    {
        if (this != &other) {
            reset(other.release());
        }
        return *this;
    }
    ~Stack() { reset(); }

    /// Take ownership of a handle built or imported through the raw C API.
    static Stack from_raw(ovstorage_layer_handle_t* owned) noexcept
    {
        Stack out;
        out.handle_ = owned;
        return out;
    }

    /// Build `config` against `registry` (`ovstorage_build_stack_from_config_sync`).
    /// Both stay reusable. `runtime_threads` sizes the process-global runtime
    /// on the first build only (0 = default). Blocking; never call it from an
    /// ovstorage callback.
    static Result<Stack> build(const StackConfig& config, const Registry& registry,
                               std::uint32_t runtime_threads = 0)
    {
        if (!config.valid()) {
            return Status::error(OVSTORAGE_STATUS_INVALID_ARGUMENT, "StackConfig is empty");
        }
        if (!registry.valid()) {
            return Status::error(OVSTORAGE_STATUS_INVALID_ARGUMENT, "Registry is empty");
        }
        ovstorage_stack_build_options_t options{};
        options.runtime_threads = runtime_threads;
        ovstorage_layer_handle_t* handle = nullptr;
        detail::ErrorSlot error;
        const ovstorage_status_t status =
            ovstorage_build_stack_from_config_sync(config.raw(), registry.raw(), &options, &handle, error.get());
        if (status != OVSTORAGE_STATUS_OK) {
            ovstorage_destroy_layer_handle(handle);
            return Status::from_c(status, error.get(), "ovstorage StackConfig build failed");
        }
        if (handle == nullptr) {
            return Status::error(OVSTORAGE_STATUS_INTERNAL, "StackConfig build returned no handle");
        }
        return from_raw(handle);
    }

    /// Import an exported root into THIS copy of the C runtime
    /// (`ovstorage_import_handle`). On success `shared` is consumed. The C
    /// call leaves a handle with the caller only when it is empty or its
    /// vtable is smaller than this build's; those are refused here before the
    /// call, leaving `shared` intact (its destructor then abandons, never
    /// drops, the untrusted handle). Every other outcome consumes it,
    /// including an `IncompatibleType` for an unsupported ABI version.
    static Result<Stack> adopt(SharedStack&& shared)
    {
        const OvStoragePlugin_LayerHandle& exported = shared.raw();
        if (exported.state == nullptr || exported.vtable == nullptr) {
            return Status::error(OVSTORAGE_STATUS_INVALID_ARGUMENT, "adopt needs a non-empty SharedStack");
        }
        if (!detail::layer_handle_trusted(exported)) {
            return Status::error(OVSTORAGE_STATUS_INCOMPATIBLE_TYPE,
                                 "exported Layer vtable is smaller than this build's; the "
                                 "SharedStack stays with the caller");
        }
        detail::ErrorSlot error;
        ovstorage_layer_handle_t* imported = nullptr;
        const ovstorage_status_t status = ovstorage_import_handle(shared.release(), &imported, error.get());
        if (status != OVSTORAGE_STATUS_OK) {
            return Status::from_c(status, error.get(), "ovstorage_import_handle failed");
        }
        return from_raw(imported);
    }

    /// An owned Stack over a BORROWED root from this same C-runtime copy: an
    /// export + import round trip, which adds a counted reference to the same
    /// root Layer. The lender may destroy its handle afterwards.
    static Result<Stack> retain(const ovstorage_layer_handle_t* borrowed)
    {
        Result<SharedStack> shared = StackRef(borrowed).share();
        if (!shared) {
            return std::move(shared).take_status();
        }
        return adopt(std::move(shared).value());
    }

    StackRef ref() const noexcept { return StackRef(handle_); }

    /// Destroy the owned handle now; returns once every operation in flight
    /// has completed and fired its callback.
    void reset(ovstorage_layer_handle_t* owned = nullptr) noexcept
    {
        ovstorage_destroy_layer_handle(const_cast<ovstorage_layer_handle_t*>(handle_));
        handle_ = owned;
    }
    ovstorage_layer_handle_t* release() noexcept
    {
        ovstorage_layer_handle_t* out = const_cast<ovstorage_layer_handle_t*>(handle_);
        handle_ = nullptr;
        return out;
    }
};

// ---------------------------------------------------------------------------
// Programmatic Stack builder (ovstorage_stack_t and connection requests)
// ---------------------------------------------------------------------------

namespace detail {

template <class I>
constexpr bool is_config_integer_v = std::is_integral_v<I> && !std::is_same_v<I, bool> &&
                                     !std::is_same_v<I, char> && !std::is_same_v<I, wchar_t> &&
                                     !std::is_same_v<I, char16_t> && !std::is_same_v<I, char32_t>;

template <class I>
constexpr bool fits_int64(I value) noexcept
{
    if constexpr (std::is_signed_v<I> && sizeof(I) <= sizeof(std::int64_t)) {
        (void)value;
        return true;
    } else if constexpr (std::is_signed_v<I>) {
        return value >= INT64_MIN && value <= INT64_MAX;
    } else if constexpr (sizeof(I) < sizeof(std::int64_t)) {
        (void)value;
        return true;
    } else {
        return value <= static_cast<I>(INT64_MAX);
    }
}

} // namespace detail

/// Owned `ovstorage_config_value_t*`: one connection or Layer config entry.
/// Converts implicitly from a string (String), a `bool` (Bool) or an integer
/// type (Int, which must fit int64); `toml()` carries a table or array.
/// Empty (`!valid()`) when the value was refused (a NUL byte, invalid UTF-8,
/// an out-of-range integer); handing an empty value to a builder fails that
/// step with `InvalidArgument`. Move-only.
class ConfigValue {
public:
    ConfigValue() noexcept = default;
    ConfigValue(const std::string& value)
        : value_(detail::invalid_c_input({{"value", value}}) ? nullptr
                                                             : ovstorage_create_config_value_from_string(value.c_str()))
    {
    }
    ConfigValue(const char* value)
        : value_(value != nullptr && !detail::invalid_c_input({{"value", std::string_view(value)}})
                     ? ovstorage_create_config_value_from_string(value)
                     : nullptr)
    {
    }
    template <class B, std::enable_if_t<std::is_same_v<B, bool>, int> = 0>
    ConfigValue(B value) : value_(ovstorage_create_config_value_from_bool(value))
    {
    }
    template <class I, std::enable_if_t<detail::is_config_integer_v<I>, int> = 0>
    ConfigValue(I value)
        : value_(detail::fits_int64(value) ? ovstorage_create_config_value_from_int(static_cast<std::int64_t>(value))
                                           : nullptr)
    {
    }

    /// A TOML document (`ovstorage_create_config_value_from_toml`) for values
    /// that are tables or arrays.
    static ConfigValue toml(const std::string& document)
    {
        ConfigValue out;
        if (!detail::invalid_c_input({{"toml", document}})) {
            out.value_.reset(ovstorage_create_config_value_from_toml(document.c_str()));
        }
        return out;
    }

    bool valid() const noexcept { return value_ != nullptr; }
    /// The value's kind, or `std::nullopt` when empty (the C query would
    /// answer String for a NULL value).
    std::optional<ovstorage_config_value_kind_t> kind() const noexcept
    {
        if (value_) {
            return ovstorage_get_config_value_kind(value_.get());
        }
        return std::nullopt;
    }
    const ovstorage_config_value_t* raw() const noexcept { return value_.get(); }
    ovstorage_config_value_t* release() noexcept { return value_.release(); }

private:
    detail::Owned<ovstorage_config_value_t, ovstorage_destroy_config_value> value_;
};

/// One connection for `StackBuilder::add_connection`
/// (`ovstorage_connection_request_t`): backend kind, config, credentials,
/// display name, persist flag. The setters chain; the first failure is kept
/// in `status()` and makes later setters no-ops, and `add_connection`
/// reports it. Move-only.
class ConnectionRequest {
public:
    ConnectionRequest() noexcept = default;
    explicit ConnectionRequest(const std::string& backend_kind)
    {
        if (detail::InputDefect bad = detail::invalid_c_input({{"backend_kind", backend_kind}})) {
            status_ = detail::invalid_c_input_status(bad);
            return;
        }
        request_.reset(ovstorage_create_connection_request(backend_kind.c_str()));
        if (!request_) {
            status_ = Status::error(OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                    "ovstorage_create_connection_request refused backend kind '" + backend_kind +
                                        "'");
        }
    }
    ConnectionRequest(const ConnectionRequest&) = delete;
    ConnectionRequest& operator=(const ConnectionRequest&) = delete;
    // A moved-from request is empty and `Ok`: its recorded failure moves too.
    ConnectionRequest(ConnectionRequest&& other) noexcept
        : request_(std::move(other.request_)), status_(std::exchange(other.status_, Status{}))
    {
    }
    ConnectionRequest& operator=(ConnectionRequest&& other) noexcept
    {
        if (this != &other) {
            request_ = std::move(other.request_);
            status_ = std::exchange(other.status_, Status{});
        }
        return *this;
    }

    bool valid() const noexcept { return request_ != nullptr; }
    /// `Ok` until a setter fails.
    const Status& status() const noexcept { return status_; }

    /// Add a backend config entry (`ovstorage_add_config_to_connection_request`).
    ConnectionRequest& config(const std::string& key, ConfigValue value) &
    {
        if (!begin("config", "key", key)) {
            return *this;
        }
        if (!value.valid()) {
            return fail("config '" + key +
                        "': the value could not be created (NUL byte, invalid UTF-8, or an integer outside int64)");
        }
        ovstorage_config_value_t* taken = value.release();
        if (!ovstorage_add_config_to_connection_request(request_.get(), key.c_str(), taken)) {
            ovstorage_destroy_config_value(taken);
            return fail("config '" + key + "' was refused");
        }
        return *this;
    }
    ConnectionRequest&& config(const std::string& key, ConfigValue value) &&
    {
        return std::move(config(key, std::move(value)));
    }

    /// Add a secret credential entry, as bytes
    /// (`ovstorage_create_secret_value_from_bytes`); the bytes are not screened.
    ConnectionRequest& credential(const std::string& key, const std::string& secret) &
    {
        if (!begin("credential", "key", key)) {
            return *this;
        }
        ovstorage_secret_value_t* taken = ovstorage_create_secret_value_from_bytes(
            reinterpret_cast<const std::uint8_t*>(secret.data()), secret.size());
        if (taken == nullptr) {
            return fail("credential '" + key + "': the secret could not be created");
        }
        if (!ovstorage_add_credential_to_connection_request(request_.get(), key.c_str(), taken)) {
            ovstorage_destroy_secret_value(taken);
            return fail("credential '" + key + "' was refused");
        }
        return *this;
    }
    ConnectionRequest&& credential(const std::string& key, const std::string& secret) &&
    {
        return std::move(credential(key, secret));
    }

    ConnectionRequest& display_name(const std::string& name) &
    {
        if (begin("display_name", "display_name", name)) {
            ovstorage_set_connection_request_display_name(request_.get(), name.c_str());
        }
        return *this;
    }
    ConnectionRequest&& display_name(const std::string& name) && { return std::move(display_name(name)); }

    ConnectionRequest& persist(bool enabled) &
    {
        if (begin("persist", nullptr, std::string())) {
            ovstorage_set_connection_request_persist(request_.get(), enabled);
        }
        return *this;
    }
    ConnectionRequest&& persist(bool enabled) && { return std::move(persist(enabled)); }

    ovstorage_connection_request_t* raw() noexcept { return request_.get(); }
    /// Hands the builder to the caller, who must destroy or consume it.
    ovstorage_connection_request_t* release() noexcept { return request_.release(); }

private:
    bool begin(const char* what, const char* input_name, const std::string& text)
    {
        if (!status_.ok()) {
            return false;
        }
        if (!request_) {
            fail(std::string(what) + ": the ConnectionRequest is empty (default-constructed or moved-from)");
            return false;
        }
        if (input_name != nullptr) {
            if (detail::InputDefect bad = detail::invalid_c_input({{input_name, text}})) {
                fail(std::string(what) + ": " + detail::invalid_c_input_message(bad));
                return false;
            }
        }
        return true;
    }
    ConnectionRequest& fail(std::string text)
    {
        status_ = Status::error(OVSTORAGE_STATUS_INVALID_ARGUMENT, std::move(text));
        return *this;
    }

    detail::Owned<ovstorage_connection_request_t, ovstorage_destroy_connection_request> request_;
    Status status_;
};

/// Programmatic Stack graph (`ovstorage_create_stack` ...
/// `ovstorage_build_stack_sync`): declare Layers resolved through a Registry, give
/// backends their connections, wire wrappers and routers, name the root.
///
/// ```cpp
/// namespace ov = ovstorage_cxx17;
/// ov::StackBuilder builder;
/// builder.add_layer(registry, "web", "http")
///     .add_connection("web", ov::ConnectionRequest("http").config("root_url", url))
///     .add_layer(registry, "redirects", "redirect_follower")
///     .set_inner("redirects", "web")
///     .set_root("redirects");
/// ov::Result<ov::Stack> stack = builder.build();
/// ```
///
/// The steps chain. The first failing step is kept in `status()`, named
/// after the step; later steps are no-ops and `build()` returns it. The
/// Registry is borrowed per call and may be destroyed afterwards. A value or
/// request a step declines is destroyed by that step. A successful
/// `build()` consumes the builder; a failed one leaves it with the caller,
/// unrecorded in `status()` (credentials recorded into it are zeroed by the
/// attempt, as `ovstorage_build_stack_sync` documents). Move-only.
class StackBuilder {
public:
    StackBuilder() : stack_(ovstorage_create_stack())
    {
        if (!stack_) {
            status_ = Status::error(OVSTORAGE_STATUS_INTERNAL, "ovstorage_create_stack failed");
        }
    }
    StackBuilder(const StackBuilder&) = delete;
    StackBuilder& operator=(const StackBuilder&) = delete;
    // A moved-from builder is empty and `Ok`: its recorded failure moves too.
    StackBuilder(StackBuilder&& other) noexcept
        : stack_(std::move(other.stack_)), status_(std::exchange(other.status_, Status{}))
    {
    }
    StackBuilder& operator=(StackBuilder&& other) noexcept
    {
        if (this != &other) {
            stack_ = std::move(other.stack_);
            status_ = std::exchange(other.status_, Status{});
        }
        return *this;
    }

    /// Holds a builder: false once built or moved from.
    bool valid() const noexcept { return stack_ != nullptr; }
    bool ok() const noexcept { return status_.ok(); }
    /// `Ok` until a step fails.
    const Status& status() const noexcept { return status_; }

    /// Declare Layer `instance_id` of `kind`, resolved through `registry`.
    StackBuilder& add_layer(const Registry& registry, const std::string& instance_id, const std::string& kind)
    {
        return step("add_layer(" + instance_id + ", " + kind + ")", {{"instance_id", instance_id}, {"kind", kind}},
                    [&](ovstorage_error_t* error) {
                        return ovstorage_add_layer_to_stack(stack_.get(), registry.raw(), instance_id.c_str(),
                                                         kind.c_str(), error);
                    });
    }

    /// Add or replace a Layer config entry; the factory judges it at build.
    StackBuilder& layer_config(const std::string& instance_id, const std::string& key, ConfigValue value)
    {
        const std::vector<detail::NamedInput> inputs{{"instance_id", instance_id}, {"key", key}};
        if (status_.ok() && stack_ && !value.valid()) {
            // Screen the names before either reaches the message, as step() does.
            if (detail::InputDefect bad = detail::invalid_c_input(inputs)) {
                status_ = input_refused("layer_config", bad);
                return *this;
            }
            status_ = Status::error(OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                    "layer_config(" + instance_id + ", " + key + "): the value could not be created");
            return *this;
        }
        return step("layer_config(" + instance_id + ", " + key + ")", inputs, [&](ovstorage_error_t* error) {
            ovstorage_config_value_t* taken = value.release();
            const ovstorage_status_t rc =
                ovstorage_add_layer_config_to_stack(stack_.get(), instance_id.c_str(), key.c_str(), taken, error);
            if (rc != OVSTORAGE_STATUS_OK) {
                ovstorage_destroy_config_value(taken);
            }
            return rc;
        });
    }

    /// Declare the product identity every backend in this Stack reports.
    /// An absent value passes NULL to C: it is not set, both absent clears
    /// the declaration, and a version without a name emits no token. Any
    /// order, before `build()`.
    StackBuilder& set_product_info(std::optional<std::string> name = std::nullopt,
                                   std::optional<std::string> version = std::nullopt)
    {
        std::vector<detail::NamedInput> inputs;
        if (name) {
            inputs.emplace_back("product_name", *name);
        }
        if (version) {
            inputs.emplace_back("product_version", *version);
        }
        return step("set_product_info", inputs, [&](ovstorage_error_t* error) {
            return ovstorage_set_stack_product_info(stack_.get(), name ? name->c_str() : nullptr,
                                                    version ? version->c_str() : nullptr, error);
        });
    }

    /// Declare the credential persistence ID applied to connections whose
    /// backend kind declares `persistence_id` and whose config does not
    /// spell it. Absent or empty clears the declaration; leading or
    /// trailing Unicode whitespace is refused with `InvalidArgument`. Any
    /// order, before `build()`. Credential hygiene for in-process
    /// co-tenants, not a security boundary.
    StackBuilder& set_persistence_id(std::optional<std::string> id = std::nullopt)
    {
        std::vector<detail::NamedInput> inputs;
        if (id) {
            inputs.emplace_back("persistence_id", *id);
        }
        return step("set_persistence_id", inputs, [&](ovstorage_error_t* error) {
            return ovstorage_set_stack_persistence_id(stack_.get(), id ? id->c_str() : nullptr, error);
        });
    }

    /// Record a connection owned by Layer `target`. Takes `request` in every
    /// case; a request whose own `status()` failed fails this step with it.
    StackBuilder& add_connection(const std::string& target, ConnectionRequest&& request)
    {
        ConnectionRequest taken = std::move(request);
        const std::string what = "add_connection(" + target + ")";
        if (status_.ok() && stack_ && (!taken.status().ok() || !taken.valid())) {
            // Screen the target before it reaches the message, as step() does.
            if (detail::InputDefect bad = detail::invalid_c_input({{"target", target}})) {
                status_ = input_refused("add_connection", bad);
                return *this;
            }
            status_ = taken.status().ok()
                          ? Status::error(OVSTORAGE_STATUS_INVALID_ARGUMENT, "the ConnectionRequest is empty")
                          : taken.status();
            status_.message = what + ": " + status_.message;
            return *this;
        }
        return step(what, {{"target", target}}, [&](ovstorage_error_t* error) {
            ovstorage_connection_request_t* slot = taken.release();
            const ovstorage_status_t rc = ovstorage_add_connection_to_stack(stack_.get(), target.c_str(), &slot, error);
            // NULL when the Stack took it; a declined request is freed here.
            ovstorage_destroy_connection_request(slot);
            return rc;
        });
    }

    StackBuilder& set_root(const std::string& instance_id)
    {
        return step("set_root(" + instance_id + ")", {{"instance_id", instance_id}}, [&](ovstorage_error_t* error) {
            return ovstorage_set_stack_root(stack_.get(), instance_id.c_str(), error);
        });
    }

    /// The `inner` edge of a wrapper Layer.
    StackBuilder& set_inner(const std::string& wrapper_id, const std::string& inner_id)
    {
        return step("set_inner(" + wrapper_id + ", " + inner_id + ")",
                    {{"wrapper_id", wrapper_id}, {"inner_id", inner_id}}, [&](ovstorage_error_t* error) {
                        return ovstorage_set_stack_inner(stack_.get(), wrapper_id.c_str(), inner_id.c_str(), error);
                    });
    }

    /// The `children` edges of a router Layer, in routing order.
    StackBuilder& set_children(const std::string& router_id, const std::vector<std::string>& children)
    {
        std::vector<detail::NamedInput> inputs;
        inputs.emplace_back("router_id", router_id);
        std::vector<const char*> ids;
        for (const std::string& child : children) {
            inputs.emplace_back("child_id", child);
            ids.push_back(child.c_str());
        }
        return step("set_children(" + router_id + ")", inputs, [&](ovstorage_error_t* error) {
            return ovstorage_set_stack_children(stack_.get(), router_id.c_str(), ids.data(), ids.size(), error);
        });
    }

    /// Build the graph (`ovstorage_build_stack_sync`). `runtime_threads` sizes the
    /// process-global runtime on its first start only (0 = default).
    /// Blocking; never call it from an ovstorage callback.
    Result<Stack> build(std::uint32_t runtime_threads = 0)
    {
        if (!status_.ok()) {
            return status_;
        }
        if (!stack_) {
            return Status::error(OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                 "build: the StackBuilder is empty (moved-from or already built)");
        }
        ovstorage_stack_build_options_t options{};
        options.runtime_threads = runtime_threads;
        ovstorage_layer_handle_t* handle = nullptr;
        detail::ErrorSlot error;
        const ovstorage_status_t rc = ovstorage_build_stack_sync(stack_.get(), &options, &handle, error.get());
        if (rc != OVSTORAGE_STATUS_OK) {
            ovstorage_destroy_layer_handle(handle);
            Status out = Status::from_c(rc, error.get(), "ovstorage_build_stack_sync failed");
            out.message = "build: " + out.message;
            return out;
        }
        (void)stack_.release(); // consumed by the successful build
        if (handle == nullptr) {
            return Status::error(OVSTORAGE_STATUS_INTERNAL, "ovstorage_build_stack_sync returned no handle");
        }
        return Stack::from_raw(handle);
    }

    /// The C builder, for calls this class does not wrap.
    ovstorage_stack_t* raw() noexcept { return stack_.get(); }

private:
    // Every step: sticky first failure, a live builder, screened inputs, then
    // the C call with its error slot.
    template <class Call>
    StackBuilder& step(const std::string& what, const std::vector<detail::NamedInput>& inputs, Call&& call)
    {
        if (!status_.ok()) {
            return *this;
        }
        if (!stack_) {
            // Before the preflight has screened the inputs, so name the step
            // only, as input_refused does.
            status_ = Status::error(OVSTORAGE_STATUS_INVALID_ARGUMENT,
                                    step_name(what) + ": the StackBuilder is empty (moved-from or already built)");
            return *this;
        }
        if (detail::InputDefect bad = detail::invalid_c_input(inputs)) {
            status_ = input_refused(step_name(what), bad);
            return *this;
        }
        detail::ErrorSlot error;
        const ovstorage_status_t rc = call(error.get());
        if (rc != OVSTORAGE_STATUS_OK) {
            status_ = Status::from_c(rc, error.get(), "failed");
            status_.message = what + ": " + status_.message;
        }
        return *this;
    }

    // "add_layer(files, file)" -> "add_layer": the step without its inputs.
    static std::string step_name(const std::string& what) { return what.substr(0, what.find('(')); }

    // A refused input names the step only: the defective bytes stay out of
    // the message the preflight exists to keep clean.
    static Status input_refused(const std::string& step, detail::InputDefect bad)
    {
        Status out = detail::invalid_c_input_status(bad);
        out.message = step + ": " + out.message;
        return out;
    }

    detail::Owned<ovstorage_stack_t, ovstorage_destroy_stack> stack_;
    Status status_;
};

} // inline namespace OVSTORAGE_CXX17_ABI_NAMESPACE
} // namespace ovstorage_cxx17

#endif // OVSTORAGE_CXX17_HPP
