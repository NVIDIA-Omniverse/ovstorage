// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// C++ binding runner for the app-level integration suite: the consume side of
// a Rust -> C++ live handoff.
//
// `tests/cpp.rs` composes the SAME routed `ovstorage::Stack` the Rust leg
// drives (one connection per configured backend, over the default wrapper
// chain `alias -> redirect_follower -> retry -> router`), mints one owned
// `OvStoragePlugin_LayerHandle` over its root with `ovstorage::export_handle`,
// and hands it to `ovsx_cloud_driver_run` below once per (backend, scenario).
// This TU imports it with `ovstorage_import_handle`, wraps the result in the
// shipped C++20 RAII wrapper (`ovstorage.hpp`), and drives the scenario
// against the C++ API — the path a real C++ consumer takes.
//
// ## Why the Stack is composed in Rust and not here
//
// The pure-C runtime in `ovstorage-c-source/` is file-backend-only BY DESIGN:
// it carries no HTTP/TLS client and no redirect follower. Azure and S3 answer
// every read with `ReadResult::Redirect`, and this dispatcher rejects one
// outright ("read returned a redirect but this Stack has no redirect
// follower", `src/dispatch.c`). A Stack composed inside pure C therefore
// cannot read a cloud object at all. Importing a handle over the real Rust
// Stack — which *does* have the follower — is what makes cloud coverage
// reachable from C++, and it is also how C++ hosts embed ovstorage in
// practice.
//
// ## Linkage
//
// This TU is compiled together with the FULL pure-C source distribution
// (`ovstorage-c-source/src/*.c`) into ONE standalone shared object (see
// `CMakeLists.txt` beside this file, staged by
// `tools/ovtasks/_test_plugins.py`). That image must NEVER be linked against
// `ovstorage-plugin`'s rlib: both export `ovstorage_plugin_*` symbols and that
// is a hard link collision. The Rust side `dlopen`s it `RTLD_LOCAL` for the
// same reason — see the header comment on
// `ovstorage-core/ovstorage/tests/handoff_c_source.rs`, the same mechanism in
// the opposite direction.
//
// ## Contract of the entry point
//
// One call runs exactly one scenario and reports a tri-state: 0 pass, 77
// skipped (a visible skip with its reason in `err`, matching the "⊘ SKIPPED"
// convention the Rust and Python legs print), anything else a failure with a
// human-readable message in `err`. Nothing is written to stdout/stderr; the
// Rust side owns the reporting so all three legs read alike.

#include "ovstorage.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <cinttypes>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <exception>
#include <fstream>
#include <iterator>
#include <map>
#include <optional>
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace {

// Tri-state result codes. 77 is the ctest SKIP_RETURN_CODE convention and is
// deliberately NOT in the "failure" range: a scenario the C++ API cannot
// express must be visible, and must not be mistaken for a broken backend.
constexpr int DRIVER_PASS = 0;
constexpr int DRIVER_FAIL = 1;
constexpr int DRIVER_SKIP = 77;
constexpr std::size_t MAX_DISCOVERY_ENTRIES = 20000;

struct Outcome {
    int code = DRIVER_PASS;
    std::string message;
};

Outcome passed()
{
    return Outcome{DRIVER_PASS, std::string{}};
}

Outcome skipped(std::string why)
{
    return Outcome{DRIVER_SKIP, std::move(why)};
}

Outcome failed(std::string what)
{
    return Outcome{DRIVER_FAIL, std::move(what)};
}

// Everything a scenario needs beyond the imported handle. `caps` is the
// target root's real advertised capability set, read back over the bridge
// through `RootInfo` (see `capabilities_for`) — the same gate the Rust
// scenarios apply, evaluated against what the C ABI actually carries.
struct Context {
    std::string root;
    std::string prefix;
    ovstorage::Capabilities caps;
};

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

std::span<const std::byte> as_bytes(const std::string& value)
{
    return std::span<const std::byte>(
        reinterpret_cast<const std::byte*>(value.data()), value.size());
}

std::string bytes_to_string(std::span<const std::byte> bytes)
{
    return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
}

bool ends_with(const std::string& value, std::string_view suffix)
{
    return value.size() >= suffix.size()
        && value.compare(value.size() - suffix.size(), suffix.size(), suffix) == 0;
}

// Spelled out rather than printed as a bare integer: a failure line naming
// `Unsupported` is actionable, one naming `7` sends the reader to the header.
const char* status_name(OvStorage_Status status)
{
    switch (status) {
    case OvStorage_Status_Ok: return "Ok";
    case OvStorage_Status_NotFound: return "NotFound";
    case OvStorage_Status_AlreadyExists: return "AlreadyExists";
    case OvStorage_Status_PermissionDenied: return "PermissionDenied";
    case OvStorage_Status_PreconditionFailed: return "PreconditionFailed";
    case OvStorage_Status_Conflict: return "Conflict";
    case OvStorage_Status_DirectoryNotEmpty: return "DirectoryNotEmpty";
    case OvStorage_Status_Unsupported: return "Unsupported";
    case OvStorage_Status_InvalidArgument: return "InvalidArgument";
    case OvStorage_Status_ObjectModified: return "ObjectModified";
    case OvStorage_Status_NoRoute: return "NoRoute";
    case OvStorage_Status_Transient: return "Transient";
    case OvStorage_Status_Cancelled: return "Cancelled";
    case OvStorage_Status_IncompatibleType: return "IncompatibleType";
    case OvStorage_Status_ResourceExhausted: return "ResourceExhausted";
    case OvStorage_Status_PartialCompletion: return "PartialCompletion";
    case OvStorage_Status_PluginRejected: return "PluginRejected";
    case OvStorage_Status_ReadCapExceeded: return "ReadCapExceeded";
    case OvStorage_Status_AlreadyInitialized: return "AlreadyInitialized";
    case OvStorage_Status_Internal: return "Internal";
    }
    // An additive-ABI status this build predates; callers must treat it as
    // Internal-equivalent (see the OvStorage_Status prose in ovstorage.h).
    return "Unknown";
}

std::string describe(const ovstorage::Error& error)
{
    std::string out(status_name(error.code()));
    if (!error.message().empty()) {
        out += ": ";
        out += error.message();
    }
    return out;
}

std::string read_local(const std::string& path)
{
    std::ifstream file(path, std::ios::binary);
    return std::string(
        std::istreambuf_iterator<char>(file), std::istreambuf_iterator<char>());
}

// A payload whose bytes are position-dependent, so a truncated or reordered
// read fails on content rather than only on length.
std::string ramp(std::size_t len)
{
    std::string out;
    out.resize(len);
    for (std::size_t i = 0; i < len; ++i) {
        out[i] = static_cast<char>(i % 251);
    }
    return out;
}

// Every body the driver writes carries bytes no other writer produces. A
// content-addressed store keeps one copy of equal bytes for all its writers,
// so a writer that deletes the last object holding them can withdraw the
// content another writer is uploading at that moment. The helpers below make
// each body unique to the write that sends it.

// FNV-1a over `text`, 64 bits wide.
std::uint64_t fnv1a64(std::string_view text)
{
    std::uint64_t hash = 0xcbf29ce484222325ull;
    for (const char c : text) {
        hash ^= static_cast<unsigned char>(c);
        hash *= 0x100000001b3ull;
    }
    return hash;
}

// The splitmix64 finalizer: a bijection on 64 bits that spreads a small
// change of the input over the whole word.
std::uint64_t splitmix64(std::uint64_t value)
{
    value += 0x9e3779b97f4a7c15ull;
    value = (value ^ (value >> 30)) * 0xbf58476d1ce4e5b9ull;
    value = (value ^ (value >> 27)) * 0x94d049bb133111ebull;
    return value ^ (value >> 31);
}

// The number of the next body this process builds. One counter serves every
// scenario, so two bodies never share a number even under the same prefix.
std::uint64_t next_payload_index()
{
    static std::atomic<std::uint64_t> counter{0};
    return counter.fetch_add(1, std::memory_order_relaxed);
}

// 32 lowercase hex characters that name one body: the hash of `ctx.prefix`,
// then the body's number. The prefix is minted by the Rust side with a random
// salt of that process, which is where the randomness comes from; this side
// adds none of its own.
std::string unique_token(const Context& ctx)
{
    char text[33];
    std::snprintf(text, sizeof text, "%016" PRIx64 "%016" PRIx64,
        fnv1a64(ctx.prefix), next_payload_index());
    return std::string(text);
}

// `literal` followed by " #" and a fresh token. The literal stays readable in
// the stored object; the suffix makes the bytes unique.
std::string unique_payload(const Context& ctx, std::string_view literal)
{
    std::string out(literal);
    out += " #";
    out += unique_token(ctx);
    return out;
}

// `len` bytes generated from a key no other body has. Each eight-byte word is
// derived from its own position, so the bytes stay position-dependent as in
// `ramp`: a truncated or reordered read fails on content. The body as a
// whole is one no other call produces.
std::string seeded_bytes(const Context& ctx, std::size_t len)
{
    const std::uint64_t key = fnv1a64(ctx.prefix) ^ splitmix64(next_payload_index());
    std::string out;
    out.resize(len);
    std::uint64_t word = 0;
    for (std::size_t i = 0; i < len; ++i) {
        if (i % 8 == 0) {
            word = splitmix64(key + (static_cast<std::uint64_t>(i / 8) + 1) * 0x9e3779b97f4a7c15ull);
        }
        out[i] = static_cast<char>(static_cast<unsigned char>(word >> (8 * (i % 8))));
    }
    return out;
}

// S3, Azure and GCS name the version a write creates in the response to it,
// so their write results carry that version's pin wherever the target
// versions; any other backend may leave its write results unpinned. The
// scheme of the target's address root is what names the backend on this side
// of the handoff.
bool write_names_its_version(const Context& ctx)
{
    return ctx.root.starts_with("s3://") || ctx.root.starts_with("azure://")
        || ctx.root.starts_with("gs://");
}

// Whether the target is a Hugging Face repository: a model, dataset or space
// reached through a branch, as opposed to a bucket, which has no commits.
// Every write and delete there is a commit on that branch, and the versions
// of a path are the commits of the whole branch. This is the one place the
// driver decides it; the read-only repository fixture also answers true, but
// it never reaches the write scenarios that ask.
bool is_hub_repository(const Context& ctx)
{
    return ctx.root.starts_with("hf://") && !ctx.root.starts_with("hf://buckets/");
}

bool is_hex_of_length(const std::string& value, std::size_t length)
{
    return value.size() == length
        && std::all_of(value.begin(), value.end(), [](unsigned char c) {
               return std::isxdigit(c) != 0;
           });
}

// Whether the target is a Hugging Face Storage Bucket, which has no commits
// and stores every object through Xet.
bool is_hub_bucket(const Context& ctx)
{
    return ctx.root.starts_with("hf://buckets/");
}

// Whether `etag` has the shape of a Xet content hash: 64 lowercase hex
// characters. Mirrors `is_xet_hash` in scenarios.rs.
bool is_xet_hash(const std::string& etag)
{
    return etag.size() == 64
        && std::all_of(etag.begin(), etag.end(), [](unsigned char c) {
               return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
           });
}

// The two etag shapes a Hugging Face repository file reports. A path the
// repository's `.gitattributes` tracks is an LFS file at any size and its
// etag is the sha256 of the content; a small untracked path is committed
// inline and its etag is its git blob id.
constexpr std::size_t HUB_LFS_ETAG_LENGTH = 64;
constexpr std::size_t HUB_INLINE_ETAG_LENGTH = 40;

// The failure line for a file the Hub stored in the other class. Which class
// a path gets is decided by the `.gitattributes` on the branch, and the
// scenarios rely on the split: `copy` is native only for an LFS source, and
// the inline commit path is reached only through the untracked keys. Mirrors
// `assert_hub_storage_class` in scenarios.rs.
std::string describe_storage_class(
    const std::string& what, const std::string& etag, const char* expected)
{
    return what + ": the Hub did not store the file as " + expected + " (etag \""
        + etag + "\"). The run branch does not carry the fixture's .gitattributes: "
        "it must be cut from main, where *.bin is tracked and *.txt is not.";
}

// Whether a write result's pin agrees with the flagged stat of the object
// that write committed, with no other writer in between: exactly that stat's
// pin, present or absent, on S3, Azure and GCS; on any other backend only a
// pin the result does carry has to be the stat's. Mirrors
// `assert_write_result_pin` in scenarios.rs.
bool write_result_pin_agrees(
    const Context& ctx, const std::optional<std::string>& written,
    const std::optional<std::string>& flagged)
{
    if (!written && !write_names_its_version(ctx)) {
        return true;
    }
    return written == flagged;
}

// The two pins of a failed `write_result_pin_agrees`, for its failure line.
std::string describe_pins(
    const std::optional<std::string>& written,
    const std::optional<std::string>& flagged)
{
    return "write result " + written.value_or("none") + ", flagged stat "
        + flagged.value_or("none");
}

// Assert inside a coroutine. Every scenario body is a coroutine, so a failed
// check cannot `return` — it `co_return`s the failure Outcome, which the
// caller relays verbatim into the caller-supplied `err` buffer.
#define OVSX_CHECK(condition, message)                                        \
    do {                                                                      \
        if (!(condition)) {                                                   \
            co_return ovstorage::Result<Outcome>::success(failed(message));   \
        }                                                                     \
    } while (false)

// `result` must be an lvalue (it is evaluated more than once).
#define OVSX_OK(result, what)                                                 \
    OVSX_CHECK((result).has_value(),                                          \
        std::string(what) + " failed: " + describe((result).error()))

#define OVSX_ERROR_IS(result, expected, what)                                 \
    OVSX_CHECK(!(result).has_value() && (result).error().code() == (expected), \
        std::string(what) + ": expected " + status_name(expected) + ", got "  \
            + ((result).has_value() ? std::string("Ok")                       \
                                    : describe((result).error())))

// ---------------------------------------------------------------------------
// Scenarios
// ---------------------------------------------------------------------------
//
// Each mirrors the assertions of the same-named `async fn` in
// `ovstorage-integration-tests/src/scenarios.rs`. Objects are written only
// under `ctx.prefix` (run-unique, minted by the Rust side) and discarded again
// on the way out; `tests/cpp.rs` sweeps the prefix afterwards as a net for a
// scenario that fails mid-flight.

// Delete a fixture object on the way out of a scenario, ignoring the result.
//
// On a Hugging Face repository this does nothing. A delete there is a commit,
// and the branch the suite writes to is deleted as a whole after the run, so
// a delete per object would reclaim nothing and would add a commit for every
// fixture. A delete that a scenario asserts on is not an exit delete and
// calls `delete_object` itself.
ovstorage::task<void> discard(
    const ovstorage::LayerHandle& layer, const Context& ctx, std::string address)
{
    if (!is_hub_repository(ctx)) {
        (void)co_await layer.delete_object(std::move(address));
    }
    co_return ovstorage::Result<void>::success();
}

ovstorage::task<Outcome> write_stat_read(
    const ovstorage::LayerHandle& layer, const Context& ctx)
{
    const std::string address = ctx.prefix + "obj.bin";
    const std::string payload = unique_payload(ctx, "hello-live-world");

    auto written = co_await layer.write(address, as_bytes(payload));
    OVSX_OK(written, "write");

    auto stated = co_await layer.stat(address);
    OVSX_OK(stated, "stat");
    OVSX_CHECK(stated.value().has_size() && stated.value().size() == payload.size(),
        "stat reports size: expected " + std::to_string(payload.size()));
    if (is_hub_repository(ctx)) {
        // Almost every key of the suite ends in `.bin`, so this one pin says
        // how the run branch stores them all.
        OVSX_CHECK(is_hex_of_length(stated.value().etag(), HUB_LFS_ETAG_LENGTH),
            describe_storage_class("stat after write", stated.value().etag(), "LFS"));
    }
    if (is_hub_bucket(ctx)) {
        // A bucket stores every object through Xet, so any other shape means
        // the identity came from somewhere else.
        OVSX_CHECK(is_xet_hash(stated.value().etag()),
            "stat after write: a Storage Bucket object's etag is its Xet hash, 64 lowercase "
            "hex characters, not \"" + stated.value().etag() + "\"");
    }

    auto read = co_await layer.read_bytes(address);
    OVSX_OK(read, "read_bytes");
    OVSX_CHECK(bytes_to_string(read.value().first.span()) == payload,
        "round-trip bytes match");

    // The primary target need not version: the default S3 bucket and Azurite
    // answer no pin on either side. `get_latest_version` makes the same check
    // on the versioned fixtures, where the pin is present.
    OvStorage_StatOptions flagged_options{};
    flagged_options.versioned_address = true;
    auto flagged = co_await layer.stat(address, flagged_options);
    OVSX_OK(flagged, "flagged stat");
    const auto written_pin = written.value().versioned_address();
    const auto flagged_pin = flagged.value().versioned_address();
    OVSX_CHECK(write_result_pin_agrees(ctx, written_pin, flagged_pin),
        "the write result's pin is the flagged stat's: "
            + describe_pins(written_pin, flagged_pin));

    auto again = co_await layer.read_bytes(address);
    OVSX_OK(again, "repeat read_bytes");
    OVSX_CHECK(bytes_to_string(again.value().first.span()) == payload,
        "repeat read bytes match");

    (void)co_await discard(layer, ctx, address);
    co_return ovstorage::Result<Outcome>::success(passed());
}

ovstorage::task<Outcome> write_creates_missing_ancestors(
    const ovstorage::LayerHandle& layer, const Context& ctx)
{
    const std::string leaf = ctx.prefix + "fresh/nested/leaf.bin";
    const std::string sibling = ctx.prefix + "fresh/nested/sibling.bin";
    const std::string payload = unique_payload(ctx, "fresh nested leaf");
    const std::string sibling_payload = unique_payload(ctx, "sibling in the same folder");

    auto before = co_await layer.stat(leaf);
    OVSX_ERROR_IS(before, OvStorage_Status_NotFound, "stat before the write");

    auto written = co_await layer.write(leaf, as_bytes(payload));
    OVSX_OK(written, "write leaf");
    auto stated = co_await layer.stat(leaf);
    OVSX_OK(stated, "stat leaf after write");
    OVSX_CHECK(stated.value().has_size() && stated.value().size() == payload.size(),
        "stat reports leaf size");
    auto read = co_await layer.read_bytes(leaf);
    OVSX_OK(read, "read leaf");
    OVSX_CHECK(bytes_to_string(read.value().first.span()) == payload,
        "leaf round-trip bytes match");

    auto sibling_written = co_await layer.write(sibling, as_bytes(sibling_payload));
    OVSX_OK(sibling_written, "write sibling");
    auto sibling_read = co_await layer.read_bytes(sibling);
    OVSX_OK(sibling_read, "read sibling");
    OVSX_CHECK(bytes_to_string(sibling_read.value().first.span()) == sibling_payload,
        "sibling round-trip bytes match");

    if (ctx.caps.raw().supports_list) {
        auto listed = co_await layer.list(ctx.prefix, /*recursive=*/false,
            ovstorage::InfoFields::none, MAX_DISCOVERY_ENTRIES);
        OVSX_OK(listed, "list fresh prefix");
        bool saw_directory = false;
        bool saw_file = false;
        for (std::size_t i = 0; i < listed.value().size(); ++i) {
            const OvStorage_ObjectKind kind = listed.value().info(i).kind();
            if (kind == OvStorage_ObjectKind_File) {
                saw_file = true;
            } else {
                saw_directory = true;
            }
        }
        OVSX_CHECK(saw_directory, "list folds fresh/ into a directory entry");
        OVSX_CHECK(!saw_file, "non-recursive list must not return nested files");

        auto recursive = co_await layer.list(ctx.prefix + "fresh/", /*recursive=*/true,
            ovstorage::InfoFields::none, MAX_DISCOVERY_ENTRIES);
        OVSX_OK(recursive, "recursive list of fresh/");
        bool saw_leaf = false;
        for (std::size_t i = 0; i < recursive.value().size(); ++i) {
            saw_leaf = saw_leaf
                || ends_with(recursive.value().address(i), "fresh/nested/leaf.bin");
        }
        OVSX_CHECK(saw_leaf, "recursive list returns the nested leaf");
    }

    (void)co_await discard(layer, ctx, leaf);
    (void)co_await discard(layer, ctx, sibling);
    co_return ovstorage::Result<Outcome>::success(passed());
}

ovstorage::task<Outcome> delete_object(
    const ovstorage::LayerHandle& layer, const Context& ctx)
{
    const std::string address = ctx.prefix + "gone.bin";
    const std::string payload = unique_payload(ctx, "x");

    auto written = co_await layer.write(address, as_bytes(payload));
    OVSX_OK(written, "write");
    auto deleted = co_await layer.delete_object(address);
    OVSX_OK(deleted, "delete");
    auto stated = co_await layer.stat(address);
    OVSX_ERROR_IS(stated, OvStorage_Status_NotFound, "stat after delete");

    co_return ovstorage::Result<Outcome>::success(passed());
}

// Seed `a.txt`, `b.txt` and `sub/c.txt` under `ctx.prefix`; the two list
// scenarios share the fixture but each mints its own prefix.
ovstorage::task<Outcome> seed_list_children(
    const ovstorage::LayerHandle& layer, const Context& ctx)
{
    for (const char* key : {"a.txt", "b.txt", "sub/c.txt"}) {
        const std::string payload = unique_payload(ctx, "data");
        auto written = co_await layer.write(ctx.prefix + key, as_bytes(payload));
        OVSX_OK(written, std::string("write child ") + key);
    }
    co_return ovstorage::Result<Outcome>::success(passed());
}

ovstorage::task<void> delete_list_children(
    const ovstorage::LayerHandle& layer, const Context& ctx)
{
    for (const char* key : {"a.txt", "b.txt", "sub/c.txt"}) {
        (void)co_await discard(layer, ctx, ctx.prefix + key);
    }
    co_return ovstorage::Result<void>::success();
}

ovstorage::task<Outcome> list_prefix_delimiter(
    const ovstorage::LayerHandle& layer, const Context& ctx)
{
    if (!ctx.caps.raw().supports_list) {
        co_return ovstorage::Result<Outcome>::success(
            skipped("missing capability supports_list"));
    }
    auto seeded = co_await seed_list_children(layer, ctx);
    OVSX_OK(seeded, "seed");
    OVSX_CHECK(seeded.value().code == DRIVER_PASS, seeded.value().message);

    auto listed = co_await layer.list(ctx.prefix, /*recursive=*/false,
        ovstorage::InfoFields::none, MAX_DISCOVERY_ENTRIES);
    OVSX_OK(listed, "list");

    bool saw_a = false;
    bool saw_b = false;
    bool saw_nested = false;
    bool saw_directory = false;
    for (std::size_t i = 0; i < listed.value().size(); ++i) {
        const std::string address = listed.value().address(i);
        const OvStorage_ObjectKind kind = listed.value().info(i).kind();
        if (kind == OvStorage_ObjectKind_File) {
            saw_a = saw_a || ends_with(address, "a.txt");
            saw_b = saw_b || ends_with(address, "b.txt");
            saw_nested = saw_nested || ends_with(address, "sub/c.txt");
        } else {
            saw_directory = true;
        }
    }
    (void)co_await delete_list_children(layer, ctx);

    OVSX_CHECK(saw_a && saw_b, "list returns the direct file children a.txt + b.txt");
    OVSX_CHECK(!saw_nested, "non-recursive list must not return nested files");
    OVSX_CHECK(saw_directory, "list folds sub/ into a directory entry");

    co_return ovstorage::Result<Outcome>::success(passed());
}

ovstorage::task<Outcome> list_recursive_and_streaming(
    const ovstorage::LayerHandle& layer, const Context& ctx)
{
    if (!ctx.caps.raw().supports_list) {
        co_return ovstorage::Result<Outcome>::success(
            skipped("missing capability supports_list"));
    }
    auto seeded = co_await seed_list_children(layer, ctx);
    OVSX_OK(seeded, "seed");
    OVSX_CHECK(seeded.value().code == DRIVER_PASS, seeded.value().message);

    // The backend follows its own continuation inside the stream, so on a
    // paginating cloud target this exercises REAL backend pagination with no
    // caller-visible token. A bounded collection reports that it stopped
    // early instead of presenting its prefix as the whole directory.
    auto bounded = co_await layer.list(ctx.prefix, /*recursive=*/false,
        ovstorage::InfoFields::size, /*max_results=*/1);
    OVSX_OK(bounded, "bounded list");
    OVSX_CHECK(bounded.value().size() == 1,
        "bounded collection size: expected 1, got "
            + std::to_string(bounded.value().size()));
    OVSX_CHECK(bounded.value().truncated(),
        "a bound below the child count must be reported as truncated");
    {
        const ovstorage::InfoView info = bounded.value().info(0);
        OVSX_CHECK(info.has_size() || info.kind() != OvStorage_ObjectKind_File,
            "listing requesting size returns file sizes");
    }

    // The bounded collection drains the stream within the discovery cap:
    // three children (two files and the folded sub/ entry), each exactly
    // once, so a backend whose internal continuation restarted the listing
    // would repeat entries.
    auto complete = co_await layer.list(ctx.prefix, /*recursive=*/false,
        ovstorage::InfoFields::none, MAX_DISCOVERY_ENTRIES);
    OVSX_OK(complete, "complete list");
    OVSX_CHECK(!complete.value().truncated(),
        "the bounded collection drains the stream");
    {
        std::set<std::string> distinct;
        for (std::size_t i = 0; i < complete.value().size(); ++i) {
            distinct.insert(complete.value().address(i));
        }
        OVSX_CHECK(distinct.size() == complete.value().size(),
            "the streamed listing must not repeat entries");
        OVSX_CHECK(complete.value().size() == 3,
            "the streamed listing carries a.txt, b.txt and the folded sub/ "
            "entry, got " + std::to_string(complete.value().size()));
        OVSX_CHECK(distinct.count(bounded.value().address(0)) == 1,
            "the bounded prefix is a prefix of the complete listing");
    }

    // The streamed form observes the same entries without buffering.
    std::size_t streamed = 0;
    auto stream_outcome = co_await layer.list_stream(
        ctx.prefix, OvStorage_ListOptions{}, nullptr,
        [&](const ovstorage::InfoView&) { ++streamed; });
    OVSX_OK(stream_outcome, "list_stream");
    OVSX_CHECK(streamed == 3,
        "list_stream delivers every entry once, got " + std::to_string(streamed));

    auto recursive = co_await layer.list(ctx.prefix, /*recursive=*/true,
        ovstorage::InfoFields::none, MAX_DISCOVERY_ENTRIES);
    OVSX_OK(recursive, "recursive list");
    bool saw_nested = false;
    for (std::size_t i = 0; i < recursive.value().size(); ++i) {
        saw_nested = saw_nested || ends_with(recursive.value().address(i), "sub/c.txt");
    }
    (void)co_await delete_list_children(layer, ctx);
    OVSX_CHECK(saw_nested, "recursive list includes the nested file sub/c.txt");

    co_return ovstorage::Result<Outcome>::success(passed());
}

ovstorage::task<Outcome> copy_object(
    const ovstorage::LayerHandle& layer, const Context& ctx)
{
    const std::string src = ctx.prefix + "src.bin";
    const std::string dst = ctx.prefix + "dst.bin";
    const std::string payload = unique_payload(ctx, "copy-me");

    auto written = co_await layer.write(src, as_bytes(payload));
    OVSX_OK(written, "write src");
    auto copied = co_await layer.copy(src, dst);
    OVSX_OK(copied, "copy");
    auto read = co_await layer.read_bytes(dst);
    OVSX_OK(read, "read dst");
    const bool preserved = bytes_to_string(read.value().first.span()) == payload;

    (void)co_await discard(layer, ctx, src);
    (void)co_await discard(layer, ctx, dst);
    OVSX_CHECK(preserved, "copy preserved bytes");

    co_return ovstorage::Result<Outcome>::success(passed());
}

ovstorage::task<Outcome> rename_object(
    const ovstorage::LayerHandle& layer, const Context& ctx)
{
    const std::string src = ctx.prefix + "from.bin";
    const std::string dst = ctx.prefix + "to.bin";
    const std::string payload = unique_payload(ctx, "move-me");

    auto written = co_await layer.write(src, as_bytes(payload));
    OVSX_OK(written, "write src");
    auto renamed = co_await layer.rename(src, dst);
    OVSX_OK(renamed, "rename");
    auto read = co_await layer.read_bytes(dst);
    OVSX_OK(read, "read dst");
    const bool preserved = bytes_to_string(read.value().first.span()) == payload;
    auto stated = co_await layer.stat(src);
    const bool source_gone = !stated.has_value()
        && stated.error().code() == OvStorage_Status_NotFound;

    (void)co_await discard(layer, ctx, dst);
    OVSX_CHECK(preserved, "rename preserved bytes");
    OVSX_CHECK(source_gone, "src gone after rename: expected NotFound");

    co_return ovstorage::Result<Outcome>::success(passed());
}

ovstorage::task<Outcome> update_metadata(
    const ovstorage::LayerHandle& layer, const Context& ctx)
{
    // The Rust scenario also accepts a backend that can only emulate the
    // patch by rewriting the object, because it can set
    // `UpdateMetadataOptions::allow_rewrite_emulation`. The C ABI's
    // `OvStorage_UpdateMetadataOptions` carries no such flag and the
    // dispatcher zero-initializes the plugin request, so the emulation path
    // is unreachable from C/C++ and only a native patch can run here.
    if (!ctx.caps.raw().supports_native_metadata_patch) {
        const char* why = ctx.caps.raw().supports_metadata_rewrite_emulation
            ? "backend advertises only supports_metadata_rewrite_emulation, and the C "
              "ABI's OvStorage_UpdateMetadataOptions has no allow_rewrite_emulation flag"
            : "missing capability supports_native_metadata_patch";
        co_return ovstorage::Result<Outcome>::success(skipped(why));
    }

    const std::string address = ctx.prefix + "meta.bin";
    const std::string payload = unique_payload(ctx, "with-metadata");
    auto written = co_await layer.write(address, as_bytes(payload));
    OVSX_OK(written, "write");

    // C# identifiers, not hyphenated keys: Azure rejects the latter.
    ovstorage::UpdateMetadataOptions set;
    auto set_value = set.set("ov_test_key", "ov_test_value");
    OVSX_OK(set_value, "UpdateMetadataOptions::set(ov_test_key)");
    auto set_doomed = set.set("ov_remove_key", "remove_me");
    OVSX_OK(set_doomed, "UpdateMetadataOptions::set(ov_remove_key)");
    auto applied = co_await layer.update_metadata(address, set);
    OVSX_OK(applied, "update_metadata");

    ovstorage::UpdateMetadataOptions remove;
    auto removal = remove.remove("ov_remove_key");
    OVSX_OK(removal, "UpdateMetadataOptions::remove(ov_remove_key)");
    auto removed = co_await layer.update_metadata(address, remove);
    OVSX_OK(removed, "update_metadata remove");

    auto stated = co_await layer.stat(address, ovstorage::InfoFields::user_metadata);
    OVSX_OK(stated, "stat requesting user metadata");
    bool echoed = false;
    bool removed_key_present = false;
    for (const auto& entry : stated.value().user_metadata()) {
        echoed = echoed
            || (entry.first == "ov_test_key" && entry.second == "ov_test_value");
        removed_key_present = removed_key_present || entry.first == "ov_remove_key";
    }

    (void)co_await discard(layer, ctx, address);
    OVSX_CHECK(echoed, "metadata key echoed back as ov_test_key=ov_test_value");
    OVSX_CHECK(!removed_key_present, "metadata removal should drop ov_remove_key");

    co_return ovstorage::Result<Outcome>::success(passed());
}

// The Rust leg drives this scenario through an attributing host, which reads
// the principal off the request extensions. The C ABI carries no request
// extensions, so this leg cannot present a principal and mirrors the portable
// half instead: the reserved attribution key `ovstorage_modified_by` is a
// metadata name every backend stores and reports under exactly that spelling,
// beside ordinary caller metadata.
ovstorage::task<Outcome> attribution_round_trip(
    const ovstorage::LayerHandle& layer, const Context& ctx)
{
    // Same narrowing as `update_metadata`: the C ABI's
    // `OvStorage_UpdateMetadataOptions` has no `allow_rewrite_emulation` flag,
    // so only a native metadata patch is reachable from C/C++.
    if (!ctx.caps.raw().supports_native_metadata_patch) {
        const char* why = ctx.caps.raw().supports_metadata_rewrite_emulation
            ? "backend advertises only supports_metadata_rewrite_emulation, and the C "
              "ABI's OvStorage_UpdateMetadataOptions has no allow_rewrite_emulation flag"
            : "missing capability supports_native_metadata_patch";
        co_return ovstorage::Result<Outcome>::success(skipped(why));
    }

    const std::string address = ctx.prefix + "attributed.bin";
    const std::string payload = unique_payload(ctx, "attributed");
    auto written = co_await layer.write(address, as_bytes(payload));
    OVSX_OK(written, "write");

    ovstorage::UpdateMetadataOptions set;
    auto set_stamp = set.set("ovstorage_modified_by", "alice@example.com");
    OVSX_OK(set_stamp, "UpdateMetadataOptions::set(ovstorage_modified_by)");
    auto set_author = set.set("author", "caller");
    OVSX_OK(set_author, "UpdateMetadataOptions::set(author)");
    auto applied = co_await layer.update_metadata(address, set);
    OVSX_OK(applied, "update_metadata");

    auto stated = co_await layer.stat(address, ovstorage::InfoFields::user_metadata);
    OVSX_OK(stated, "stat requesting user metadata");
    bool stamped = false;
    bool authored = false;
    for (const auto& entry : stated.value().user_metadata()) {
        stamped = stamped
            || (entry.first == "ovstorage_modified_by" && entry.second == "alice@example.com");
        authored = authored || (entry.first == "author" && entry.second == "caller");
    }

    (void)co_await discard(layer, ctx, address);
    OVSX_CHECK(stamped, "reserved key read back as ovstorage_modified_by=alice@example.com");
    OVSX_CHECK(authored, "caller metadata read back as author=caller");

    co_return ovstorage::Result<Outcome>::success(passed());
}

ovstorage::task<Outcome> check_access(
    const ovstorage::LayerHandle& layer, const Context& ctx)
{
    if (!ctx.caps.raw().supports_access_check) {
        co_return ovstorage::Result<Outcome>::success(
            skipped("missing capability supports_access_check"));
    }
    // The verdict is asserted, not merely its well-formedness: every
    // credential this suite configures is one the fixture grants read on, so
    // a deny here is a real regression rather than a legitimate policy answer.
    auto decision = co_await layer.check_access(ctx.root, /*read=*/true);
    OVSX_OK(decision, "check_access");
    OVSX_CHECK(decision.value().allowed() && !decision.value().denied_ops().read,
        "configured default target should allow read access: " + decision.value().reason());

    co_return ovstorage::Result<Outcome>::success(passed());
}

ovstorage::task<Outcome> error_path_not_found(
    const ovstorage::LayerHandle& layer, const Context& ctx)
{
    const std::string address = ctx.prefix + "missing.bin";
    auto stated = co_await layer.stat(address);
    OVSX_ERROR_IS(stated, OvStorage_Status_NotFound, "stat missing");
    auto read = co_await layer.read_bytes(address);
    OVSX_ERROR_IS(read, OvStorage_Status_NotFound, "read missing");

    co_return ovstorage::Result<Outcome>::success(passed());
}

ovstorage::task<Outcome> read_stream_and_materialize(
    const ovstorage::LayerHandle& layer, const Context& ctx)
{
    const std::string address = ctx.prefix + "stream-read.bin";
    const std::string payload = seeded_bytes(ctx, 4096);

    auto written = co_await layer.write(address, as_bytes(payload));
    OVSX_OK(written, "write");

    // Bytes only. The Rust scenario also asserts the stream's `info.size`,
    // but `OvStorage_ReadStreamCallback` delivers `(chunk, error, done)` and
    // no `Info`, so the C++ wrapper has no size to hand back.
    auto streamed = co_await layer.read_stream(address);
    OVSX_OK(streamed, "read_stream");
    const bool stream_matches = bytes_to_string(std::span<const std::byte>(
        streamed.value().data(), streamed.value().size())) == payload;

    // On cloud targets this is served by the redirect follower's staged
    // temp-file fallback, with no byte cache composed.
    auto local = co_await layer.read_local_file(address);
    OVSX_OK(local, "read_local_file");
    const bool materialized_matches = read_local(local.value().path()) == payload;

    (void)co_await discard(layer, ctx, address);
    OVSX_CHECK(stream_matches, "read_stream bytes match");
    OVSX_CHECK(materialized_matches, "materialized bytes match");

    co_return ovstorage::Result<Outcome>::success(passed());
}

ovstorage::task<Outcome> range_read(
    const ovstorage::LayerHandle& layer, const Context& ctx)
{
    if (!ctx.caps.raw().supports_write) {
        co_return ovstorage::Result<Outcome>::success(skipped("missing capability supports_write"));
    }
    const std::string address = ctx.prefix + "ranged.bin";
    const std::string payload = unique_payload(ctx, ramp(32));
    auto written = co_await layer.write(address, as_bytes(payload));
    OVSX_OK(written, "write");
    ovstorage::ReadOptions options;
    options.range_start = 4;
    options.range_end_inclusive = 11;
    auto ranged = co_await layer.read_bytes(address, options);
    if (!ranged.has_value() && ranged.error().code() == OvStorage_Status_Unsupported) {
        co_return ovstorage::Result<Outcome>::success(skipped("backend does not support range reads"));
    }
    OVSX_OK(ranged, "ranged read");
    (void)co_await discard(layer, ctx, address);
    OVSX_CHECK(ranged.value().first.string() == payload.substr(4, 8), "range equals the requested slice");
    co_return ovstorage::Result<Outcome>::success(passed());
}

struct StreamState {
    std::vector<std::string> chunks;
    std::size_t next = 0;
};

OvStorage_WriteStreamStep next_chunk(void* state, OvStorage_Bytes* out,
    OvStorage_Status*, const char**)
{
    auto* stream = static_cast<StreamState*>(state);
    if (stream->next == stream->chunks.size()) return OvStorage_WriteStreamStep_End;
    const std::string& chunk = stream->chunks[stream->next++];
    *out = OvStorage_Bytes{};
    out->data = reinterpret_cast<const std::uint8_t*>(chunk.data());
    out->len = chunk.size();
    return OvStorage_WriteStreamStep_Chunk;
}

void drop_stream(void* state) { delete static_cast<StreamState*>(state); }

ovstorage::task<Outcome> write_stream(
    const ovstorage::LayerHandle& layer, const Context& ctx)
{
    if (!ctx.caps.raw().supports_write_stream) {
        co_return ovstorage::Result<Outcome>::success(skipped("missing capability supports_write_stream"));
    }
    const std::string address = ctx.prefix + "stream.bin";
    constexpr std::size_t chunk_size = 1u << 20;
    // Eight chunks cross every object store's multipart or block threshold. A
    // Hugging Face repository reads ahead ten mebibytes of a streamed body and
    // writes a stream that ends inside that window as plain bytes; only a
    // longer one takes the streamed upload path, so that target gets twelve.
    const std::size_t full_chunk_count = is_hub_repository(ctx) ? 12 : 8;
    const std::size_t chunk_count =
        std::getenv("OVSTORAGE_LIVE_FAST") == nullptr ? full_chunk_count : 1;
    const std::string payload = seeded_bytes(ctx, chunk_size * chunk_count);
    std::vector<std::string> chunks;
    chunks.reserve(chunk_count);
    for (std::size_t i = 0; i < chunk_count; ++i) {
        chunks.push_back(payload.substr(i * chunk_size, chunk_size));
    }
    auto* state = new StreamState{std::move(chunks), 0};
    ovstorage::WriteStream stream(state, next_chunk, drop_stream);
    // An absent size hint selects the backend's multipart/block-staging path.
    auto written = co_await layer.write_stream(address, std::move(stream));
    OVSX_OK(written, "streaming write");
    auto read = co_await layer.read_bytes(address);
    OVSX_OK(read, "read streamed object");
    (void)co_await discard(layer, ctx, address);
    OVSX_CHECK(read.value().first.string() == payload, "streamed bytes match");
    co_return ovstorage::Result<Outcome>::success(passed());
}

ovstorage::task<Outcome> get_latest_version(
    const ovstorage::LayerHandle& layer, const Context& ctx)
{
    if (!ctx.caps.raw().supports_version_listing) {
        co_return ovstorage::Result<Outcome>::success(skipped("missing capability supports_version_listing"));
    }
    const std::string address = ctx.prefix + "latest.bin";
    const std::string v1 = unique_payload(ctx, "v1");
    const std::string v2 = unique_payload(ctx, "v2");
    auto first = co_await layer.write(address, as_bytes(v1));
    OVSX_OK(first, "write v1");
    auto second = co_await layer.write(address, as_bytes(v2));
    OVSX_OK(second, "write v2");

    // The first write's pin names the bytes that write committed, and still
    // does after the second write has replaced the head.
    const auto first_pin = first.value().versioned_address();
    const auto second_pin = second.value().versioned_address();
    OVSX_CHECK(first_pin || !write_names_its_version(ctx),
        "the first write's result carries a pin on a versioned target");
    if (first_pin) {
        OVSX_CHECK(first_pin != second_pin,
            "each write's pin names the version that write created, but both "
            "results report " + *first_pin);
        auto superseded = co_await layer.read_bytes(*first_pin);
        OVSX_OK(superseded, "read through the first write's pin");
        OVSX_CHECK(superseded.value().first.string() == v1,
            "the first write's pin reads the bytes the first write committed");
    }

    auto latest = co_await layer.get_latest_version(address);
    OVSX_OK(latest, "get_latest_version");
    OVSX_CHECK(!latest.value().version().empty(), "latest version is concrete");
    const auto versioned_address = latest.value().versioned_address();
    OVSX_CHECK(latest.value().address() != address, "latest address is version-pinned");
    OVSX_CHECK(versioned_address && *versioned_address == latest.value().address(),
        "latest versioned address is present and agrees with its address");
    auto read = co_await layer.read_bytes(latest.value().address());
    OVSX_OK(read, "read latest version");

    OvStorage_StatOptions stat_options{};
    stat_options.versioned_address = true;
    auto flagged = co_await layer.stat(address, stat_options);
    OVSX_OK(flagged, "flagged stat of the head");
    OVSX_CHECK(flagged.value().versioned_address() == versioned_address,
        "a flagged stat of the head agrees with get_latest_version");
    // The fixture versions, so the flagged stat's pin is present, and the
    // write that created the head reported that same pin in its result.
    const auto flagged_pin = flagged.value().versioned_address();
    OVSX_CHECK(write_result_pin_agrees(ctx, second_pin, flagged_pin),
        "the pin of the write that created the head is the flagged stat's: "
            + describe_pins(second_pin, flagged_pin));

    OvStorage_ListOptions list_options{};
    list_options.versioned_address = true;
    auto listed = co_await layer.list(ctx.prefix, list_options);
    OVSX_OK(listed, "flagged list of the parent prefix");
    bool found = false;
    for (std::size_t i = 0; i < listed.value().size(); ++i) {
        if (ends_with(listed.value().address(i), "latest.bin")) {
            found = true;
            OVSX_CHECK(listed.value().info(i).versioned_address() == versioned_address,
                "a flagged list entry for the head agrees with get_latest_version");
        }
    }
    OVSX_CHECK(found, "flagged list of the prefix names latest.bin");

    (void)co_await discard(layer, ctx, address);
    OVSX_CHECK(read.value().first.string() == v2, "latest version reads newest body");
    co_return ovstorage::Result<Outcome>::success(passed());
}

ovstorage::task<Outcome> conditional_write(
    const ovstorage::LayerHandle& layer, const Context& ctx)
{
    if (!ctx.caps.raw().supports_no_overwrite_write && !ctx.caps.raw().supports_if_match_write)
        co_return ovstorage::Result<Outcome>::success(skipped("no conditional-write capability"));

    const std::string address = ctx.prefix + "cas.bin";
    const std::string v1 = unique_payload(ctx, "v1");
    const std::string v2 = unique_payload(ctx, "v2");
    const std::string v3 = unique_payload(ctx, "v3-rewritten-content");
    const std::string v4 = unique_payload(ctx, "v4");
    auto seeded = co_await layer.write(address, as_bytes(v1));
    OVSX_OK(seeded, "seed write");

    if (ctx.caps.raw().supports_no_overwrite_write) {
        auto rejected = co_await layer.write(
            address, as_bytes(v2), /*no_overwrite=*/true);
        // The file backend answers AlreadyExists; the cloud backends implement
        // no-overwrite as If-None-Match:* and surface the 412 as
        // PreconditionFailed. Both mean the guard rejected the write.
        const bool guarded = !rejected.has_value()
            && (rejected.error().code() == OvStorage_Status_AlreadyExists
                || rejected.error().code() == OvStorage_Status_PreconditionFailed);
        const std::string got = rejected.has_value()
            ? std::string("Ok") : describe(rejected.error());

        OVSX_CHECK(guarded,
            "create-only on existing key: expected AlreadyExists or "
            "PreconditionFailed, got " + got);
        auto current = co_await layer.read_bytes(address);
        OVSX_OK(current, "read after rejected create-only");
        OVSX_CHECK(current.value().first.string() == v1,
            "rejected create-only write leaves the original bytes");
    }

    if (ctx.caps.raw().supports_if_match_write) {
        auto info = co_await layer.stat(address);
        OVSX_OK(info, "stat for etag");
        const std::string etag = info.value().etag();
        if (etag.empty()) {
            co_return ovstorage::Result<Outcome>::success(skipped("backend exposes no etag"));
        }
        ovstorage::WriteOptions options;
        options.if_match_etag = etag;
        auto accepted = co_await layer.write(address, as_bytes(v3), options);
        OVSX_OK(accepted, "if-match write");
        // Pin to the write's validator so an unversioned cache entry cannot
        // answer with the previous body.
        auto written = co_await layer.stat(address);
        OVSX_OK(written, "stat after accepted if-match");
        const std::string new_etag = written.value().etag();
        OVSX_CHECK(!new_etag.empty() && new_etag != etag, "accepted write advances the etag");
        ovstorage::ReadOptions pinned;
        pinned.if_match_etag = new_etag;
        auto rewritten = co_await layer.read_bytes(address, pinned);
        OVSX_OK(rewritten, "read after accepted if-match");
        OVSX_CHECK(rewritten.value().first.string() == v3,
            "accepted if-match write stores the new bytes");
        ovstorage::ReadOptions stale_pin;
        stale_pin.if_match_etag = etag;
        auto stale_read = co_await layer.read_bytes(address, stale_pin);
        // A stale caller etag precondition rejects the read with
        // PreconditionFailed on every backend.
        OVSX_CHECK(!stale_read.has_value()
            && stale_read.error().code() == OvStorage_Status_PreconditionFailed,
            "read pinned to the superseded etag must report PreconditionFailed");
        options.if_match_etag = etag;
        auto stale = co_await layer.write(address, as_bytes(v4), options);
        OVSX_CHECK(!stale.has_value() && stale.error().code() == OvStorage_Status_PreconditionFailed,
            "stale if-match write must report PreconditionFailed");
        auto surviving = co_await layer.stat(address);
        OVSX_OK(surviving, "stat after rejected if-match");
        OVSX_CHECK(surviving.value().etag() == new_etag, "rejected write preserves the etag");
        auto current = co_await layer.read_bytes(address, pinned);
        OVSX_OK(current, "read after rejected if-match");
        OVSX_CHECK(current.value().first.string() == v3,
            "rejected stale if-match write leaves the current bytes");
    }
    (void)co_await discard(layer, ctx, address);
    co_return ovstorage::Result<Outcome>::success(passed());
}

// Shared by `directory_ops` (real directories: file, Azure HNS) and
// `directory_marker_ops` (flat stores whose directories are marker objects).
// The Rust side picks WHICH target each runs against so target selection stays
// identical to the shared scenario contract. The driver then exercises the
// selected target through the C++ surface.
ovstorage::task<Outcome> directory_round_trip(
    const ovstorage::LayerHandle& layer, const Context& ctx)
{
    const std::string directory = ctx.prefix + "adir";

    auto created = co_await layer.create_directory(directory);
    OVSX_OK(created, "create_directory");

    auto stated = co_await layer.stat(directory + "/");
    OVSX_OK(stated, "stat directory");
    const OvStorage_ObjectKind kind = stated.value().kind();
    const bool classified = kind == OvStorage_ObjectKind_Directory
        || kind == OvStorage_ObjectKind_DirectoryMarker
        || kind == OvStorage_ObjectKind_DirectoryInferred;

    auto deleted = co_await layer.delete_directory(directory);
    OVSX_CHECK(classified,
        "directory must classify as a directory kind, got kind "
            + std::to_string(static_cast<int>(kind)));
    OVSX_OK(deleted, "delete_directory");

    co_return ovstorage::Result<Outcome>::success(passed());
}

ovstorage::task<Outcome> list_versions(
    const ovstorage::LayerHandle& layer, const Context& ctx)
{
    if (!ctx.caps.raw().supports_version_listing) {
        co_return ovstorage::Result<Outcome>::success(
            skipped("missing capability supports_version_listing"));
    }
    const std::string address = ctx.prefix + "versioned.bin";
    const std::string v1 = unique_payload(ctx, "v1");
    const std::string v2 = unique_payload(ctx, "v2");
    auto first = co_await layer.write(address, as_bytes(v1));
    OVSX_OK(first, "write v1");
    auto second = co_await layer.write(address, as_bytes(v2));
    OVSX_OK(second, "write v2");

    auto listed = co_await layer.list_versions(address, MAX_DISCOVERY_ENTRIES);
    OVSX_OK(listed, "list_versions");

    std::set<std::string> versions;
    std::vector<std::string> pinned;
    for (std::size_t i = 0; i < listed.value().size(); ++i) {
        const std::string version = listed.value().info(i).version();
        if (version.empty()) {
            continue;
        }
        versions.insert(version);
        pinned.push_back(listed.value().address(i));
    }

    std::set<std::string> bodies;
    if (is_hub_repository(ctx)) {
        // The listing is the history of the run branch, newest commit first,
        // so it also names commits older than this file, and a pin older
        // than the file answers NotFound. No other case commits while this
        // one runs, so the two newest entries are exactly the two writes:
        // every pin down to the one that reads `v1` must be readable, and
        // the entry after it predates the file.
        std::size_t next = 0;
        bool reached_first_write = false;
        while (next < pinned.size() && !reached_first_write) {
            auto body = co_await layer.read_bytes(pinned[next]);
            OVSX_OK(body, "read a pin no older than the first write " + pinned[next]);
            const std::string bytes = body.value().first.string();
            reached_first_write = bytes == v1;
            bodies.insert(bytes);
            ++next;
        }
        OVSX_CHECK(next < pinned.size(),
            "the history of a run branch cut from main holds a commit older than "
            "the first write, got " + std::to_string(pinned.size()) + " entries");
        auto older = co_await layer.read_bytes(pinned[next]);
        OVSX_ERROR_IS(older, OvStorage_Status_NotFound,
            "read through a pin older than the file");
    } else {
        for (const std::string& address_pin : pinned) {
            auto body = co_await layer.read_bytes(address_pin);
            OVSX_OK(body, "read pinned version " + address_pin);
            bodies.insert(body.value().first.string());
        }
    }

    // Delete only the version-pinned addresses. Deleting the unpinned base on
    // S3 would create a delete marker rather than remove history.
    for (const std::string& address_pin : pinned) {
        (void)co_await discard(layer, ctx, address_pin);
    }

    OVSX_CHECK(versions.size() >= 2,
        "a versioned target must retain >=2 distinct versions, got "
            + std::to_string(versions.size()));
    OVSX_CHECK(bodies.count(v1) == 1 && bodies.count(v2) == 1,
        "version list should expose readable v1 and v2 pins");

    co_return ovstorage::Result<Outcome>::success(passed());
}

// The value of `name` in a system-metadata list, or nothing when it is absent.
std::optional<std::string> system_value(
    const std::vector<std::pair<std::string, std::string>>& metadata, std::string_view name)
{
    for (const auto& entry : metadata) {
        if (entry.first == name) {
            return entry.second;
        }
    }
    return std::nullopt;
}

// A write's message becomes the commit the write creates, on a Hugging Face
// repository: the first line is the commit title. The title is read back two
// ways, from the version entry of the commit the write reported and from a
// full-metadata stat of the file. The author is not asserted, since it
// depends on whose token committed.
//
// The key ends in `.txt` on purpose. It is the suite's check that an
// untracked path is committed inline.
ovstorage::task<Outcome> hf_commit_message_lands(
    const ovstorage::LayerHandle& layer, const Context& ctx)
{
    if (!is_hub_repository(ctx)) {
        co_return ovstorage::Result<Outcome>::success(
            skipped("a commit message is a Hugging Face repository write"));
    }
    if (!ctx.caps.raw().supports_write) {
        co_return ovstorage::Result<Outcome>::success(
            skipped("missing capability supports_write"));
    }
    if (!ctx.caps.raw().supports_version_listing) {
        co_return ovstorage::Result<Outcome>::success(
            skipped("missing capability supports_version_listing"));
    }
    const std::string address = ctx.prefix + "note.txt";
    const std::string title = "suite commit title";

    ovstorage::WriteOptions options;
    options.checkpoint_message = title + "\n\nsuite commit body";
    const std::string note = unique_payload(ctx, "a note committed with a message\n");
    auto written = co_await layer.write(address, as_bytes(note), options);
    OVSX_OK(written, "write carrying a commit message");
    const std::string commit = written.value().version();
    OVSX_CHECK(!commit.empty(), "a repository write reports the commit it created");
    OVSX_CHECK(is_hex_of_length(written.value().etag(), HUB_INLINE_ETAG_LENGTH),
        describe_storage_class("write result", written.value().etag(), "an inline file"));

    auto listed = co_await layer.list_versions(address, MAX_DISCOVERY_ENTRIES);
    OVSX_OK(listed, "list_versions");
    // Matched by commit id and not by position, so the check does not depend
    // on this write still being the newest commit of the branch.
    std::optional<std::string> commit_title;
    bool found = false;
    for (std::size_t i = 0; i < listed.value().size() && !found; ++i) {
        const ovstorage::InfoView entry = listed.value().info(i);
        if (entry.version() == commit) {
            found = true;
            commit_title = system_value(entry.system_metadata(), "hf.commit.title");
        }
    }
    OVSX_CHECK(found, "the history misses the write's commit " + commit);
    OVSX_CHECK(commit_title == title,
        "the commit's title is the first line of the write's message, got "
            + commit_title.value_or("none"));

    auto stated = co_await layer.stat(address, ovstorage::InfoFields::all);
    OVSX_OK(stated, "full-metadata stat");
    OVSX_CHECK(is_hex_of_length(stated.value().etag(), HUB_INLINE_ETAG_LENGTH),
        describe_storage_class(
            "full-metadata stat", stated.value().etag(), "an inline file"));
    const auto last_title =
        system_value(stated.value().system_metadata(), "hf.last-commit.title");
    OVSX_CHECK(last_title == title,
        "the file's last commit carries the title, got " + last_title.value_or("none"));

    (void)co_await discard(layer, ctx, address);
    co_return ovstorage::Result<Outcome>::success(passed());
}

// ---------------------------------------------------------------------------
// Read-only live fixtures
// ---------------------------------------------------------------------------
//
// The read family mirrors the same-named scenarios in scenarios.rs: gate on
// supports_list / !supports_write (both carried by OvStorage_Capabilities),
// discover an object from the fixture itself, pin follow-up operations to the
// version the listing reported where the backend supplies one, and assert
// self-consistency only — never names, counts, or hashes of the fixture. The
// fixture owes four properties, each found by discovery and each a FAILURE
// when absent: a file with a parent below the root, a file whose listed
// address carries a percent-escape, a file of at least three bytes and at
// most MAX_READ_OBJECT_BYTES, and a file of at most MAX_READ_OBJECT_BYTES
// with a non-ASCII character in its name and in the name of a directory above
// it. Every buffered read carries the same bound as
// max_bytes: a bucket listing has no version to pin a read to, so an object
// replaced after the listing is refused above the cap, not buffered whole.
// The one exception to "never names" is the project's own two fixtures, which
// also owe their five non-ASCII names; see PROJECT_FIXTURE_NON_ASCII_KEYS.

// Mirrors MAX_READ_OBJECT_BYTES / MAX_DISCOVERY_ENTRIES / ABSENT_REVISION in
// scenarios.rs.
constexpr std::uint64_t MAX_READ_OBJECT_BYTES = 4ull * 1024 * 1024;
// Bounds of the non-ASCII walk of read_only_list_stat_read: how many files
// with a non-ASCII key it stats and reads, and how many one-level listings of
// their directories it makes in all. Mirror the same-named constants in
// scenarios.rs and test_cloud_app.py.
constexpr std::size_t MAX_NON_ASCII_FILES = 8;
constexpr std::size_t MAX_NON_ASCII_DIRECTORY_LISTS = 16;
// The address roots of the project's two public fixtures, the dataset and the
// bucket nvidia/ovstorage-cicd-public.
constexpr std::string_view PROJECT_FIXTURE_ROOTS[] = {
    "hf://datasets/nvidia/ovstorage-cicd-public/",
    "hf://buckets/nvidia/ovstorage-cicd-public/",
};
// The keys of the five files with a non-ASCII name that each project fixture
// holds, as a listing spells them, in listed order. On those two fixtures
// read_only_list_stat_read owes each of them by name. Mirrors the same-named
// constant in scenarios.rs and test_cloud_app.py.
constexpr std::string_view PROJECT_FIXTURE_NON_ASCII_KEYS[] = {
    "espa%C3%B1ol/a%C3%B1o%20nuevo/%C2%BFqu%C3%A9%20tal%3F.txt",
    "fran%C3%A7ais/%C3%A9l%C3%A8ve%20%C3%A0%20l'%C3%A9cole/c%C5%93ur.txt",
    "nfd/cafe%CC%81/man%CC%83ana.txt",
    "%D1%80%D1%83%D1%81%D1%81%D0%BA%D0%B8%D0%B9/%D0%B4%D0%B0%D0%BD%D0%BD%D1%8B%D0%B5/"
    "%D0%B1%D0%BE%D0%BB%D1%8C%D1%88%D0%BE%D0%B9%20%D1%84%D0%B0%D0%B9%D0%BB.bin",
    "%D1%80%D1%83%D1%81%D1%81%D0%BA%D0%B8%D0%B9/%D0%BF%D0%B0%D0%BF%D0%BA%D0%B0/"
    "%D0%BF%D1%80%D0%B8%D0%B2%D0%B5%D1%82%20%D0%BC%D0%B8%D1%80.txt",
};
// A syntactically valid version id no repository resolves (the all-zeros git
// object id), used to prove a revision pin is honored rather than ignored.
constexpr const char* ABSENT_REVISION = "0000000000000000000000000000000000000000";

// The environment variable that names the read-only fixture behind `ctx`, for
// a failure text that tells the reader which one to repoint. The read family
// runs only where the target refuses writes, so a bucket root here is the
// public bucket fixture and any other root is the repository fixture.
std::string fixture_variable(const Context& ctx)
{
    return is_hub_bucket(ctx) ? "OVSTORAGE_HUGGINGFACE_PUBLIC_BUCKET"
                              : "OVSTORAGE_HUGGINGFACE_REPO_ID";
}

// One file entry of the fixture's recursive listing. `version` is the
// listing's version id ("" when the backend supplies none); `lfs` is whether
// the entry is a Hugging Face LFS file, whose payload takes the CDN route.
struct ListedFile {
    std::string address;
    bool has_size = false;
    std::uint64_t size = 0;
    std::string version;
    bool lfs = false;
};

// The file entries of one recursive listing from ctx.root, in listed order,
// and whether the listing stopped at MAX_DISCOVERY_ENTRIES. Every pick below
// reads this one listing, so a scenario lists the fixture recursively once.
struct FixtureListing {
    std::vector<ListedFile> files;
    bool truncated = false;
};

// The collection drops the stream once the bound is reached;
// MAX_READ_OBJECT_BYTES bounds the transfer that matters.
ovstorage::task<Outcome> list_fixture(
    const ovstorage::LayerHandle& layer, const Context& ctx, FixtureListing& out)
{
    OvStorage_ListOptions options{};
    options.recursive = true;
    options.fields = OVSTORAGE_INFO_FIELD_SIZE | OVSTORAGE_INFO_FIELD_VERSION
        | OVSTORAGE_INFO_FIELD_SYSTEM_METADATA;
    auto page = co_await layer.list(ctx.root, options, MAX_DISCOVERY_ENTRIES);
    OVSX_OK(page, "recursive discovery list");
    out.files.clear();
    for (std::size_t i = 0; i < page.value().size(); ++i) {
        const ovstorage::InfoView info = page.value().info(i);
        if (info.kind() != OvStorage_ObjectKind_File) {
            continue;
        }
        ListedFile file;
        file.address = page.value().address(i);
        file.has_size = info.has_size();
        file.size = file.has_size ? info.size() : 0;
        file.version = info.version();
        const auto metadata = info.system_metadata();
        file.lfs = std::any_of(metadata.begin(), metadata.end(), [](const auto& entry) {
            return entry.first == "hf.lfs.pointer-size";
        });
        out.files.push_back(std::move(file));
    }
    out.truncated = page.value().truncated();
    co_return ovstorage::Result<Outcome>::success(passed());
}

// The part of a listed address below ctx.root, still percent-encoded as
// listed; empty for an address that is not below the root.
std::string_view below_root(const Context& ctx, const std::string& address)
{
    if (!address.starts_with(ctx.root)) {
        return std::string_view{};
    }
    return std::string_view(address).substr(ctx.root.size());
}

// Whether a listed file can be read whole by this family and holds at least
// `min_size` bytes.
bool readable_within(const ListedFile& file, std::uint64_t min_size)
{
    return file.has_size && file.size >= min_size && file.size <= MAX_READ_OBJECT_BYTES;
}

// The text every missing-property failure ends with: which listing was
// searched and which variable to repoint.
std::string fixture_hint(const Context& ctx, const FixtureListing& listing)
{
    return std::string(listing.truncated
            ? " within its first " + std::to_string(MAX_DISCOVERY_ENTRIES)
                + " listed entries"
            : std::string{})
        + " under " + ctx.root + "; point the fixture (" + fixture_variable(ctx)
        + ") at one that does";
}

// Pick the smallest file whose size is in [min_size, MAX_READ_OBJECT_BYTES].
// The pick is the smallest such file within the first MAX_DISCOVERY_ENTRIES
// streamed entries — an accepted truncation on a larger fixture. An unusable
// fixture is a FAILURE (the target connected and listed fine), not a skip.
// A cache-enabled run against a Hugging Face repository selects an LFS file,
// whose payload takes the CDN route. A bucket has no LFS files and every
// object there is served through Xet, so the rule does not apply to one.
// A file whose key carries no percent-escape is preferred, so that this pick
// and first_encoded_key are two files wherever the fixture has both and a
// plain key is stat-ed and read as well.
Outcome smallest_listed_object(
    const Context& ctx, const FixtureListing& listing, std::uint64_t min_size,
    ListedFile& out)
{
    const char* cache_url = std::getenv("OVSTORAGE_CONTENT_CACHE_URL");
    const bool require_lfs = is_hub_repository(ctx)
        && cache_url != nullptr && cache_url[0] != '\0';
    const ListedFile* found = nullptr;
    bool found_plain = false;
    for (const ListedFile& file : listing.files) {
        if ((require_lfs && !file.lfs) || !readable_within(file, min_size)) {
            continue;
        }
        const bool plain =
            below_root(ctx, file.address).find('%') == std::string_view::npos;
        if (found == nullptr || (plain && !found_plain)
            || (plain == found_plain && file.size < found->size)) {
            found = &file;
            found_plain = plain;
        }
    }
    if (found == nullptr && require_lfs) {
        return failed(
            "the cache-enabled Hugging Face repository fixture must list an LFS "
            "file within the discovery size and page bounds");
    }
    if (found == nullptr && listing.truncated) {
        return failed(
            "the fixture's first " + std::to_string(MAX_DISCOVERY_ENTRIES)
            + " listed entries hold no file between " + std::to_string(min_size)
            + " and " + std::to_string(MAX_READ_OBJECT_BYTES) + " bytes under "
            + ctx.root
            + "; a later entry may - point the fixture (" + fixture_variable(ctx)
            + ") at one whose small files list early");
    }
    if (found == nullptr) {
        return failed(
            "the fixture lists no file between " + std::to_string(min_size)
            + " and " + std::to_string(MAX_READ_OBJECT_BYTES) + " bytes under "
            + ctx.root
            + "; point the fixture (" + fixture_variable(ctx)
            + ") at one with at least one small file");
    }
    out = *found;
    return passed();
}

// Pick the largest file of at least three bytes and at most
// MAX_READ_OBJECT_BYTES: the body most likely to span more than one transfer
// chunk while staying inside the family's read bound. The LFS rule of
// smallest_listed_object does not apply here.
Outcome largest_listed_object(
    const Context& ctx, const FixtureListing& listing, ListedFile& out)
{
    const ListedFile* found = nullptr;
    for (const ListedFile& file : listing.files) {
        if (!readable_within(file, 3)) {
            continue;
        }
        if (found == nullptr || file.size > found->size) {
            found = &file;
        }
    }
    if (found == nullptr) {
        return failed(
            "the fixture lists no file between 3 and "
            + std::to_string(MAX_READ_OBJECT_BYTES) + " bytes"
            + fixture_hint(ctx, listing));
    }
    out = *found;
    return passed();
}

// Pick the first readable file whose listed address carries a percent-escape
// below the root: a key the backend had to encode to address, read back here
// through the address exactly as listed.
Outcome first_encoded_key(
    const Context& ctx, const FixtureListing& listing, ListedFile& out)
{
    for (const ListedFile& file : listing.files) {
        if (readable_within(file, 1)
            && below_root(ctx, file.address).find('%') != std::string_view::npos) {
            out = file;
            return passed();
        }
    }
    return failed(
        "the fixture lists no file of at most "
        + std::to_string(MAX_READ_OBJECT_BYTES)
        + " bytes whose key needs percent-encoding (a space, for one)"
        + fixture_hint(ctx, listing));
}

// Whether a percent-encoded key holds the escape of a byte at or above 0x80,
// which is a byte of a non-ASCII character: '%', a hex digit from 8 to F,
// and one more hex digit, in either case. A literal '%' of a key is listed
// as "%25", so an escape found here is never part of the key's own text.
bool has_non_ascii_escape(std::string_view escaped)
{
    const auto is_hex = [](char c) {
        return (c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')
            || (c >= 'a' && c <= 'f');
    };
    for (std::size_t i = 0; i + 2 < escaped.size(); ++i) {
        if (escaped[i] == '%' && is_hex(escaped[i + 1]) && escaped[i + 1] >= '8'
            && is_hex(escaped[i + 2])) {
            return true;
        }
    }
    return false;
}

// Whether a listed file is one the non-ASCII walk reads: readable whole, with
// a non-ASCII character somewhere in its key below the root.
bool has_non_ascii_key(const Context& ctx, const ListedFile& file)
{
    return readable_within(file, 1)
        && has_non_ascii_escape(below_root(ctx, file.address));
}

// Whether a listed file meets the fixture's non-ASCII property: a non-ASCII
// character in its file name and in the name of a directory above it. An
// escape never spans a '/', so the directory part is tested as one string.
bool has_non_ascii_name_below_directory(const Context& ctx, const ListedFile& file)
{
    const std::string_view key = below_root(ctx, file.address);
    const std::size_t slash = key.rfind('/');
    return slash != std::string_view::npos && readable_within(file, 1)
        && has_non_ascii_escape(key.substr(slash + 1))
        && has_non_ascii_escape(key.substr(0, slash));
}

// The first of PROJECT_FIXTURE_NON_ASCII_KEYS that is not among `walk`, the
// files the non-ASCII walk covers, when ctx.root is one of
// PROJECT_FIXTURE_ROOTS; empty for any other root, where the fixture owes the
// property and no name. On the project's own fixtures a listing that dropped
// one seeded name would otherwise pass on the other four.
std::string_view project_fixture_key_not_walked(
    const Context& ctx, const std::vector<const ListedFile*>& walk)
{
    if (std::find(std::begin(PROJECT_FIXTURE_ROOTS), std::end(PROJECT_FIXTURE_ROOTS),
            std::string_view(ctx.root)) == std::end(PROJECT_FIXTURE_ROOTS)) {
        return std::string_view{};
    }
    for (const std::string_view key : PROJECT_FIXTURE_NON_ASCII_KEYS) {
        const bool walked = std::any_of(walk.begin(), walk.end(),
            [&](const ListedFile* file) { return below_root(ctx, file->address) == key; });
        if (!walked) {
            return key;
        }
    }
    return std::string_view{};
}

// Pick the files the non-ASCII walk covers: the first MAX_NON_ASCII_FILES
// readable files, in listed order, whose key holds a non-ASCII character. The
// fixture owes one whose file name and a directory above it are both
// non-ASCII, and its absence is a FAILURE: without it the walk would pass
// with nothing checked if such names ever stopped being listed. The first
// file with that property leads the result, so that the listings of a
// non-ASCII directory run before the listing bound can be reached; it takes
// the last place of the pick when it is listed after the bound. On a project
// fixture each of its five non-ASCII names must be in the pick; see
// project_fixture_key_not_walked.
Outcome non_ascii_files(
    const Context& ctx, const FixtureListing& listing,
    std::vector<const ListedFile*>& out)
{
    out.clear();
    const ListedFile* required = nullptr;
    for (const ListedFile& file : listing.files) {
        if (!has_non_ascii_key(ctx, file)) {
            continue;
        }
        if (required == nullptr && has_non_ascii_name_below_directory(ctx, file)) {
            required = &file;
            out.insert(out.begin(), required);
        } else if (out.size() < MAX_NON_ASCII_FILES) {
            out.push_back(&file);
        }
        if (required != nullptr && out.size() >= MAX_NON_ASCII_FILES) {
            break;
        }
    }
    if (required == nullptr) {
        return failed(
            "the fixture lists no file of at most "
            + std::to_string(MAX_READ_OBJECT_BYTES)
            + " bytes with a non-ASCII character in its name and in the name of "
              "a directory above it"
            + fixture_hint(ctx, listing));
    }
    if (out.size() > MAX_NON_ASCII_FILES) {
        out.pop_back();
    }
    const std::string_view missing = project_fixture_key_not_walked(ctx, out);
    if (!missing.empty()) {
        return failed(
            "the project fixture " + ctx.root + " holds " + std::string(missing)
            + ", which is not among the non-ASCII names the scenario walks: the "
              "recursive list did not return it as a file of at most "
            + std::to_string(MAX_READ_OBJECT_BYTES) + " bytes");
    }
    return passed();
}

// The keys below `root` that non_ascii_files picks from a listing of `keys`,
// each a file of four bytes, in pick order; `message` receives the pick's
// failure text and the result is empty when it fails.
std::vector<std::string> non_ascii_pick_of(
    const std::string& root, const std::vector<std::string>& keys, std::string& message)
{
    Context ctx;
    ctx.root = root;
    FixtureListing listing;
    for (const std::string& key : keys) {
        ListedFile file;
        file.address = root + key;
        file.has_size = true;
        file.size = 4;
        listing.files.push_back(std::move(file));
    }
    std::vector<const ListedFile*> picked;
    const Outcome outcome = non_ascii_files(ctx, listing, picked);
    message = outcome.message;
    std::vector<std::string> out;
    if (outcome.code != DRIVER_PASS) {
        return out;
    }
    for (const ListedFile* file : picked) {
        out.emplace_back(below_root(ctx, file->address));
    }
    return out;
}

// Check non_ascii_files over listings made here, with no backend: the cases
// the Rust and Python legs pin in their unit tests, which no live fixture
// reaches. Run by tests/cpp.rs through ovsx_cloud_driver_self_check.
Outcome non_ascii_pick_self_check()
{
    const std::string other = "hf://buckets/acme/demo/";
    const std::string needed = "%C3%A9/%C3%A9.txt";
    std::string message;

    // Ten non-ASCII file names in an ASCII directory, then the one name with
    // a non-ASCII directory above it: listed after the bound, it is walked
    // first and takes the place of the eighth.
    std::vector<std::string> plain;
    for (int n = 0; n < 10; ++n) {
        plain.push_back("dir/%C3%A9" + std::to_string(n) + ".txt");
    }
    std::vector<std::string> expected{needed};
    expected.insert(expected.end(), plain.begin(), plain.begin() + MAX_NON_ASCII_FILES - 1);

    std::vector<std::string> late = plain;
    late.push_back(needed);
    if (non_ascii_pick_of(other, late, message) != expected) {
        return failed(
            "the non-ASCII pick of ten names and a later one that meets the "
            "fixture contract is that one, then the first seven: " + message);
    }
    // Listed early, it is still walked first and counted once.
    std::vector<std::string> early{plain[0], needed};
    early.insert(early.end(), plain.begin() + 1, plain.end());
    if (non_ascii_pick_of(other, early, message) != expected) {
        return failed(
            "the non-ASCII pick walks an early name that meets the fixture "
            "contract first and once: " + message);
    }
    // Without such a name the pick fails, whatever else is listed.
    if (!non_ascii_pick_of(other, plain, message).empty() || message.empty()) {
        return failed(
            "the non-ASCII pick fails on a listing with no non-ASCII name below "
            "a non-ASCII directory");
    }

    // A project fixture owes each of its five names; any other fixture owes
    // the property alone.
    const std::vector<std::string> seeded(
        std::begin(PROJECT_FIXTURE_NON_ASCII_KEYS), std::end(PROJECT_FIXTURE_NON_ASCII_KEYS));
    const std::string nfd = "nfd/cafe%CC%81/man%CC%83ana.txt";
    std::vector<std::string> without_nfd;
    std::copy_if(seeded.begin(), seeded.end(), std::back_inserter(without_nfd),
        [&](const std::string& key) { return key != nfd; });
    if (without_nfd.size() + 1 != seeded.size()) {
        return failed("the project fixture keys hold " + nfd);
    }
    for (const std::string_view project : PROJECT_FIXTURE_ROOTS) {
        const std::string root(project);
        if (non_ascii_pick_of(root, seeded, message) != seeded) {
            return failed(
                "the non-ASCII pick of " + root + " is its five names: " + message);
        }
        if (!non_ascii_pick_of(root, without_nfd, message).empty()
            || message.find(nfd) == std::string::npos) {
            return failed(
                "the non-ASCII pick of " + root + " without " + nfd
                + " fails and names that key; it said: " + message);
        }
    }
    if (non_ascii_pick_of(other, without_nfd, message) != without_nfd) {
        return failed(
            "the non-ASCII pick of a fixture other than the project's owes no "
            "name: " + message);
    }
    return passed();
}

// The address of every directory above a listed file, from its parent up to
// the one directly below the root, each ending in '/' and percent-encoded as
// listed, so each is a list prefix. Empty for a file directly in the root.
std::vector<std::string> directories_above(const Context& ctx, const ListedFile& file)
{
    std::vector<std::string> out;
    std::string_view key = below_root(ctx, file.address);
    for (std::size_t slash = key.rfind('/'); slash != std::string_view::npos;
         slash = key.rfind('/')) {
        key = key.substr(0, slash);
        out.push_back(ctx.root + std::string(key) + "/");
    }
    return out;
}

// What one one-level listing returned: its files by listed address, its other
// entries by address as listed (`not_files`) and without a trailing '/',
// which a listing may or may not write (`directories`), and whether it
// stopped at MAX_DISCOVERY_ENTRIES.
struct ListedFileSize {
    bool has_size = false;
    std::uint64_t size = 0;
};

struct DirectoryListing {
    std::map<std::string, ListedFileSize> files;
    std::set<std::string> not_files;
    std::set<std::string> directories;
    bool truncated = false;
};

DirectoryListing children_of(const ovstorage::List& page)
{
    DirectoryListing out;
    for (std::size_t i = 0; i < page.size(); ++i) {
        const ovstorage::InfoView info = page.info(i);
        std::string child = page.address(i);
        if (info.kind() == OvStorage_ObjectKind_File) {
            out.files.emplace(std::move(child),
                ListedFileSize{info.has_size(), info.has_size() ? info.size() : 0});
            continue;
        }
        out.not_files.insert(child);
        if (child.ends_with('/')) {
            child.pop_back();
        }
        out.directories.insert(std::move(child));
    }
    out.truncated = page.truncated();
    return out;
}

// The one-level listing of `directory`, made at most once per scenario: a
// listing already in `listings` is returned as it is. `out` stays null when
// the listing is not there and `lists_left` is spent, which bounds the
// listings of one walk whatever the depth of the fixture.
ovstorage::task<Outcome> listed_directory(
    const ovstorage::LayerHandle& layer, const std::string& directory,
    std::map<std::string, DirectoryListing>& listings, std::size_t& lists_left,
    const DirectoryListing*& out)
{
    out = nullptr;
    auto known = listings.find(directory);
    if (known == listings.end()) {
        if (lists_left == 0) {
            co_return ovstorage::Result<Outcome>::success(passed());
        }
        --lists_left;
        auto page = co_await layer.list(directory, /*recursive=*/false,
            ovstorage::InfoFields::none, MAX_DISCOVERY_ENTRIES);
        OVSX_OK(page, "one-level list of " + directory);
        known = listings.emplace(directory, children_of(page.value())).first;
    }
    out = &known->second;
    co_return ovstorage::Result<Outcome>::success(passed());
}

// Pick the first file with a parent directory below the root.
Outcome first_nested_file(
    const Context& ctx, const FixtureListing& listing, ListedFile& out)
{
    for (const ListedFile& file : listing.files) {
        if (below_root(ctx, file.address).find('/') != std::string_view::npos) {
            out = file;
            return passed();
        }
    }
    return failed(
        "the fixture lists no file in a directory below its root"
        + fixture_hint(ctx, listing));
}

// List the fixture and pick its smallest file of at least `min_size` bytes.
ovstorage::task<Outcome> discover_smallest_object(
    const ovstorage::LayerHandle& layer, const Context& ctx,
    std::uint64_t min_size, std::string& out_address, std::uint64_t& out_size,
    std::string& out_version)
{
    FixtureListing listing;
    auto listed = co_await list_fixture(layer, ctx, listing);
    OVSX_OK(listed, "discovery");
    OVSX_CHECK(listed.value().code == DRIVER_PASS, listed.value().message);
    ListedFile smallest;
    const Outcome picked = smallest_listed_object(ctx, listing, min_size, smallest);
    OVSX_CHECK(picked.code == DRIVER_PASS, picked.message);
    out_address = smallest.address;
    out_size = smallest.size;
    out_version = smallest.version;
    co_return ovstorage::Result<Outcome>::success(passed());
}

// Pin `address` to `version` with the `revision` query key — the pin grammar
// of the hf:// scheme, the suite's one read-only address family. Only ever
// applied to a listed or read address, which carries no query of its own; if
// that invariant breaks, the malformed address fails the read loudly rather
// than pinning the wrong revision.
std::string revision_pinned(const std::string& address, const std::string& version)
{
    return address + "?revision=" + version;
}

// `address` pinned at the listing's version when the backend supplied one:
// list, stat, and read then observe one snapshot, so a fixture push between
// the calls cannot skew their agreement.
std::string listed_snapshot(const std::string& address, const std::string& version)
{
    return version.empty() ? address : revision_pinned(address, version);
}

// Bounded buffered read: the discovery size cap, enforced on the read too.
ovstorage::ReadOptions bounded_read()
{
    ovstorage::ReadOptions options;
    options.max_bytes = MAX_READ_OBJECT_BYTES;
    return options;
}

ovstorage::task<Outcome> read_only_list_stat_read(
    const ovstorage::LayerHandle& layer, const Context& ctx)
{
    if (!ctx.caps.raw().supports_list) {
        co_return ovstorage::Result<Outcome>::success(
            skipped("missing capability supports_list"));
    }
    if (ctx.caps.raw().supports_write) {
        co_return ovstorage::Result<Outcome>::success(
            skipped("write-capable target; the write family covers it"));
    }

    FixtureListing listing;
    auto listed = co_await list_fixture(layer, ctx, listing);
    OVSX_OK(listed, "discovery");
    OVSX_CHECK(listed.value().code == DRIVER_PASS, listed.value().message);
    ListedFile smallest;
    const Outcome picked = smallest_listed_object(ctx, listing, 1, smallest);
    OVSX_CHECK(picked.code == DRIVER_PASS, picked.message);
    const std::string snapshot = listed_snapshot(smallest.address, smallest.version);

    auto stated = co_await layer.stat(snapshot);
    OVSX_OK(stated, "stat");
    OVSX_CHECK(stated.value().has_size() && stated.value().size() == smallest.size,
        "stat size agrees with the listing: expected " + std::to_string(smallest.size));

    auto read = co_await layer.read_bytes(snapshot, bounded_read());
    OVSX_OK(read, "read_bytes");
    OVSX_CHECK(read.value().first.span().size() == smallest.size,
        "read length agrees with the listing: expected " + std::to_string(smallest.size));

    auto again = co_await layer.read_bytes(snapshot, bounded_read());
    OVSX_OK(again, "repeat read_bytes");
    OVSX_CHECK(bytes_to_string(again.value().first.span())
            == bytes_to_string(read.value().first.span()),
        "repeat read bytes match");

    ListedFile nested;
    const Outcome nested_picked = first_nested_file(ctx, listing, nested);
    OVSX_CHECK(nested_picked.code == DRIVER_PASS, nested_picked.message);

    // A one-level list of the root returns files that sit directly in it, and
    // each is one the recursive listing returned too, at the same size. The
    // membership half is judged only against a complete recursive listing: a
    // truncated one may have stopped before a root file. Unless it stopped
    // at its bound, the list also holds the top-level directory of the nested
    // file as an entry that is not a file, whose key is compared without a
    // trailing '/', which a listing may or may not write. When neither
    // listing stopped at its bound, it holds every file the recursive listing
    // found directly in the root as well, so an answer that dropped entries
    // does not pass.
    std::map<std::string, const ListedFile*> recursive_files;
    for (const ListedFile& file : listing.files) {
        recursive_files.emplace(file.address, &file);
    }
    auto shallow = co_await layer.list(ctx.root, /*recursive=*/false,
        ovstorage::InfoFields::none, MAX_DISCOVERY_ENTRIES);
    OVSX_OK(shallow, "one-level list of the root");
    const std::string_view nested_key = below_root(ctx, nested.address);
    const std::string_view top_directory = nested_key.substr(0, nested_key.find('/'));
    bool saw_directory = false;
    std::set<std::string> shallow_files;
    for (std::size_t i = 0; i < shallow.value().size(); ++i) {
        const ovstorage::InfoView child_info = shallow.value().info(i);
        const std::string child = shallow.value().address(i);
        std::string_view name = below_root(ctx, child);
        if (child_info.kind() != OvStorage_ObjectKind_File) {
            if (name.ends_with('/')) {
                name.remove_suffix(1);
            }
            saw_directory = saw_directory || name == top_directory;
            continue;
        }
        shallow_files.insert(child);
        OVSX_CHECK(!name.empty() && name.find('/') == std::string_view::npos,
            "a one-level list of the root returns only its direct children, got "
                + child);
        if (listing.truncated) {
            continue;
        }
        const auto recursive = recursive_files.find(child);
        OVSX_CHECK(recursive != recursive_files.end(),
            "a file of the one-level list is in the recursive listing: " + child);
        OVSX_CHECK(child_info.has_size() == recursive->second->has_size
                && (!child_info.has_size()
                    || child_info.size() == recursive->second->size),
            "the one-level and the recursive list agree on the size of " + child);
    }
    OVSX_CHECK(saw_directory || shallow.value().truncated(),
        "a one-level list of the root holds a directory entry "
            + std::string(top_directory) + ", which holds " + nested.address);
    if (!listing.truncated && !shallow.value().truncated()) {
        for (const ListedFile& file : listing.files) {
            if (below_root(ctx, file.address).find('/') != std::string_view::npos) {
                continue;
            }
            OVSX_CHECK(shallow_files.contains(file.address),
                "a one-level list of the root holds every file the recursive listing "
                "found in the root: missing " + file.address);
        }
    }

    // A one-level list of a directory below the root returns the file the
    // recursive listing placed there, at the same size. An entry it returns
    // is checked whatever the list's length; only a list that stopped at its
    // bound may lack the file.
    const std::string parent =
        nested.address.substr(0, nested.address.rfind('/') + 1);
    auto siblings = co_await layer.list(parent, /*recursive=*/false,
        ovstorage::InfoFields::none, MAX_DISCOVERY_ENTRIES);
    OVSX_OK(siblings, "one-level list of " + parent);
    bool saw_nested = false;
    for (std::size_t i = 0; i < siblings.value().size(); ++i) {
        if (siblings.value().address(i) != nested.address) {
            continue;
        }
        const ovstorage::InfoView sibling = siblings.value().info(i);
        OVSX_CHECK(sibling.kind() == OvStorage_ObjectKind_File
                && sibling.has_size() == nested.has_size
                && (!nested.has_size || sibling.size() == nested.size),
            "a one-level list of " + parent + " returns " + nested.address
                + " as a file at its listed size");
        saw_nested = true;
    }
    OVSX_CHECK(saw_nested || siblings.value().truncated(),
        "a one-level list of " + parent + " returns " + nested.address);

    // A key that needs encoding is addressed exactly as listed, and the
    // listing, stat and read agree on its size.
    ListedFile encoded;
    const Outcome encoded_picked = first_encoded_key(ctx, listing, encoded);
    OVSX_CHECK(encoded_picked.code == DRIVER_PASS, encoded_picked.message);
    const std::string encoded_snapshot =
        listed_snapshot(encoded.address, encoded.version);
    auto encoded_stated = co_await layer.stat(encoded_snapshot);
    OVSX_OK(encoded_stated, "stat of the encoded key " + encoded.address);
    OVSX_CHECK(encoded_stated.value().has_size()
            && encoded_stated.value().size() == encoded.size,
        "stat size of the encoded key agrees with the listing: expected "
            + std::to_string(encoded.size));
    auto encoded_read = co_await layer.read_bytes(encoded_snapshot, bounded_read());
    OVSX_OK(encoded_read, "read_bytes of the encoded key " + encoded.address);
    OVSX_CHECK(encoded_read.value().first.span().size() == encoded.size,
        "read length of the encoded key agrees with the listing: expected "
            + std::to_string(encoded.size));

    // Every picked file with a non-ASCII key is addressed exactly as listed:
    // the listing, stat and read agree on its size, a one-level list of its
    // parent returns it as a file at that size, and a one-level list of the
    // parent of each directory above it returns that directory as an entry
    // that is not a file. A list that stopped at its bound may lack the
    // entry. Each directory is listed once and the root listing made above is
    // reused. Once MAX_NON_ASCII_DIRECTORY_LISTS further listings are made,
    // the checks that need another one are left out and the remaining files
    // keep the stat and the read; a passing run of this driver reports
    // nothing, so it does not say how many were left out.
    std::vector<const ListedFile*> non_ascii;
    const Outcome non_ascii_picked = non_ascii_files(ctx, listing, non_ascii);
    OVSX_CHECK(non_ascii_picked.code == DRIVER_PASS, non_ascii_picked.message);
    std::map<std::string, DirectoryListing> listings;
    listings.emplace(ctx.root, children_of(shallow.value()));
    std::size_t lists_left = MAX_NON_ASCII_DIRECTORY_LISTS;
    for (const ListedFile* file : non_ascii) {
        const std::string file_snapshot = listed_snapshot(file->address, file->version);
        auto file_stated = co_await layer.stat(file_snapshot);
        OVSX_OK(file_stated, "stat of the non-ASCII key " + file->address);
        OVSX_CHECK(file_stated.value().has_size()
                && file_stated.value().size() == file->size,
            "stat size of the non-ASCII key " + file->address
                + " agrees with the listing: expected " + std::to_string(file->size));
        auto file_read = co_await layer.read_bytes(file_snapshot, bounded_read());
        OVSX_OK(file_read, "read_bytes of the non-ASCII key " + file->address);
        OVSX_CHECK(file_read.value().first.span().size() == file->size,
            "read length of the non-ASCII key " + file->address
                + " agrees with the listing: expected " + std::to_string(file->size));

        // `above[i]` is held by `above[i + 1]`, and the last one by the root.
        const std::vector<std::string> above = directories_above(ctx, *file);
        const std::string& file_parent = above.empty() ? ctx.root : above.front();
        const DirectoryListing* holder = nullptr;
        auto parent_listed =
            co_await listed_directory(layer, file_parent, listings, lists_left, holder);
        OVSX_OK(parent_listed, "list of the parent of " + file->address);
        OVSX_CHECK(parent_listed.value().code == DRIVER_PASS,
            parent_listed.value().message);
        if (holder != nullptr) {
            // An entry the list returns at the file's address is checked
            // whatever the list's length; only a list that stopped at its
            // bound may lack the file.
            const auto entry = holder->files.find(file->address);
            OVSX_CHECK(entry != holder->files.end()
                    || (holder->truncated
                        && !holder->not_files.contains(file->address)),
                "a one-level list of " + file_parent + " returns " + file->address
                    + " as a file");
            OVSX_CHECK(entry == holder->files.end()
                    || (entry->second.has_size && entry->second.size == file->size),
                "a one-level list of " + file_parent + " returns " + file->address
                    + " at its listed size");
        }
        for (std::size_t i = 0; i < above.size(); ++i) {
            const std::string& directory_parent =
                i + 1 < above.size() ? above[i + 1] : ctx.root;
            auto directory_listed = co_await listed_directory(
                layer, directory_parent, listings, lists_left, holder);
            OVSX_OK(directory_listed, "list of the parent of " + above[i]);
            OVSX_CHECK(directory_listed.value().code == DRIVER_PASS,
                directory_listed.value().message);
            if (holder == nullptr) {
                continue;
            }
            // `above[i]` ends in '/'; the listing's entries are kept without.
            const std::string directory = above[i].substr(0, above[i].size() - 1);
            OVSX_CHECK(holder->directories.contains(directory) || holder->truncated,
                "a one-level list of " + directory_parent
                    + " holds a directory entry " + directory + ", which holds "
                    + file->address);
        }
    }

    co_return ovstorage::Result<Outcome>::success(passed());
}

ovstorage::task<Outcome> read_only_range_read(
    const ovstorage::LayerHandle& layer, const Context& ctx)
{
    if (!ctx.caps.raw().supports_list) {
        co_return ovstorage::Result<Outcome>::success(
            skipped("missing capability supports_list"));
    }
    if (ctx.caps.raw().supports_write) {
        co_return ovstorage::Result<Outcome>::success(
            skipped("write-capable target; the write family covers it"));
    }

    FixtureListing listing;
    auto listed = co_await list_fixture(layer, ctx, listing);
    OVSX_OK(listed, "discovery");
    OVSX_CHECK(listed.value().code == DRIVER_PASS, listed.value().message);
    ListedFile smallest;
    const Outcome picked = smallest_listed_object(ctx, listing, 3, smallest);
    OVSX_CHECK(picked.code == DRIVER_PASS, picked.message);
    const std::string snapshot = listed_snapshot(smallest.address, smallest.version);

    auto full = co_await layer.read_bytes(snapshot, bounded_read());
    OVSX_OK(full, "full read");
    const std::string full_bytes = full.value().first.string();
    OVSX_CHECK(full_bytes.size() >= 3, "discovery guarantees at least three bytes");

    // Strict interior for every len >= 3: excludes byte 0 and the last byte,
    // so the expected slice is provably shorter than the full body.
    const std::uint64_t start = 1;
    const std::uint64_t end_inclusive = full_bytes.size() - 2;
    ovstorage::ReadOptions options = bounded_read();
    options.range_start = start;
    options.range_end_inclusive = end_inclusive;
    auto ranged = co_await layer.read_bytes(snapshot, options);
    if (!ranged.has_value()
        && ranged.error().code() == OvStorage_Status_Unsupported) {
        co_return ovstorage::Result<Outcome>::success(
            skipped("backend does not support range reads"));
    }
    OVSX_OK(ranged, "ranged read");
    OVSX_CHECK(ranged.value().first.span().size() < full_bytes.size(),
        "a honored range returns strictly fewer bytes than the full body");
    OVSX_CHECK(ranged.value().first.string()
            == full_bytes.substr(start, end_inclusive - start + 1),
        "range equals the slice of the full read");

    // The largest readable file: a range that starts mid-body, and the
    // streamed form of the whole body.
    ListedFile largest;
    const Outcome largest_picked = largest_listed_object(ctx, listing, largest);
    OVSX_CHECK(largest_picked.code == DRIVER_PASS, largest_picked.message);
    const std::string large_snapshot =
        listed_snapshot(largest.address, largest.version);

    auto large_full = co_await layer.read_bytes(large_snapshot, bounded_read());
    OVSX_OK(large_full, "full read of the largest file");
    const std::string large_bytes = large_full.value().first.string();
    OVSX_CHECK(large_bytes.size() == largest.size,
        "read length of the largest file agrees with the listing: expected "
            + std::to_string(largest.size));

    // The middle third, as in scenarios.rs: for every len >= 3 it starts
    // after byte 0 and ends before the last byte.
    const std::size_t mid_start = large_bytes.size() / 3;
    const std::size_t mid_length = large_bytes.size() - 2 * mid_start;
    ovstorage::ReadOptions mid_options = bounded_read();
    mid_options.range_start = mid_start;
    mid_options.range_end_inclusive = mid_start + mid_length - 1;
    auto mid = co_await layer.read_bytes(large_snapshot, mid_options);
    OVSX_OK(mid, "interior ranged read of the largest file");
    OVSX_CHECK(mid.value().first.string() == large_bytes.substr(mid_start, mid_length),
        "an interior range of the largest file equals the slice of its full read");

    // Bytes only: OvStorage_ReadStreamCallback delivers no Info, so the
    // wrapper has no size to compare.
    auto streamed = co_await layer.read_stream(large_snapshot, bounded_read());
    OVSX_OK(streamed, "read_stream of the largest file");
    OVSX_CHECK(bytes_to_string(std::span<const std::byte>(
                streamed.value().data(), streamed.value().size())) == large_bytes,
        "the streamed read of the largest file equals its buffered read");

    co_return ovstorage::Result<Outcome>::success(passed());
}

ovstorage::task<Outcome> read_only_version_pinning(
    const ovstorage::LayerHandle& layer, const Context& ctx)
{
    if (!ctx.caps.raw().supports_list) {
        co_return ovstorage::Result<Outcome>::success(
            skipped("missing capability supports_list"));
    }
    if (!ctx.caps.raw().supports_version_listing) {
        co_return ovstorage::Result<Outcome>::success(
            skipped("missing capability supports_version_listing"));
    }
    if (ctx.caps.raw().supports_write) {
        co_return ovstorage::Result<Outcome>::success(
            skipped("write-capable target; the write family covers it"));
    }

    std::string address;
    std::uint64_t size = 0;
    std::string listed_version;
    auto discovered =
        co_await discover_smallest_object(layer, ctx, 1, address, size, listed_version);
    OVSX_OK(discovered, "discovery");
    OVSX_CHECK(discovered.value().code == DRIVER_PASS, discovered.value().message);

    auto unpinned = co_await layer.read_bytes(address, bounded_read());
    OVSX_OK(unpinned, "unpinned read");
    const std::string serving = unpinned.value().second.version();
    OVSX_CHECK(!serving.empty(), "an unpinned read reports its serving version");

    // Same snapshot by construction: the pin is the version the unpinned read
    // itself was served at.
    auto pinned = co_await layer.read_bytes(revision_pinned(address, serving), bounded_read());
    OVSX_OK(pinned, "pinned re-read");
    OVSX_CHECK(pinned.value().first.string() == unpinned.value().first.string(),
        "the pinned re-read returns the same bytes");

    // The pin must steer the read, not decorate it: a version id no repository
    // resolves has to answer NotFound, where an ignored pin would answer the
    // current body.
    auto absent = co_await layer.read_bytes(
        revision_pinned(address, ABSENT_REVISION), bounded_read());
    OVSX_ERROR_IS(absent, OvStorage_Status_NotFound,
        "read pinned at a version no repository resolves");

    auto latest = co_await layer.get_latest_version(address);
    OVSX_OK(latest, "get_latest_version");
    const std::string latest_version = latest.value().version();
    OVSX_CHECK(!latest_version.empty(),
        "get_latest_version returns a concrete version id");
    OVSX_CHECK(latest.value().address() == revision_pinned(address, latest_version),
        "get_latest_version pins the discovered address at exactly the version it "
        "reports, got " + latest.value().address());

    // Shape only: mutable refs can be rewritten between calls, so ids observed
    // above are not required to remain members of a listing taken afterwards.
    auto listed = co_await layer.list_versions(address, MAX_DISCOVERY_ENTRIES);
    OVSX_OK(listed, "list_versions");
    OVSX_CHECK(listed.value().size() >= 1,
        "a readable object lists at least one version");
    for (std::size_t i = 0; i < listed.value().size(); ++i) {
        OVSX_CHECK(!listed.value().info(i).version().empty(),
            "every listed version carries an id");
    }

    co_return ovstorage::Result<Outcome>::success(passed());
}

// ---------------------------------------------------------------------------
// Scenarios the C++ API cannot express
// ---------------------------------------------------------------------------
//
// Re-derived against the CURRENT `ovstorage.h` / `ovstorage.hpp`.
const char* unreachable_reason(std::string_view scenario)
{
    if (scenario == "key_encoding") {
        // The scenario is about ADDRESS COMPOSITION, not about a literal
        // string: Rust asserts `address::join_relative` percent-encodes
        // reserved characters. Hand-concatenating a pre-encoded string here
        // would assert nothing about the API under test.
        return "no address-composition entry point on the C ABI (Rust's "
               "address::join_relative has no C/C++ equivalent), so there is no "
               "reserved-character encoding behavior to exercise";
    }
    if (scenario == "message_annotation") {
        // The Rust scenario writes a `message` beside caller user metadata,
        // then annotates a copy and a patch. `OvStorage_WriteOptions` carries
        // the message but no user metadata, and neither `OvStorage_CopyOptions`
        // nor the opaque `OvStorage_UpdateMetadataOptions`
        // (create/destroy/set/remove) carries a message.
        return "the C ABI cannot express the scenario: OvStorage_WriteOptions carries "
               "checkpoint_message but no user metadata, and OvStorage_CopyOptions and "
               "OvStorage_UpdateMetadataOptions carry no message, so this leg cannot stash "
               "the annotation beside caller metadata or on a copy or patch";
    }
    return nullptr;
}

// ---------------------------------------------------------------------------
// Dispatch
// ---------------------------------------------------------------------------

// Read the target root's advertised capabilities back over the bridge.
// The handle exposes capabilities through the address-root discovery surface:
// `list_address_roots` -> the `RootInfo` whose root matches, followed by a copy
// of that borrowed entry's capabilities.
ovstorage::task<Outcome> capabilities_for(
    const ovstorage::LayerHandle& layer,
    const std::string& root,
    ovstorage::Capabilities& out)
{
    auto roots = co_await layer.list_address_roots();
    OVSX_OK(roots, "list_address_roots");

    const OvStorage_RootInfo* best = nullptr;
    std::size_t best_len = 0;
    std::string seen;
    for (std::size_t i = 0; i < roots.value().size(); ++i) {
        const OvStorage_RootInfo* item = roots.value().item_at(i);
        if (item == nullptr) {
            continue;
        }
        const char* raw = item->root;
        if (raw == nullptr) {
            continue;
        }
        const std::string candidate(raw);
        if (!seen.empty()) {
            seen += ", ";
        }
        seen += candidate;
        // Exact match wins; otherwise the longest published root that
        // prefixes ours (an alias route can publish a shorter root than the
        // connection's own).
        if (candidate == root) {
            best = item;
            best_len = candidate.size();
            break;
        }
        if (root.compare(0, candidate.size(), candidate) == 0 && candidate.size() > best_len) {
            best = item;
            best_len = candidate.size();
        }
    }
    OVSX_CHECK(best != nullptr,
        "no published address root covers " + root + "; list_address_roots reported: " + seen);
    *out.raw() = best->capabilities;

    co_return ovstorage::Result<Outcome>::success(passed());
}

ovstorage::task<Outcome> run_scenario(
    const ovstorage::LayerHandle& layer,
    std::string scenario,
    std::string root,
    std::string prefix)
{
    if (const char* why = unreachable_reason(scenario)) {
        co_return ovstorage::Result<Outcome>::success(skipped(why));
    }

    Context ctx;
    ctx.root = std::move(root);
    ctx.prefix = std::move(prefix);
    auto resolved = co_await capabilities_for(layer, ctx.root, ctx.caps);
    OVSX_OK(resolved, "capabilities lookup");
    OVSX_CHECK(resolved.value().code == DRIVER_PASS, resolved.value().message);

    if (scenario == "write_stat_read") co_return co_await write_stat_read(layer, ctx);
    if (scenario == "write_creates_missing_ancestors") co_return co_await write_creates_missing_ancestors(layer, ctx);
    if (scenario == "delete") co_return co_await delete_object(layer, ctx);
    if (scenario == "list_prefix_delimiter") co_return co_await list_prefix_delimiter(layer, ctx);
    if (scenario == "list_recursive_and_streaming") {
        co_return co_await list_recursive_and_streaming(layer, ctx);
    }
    if (scenario == "copy") co_return co_await copy_object(layer, ctx);
    if (scenario == "rename") co_return co_await rename_object(layer, ctx);
    if (scenario == "update_metadata") co_return co_await update_metadata(layer, ctx);
    if (scenario == "attribution_round_trip") {
        co_return co_await attribution_round_trip(layer, ctx);
    }
    if (scenario == "check_access") co_return co_await check_access(layer, ctx);
    if (scenario == "error_path_not_found") co_return co_await error_path_not_found(layer, ctx);
    if (scenario == "read_stream_and_materialize") {
        co_return co_await read_stream_and_materialize(layer, ctx);
    }
    if (scenario == "range_read") co_return co_await range_read(layer, ctx);
    if (scenario == "conditional_write") co_return co_await conditional_write(layer, ctx);
    if (scenario == "write_stream") co_return co_await write_stream(layer, ctx);
    if (scenario == "directory_ops" || scenario == "directory_marker_ops") {
        co_return co_await directory_round_trip(layer, ctx);
    }
    if (scenario == "list_versions") co_return co_await list_versions(layer, ctx);
    if (scenario == "get_latest_version") co_return co_await get_latest_version(layer, ctx);
    if (scenario == "hf_commit_message_lands") {
        co_return co_await hf_commit_message_lands(layer, ctx);
    }
    if (scenario == "read_only_list_stat_read") {
        co_return co_await read_only_list_stat_read(layer, ctx);
    }
    if (scenario == "read_only_range_read") {
        co_return co_await read_only_range_read(layer, ctx);
    }
    if (scenario == "read_only_version_pinning") {
        co_return co_await read_only_version_pinning(layer, ctx);
    }

    // Not a skip: an unknown name means the shared scenario contract grew and
    // this driver was not updated, which must be loud rather than absent.
    co_return ovstorage::Result<Outcome>::success(
        failed("unknown scenario " + scenario + "; the C++ driver has no case for it"));
}

void write_message(char* err, std::size_t err_len, const std::string& message)
{
    if (err == nullptr || err_len == 0) {
        return;
    }
    const std::size_t len = std::min(message.size(), err_len - 1);
    std::memcpy(err, message.data(), len);
    err[len] = '\0';
}

} // namespace

// Run the driver's checks of its own picks, which need no Stack: see
// non_ascii_pick_self_check. Returns 0 on pass and another value on failure,
// with a message in `err` as ovsx_cloud_driver_run writes one.
extern "C" int ovsx_cloud_driver_self_check(char* err, std::size_t err_len)
{
    write_message(err, err_len, "");
    try {
        const Outcome outcome = non_ascii_pick_self_check();
        write_message(err, err_len, outcome.message);
        return outcome.code;
    } catch (const std::exception& e) {
        write_message(err, err_len, std::string("C++ exception: ") + e.what());
        return DRIVER_FAIL;
    } catch (...) {
        write_message(err, err_len, "unknown C++ exception");
        return DRIVER_FAIL;
    }
}

// Run one scenario against a Stack handed over from Rust.
//
// `handle` is consumed: `ovstorage_import_handle` takes ownership on success,
// and on the two pre-handshake rejections (null state/vtable, undersized
// vtable) it leaves an undroppable handle with the caller — see the ownership
// prose on `ovstorage_import_handle` in `ovstorage.h`.
//
// `root_url` is the target's advertised address root (`azure://acct/container/`,
// `file:///tmp/.../`); `prefix` is a run-unique key prefix beneath it that the
// scenario must confine every object it creates to, so the Rust side can sweep
// what a failed scenario left behind. Both must be NUL-terminated UTF-8.
//
// Returns 0 on pass, 77 on a visible skip, and any other value on failure;
// `err` receives a human-readable message for the latter two (empty on pass).
extern "C" int ovsx_cloud_driver_run(
    OvStoragePlugin_LayerHandle handle,
    const char* scenario,
    const char* root_url,
    const char* prefix,
    char* err,
    std::size_t err_len)
{
    write_message(err, err_len, "");
    try {
        // Import BEFORE screening the string arguments. The handle carries an
        // owned producer-side reference, and the only thing that releases it
        // is the imported `LayerHandle`'s destructor; returning early with the
        // handle still in hand would strand that reference.
        auto imported = ovstorage::LayerHandle::import_handle(handle);
        if (!imported.has_value()) {
            write_message(err, err_len,
                "ovstorage_import_handle failed: " + describe(imported.error()));
            return DRIVER_FAIL;
        }
        // Destroyed at the end of this scope — on THIS thread, after
        // `sync_wait` has returned. Destroying a LayerHandle from inside a
        // coroutine awaiting one of its own tasks is documented UB.
        ovstorage::LayerHandle layer = std::move(imported).value();

        if (scenario == nullptr || root_url == nullptr || prefix == nullptr) {
            write_message(err, err_len, "scenario, root_url and prefix must all be non-NULL");
            return DRIVER_FAIL;
        }

        auto result = ovstorage::sync_wait(
            run_scenario(layer, scenario, root_url, prefix));
        if (!result.has_value()) {
            write_message(err, err_len, "driver task failed: " + describe(result.error()));
            return DRIVER_FAIL;
        }
        write_message(err, err_len, result.value().message);
        return result.value().code;
    } catch (const std::exception& e) {
        // An exception must not unwind through the C boundary into Rust.
        write_message(err, err_len, std::string("C++ exception: ") + e.what());
        return DRIVER_FAIL;
    } catch (...) {
        write_message(err, err_len, "unknown C++ exception");
        return DRIVER_FAIL;
    }
}
