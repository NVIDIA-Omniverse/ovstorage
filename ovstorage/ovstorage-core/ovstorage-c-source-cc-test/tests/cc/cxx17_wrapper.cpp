// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Contract test for the C++17 wrapper `ovstorage_cxx17.hpp`, compiled at
// -std=c++17 over the shipped C sources.
//
// Two builds of this one file:
//   * build.rs links it into the cc-test harness (entry point
//     `ovstorage_c_source_cxx17_wrapper`). The Rust test always runs the
//     hermetic file:// part; for the plugin part it locates the core, http
//     and test-only plugin libraries through the crate's test-plugin helper,
//     links them into a temporary directory and passes that directory as
//     `plugin_dir` (NULL skips the part).
//   * cxx17_standalone.sh builds it with `main()` (OVSTORAGE_CXX17_STANDALONE)
//     for a cargo-free run on any compiler, including -fno-exceptions
//     -fno-rtti and sanitizer builds; `--plugins DIR` enables the plugin part
//     and `--isolated-env` the default-config checks (they chdir and set
//     XDG_CONFIG_HOME, so only a process running this test alone may use
//     them).
//
// The plugin part expects a directory holding exactly the core, http and
// test-only plugins. It checks the sorted load order, that the default policy
// records the test-only plugin as skipped (PluginRejected) while a strict
// load refuses the directory, then drives router(file, http) and
// redirect_follower(router(file, http)) Stacks. The http part serves a temp
// directory from an in-process loopback server (Range, strong ETag,
// If-Match -> 412), so it needs no external origin. The http plugin honours
// proxy variables: run with NO_PROXY=127.0.0.1,localhost.

#include "ovstorage_cxx17.hpp"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <string>
#include <string_view>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#if !defined(_WIN32)
#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#define OVSTORAGE_CXX17_TEST_HAS_HTTP 1
#else
#define OVSTORAGE_CXX17_TEST_HAS_HTTP 0
#endif

namespace ov = ovstorage_cxx17;
namespace fs = std::filesystem;

#if OVSTORAGE_CXX17_TEST_HAS_HTTP
/// 127.0.0.1 into `addr`, through POSIX `inet_pton` rather than
/// `INADDR_LOOPBACK`: that constant is a BSD/Linux extension, and Darwin's
/// headers hide it under the strict `_POSIX_C_SOURCE`/`_XOPEN_SOURCE` this
/// translation unit is deliberately compiled with, so the macOS legs failed
/// to build it. Returns false if the address did not parse, which cannot
/// happen for a literal but keeps the call sites honest.
static bool set_loopback(sockaddr_in& addr)
{
    return ::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1;
}
#endif

#define OVS_CXX17_TEST_STR_(value) #value
#define OVS_CXX17_TEST_STR(value) OVS_CXX17_TEST_STR_(value)

// ---------------------------------------------------------------------------
// Compile-time contract: ownership types are move-only, views are copyable.
// ---------------------------------------------------------------------------

template <class T>
constexpr bool move_only_v = !std::is_copy_constructible_v<T> && !std::is_copy_assignable_v<T> &&
                             std::is_nothrow_move_constructible_v<T> &&
                             std::is_nothrow_move_assignable_v<T>;

static_assert(move_only_v<ov::Stack>, "Stack is move-only");
static_assert(move_only_v<ov::SharedStack>, "SharedStack is move-only");
static_assert(move_only_v<ov::Registry>, "Registry is move-only");
static_assert(move_only_v<ov::StackConfig>, "StackConfig is move-only");
static_assert(move_only_v<ov::Info>, "Info is move-only");
static_assert(move_only_v<ov::Bytes>, "Bytes is move-only");
static_assert(move_only_v<ov::LocalDelegate>, "LocalDelegate is move-only");
static_assert(move_only_v<ov::RootInfo>, "RootInfo is move-only");
static_assert(move_only_v<ov::RootInfoList>, "RootInfoList is move-only");
static_assert(move_only_v<ov::ConnectionChange>, "ConnectionChange is move-only");
static_assert(move_only_v<ov::CancelToken>, "CancelToken is move-only");
static_assert(move_only_v<ov::List>, "List is move-only");
static_assert(move_only_v<ov::AccessDecision>, "AccessDecision is move-only");
static_assert(std::is_copy_constructible_v<ov::StackRef>, "StackRef is a copyable view");
static_assert(std::is_copy_constructible_v<ov::InfoView>, "InfoView is a copyable view");
static_assert(std::is_aggregate_v<ov::Status>, "Status stays an aggregate");
static_assert(std::is_aggregate_v<ov::ReadOptions>, "ReadOptions stays an aggregate");
static_assert(std::is_aggregate_v<ov::StatOptions>, "StatOptions stays an aggregate");
static_assert(std::is_aggregate_v<ov::ListOptions>, "ListOptions stays an aggregate");
static_assert(!std::is_convertible_v<bool, decltype(ov::StatOptions::fields)>);
static_assert(!std::is_convertible_v<bool, decltype(ov::ListOptions::fields)>);
static_assert(ov::StatOptions{}.fields == ov::InfoFields::none);
static_assert(ov::ListOptions{}.fields == ov::InfoFields::none);
static_assert(((ov::InfoFields::size | ov::InfoFields::system_metadata) & ov::InfoFields::content_type) ==
              ov::InfoFields::content_type);
static_assert(std::is_same_v<decltype(ov::StackConfig::from_default_path()),
                             ov::Result<std::optional<ov::StackConfig>>>,
              "from_default_path separates 'no file' from a load error");
static_assert(move_only_v<ov::StackBuilder>, "StackBuilder is move-only");
static_assert(move_only_v<ov::ConnectionRequest>, "ConnectionRequest is move-only");
static_assert(move_only_v<ov::ConfigValue>, "ConfigValue is move-only");
// ConfigValue converts from the scalar kinds and nothing else.
static_assert(std::is_convertible_v<const char*, ov::ConfigValue>, "string literal -> String");
static_assert(std::is_convertible_v<const std::string&, ov::ConfigValue>, "std::string -> String");
static_assert(std::is_convertible_v<bool, ov::ConfigValue>, "bool -> Bool");
static_assert(std::is_convertible_v<int, ov::ConfigValue>, "int -> Int");
static_assert(std::is_convertible_v<std::uint64_t, ov::ConfigValue>, "uint64 -> Int (range-checked)");
static_assert(!std::is_convertible_v<double, ov::ConfigValue>, "no floating-point config");
static_assert(!std::is_convertible_v<char, ov::ConfigValue>, "a char is not an integer config");
static_assert(std::is_same_v<decltype(ov::ReadOptions::range(0, 1)), ov::ReadOptions>,
              "range() is the unchecked form of window()");

// ---------------------------------------------------------------------------
// Tiny test framework
// ---------------------------------------------------------------------------

extern "C" {
OvStoragePlugin_LayerHandle ovstorage_c_source_new_ops_stub_root(void);
void ovstorage_c_source_new_ops_stub_arm_connection_script(int script);
void ovstorage_c_source_new_ops_stub_push_connection_snapshot(int shared_ids);
void ovstorage_c_source_new_ops_stub_push_connection_change(
    int kind, const char* id, const char* target, int64_t expires_at_unix_ms);
void ovstorage_c_source_new_ops_stub_wait_connection_idle(void);
void ovstorage_c_source_new_ops_stub_reset_io_barrier(void);
int ovstorage_c_source_new_ops_stub_barrier_rendezvoused(void);
#if !defined(_WIN32)
// The process environment, for the isolated default-config section.
extern char** environ;
#endif
}

namespace {

int g_failures = 0;
int g_checks = 0;

#define CHECK(cond)                                                                                  \
    do {                                                                                             \
        ++g_checks;                                                                                  \
        if (!(cond)) {                                                                               \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);                     \
            ++g_failures;                                                                            \
        }                                                                                            \
    } while (0)

#define CHECK_OK(expr)                                                                               \
    do {                                                                                             \
        ++g_checks;                                                                                  \
        const auto& check_ok_value_ = (expr);                                                        \
        if (!check_ok_value_.ok()) {                                                                 \
            std::fprintf(stderr, "FAIL %s:%d: %s -> %s\n", __FILE__, __LINE__, #expr,               \
                         status_of(check_ok_value_).to_string().c_str());                            \
            ++g_failures;                                                                            \
        }                                                                                            \
    } while (0)

#define CHECK_CODE(expr, expected)                                                                   \
    do {                                                                                             \
        ++g_checks;                                                                                  \
        const ov::Status check_code_status_ = status_of(expr);                                       \
        if (check_code_status_.code != (expected)) {                                                 \
            std::fprintf(stderr, "FAIL %s:%d: %s -> %s, expected %s\n", __FILE__, __LINE__, #expr,  \
                         check_code_status_.to_string().c_str(), ov::status_name(expected));         \
            ++g_failures;                                                                            \
        }                                                                                            \
    } while (0)

const ov::Status& status_of(const ov::Status& status) { return status; }
template <class T>
const ov::Status& status_of(const ov::Result<T>& result)
{
    return result.status();
}

void section(const char* name) { std::fprintf(stderr, "-- %s\n", name); }

// Waits for N callbacks.
class Latch {
public:
    explicit Latch(int count) : count_(count) {}
    void count_down()
    {
        std::lock_guard<std::mutex> lock(mutex_);
        if (--count_ == 0) {
            cv_.notify_all();
        }
    }
    bool wait_for(std::chrono::seconds timeout)
    {
        std::unique_lock<std::mutex> lock(mutex_);
        return cv_.wait_for(lock, timeout, [this] { return count_ <= 0; });
    }

private:
    std::mutex mutex_;
    std::condition_variable cv_;
    int count_;
};

std::string make_content(std::size_t size, unsigned seed)
{
    std::string out(size, '\0');
    std::uint32_t x = 2166136261u ^ seed;
    for (std::size_t i = 0; i < size; ++i) {
        x = x * 16777619u + static_cast<std::uint32_t>(i);
        out[i] = static_cast<char>('a' + (x >> 24) % 26);
    }
    return out;
}

bool write_file(const fs::path& path, const std::string& content)
{
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    return static_cast<bool>(out);
}

std::string read_file(const std::string& path)
{
    std::ifstream in(path, std::ios::binary);
    return std::string(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

// `file://` URL for a native directory, percent-encoding anything outside the
// RFC 3986 unreserved set (plus `/` and `:`), with a trailing slash.
std::string file_url(const fs::path& dir)
{
    std::string generic = dir.generic_string();
    if (generic.empty() || generic[0] != '/') {
        generic.insert(generic.begin(), '/');
    }
    static const char kHex[] = "0123456789ABCDEF";
    std::string out = "file://";
    for (unsigned char c : generic) {
        if (std::isalnum(c) || c == '-' || c == '.' || c == '_' || c == '~' || c == '/' || c == ':') {
            out += static_cast<char>(c);
        } else {
            out += '%';
            out += kHex[c >> 4];
            out += kHex[c & 0x0F];
        }
    }
    if (out.back() != '/') {
        out += '/';
    }
    return out;
}

// A file address nothing routes: a sibling of `near` that no Stack mounts,
// spelled from a real path so it carries the drive the Windows file backend
// requires of a file URL.
std::string unrouted_file_url(const fs::path& near)
{
    return file_url(near.parent_path() / "ovstorage-cxx17-unrouted-root") + "x.bin";
}

struct TempDir {
    fs::path path;
    TempDir()
    {
        static std::atomic<unsigned> counter{0};
        const auto stamp = std::chrono::steady_clock::now().time_since_epoch().count();
        path = fs::temp_directory_path() /
               ("ovstorage-cxx17-" + std::to_string(stamp) + "-" + std::to_string(counter++));
        fs::create_directories(path);
    }
    ~TempDir()
    {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }
};

// ---------------------------------------------------------------------------
// Loopback HTTP origin: GET/HEAD, byte ranges, strong ETags, If-Match.
// ---------------------------------------------------------------------------

#if OVSTORAGE_CXX17_TEST_HAS_HTTP
class LoopbackHttpServer {
public:
    explicit LoopbackHttpServer(fs::path root) : root_(std::move(root)) {}
    ~LoopbackHttpServer() { stop(); }

    bool start()
    {
        listen_fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (listen_fd_ < 0) {
            return false;
        }
        int one = 1;
        ::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = 0;
        if (!set_loopback(addr) ||
            ::bind(listen_fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 ||
            ::listen(listen_fd_, 128) != 0) {
            return false;
        }
        socklen_t len = sizeof(addr);
        if (::getsockname(listen_fd_, reinterpret_cast<sockaddr*>(&addr), &len) != 0) {
            return false;
        }
        port_ = ntohs(addr.sin_port);
        thread_ = std::thread([this] { run(); });
        return true;
    }

    void stop()
    {
        stop_ = true;
        if (thread_.joinable()) {
            thread_.join();
        }
        if (listen_fd_ >= 0) {
            ::close(listen_fd_);
            listen_fd_ = -1;
        }
    }

    int port() const { return port_; }
    int requests() const { return requests_.load(); }
    std::string base_url() const { return "http://127.0.0.1:" + std::to_string(port_) + "/"; }

    /// The status code the server answers `request_line` (plus `extra_header`,
    /// if any) with, or 0 when the exchange failed. For requests the http
    /// plugin never sends: a malformed target or Range must get a 4xx, not a
    /// file outside the root or a throw on the server thread.
    int raw_status(const std::string& request_line, const std::string& extra_header = std::string()) const
    {
        const int fd = ::socket(AF_INET, SOCK_STREAM, 0);
        if (fd < 0) {
            return 0;
        }
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        if (!set_loopback(addr)) {
            ::close(fd);
            return 0;
        }
        addr.sin_port = htons(static_cast<std::uint16_t>(port_));
        std::string request = request_line + "\r\nHost: 127.0.0.1\r\nConnection: close\r\n";
        if (!extra_header.empty()) {
            request += extra_header + "\r\n";
        }
        request += "\r\n";
        std::string response;
        if (::connect(fd, reinterpret_cast<const sockaddr*>(&addr), sizeof(addr)) == 0) {
            send_all(fd, request);
            char buf[512];
            for (;;) {
                const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
                if (n <= 0 || response.find("\r\n") != std::string::npos) {
                    break;
                }
                response.append(buf, static_cast<std::size_t>(n));
            }
        }
        ::close(fd);
        // "HTTP/1.1 404 Not Found"
        const std::size_t space = response.find(' ');
        if (space == std::string::npos || response.size() < space + 4) {
            return 0;
        }
        return std::atoi(response.substr(space + 1, 3).c_str());
    }

    static std::string etag_for(const std::string& content)
    {
        std::uint64_t h = 1469598103934665603ull;
        for (unsigned char c : content) {
            h = (h ^ c) * 1099511628211ull;
        }
        char buf[24];
        std::snprintf(buf, sizeof(buf), "%016llx", static_cast<unsigned long long>(h));
        return std::string("\"") + buf + "\"";
    }

private:
    void run()
    {
        while (!stop_) {
            pollfd pfd{listen_fd_, POLLIN, 0};
            if (::poll(&pfd, 1, 100) <= 0) {
                continue;
            }
            const int fd = ::accept(listen_fd_, nullptr, nullptr);
            if (fd < 0) {
                continue;
            }
            timeval tv{5, 0};
            ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
            handle(fd);
            ::close(fd);
        }
    }

    static void send_all(int fd, const std::string& data)
    {
        std::size_t sent = 0;
        while (sent < data.size()) {
#if defined(MSG_NOSIGNAL)
            const ssize_t n = ::send(fd, data.data() + sent, data.size() - sent, MSG_NOSIGNAL);
#else
            const ssize_t n = ::send(fd, data.data() + sent, data.size() - sent, 0);
#endif
            if (n <= 0) {
                return;
            }
            sent += static_cast<std::size_t>(n);
        }
    }

    static std::string lower(std::string s)
    {
        for (char& c : s) {
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
        return s;
    }

    static std::string trim(const std::string& s)
    {
        const auto b = s.find_first_not_of(" \t");
        const auto e = s.find_last_not_of(" \t\r");
        return b == std::string::npos ? std::string() : s.substr(b, e - b + 1);
    }

    void respond(int fd, int code, const char* reason, const std::map<std::string, std::string>& headers,
                 const std::string& body, bool head)
    {
        std::string out = "HTTP/1.1 " + std::to_string(code) + " " + reason + "\r\n";
        for (const auto& h : headers) {
            out += h.first + ": " + h.second + "\r\n";
        }
        out += "Content-Length: " + std::to_string(body.size()) + "\r\nConnection: close\r\n\r\n";
        if (!head) {
            out += body;
        }
        send_all(fd, out);
    }

    void handle(int fd)
    {
        std::string request;
        char buf[4096];
        while (request.find("\r\n\r\n") == std::string::npos && request.size() < 65536) {
            const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
            if (n <= 0) {
                return;
            }
            request.append(buf, static_cast<std::size_t>(n));
        }
        ++requests_;
        const std::string head_block = request.substr(0, request.find("\r\n\r\n"));
        const std::string line = head_block.substr(0, head_block.find("\r\n"));
        const auto sp1 = line.find(' ');
        const auto sp2 = line.find(' ', sp1 + 1);
        if (sp1 == std::string::npos || sp2 == std::string::npos) {
            respond(fd, 400, "Bad Request", {}, "", false);
            return;
        }
        const std::string method = line.substr(0, sp1);
        std::string target = line.substr(sp1 + 1, sp2 - sp1 - 1);
        target = target.substr(0, target.find_first_of("?#"));
        std::map<std::string, std::string> req_headers;
        std::size_t pos = head_block.find("\r\n");
        while (pos != std::string::npos) {
            const std::size_t next = head_block.find("\r\n", pos + 2);
            const std::string h = head_block.substr(pos + 2, next == std::string::npos ? std::string::npos
                                                                                      : next - pos - 2);
            const auto colon = h.find(':');
            if (colon != std::string::npos) {
                req_headers[lower(trim(h.substr(0, colon)))] = trim(h.substr(colon + 1));
            }
            pos = next;
        }
        const bool head = method == "HEAD";
        if (method != "GET" && !head) {
            respond(fd, 405, "Method Not Allowed", {}, "", false);
            return;
        }
        // The target must be an origin-form path that stays below root_:
        // every leading slash is dropped (so "//etc/passwd" cannot become
        // an absolute path that `operator/` would let replace root_), and
        // a rooted, empty or ".." component is refused.
        fs::path file;
        if (!resolve_below_root(target, file)) {
            respond(fd, 404, "Not Found", {}, "", head);
            return;
        }
        std::error_code ec;
        if (!fs::is_regular_file(file, ec)) {
            respond(fd, 404, "Not Found", {}, "", head);
            return;
        }
        const std::string content = read_file(file.string());
        const std::string etag = etag_for(content);
        std::map<std::string, std::string> headers = {
            {"Content-Type", "application/octet-stream"},
            {"ETag", etag},
            {"Accept-Ranges", "bytes"},
            {"Last-Modified", "Wed, 30 Sep 2026 00:00:00 GMT"},
        };
        const auto if_match = req_headers.find("if-match");
        if (if_match != req_headers.end() && if_match->second != "*" && if_match->second != etag) {
            respond(fd, 412, "Precondition Failed", {{"ETag", etag}}, "", head);
            return;
        }
        const auto range = req_headers.find("range");
        if (range != req_headers.end() && range->second.compare(0, 6, "bytes=") == 0) {
            // One byte-range spec, parsed without exceptions: a value that
            // is not wholly a decimal number, a spec with neither bound, or
            // a reversed range is a client error, never a throw on the
            // server thread (which would terminate the test process).
            const std::string spec = range->second.substr(6);
            const auto dash = spec.find('-');
            const std::string first = spec.substr(0, dash);
            const std::string last = dash == std::string::npos ? std::string() : spec.substr(dash + 1);
            const std::uint64_t size = content.size();
            std::uint64_t start = 0;
            std::uint64_t end = size == 0 ? 0 : size - 1;
            std::uint64_t parsed = 0;
            bool well_formed = dash != std::string::npos && !(first.empty() && last.empty());
            if (well_formed && first.empty()) {
                well_formed = parse_u64(last, parsed);
                start = parsed >= size ? 0 : size - parsed;
                if (well_formed && parsed == 0) {
                    start = size; // a zero-length suffix is unsatisfiable
                }
            } else if (well_formed) {
                well_formed = parse_u64(first, start);
                if (well_formed && !last.empty()) {
                    well_formed = parse_u64(last, parsed);
                    end = std::min<std::uint64_t>(parsed, size == 0 ? 0 : size - 1);
                }
            }
            if (!well_formed) {
                respond(fd, 400, "Bad Request", {}, "", head);
                return;
            }
            if (start >= size || end < start) {
                respond(fd, 416, "Range Not Satisfiable", {{"Content-Range", "bytes */" + std::to_string(size)}},
                        "", head);
                return;
            }
            headers["Content-Range"] =
                "bytes " + std::to_string(start) + "-" + std::to_string(end) + "/" + std::to_string(size);
            respond(fd, 206, "Partial Content", headers, content.substr(start, end - start + 1), head);
            return;
        }
        respond(fd, 200, "OK", headers, content, head);
    }

    // `target` as a path below root_, or false. Leading slashes are
    // stripped so no absolute path survives; a rooted path, a ".." or
    // empty component, or a backslash is refused.
    bool resolve_below_root(const std::string& target, fs::path& out) const
    {
        const std::size_t first = target.find_first_not_of('/');
        if (target.empty() || target[0] != '/' || first == std::string::npos ||
            target.find('\\') != std::string::npos) {
            return false;
        }
        const fs::path relative(target.substr(first));
        if (relative.is_absolute() || relative.has_root_name() || relative.has_root_directory()) {
            return false;
        }
        for (const fs::path& component : relative) {
            if (component == ".." || component.empty()) {
                return false;
            }
        }
        out = root_ / relative;
        return true;
    }

    // A whole decimal number, or false: no sign, no spaces, nothing left over.
    static bool parse_u64(const std::string& text, std::uint64_t& out)
    {
        if (text.empty()) {
            return false;
        }
        const char* const begin = text.data();
        const char* const end = begin + text.size();
        const std::from_chars_result result = std::from_chars(begin, end, out);
        return result.ec == std::errc() && result.ptr == end;
    }

    fs::path root_;
    int listen_fd_ = -1;
    int port_ = 0;
    std::atomic<bool> stop_{false};
    std::atomic<int> requests_{0};
    std::thread thread_;
};
#endif

// ---------------------------------------------------------------------------
// Pure value tests (no Stack)
// ---------------------------------------------------------------------------

void test_values()
{
    section("values");
    CHECK(std::string(ov::status_name(OvStorage_Status_Ok)) == "Ok");
    CHECK(std::string(ov::status_name(OvStorage_Status_NotFound)) == "NotFound");
    CHECK(std::string(ov::status_name(OvStorage_Status_NoRoute)) == "NoRoute");
    CHECK(std::string(ov::status_name(OvStorage_Status_PluginRejected)) == "PluginRejected");
    CHECK(std::string(ov::status_name(OvStorage_Status_ReadCapExceeded)) == "ReadCapExceeded");
    CHECK(std::string(ov::status_name(OvStorage_Status_Internal)) == "Internal");
    CHECK(std::string(ov::status_name(static_cast<OvStorage_Status>(200))) == "Unknown");

    // `code_name` is the name the C side supplied, unchanged (as
    // `ovstorage.hpp`'s `Error::code_name()`). The wrapper never renames one,
    // and its preflight rejections carry none, so an unnamed NotFound is not
    // evidence that an object is absent. The one wrapper-minted name,
    // load_plugin_dir's "NotConfigured", is checked in test_registry_and_config_errors.
    const ov::Status from_null = ov::Status::from_c(OvStorage_Status_Transient, nullptr, "fallback");
    CHECK(from_null.code == OvStorage_Status_Transient);
    CHECK(from_null.code_name.empty());
    CHECK(from_null.message == "fallback");
    CHECK(from_null.retryable());
    CHECK(from_null.to_string() == "Transient: fallback");

    OvStorage_Error unnamed{};
    unnamed.code = OvStorage_Status_NotFound;
    const ov::Status unnamed_status = ov::Status::from_c(OvStorage_Status_NotFound, &unnamed, "gone");
    CHECK(unnamed_status.code == OvStorage_Status_NotFound);
    CHECK(unnamed_status.code_name.empty());
    CHECK(!unnamed_status.is_not_found());
    CHECK(unnamed_status.to_string() == "NotFound: gone");
    // A completion that reports Ok with an error takes the error's code.
    const ov::Status from_error_code = ov::Status::from_c(OvStorage_Status_Ok, &unnamed, "gone");
    CHECK(from_error_code.code == OvStorage_Status_NotFound && from_error_code.code_name.empty());

    OvStorage_Error named{};
    named.code = OvStorage_Status_NotFound;
    named.code_name = "NotFound";
    const ov::Status named_status = ov::Status::from_c(OvStorage_Status_NotFound, &named, "gone");
    CHECK(named_status.code_name == "NotFound");
    CHECK(named_status.is_not_found());
    CHECK(named_status.to_string() == "NotFound: gone");
    named.code_name = "NotConfigured";
    const ov::Status finer = ov::Status::from_c(OvStorage_Status_NotFound, &named, "gone");
    CHECK(finer.code_name == "NotConfigured" && !finer.is_not_found());
    CHECK(finer.to_string() == "NotFound (NotConfigured): gone");

    // Wrapper-minted failures carry exactly the name they are given.
    CHECK(ov::Status::error(OvStorage_Status_NotFound, "x").code_name.empty());
    CHECK(!ov::Status::error(OvStorage_Status_NotFound, "x").is_not_found());
    CHECK(ov::Status::error(OvStorage_Status_NotFound, "x", "NotFound").is_not_found());
    CHECK(!ov::Status::error(OvStorage_Status_NotFound, "x", "NotConfigured").is_not_found());
    CHECK(ov::Status::error(OvStorage_Status_NotFound, "gone", "NotConfigured").to_string() ==
          "NotFound (NotConfigured): gone");
    CHECK(ov::Status::error(OvStorage_Status_Ok, "no code").code == OvStorage_Status_Internal);

    // A failed Result never reports Ok, even when built from an Ok status.
    const ov::Result<int> bogus(ov::Status::success());
    CHECK(!bogus.ok());
    CHECK(bogus.status().code == OvStorage_Status_Internal);
    CHECK(bogus.status().code_name.empty());

    // The wrapper lives in an inline namespace named for the source drop and
    // plugin ABI it was compiled against; callers still spell
    // `ovstorage_cxx17::X`.
#if defined(OVSTORAGE_CXX17_ABI_NAMESPACE)
    static_assert(std::is_same_v<ov::Stack, ov::OVSTORAGE_CXX17_ABI_NAMESPACE::Stack>,
                  "ovstorage_cxx17::Stack is the versioned inline namespace's Stack");
#if defined(OVSTORAGE_VERSION_MAJOR)
    CHECK(std::string(OVS_CXX17_TEST_STR(OVSTORAGE_CXX17_ABI_NAMESPACE)) ==
          "v" + std::to_string(OVSTORAGE_VERSION_MAJOR) + "_" + std::to_string(OVSTORAGE_VERSION_MINOR) + "_" +
              std::to_string(OVSTORAGE_VERSION_PATCH) + "_abi" + std::to_string(OVSTORAGE_PLUGIN_ABI_VERSION));
#endif
#else
    CHECK(false && "ovstorage_cxx17.hpp declares no versioned inline namespace (OVSTORAGE_CXX17_ABI_NAMESPACE)");
#endif
    const ov::Result<int> good(7);
    CHECK(good.ok() && *good == 7 && good.status().ok());

    // Status helpers.
    const ov::Status modified = ov::Status::error(OvStorage_Status_ObjectModified, "moved on");
    CHECK(modified.is(OvStorage_Status_ObjectModified) && modified.is_object_modified());
    CHECK(!modified.is(OvStorage_Status_PreconditionFailed) && !modified.is_not_found());
    CHECK(ov::Status::success().is(OvStorage_Status_Ok) && !ov::Status::success().is_object_modified());

    // ReadOptions::range: the unchecked window() for an already-valid range.
    const ov::ReadOptions ranged = ov::ReadOptions::range(10, 5);
    CHECK(ranged.range_start == 10u && ranged.range_end_inclusive == 14u);
    CHECK(!ranged.if_match_etag);
    CHECK(ov::ReadOptions::range(UINT64_MAX, 1).range_end_inclusive == UINT64_MAX);
    CHECK(ov::ReadOptions::range(0, UINT64_MAX).range_end_inclusive == UINT64_MAX - 1);

    // ReadOptions::window: [offset, offset+length) as an inclusive range.
    auto w = ov::ReadOptions::window(10, 5);
    CHECK_OK(w);
    CHECK(w.ok() && *w->range_start == 10 && *w->range_end_inclusive == 14);
    CHECK_CODE(ov::ReadOptions::window(10, 0), OvStorage_Status_InvalidArgument);
    CHECK_CODE(ov::ReadOptions::window(UINT64_MAX, 2), OvStorage_Status_InvalidArgument);
    auto last = ov::ReadOptions::window(UINT64_MAX, 1);
    CHECK(last.ok() && *last->range_end_inclusive == UINT64_MAX);

    // ListOptions is a plain aggregate; List starts empty and tolerates
    // out-of-range reads.
    const ov::ListOptions deep{true, ov::InfoFields::none, false};
    CHECK(deep.recursive && deep.fields == ov::InfoFields::none && !deep.versioned_address);
    CHECK(!ov::ListOptions{}.recursive);
    ov::List empty_list;
    CHECK(empty_list.size() == 0 && !empty_list.truncated());
    CHECK(!empty_list.info(0).valid() && empty_list.address(0).empty());
    ov::List moved_list(std::move(empty_list));
    CHECK(moved_list.size() == 0 && moved_list.take().empty());

    // InfoView::effective_permissions: "not reported" is std::nullopt, on an
    // empty view and on a snapshot whose backend left the flag clear; a
    // reported set comes back as the C struct, even when it permits nothing.
    CHECK(!ov::InfoView().effective_permissions().has_value());
    OvStorage_Info unreported{};
    unreported.kind = OvStorage_ObjectKind_File;
    unreported.effective_permissions.write = true; // stale bits behind a clear flag
    CHECK(!ov::InfoView(&unreported).effective_permissions().has_value());
    OvStorage_Info reported{};
    reported.has_effective_permissions = true;
    reported.effective_permissions.read = true;
    reported.effective_permissions.delete_ = true;
    const auto permitted = ov::InfoView(&reported).effective_permissions();
    CHECK(permitted && permitted->read && !permitted->write && permitted->delete_ && !permitted->update_metadata);
    OvStorage_Info none_permitted{};
    none_permitted.has_effective_permissions = true;
    const auto nothing = ov::InfoView(&none_permitted).effective_permissions();
    CHECK(nothing && !nothing->read && !nothing->write && !nothing->delete_ && !nothing->update_metadata);

    // An empty AccessDecision permits nothing and explains nothing; moving
    // one leaves the source empty, and clearing an empty decision is a no-op.
    ov::AccessDecision no_decision;
    CHECK(!no_decision.allowed() && !no_decision.reason().has_value());
    CHECK(!no_decision.denied_ops().read && !no_decision.denied_ops().write);
    OvStorage_AccessDecision denied_raw{};
    denied_raw.denied_ops.write = true;
    ov::AccessDecision denied(denied_raw);
    CHECK(!denied.allowed() && denied.denied_ops().write && !denied.reason().has_value());
    ov::AccessDecision moved_decision(std::move(denied));
    CHECK(moved_decision.denied_ops().write && !denied.denied_ops().write);
    moved_decision = ov::AccessDecision();
    CHECK(!moved_decision.denied_ops().write);
    OvStorage_AccessDecision released = moved_decision.release();
    CHECK(released.reason == nullptr && moved_decision.raw().reason == nullptr);
    ovstorage_access_decision_clear(&released);

#if defined(_WIN32)
    const char* const plugin_name = "ovstorage_plugin_http.dll";
#elif defined(__APPLE__)
    const char* const plugin_name = "libovstorage_plugin_http.dylib";
#else
    const char* const plugin_name = "libovstorage_plugin_http.so";
#endif
    CHECK(ov::Registry::is_plugin_library_name(plugin_name));
    CHECK(!ov::Registry::is_plugin_library_name("libovstorage_plugin_.so"));
    CHECK(!ov::Registry::is_plugin_library_name("libother.so"));

    // CancelToken basics.
    ov::CancelToken token;
    CHECK(token.valid() && !token.is_cancelled());
    token.cancel();
    CHECK(token.is_cancelled());
    ov::CancelToken moved(std::move(token));
    CHECK(moved.is_cancelled() && !token.valid());
}

// ---------------------------------------------------------------------------
// SharedStack disposal: the same trust test as ovstorage_import_handle
// ---------------------------------------------------------------------------

std::atomic<int> g_fake_layer_drops{0};

void count_fake_layer_drop(void*) { ++g_fake_layer_drops; }

OvStoragePlugin_LayerHandle fake_layer(void* state, const OvStoragePlugin_LayerVTableV1* vtable)
{
    OvStoragePlugin_LayerHandle handle{};
    handle.state = state;
    handle.vtable = vtable;
    return handle;
}

// `ovstorage_import_handle` leaves a handle with a NULL state/vtable, or a
// vtable whose `struct_size` is below this build's table, undisposed: it has
// no trustworthy `drop`. A SharedStack holding one (for instance after
// `Stack::adopt` refused it) must not call `drop` either; one with a trusted
// header is dropped exactly once.
void test_shared_stack_disposal()
{
    section("SharedStack disposal follows import's trust test");
    static int state = 0;
    g_fake_layer_drops = 0;

    OvStoragePlugin_LayerVTableV1 full{};
    full.struct_size = sizeof(full);
    full.abi_version = OVSTORAGE_PLUGIN_ABI_VERSION;
    full.drop = &count_fake_layer_drop;
    // Big enough to hold `drop`, too small for the table import requires.
    OvStoragePlugin_LayerVTableV1 undersized = full;
    undersized.struct_size = offsetof(OvStoragePlugin_LayerVTableV1, drop) + sizeof(undersized.drop);
    OvStoragePlugin_LayerVTableV1 zero_size = full;
    zero_size.struct_size = 0;

    {
        ov::SharedStack shared = ov::SharedStack::from_raw(fake_layer(&state, &undersized));
        CHECK_CODE(ov::Stack::adopt(std::move(shared)), OvStorage_Status_IncompatibleType);
        CHECK(shared.valid()); // refused before the C call: still the caller's
        shared.reset();
        CHECK(!shared.valid());
        CHECK(g_fake_layer_drops == 0);
    }
    {
        ov::SharedStack undersized_owner = ov::SharedStack::from_raw(fake_layer(&state, &undersized));
        ov::SharedStack zero_owner = ov::SharedStack::from_raw(fake_layer(&state, &zero_size));
        ov::SharedStack null_state = ov::SharedStack::from_raw(fake_layer(nullptr, &full));
        ov::SharedStack assigned_over = ov::SharedStack::from_raw(fake_layer(&state, &undersized));
        assigned_over = ov::SharedStack();
        CHECK(!assigned_over.valid());
    }
    CHECK(g_fake_layer_drops == 0);

    // A trusted header: the destructor drops it exactly once...
    {
        ov::SharedStack trusted = ov::SharedStack::from_raw(fake_layer(&state, &full));
        CHECK(trusted.valid());
    }
    CHECK(g_fake_layer_drops == 1);
    // ...as does import, which consumes a handle whose ABI it refuses.
    OvStoragePlugin_LayerVTableV1 other_abi = full;
    other_abi.abi_version = OVSTORAGE_PLUGIN_ABI_VERSION + 1;
    {
        ov::SharedStack foreign = ov::SharedStack::from_raw(fake_layer(&state, &other_abi));
        CHECK_CODE(ov::Stack::adopt(std::move(foreign)), OvStorage_Status_IncompatibleType);
        CHECK(!foreign.valid());
    }
    CHECK(g_fake_layer_drops == 2);

    // The wrapper's trust test and the C runtime's, on the same fixtures: a
    // header the wrapper distrusts comes back from ovstorage_import_handle
    // undisposed, and one it trusts is consumed (dropped) by import even
    // when import then refuses the handle. Here every fixture is refused
    // (the full table implements no root slot), so only the drop count
    // tells the two verdicts apart.
    const OvStoragePlugin_LayerHandle fixtures[] = {
        fake_layer(&state, &undersized),    fake_layer(&state, &zero_size), fake_layer(nullptr, &full),
        fake_layer(&state, nullptr),        fake_layer(&state, &other_abi), fake_layer(&state, &full),
    };
    int trusted_fixtures = 0;
    for (const OvStoragePlugin_LayerHandle& fixture : fixtures) {
        const bool trusted = ov::detail::layer_handle_trusted(fixture);
        trusted_fixtures += trusted ? 1 : 0;
        const int before = g_fake_layer_drops;
        OvStorage_LayerHandle* imported = nullptr;
        OvStorage_Error error{};
        const OvStorage_Status rc = ovstorage_import_handle(fixture, &imported, &error);
        CHECK(rc != OvStorage_Status_Ok && imported == nullptr);
        CHECK(g_fake_layer_drops - before == (trusted ? 1 : 0));
        ovstorage_error_clear(&error);
    }
    CHECK(trusted_fixtures == 2 && g_fake_layer_drops == 4);
}

void test_registry_and_config_errors()
{
    section("registry/config errors");
    auto registry = ov::Registry::create();
    CHECK_OK(registry);
    TempDir empty;
    const ov::Status missing_plugin = registry->load_plugin((empty.path / "libovstorage_plugin_nope.so").string());
    CHECK(!missing_plugin.ok());
    CHECK(missing_plugin.message.find("libovstorage_plugin_nope") != std::string::npos);
    const ov::Status missing_dir = registry->load_plugin_dir((empty.path / "absent").string());
    CHECK(missing_dir.code == OvStorage_Status_NotFound && missing_dir.code_name == "NotConfigured");
    CHECK(!missing_dir.is_not_found());
    const ov::Status empty_dir = registry->load_plugin_dir(empty.path.string());
    CHECK(empty_dir.code == OvStorage_Status_NotFound && empty_dir.code_name == "NotConfigured");
    CHECK(registry->loaded().empty());
    // Paths pass the same preflight as every other C-bound string.
    CHECK_CODE(registry->load_plugin(std::string("p\0q", 3)), OvStorage_Status_InvalidArgument);
    CHECK_CODE(registry->load_plugin_dir(std::string("\xff\xfe")), OvStorage_Status_InvalidArgument);
    CHECK(registry->load_plugin_dir(std::string("\xff\xfe")).code_name.empty());

    ov::Registry moved(std::move(*registry));
    CHECK(moved.valid() && !registry->valid());
    CHECK_CODE(registry->load_plugin("x"), OvStorage_Status_InvalidArgument);

    CHECK_CODE(ov::StackConfig::from_toml_str("[ovstorage\nroot = "), OvStorage_Status_InvalidArgument);
    CHECK_CODE(ov::StackConfig::from_toml_str(std::string("a = 1\0b", 7)), OvStorage_Status_InvalidArgument);
    CHECK_CODE(ov::StackConfig::from_toml_str(std::string("a = \"\xff\"")), OvStorage_Status_InvalidArgument);
    CHECK(!ov::StackConfig::from_toml_path((empty.path / "absent.toml").string()).ok());
    CHECK_CODE(ov::StackConfig::from_toml_path(std::string("a\0b", 3)), OvStorage_Status_InvalidArgument);

    // Build preconditions.
    CHECK_CODE(ov::Stack::build(ov::StackConfig(), moved), OvStorage_Status_InvalidArgument);
}

// Default-config discovery reads the process cwd and environment, so it runs
// only when the caller says this process is not shared with other tests.
void test_default_config_isolated()
{
#if !defined(_WIN32)
    section("default config discovery (isolated env)");
    TempDir dir;
    const fs::path previous = fs::current_path();
    const char* const inherited_xdg = std::getenv("XDG_CONFIG_HOME");
    const std::optional<std::string> saved_xdg =
        inherited_xdg != nullptr ? std::optional<std::string>(inherited_xdg) : std::nullopt;
    // from_default_path also applies the `OVSTORAGE__` environment overlay to
    // the file it finds, so a variable exported by the developer's or CI's
    // environment must not reach this section; save, clear and restore them.
    std::vector<std::pair<std::string, std::string>> saved_overlay;
    for (char** entry = environ; entry != nullptr && *entry != nullptr; ++entry) {
        const std::string_view variable(*entry);
        if (variable.rfind("OVSTORAGE__", 0) == 0) {
            const std::size_t eq = variable.find('=');
            saved_overlay.emplace_back(std::string(variable.substr(0, eq)),
                                       eq == std::string_view::npos ? std::string() : std::string(variable.substr(eq + 1)));
        }
    }
    for (const auto& [name, value] : saved_overlay) {
        (void)value;
        ::unsetenv(name.c_str());
    }
    fs::current_path(dir.path);
    ::setenv("XDG_CONFIG_HOME", (dir.path / "xdg").string().c_str(), 1);

    auto none = ov::StackConfig::from_default_path();
    CHECK_OK(none);
    CHECK(none.ok() && !none->has_value());

    CHECK(write_file(dir.path / "ovstorage.toml", "[ovstorage]\n"));
    auto found = ov::StackConfig::from_default_path();
    CHECK(found.ok() && found->has_value() && (*found)->valid());

    CHECK(write_file(dir.path / "ovstorage.toml", "[ovstorage\n"));
    auto broken = ov::StackConfig::from_default_path();
    CHECK(!broken.ok());

    if (saved_xdg) {
        ::setenv("XDG_CONFIG_HOME", saved_xdg->c_str(), 1);
    } else {
        ::unsetenv("XDG_CONFIG_HOME");
    }
    for (const auto& [name, value] : saved_overlay) {
        ::setenv(name.c_str(), value.c_str(), 1);
    }
    fs::current_path(previous);
#endif
}

// ---------------------------------------------------------------------------
// Stack tests shared by the file-only and router Stacks
// ---------------------------------------------------------------------------

struct Fixture {
    std::string object;   // address of an existing object
    std::string content;  // its bytes
    std::string missing;  // address under a routed root that does not exist
    std::string unrouted; // address nothing routes
};

// `read_into` fills the caller's buffer: whole, ranged and short reads, the
// buffer size as the cap, a stale etag, cancellation, and the inline NULL
// buffer refusal.
void test_read_into(const ov::StackRef& stack, const Fixture& f)
{
    std::vector<char> buffer(f.content.size() + 9, '#');
    auto whole = stack.read_into(f.object, buffer.data(), buffer.size());
    CHECK_OK(whole);
    if (whole.ok()) {
        CHECK(whole->bytes_written == f.content.size());
        CHECK(std::string(buffer.data(), whole->bytes_written) == f.content);
        CHECK(buffer[f.content.size()] == '#');
        CHECK(whole->info.valid());
    }

    ov::ReadOptions range;
    range.range_start = 3;
    range.range_end_inclusive = 42;
    std::vector<char> window(40);
    auto part = stack.read_into(f.object, window.data(), window.size(), range);
    CHECK(part.ok() && part->bytes_written == 40 && std::string(window.data(), 40) == f.content.substr(3, 40));
    CHECK_CODE(stack.read_into(f.object, window.data(), window.size() - 1, range),
               OvStorage_Status_ReadCapExceeded);
    CHECK_CODE(stack.read_into(f.object, buffer.data(), f.content.size() - 1),
               OvStorage_Status_ReadCapExceeded);
    CHECK(!stack.read_into(f.object, buffer.data(), f.content.size() - 1).status().retryable());

    ov::ReadOptions open_ended;
    open_ended.range_start = 100;
    auto rest = stack.read_into(f.object, buffer.data(), buffer.size(), open_ended);
    CHECK(rest.ok() && rest->bytes_written == f.content.size() - 100 &&
          std::string(buffer.data(), rest->bytes_written) == f.content.substr(100));

    ov::ReadOptions stale;
    stale.if_match_etag = std::string("\"stale\"");
    CHECK_CODE(stack.read_into(f.object, buffer.data(), buffer.size(), stale), OvStorage_Status_PreconditionFailed);
    CHECK_CODE(stack.read_into(f.missing, buffer.data(), buffer.size()), OvStorage_Status_NotFound);

    ov::CancelToken token;
    token.cancel();
    CHECK_CODE(stack.read_into(f.object, buffer.data(), buffer.size(), {}, &token), OvStorage_Status_Cancelled);

    const std::thread::id caller = std::this_thread::get_id();
    bool rejected_inline = false;
    stack.read_into_async(f.object, nullptr, 1, ov::ReadOptions{}, [&](ov::Result<ov::ReadInto> r) {
        rejected_inline =
            r.status().code == OvStorage_Status_InvalidArgument && std::this_thread::get_id() == caller;
    });
    CHECK(rejected_inline);
}

void test_blocking_reads(const ov::StackRef& stack, const Fixture& f, const char* label)
{
    section(label);
    auto info = stack.stat(f.object);
    CHECK_OK(info);
    if (info.ok()) {
        CHECK(info->is_file());
        CHECK(info->kind() == OvStorage_ObjectKind_File);
        CHECK(info->size() == f.content.size());
        CHECK(!info->address().empty());
        CHECK(info->etag().has_value());
    }
    auto full_meta = stack.stat(f.object, ov::StatOptions{ov::InfoFields::all, true});
    CHECK_OK(full_meta);

    auto whole = stack.read_bytes(f.object);
    CHECK_OK(whole);
    if (whole.ok()) {
        CHECK(whole->view() == f.content);
        CHECK(whole->to_vector().size() == f.content.size());
        // The Info delivered with the bytes, when the backend supplies one,
        // agrees with a stat of the same unchanged object.
        if (whole->info().valid() && info.ok() && info->etag() && whole->info().etag()) {
            CHECK(*whole->info().etag() == *info->etag());
        }
        ov::Info taken = whole->take_info();
        CHECK(!whole->info().valid());
    }

    ov::ReadOptions range;
    range.range_start = 3;
    range.range_end_inclusive = 42;
    auto part = stack.read_bytes(f.object, range);
    CHECK_OK(part);
    CHECK(part.ok() && part->view() == f.content.substr(3, 40));

    auto window = ov::ReadOptions::window(f.content.size() - 7, 7);
    auto tail = stack.read_bytes(f.object, *window);
    CHECK(tail.ok() && tail->view() == f.content.substr(f.content.size() - 7));

    ov::ReadOptions open_ended;
    open_ended.range_start = 100;
    auto rest = stack.read_bytes(f.object, open_ended);
    CHECK(rest.ok() && rest->view() == f.content.substr(100));

    ov::ReadOptions end_only;
    end_only.range_end_inclusive = 4;
    CHECK_CODE(stack.read_bytes(f.object, end_only), OvStorage_Status_InvalidArgument);
    ov::ReadOptions inverted;
    inverted.range_start = 9;
    inverted.range_end_inclusive = 3;
    CHECK_CODE(stack.read_bytes(f.object, inverted), OvStorage_Status_InvalidArgument);

    // Status mapping: object absence vs no route.
    auto gone = stack.stat(f.missing);
    CHECK_CODE(gone, OvStorage_Status_NotFound);
    CHECK(gone.status().is_not_found());
    // Real C errors always carry a name: the plugin's, or the C host's
    // coarse one.
    CHECK(gone.status().code_name == "NotFound");
    CHECK_CODE(stack.read_bytes(f.missing), OvStorage_Status_NotFound);
    auto nowhere = stack.stat(f.unrouted);
    CHECK_CODE(nowhere, OvStorage_Status_NoRoute);
    CHECK(!nowhere.status().is_not_found());
    CHECK(nowhere.status().code_name == "NoRoute");
    CHECK_CODE(stack.root_info_for(f.unrouted), OvStorage_Status_NoRoute);

    // The wrapper's own preflight refuses a NUL byte or invalid UTF-8 in an
    // address inline, on the calling thread, with no code name: the C host
    // never saw the call.
    auto nul_address = stack.stat(std::string("file:///a\0b", 11));
    CHECK_CODE(nul_address, OvStorage_Status_InvalidArgument);
    CHECK(nul_address.status().code_name.empty());
    CHECK(nul_address.status().message ==
          "address contains an embedded NUL, which cannot cross the C ABI's char* boundary");
    auto not_utf8 = stack.stat(std::string("file:///a\xff"));
    CHECK_CODE(not_utf8, OvStorage_Status_InvalidArgument);
    CHECK(not_utf8.status().code_name.empty());
    CHECK(not_utf8.status().message == "address is not valid UTF-8, which the C ABI requires");
    const std::thread::id caller = std::this_thread::get_id();
    bool rejected_inline = false;
    stack.stat_async(std::string("file:///a\xff"), ov::StatOptions{}, [&](ov::Result<ov::Info> r) {
        rejected_inline =
            r.status().code == OvStorage_Status_InvalidArgument && std::this_thread::get_id() == caller;
    });
    CHECK(rejected_inline);

    // Read preconditions: a stale etag completes with PreconditionFailed, the
    // current one reads, and an engaged empty etag is refused by ovstorage
    // rather than read as "no precondition".
    ov::ReadOptions guarded;
    guarded.if_match_etag = std::string("\"stale\"");
    auto stale = stack.read_bytes(f.object, guarded);
    CHECK_CODE(stale, OvStorage_Status_PreconditionFailed);
    CHECK(stale.status().is(OvStorage_Status_PreconditionFailed) &&
          !stale.status().is_object_modified());
    if (info.ok() && info->etag()) {
        guarded.if_match_etag = *info->etag();
        auto fresh = stack.read_bytes(f.object, guarded);
        CHECK_OK(fresh);
        CHECK(fresh.ok() && fresh->view() == f.content);
    }
    guarded.if_match_etag = std::string();
    CHECK_CODE(stack.read_bytes(f.object, guarded), OvStorage_Status_InvalidArgument);
    guarded.if_match_etag = std::string("a\0b", 3);
    auto nul_etag = stack.read_bytes(f.object, guarded);
    CHECK_CODE(nul_etag, OvStorage_Status_InvalidArgument);
    CHECK(nul_etag.status().message ==
          "if_match_etag contains an embedded NUL, which cannot cross the C ABI's char* boundary");

    test_read_into(stack, f);
}

// Make `path` read-only for every class of user, as the file backend's
// reference model reads it (no write bit at all; FILE_ATTRIBUTE_READONLY on
// Windows), or writable again.
bool set_readonly(const fs::path& path, bool readonly)
{
    std::error_code ec;
    const fs::perms writes = fs::perms::owner_write | fs::perms::group_write | fs::perms::others_write;
    fs::permissions(path, writes, readonly ? fs::perm_options::remove : fs::perm_options::add, ec);
    return !ec;
}

// `check_access` and `check_access_async` over a backend that supports the
// check (file): an allowed verdict, a denied one with `denied_ops` and a
// reason whose ownership moves and is released exactly once, `ops` and the
// cancel token forwarded to C, a backend error, `NoRoute`, and the inline
// refusals of an empty Stack and a bad address. `readonly_native` is a
// regular file under the Stack's root that `readonly_address` names; it is
// made read-only here and writable again before returning.
void test_check_access(const ov::StackRef& stack, const Fixture& f, const fs::path& readonly_native,
                       const std::string& readonly_address, const char* label)
{
    section(label);
    const OvStorage_AccessOps read_only{true, false, false, false};
    const OvStorage_AccessOps write_only{false, true, false, false};
    const OvStorage_AccessOps everything{true, true, true, true};

    // A writable object: allowed, nothing denied, no reason.
    auto allowed = stack.check_access(f.object, everything);
    CHECK_OK(allowed);
    if (allowed.ok()) {
        CHECK(allowed->allowed());
        const OvStorage_AccessOps denied = allowed->denied_ops();
        CHECK(!denied.read && !denied.write && !denied.delete_ && !denied.update_metadata);
        CHECK(!allowed->reason().has_value());
    }

    // The same object with no write bit: write is denied, with the backend's
    // reason, and `ops` reaches the backend unchanged, since asking only for
    // read is still allowed and asking for everything denies exactly the
    // operations the read-only bit governs.
    CHECK(set_readonly(readonly_native, true));
    auto denied = stack.check_access(readonly_address, write_only);
    CHECK_OK(denied);
    if (denied.ok()) {
        CHECK(!denied->allowed());
        CHECK(denied->denied_ops().write);
        CHECK(!denied->denied_ops().read && !denied->denied_ops().delete_ && !denied->denied_ops().update_metadata);
        CHECK(denied->reason().has_value() && !denied->reason()->empty());
        std::fprintf(stderr, "  denied: %s\n", denied->reason() ? denied->reason()->c_str() : "(no reason)");
        // The reason moves with the decision and is freed once, by the last owner.
        ov::AccessDecision taken = std::move(denied).value();
        CHECK(taken.reason().has_value() && taken.denied_ops().write);
        ov::AccessDecision assigned;
        assigned = std::move(taken);
        CHECK(assigned.reason().has_value() && !taken.reason().has_value());
        // A released decision is the caller's to clear.
        OvStorage_AccessDecision raw = assigned.release();
        CHECK(raw.reason != nullptr && !assigned.reason().has_value());
        ovstorage_access_decision_clear(&raw);
        CHECK(raw.reason == nullptr);
    }
    auto still_readable = stack.check_access(readonly_address, read_only);
    CHECK(still_readable.ok() && still_readable->allowed() && !still_readable->reason().has_value());
    auto all_ops = stack.check_access(readonly_address, everything);
    CHECK_OK(all_ops);
    if (all_ops.ok()) {
        CHECK(!all_ops->allowed());
        CHECK(!all_ops->denied_ops().read && all_ops->denied_ops().write && all_ops->denied_ops().delete_ &&
              all_ops->denied_ops().update_metadata);
    }

    // The permissions a stat reports agree with the verdicts: the full set on
    // the writable object, read alone on the read-only one.
    auto writable_info = stack.stat(f.object);
    CHECK_OK(writable_info);
    if (writable_info.ok()) {
        const auto permitted = writable_info->effective_permissions();
        CHECK(permitted.has_value());
        CHECK(permitted && permitted->read && permitted->write && permitted->delete_ && permitted->update_metadata);
    }
    auto readonly_info = stack.stat(readonly_address);
    CHECK_OK(readonly_info);
    if (readonly_info.ok()) {
        const auto permitted = readonly_info->effective_permissions();
        CHECK(permitted.has_value());
        CHECK(permitted && permitted->read && !permitted->write && !permitted->delete_ &&
              !permitted->update_metadata);
        // The accessor reads through a clone and through the borrowed view alike.
        const auto cloned = readonly_info->clone().effective_permissions();
        CHECK(cloned && cloned->read && !cloned->write && !cloned->delete_ && !cloned->update_metadata);
    }

    // The callback path: a lambda whose decision carries a reason and is
    // moved and destroyed inside the callback, on a runtime worker; the
    // std::function overload; a NULL function pointer discards the verdict.
    Latch latch(2);
    std::atomic<int> async_ok{0};
    const std::thread::id caller = std::this_thread::get_id();
    stack.check_access_async(readonly_address, write_only, [&](ov::Result<ov::AccessDecision> r) {
        if (r.ok() && !r->allowed() && r->denied_ops().write && r->reason().has_value() &&
            std::this_thread::get_id() != caller) {
            ov::AccessDecision moved = std::move(r).value();
            ov::AccessDecision last(std::move(moved));
            if (last.reason().has_value() && !moved.reason().has_value()) {
                ++async_ok;
            }
        }
        latch.count_down();
    });
    std::function<void(ov::Result<ov::AccessDecision>)> on_decision = [&](ov::Result<ov::AccessDecision> r) {
        if (r.ok() && r->allowed()) {
            ++async_ok;
        }
        latch.count_down();
    };
    stack.check_access_async(f.object, read_only, on_decision);
    CHECK(latch.wait_for(std::chrono::seconds(60)));
    CHECK(async_ok.load() == 2);
    stack.check_access_async(f.object, read_only, static_cast<void (*)(ov::Result<ov::AccessDecision>)>(nullptr));

    // Not reaching a verdict is the failure, with the C error's detail: a
    // missing object, no route, a cancelled token.
    auto missing = stack.check_access(f.missing, write_only);
    CHECK_CODE(missing, OvStorage_Status_NotFound);
    CHECK(missing.status().is_not_found() && missing.status().code_name == "NotFound");
    CHECK(!missing.status().message.empty());
    auto nowhere = stack.check_access(f.unrouted, write_only);
    CHECK_CODE(nowhere, OvStorage_Status_NoRoute);
    CHECK(nowhere.status().code_name == "NoRoute");
    ov::CancelToken token;
    token.cancel();
    CHECK_CODE(stack.check_access(f.object, write_only, &token), OvStorage_Status_Cancelled);

    // The wrapper's own refusals fire inline, on the calling thread, with no
    // code name: an empty Stack (a null handle never reaches C) and an
    // address that cannot cross the char* boundary.
    ov::StackRef empty;
    auto no_stack = empty.check_access(f.object, write_only);
    CHECK_CODE(no_stack, OvStorage_Status_InvalidArgument);
    CHECK(no_stack.status().code_name.empty());
    CHECK(no_stack.status().message == "ovstorage_cxx17 Stack is empty (moved-from or never built)");
    bool empty_inline = false;
    empty.check_access_async(f.object, write_only, [&](ov::Result<ov::AccessDecision> r) {
        empty_inline = r.status().code == OvStorage_Status_InvalidArgument && r.status().code_name.empty() &&
                       std::this_thread::get_id() == caller;
    });
    CHECK(empty_inline);
    auto nul_address = stack.check_access(std::string("file:///a\0b", 11), write_only);
    CHECK_CODE(nul_address, OvStorage_Status_InvalidArgument);
    CHECK(nul_address.status().message ==
          "address contains an embedded NUL, which cannot cross the C ABI's char* boundary");

    CHECK(set_readonly(readonly_native, false));
}

std::atomic<int> g_free_function_calls{0};

void count_free_function_call(ov::Result<ov::Info> result)
{
    if (result.ok()) {
        ++g_free_function_calls;
    }
}

// Any callable works as an async callback, not only std::function: a lambda
// with move-only captures, a function pointer. A std::function (lvalue or
// rvalue) and nullptr keep their meaning.
void test_async_callables(const ov::StackRef& stack, const Fixture& f)
{
    section("async: move-only and non-std::function callbacks");
    Latch latch(5);
    std::atomic<int> ok{0};
    auto tag = [](int value) { return std::make_unique<int>(value); };

    auto stat_tag = tag(1);
    auto stat_callback = [stat_tag = std::move(stat_tag), &ok, &latch, &f](ov::Result<ov::Info> r) {
        if (*stat_tag == 1 && r.ok() && r->size() == f.content.size()) {
            ++ok;
        }
        latch.count_down();
    };
    static_assert(!std::is_copy_constructible_v<decltype(stat_callback)>, "the callback is move-only");
    stack.stat_async(f.object, ov::StatOptions{}, std::move(stat_callback));

    stack.read_bytes_async(f.object, ov::ReadOptions{},
                           [read_tag = tag(2), &ok, &latch, &f](ov::Result<ov::Bytes> r) {
                               if (*read_tag == 2 && r.ok() && r->view() == f.content) {
                                   ++ok;
                               }
                               latch.count_down();
                           });
    stack.read_local_file_async(f.object, ov::ReadOptions{},
                                [local_tag = tag(3), &ok, &latch](ov::Result<ov::LocalDelegate> r) {
                                    // A bare http root cannot materialize.
                                    if (*local_tag == 3 &&
                                        (r.ok() || r.status().code == OvStorage_Status_Unsupported)) {
                                        ++ok;
                                    }
                                    latch.count_down();
                                });
    // An async write the Stack refuses inline (NULL data): same callback path.
    stack.write_async(f.object, nullptr, 3, ov::WriteOptions{},
                      [write_tag = tag(4), &ok, &latch](ov::Result<ov::Info> r) {
                          if (*write_tag == 4 && r.status().code == OvStorage_Status_InvalidArgument) {
                              ++ok;
                          }
                          latch.count_down();
                      });
    std::function<void(ov::Result<ov::Info>)> as_function = [&ok, &latch](ov::Result<ov::Info> r) {
        if (r.ok()) {
            ++ok;
        }
        latch.count_down();
    };
    stack.stat_async(f.object, ov::StatOptions{}, as_function); // an lvalue std::function is copied
    CHECK(static_cast<bool>(as_function));
    CHECK(latch.wait_for(std::chrono::seconds(60)));
    CHECK(ok.load() == 5);

    // A function pointer; a NULL one (like an empty std::function or nullptr)
    // discards the result.
    g_free_function_calls = 0;
    CHECK_OK(stack.stat(f.object));
    void (*free_function)(ov::Result<ov::Info>) = &count_free_function_call;
    stack.stat_async(f.object, ov::StatOptions{}, free_function);
    void (*null_function)(ov::Result<ov::Info>) = nullptr;
    stack.stat_async(f.object, ov::StatOptions{}, null_function);
    stack.stat_async(f.object, ov::StatOptions{}, nullptr);
    stack.read_bytes_async(f.object, ov::ReadOptions{}, std::function<void(ov::Result<ov::Bytes>)>());
    for (int i = 0; i < 600 && g_free_function_calls.load() == 0; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
    }
    CHECK(g_free_function_calls.load() == 1);

    // Rejected before dispatch: a move-only callback fires inline.
    ov::StackRef empty;
    bool fired_inline = false;
    empty.read_bytes_async(f.object, ov::ReadOptions{}, [inline_tag = tag(5), &fired_inline](ov::Result<ov::Bytes> r) {
        fired_inline = *inline_tag == 5 && r.status().code == OvStorage_Status_InvalidArgument;
    });
    CHECK(fired_inline);
}

void test_async(const ov::StackRef& stack, const Fixture& f, const char* label)
{
    section(label);
    constexpr int kReads = 32;
    Latch latch(2 + kReads);
    std::mutex mutex;
    std::optional<ov::Result<ov::Info>> stat_result;
    std::optional<ov::Result<ov::Bytes>> read_result;
    std::atomic<int> range_ok{0};
    std::set<std::thread::id> callback_threads;

    stack.stat_async(f.object, ov::StatOptions{}, [&](ov::Result<ov::Info> r) {
        std::lock_guard<std::mutex> lock(mutex);
        stat_result.emplace(std::move(r));
        callback_threads.insert(std::this_thread::get_id());
        latch.count_down();
    });
    stack.read_bytes_async(f.object, ov::ReadOptions{}, [&](ov::Result<ov::Bytes> r) {
        std::lock_guard<std::mutex> lock(mutex);
        read_result.emplace(std::move(r));
        latch.count_down();
    });
    for (int i = 0; i < kReads; ++i) {
        const std::uint64_t offset = static_cast<std::uint64_t>(i) * 37 % (f.content.size() - 16);
        auto window = ov::ReadOptions::window(offset, 16);
        stack.read_bytes_async(f.object, *window, [&, offset](ov::Result<ov::Bytes> r) {
            if (r.ok() && r->view() == f.content.substr(offset, 16)) {
                ++range_ok;
            } else if (!r.ok()) {
                std::fprintf(stderr, "  async range read failed: %s\n", r.status().to_string().c_str());
            }
            latch.count_down();
        });
    }
    CHECK(latch.wait_for(std::chrono::seconds(60)));
    {
        std::lock_guard<std::mutex> lock(mutex);
        CHECK(stat_result && stat_result->ok() && (*stat_result)->size() == f.content.size());
        CHECK(read_result && read_result->ok() && (*read_result)->view() == f.content);
        CHECK(range_ok.load() == kReads);
        CHECK(callback_threads.count(std::this_thread::get_id()) == 0);
    }

    // Async failures travel through the same callback.
    Latch missing_latch(1);
    ov::Status missing_status;
    stack.stat_async(f.missing, ov::StatOptions{}, [&](ov::Result<ov::Info> r) {
        missing_status = r.status();
        missing_latch.count_down();
    });
    CHECK(missing_latch.wait_for(std::chrono::seconds(30)));
    CHECK(missing_status.is_not_found());

    // Root queries through the callback path: a move-only lambda, an lvalue
    // std::function, and the NoRoute mapping.
    Latch roots_latch(3);
    std::atomic<int> roots_ok{0};
    stack.root_info_for_async(f.object, [route_tag = std::make_unique<int>(1), &roots_ok,
                                         &roots_latch](ov::Result<ov::RootInfo> r) {
        if (*route_tag == 1 && r.ok() && !r->root().empty() && !r->layer_kind().empty()) {
            ++roots_ok;
        }
        roots_latch.count_down();
    });
    std::function<void(ov::Result<ov::RootInfoList>)> on_roots = [&](ov::Result<ov::RootInfoList> r) {
        if (r.ok() && r->size() >= 1 && r->at(0) != nullptr && r->at(r->size()) == nullptr) {
            ++roots_ok;
        }
        roots_latch.count_down();
    };
    stack.list_address_roots_async(on_roots);
    stack.root_info_for_async(f.unrouted, [&](ov::Result<ov::RootInfo> r) {
        if (r.status().code == OvStorage_Status_NoRoute && r.status().code_name == "NoRoute") {
            ++roots_ok;
        }
        roots_latch.count_down();
    });
    CHECK(roots_latch.wait_for(std::chrono::seconds(60)));
    CHECK(roots_ok.load() == 3);
    // Rejected before dispatch: both fire inline with no code name.
    ov::StackRef none;
    bool route_inline = false;
    bool roots_inline = false;
    none.root_info_for_async(f.object, [&](ov::Result<ov::RootInfo> r) {
        route_inline = r.status().code == OvStorage_Status_InvalidArgument && r.status().code_name.empty();
    });
    none.list_address_roots_async([&](ov::Result<ov::RootInfoList> r) {
        roots_inline = r.status().code == OvStorage_Status_InvalidArgument && r.status().code_name.empty();
    });
    CHECK(route_inline && roots_inline);
    bool bad_route_inline = false;
    stack.root_info_for_async(std::string("file:///a\0b", 11), [&](ov::Result<ov::RootInfo> r) {
        bad_route_inline = r.status().code == OvStorage_Status_InvalidArgument;
    });
    CHECK(bad_route_inline);

    // A pre-cancelled token completes with Cancelled.
    ov::CancelToken token;
    token.cancel();
    CHECK_CODE(stack.stat(f.object, {}, &token), OvStorage_Status_Cancelled);
    CHECK_CODE(stack.read_bytes(f.object, {}, &token), OvStorage_Status_Cancelled);

    test_async_callables(stack, f);
}

void test_share_adopt(ov::Stack& owner, const Fixture& f, const char* label)
{
    section(label);
    auto shared = owner.share();
    CHECK_OK(shared);
    if (!shared.ok()) {
        return;
    }
    CHECK(shared->valid());
    auto adopted = ov::Stack::adopt(std::move(*shared));
    CHECK_OK(adopted);
    CHECK(!shared->valid());
    if (!adopted.ok()) {
        return;
    }
    auto via_adopted = adopted->read_bytes(f.object);
    CHECK(via_adopted.ok() && via_adopted->view() == f.content);

    // An unused SharedStack drops its handle exactly once on destruction, and
    // a SharedStack survives a round trip through the raw C struct.
    {
        auto unused = owner.share();
        CHECK_OK(unused);
        OvStoragePlugin_LayerHandle raw = unused->release();
        CHECK(!unused->valid());
        ov::SharedStack back = ov::SharedStack::from_raw(raw);
        CHECK(back.valid());
    }

    // An empty SharedStack is refused before import and consumes nothing.
    ov::SharedStack empty;
    CHECK_CODE(ov::Stack::adopt(std::move(empty)), OvStorage_Status_InvalidArgument);

    // retain(): an owned Stack over a borrowed root from this copy.
    auto retained = ov::Stack::retain(owner.raw());
    CHECK_OK(retained);
    CHECK_CODE(ov::Stack::retain(nullptr), OvStorage_Status_InvalidArgument);

    // from_raw/release round trip.
    OvStorage_LayerHandle* raw = adopted->release();
    CHECK(!adopted->valid());
    ov::Stack rewrapped = ov::Stack::from_raw(raw);
    CHECK(rewrapped.valid());

    // The imported Stacks outlive the Stack they were exported from.
    ov::Stack gone = std::move(owner);
    CHECK(!owner.valid());
    CHECK_CODE(owner.stat(f.object), OvStorage_Status_InvalidArgument);
    gone.reset();
    auto after = rewrapped.read_bytes(f.object);
    CHECK(after.ok() && after->view() == f.content);
    auto after_retained = retained->stat(f.object);
    CHECK_OK(after_retained);
    owner = std::move(rewrapped);
}

// ---------------------------------------------------------------------------
// Listings: collected and streamed
// ---------------------------------------------------------------------------

struct Listing {
    std::string prefix;             // directory address, with a trailing slash
    std::vector<std::string> files; // its files, in sorted order
    std::string nested_dir;         // one child directory (listed as an entry)
    std::string nested_file;        // a file inside it (recursive only)
    std::size_t top_level() const { return files.size() + 1; }
    std::vector<std::string> expected_top_level() const
    {
        std::vector<std::string> out = files;
        out.push_back(nested_dir);
        std::sort(out.begin(), out.end());
        return out;
    }
};

// Seeds `listing/` under `dir`: four files and one directory holding a file.
Listing seed_listing(const fs::path& dir, const std::string& root)
{
    Listing listing;
    listing.prefix = root + "listing/";
    fs::create_directories(dir / "listing" / "nested");
    for (const char* name : {"a.bin", "b.bin", "c.bin", "d.bin"}) {
        CHECK(write_file(dir / "listing" / name, make_content(64, static_cast<unsigned char>(name[0]))));
        listing.files.push_back(listing.prefix + name);
    }
    listing.nested_dir = listing.prefix + "nested/";
    listing.nested_file = listing.nested_dir + "inner.bin";
    CHECK(write_file(dir / "listing" / "nested" / "inner.bin", make_content(32, 99)));
    return listing;
}

std::vector<std::string> addresses_of(const ov::List& list)
{
    std::vector<std::string> out;
    for (std::size_t i = 0; i < list.size(); ++i) {
        out.push_back(list.address(i));
    }
    return out;
}

bool contains(const std::vector<std::string>& haystack, const std::string& needle)
{
    return std::find(haystack.begin(), haystack.end(), needle) != haystack.end();
}

void test_list(const ov::StackRef& stack, const Listing& l, const char* label)
{
    section(label);
    const std::thread::id caller = std::this_thread::get_id();

    // Collected, non-recursive: the files and the child directory, sorted,
    // and nothing below the directory. The clones outlive the stream.
    auto flat = stack.list(l.prefix);
    CHECK_OK(flat);
    if (flat.ok()) {
        CHECK(flat->size() == l.top_level());
        CHECK(!flat->truncated());
        CHECK(addresses_of(*flat) == l.expected_top_level());
        CHECK(!contains(addresses_of(*flat), l.nested_file));
        for (std::size_t i = 0; i < flat->size(); ++i) {
            const ov::InfoView entry = flat->info(i);
            CHECK(entry.valid() && entry.address() == flat->address(i));
            if (entry.address() == l.nested_dir) {
                CHECK(entry.is_directory());
            } else {
                CHECK(entry.is_file() && entry.size() == 64u);
            }
        }
        CHECK(!flat->info(flat->size()).valid() && flat->address(flat->size()).empty());
        std::vector<ov::Info> taken = flat->take();
        CHECK(taken.size() == l.top_level());
        CHECK(taken.size() >= 1 && taken[0].valid() && taken[0].address() == l.expected_top_level()[0]);
    }
    ov::ListOptions deep;
    deep.recursive = true;
    auto recursive = stack.list(l.prefix, deep);
    CHECK_OK(recursive);
    if (recursive.ok()) {
        CHECK(recursive->size() == l.top_level() + 1);
        CHECK(contains(addresses_of(*recursive), l.nested_file));
        ov::List moved_list = std::move(*recursive);
        CHECK(moved_list.size() == l.top_level() + 1 && !moved_list.truncated());
    }
    ov::ListOptions rich;
    rich.fields = ov::InfoFields::all;
    rich.versioned_address = true;
    CHECK_OK(stack.list(l.prefix, rich));

    // Bounds. The entry after the bound marks the result truncated: with the
    // wrapper's own token the stream is cancelled there and the terminal
    // Cancelled is a success; a caller-owned token is left alone and keeps
    // working, so that stream drains.
    auto bounded = stack.list(l.prefix, {}, 2);
    CHECK_OK(bounded);
    CHECK(bounded.ok() && bounded->size() == 2 && bounded->truncated());
    ov::CancelToken shared;
    auto shared_bounded = stack.list(l.prefix, {}, 2, &shared);
    CHECK_OK(shared_bounded);
    CHECK(shared_bounded.ok() && shared_bounded->size() == 2 && shared_bounded->truncated());
    CHECK(!shared.is_cancelled());
    CHECK_OK(stack.stat(l.files[0], {}, &shared));
    auto exact = stack.list(l.prefix, {}, l.top_level());
    CHECK_OK(exact);
    CHECK(exact.ok() && exact->size() == l.top_level() && !exact->truncated());
    auto roomy = stack.list(l.prefix, {}, l.top_level() + 1);
    CHECK(roomy.ok() && roomy->size() == l.top_level() && !roomy->truncated());

    // Status mapping and preflight.
    CHECK_CODE(stack.list(l.prefix + "absent/"), OvStorage_Status_NotFound);
    auto nul_prefix = stack.list(std::string("file:///a\0b", 11));
    CHECK_CODE(nul_prefix, OvStorage_Status_InvalidArgument);
    CHECK(nul_prefix.status().code_name.empty());
    CHECK(nul_prefix.status().message ==
          "prefix contains an embedded NUL, which cannot cross the C ABI's char* boundary");
    auto bad_prefix = stack.list(l.prefix + "\xff");
    CHECK_CODE(bad_prefix, OvStorage_Status_InvalidArgument);
    CHECK(bad_prefix.status().message == "prefix is not valid UTF-8, which the C ABI requires");
    ov::CancelToken cancelled;
    cancelled.cancel();
    auto stopped = stack.list(l.prefix, {}, 0, &cancelled);
    CHECK_CODE(stopped, OvStorage_Status_Cancelled);

    // Streamed: each entry once, on a thread other than the caller, then
    // the terminal exactly once with Ok and no entry after it.
    {
        Latch latch(1);
        std::mutex mutex;
        std::vector<std::string> streamed;
        std::set<std::thread::id> entry_threads;
        std::atomic<int> done_count{0};
        std::atomic<bool> entry_after_done{false};
        ov::Status terminal;
        stack.list_async(
            l.prefix, ov::ListOptions{},
            [&](const ov::InfoView& entry) {
                std::lock_guard<std::mutex> lock(mutex);
                if (done_count.load() != 0) {
                    entry_after_done = true;
                }
                streamed.push_back(entry.address());
                entry_threads.insert(std::this_thread::get_id());
            },
            [&](ov::Status status) {
                {
                    std::lock_guard<std::mutex> lock(mutex);
                    terminal = std::move(status);
                }
                ++done_count;
                latch.count_down();
            });
        CHECK(latch.wait_for(std::chrono::seconds(60)));
        std::lock_guard<std::mutex> lock(mutex);
        CHECK(done_count.load() == 1);
        CHECK(terminal.ok());
        CHECK(!entry_after_done.load());
        CHECK(streamed == l.expected_top_level());
        CHECK(!entry_threads.empty() && entry_threads.count(caller) == 0);
    }

    // In flight: a caller-owned token cancelled from inside the first entry
    // callback ends the stream with Cancelled before the seeded entries are
    // exhausted, and nothing arrives after the terminal.
    {
        Latch latch(1);
        ov::CancelToken token;
        std::atomic<int> entries{0};
        std::atomic<int> done_count{0};
        std::atomic<bool> entry_after_done{false};
        std::atomic<int> terminal_code{-1};
        stack.list_async(
            l.prefix, ov::ListOptions{},
            [&](const ov::InfoView& entry) {
                if (done_count.load() != 0) {
                    entry_after_done = true;
                }
                if (++entries == 1 && entry.valid()) {
                    token.cancel();
                }
            },
            [&](ov::Status status) {
                terminal_code = static_cast<int>(status.code);
                ++done_count;
                latch.count_down();
            },
            &token);
        CHECK(latch.wait_for(std::chrono::seconds(60)));
        CHECK(done_count.load() == 1);
        CHECK(terminal_code.load() == static_cast<int>(OvStorage_Status_Cancelled));
        CHECK(entries.load() >= 1 && entries.load() < static_cast<int>(l.top_level()));
        CHECK(!entry_after_done.load());
        CHECK(token.is_cancelled());
    }

    // Pre-cancelled: Cancelled with no entry at all.
    {
        Latch latch(1);
        ov::CancelToken early;
        early.cancel();
        std::atomic<int> entries{0};
        std::atomic<int> terminal_code{-1};
        stack.list_async(
            l.prefix, ov::ListOptions{}, [&](const ov::InfoView&) { ++entries; },
            [&](ov::Status status) {
                terminal_code = static_cast<int>(status.code);
                latch.count_down();
            },
            &early);
        CHECK(latch.wait_for(std::chrono::seconds(60)));
        CHECK(terminal_code.load() == static_cast<int>(OvStorage_Status_Cancelled));
        CHECK(entries.load() == 0);
    }

    // Rejected before dispatch: `on_done` fires inline on the caller with
    // no code name and `on_entry` never fires. An empty entry observer is
    // accepted and skipped.
    {
        ov::StackRef none;
        bool any_entry = false;
        bool inline_done = false;
        none.list_async(
            l.prefix, ov::ListOptions{}, [&](const ov::InfoView&) { any_entry = true; },
            [&](ov::Status status) {
                inline_done = status.code == OvStorage_Status_InvalidArgument && status.code_name.empty() &&
                              std::this_thread::get_id() == caller;
            });
        CHECK(inline_done && !any_entry);
        CHECK_CODE(none.list(l.prefix), OvStorage_Status_InvalidArgument);
        CHECK(none.list(l.prefix).status().code_name.empty());
        CHECK_CODE(none.list_versions(l.files[0]), OvStorage_Status_InvalidArgument);
        bool inline_bad_prefix = false;
        stack.list_async(
            std::string("file:///a\0b", 11), ov::ListOptions{}, [&](const ov::InfoView&) { any_entry = true; },
            [&](ov::Status status) {
                inline_bad_prefix =
                    status.code == OvStorage_Status_InvalidArgument && std::this_thread::get_id() == caller;
            });
        CHECK(inline_bad_prefix && !any_entry);

        Latch latch(1);
        std::atomic<int> terminal_code{-1};
        stack.list_async(l.prefix, ov::ListOptions{}, std::function<void(const ov::InfoView&)>(),
                         [&](ov::Status status) {
                             terminal_code = static_cast<int>(status.code);
                             latch.count_down();
                         });
        CHECK(latch.wait_for(std::chrono::seconds(60)));
        CHECK(terminal_code.load() == static_cast<int>(OvStorage_Status_Ok));
    }

    // Versions: the file layer keeps exactly one, the live object, with no
    // version pin and the address `stat` reports.
    auto live = stack.stat(l.files[0]);
    CHECK_OK(live);
    auto versions = stack.list_versions(l.files[0]);
    CHECK_OK(versions);
    if (versions.ok() && live.ok()) {
        CHECK(versions->size() == 1);
        CHECK(!versions->truncated());
        CHECK(!versions->info(0).version().has_value());
        CHECK(versions->address(0) == live->address());
        CHECK(versions->info(0).size() == live->size());
    }
    CHECK_CODE(stack.list_versions(l.prefix + "absent.bin"), OvStorage_Status_NotFound);
    CHECK_CODE(stack.list_versions(std::string("file:///a\0b", 11)), OvStorage_Status_InvalidArgument);
    CHECK(stack.list_versions(l.files[0], 1).ok() && !stack.list_versions(l.files[0], 1)->truncated());
    {
        // Move-only callables; the entry is cloned to outlive the stream.
        Latch latch(1);
        std::mutex mutex;
        ov::Info kept;
        int done_count = 0;
        auto on_entry = [entry_tag = std::make_unique<int>(1), &kept, &mutex](const ov::InfoView& entry) {
            if (*entry_tag == 1) {
                std::lock_guard<std::mutex> lock(mutex);
                kept = entry.clone();
            }
        };
        auto on_done = [done_tag = std::make_unique<int>(2), &done_count, &latch](ov::Status status) {
            if (*done_tag == 2 && status.ok()) {
                ++done_count;
            }
            latch.count_down();
        };
        static_assert(!std::is_copy_constructible_v<decltype(on_entry)>, "the entry observer is move-only");
        static_assert(!std::is_copy_constructible_v<decltype(on_done)>, "the terminal observer is move-only");
        stack.list_versions_async(l.files[0], std::move(on_entry), std::move(on_done));
        CHECK(latch.wait_for(std::chrono::seconds(60)));
        std::lock_guard<std::mutex> lock(mutex);
        CHECK(done_count == 1);
        CHECK(kept.valid() && live.ok() && kept.address() == live->address());
        CHECK(kept.valid() && !kept.version().has_value());
    }
}

// ---------------------------------------------------------------------------
// Connection-watch ownership and callback lifetime.
// ---------------------------------------------------------------------------

void test_watch_connections_file(const ov::Stack& stack)
{
    section("file: watch_connections_async snapshot and Ok");
    struct Connections {
        Latch latch{1};
        OvStorage_Status status = OvStorage_Status_Internal;
        std::unique_ptr<OvStorage_ConnectionList, decltype(&ovstorage_connection_list_destroy)>
            list{nullptr, &ovstorage_connection_list_destroy};
    } connections;
    ovstorage_list_connections(
        stack.raw(), nullptr,
        [](OvStorage_Status status, OvStorage_ConnectionList* list, const OvStorage_Error*, void* data) {
            auto& result = *static_cast<Connections*>(data);
            result.status = status;
            result.list.reset(list);
            result.latch.count_down();
        }, &connections);
    if (!connections.latch.wait_for(std::chrono::seconds(60))) {
        CHECK(false);
        std::abort(); // Callback state must stay alive until completion.
    }
    CHECK(connections.status == OvStorage_Status_Ok);
    CHECK(connections.list != nullptr);

    Latch latch(1);
    std::mutex mutex;
    std::vector<ov::ConnectionChange> observed;
    int done_count = 0;
    bool change_after_done = false;
    ov::Status terminal;
    stack.watch_connections_async(
        [&](ov::ConnectionChange& change) {
            std::lock_guard<std::mutex> lock(mutex);
            change_after_done = change_after_done || done_count != 0;
            observed.push_back(std::move(change));
        },
        [&](ov::Status status) {
            std::lock_guard<std::mutex> lock(mutex);
            ++done_count;
            terminal = std::move(status);
            latch.count_down();
        }, nullptr);
    if (!latch.wait_for(std::chrono::seconds(60))) {
        CHECK(false);
        std::abort();
    }
    std::lock_guard<std::mutex> lock(mutex);
    CHECK(done_count == 1);
    CHECK_OK(terminal);
    CHECK(!change_after_done);
    CHECK(observed.size() == 1);
    if (observed.size() == 1) {
        CHECK(observed[0].kind() == OvStorage_ConnectionChangeKind_Snapshot);
        CHECK(observed[0].snapshot() != nullptr);
        if (observed[0].snapshot() && connections.list) {
            CHECK(observed[0].snapshot()->len == connections.list->len);
        }
    }
}

void test_watch_connections_stub()
{
    section("stub: watch_connections_async sequence, auth, cancellation and empty Stack");
    auto adopted = ov::Stack::adopt(ov::SharedStack::from_raw(ovstorage_c_source_new_ops_stub_root()));
    CHECK_OK(adopted);
    if (!adopted.ok()) {
        return;
    }
    ov::Stack stack = std::move(adopted).value();
    // Full script, cancellation from Snapshot, then a stream containing only End.
    for (int mode : {0, 1, 2}) {
        ovstorage_c_source_new_ops_stub_arm_connection_script(mode == 2 ? 1 : 0);
        Latch latch(1);
        std::mutex mutex;
        ov::CancelToken cancel;
        std::vector<ov::ConnectionChange> observed;
        int done_count = 0;
        bool change_after_done = false;
        ov::Status terminal;
        stack.watch_connections_async(
            [&](ov::ConnectionChange& change) {
                std::lock_guard<std::mutex> lock(mutex);
                change_after_done = change_after_done || done_count != 0;
                observed.push_back(std::move(change));
                if (mode == 1 && observed.back().kind() == OvStorage_ConnectionChangeKind_Snapshot) {
                    cancel.cancel();
                }
            },
            [&](ov::Status status) {
                std::lock_guard<std::mutex> lock(mutex);
                ++done_count;
                terminal = std::move(status);
                latch.count_down();
            }, mode == 1 ? &cancel : nullptr);
        if (!latch.wait_for(std::chrono::seconds(60))) {
            CHECK(false);
            std::abort();
        }
        std::lock_guard<std::mutex> lock(mutex);
        CHECK(done_count == 1);
        CHECK(mode == 1 ? terminal.is(OvStorage_Status_Cancelled) : terminal.ok());
        CHECK(!change_after_done);
        CHECK(observed.size() == (mode == 0 ? 5u : 1u));
        // Read retained payloads after on_done to exercise their ownership.
        if (!observed.empty()) {
            CHECK(observed[0].kind() == OvStorage_ConnectionChangeKind_Snapshot);
            CHECK(observed[0].snapshot() && observed[0].snapshot()->len == 2);
        }
        if (mode == 0 && observed.size() == 5) {
            CHECK(observed[1].kind() == OvStorage_ConnectionChangeKind_Added);
            CHECK(observed[2].kind() == OvStorage_ConnectionChangeKind_Updated);
            CHECK(observed[3].kind() == OvStorage_ConnectionChangeKind_Updated);
            CHECK(observed[4].kind() == OvStorage_ConnectionChangeKind_Removed);
            CHECK(observed[4].removed_id() == "beta");
            CHECK(observed[4].removed_owning_target() == "b");
            for (std::size_t i = 1; i <= 3; ++i) {
                const OvStorage_Connection* connection = observed[i].connection();
                CHECK(connection != nullptr);
                if (!connection) {
                    continue;
                }
                CHECK(connection->id && std::string(connection->id) == "gamma");
                CHECK(connection->owning_target && std::string(connection->owning_target) == "a");
                if (i == 2) {
                    CHECK(connection->auth_state_kind == OvStorage_ConnectionAuthStateKind_Authenticated);
                    CHECK(connection->has_authenticated_expires_at);
                    CHECK(connection->authenticated_expires_at_unix_nanos == UINT64_C(1700000000123000000));
                } else {
                    CHECK(connection->auth_state_kind == OvStorage_ConnectionAuthStateKind_AwaitingAuth);
                    CHECK(connection->awaiting_auth_reason == (i == 1 ? OvStorage_AuthReason_NeverAuthenticated
                                                                      : OvStorage_AuthReason_RefreshTokenRevoked));
                    CHECK(!connection->has_authenticated_expires_at);
                }
            }
        }
    }

    ov::StackRef empty;
    int changes = 0;
    int done_count = 0;
    const auto caller = std::this_thread::get_id();
    empty.watch_connections_async(
        [&](ov::ConnectionChange&) { ++changes; },
        [&](ov::Status status) {
            ++done_count;
            CHECK(std::this_thread::get_id() == caller);
            CHECK(status.is(OvStorage_Status_InvalidArgument));
            CHECK(status.message == "ovstorage_cxx17 Stack is empty (moved-from or never built)");
            CHECK(status.code_name.empty());
        }, nullptr);
    CHECK(done_count == 1 && changes == 0);
}

struct ConnectionWatchLog {
    std::mutex mutex;
    std::condition_variable cv;
    std::vector<ov::ConnectionChange> events;
    int snapshots = 0;
    int done_count = 0;
    bool change_after_done = false;
    bool block_next_update = false;
    bool parked = false;
    bool released = false;
    ov::Status terminal;

    void start(const ov::Stack& stack, const ov::CancelToken* cancel = nullptr)
    {
        stack.watch_connections_async(
            [&](ov::ConnectionChange& change) {
                std::unique_lock<std::mutex> lock(mutex);
                change_after_done = change_after_done || done_count != 0;
                const auto kind = change.kind();
                snapshots += kind == OvStorage_ConnectionChangeKind_Snapshot;
                events.push_back(std::move(change));
                if (block_next_update && kind == OvStorage_ConnectionChangeKind_Updated) {
                    block_next_update = false;
                    parked = true;
                    cv.notify_all();
                    cv.wait(lock, [&] { return released; });
                    parked = false;
                }
                cv.notify_all();
            },
            [&](ov::Status status) {
                std::lock_guard<std::mutex> lock(mutex);
                ++done_count;
                terminal = std::move(status);
                cv.notify_all();
            }, cancel);
    }

    template <class Predicate>
    void wait(Predicate ready)
    {
        std::unique_lock<std::mutex> lock(mutex);
        if (!cv.wait_for(lock, std::chrono::seconds(60), ready)) {
            CHECK(false);
            std::abort(); // Callback state must stay alive until completion.
        }
    }
};

ov::Stack connection_watch_manual_stack()
{
    ovstorage_c_source_new_ops_stub_arm_connection_script(-1);
    auto adopted = ov::Stack::adopt(ov::SharedStack::from_raw(ovstorage_c_source_new_ops_stub_root()));
    CHECK_OK(adopted);
    if (!adopted.ok()) {
        std::abort();
    }
    return std::move(adopted).value();
}

void test_watch_connections_stack_drop()
{
    section("stub: connection watch ends exactly once before Stack destruction returns");
    for (bool caller_token : {false, true}) {
        auto stack = connection_watch_manual_stack();
        ov::CancelToken cancel;
        ConnectionWatchLog log;
        log.start(stack, caller_token ? &cancel : nullptr);
        log.wait([&] { return log.snapshots == 1; });
        ovstorage_c_source_new_ops_stub_wait_connection_idle();
        stack.reset();
        {
            std::lock_guard<std::mutex> lock(log.mutex);
            CHECK(log.done_count == 1);
            CHECK_OK(log.terminal);
            CHECK(log.events.size() == 1);
            CHECK(log.events[0].kind() == OvStorage_ConnectionChangeKind_Snapshot);
            CHECK(!log.change_after_done);
        }
        CHECK(!cancel.is_cancelled());
        ovstorage_c_source_new_ops_stub_push_connection_change(1, "p", "a", 2000);
        // A retained caller token must have no callbacks left after teardown.
        cancel.cancel();
        std::lock_guard<std::mutex> lock(log.mutex);
        CHECK(log.done_count == 1 && log.events.size() == 1);
        CHECK(!log.change_after_done);
    }
    ovstorage_c_source_new_ops_stub_arm_connection_script(0);
}

void test_watch_connections_merged_targets()
{
    section("stub: connection watch attributes unique removals and refreshes shared ids");
    auto stack = connection_watch_manual_stack();
    ConnectionWatchLog log;
    log.start(stack);
    log.wait([&] { return log.snapshots == 1; });
    ovstorage_c_source_new_ops_stub_push_connection_snapshot(1);
    log.wait([&] { return log.snapshots == 2; });
    std::size_t before_remove;
    {
        std::lock_guard<std::mutex> lock(log.mutex);
        const auto* snapshot = log.events.back().snapshot();
        CHECK(snapshot && snapshot->len == 3);
        if (snapshot && snapshot->len == 3) {
            CHECK(std::string(snapshot->items[0].id) == "shared");
            CHECK(std::string(snapshot->items[0].owning_target) == "a");
            CHECK(std::string(snapshot->items[1].id) == "shared");
            CHECK(std::string(snapshot->items[1].owning_target) == "b");
            CHECK(std::string(snapshot->items[2].id) == "unique");
            CHECK(std::string(snapshot->items[2].owning_target) == "c");
        }
        before_remove = log.events.size();
    }
    ovstorage_c_source_new_ops_stub_push_connection_change(2, "unique", "c", 0);
    log.wait([&] { return log.events.size() > before_remove; });
    ovstorage_c_source_new_ops_stub_push_connection_change(2, "shared", "a", 0);
    log.wait([&] { return log.snapshots == 3; });
    ovstorage_c_source_new_ops_stub_push_connection_change(5, "", "", 0);
    log.wait([&] { return log.done_count != 0; });
    stack.reset();
    std::lock_guard<std::mutex> lock(log.mutex);
    CHECK(log.done_count == 1 && !log.change_after_done);
    CHECK_OK(log.terminal);
    CHECK(log.events.size() == before_remove + 3);
    if (log.events.size() == before_remove + 3) {
        const auto& unique = log.events[before_remove];
        const auto& shared = log.events[before_remove + 1];
        const auto& refreshed = log.events[before_remove + 2];
        CHECK(unique.kind() == OvStorage_ConnectionChangeKind_Removed);
        CHECK(unique.removed_id() == "unique" && unique.removed_owning_target() == "c");
        CHECK(shared.kind() == OvStorage_ConnectionChangeKind_Removed);
        CHECK(shared.removed_id() == "shared" && !shared.removed_owning_target().has_value());
        CHECK(refreshed.kind() == OvStorage_ConnectionChangeKind_Snapshot);
        CHECK(refreshed.snapshot() && refreshed.snapshot()->len == 1);
        if (refreshed.snapshot() && refreshed.snapshot()->len == 1) {
            CHECK(std::string(refreshed.snapshot()->items[0].id) == "shared");
            CHECK(std::string(refreshed.snapshot()->items[0].owning_target) == "b");
        }
    }
    ovstorage_c_source_new_ops_stub_arm_connection_script(0);
}

void test_watch_connections_ordering()
{
    section("stub: connection watch preserves per-id order under concurrent pushes");
    auto stack = connection_watch_manual_stack();
    ConnectionWatchLog log;
    log.start(stack);
    log.wait([&] { return log.snapshots == 1; });
    ovstorage_c_source_new_ops_stub_push_connection_snapshot(0);
    log.wait([&] { return log.snapshots == 2; });
    std::size_t first_update;
    {
        std::lock_guard<std::mutex> lock(log.mutex);
        first_update = log.events.size();
    }
    std::thread producer([] {
        for (int i = 1; i <= 25; ++i) {
            ovstorage_c_source_new_ops_stub_push_connection_change(1, "p", "a", 1000 + 2 * i - 1);
            ovstorage_c_source_new_ops_stub_push_connection_change(1, "q", "a", 1000 + 2 * i);
        }
        ovstorage_c_source_new_ops_stub_push_connection_change(5, "", "", 0);
    });
    producer.join();
    log.wait([&] { return log.done_count != 0; });
    stack.reset();
    std::lock_guard<std::mutex> lock(log.mutex);
    CHECK(log.events[0].kind() == OvStorage_ConnectionChangeKind_Snapshot);
    CHECK(log.done_count == 1 && !log.change_after_done);
    CHECK_OK(log.terminal);
    uint64_t last[] = {UINT64_C(1000000000), UINT64_C(1000000000)};
    int updates[] = {0, 0};
    for (std::size_t i = first_update; i < log.events.size(); ++i) {
        CHECK(log.events[i].kind() == OvStorage_ConnectionChangeKind_Updated);
        const auto* connection = log.events[i].connection();
        CHECK(connection && connection->id && connection->owning_target);
        if (!connection || !connection->id || !connection->owning_target) {
            continue;
        }
        const int id = std::string(connection->id) == "p" ? 0 : 1;
        CHECK(std::string(connection->id) == (id == 0 ? "p" : "q"));
        CHECK(std::string(connection->owning_target) == "a");
        CHECK(connection->auth_state_kind == OvStorage_ConnectionAuthStateKind_Authenticated);
        CHECK(connection->has_authenticated_expires_at);
        const auto expiry = connection->authenticated_expires_at_unix_nanos;
        CHECK(expiry > last[id]);
        CHECK(expiry % UINT64_C(1000000) == 0);
        CHECK((expiry / UINT64_C(1000000) - 1001 - static_cast<uint64_t>(id)) % 2 == 0);
        last[id] = expiry;
        ++updates[id];
    }
    CHECK(updates[0] > 0 && updates[0] <= 25);
    CHECK(updates[1] > 0 && updates[1] <= 25);
    CHECK(last[0] == UINT64_C(1049000000));
    CHECK(last[1] == UINT64_C(1050000000));
    ovstorage_c_source_new_ops_stub_arm_connection_script(0);
}

void test_watch_connections_backpressure()
{
    section("stub: a blocked connection observer permits I/O and coalesces to the final state");
    auto stack = connection_watch_manual_stack();
    ConnectionWatchLog log;
    log.start(stack);
    log.wait([&] { return log.snapshots == 1; });
    ovstorage_c_source_new_ops_stub_push_connection_snapshot(0);
    log.wait([&] { return log.snapshots == 2; });
    std::size_t first_update;
    {
        std::lock_guard<std::mutex> lock(log.mutex);
        first_update = log.events.size();
        log.block_next_update = true;
    }
    ovstorage_c_source_new_ops_stub_push_connection_change(1, "p", "a", 2000);
    log.wait([&] { return log.parked; });
    std::thread producer([] {
        for (int i = 1; i <= 48; ++i) {
            ovstorage_c_source_new_ops_stub_push_connection_change(1, "p", "a", 2000 + i);
        }
        ovstorage_c_source_new_ops_stub_wait_connection_idle();
    });
    producer.join();

    // The stub's two stat calls rendezvous, exercising both runtime workers.
    ovstorage_c_source_new_ops_stub_reset_io_barrier();
    Latch io_done(2);
    bool io_ok[2] = {false, false};
    auto stat = [&](int i) {
        auto result = stack.stat("test://concurrent/object");
        io_ok[i] = result.ok() && result->size() == 22;
        io_done.count_down();
    };
    std::thread first_io(stat, 0);
    std::thread second_io(stat, 1);
    const bool completed_while_blocked = io_done.wait_for(std::chrono::seconds(60));
    {
        std::lock_guard<std::mutex> lock(log.mutex);
        CHECK(log.parked && !log.released && log.done_count == 0);
        CHECK(log.events.size() == first_update + 1);
        log.released = true;
        log.cv.notify_all();
    }
    first_io.join();
    second_io.join();
    CHECK(completed_while_blocked && io_ok[0] && io_ok[1]);
    CHECK(ovstorage_c_source_new_ops_stub_barrier_rendezvoused());
    ovstorage_c_source_new_ops_stub_push_connection_change(5, "", "", 0);
    log.wait([&] { return log.done_count != 0; });
    stack.reset();
    std::lock_guard<std::mutex> lock(log.mutex);
    CHECK(log.done_count == 1 && !log.change_after_done);
    CHECK_OK(log.terminal);
    CHECK(log.events.size() == first_update + 2);
    if (log.events.size() == first_update + 2) {
        const auto* first = log.events[first_update].connection();
        const auto* coalesced = log.events[first_update + 1].connection();
        CHECK(log.events[first_update].kind() == OvStorage_ConnectionChangeKind_Updated);
        CHECK(log.events[first_update + 1].kind() == OvStorage_ConnectionChangeKind_Updated);
        CHECK(first && first->authenticated_expires_at_unix_nanos == UINT64_C(2000000000));
        CHECK(coalesced && coalesced->authenticated_expires_at_unix_nanos == UINT64_C(2048000000));
        CHECK(coalesced && coalesced->id && std::string(coalesced->id) == "p");
        CHECK(coalesced && coalesced->owning_target && std::string(coalesced->owning_target) == "a");
    }
    ovstorage_c_source_new_ops_stub_arm_connection_script(0);
}

void test_connection_watch(ov::StackRef stack)
{
    section("connection watch: owned events and callback lifetime");
    char id[] = "connection";
    char target[] = "files";
    OvStorage_ConnectionChangeEvent removed{};
    removed.kind = OvStorage_ConnectionChangeKind_Removed;
    removed.removed_id = id;
    removed.removed_owning_target = target;
    ov::ConnectionChange retained(removed);
    id[0] = 'x';
    target[0] = 'x';
    CHECK(retained.kind() == OvStorage_ConnectionChangeKind_Removed);
    CHECK(retained.removed_id() == "connection");
    CHECK(retained.removed_owning_target() == std::optional<std::string>("files"));
    removed.removed_owning_target = nullptr;
    ov::ConnectionChange unattributed(removed);
    CHECK(!unattributed.removed_owning_target());

    // Exercise each owning payload through the thunk; sanitizer builds
    // detect leaks or double frees, including when the observer is empty.
    using Change = std::function<void(ov::ConnectionChange&)>;
    using Done = std::function<void(ov::Status)>;
    for (auto kind : {OvStorage_ConnectionChangeKind_Snapshot, OvStorage_ConnectionChangeKind_Added,
                      OvStorage_ConnectionChangeKind_Updated}) {
        OvStorage_ConnectionChangeEvent event{};
        event.kind = kind;
        if (kind == OvStorage_ConnectionChangeKind_Snapshot) {
            event.snapshot = static_cast<OvStorage_ConnectionList*>(std::calloc(1, sizeof(OvStorage_ConnectionList)));
            CHECK(event.snapshot != nullptr);
        } else {
            event.connection = static_cast<OvStorage_Connection*>(std::calloc(1, sizeof(OvStorage_Connection)));
            CHECK(event.connection != nullptr);
        }
        auto* pending = new ov::detail::ConnectionWatchPending<Change, Done>{
            [&](ov::ConnectionChange& change) {
                retained = std::move(change);
                CHECK(change.snapshot() == nullptr && change.connection() == nullptr);
            }, {}};
        ov::detail::on_connection_change<Change, Done>(&event, nullptr, false, pending);
        CHECK(retained.kind() == kind);
        CHECK(retained.snapshot() == event.snapshot && retained.connection() == event.connection);
        ov::detail::on_connection_change<Change, Done>(nullptr, nullptr, true, pending);
        ov::ConnectionChange moved(std::move(retained));
        CHECK(retained.snapshot() == nullptr && retained.connection() == nullptr);
        retained = std::move(moved);

        // Give an empty observer a fresh payload to release.
        event.snapshot = kind == OvStorage_ConnectionChangeKind_Snapshot
                             ? static_cast<OvStorage_ConnectionList*>(std::calloc(1, sizeof(OvStorage_ConnectionList)))
                             : nullptr;
        event.connection = kind != OvStorage_ConnectionChangeKind_Snapshot
                               ? static_cast<OvStorage_Connection*>(std::calloc(1, sizeof(OvStorage_Connection)))
                               : nullptr;
        pending = new ov::detail::ConnectionWatchPending<Change, Done>{};
        ov::detail::on_connection_change<Change, Done>(&event, nullptr, false, pending);
        ov::detail::on_connection_change<Change, Done>(nullptr, nullptr, true, pending);
    }

    // The terminal callback owns copied error text and runs before either
    // callable's captured resources are released.
    for (bool fail : {false, true}) {
        int drops = 0;
        int done_count = 0;
        auto deleter = [&](int* p) { ++drops; delete p; };
        using Guard = std::unique_ptr<int, decltype(deleter)>;
        auto on_change = [guard = Guard(new int(1), deleter)](ov::ConnectionChange&) {};
        ov::Status terminal;
        auto on_done = [guard = Guard(new int(1), deleter), &drops, &done_count, &terminal](ov::Status status) {
            CHECK(drops == 0);
            ++done_count;
            terminal = std::move(status);
        };
        using C = decltype(on_change);
        using D = decltype(on_done);
        auto* pending = new ov::detail::ConnectionWatchPending<C, D>{std::move(on_change), std::move(on_done)};
        char message[] = "cancelled";
        OvStorage_Error error{};
        error.code = OvStorage_Status_Cancelled;
        error.message = message;
        ov::detail::on_connection_change<C, D>(nullptr, fail ? &error : nullptr, true, pending);
        message[0] = 'x';
        CHECK(done_count == 1 && drops == 2);
        CHECK(fail ? terminal.is(OvStorage_Status_Cancelled) && terminal.message == "cancelled" : terminal.ok());
    }

    // The real file Layer delivers one owned Snapshot and completes Ok.
    // A pre-cancelled token rejects the subscription without an event.
    for (bool cancelled : {false, true}) {
        Latch latch(1);
        ov::CancelToken token;
        if (cancelled) {
            token.cancel();
        }
        std::optional<ov::ConnectionChange> snapshot;
        int changes = 0;
        int done_count = 0;
        ov::Status terminal;
        stack.watch_connections_async(
            [&](ov::ConnectionChange& change) {
                ++changes;
                snapshot.emplace(std::move(change));
            },
            [&](ov::Status status) {
                ++done_count;
                terminal = std::move(status);
                latch.count_down();
            }, &token);
        CHECK(latch.wait_for(std::chrono::seconds(60)));
        CHECK(done_count == 1);
        CHECK(changes == (cancelled ? 0 : 1));
        CHECK(cancelled ? terminal.is(OvStorage_Status_Cancelled) : terminal.ok());
        if (!cancelled) {
            CHECK(snapshot && snapshot->kind() == OvStorage_ConnectionChangeKind_Snapshot);
            CHECK(snapshot && snapshot->snapshot() != nullptr);
        }
    }

    ov::StackRef none;
    int done_count = 0;
    int drops = 0;
    auto deleter = [&](int* p) { ++drops; delete p; };
    using Guard = std::unique_ptr<int, decltype(deleter)>;
    const auto caller = std::this_thread::get_id();
    none.watch_connections_async(
        [guard = Guard(new int(1), deleter)](ov::ConnectionChange&) { CHECK(false); },
        [guard = Guard(new int(1), deleter), &drops, &done_count, caller](ov::Status status) {
            CHECK(drops == 0);
            CHECK(std::this_thread::get_id() == caller);
            CHECK(status.is(OvStorage_Status_InvalidArgument));
            ++done_count;
        });
    CHECK(done_count == 1 && drops == 2);
    none.watch_connections_async(static_cast<void (*)(ov::ConnectionChange&)>(nullptr),
                                 [&](ov::Status status) {
                                     ++done_count;
                                     CHECK(status.is(OvStorage_Status_InvalidArgument));
                                 });
    CHECK(done_count == 2);
    none.watch_connections_async(Change{}, Done{});
    none.watch_connections_async(static_cast<void (*)(ov::ConnectionChange&)>(nullptr),
                                 static_cast<void (*)(ov::Status)>(nullptr));
}

// ---------------------------------------------------------------------------
// file:// Stack (built-in file backend, no plugins)
// ---------------------------------------------------------------------------

void test_file_stack()
{
    TempDir dir;
    const std::string root = file_url(dir.path);
    Fixture f;
    f.content = make_content(4096 + 17, 1);
    f.object = root + "object.bin";
    f.missing = root + "missing.bin";
    f.unrouted = unrouted_file_url(dir.path);
    CHECK(write_file(dir.path / "object.bin", f.content));

    const std::string toml = "[ovstorage]\nroot = \"files\"\n"
                             "[ovstorage.layers.files]\nkind = \"file\"\n"
                             "[[ovstorage.connections]]\ntarget = \"files\"\nbackend_kind = \"file\"\n"
                             "config = { root = \"" + root + "\" }\n";
    auto registry = ov::Registry::create();
    auto config = ov::StackConfig::from_toml_str(toml);
    CHECK_OK(config);
    if (!registry.ok() || !config.ok()) {
        return;
    }
    auto built = ov::Stack::build(*config, *registry);
    CHECK_OK(built);
    if (!built.ok()) {
        return;
    }
    ov::Stack stack = std::move(built).value();
    // Config and registry are reusable after a build and may go first.
    auto second = ov::Stack::build(*config, *registry);
    CHECK_OK(second);
    registry = ov::Status::error(OvStorage_Status_Cancelled, "dropped");
    config = ov::Status::error(OvStorage_Status_Cancelled, "dropped");

    test_blocking_reads(stack, f, "file: blocking stat/read/range/status mapping");
    test_async(stack, f, "file: async stat/read");
    test_list(stack, seed_listing(dir.path, root), "file: list / list_async / list_versions");
    test_watch_connections_file(stack);
    test_connection_watch(stack);
    CHECK(write_file(dir.path / "readonly.bin", f.content));
    test_check_access(stack, f, dir.path / "readonly.bin", root + "readonly.bin",
                      "file: check_access / effective_permissions");

    section("file: read_local_file");
    auto local = stack.read_local_file(f.object);
    CHECK_OK(local);
    if (local.ok()) {
        const std::string path = local->path();
        CHECK(!path.empty());
        CHECK(read_file(path) == f.content);
        CHECK(local->info().valid());
        CHECK(local->info().size() == f.content.size());
        ov::Info copy = local->info().clone();
        ov::LocalDelegate lease = std::move(local).value();
        CHECK(lease.valid());
        CHECK(copy.size() == f.content.size());
    }
    CHECK_CODE(stack.read_local_file(f.missing), OvStorage_Status_NotFound);

    section("file: write / preconditions / routing");
    const std::string fresh = root + "written.bin";
    const std::string payload = make_content(300, 7);
    auto written = stack.write(fresh, payload.data(), payload.size());
    CHECK_OK(written);
    CHECK(read_file((dir.path / "written.bin").string()) == payload);
    ov::WriteOptions create_only;
    create_only.no_overwrite = true;
    CHECK_CODE(stack.write(fresh, payload.data(), payload.size(), create_only), OvStorage_Status_AlreadyExists);
    ov::WriteOptions stale;
    stale.if_match_etag = std::string("\"not-the-etag\"");
    auto stale_write = stack.write(fresh, "x", 1, stale);
    CHECK(!stale_write.ok() && (stale_write.status().code == OvStorage_Status_PreconditionFailed ||
                                stale_write.status().code == OvStorage_Status_ObjectModified));
    if (written.ok() && written->etag()) {
        ov::WriteOptions matching;
        matching.if_match_etag = *written->etag();
        CHECK_OK(stack.write(fresh, "y", 1, matching));
    }
    ov::WriteOptions both;
    both.no_overwrite = true;
    both.if_match_etag = std::string("\"x\"");
    CHECK_CODE(stack.write(fresh, "z", 1, both), OvStorage_Status_InvalidArgument);
    ov::WriteOptions empty_etag;
    empty_etag.if_match_etag = std::string();
    CHECK_CODE(stack.write(fresh, "z", 1, empty_etag), OvStorage_Status_InvalidArgument);
    ov::WriteOptions nul_etag;
    nul_etag.if_match_etag = std::string("a\0b", 3);
    CHECK_CODE(stack.write(fresh, "z", 1, nul_etag), OvStorage_Status_InvalidArgument);
    CHECK_CODE(stack.write(fresh, nullptr, 3), OvStorage_Status_InvalidArgument);

    auto route = stack.root_info_for(f.object);
    CHECK_OK(route);
    if (route.ok()) {
        CHECK(route->capabilities().supports_write);
        CHECK(!route->root().empty());
        CHECK(route->layer_kind() == "file");
    }
    auto roots = stack.list_address_roots();
    CHECK_OK(roots);
    CHECK(roots.ok() && roots->size() >= 1 && roots->at(0) != nullptr && roots->at(roots->size()) == nullptr);

    // An empty view rejects every operation inline, on the calling thread.
    section("file: empty stack / move-only");
    ov::StackRef empty;
    bool fired_inline = false;
    empty.stat_async(f.object, {}, [&](ov::Result<ov::Info> r) {
        fired_inline = r.status().code == OvStorage_Status_InvalidArgument;
    });
    CHECK(fired_inline);
    CHECK_CODE(empty.read_bytes(f.object), OvStorage_Status_InvalidArgument);
    // A wrapper preflight rejection names nothing.
    CHECK(empty.read_bytes(f.object).status().code_name.empty());
    CHECK(empty.read_bytes(f.object).status().message == "ovstorage_cxx17 Stack is empty (moved-from or never built)");
    CHECK_CODE(empty.list_address_roots(), OvStorage_Status_InvalidArgument);
    CHECK_CODE(empty.share(), OvStorage_Status_InvalidArgument);
    ov::StackRef view = stack.ref();
    CHECK(view.raw() == stack.raw());

    test_share_adopt(stack, f, "file: share/adopt/retain");
    auto again = stack.read_bytes(f.object);
    CHECK(again.ok() && again->view() == f.content);
}

// ---------------------------------------------------------------------------
// Programmatic Stack builder (ovstorage_stack_* / connection requests)
// ---------------------------------------------------------------------------

void test_config_values()
{
    section("builder: ConfigValue / ConnectionRequest");
    const ov::ConfigValue text("file:///x/");
    CHECK(text.valid() && text.kind() == OvStorage_ConfigValueKind_String);
    CHECK(std::string(ovstorage_config_value_as_string(text.raw())) == "file:///x/");
    const ov::ConfigValue from_string(std::string("abc"));
    CHECK(from_string.kind() == OvStorage_ConfigValueKind_String);
    const ov::ConfigValue number(-42);
    CHECK(number.valid() && number.kind() == OvStorage_ConfigValueKind_Int &&
          ovstorage_config_value_as_int(number.raw()) == -42);
    const ov::ConfigValue flag(true);
    CHECK(flag.valid() && flag.kind() == OvStorage_ConfigValueKind_Bool &&
          ovstorage_config_value_as_bool(flag.raw()));
    const ov::ConfigValue table = ov::ConfigValue::toml("a = 1\n[b]\nc = \"d\"\n");
    CHECK(table.valid() && table.kind() == OvStorage_ConfigValueKind_Toml);
    CHECK(ov::ConfigValue(static_cast<std::uint64_t>(INT64_MAX)).valid());
    CHECK(!ov::ConfigValue(static_cast<std::uint64_t>(INT64_MAX) + 1).valid());
    CHECK(!ov::ConfigValue(std::string("a\0b", 3)).valid());
    CHECK(!ov::ConfigValue(std::string("\xff\xfe")).valid());
    CHECK(!ov::ConfigValue::toml(std::string("a = \"\xff\"")).valid());
    CHECK(!ov::ConfigValue(static_cast<const char*>(nullptr)).valid());
    // The const char* constructor runs the same UTF-8 preflight as the
    // std::string one (a C string cannot carry an embedded NUL).
    CHECK(!ov::ConfigValue("\xff\xfe").valid());
    CHECK(!ov::ConfigValue("a\xc0\x80" "b").valid());  // overlong NUL; split so the b is not a hex digit
    CHECK(ov::ConfigValue("caf\xc3\xa9").valid());   // well-formed two-byte sequence
    CHECK(!ov::ConfigValue().valid());
    CHECK(!ov::ConfigValue().kind().has_value());                   // not String, as the C query would say
    CHECK(!ov::ConfigValue(std::string("\xff")).kind().has_value()); // a refused value is empty too
    // An empty Bytes is a safe empty range: begin() == end() with no pointer
    // arithmetic, and the conversions yield empty values.
    const ov::Bytes no_bytes;
    CHECK(no_bytes.empty() && no_bytes.size() == 0 && no_bytes.data() == nullptr);
    CHECK(no_bytes.begin() == no_bytes.end() && no_bytes.to_vector().empty() && no_bytes.view().empty());
    // An empty InfoView answers every accessor with an empty value; in
    // particular kind() is nullopt, not File, and neither predicate holds.
    const ov::InfoView empty_view;
    CHECK(!empty_view.valid() && !empty_view.kind().has_value());
    CHECK(!empty_view.is_file() && !empty_view.is_directory());
    CHECK(empty_view.address().empty() && !empty_view.size().has_value() && !empty_view.etag().has_value());
    ov::ConfigValue moved_from("x");
    OvStorage_ConfigValue* raw = moved_from.release();
    CHECK(!moved_from.valid() && raw != nullptr);
    ovstorage_config_value_destroy(raw);

    ov::ConnectionRequest request("s3");
    request.config("bucket", "b")
        .config("port", 9000)
        .config("force_path_style", true)
        .config("extra", ov::ConfigValue::toml("x = 1\n"))
        .credential("aws_secret_access_key", std::string("se\0cret", 7))
        .display_name("bucket b")
        .persist(false);
    CHECK_OK(request.status());
    CHECK(request.valid());

    // The first failure sticks, names the step, and later steps are no-ops.
    ov::ConnectionRequest broken("s3");
    broken.config("bucket", ov::ConfigValue()).config("region", "us-east-1");
    CHECK_CODE(broken.status(), OvStorage_Status_InvalidArgument);
    CHECK(broken.status().message.find("bucket") != std::string::npos);
    CHECK_CODE(ov::ConnectionRequest("s3").config(std::string("k\0", 2), "v").status(),
               OvStorage_Status_InvalidArgument);
    CHECK(ov::ConnectionRequest("s3").config(std::string("k\0", 2), "v").status().message ==
          "config: key contains an embedded NUL, which cannot cross the C ABI's char* boundary");
    CHECK_CODE(ov::ConnectionRequest("s3").credential(std::string("k\0", 2), "v").status(),
               OvStorage_Status_InvalidArgument);
    CHECK_CODE(ov::ConnectionRequest("s3").display_name(std::string("\xff")).status(),
               OvStorage_Status_InvalidArgument);
    // A string literal value reaches config() through ConfigValue(const char*).
    CHECK_CODE(ov::ConnectionRequest("s3").config("region", "\xff").status(), OvStorage_Status_InvalidArgument);
    CHECK(ov::ConnectionRequest("s3").config("region", "\xff").status().message ==
          "config 'region': the value could not be created (NUL byte, invalid UTF-8, or an integer outside int64)");
    CHECK_CODE(ov::ConnectionRequest(std::string("s\0", 2)).status(), OvStorage_Status_InvalidArgument);
    CHECK(!ov::ConnectionRequest().valid());
    CHECK_CODE(ov::ConnectionRequest().config("k", "v").status(), OvStorage_Status_InvalidArgument);
}

void test_stack_builder()
{
    test_config_values();

    section("builder: programmatic file Stack");
    TempDir dir;
    const std::string root = file_url(dir.path);
    Fixture f;
    f.content = make_content(2048 + 5, 11);
    f.object = root + "built.bin";
    f.missing = root + "missing.bin";
    f.unrouted = unrouted_file_url(dir.path);
    CHECK(write_file(dir.path / "built.bin", f.content));
    auto registry = ov::Registry::create();
    CHECK_OK(registry);
    if (!registry.ok()) {
        return;
    }

    ov::StackBuilder builder;
    CHECK(builder.ok() && builder.valid());
    builder.add_layer(*registry, "files", "file")
        .add_connection("files", ov::ConnectionRequest("file").config("root", root).display_name("files"))
        .set_root("files");
    CHECK_OK(builder.status());
    auto built = builder.build();
    CHECK_OK(built);
    if (built.ok()) {
        // The builder is consumed by a successful build.
        CHECK(!builder.valid());
        CHECK_CODE(builder.build(), OvStorage_Status_InvalidArgument);
        auto read = built->read_bytes(f.object);
        CHECK(read.ok() && read->view() == f.content);
        CHECK(built->stat(f.missing).status().is_not_found());
        CHECK_CODE(built->stat(f.unrouted), OvStorage_Status_NoRoute);
    }
    // The Registry may go first; a named request is consumed by std::move.
    ov::ConnectionRequest named("file");
    named.config("root", root);
    ov::StackBuilder second;
    second.add_layer(*registry, "files", "file").add_connection("files", std::move(named)).set_root("files");
    CHECK(!named.valid());
    registry = ov::Status::error(OvStorage_Status_Cancelled, "dropped");
    // A standalone process already sized the shared runtime with its first
    // Stack, so the C side reports that this request has no effect.
    auto second_built = second.build(/*runtime_threads=*/2);
    CHECK_OK(second_built);
    CHECK(second_built.ok() && second_built->read_bytes(f.object).ok());

    section("builder: failures are sticky and named");
    auto fresh = ov::Registry::create();
    CHECK_OK(fresh);
    if (!fresh.ok()) {
        return;
    }
    ov::StackBuilder unknown_kind;
    unknown_kind.add_layer(*fresh, "files", "no_such_kind").set_root("files");
    CHECK(!unknown_kind.ok());
    CHECK(unknown_kind.status().message.find("no_such_kind") != std::string::npos);
    const std::string first_failure = unknown_kind.status().message;
    unknown_kind.set_root("elsewhere");
    CHECK(unknown_kind.status().message == first_failure);
    CHECK(unknown_kind.build().status().message == first_failure);

    ov::StackBuilder not_a_wrapper;
    not_a_wrapper.add_layer(*fresh, "files", "file").set_inner("files", "files");
    CHECK(!not_a_wrapper.ok());
    ov::StackBuilder not_a_router;
    not_a_router.add_layer(*fresh, "files", "file").set_children("files", {"files"});
    CHECK(!not_a_router.ok());
    ov::StackBuilder nul_id;
    nul_id.add_layer(*fresh, std::string("fi\0les", 6), "file");
    CHECK_CODE(nul_id.status(), OvStorage_Status_InvalidArgument);
    // A defective input stays out of the message: the step name alone
    // prefixes the chokepoint's sentence.
    CHECK(nul_id.status().message ==
          "add_layer: instance_id contains an embedded NUL, which cannot cross the C ABI's char* boundary");
    ov::StackBuilder nul_child;
    nul_child.add_layer(*fresh, "files", "file").set_children("files", {std::string("a\0b", 3)});
    CHECK_CODE(nul_child.status(), OvStorage_Status_InvalidArgument);
    CHECK(nul_child.status().message.find("set_children: child_id") == 0);

    // A failed request fails the add_connection that hands it over.
    ov::StackBuilder bad_request;
    bad_request.add_layer(*fresh, "files", "file")
        .add_connection("files", ov::ConnectionRequest("file").config("root", ov::ConfigValue()));
    CHECK_CODE(bad_request.status(), OvStorage_Status_InvalidArgument);
    CHECK(bad_request.status().message.find("root") != std::string::npos);
    ov::StackBuilder empty_request;
    empty_request.add_layer(*fresh, "files", "file").add_connection("files", ov::ConnectionRequest());
    CHECK_CODE(empty_request.status(), OvStorage_Status_InvalidArgument);
    // The early returns of layer_config and add_connection screen their
    // names before building a message, so defective bytes never reach it.
    ov::StackBuilder bad_target;
    bad_target.add_layer(*fresh, "files", "file").add_connection(std::string("files\xff"), ov::ConnectionRequest());
    CHECK_CODE(bad_target.status(), OvStorage_Status_InvalidArgument);
    CHECK(bad_target.status().message == "add_connection: target is not valid UTF-8, which the C ABI requires");
    ov::StackBuilder bad_config_name;
    bad_config_name.add_layer(*fresh, "files", "file")
        .layer_config(std::string("files\0", 6), "mode", ov::ConfigValue());
    CHECK_CODE(bad_config_name.status(), OvStorage_Status_InvalidArgument);
    CHECK(bad_config_name.status().message ==
          "layer_config: instance_id contains an embedded NUL, which cannot cross the C ABI's char* boundary");
    CHECK(bad_config_name.status().message.find('\0') == std::string::npos);
    // An empty builder reports that before any preflight, so that message
    // names the step only as well.
    ov::StackBuilder moved_into = std::move(bad_target);
    bad_target.set_root(std::string("r\xff"));
    CHECK_CODE(bad_target.status(), OvStorage_Status_InvalidArgument);
    CHECK(bad_target.status().message == "set_root: the StackBuilder is empty (moved-from or already built)");
    CHECK(moved_into.valid() && !moved_into.ok());  // the recorded failure moved with the builder

    // Layer config is recorded at once and judged by the factory at build:
    // the built-in file backend takes none. A failed build leaves the
    // builder with the caller and is not recorded as a step failure.
    ov::StackBuilder layer_config;
    layer_config.add_layer(*fresh, "files", "file")
        .layer_config("files", "mode", "fast")
        .add_connection("files", ov::ConnectionRequest("file").config("root", root))
        .set_root("files");
    CHECK_OK(layer_config.status());
    auto refused = layer_config.build();
    CHECK(!refused.ok());
    CHECK(layer_config.valid() && layer_config.ok());
    CHECK_CODE(ov::StackBuilder().layer_config("missing", "k", 1).status(), OvStorage_Status_InvalidArgument);

    // No root: the build is refused.
    ov::StackBuilder rootless;
    rootless.add_layer(*fresh, "files", "file");
    CHECK(!rootless.build().ok());
    ov::StackBuilder moved_from;
    ov::StackBuilder moved_to(std::move(moved_from));
    CHECK(!moved_from.valid() && moved_to.valid());
    CHECK_CODE(moved_from.set_root("x").status(), OvStorage_Status_InvalidArgument);

    section("builder: product info / persistence id");
    // Both declarations take any position before build(); an absent value
    // clears, and a version without a name is accepted (it emits no token).
    ov::StackBuilder identified;
    identified.set_product_info("ovstorage-cxx17-test", "1.0")
        .set_persistence_id("cxx17-test")
        .add_layer(*fresh, "files", "file")
        .add_connection("files", ov::ConnectionRequest("file").config("root", root))
        .set_root("files")
        .set_product_info(std::nullopt, "2.0")
        .set_persistence_id("")
        .set_product_info()
        .set_persistence_id();
    CHECK_OK(identified.status());
    auto identified_stack = identified.build();
    CHECK_OK(identified_stack);
    if (identified_stack.ok()) {
        auto read = identified_stack->read_bytes(f.object);
        CHECK(read.ok() && read->view() == f.content);
        CHECK_OK(identified_stack->list(root));
    }
    ov::StackBuilder declared_late;
    declared_late.add_layer(*fresh, "files", "file")
        .add_connection("files", ov::ConnectionRequest("file").config("root", root))
        .set_root("files")
        .set_product_info("ovstorage-cxx17-test", "1.0")
        .set_persistence_id("cxx17-test");
    CHECK_OK(declared_late.status());
    CHECK_OK(declared_late.build());
    // A NUL or non-UTF-8 value is refused by the wrapper's preflight, named
    // after the step, and sticks.
    ov::StackBuilder nul_product;
    nul_product.set_product_info(std::string("a\0b", 3), "1.0").set_root("files");
    CHECK_CODE(nul_product.status(), OvStorage_Status_InvalidArgument);
    CHECK(nul_product.status().code_name.empty());
    CHECK(nul_product.status().message ==
          "set_product_info: product_name contains an embedded NUL, which cannot cross the C ABI's char* boundary");
    CHECK(nul_product.build().status().message == nul_product.status().message);
    ov::StackBuilder bad_version;
    bad_version.set_product_info("name", std::string("\xff"));
    CHECK_CODE(bad_version.status(), OvStorage_Status_InvalidArgument);
    CHECK(bad_version.status().message ==
          "set_product_info: product_version is not valid UTF-8, which the C ABI requires");
    ov::StackBuilder bad_id;
    bad_id.set_persistence_id(std::string("\xff\xfe")).add_layer(*fresh, "files", "file");
    CHECK_CODE(bad_id.status(), OvStorage_Status_InvalidArgument);
    CHECK(bad_id.status().code_name.empty());
    CHECK(bad_id.status().message == "set_persistence_id: persistence_id is not valid UTF-8, which the C ABI requires");
    CHECK_CODE(bad_id.build(), OvStorage_Status_InvalidArgument);
    // Surrounding whitespace is refused by ovstorage itself, which names the code.
    ov::StackBuilder padded_id;
    padded_id.set_persistence_id(" padded");
    CHECK_CODE(padded_id.status(), OvStorage_Status_InvalidArgument);
    CHECK(padded_id.status().code_name == "InvalidArgument");
    CHECK(padded_id.status().message.find("set_persistence_id: ") == 0);
}

// ---------------------------------------------------------------------------
// Plugin directory + router(file, http) Stack over a loopback origin
// ---------------------------------------------------------------------------

bool names_plugin(const std::string& path, const char* stem)
{
    return path.find(std::string("ovstorage_plugin_") + stem) != std::string::npos;
}

void test_plugin_stack(const std::string& plugin_dir)
{
    section("plugins: load_plugin_dir");
    auto registry = ov::Registry::create();
    CHECK_OK(registry);
    if (!registry.ok()) {
        return;
    }
    const ov::Status loaded = registry->load_plugin_dir(plugin_dir);
    CHECK_OK(loaded);
    std::fprintf(stderr, "  loaded %zu plugin(s), skipped %zu\n", registry->loaded().size(),
                 registry->skipped().size());
    for (const auto& skipped : registry->skipped()) {
        std::fprintf(stderr, "  skipped %s: %s\n", skipped.first.c_str(), skipped.second.to_string().c_str());
    }
    // The directory holds exactly the core, http and test-only plugins. They
    // load in sorted name order, and the default policy records the
    // test-only one instead of failing the directory.
    CHECK(registry->loaded().size() == 2);
    if (registry->loaded().size() == 2) {
        CHECK(names_plugin(registry->loaded()[0], "core"));
        CHECK(names_plugin(registry->loaded()[1], "http"));
    }
    CHECK(registry->skipped().size() == 1);
    if (registry->skipped().size() == 1) {
        CHECK(names_plugin(registry->skipped()[0].first, "test_abi"));
        CHECK(registry->skipped()[0].second.code == OvStorage_Status_PluginRejected);
    }
    if (!loaded.ok()) {
        return;
    }
    // A strict load refuses the directory at the test-only plugin; the
    // plugins before it stay registered.
    {
        auto strict = ov::Registry::create();
        CHECK_OK(strict);
        ov::PluginDirOptions options;
        options.skip_rejected = false;
        CHECK_CODE(strict->load_plugin_dir(plugin_dir, options), OvStorage_Status_PluginRejected);
        CHECK(strict->loaded().size() == 2 && strict->skipped().empty());
    }
    // Allowing test plugins loads all three.
    {
        auto permissive = ov::Registry::create();
        CHECK_OK(permissive);
        ov::PluginDirOptions options;
        options.allow_test_plugins = true;
        CHECK_OK(permissive->load_plugin_dir(plugin_dir, options));
        CHECK(permissive->loaded().size() == 3 && permissive->skipped().empty());
    }

#if OVSTORAGE_CXX17_TEST_HAS_HTTP
    TempDir data;
    TempDir files;
    LoopbackHttpServer server(data.path);
    CHECK(server.start());
    const std::string file_root = file_url(files.path);
    const std::string http_root = server.base_url();

    Fixture http;
    http.content = make_content(256 * 1024 + 5, 2);
    http.object = http_root + "blob.bin";
    http.missing = http_root + "missing.bin";
    http.unrouted = "http://127.0.0.2:9/unrouted.bin";
    CHECK(write_file(data.path / "blob.bin", http.content));
    // The fixture server itself: a target cannot leave the root, and a
    // Range the http plugin would never send is a client error rather than a
    // throw on the server thread. The 206 keeps the probe honest.
    CHECK(server.raw_status("GET /blob.bin HTTP/1.1") == 200);
    CHECK(server.raw_status("GET //etc/passwd HTTP/1.1") == 404);
    CHECK(server.raw_status("GET /../blob.bin HTTP/1.1") == 404);
    CHECK(server.raw_status("GET /sub/../blob.bin HTTP/1.1") == 404);
    CHECK(server.raw_status("GET blob.bin HTTP/1.1") == 404);
    CHECK(server.raw_status("GET /blob.bin HTTP/1.1", "Range: bytes=0-3") == 206);
    CHECK(server.raw_status("GET /blob.bin HTTP/1.1", "Range: bytes=-4") == 206);
    CHECK(server.raw_status("GET /blob.bin HTTP/1.1", "Range: bytes=abc-") == 400);
    CHECK(server.raw_status("GET /blob.bin HTTP/1.1", "Range: bytes=-") == 400);
    CHECK(server.raw_status("GET /blob.bin HTTP/1.1", "Range: bytes=5-2") == 416);
    CHECK(server.raw_status("GET /blob.bin HTTP/1.1", "Range: bytes=99999999999999999999-") == 400);
    Fixture file;
    file.content = make_content(8192, 3);
    file.object = file_root + "local.bin";
    file.missing = file_root + "missing.bin";
    file.unrouted = unrouted_file_url(files.path);
    CHECK(write_file(files.path / "local.bin", file.content));

    const std::string toml = "[ovstorage]\nroot = \"router\"\n"
                             "[ovstorage.layers.router]\nchildren = [\"file\", \"http\"]\n"
                             "[ovstorage.layers.file]\n[ovstorage.layers.http]\n"
                             "[[ovstorage.connections]]\nbackend_kind = \"file\"\nconfig = { root = \"" +
                             file_root + "\" }\n"
                             "[[ovstorage.connections]]\nbackend_kind = \"http\"\nconfig = { root_url = \"" +
                             http_root + "\" }\n";
    auto config = ov::StackConfig::from_toml_str(toml);
    CHECK_OK(config);
    if (!config.ok()) {
        return;
    }
    auto built = ov::Stack::build(*config, *registry);
    CHECK_OK(built);
    if (!built.ok()) {
        std::fprintf(stderr, "  TOML was:\n%s\n", toml.c_str());
        return;
    }
    ov::Stack stack = std::move(built).value();

    test_blocking_reads(stack, http, "router/http: blocking stat/read/range/status mapping/preconditions");
    test_blocking_reads(stack, file, "router/file: blocking stat/read/range/status mapping/preconditions");
    test_async(stack, http, "router/http: async stat/read");
    test_list(stack, seed_listing(files.path, file_root), "router/file: list / list_async / list_versions");
    CHECK(write_file(files.path / "readonly.bin", file.content));
    test_check_access(stack, file, files.path / "readonly.bin", file_root + "readonly.bin",
                      "router/file: check_access / effective_permissions");

    section("router/http: etag, read_local_file, routing");
    // The http plugin reports the origin's strong entity-tag without its quotes.
    const std::string quoted = LoopbackHttpServer::etag_for(http.content);
    const std::string expected_etag = quoted.substr(1, quoted.size() - 2);
    auto info = stack.stat(http.object);
    CHECK(info.ok() && info->etag() == expected_etag && info->etag_is_strong());
    // The http backend reports no effective permissions: "not reported",
    // not "nothing permitted".
    CHECK(info.ok() && !info->effective_permissions().has_value());
    auto http_route = stack.root_info_for(http.object);
    CHECK(http_route.ok() && !http_route->capabilities().populates_effective_permissions_on_stat);
    auto whole = stack.read_bytes(http.object);
    CHECK(whole.ok() && whole->info().valid());
    if (whole.ok() && whole->info().valid()) {
        CHECK(whole->info().etag() == expected_etag);
        CHECK(whole->info().size() == http.content.size());
    }
    auto local = stack.read_local_file(http.object);
    if (local.ok()) {
        CHECK(read_file(local->path()) == http.content);
    } else {
        // A bare http backend has no materialization of its own.
        CHECK_CODE(local, OvStorage_Status_Unsupported);
    }
    auto route = stack.root_info_for(http.object);
    CHECK_OK(route);
    if (route.ok()) {
        std::fprintf(stderr, "  http route: root=%s kind=%s range_strategy=%d\n", route->root().c_str(),
                     route->layer_kind().c_str(), static_cast<int>(route->range_read_strategy()));
        CHECK(route->services_size() == 0 && route->services() == nullptr);
        CHECK(route->services_refreshed_at_unix_nanos() == 0);
    }
    auto roots = stack.list_address_roots();
    CHECK(roots.ok() && roots->size() >= 2);

    // The origin changes under a known etag: a read pinned to the old one
    // completes with PreconditionFailed (the plugin maps both its own etag
    // comparison and an origin 412 to it).
    const std::string before = info.ok() && info->etag() ? *info->etag() : std::string();
    const std::string replaced = make_content(http.content.size(), 9);
    CHECK(write_file(data.path / "blob.bin", replaced));
    auto changed = stack.stat(http.object);
    CHECK(changed.ok() && changed->etag() && *changed->etag() != before);
    ov::ReadOptions pinned;
    pinned.if_match_etag = before;
    auto pinned_read = stack.read_bytes(http.object, pinned);
    CHECK_CODE(pinned_read, OvStorage_Status_PreconditionFailed);
    CHECK(pinned_read.status().is(OvStorage_Status_PreconditionFailed) &&
          !pinned_read.status().is_object_modified());
    if (changed.ok() && changed->etag()) {
        pinned.if_match_etag = *changed->etag();
        auto current = stack.read_bytes(http.object, pinned);
        CHECK(current.ok() && current->view() == replaced);
    }
    CHECK(write_file(data.path / "blob.bin", http.content));

    // The same graph, plus a wrapper, from the programmatic builder.
    section("builder: redirect_follower(router(file, http)) from the plugin directory");
    ov::StackBuilder routed;
    routed.add_layer(*registry, "file", "file")
        .add_connection("file", ov::ConnectionRequest("file").config("root", file_root))
        .add_layer(*registry, "web", "http")
        .add_connection("web", ov::ConnectionRequest("http").config("root_url", http_root))
        .add_layer(*registry, "routes", "router")
        .set_children("routes", {"file", "web"})
        .add_layer(*registry, "redirects", "redirect_follower")
        .set_inner("redirects", "routes")
        .set_root("redirects");
    CHECK_OK(routed.status());
    auto routed_stack = routed.build();
    CHECK_OK(routed_stack);
    if (routed_stack.ok()) {
        test_blocking_reads(*routed_stack, http, "builder: routed http reads");
        auto local_bytes = routed_stack->read_bytes(file.object);
        CHECK(local_bytes.ok() && local_bytes->view() == file.content);
        auto local_listing = routed_stack->list(file_root);
        CHECK_OK(local_listing);
        CHECK(local_listing.ok() && contains(addresses_of(*local_listing), file.object));
    }

    test_share_adopt(stack, http, "router: share/adopt/retain");
    std::fprintf(stderr, "  loopback origin served %d request(s)\n", server.requests());
    server.stop();
#endif
}

} // namespace

extern "C" int ovstorage_c_source_cxx17_wrapper(const char* plugin_dir, int isolated_env);

extern "C" int ovstorage_c_source_cxx17_wrapper(const char* plugin_dir, int isolated_env)
{
    g_failures = 0;
    g_checks = 0;
    test_values();
    test_shared_stack_disposal();
    test_registry_and_config_errors();
    if (isolated_env != 0) {
        test_default_config_isolated();
    }
    test_file_stack();
    test_watch_connections_stub();
    test_watch_connections_stack_drop();
    test_watch_connections_merged_targets();
    test_watch_connections_ordering();
    test_watch_connections_backpressure();
    test_stack_builder();
    if (plugin_dir != nullptr && plugin_dir[0] != '\0') {
        test_plugin_stack(plugin_dir);
    } else {
        std::fprintf(stderr, "-- plugins: skipped (no plugin directory)\n");
    }
    std::fprintf(stderr, "ovstorage_cxx17: %d check(s), %d failure(s)\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}

#if defined(OVSTORAGE_CXX17_STANDALONE)
int main(int argc, char** argv)
{
    const char* plugin_dir = nullptr;
    int isolated = 0;
    for (int i = 1; i < argc; ++i) {
        if (std::strcmp(argv[i], "--plugins") == 0 && i + 1 < argc) {
            plugin_dir = argv[++i];
        } else if (std::strcmp(argv[i], "--isolated-env") == 0) {
            isolated = 1;
        } else {
            std::fprintf(stderr, "usage: %s [--plugins DIR] [--isolated-env]\n", argv[0]);
            return 2;
        }
    }
    return ovstorage_c_source_cxx17_wrapper(plugin_dir, isolated);
}
#endif
