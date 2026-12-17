// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Measures warm local-file latency and cold whole-object fill latency from a
// loopback HTTP origin. Stdout carries "# key=value" parameters followed by
// headerless TSV: composition, operation, threads, calls, mean_us, p50_us,
// p99_us, max_us, and wall_us_per_call. The C runtime pool starts with the first
// stack, so "# effective_runtime_threads" follows the rows.

#include "ovstorage_cxx17.hpp"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <csignal>
#include <cerrno>
#include <charconv>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iomanip>
#include <iostream>
#include <limits>
#include <memory>
#include <mutex>
#include <numeric>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <thread>
#include <utility>
#include <vector>

// The standalone driver links the C runtime archive, including its pool diagnostics.
extern "C" std::uint32_t ovc_runtime_worker_count(void);

namespace {
namespace fs = std::filesystem;
namespace ov = ovstorage_cxx17;
using Clock = std::chrono::steady_clock;
using Microseconds = std::chrono::duration<double, std::micro>;

constexpr auto usage = "Usage: stack_latency --plugins DIR [--files N] [--threads LIST] "
                       "[--runtime-threads N] [--quick] [--cold-fill-bytes N] [--cold-fill-samples N] "
                       "[--concurrent-stat-threads N] [--help]\n";

struct Options {
    fs::path plugins;
    size_t files = 3000;
    std::vector<unsigned> threads{1, 8};
    unsigned runtime_threads = 0;
    std::uint64_t cold_fill_bytes = 1ULL << 30;
    std::uint64_t cold_fill_samples = 3;
    unsigned concurrent_stat_threads = 4;
    bool cold_fill_bytes_set = false;
    bool cold_fill_samples_set = false;
    bool help = false;
};

template <typename T>
T number(std::string_view text, T minimum) {
    T value{};
    const char* end = text.data() + text.size();
    auto result = std::from_chars(text.data(), end, value);
    if (result.ec != std::errc{} || result.ptr != end || value < minimum) {
        throw std::invalid_argument("invalid number: " + std::string(text));
    }
    return value;
}

Options parse_options(int argc, char** argv) {
    Options options;
    bool quick = false;
    for (int i = 1; i < argc; ++i) {
        std::string_view arg(argv[i]);
        if (arg == "--help") {
            options.help = true;
        } else if (arg == "--quick") {
            quick = true;
        } else if (arg == "--plugins" || arg == "--files" || arg == "--threads" ||
                   arg == "--runtime-threads" || arg == "--cold-fill-bytes" ||
                   arg == "--cold-fill-samples" || arg == "--concurrent-stat-threads") {
            if (++i == argc || std::string_view(argv[i]).substr(0, 2) == "--") {
                throw std::invalid_argument("missing value for " + std::string(arg));
            }
            std::string_view value(argv[i]);
            if (arg == "--plugins") {
                options.plugins = value;
            } else if (arg == "--files") {
                options.files = number<size_t>(value, 1);
            } else if (arg == "--runtime-threads") {
                options.runtime_threads = number<unsigned>(value, 0);
            } else if (arg == "--cold-fill-bytes") {
                options.cold_fill_bytes = number<std::uint64_t>(value, 1);
                options.cold_fill_bytes_set = true;
            } else if (arg == "--cold-fill-samples") {
                options.cold_fill_samples = number<std::uint64_t>(value, 1);
                options.cold_fill_samples_set = true;
            } else if (arg == "--concurrent-stat-threads") {
                options.concurrent_stat_threads = number<unsigned>(value, 1);
            } else {
                options.threads.clear();
                for (;;) {
                    auto comma = value.find(',');
                    options.threads.push_back(number<unsigned>(value.substr(0, comma), 1));
                    if (comma == value.npos) break;
                    value.remove_prefix(comma + 1);
                }
            }
        } else {
            throw std::invalid_argument("unknown argument: " + std::string(arg));
        }
    }
    if (options.plugins.empty() && !options.help) throw std::invalid_argument("--plugins is required");
    if (quick) {
        options.files = 64;
        // Cross HTTP's default 8 MiB split threshold even in the CI profile.
        if (!options.cold_fill_bytes_set) options.cold_fill_bytes = 16 * 1024 * 1024;
        if (!options.cold_fill_samples_set) options.cold_fill_samples = 1;
    }
    return options;
}

struct TempRoot {
    fs::path path = fs::absolute(fs::temp_directory_path()) /
                    ("ovstorage-perf-stack-latency-" + std::to_string(::getpid()) + "-" +
                     std::to_string(Clock::now().time_since_epoch().count()));

    TempRoot() {
        if (::mkdir(path.c_str(), 0700) != 0) {
            throw std::system_error(errno, std::generic_category(), "mkdir " + path.string());
        }
    }
    ~TempRoot() {
        std::error_code error;
        fs::remove_all(path, error);
        if (error) std::cerr << "removing " << path << ": " << error.message() << '\n';
    }
    TempRoot(const TempRoot&) = delete;
    TempRoot& operator=(const TempRoot&) = delete;
};

struct FilePaths {
    fs::path existing, missing;
};

struct Tree {
    std::vector<FilePaths> files;
    size_t min_bytes = std::numeric_limits<size_t>::max();
    size_t max_bytes = 0;
};

std::string padded(size_t value, int width) {
    std::ostringstream stream;
    stream << std::setw(width) << std::setfill('0') << value;
    return stream.str();
}

std::string http_url(const sockaddr_in& address) {
    std::ostringstream stream;
    stream << "http://127.0.0.1:" << ntohs(address.sin_port) << '/';
    return stream.str();
}

// A streaming loopback origin: its HEAD response advertises a quoted strong
// ETag and Content-Length, and every GET body is generated in bounded chunks.
class HttpOrigin {
public:
    explicit HttpOrigin(std::uint64_t object_bytes) : object_bytes_(object_bytes) {
        listener_ = ::socket(AF_INET, SOCK_STREAM, 0);
        if (listener_ < 0) throw std::system_error(errno, std::generic_category(), "socket");
        int yes = 1;
        ::setsockopt(listener_, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
        ::signal(SIGPIPE, SIG_IGN);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        // INADDR_LOOPBACK is a BSD extension hidden by strict POSIX headers.
        address.sin_addr.s_addr = htonl(0x7f000001U); // 127.0.0.1
        address.sin_port = 0;
        if (::bind(listener_, reinterpret_cast<sockaddr*>(&address), sizeof(address)) != 0) {
            const int error = errno;
            ::close(listener_);
            listener_ = -1;
            throw std::system_error(error, std::generic_category(), "bind loopback HTTP origin");
        }
        if (::listen(listener_, 256) != 0) {
            const int error = errno;
            ::close(listener_);
            listener_ = -1;
            throw std::system_error(error, std::generic_category(), "listen loopback HTTP origin");
        }
        socklen_t length = sizeof(address);
        if (::getsockname(listener_, reinterpret_cast<sockaddr*>(&address), &length) != 0) {
            const int error = errno;
            ::close(listener_);
            listener_ = -1;
            throw std::system_error(error, std::generic_category(), "getsockname HTTP origin");
        }
        root_url_ = http_url(address);
        try {
            worker_ = std::thread([this] { serve(); });
        } catch (...) {
            ::close(listener_);
            throw;
        }
    }

    ~HttpOrigin() {
        stopping_.store(true, std::memory_order_release);
        if (listener_ >= 0) ::shutdown(listener_, SHUT_RDWR);
        worker_.join();
        join_clients();
        ::close(listener_);
    }

    HttpOrigin(const HttpOrigin&) = delete;
    HttpOrigin& operator=(const HttpOrigin&) = delete;

    const std::string& root_url() const noexcept { return root_url_; }
    const std::string& etag() const noexcept { return etag_; }

    void assert_requests(std::uint64_t expected_gets) {
        std::lock_guard<std::mutex> lock(counters_mutex_);
        if (get_requests_ != expected_gets || completed_gets_ != expected_gets ||
            stat_barrier_timeouts_ != 0) {
            throw std::runtime_error("expected one complete GET per cold fill; got " +
                std::to_string(get_requests_) + " GETs, " + std::to_string(completed_gets_) +
                " completed, " + std::to_string(stat_barrier_timeouts_) + " barrier timeouts");
        }
    }

    std::uint64_t get_requests() const {
        std::lock_guard<std::mutex> lock(counters_mutex_);
        return get_requests_;
    }

    bool wait_for_get(std::uint64_t target) {
        std::unique_lock<std::mutex> lock(counters_mutex_);
        return get_arrived_.wait_for(lock, std::chrono::seconds(30), [&] {
            return get_requests_ >= target;
        });
    }

    void note_stat_started() {
        std::lock_guard<std::mutex> lock(counters_mutex_);
        ++stats_started_;
        get_arrived_.notify_all();
    }

    void arm_stat_barrier(std::uint64_t stat_calls) {
        std::lock_guard<std::mutex> lock(counters_mutex_);
        barrier_stats_target_ = stats_started_ + stat_calls;
    }

    void join_clients() {
        std::lock_guard<std::mutex> lock(workers_mutex_);
        for (auto& worker : workers_) {
            if (worker.thread.joinable()) worker.thread.join();
        }
        workers_.clear();
    }

private:
    void serve() noexcept {
        while (!stopping_.load(std::memory_order_acquire)) {
            pollfd ready{listener_, POLLIN, 0};
            const int polled = ::poll(&ready, 1, 100);
            if (polled == 0) continue;
            if (polled < 0) {
                if (errno == EINTR) continue;
                break;
            }
            const int client = ::accept(listener_, nullptr, nullptr);
            if (client < 0) {
                if (stopping_.load(std::memory_order_acquire) || errno == EINTR || errno == EINVAL || errno == EBADF) break;
                continue;
            }
            // One thread per connection keeps HEADs served while a GET body
            // is held, but a long fill with polling stat callers opens
            // hundreds of short connections: reap the finished ones here
            // rather than only at the end of the sample.
            std::lock_guard<std::mutex> lock(workers_mutex_);
            reap_finished_clients();
            try {
                workers_.reserve(workers_.size() + 1);
                auto done = std::make_shared<std::atomic<bool>>(false);
                std::thread thread([this, client, done] {
                    serve_client(client);
                    done->store(true, std::memory_order_release);
                });
                // Cannot throw: capacity is reserved and both moves are noexcept.
                workers_.push_back(ClientWorker{std::move(done), std::move(thread)});
            } catch (...) {
                // Out of threads or memory: refuse this connection, not the run.
                ::close(client);
            }
        }
    }

    // Caller holds workers_mutex_.
    void reap_finished_clients() noexcept {
        for (auto worker = workers_.begin(); worker != workers_.end();) {
            if (worker->done->load(std::memory_order_acquire)) {
                worker->thread.join();
                worker = workers_.erase(worker);
            } else {
                ++worker;
            }
        }
    }

    void serve_client(int client) noexcept {
        timeval timeout{30, 0};
        ::setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout));
        ::setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout));
        std::string request;
        std::array<char, 4096> input{};
        while (request.find("\r\n\r\n") == std::string::npos && request.size() < 64 * 1024) {
            const auto count = ::recv(client, input.data(), input.size(), 0);
            if (count <= 0) { ::close(client); return; }
            request.append(input.data(), static_cast<std::size_t>(count));
        }
        if (request.find("\r\n\r\n") == std::string::npos) {
            ::close(client);
            return;
        }
        const bool head = request.compare(0, 5, "HEAD ") == 0;
        const bool get = request.compare(0, 4, "GET ") == 0;
        if (!head && !get) {
            ::close(client);
            return;
        }
        if (get) {
            std::lock_guard<std::mutex> lock(counters_mutex_);
            ++get_requests_;
            get_arrived_.notify_all();
        }
        const auto response = "HTTP/1.1 200 OK\r\nContent-Length: " + std::to_string(object_bytes_) +
                              "\r\nETag: " + etag_ + "\r\nConnection: close\r\n\r\n";
        if (!send_all(client, response.data(), response.size())) {
            ::shutdown(client, SHUT_RDWR); ::close(client); return;
        }
        if (head) {
            ::shutdown(client, SHUT_RDWR);
            ::close(client);
            return;
        }
        std::array<char, 64 * 1024> body{};
        for (std::size_t i = 0; i < body.size(); ++i) body[i] = static_cast<char>((i * 37U + 11U) & 0xffU);
        // Hold the last byte for every caller's first stat submission, without waiting for HEADs.
        std::uint64_t remaining = object_bytes_;
        std::uint64_t sent_total = 0;
        const auto initial_chunk = static_cast<std::size_t>(
            std::min<std::uint64_t>(remaining == 0 ? 0 : remaining - 1, 4096));
        if (initial_chunk != 0 && send_all(client, body.data(), initial_chunk)) {
            remaining -= initial_chunk;
            sent_total += initial_chunk;
        }
        {
            std::unique_lock<std::mutex> lock(counters_mutex_);
            if (!get_arrived_.wait_for(lock, std::chrono::seconds(30), [&] {
                    return stats_started_ >= barrier_stats_target_;
                })) {
                ++stat_barrier_timeouts_;
            }
        }
        while (remaining != 0) {
            const auto chunk = static_cast<std::size_t>(std::min<std::uint64_t>(remaining, body.size()));
            if (!send_all(client, body.data(), chunk)) break;
            remaining -= chunk;
            sent_total += chunk;
        }
        if (sent_total == object_bytes_) {
            std::lock_guard<std::mutex> lock(counters_mutex_);
            ++completed_gets_;
        }
        ::shutdown(client, SHUT_RDWR);
        ::close(client);
    }

    static bool send_all(int fd, const char* data, std::size_t size) noexcept {
        while (size != 0) {
            const auto sent = ::send(fd, data, size, 0);
            if (sent < 0) { if (errno == EINTR) continue; return false; }
            if (sent == 0) return false;
            data += sent; size -= static_cast<std::size_t>(sent);
        }
        return true;
    }

    std::uint64_t object_bytes_;
    const std::string etag_ = "\"stack-latency-strong-v1\"";
    int listener_ = -1;
    std::string root_url_;
    std::atomic<bool> stopping_{false};
    std::thread worker_;
    struct ClientWorker {
        std::shared_ptr<std::atomic<bool>> done;
        std::thread thread;
    };
    std::mutex workers_mutex_;
    std::vector<ClientWorker> workers_;
    mutable std::mutex counters_mutex_;
    std::condition_variable get_arrived_;
    std::uint64_t barrier_stats_target_ = 0;
    std::uint64_t stats_started_ = 0;
    std::uint64_t stat_barrier_timeouts_ = 0;
    std::uint64_t get_requests_ = 0;
    std::uint64_t completed_gets_ = 0;
};

Tree generate_tree(const fs::path& root, size_t count) {
    fs::create_directory(root / "cache");
    const auto auth = root / "auth";
    fs::create_directory(auth);
    if (::setenv("OVSTORAGE_AUTH_DIR", auth.c_str(), 0) != 0) {
        throw std::system_error(errno, std::generic_category(), "setting OVSTORAGE_AUTH_DIR");
    }

    const auto base = root / "tree";
    fs::create_directory(base);
    std::vector<fs::path> dirs;
    for (unsigned d = 0; d < 16; ++d) {
        dirs.push_back(base / ("d" + padded(d, 2)));
        fs::create_directory(dirs.back());
    }

    Tree tree;
    tree.files.reserve(count);
    std::uint32_t state = 1;
    for (size_t i = 0; i < count; ++i) {
        const auto& dir = dirs[i % dirs.size()];
        const auto suffix = padded(i, 4) + ".bin";
        tree.files.push_back({dir / ("f" + suffix), dir / ("missing" + suffix)});
        std::string bytes(2048 + (i * 613) % 8193, '\0');
        for (char& byte : bytes) {
            state ^= state << 13;
            state ^= state >> 17;
            state ^= state << 5;
            byte = static_cast<char>(state);
        }
        std::ofstream file(tree.files.back().existing, std::ios::binary);
        file.write(bytes.data(), bytes.size());
        file.close();
        if (!file) throw std::runtime_error("writing " + tree.files.back().existing.string());
        tree.min_bytes = std::min(tree.min_bytes, bytes.size());
        tree.max_bytes = std::max(tree.max_bytes, bytes.size());
    }
    return tree;
}

struct Cell {
    std::string composition, operation;
    unsigned threads;
    size_t calls;
    double mean_us, p50_us, p99_us, max_us, wall_us_per_call;
};

// Round p * (n - 1) to the nearest index, rounding halves up.
constexpr size_t percentile_index(double p, size_t n) {
    return static_cast<size_t>(p * (n - 1) + 0.5);
}
static_assert(percentile_index(0.99, 1) == 0);
static_assert(percentile_index(0.50, 2) == 1);
static_assert(percentile_index(0.99, 64) == 62);

Cell run_cell(const std::string& composition, const std::string& operation, unsigned threads,
              size_t files, const std::function<bool(size_t)>& op) {
    const auto label = composition + "/" + operation + " (" + std::to_string(threads) + " threads)";
    std::cerr << "Running " << label << '\n';
    std::atomic<size_t> failures{0};
    for (size_t i = 0; i < files; ++i) {
        if (!op(i)) ++failures;
    }

    std::vector<std::vector<double>> samples(threads);
    std::vector<std::thread> workers;
    workers.reserve(threads);
    for (unsigned t = 0; t < threads; ++t) {
        samples[t].reserve(files / threads + (t < files % threads));
    }
    std::mutex gate_mutex;
    std::condition_variable gate;
    unsigned ready = 0;
    bool cancelled = false;
    const auto active_workers = std::min<size_t>(threads, files);
    std::vector<Clock::time_point> first_calls(active_workers), last_calls(active_workers);
    try {
        for (unsigned t = 0; t < threads; ++t) {
            workers.emplace_back([&, t] {
                try {
                    {
                        std::unique_lock<std::mutex> lock(gate_mutex);
                        if (++ready == threads) gate.notify_all();
                        else gate.wait(lock, [&] { return ready == threads || cancelled; });
                        if (cancelled) return;
                    }
                    if (t >= files) return;
                    Clock::time_point after;
                    for (size_t i = t; i < files; i += threads) {
                        const auto before = Clock::now();
                        const bool ok = op(i);
                        after = Clock::now();
                        if (i == t) first_calls[t] = before;
                        samples[t].push_back(Microseconds(after - before).count());
                        if (!ok) ++failures;
                    }
                    last_calls[t] = after;
                } catch (...) {
                    ++failures;
                }
            });
        }
    } catch (...) {
        {
            std::lock_guard<std::mutex> lock(gate_mutex);
            cancelled = true;
        }
        gate.notify_all();
        for (auto& worker : workers) worker.join();
        throw;
    }
    for (auto& worker : workers) worker.join();
    if (failures != 0) {
        throw std::runtime_error(label + ": " + std::to_string(failures.load()) + " failures");
    }
    const auto start = *std::min_element(first_calls.begin(), first_calls.end());
    const auto finish = *std::max_element(last_calls.begin(), last_calls.end());
    const double wall_us = Microseconds(finish - start).count();

    std::vector<double> times;
    times.reserve(files);
    for (const auto& part : samples) times.insert(times.end(), part.begin(), part.end());
    std::sort(times.begin(), times.end());
    const size_t calls = times.size();
    return {composition,
            operation,
            threads,
            calls,
            std::accumulate(times.begin(), times.end(), 0.0) / calls,
            times[percentile_index(0.50, calls)],
            times[percentile_index(0.99, calls)],
            times.back(),
            wall_us / calls};
}

std::string plugin_filename(const std::string& name);

ov::Stack build_composition(const std::string& composition, const ov::Registry& registry,
                            const std::string& root_url, const fs::path& cache,
                            unsigned runtime_threads, bool cold_fill);

void print_cell(const Cell& cell) {
    std::cout << cell.composition << '\t' << cell.operation << '\t' << cell.threads << '\t'
              << cell.calls << std::fixed << std::setprecision(3) << '\t' << cell.mean_us << '\t'
              << cell.p50_us << '\t' << cell.p99_us << '\t' << cell.max_us << '\t'
              << cell.wall_us_per_call << std::endl;
}

constexpr bool file_url_literal(unsigned char c);

struct ColdFillSample {
    double fill_us;
    std::vector<double> stat_us;
    double stat_wall_us;
};

struct TimedStat {
    Clock::time_point before, after;
    ov::Result<ov::Info> result;
};

template <class Stack, class Submitted>
TimedStat time_stat(const Stack& stack, const std::string& address, Submitted&& submitted) {
    struct Completion {
        std::mutex mutex;
        std::condition_variable ready;
        std::optional<ov::Result<ov::Info>> result;
        Clock::time_point after;
    };
    // The callback owns its state even if submission or the barrier throws.
    auto completion = std::make_shared<Completion>();
    auto callback = [completion](ov::Result<ov::Info> result) noexcept {
        const auto after = Clock::now();
        std::lock_guard<std::mutex> lock(completion->mutex);
        completion->after = after;
        completion->result.emplace(std::move(result));
        completion->ready.notify_one();
    };
    const auto before = Clock::now();
    stack.stat_async(address, {}, std::move(callback));
    submitted();
    std::unique_lock<std::mutex> lock(completion->mutex);
    completion->ready.wait(lock, [&] { return completion->result.has_value(); });
    return {before, completion->after, std::move(*completion->result)};
}

ColdFillSample run_cold_fill_sample(const std::string& composition, const ov::Registry& registry,
                                    HttpOrigin& origin, const fs::path& sample_dir,
                                    std::uint64_t object_bytes, unsigned stat_threads,
                                    unsigned runtime_threads, std::uint64_t sample) {
    const auto object_url = origin.root_url() + "cold-fill/" + composition + "/" + std::to_string(sample);
    fs::create_directories(sample_dir);
    // Both the object key and cache root are unique per read_local_file call.
    const auto stack = build_composition(composition, registry, origin.root_url(),
                                         sample_dir / "cache", runtime_threads, true);
    const auto first_get = origin.get_requests() + 1;
    origin.arm_stat_barrier(stat_threads);
    std::mutex gate_mutex;
    std::condition_variable gate;
    unsigned ready = 0;
    bool cancelled = false;
    bool released = false;
    struct StatProbe {
        unsigned caller;
        Clock::time_point before;
        Clock::time_point after;
    };
    std::mutex result_mutex;
    std::vector<StatProbe> stat_probes;
    std::atomic<bool> fill_done{false};
    std::atomic<size_t> stat_failures{0};
    std::vector<std::thread> stat_workers;
    stat_probes.reserve(stat_threads);
    stat_workers.reserve(stat_threads);
    try {
        for (unsigned i = 0; i < stat_threads; ++i) {
            stat_workers.emplace_back([&, caller = i] {
                {
                    std::unique_lock<std::mutex> lock(gate_mutex);
                    ++ready;
                    gate.notify_all();
                    gate.wait(lock, [&] { return released || cancelled; });
                    if (cancelled) return;
                }
                try {
                    if (!origin.wait_for_get(first_get)) {
                        ++stat_failures;
                        return;
                    }
                    bool first = true;
                    do {
                        auto probe = time_stat(stack, object_url, [&] {
                            if (first) origin.note_stat_started();
                            first = false;
                        });
                        const auto& result = probe.result;
                        const auto expected_etag = origin.etag().substr(1, origin.etag().size() - 2);
                        if (!result.ok() || result->size() != object_bytes || !result->etag_is_strong() ||
                            result->etag() != std::optional<std::string>(expected_etag)) {
                            ++stat_failures;
                            return;
                        }
                        {
                            std::lock_guard<std::mutex> lock(result_mutex);
                            stat_probes.push_back({caller, probe.before, probe.after});
                        }
                        // Keep probing throughout staging and the CAS spool,
                        // without saturating the origin with metadata requests.
                        if (fill_done.load()) break;
                        std::this_thread::sleep_for(std::chrono::milliseconds(10));
                    } while (!fill_done.load());
                } catch (...) {
                    ++stat_failures;
                }
            });
        }
    } catch (...) {
        {
            std::lock_guard<std::mutex> lock(gate_mutex);
            cancelled = true;
        }
        gate.notify_all();
        for (auto& worker : stat_workers) worker.join();
        throw;
    }
    {
        std::unique_lock<std::mutex> lock(gate_mutex);
        gate.wait(lock, [&] { return ready == stat_threads; });
        released = true;
    }
    gate.notify_all();

    const auto fill_before = Clock::now();
    auto read = [&] {
        try {
            return stack.read_local_file(object_url);
        } catch (...) {
            fill_done.store(true);
            for (auto& worker : stat_workers) worker.join();
            throw;
        }
    }();
    const auto fill_after = Clock::now();
    fill_done.store(true);
    for (auto& worker : stat_workers) worker.join();
    if (!read.ok()) {
        throw std::runtime_error("read_local_file: " + read.status().to_string());
    }
    const double fill_us = Microseconds(fill_after - fill_before).count();
    const auto expected_etag = origin.etag().substr(1, origin.etag().size() - 2);
    if (read->info().size() != object_bytes ||
        !read->info().etag_is_strong() ||
        read->info().etag() != std::optional<std::string>(expected_etag)) {
        throw std::runtime_error("read_local_file returned unexpected size or strong ETag");
    }
    if (stat_failures.load() != 0) {
        throw std::runtime_error("concurrent stat metadata validation failed");
    }
    // Report only probes that started during the fill; a caller's last probe
    // can begin after read_local_file returns and before it sees fill_done.
    std::vector<double> stat_samples;
    std::vector<bool> caller_in_window(stat_threads, false);
    auto earliest = Clock::time_point::max();
    auto latest = Clock::time_point::min();
    for (const auto& probe : stat_probes) {
        if (probe.before >= fill_after) continue;
        stat_samples.push_back(Microseconds(probe.after - probe.before).count());
        caller_in_window[probe.caller] = true;
        earliest = std::min(earliest, probe.before);
        latest = std::max(latest, probe.after);
    }
    if (std::find(caller_in_window.begin(), caller_in_window.end(), false) !=
        caller_in_window.end()) {
        throw std::runtime_error("a concurrent stat caller made no probe during the fill");
    }
    if (fs::file_size(read->path()) != object_bytes || !read->is_pinned()) {
        throw std::runtime_error("read_local_file did not return a complete, pinned file");
    }
    // A failed spool or missing lease falls back to the follower's pinned
    // temporary file. Only no_byte_cache may report that as a successful fill.
    // The CAS layout is cache_root/ovcache-1/sha256/<shard>/<digest remainder>.
    if (composition == "kit" &&
        fs::canonical(read->path()).parent_path().parent_path() !=
            fs::weakly_canonical(sample_dir / "cache" / "ovcache-1" / "sha256")) {
        throw std::runtime_error("kit read_local_file did not return a leased CAS file");
    }
    return {fill_us, std::move(stat_samples), Microseconds(latest - earliest).count()};
}

Cell summarize_cell(const std::string& composition, const std::string& operation, unsigned threads,
                    std::vector<double> times, double wall_us) {
    std::sort(times.begin(), times.end());
    const size_t calls = times.size();
    if (calls == 0) throw std::invalid_argument("cannot summarize an empty benchmark cell");
    return {composition,
            operation,
            threads,
            calls,
            std::accumulate(times.begin(), times.end(), 0.0) / calls,
            times[percentile_index(0.50, calls)],
            times[percentile_index(0.99, calls)],
            times.back(),
            wall_us / calls};
}

void run_cold_fills(const Options& options, const fs::path& root,
                    const ov::Registry& registry, HttpOrigin& origin) {
    for (const char* composition : {"kit", "no_byte_cache"}) {
        std::vector<double> fills, stats;
        double fill_wall = 0, stat_wall = 0;
        for (std::uint64_t sample = 0; sample < options.cold_fill_samples; ++sample) {
            const auto sample_dir = root / "cold-fill" / composition / ("sample-" + std::to_string(sample));
            auto result = run_cold_fill_sample(composition, registry, origin, sample_dir,
                                                options.cold_fill_bytes,
                                                options.concurrent_stat_threads,
                                                options.runtime_threads, sample);
            origin.join_clients();
            fs::remove_all(sample_dir);
            fills.push_back(result.fill_us);
            stats.insert(stats.end(), result.stat_us.begin(), result.stat_us.end());
            fill_wall += result.fill_us;
            stat_wall += result.stat_wall_us;
        }
        print_cell(summarize_cell(composition, "cold_fill", 1, std::move(fills), fill_wall));
        print_cell(summarize_cell(composition, "concurrent_stat", options.concurrent_stat_threads,
                                  std::move(stats), stat_wall));
    }
    origin.assert_requests(2 * options.cold_fill_samples);
}

bool open_mmap(const fs::path& path) {
    int fd = ::open(path.c_str(), O_RDONLY);
    if (fd < 0) return false;
    struct stat info{};
    bool ok = false;
    if (::fstat(fd, &info) == 0 && info.st_size > 0) {
        size_t size = static_cast<size_t>(info.st_size);
        void* mapping = ::mmap(nullptr, size, PROT_READ, MAP_PRIVATE, fd, 0);
        if (mapping != MAP_FAILED) {
            volatile unsigned char sink = 0;
            for (size_t offset = 0; offset < size; offset += 4096) {
                sink = static_cast<const unsigned char*>(mapping)[offset];
            }
            (void)sink;
            ok = ::munmap(mapping, size) == 0;
        }
    }
    return ::close(fd) == 0 && ok;
}

constexpr bool file_url_literal(unsigned char c) {
    return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
           c == '-' || c == '.' || c == '_' || c == '~' || c == '/' || c == ':';
}
static_assert(!file_url_literal('%') && !file_url_literal(' ') && !file_url_literal('#') &&
              !file_url_literal(0xc3));

std::string file_url(const fs::path& dir) {
    constexpr char hex[] = "0123456789ABCDEF";
    const auto path = dir.generic_string();
    std::string url = "file://";
    if (path.empty() || path.front() != '/') url += '/';
    for (unsigned char c : path) {
        if (file_url_literal(c)) {
            url += static_cast<char>(c);
        } else {
            url += '%';
            url += hex[c >> 4];
            url += hex[c & 0x0f];
        }
    }
    if (url.back() != '/') url += '/';
    return url;
}

std::string plugin_filename(const std::string& name) {
#if defined(_WIN32)
    return "ovstorage_plugin_" + name + ".dll";
#elif defined(__APPLE__)
    return "libovstorage_plugin_" + name + ".dylib";
#else
    return "libovstorage_plugin_" + name + ".so";
#endif
}

ov::Stack build_composition(const std::string& composition, const ov::Registry& registry,
                            const std::string& root_url, const fs::path& cache,
                            unsigned runtime_threads, bool cold_fill = false) {
    ov::StackBuilder builder;
    if (cold_fill) {
        // Measure one whole-object download, not HTTP's parallel ranged reads.
        builder.add_layer(registry, "origin", "http")
            .add_connection("origin", ov::ConnectionRequest("http")
                .config("root_url", root_url).config("parallel_read_part_bytes", 0));
    } else {
        builder.add_layer(registry, "origin", "file")
            .add_connection("origin", ov::ConnectionRequest("file").config("root", root_url));
    }
    const char* outer = "origin";
    if (composition != "file") {
        builder.add_layer(registry, "router", "router").set_children("router", {outer});
        outer = "router";
    }
    if (composition == "kit" || composition == "no_byte_cache") {
        builder.add_layer(registry, "redirects", "redirect_follower").set_inner("redirects", outer);
        outer = "redirects";
        if (composition == "kit") {
            builder.add_layer(registry, "content", "byte_cache")
                .layer_config("content", "cache_root", ov::ConfigValue(cache.string()))
                .set_inner("content", outer);
            outer = "content";
        }
        builder.add_layer(registry, "alias", "alias").set_inner("alias", outer);
        outer = "alias";
    }
    builder.set_root(outer);
    if (!builder.status().ok()) throw std::runtime_error(composition + ": " + builder.status().to_string());
    auto stack = builder.build(runtime_threads);
    if (!stack.ok()) throw std::runtime_error(composition + ": " + stack.status().to_string());
    return std::move(*stack);
}

void run_local_compositions(const Options& options, const fs::path& root, const Tree& tree,
                            const ov::Registry& registry) {
    const auto base = root / "tree";
    const auto tree_url = file_url(base);
    struct Addresses { std::string existing, missing; };
    std::vector<Addresses> addresses;
    addresses.reserve(tree.files.size());
    for (const auto& file : tree.files) {
        addresses.push_back({tree_url + file.existing.lexically_relative(base).generic_string(),
                             tree_url + file.missing.lexically_relative(base).generic_string()});
    }
    for (const char* composition : {"kit", "no_byte_cache", "router_file", "file"}) {
        const ov::Stack stack = build_composition(composition, registry, tree_url,
                                                  root / "cache", options.runtime_threads);
        auto measure = [&](const char* operation, const std::function<bool(size_t)>& op) {
            for (unsigned threads : options.threads) {
                print_cell(run_cell(composition, operation, threads, addresses.size(), op));
            }
        };
        measure("stat_full", [&](size_t i) {
            return stack.stat(addresses[i].existing, ov::StatOptions{ov::InfoFields::all, false}).ok();
        });
        measure("stat_missing", [&](size_t i) {
            const auto result = stack.stat(addresses[i].missing);
            return !result.ok() && result.status().is(OvStorage_Status_NotFound);
        });
        measure("root_info_for", [&](size_t i) {
            return stack.root_info_for(addresses[i].existing).ok();
        });
        measure("read_local_file_mmap", [&](size_t i) {
            const auto delegate = stack.read_local_file(addresses[i].existing);
            return delegate.ok() && open_mmap(delegate->path());
        });
    }
}

void clear_proxy_environment() {
    for (const char* name : {"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy",
                             "ALL_PROXY", "all_proxy"}) {
#if defined(_WIN32)
        const int error = ::_putenv_s(name, "");
#else
        const int error = ::unsetenv(name) == 0 ? 0 : errno;
#endif
        if (error != 0) {
            throw std::system_error(error, std::generic_category(), "clearing " + std::string(name));
        }
    }
}

void run(const Options& options) {
    // Plugins must see a direct loopback route even in standalone invocations.
    clear_proxy_environment();
    TempRoot root;
    const auto tree = generate_tree(root.path, options.files);
    std::cout << "# files=" << tree.files.size() << "\n# file_bytes_min=" << tree.min_bytes
              << "\n# file_bytes_max=" << tree.max_bytes << "\n# runtime_threads="
              << options.runtime_threads << "\n# cold_fill_bytes=" << options.cold_fill_bytes
              << "\n# cold_fill_samples=" << options.cold_fill_samples
              << "\n# concurrent_stat_threads=" << options.concurrent_stat_threads << '\n';
    for (unsigned threads : options.threads) {
        print_cell(run_cell("posix", "stat", threads, tree.files.size(), [&](size_t i) {
            struct stat info{};
            return ::stat(tree.files[i].existing.c_str(), &info) == 0;
        }));
        print_cell(run_cell("posix", "open_mmap", threads, tree.files.size(), [&](size_t i) {
            return open_mmap(tree.files[i].existing);
        }));
    }
    auto registry = ov::Registry::create();
    if (!registry.ok()) throw std::runtime_error("creating registry: " + registry.status().to_string());
    unsigned loaded = 0;
    for (const char* name : {"core", "http", "cache"}) {
        const auto path = options.plugins / plugin_filename(name);
        const auto status = registry->load_plugin(path.string(), false);
        if (!status.ok()) throw std::runtime_error("loading " + path.string() + ": " + status.to_string());
        ++loaded;
    }
    std::cerr << "Loaded " << loaded << " plugins, runtime_threads=" << options.runtime_threads
              << (options.runtime_threads == 0 ? " (default)" : "") << '\n';

    run_local_compositions(options, root.path, tree, *registry);
    HttpOrigin origin(options.cold_fill_bytes);
    run_cold_fills(options, root.path, *registry, origin);
    std::cout << "# effective_runtime_threads=" << ovc_runtime_worker_count() << '\n';
}
} // namespace

int main(int argc, char** argv) {
    try {
        const auto options = parse_options(argc, argv);
        if (options.help) {
            std::cout << usage;
        } else {
            run(options);
        }
    } catch (const std::invalid_argument& error) {
        std::cerr << error.what() << '\n' << usage;
        return 2;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
    return 0;
}
