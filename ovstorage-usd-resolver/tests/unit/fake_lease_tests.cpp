// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "support/fake_lease.hpp"
#include "support/platform.hpp"

#include <array>
#include <charconv>
#include <fstream>
#include <iostream>
#include <iterator>
#include <set>
#include <thread>

using namespace ovstorage::usd_resolver;
using namespace ovstorage::usd_resolver::test_support;

namespace
{
int failures = 0;
constexpr const char* sharedIdentifier = "https://example.com/assets/shared.usdz";

void require(bool condition, const char* message)
{
    if (!condition)
    {
        ++failures;
        std::cerr << "FAIL: " << message << '\n';
    }
}

std::string read(const std::filesystem::path& path)
{
    std::ifstream input(path, std::ios::binary);
    return { std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>() };
}

std::vector<std::uint8_t> bytes(const std::string& value)
{
    return { value.begin(), value.end() };
}

bool containsPid(const std::filesystem::path& path, const std::string& pid)
{
    return detail::pathToUtf8(path.filename()).find("-" + pid + "-") != std::string::npos;
}

int child(const std::string& tag, int count)
{
    const auto pid = std::to_string(detail::processId());
    std::vector<std::unique_ptr<FakeLocalLease>> leases;
    std::vector<std::filesystem::path> paths;
    std::vector<std::string> payloads;
    std::cout << "pid=" << pid << '\n';
    for (int i = 0; i < count; ++i)
    {
        payloads.push_back("child-" + tag + "-" + std::to_string(i));
        std::error_code error;
        auto file = createFakeLeaseFile(sharedIdentifier, bytes(payloads.back()), error);
        if (!file || error)
        {
            std::cerr << "FAIL: child lease creation: " << error.message() << '\n';
            return 3;
        }
        paths.push_back(file->path());
        std::cout << "lease=" << fakeLeasePathString(*file) << '\n';
        leases.push_back(std::make_unique<FakeLocalLease>(std::move(file)));
    }
    for (std::size_t i = 0; i < paths.size(); ++i)
    {
        if (read(paths[i]) != payloads[i])
        {
            std::cerr << "FAIL: child payload changed\n";
            return 4;
        }
        if (!containsPid(paths[i], pid))
        {
            std::cerr << "FAIL: child filename lacks its pid\n";
            return 5;
        }
        if (paths[i].extension() != ".usdz")
        {
            std::cerr << "FAIL: child filename lost its suffix\n";
            return 6;
        }
    }
    leases.clear();
    for (const auto& path : paths)
    {
        if (std::filesystem::exists(path))
        {
            std::cerr << "FAIL: child lease survived destruction\n";
            return 7;
        }
    }
    return 0;
}

void checkInProcess()
{
    const std::array<const char*, 4> identifiers {
        "https://example.com/assets/generated.usdz",
        "https://example.com/scene.usda?sig=1#frag",
        "https://example.com/pkg.usdz[inner.usda]",
        "https://example.com/scene.usd:SDF_FORMAT_ARGS:target=default"
    };
    const std::array<const char*, 4> extensions { ".usdz", ".usda", ".usdz", ".usd" };
    const auto pid = std::to_string(detail::processId());
    const std::string payload("a\r\n\0\x1a\xff", 6);
    std::vector<std::unique_ptr<FakeLocalLease>> leases;
    std::set<std::filesystem::path> paths;
    for (std::size_t i = 0; i < identifiers.size(); ++i)
    {
        std::error_code error;
        auto file = createFakeLeaseFile(identifiers[i], bytes(payload), error);
        require(file && !error, "create an in-process fake lease");
        if (!file)
            continue;
        const auto path = std::filesystem::u8path(fakeLeasePathString(*file));
        require(path == file->path(), "fake lease path string preserves the native path");
        require(paths.insert(path).second, "in-process lease paths are distinct");
        require(path.extension() == extensions[i], "preserve the outer identifier suffix");
        require(containsPid(path, pid), "in-process filename contains its pid");
        leases.push_back(std::make_unique<FakeLocalLease>(std::move(file)));
    }
    require(paths.size() == identifiers.size(), "all in-process leases have distinct paths");
    for (const auto& path : paths)
        require(read(path) == payload, "fake leases preserve exact binary bytes");
    leases.clear();
    for (const auto& path : paths)
        require(!std::filesystem::exists(path), "in-process lease destruction removes its file");
    { FakeLocalLease empty(nullptr); }
}
}

int main(int argc, char** argv)
{
    const auto executable = std::filesystem::absolute(argv[0]);
    if (argc > 1)
    {
        if (argc != 4 || std::string(argv[1]) != "--child")
            return 2;
        const std::string countText = argv[3];
        int count = 0;
        const auto parsed = std::from_chars(countText.data(), countText.data() + countText.size(), count);
        if (parsed.ec != std::errc() || parsed.ptr != countText.data() + countText.size() || count <= 0)
            return 2;
        return child(argv[2], count);
    }

    checkInProcess();

    std::error_code error;
    auto parentFile = createFakeLeaseFile(sharedIdentifier, bytes("parent"), error);
    require(parentFile && !error, "create the parent lease");
    if (!parentFile)
        return 1;
    const auto parentPath = parentFile->path();
    auto parentLease = std::make_unique<FakeLocalLease>(std::move(parentFile));
    const auto parentPid = std::to_string(detail::processId());

    constexpr std::size_t childCount = 4;
    constexpr std::size_t leasesPerChild = 16;
    std::array<std::unique_ptr<detail::TemporaryFile>, childCount> outputs;
    for (auto& output : outputs)
    {
        output = detail::TemporaryFile::create(std::filesystem::temp_directory_path(), "txt", error);
        require(output && !error, "create child output file");
        if (!output)
            return 1;
        const bool closed = output->close();
        require(closed, "close child output file before subprocess use");
        if (!closed)
            return 1;
    }

    std::array<int, childCount> statuses {};
    std::vector<std::thread> threads;
    for (std::size_t i = 0; i < childCount; ++i)
    {
        threads.emplace_back([&, i] {
            statuses[i] = test_support::runProcess(executable,
                { "--child", std::to_string(i), std::to_string(leasesPerChild) }, outputs[i]->path());
        });
    }
    for (auto& thread : threads)
        thread.join();

    std::set<std::string> childPids;
    std::set<std::filesystem::path> childPaths;
    for (std::size_t i = 0; i < childCount; ++i)
    {
        require(statuses[i] == 0, "child lease checks succeed");
        if (statuses[i] != 0)
        {
            std::cerr << "child " << i << " status=" << statuses[i] << '\n' << read(outputs[i]->path());
            continue;
        }
        std::ifstream input(outputs[i]->path());
        require(input.is_open(), "open captured child output");
        std::size_t pidLines = 0;
        std::size_t leaseLines = 0;
        std::string line;
        while (std::getline(input, line))
        {
            if (!line.empty() && line.back() == '\r')
                line.pop_back();
            if (line.compare(0, 4, "pid=") == 0)
            {
                const auto pid = line.substr(4);
                ++pidLines;
                require(!pid.empty() && pid != parentPid, "child pid differs from parent pid");
                require(childPids.insert(pid).second, "child pids are distinct");
            }
            else if (line.compare(0, 6, "lease=") == 0)
            {
                const auto path = std::filesystem::u8path(line.substr(6));
                ++leaseLines;
                require(path != parentPath, "child lease path differs from parent lease path");
                require(childPaths.insert(path).second, "lease paths are distinct across children");
                require(!std::filesystem::exists(path), "child exit leaves no lease file behind");
            }
            else
                require(false, "unexpected child output");
        }
        require(pidLines == 1, "each child reports one pid");
        require(leaseLines == leasesPerChild, "each child reports every lease path");
    }
    require(childPids.size() == childCount, "four distinct child pids");
    require(childPaths.size() == childCount * leasesPerChild, "64 distinct child lease paths");
    require(std::filesystem::exists(parentPath), "children do not delete the parent lease");
    require(read(parentPath) == "parent", "children do not overwrite the parent payload");
    parentLease.reset();
    require(!std::filesystem::exists(parentPath), "parent lease destruction removes its file");
    return failures ? 1 : 0;
}
