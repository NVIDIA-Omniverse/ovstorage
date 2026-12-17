// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "capi/process_modules.hpp"
#include "capi/build_identity.hpp"
#include "platform.hpp"

#include <algorithm>
#include <cctype>
#include <iostream>
#include <memory>
#include <stdexcept>

#if defined(_WIN32)
#include <windows.h>
#elif defined(__linux__)
#include <dlfcn.h>
#endif

namespace
{
namespace fs = std::filesystem;
using namespace ovstorage::usd_resolver::capi;

void require(bool condition, const std::string& message)
{
    if (!condition)
        throw std::runtime_error(message);
}

#if defined(_WIN32) || defined(__linux__)
struct ScratchDirectory
{
    fs::path path = fs::current_path() / fs::u8path(u8"process-modules-\u00e9-"
        + std::to_string(ovstorage::usd_resolver::detail::processId()));

    ScratchDirectory() { require(fs::create_directory(path), "could not create a fresh scratch directory"); }
    ~ScratchDirectory()
    {
        std::error_code ignored;
        fs::remove_all(path, ignored);
    }
};

struct CloseLibrary
{
    void operator()(void* handle) const
    {
#if defined(_WIN32)
        FreeLibrary(static_cast<HMODULE>(handle));
#else
        dlclose(handle);
#endif
    }
};

std::unique_ptr<void, CloseLibrary> loadFixture(const fs::path& path)
{
    std::string error = "stale diagnostic";
    std::unique_ptr<void, CloseLibrary> handle(loadLibraryByFullPath(path, error));
    require(handle && error.empty(), "could not load " + path.u8string() + ": " + error);
    void* symbol = findSymbol(handle.get(), "processModulesFixture");
    require(symbol && reinterpret_cast<int (*)()>(symbol)() == 42, "fixture function lookup failed");
    const auto owner = modulePathOf(symbol);
    require(owner && fs::equivalent(*owner, path), "fixture symbol belongs to the wrong module");
    require(!findSymbol(handle.get(), "absentFixtureFunction"), "found a missing fixture symbol");
    return handle;
}
#endif

void testModules(const fs::path& executable, const fs::path& fixture)
{
    static int executableAddress;
    const auto owner = modulePathOf(&executableAddress);
    require(owner && fs::equivalent(*owner, executable), "could not identify the test executable");
    require(!modulePathOf(nullptr), "null address has an owner");

    std::string error;
#if defined(_WIN32) || defined(__linux__)
    ScratchDirectory scratch;
    const auto first = loadFixture(fixture);
    require(!loadLibraryByFullPath(fixture.filename(), error) && !error.empty(), "bare name was accepted");
    require(!loadLibraryByFullPath(fs::path(".") / fixture.filename(), error) && !error.empty(),
            "relative path was accepted");
    require(!loadLibraryByFullPath(scratch.path / fixture.filename(), error) && !error.empty(),
            "missing library was accepted");

#if defined(_WIN32)
    const auto copy = scratch.path / fixture.filename();
    auto expectedName = fixture.filename().u8string();
    std::transform(expectedName.begin(), expectedName.end(), expectedName.begin(),
        [](unsigned char ch) { return static_cast<char>(std::tolower(ch)); });
#else
    // Renaming the copy makes the SONAME distinguishable from its basename.
    const auto copy = scratch.path / "renamed-fixture.so";
    const auto expectedName = fixture.filename().u8string();
#endif
    fs::copy_file(fixture, copy);
    const auto second = loadFixture(copy);
    const auto modules = loadedModules();
    const LoadedModule* copied = nullptr;
    unsigned originals = 0, matches = 0;
    for (const auto& module : modules)
    {
        if (module.name == expectedName)
        {
            ++matches;
            originals += fs::equivalent(module.path, fixture);
            if (fs::equivalent(module.path, copy))
                copied = &module;
        }
    }
    require(matches == 2 && originals == 1 && copied, "expected both fixture paths under " + expectedName);
#if defined(__linux__)
    const auto identity = readBuildIdentity(copy).identity;
    require(!identity.empty(), "fixture needs a GNU build ID");
    fs::rename(copy, scratch.path / "mapped-fixture.so");
    // The loaded module still uses the first inode; the path now names a
    // different binary (the test executable).
    fs::copy_file(executable, copy);
    require(readBuildIdentity(copy).identity != identity, "replacement has the same build ID");
    require(readLoadedBuildIdentity(*copied).identity == identity,
            "identity did not come from the mapped fixture");
#elif defined(_WIN32)
    const auto identity = readBuildIdentity(copy).identity;
    require(!identity.empty() && readLoadedBuildIdentity({copy, expectedName, second.get()}).identity == identity,
            "could not read the mapped fixture's identity");
    // Model a pathname retargeted after enumeration. Both copies have the very
    // same PE bytes, but only one backs this image section.
    const auto replaced = readLoadedBuildIdentity({fixture, expectedName, second.get()});
    require(replaced.identity.empty() && replaced.reason.find("backs the loaded image") != std::string::npos,
            "accepted a different backing file for the mapped fixture");
#endif
#else
    require(loadedModules().empty(), "unexpected module enumeration on an unsupported platform");
    require(!loadLibraryByFullPath(fixture, error) && error.find("unsupported") != std::string::npos,
            "expected an unsupported-platform diagnostic");
#endif
}
} // namespace

int main(int argc, char** argv)
try
{
    require(argc == 2, "expected the absolute path to the fixture");
    testModules(fs::u8path(argv[0]), fs::u8path(argv[1]));
    return 0;
}
catch (const std::exception& error)
{
    std::cerr << error.what() << '\n';
    return 1;
}
