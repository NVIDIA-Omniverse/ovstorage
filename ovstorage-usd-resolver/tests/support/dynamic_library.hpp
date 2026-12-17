// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <filesystem>
#include <stdexcept>
#include <string>
#include <system_error>
#include <vector>

#if defined(_WIN32)
#include <windows.h>
#include <psapi.h>
#else
#include <dlfcn.h>
#include <link.h>
#endif

namespace test_support
{
// Fixtures remain loaded until the scenario process exits.
inline auto loadLibrary(const std::filesystem::path& path, bool deepBind = false)
{
    if (!path.is_absolute())
        throw std::runtime_error("expected an absolute library path: " + path.u8string());
#if defined(_WIN32)
    (void)deepBind;
    auto handle = LoadLibraryExW(path.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (!handle)
        throw std::system_error(GetLastError(), std::system_category(), path.u8string());
#else
    int flags = RTLD_NOW | RTLD_LOCAL;
    if (deepBind)
        flags |= RTLD_DEEPBIND;
    auto handle = dlopen(path.c_str(), flags);
    if (!handle)
        throw std::runtime_error(path.u8string() + ": " + dlerror());
#endif
    return handle;
}

template <class Function, class Handle>
Function symbol(Handle handle, const char* name)
{
#if defined(_WIN32)
    auto address = GetProcAddress(handle, name);
#else
    auto address = dlsym(handle, name);
#endif
    if (!address)
        throw std::runtime_error(std::string("missing library symbol: ") + name);
    return reinterpret_cast<Function>(address);
}

inline std::vector<std::filesystem::path> loadedModulePaths()
{
    std::vector<std::filesystem::path> paths;
#if defined(_WIN32)
    std::vector<HMODULE> modules(64);
    DWORD needed;
    for (;;)
    {
        const auto bytes = static_cast<DWORD>(modules.size() * sizeof(HMODULE));
        if (!EnumProcessModules(GetCurrentProcess(), modules.data(), bytes, &needed))
            throw std::system_error(GetLastError(), std::system_category(), "EnumProcessModules");
        modules.resize(needed / sizeof(HMODULE));
        if (needed <= bytes)
            break;
    }
    for (auto module : modules)
    {
        std::wstring path(MAX_PATH, L'\0');
        for (;;)
        {
            const auto size = GetModuleFileNameW(module, path.data(), static_cast<DWORD>(path.size()));
            if (!size)
                throw std::system_error(GetLastError(), std::system_category(), "GetModuleFileNameW");
            if (size < path.size())
            {
                path.resize(size);
                paths.emplace_back(path);
                break;
            }
            path.resize(path.size() * 2);
        }
    }
#else
    dl_iterate_phdr([](dl_phdr_info* module, size_t, void* data) {
        if (module->dlpi_name && *module->dlpi_name)
            static_cast<decltype(paths)*>(data)->emplace_back(module->dlpi_name);
        return 0;
    }, &paths);
#endif
    return paths;
}
} // namespace test_support
