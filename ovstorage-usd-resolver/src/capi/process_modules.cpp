// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "process_modules.hpp"

#if defined(_WIN32)
#include <system_error>
#include <windows.h>
#include <psapi.h>
#else
#include <dlfcn.h>
#if defined(__linux__)
#include <cinttypes>
#include <cstdio>
#include <fstream>
#include <link.h>
#endif
#endif

namespace ovstorage::usd_resolver::capi
{
namespace fs = std::filesystem;
namespace
{

#if defined(_WIN32)
std::optional<fs::path> moduleFileName(HMODULE module)
{
    std::wstring buffer(MAX_PATH, L'\0');
    for (;;)
    {
        const DWORD length = GetModuleFileNameW(module, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (!length)
            return std::nullopt;
        if (length < buffer.size())
        {
            buffer.resize(length);
            return fs::path(buffer);
        }
        buffer.resize(buffer.size() * 2);
    }
}

#elif defined(__linux__)
std::optional<fs::path> mappedFilePath(const void* base)
{
    const auto address = reinterpret_cast<std::uintptr_t>(base);
    std::ifstream maps("/proc/self/maps");
    std::string line;
    while (std::getline(maps, line))
    {
        std::uintptr_t start, end;
        if (std::sscanf(line.c_str(), "%" SCNxPTR "-%" SCNxPTR, &start, &end) != 2 ||
            address < start || address >= end)
            continue;
        const auto slash = line.find('/');
        if (slash == std::string::npos)
            break;
        // maps leaves spaces intact but encodes newlines as the ambiguous literal "\012".
        if (line.find("\\012", slash) == std::string::npos)
            return fs::path(line.substr(slash));
        std::error_code ec;
        auto path = fs::read_symlink(fs::path("/proc/self/map_files") / line.substr(0, line.find(' ')), ec);
        if (!ec && path.is_absolute())
            return path;
        break;
    }
    return std::nullopt;
}

std::string moduleName(const dl_phdr_info& info, const fs::path& path)
{
    for (size_t i = 0; i < info.dlpi_phnum; ++i)
    {
        const auto& header = info.dlpi_phdr[i];
        if (header.p_type != PT_DYNAMIC)
            continue;
        const auto* entries = reinterpret_cast<const ElfW(Dyn)*>(info.dlpi_addr + header.p_vaddr);
        ElfW(Addr) strings = 0;
        std::optional<ElfW(Xword)> soname;
        for (size_t j = 0; j < header.p_memsz / sizeof(*entries) && entries[j].d_tag != DT_NULL; ++j)
        {
            if (entries[j].d_tag == DT_STRTAB)
                strings = entries[j].d_un.d_ptr;
            else if (entries[j].d_tag == DT_SONAME)
                soname = entries[j].d_un.d_val;
        }
        if (!strings || !soname)
            break;

        // Some loaders relocate DT_STRTAB in place. The vDSO, for example,
        // can retain a link-time virtual address even when other DSOs do not.
        for (size_t j = 0; j < info.dlpi_phnum; ++j)
        {
            const auto& segment = info.dlpi_phdr[j];
            const auto start = info.dlpi_addr + segment.p_vaddr;
            if (segment.p_type == PT_LOAD && strings >= start && strings - start < segment.p_memsz)
                return reinterpret_cast<const char*>(strings) + *soname;
        }
        return reinterpret_cast<const char*>(info.dlpi_addr + strings) + *soname;
    }
    return path.filename().u8string();
}
#endif

} // namespace

std::string normalizedModuleName(const std::string& name)
{
#if defined(_WIN32)
    if (name.empty())
        return {};
    const auto wide = fs::u8path(name).wstring();
    const auto length = static_cast<int>(wide.size());
    const int count = LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, wide.data(), length,
                                    nullptr, 0, nullptr, nullptr, 0);
    std::wstring lower(count, L'\0');
    if (!count || !LCMapStringEx(LOCALE_NAME_INVARIANT, LCMAP_LOWERCASE, wide.data(), length,
                                 lower.data(), count, nullptr, nullptr, 0))
        throw std::system_error(GetLastError(), std::system_category(), "LCMapStringEx");
    return fs::path(lower).u8string();
#else
    return name;
#endif
}

std::vector<LoadedModule> loadedModules()
{
    std::vector<LoadedModule> modules;
#if defined(_WIN32)
    std::vector<HMODULE> handles(64);
    DWORD needed;
    for (;;)
    {
        const auto bytes = static_cast<DWORD>(handles.size() * sizeof(HMODULE));
        if (!EnumProcessModules(GetCurrentProcess(), handles.data(), bytes, &needed))
            throw std::system_error(GetLastError(), std::system_category(), "EnumProcessModules");
        handles.resize(needed / sizeof(HMODULE));
        if (needed <= bytes)
            break;
    }
    for (auto handle : handles)
    {
        const auto path = moduleFileName(handle);
        if (!path)
            throw std::system_error(GetLastError(), std::system_category(), "GetModuleFileNameW");
        modules.push_back({*path, normalizedModuleName(path->filename().u8string()), handle});
    }
#elif defined(__linux__)
    dl_iterate_phdr([](dl_phdr_info* info, size_t, void* data) {
        if (info->dlpi_name && *info->dlpi_name)
        {
            const auto loaderPath = fs::u8path(info->dlpi_name);
            // A relative spelling belongs to the directory at load time. Keep
            // the module name for duplicate detection even without a file path.
            const auto path = loaderPath.is_absolute() ? loaderPath :
                mappedFilePath(info->dlpi_phdr).value_or(fs::path{});
            static_cast<std::vector<LoadedModule>*>(data)->push_back(
                {path, moduleName(*info, loaderPath), reinterpret_cast<const void*>(info->dlpi_addr)});
        }
        return 0;
    }, &modules);
#endif
    return modules;
}

std::optional<fs::path> modulePathOf(const void* address)
{
    if (!address)
        return std::nullopt;
#if defined(_WIN32)
    HMODULE module;
    if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           static_cast<LPCWSTR>(address), &module))
        return moduleFileName(module);
#else
    Dl_info info{};
    if (dladdr(address, &info) && info.dli_fname && *info.dli_fname)
    {
        const auto path = fs::u8path(info.dli_fname);
#if defined(__linux__)
        // The loader can retain the spelling passed to dlopen. Resolve its
        // mapping independently of the working directory at initialization.
        if (path.is_relative())
            return mappedFilePath(info.dli_fbase);
#endif
        return path;
    }
#endif
    return std::nullopt;
}

void* loadLibraryByFullPath(const fs::path& path, std::string& error)
{
    if (!path.is_absolute() || path.native().find(fs::path::value_type{}) != fs::path::string_type::npos)
    {
        error = "expected an absolute library path without embedded NULs";
        return nullptr;
    }
    error.clear();
#if defined(_WIN32)
    auto library = LoadLibraryExW(path.c_str(), nullptr, LOAD_WITH_ALTERED_SEARCH_PATH);
    if (!library)
        error = "LoadLibraryExW failed with error " + std::to_string(GetLastError());
    return library;
#elif defined(__linux__)
    void* library = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!library)
        error = dlerror();
    return library;
#else
    error = "loading a library by full path is unsupported on this platform";
    return nullptr;
#endif
}

void* findSymbol(void* library, const char* name)
{
    if (!library || !name)
        return nullptr;
#if defined(_WIN32)
    return reinterpret_cast<void*>(GetProcAddress(static_cast<HMODULE>(library), name));
#else
    return dlsym(library, name);
#endif
}

} // namespace ovstorage::usd_resolver::capi
