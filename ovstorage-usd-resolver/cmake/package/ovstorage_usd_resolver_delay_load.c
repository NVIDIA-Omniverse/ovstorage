// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#ifdef _WIN32
#include <windows.h>
#include <delayimp.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static FARPROC fail_core_load(PDelayLoadInfo info, DWORD error)
{
    const ULONG_PTR parameter = (ULONG_PTR)info;
    info->dwLastError = error;
    /* Returning NULL here would let delayimp retry the core DLL by name. */
    RaiseException(VcppException(ERROR_SEVERITY_ERROR, ERROR_MOD_NOT_FOUND),
                   EXCEPTION_NONCONTINUABLE, 1, &parameter);
    return NULL;
}

static FARPROC WINAPI resolver_delay_load(unsigned notification, PDelayLoadInfo info)
{
    static const wchar_t suffix[] = OVS_USD_RESOLVER_STAGE_DIR L"\\lib\\ovstorage_usd_resolver_core.dll";
    const DWORD capacity = 32768; /* Windows extended-length path, including the terminator. */
    HMODULE module;
    HMODULE core = NULL;
    wchar_t *path;
    DWORD length;
    DWORD error = ERROR_FILENAME_EXCED_RANGE;

    if (notification != dliNotePreLoadLibrary || _stricmp(info->szDll, "ovstorage_usd_resolver_core.dll") != 0)
        return NULL;

    /* The hook can also be linked into a host DLL in a different directory from the executable. */
    if (!GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                            suffix, &module))
        return fail_core_load(info, GetLastError());
    path = (wchar_t *)malloc(capacity * sizeof(*path));
    if (!path)
        return fail_core_load(info, ERROR_NOT_ENOUGH_MEMORY);
    length = GetModuleFileNameW(module, path, capacity);
    if (length == 0)
        error = GetLastError();
    else if (length < capacity)
    {
        wchar_t *separator = wcsrchr(path, L'\\');
        if (separator && (size_t)(separator + 1 - path) + _countof(suffix) <= capacity)
        {
            wchar_t *tail = separator + 1;
            memcpy(tail, suffix, sizeof(suffix));
            /* Extended-length Win32 paths require backslashes. */
            for (; *tail; ++tail)
                if (*tail == L'/')
                    *tail = L'\\';
            core = LoadLibraryExW(path, NULL, LOAD_WITH_ALTERED_SEARCH_PATH);
            if (!core)
                error = GetLastError();
        }
    }
    free(path);
    return core ? (FARPROC)core : fail_core_load(info, error);
}

#ifdef __cplusplus
extern "C"
#endif
const PfnDliHook __pfnDliNotifyHook2 = resolver_delay_load;
#endif
