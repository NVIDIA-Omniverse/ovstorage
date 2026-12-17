// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#if defined(__linux__)
#define _GNU_SOURCE
#endif
#include "ovstorage_usd_resolver/ovstorage_usd_resolver.h"
#include "host_shim.h"
#include "ovstorage.h"

#include <errno.h>
#include <inttypes.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#include <delayimp.h>
#include <psapi.h>
#include <wchar.h>
typedef wchar_t PathChar;
typedef HMODULE Library;
#else
#include <dlfcn.h>
#include <link.h>
typedef char PathChar;
typedef void *Library;
#endif

static void check(int ok, const char *format, ...)
{
    FILE *out = ok ? stdout : stderr;
    va_list args;
    fprintf(out, "%s ", ok ? "PASS" : "FAIL");
    va_start(args, format);
    vfprintf(out, format, args);
    va_end(args);
    if (!ok) {
        const char *error = ovstorage_usd_resolver_last_error();
        fprintf(out, " (resolver last_error: %s)", error ? error : "(null)");
    }
    fputc('\n', out);
    fflush(out);
    if (!ok)
        exit(EXIT_FAILURE);
}

static char *read_file(const PathChar *path)
{
#ifdef _WIN32
    FILE *file = _wfopen(path, L"rb");
#else
    FILE *file = fopen(path, "rb");
#endif
    long size;
    char *data;
    if (!file || fseek(file, 0, SEEK_END) || (size = ftell(file)) < 0 || fseek(file, 0, SEEK_SET))
        check(0, "open and measure input file: %s", strerror(errno));
    data = malloc((size_t)size + 1);
    if (!data || fread(data, 1, (size_t)size, file) != (size_t)size)
        check(0, "read input file");
    fclose(file);
    data[size] = '\0';
    return data;
}

static void check_storage(ovstorage_status_t status, const ovstorage_error_t *error, const char *operation)
{
    const char *detail = status == OVSTORAGE_STATUS_OK ? NULL : ovstorage_get_error_message(error);
    check(status == OVSTORAGE_STATUS_OK, "%s%s%s", operation, detail ? ": " : "", detail ? detail : "");
}

static OvStoragePlugin_LayerHandle export_stack(const PathChar *paths_file, const PathChar *toml_file)
{
    ovstorage_error_t error = {0};
    ovstorage_stack_config_t *config = NULL;
    ovstorage_layer_handle_t *stack = NULL;
    OvStoragePlugin_LayerHandle handle = {0};
    ovstorage_registry_t *registry = ovstorage_create_registry();
    char *paths, *toml, *line;
    check(registry != NULL, "ovstorage_create_registry");
    paths = read_file(paths_file);
    /* One full provider path per line, including paths containing spaces. */
    line = paths;
    while (*line) {
        char *end = line + strcspn(line, "\r\n");
        char *next = end + strspn(end, "\r\n");
        *end = '\0';
        ovstorage_plugin_t *plugin = NULL;
        if (*line) {
            check_storage(ovstorage_load_plugin(line, false, &plugin, &error), &error, line);
            check_storage(ovstorage_add_plugin_to_registry(registry, plugin, &error), &error, "ovstorage_add_plugin_to_registry");
            /* The registry retains the registered factories. */
            ovstorage_destroy_plugin(plugin);
        }
        line = next;
    }
    free(paths);
    toml = read_file(toml_file);
    check_storage(ovstorage_create_stack_config_from_toml_string(toml, &config, &error), &error, "ovstorage_create_stack_config_from_toml_string");
    free(toml);
    check_storage(ovstorage_build_stack_from_config_sync(config, registry, NULL, &stack, &error), &error, "ovstorage_build_stack_from_config_sync");
    check_storage(ovstorage_export_handle(stack, &handle, &error), &error, "ovstorage_export_handle");
    check(handle.state && handle.vtable, "exported handle has state and vtable");
    ovstorage_destroy_layer_handle(stack);
    ovstorage_destroy_stack_config(config);
    ovstorage_destroy_registry(registry);
    ovstorage_clear_error(&error);
    return handle;
}

static OvStoragePlugin_VTableDropFn original_drop;
static unsigned stack_drops;

static void count_stack_drop(void *state)
{
    ++stack_drops;
    original_drop(state);
}

#ifdef _WIN32
static char *utf8(const wchar_t *wide)
{
    int size = WideCharToMultiByte(CP_UTF8, 0, wide, -1, NULL, 0, NULL, NULL);
    char *result = size ? malloc((size_t)size) : NULL;
    if (!result || !WideCharToMultiByte(CP_UTF8, 0, wide, -1, result, size, NULL, NULL))
        check(0, "convert UTF-16 to UTF-8");
    return result;
}

static Library load_host(const PathChar *path)
{
    wchar_t *full = _wfullpath(NULL, path, 0);
    Library host = full ? LoadLibraryExW(full, NULL, LOAD_WITH_ALTERED_SEARCH_PATH) : NULL;
    if (!host)
        check(0, "load host shim (Windows error %lu)", GetLastError());
    free(full);
    return host;
}

static char *module_path(HMODULE module)
{
    wchar_t wide[32768];
    DWORD size = GetModuleFileNameW(module, wide, 32768);
    char *path, *p;
    if (!size || size == 32768)
        check(0, "read loaded module path (Windows error %lu)", GetLastError());
    path = utf8(wide);
    for (p = path; *p; ++p)
        if (*p == '\\')
            *p = '/';
    return path;
}

#define symbol GetProcAddress
#define same_path(a, b) (_stricmp((a), (b)) == 0)
#else
static Library load_host(const PathChar *path)
{
    char *full = realpath(path, NULL);
    Library host;
    if (!full)
        check(0, "resolve host shim path %s: %s", path, strerror(errno));
    host = dlopen(full, RTLD_NOW | RTLD_LOCAL);
    if (!host)
        check(0, "load host shim %s: %s", full, dlerror());
    free(full);
    return host;
}

#define symbol dlsym
#define same_path(a, b) (strcmp((a), (b)) == 0)
#endif

struct Modules {
    const char *directory;
    unsigned core, plugin;
};

static int module_named(const char *name, const char *stem)
{
    char filename[64];
#ifdef _WIN32
    snprintf(filename, sizeof(filename), "%s.dll", stem);
    return same_path(name, filename);
#else
    size_t length;
    snprintf(filename, sizeof(filename), "lib%s.so", stem);
    length = strlen(filename);
    return strncmp(name, filename, length) == 0 && (name[length] == '\0' || name[length] == '.');
#endif
}

static void inspect_module(struct Modules *modules, const char *path)
{
    const char *slash = strrchr(path, '/');
    const char *name = slash ? slash + 1 : path;
    char *full, *parent_end;
    if (module_named(name, "ovstorage_usd_resolver_core"))
        ++modules->core;
    else if (module_named(name, "ovstorage_usd_resolver"))
        ++modules->plugin;
    else
        return;
#ifdef _WIN32
    full = _strdup(path);
#else
    full = realpath(path, NULL);
#endif
    if (!full || !(parent_end = strrchr(full, '/')))
        check(0, "resolve module path %s", path);
    *parent_end = '\0';
    check(same_path(full, modules->directory), "%s loaded from %s/%s (expected directory %s)",
          name, full, parent_end + 1, modules->directory);
    free(full);
}

#ifndef _WIN32
static int visit_module(struct dl_phdr_info *info, size_t size, void *context)
{
    (void)size;
    inspect_module(context, info->dlpi_name);
    return 0;
}
#endif

static void check_modules_in(const char *directory, unsigned expected_plugins)
{
    struct Modules modules = {0};
    modules.directory = directory;
#ifdef _WIN32
    HMODULE *handles = NULL;
    DWORD capacity = 0, needed;
    for (;;) {
        if (!EnumProcessModules(GetCurrentProcess(), handles, capacity, &needed))
            check(0, "enumerate loaded modules (Windows error %lu)", GetLastError());
        if (needed <= capacity)
            break;
        capacity = needed;
        handles = realloc(handles, capacity);
        if (!handles)
            check(0, "allocate loaded module list");
    }
    for (size_t i = 0; i < needed / sizeof(*handles); ++i) {
        char *path = module_path(handles[i]);
        inspect_module(&modules, path);
        free(path);
    }
    free(handles);
#else
    dl_iterate_phdr(visit_module, &modules);
#endif
    check(modules.core == 1, "loaded resolver core module count = %u (expected 1)", modules.core);
    check(modules.plugin == expected_plugins, "loaded resolver plug-in module count = %u (expected %u)",
          modules.plugin, expected_plugins);
}

static void check_modules(unsigned expected_plugins)
{
    const char suffix[] = "/ovstorage-usd-resolver/lib";
#ifdef _WIN32
    char *exe = module_path(NULL);
#else
    char *exe = realpath("/proc/self/exe", NULL);
#endif
    char *directory;
    char *slash = exe ? strrchr(exe, '/') : NULL;
    if (!slash)
        check(0, "locate executable directory");
    *slash = '\0';
    directory = malloc(strlen(exe) + sizeof(suffix));
    if (!directory)
        check(0, "allocate staged directory path");
    strcpy(directory, exe);
    strcat(directory, suffix);
    free(exe);
    check_modules_in(directory, expected_plugins);
    free(directory);
}

/* Match a complete decimal count, so a report of 10 cannot satisfy a count of 1. */
static int states_count(const char *message, int32_t count)
{
    char expected[16];
    const char digits[] = "0123456789";
    snprintf(expected, sizeof(expected), "%" PRId32, count);
    for (const char *p = strpbrk(message, digits); p; p = strpbrk(p, digits)) {
        size_t length = strspn(p, digits);
        if (length == strlen(expected) && strncmp(p, expected, length) == 0)
            return 1;
        p += length;
    }
    return 0;
}

static void run(const PathChar *shim, const PathChar *paths, const PathChar *toml, const char *url, const char *scenario)
{
    typedef const char *(*LibraryPath)(void);
    typedef int (*OpenLayer)(const char *);
    typedef void *(*OpenStage)(const char *);
    typedef void (*CloseStage)(void *);
    typedef void *(*OpenAsset)(const char *);
    typedef void (*CloseAsset)(void *);
    int live_stage = strcmp(scenario, "live-stage") == 0;
    check(live_stage || strcmp(scenario, "remote-layer") == 0, "scenario %s", scenario);
    Library host = load_host(shim);
    LibraryPath library_path = (LibraryPath)symbol(host, "ovs_test_host_openusd_library_path");
    check(library_path != NULL, "locate ovs_test_host_openusd_library_path");
    const char *openusd = library_path();
    check(openusd && *openusd, "host shim reports its OpenUSD library path");
    OvStoragePlugin_LayerHandle handle = export_stack(paths, toml);
    OvStoragePlugin_LayerVTableV1 tracked_vtable;
    if (live_stage) {
        /* Observe release of this export while forwarding all calls to the real stack. */
        tracked_vtable = *handle.vtable;
        original_drop = tracked_vtable.drop;
        tracked_vtable.drop = count_stack_drop;
        handle.vtable = &tracked_vtable;
    }
    ovstorage_usd_resolver_status_t status = ovstorage_usd_resolver_initialize(&handle, openusd);
    check(status == OVS_USD_RESOLVER_OK, "initialize status = %d (expected OK)", status);
    check(!handle.state && !handle.vtable, "initialize cleared state and vtable");
    int32_t leases = -1;
    if (live_stage) {
        const char prefix[] = "[leases-live]";
        OpenStage open_stage = (OpenStage)symbol(host, "ovs_test_host_open_stage");
        CloseStage close_stage = (CloseStage)symbol(host, "ovs_test_host_close_stage");
        check(open_stage && close_stage, "locate stage open and close functions");
        OpenAsset open_asset = (OpenAsset)symbol(host, "ovs_test_host_open_asset");
        CloseAsset close_asset = (CloseAsset)symbol(host, "ovs_test_host_close_asset");
        check(open_asset && close_asset, "locate asset open and close functions");
        void *stage = open_stage(url);
        check(stage != NULL, "open live stage");
        /* A stage releases its layers' assets once they are read, so hold a materialized asset as well. */
        void *asset = open_asset(url);
        check(asset != NULL, "open live materialized asset");
        check(stack_drops == 0, "stage opened with the adopted stack alive");
        status = ovstorage_usd_resolver_shutdown(&leases);
        check(status == OVS_USD_RESOLVER_LEASES_LIVE, "shutdown status = %d (expected LEASES_LIVE)", status);
        check(leases >= 1, "live leases = %" PRId32 " (expected at least 1)", leases);
        const char *message = ovstorage_usd_resolver_last_error();
        check(message && strncmp(message, prefix, sizeof(prefix) - 1) == 0, "shutdown message starts with %s", prefix);
        check(states_count(message, leases), "shutdown message states lease count: %s", message);
        check(stack_drops == 1, "shutdown dropped the adopted stack before stage close");
        close_asset(asset);
        close_stage(stage);
        handle = export_stack(paths, toml);
        status = ovstorage_usd_resolver_initialize(&handle, openusd);
        check(status == OVS_USD_RESOLVER_OK, "initialize a fresh stack after LEASES_LIVE: %d", status);
        check(!handle.state && !handle.vtable, "initialize consumed the fresh export");
    } else {
        OpenLayer open_layer = (OpenLayer)symbol(host, "ovs_test_host_open_layer");
        check(open_layer != NULL, "locate ovs_test_host_open_layer");
        check(open_layer(url) == 1, "open remote layer");
        check_modules(1);
    }
    status = ovstorage_usd_resolver_shutdown(&leases);
    check(status == OVS_USD_RESOLVER_OK, "shutdown status = %d (expected OK)", status);
    check(leases == 0, "live leases = %" PRId32 " (expected 0)", leases);
}

#ifdef _WIN32
int wmain(int argc, wchar_t **argv)
#else
int main(int argc, char **argv)
#endif
{
#if defined(__linux__)
    if (argc == 3 && strcmp(argv[1], "--check-core-dir") == 0) {
        check(ovstorage_usd_resolver_api_version() == OVS_USD_RESOLVER_API_VERSION, "core C API version");
        check_modules_in(argv[2], 0);
        return EXIT_SUCCESS;
    }
#elif defined(_WIN32)
    if (argc == 2 && wcscmp(argv[1], L"--expect-missing-core") == 0) {
        HMODULE alternate = LoadLibraryW(L"ovstorage_usd_resolver_core.dll");
        if (!alternate) {
            fputs("test needs a loadable alternative core on PATH\n", stderr);
            return EXIT_FAILURE;
        }
        FreeLibrary(alternate);
        __try {
            (void)ovstorage_usd_resolver_api_version();
        } __except (GetExceptionCode() == VcppException(ERROR_SEVERITY_ERROR, ERROR_MOD_NOT_FOUND)
                        ? EXCEPTION_EXECUTE_HANDLER : EXCEPTION_CONTINUE_SEARCH) {
            return EXIT_SUCCESS;
        }
        fputs("loaded a core DLL without a staged runtime\n", stderr);
        return EXIT_FAILURE;
    }
#endif
    check(argc == 6, "usage: c-app <host shim> <provider paths file> <stack toml> <layer url> <scenario>");
#ifdef _WIN32
    char *url = utf8(argv[4]);
    char *scenario = utf8(argv[5]);
    run(argv[1], argv[2], argv[3], url, scenario);
    free(scenario);
    free(url);
#else
    run(argv[1], argv[2], argv[3], argv[4], argv[5]);
#endif
    return EXIT_SUCCESS;
}
