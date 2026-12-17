// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// One component that embeds its own copy of the pure-C runtime AND uses the
// C++17 wrapper `ovstorage_cxx17.hpp` over it.
//
// build.rs links this TU, twice, under two OVSTORAGE_CXX17_COPY_PREFIX
// values, into two shared libraries. Each library also carries its own copy of
// every `.c` file under `src/`, compiled with -fvisibility=hidden as the
// source-drop README requires. This translation unit is compiled without
// -fvisibility=hidden on purpose: it stands for a component that includes the
// wrapper with default visibility, so the only thing that keeps the wrapper's
// inline code private to each library is the header itself.
//
// Without that, both libraries export the same weak `ovstorage_cxx17::...`
// definitions, the dynamic loader binds library B's references to library
// A's copies, and B's wrapper calls run A's inline code against A's C runtime
// with B's handles. The driver (two_copy_cxx17_main.c) checks that each
// library's wrapper code is its own, and the cc-test harness checks with
// `nm -D` that neither library exports an `ovstorage_cxx17` symbol.

#include "ovstorage_cxx17.hpp"

#include <cstdio>
#include <cstring>
#include <string>

#if !defined(OVSTORAGE_CXX17_COPY_PREFIX)
#error "build.rs defines OVSTORAGE_CXX17_COPY_PREFIX per copy"
#endif

#define CXX17_COPY_CONCAT_(prefix, name) prefix##name
#define CXX17_COPY_CONCAT(prefix, name) CXX17_COPY_CONCAT_(prefix, name)
#define CXX17_COPY_FN(name) CXX17_COPY_CONCAT(OVSTORAGE_CXX17_COPY_PREFIX, name)
#define CXX17_COPY_STRINGIFY_(value) #value
#define CXX17_COPY_STRINGIFY(value) CXX17_COPY_STRINGIFY_(value)
#define CXX17_COPY_EXPORT extern "C" __attribute__((visibility("default")))

#include "two_copy_cxx17.h"

namespace ov = ovstorage_cxx17;

namespace {

ov::Stack g_built;
ov::Stack g_adopted;

ov::Stack* stack_for(int which)
{
    return which == 0 ? &g_built : which == 1 ? &g_adopted : nullptr;
}

int report(const char* operation, const ov::Status& status)
{
    std::fprintf(stderr, "[%s] %s: %s\n", CXX17_COPY_STRINGIFY(OVSTORAGE_CXX17_COPY_PREFIX), operation,
                 status.to_string().c_str());
    return static_cast<int>(status.code);
}

template <class Function>
const void* code_address(Function function)
{
    // A function pointer is not an object pointer in ISO C++; dladdr only
    // needs the bits.
    const void* address = nullptr;
    static_assert(sizeof(function) == sizeof(address), "function pointers are data-pointer sized here");
    std::memcpy(&address, &function, sizeof(address));
    return address;
}

} // namespace

CXX17_COPY_EXPORT const void* CXX17_COPY_FN(wrapper_address)(void)
{
    ov::Result<ov::Stack> (*adopt)(ov::SharedStack&&) = &ov::Stack::adopt;
    return code_address(adopt);
}

CXX17_COPY_EXPORT const void* CXX17_COPY_FN(c_api_address)(void)
{
    OvStorage_Status (*import)(OvStoragePlugin_LayerHandle, OvStorage_LayerHandle**, OvStorage_Error*) =
        &ovstorage_import_handle;
    return code_address(import);
}

CXX17_COPY_EXPORT int CXX17_COPY_FN(build_file_stack)(const char* root_url)
{
    const std::string toml = std::string("[ovstorage]\nroot = \"files\"\n"
                                         "[ovstorage.layers.files]\nkind = \"file\"\n"
                                         "[[ovstorage.connections]]\ntarget = \"files\"\nbackend_kind = \"file\"\n"
                                         "config = { root = \"") +
                             root_url + "\" }\n";
    auto registry = ov::Registry::create();
    if (!registry) {
        return report("Registry::create", registry.status());
    }
    auto config = ov::StackConfig::from_toml_str(toml);
    if (!config) {
        return report("StackConfig::from_toml_str", config.status());
    }
    auto built = ov::Stack::build(*config, *registry);
    if (!built) {
        return report("Stack::build", built.status());
    }
    g_built = std::move(built).value();
    return OvStorage_Status_Ok;
}

CXX17_COPY_EXPORT int CXX17_COPY_FN(share)(OvStoragePlugin_LayerHandle* out)
{
    auto shared = g_built.share();
    if (!shared) {
        return report("Stack::share", shared.status());
    }
    *out = shared->release();
    return OvStorage_Status_Ok;
}

CXX17_COPY_EXPORT int CXX17_COPY_FN(adopt)(OvStoragePlugin_LayerHandle handle)
{
    auto adopted = ov::Stack::adopt(ov::SharedStack::from_raw(handle));
    if (!adopted) {
        return report("Stack::adopt", adopted.status());
    }
    g_adopted = std::move(adopted).value();
    return OvStorage_Status_Ok;
}

CXX17_COPY_EXPORT void CXX17_COPY_FN(discard)(OvStoragePlugin_LayerHandle handle)
{
    ov::SharedStack unused = ov::SharedStack::from_raw(handle);
    (void)unused;
}

CXX17_COPY_EXPORT int CXX17_COPY_FN(read_equals)(int which, const char* address, const void* expected,
                                                 size_t expected_len)
{
    ov::Stack* stack = stack_for(which);
    if (stack == nullptr) {
        return OvStorage_Status_InvalidArgument;
    }
    auto bytes = stack->read_bytes(address);
    if (!bytes) {
        return report("read_bytes", bytes.status());
    }
    if (bytes->size() != expected_len ||
        (expected_len != 0 && std::memcmp(bytes->data(), expected, expected_len) != 0)) {
        return report("read_bytes", ov::Status::error(OvStorage_Status_Internal, "content mismatch"));
    }
    return OvStorage_Status_Ok;
}

CXX17_COPY_EXPORT int CXX17_COPY_FN(write)(int which, const char* address, const void* data, size_t len)
{
    ov::Stack* stack = stack_for(which);
    if (stack == nullptr) {
        return OvStorage_Status_InvalidArgument;
    }
    auto written = stack->write(address, data, len);
    if (!written) {
        return report("write", written.status());
    }
    return OvStorage_Status_Ok;
}

CXX17_COPY_EXPORT void CXX17_COPY_FN(release)(int which)
{
    ov::Stack* stack = stack_for(which);
    if (stack != nullptr) {
        stack->reset();
    }
}

CXX17_COPY_EXPORT void CXX17_COPY_FN(teardown)(void)
{
    g_adopted.reset();
    g_built.reset();
}
