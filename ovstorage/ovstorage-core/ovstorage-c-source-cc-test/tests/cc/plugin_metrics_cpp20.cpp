// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "ovstorage.hpp"

#if defined(_WIN32)
#include "windows_posix_compat.h"
#else
#include <dlfcn.h>
#endif

#include <mutex>
#include <cstring>
#include <cstdio>
#include <cstdlib>

namespace {

struct Capture {
    std::mutex mutex;
    unsigned registrations = 0;
    unsigned adds = 0;
    unsigned observations = 0;
    uint64_t counter = 0;
    uint64_t histogram = 0;
    bool valid = true;
};

bool name_is(OvStoragePlugin_Str name, const char* expected)
{
    return name.ptr != nullptr && name.len == std::strlen(expected) &&
           std::memcmp(name.ptr, expected, name.len) == 0;
}

extern "C" {
static bool capture_register(void* state, uint64_t instrument,
                             const OvStoragePlugin_InstrumentDescriptorV1* descriptor)
{
    auto& c = *static_cast<Capture*>(state);
    std::lock_guard<std::mutex> lock(c.mutex);
    ++c.registrations;
    if (descriptor == nullptr || instrument == 0) {
        c.valid = false;
        return false;
    }
    if (name_is(descriptor->name, "ovstorage.test.requests") &&
        descriptor->kind == OvStoragePlugin_InstrumentKindV1_Counter && c.counter == 0) {
        c.counter = instrument;
    } else if (name_is(descriptor->name, "ovstorage.test.duration") &&
               descriptor->kind == OvStoragePlugin_InstrumentKindV1_Histogram &&
               c.histogram == 0) {
        c.histogram = instrument;
    } else {
        c.valid = false;
    }
    return true;
}

static void capture_add(void* state, uint64_t instrument, double value,
                        const OvStoragePlugin_MetricLabelV1*, size_t, const void*)
{
    auto& c = *static_cast<Capture*>(state);
    std::lock_guard<std::mutex> lock(c.mutex);
    ++c.adds;
    c.valid = c.valid && instrument == c.counter && value == 2.0;
}

static void capture_observe(void* state, uint64_t instrument, double value,
                            const OvStoragePlugin_MetricLabelV1*, size_t, const void*)
{
    auto& c = *static_cast<Capture*>(state);
    std::lock_guard<std::mutex> lock(c.mutex);
    ++c.observations;
    c.valid = c.valid && instrument == c.histogram && value == 0.25;
}
}

bool captured_once(Capture& c)
{
    std::lock_guard<std::mutex> lock(c.mutex);
    return c.valid && c.registrations == 2 && c.counter != 0 &&
           c.histogram != 0 && c.counter != c.histogram &&
           c.adds == 1 && c.observations == 1;
}

struct ResetSink {
    ~ResetSink() { (void)ovstorage::reset_plugin_metrics_options(); }
};

struct CloseImage {
    void* image;
    ~CloseImage() { dlclose(image); }
};

int fail(const char* message)
{
    std::fprintf(stderr, "C++20 plugin metrics: %s\n", message);
    return EXIT_FAILURE;
}

} // namespace

extern "C" int ovstorage_c_source_plugin_metrics_cpp20_contract(const char* fixture_path)
{
    Capture capture;
    // Reset before destroying the borrowed capture, including on early returns.
    ResetSink cleanup;
    ovstorage::PluginMetricsOptions bad{};
    auto rejected = ovstorage::set_plugin_metrics_options(bad);
    if (rejected || rejected.error().code() != OvStorage_Status_InvalidArgument) {
        return fail("a null sink must return InvalidArgument");
    }
    OvStorage_PluginMetricsSink sink{
        sizeof(sink), capture_register, capture_add, capture_observe, nullptr};
    ovstorage::PluginMetricsOptions options{&sink, &capture};
    if (!ovstorage::set_plugin_metrics_options(options)) {
        return fail("install failed");
    }
    auto plugin = ovstorage::Plugin::load(fixture_path, true);
    if (!plugin) {
        return fail("fixture load failed");
    }
    void* image = dlopen(fixture_path, RTLD_NOW | RTLD_LOCAL);
    if (image == nullptr) {
        return fail("dlopen failed");
    }
    CloseImage close_image{image};
    using Emit = OvStoragePlugin_Error* (*)();
    auto emit = reinterpret_cast<Emit>(dlsym(image, "ovstorage_test_plugin_metrics_emit"));
    if (emit == nullptr) {
        return fail("emit export missing");
    }
    if (auto* error = emit()) {
        ovstorage_plugin_error_free(error);
        return fail("emit failed");
    }
    if (!captured_once(capture)) {
        return fail("expected two named instruments, one add of 2.0 and one observation of 0.25");
    }
    if (!ovstorage::reset_plugin_metrics_options()) {
        return fail("reset failed");
    }
    if (auto* error = emit()) {
        ovstorage_plugin_error_free(error);
        return fail("emit after reset failed");
    }
    if (!captured_once(capture)) {
        return fail("callbacks continued after reset");
    }
    return EXIT_SUCCESS;
}
