/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

#include "ovstorage_plugin.h"

#include <stddef.h>
#include <string.h>

#if defined(_WIN32)
#define OVC_TEST_EXPORT __declspec(dllexport)
#else
#define OVC_TEST_EXPORT __attribute__((visibility("default")))
#endif

static const OvStoragePlugin_HostCallbacks *g_host;
static int g_plugin_state;
static char g_kind[] = "cc-plugin-metrics-fixture";
static char g_name[] = "C plugin metrics fixture";

/* These handles are plain statics. The first registering call must run on
 * one thread before concurrent emits; the host driver warms up before spawning
 * threads. Host errors are returned to the driver, which frees them with
 * ovstorage_plugin_error_free; this fixture links no SDK sources.
 */
static uint64_t g_counter;
static uint64_t g_histogram;
static const double g_boundaries[] = {0.1, 0.5, 1.0};
static const OvStoragePlugin_HistogramAdviceV1 g_advice = {
    sizeof(OvStoragePlugin_HistogramAdviceV1), g_boundaries, 3
};

static const OvStoragePlugin_HostMetricsSinkV1 *metrics_table(void)
{
    const OvStoragePlugin_HostMetricsSinkV1 *metrics;
    if (g_host == NULL ||
        g_host->struct_size < offsetof(OvStoragePlugin_HostCallbacks, metrics) +
                                  sizeof(g_host->metrics)) {
        return NULL;
    }
    metrics = g_host->metrics;
    if (metrics == NULL ||
        metrics->struct_size < offsetof(OvStoragePlugin_HostMetricsSinkV1, set) +
                                   sizeof(metrics->set)) {
        return NULL;
    }
    return metrics;
}

static OvStoragePlugin_Error *register_counter(void)
{
    const OvStoragePlugin_HostMetricsSinkV1 *metrics = metrics_table();
    const OvStoragePlugin_InstrumentDescriptorV1 descriptor = {
        sizeof(OvStoragePlugin_InstrumentDescriptorV1),
        {"ovstorage.test.requests", sizeof("ovstorage.test.requests") - 1},
        OvStoragePlugin_InstrumentKindV1_Counter,
        {"{request}", sizeof("{request}") - 1},
        {"requests handled by the fixture", sizeof("requests handled by the fixture") - 1},
        NULL
    };
    if (metrics == NULL || metrics->register_instrument == NULL || g_counter != 0) {
        return NULL;
    }
    return metrics->register_instrument(g_host->host_state, &descriptor, &g_counter);
}

static OvStoragePlugin_Error *register_all(void)
{
    const OvStoragePlugin_HostMetricsSinkV1 *metrics = metrics_table();
    OvStoragePlugin_Error *error = register_counter();
    const OvStoragePlugin_InstrumentDescriptorV1 descriptor = {
        sizeof(OvStoragePlugin_InstrumentDescriptorV1),
        {"ovstorage.test.duration", sizeof("ovstorage.test.duration") - 1},
        OvStoragePlugin_InstrumentKindV1_Histogram,
        {"s", 1},
        {"fixture request duration", sizeof("fixture request duration") - 1},
        &g_advice
    };
    if (error != NULL) {
        return error;
    }
    if (metrics == NULL || metrics->register_instrument == NULL || g_histogram != 0) {
        return NULL;
    }
    return metrics->register_instrument(g_host->host_state, &descriptor, &g_histogram);
}

static void drop(void *state) { (void)state; }

static OvStoragePlugin_FfiStatus create_backend(
    void *state, const OvStoragePlugin_CreateBackendRequest *request,
    OvStoragePlugin_LayerHandle *out, OvStoragePlugin_Error **error)
{
    (void)state;
    (void)request;
    memset(out, 0, sizeof(*out));
    *error = NULL;
    return OvStoragePlugin_FFI_STATUS_ERR;
}

static const OvStoragePlugin_PluginVTableV1 g_vtable = {
    .struct_size = sizeof(OvStoragePlugin_PluginVTableV1),
    .abi_version = OVSTORAGE_PLUGIN_ABI_VERSION,
    .drop = drop,
    .create_backend = create_backend,
};

static const OvStoragePlugin_LayerKindDescriptor g_descriptor = {
    .struct_size = sizeof(OvStoragePlugin_LayerKindDescriptor),
    .layer_type = OvStoragePlugin_LayerType_Backend,
    .kind = {g_kind, sizeof("cc-plugin-metrics-fixture") - 1},
    .display_name = {g_name, sizeof("C plugin metrics fixture") - 1},
};

OVC_TEST_EXPORT const OvStoragePlugin_PluginManifestV1 ovstorage_plugin_manifest_v1 = {
    .struct_size = sizeof(OvStoragePlugin_PluginManifestV1),
    .abi_version = OVSTORAGE_PLUGIN_ABI_VERSION,
    .name = "ovstorage-c-plugin-metrics-fixture",
    .version = "0.0.0",
    .test_only = true,
};

OVC_TEST_EXPORT OvStoragePlugin_PluginInitResultV1
ovstorage_plugin_init_v1(const OvStoragePlugin_HostCallbacks *host)
{
    OvStoragePlugin_PluginInitResultV1 result;

    g_host = host;
    memset(&result, 0, sizeof(result));
    result.struct_size = sizeof(result);
    result.abi_version = OVSTORAGE_PLUGIN_ABI_VERSION;
    result.plugin_state = &g_plugin_state;
    result.plugin_vtable = &g_vtable;
    result.kinds = &g_descriptor;
    result.kind_count = 1;
    return result;
}

OVC_TEST_EXPORT OvStoragePlugin_Error *ovstorage_test_plugin_metrics_emit(void)
{
    const OvStoragePlugin_HostMetricsSinkV1 *metrics = metrics_table();
    OvStoragePlugin_MetricLabelV1 label = {{"outcome", 7}, {"ok", 2}};
    OvStoragePlugin_Error *error = register_all();
    if (error != NULL) {
        return error;
    }
    if (metrics != NULL) {
        if (metrics->add != NULL) {
            metrics->add(g_host->host_state, g_counter, 2.0, &label, 1, NULL);
        }
        if (metrics->observe != NULL) {
            metrics->observe(g_host->host_state, g_histogram, 0.25, &label, 1, NULL);
        }
    }
    return NULL;
}

OVC_TEST_EXPORT OvStoragePlugin_Error *ovstorage_test_plugin_metrics_add(double value)
{
    const OvStoragePlugin_HostMetricsSinkV1 *metrics = metrics_table();
    OvStoragePlugin_MetricLabelV1 label = {{"outcome", 7}, {"ok", 2}};
    OvStoragePlugin_Error *error = register_counter();
    if (error != NULL) {
        return error;
    }
    if (metrics != NULL && metrics->add != NULL) {
        metrics->add(g_host->host_state, g_counter, value, &label, 1, NULL);
    }
    return NULL;
}

OVC_TEST_EXPORT OvStoragePlugin_Error *ovstorage_test_plugin_metrics_register_conflict(void)
{
    const OvStoragePlugin_HostMetricsSinkV1 *metrics = metrics_table();
    uint64_t instrument = 0;
    const OvStoragePlugin_InstrumentDescriptorV1 descriptor = {
        sizeof(OvStoragePlugin_InstrumentDescriptorV1),
        {"ovstorage.test.requests", sizeof("ovstorage.test.requests") - 1},
        OvStoragePlugin_InstrumentKindV1_Histogram,
        {"s", 1},
        {"requests handled by the fixture", sizeof("requests handled by the fixture") - 1},
        &g_advice
    };
    if (metrics == NULL || metrics->register_instrument == NULL) {
        return NULL;
    }
    return metrics->register_instrument(g_host->host_state, &descriptor, &instrument);
}

OVC_TEST_EXPORT void ovstorage_test_plugin_metrics_handles(uint64_t *counter, uint64_t *histogram)
{
    *counter = g_counter;
    *histogram = g_histogram;
}
