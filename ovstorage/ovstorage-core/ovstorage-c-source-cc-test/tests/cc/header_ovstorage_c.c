/* SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
 * SPDX-License-Identifier: Apache-2.0
 */

/*
 * Header-conformance gate: this translation unit includes exactly one
 * shipped header before the alias checks.  A header that stops compiling as
 * standalone C99 fails this crate's build instead of the first
 * downstream consumer's.  tests/roundtrip.rs calls the probe so the
 * object is pulled into the link on every target.
 */

#include "ovstorage.h"
#include "original_names.h"

int ovstorage_c_source_header_ovstorage_c(void);

static bool accept_metric(void *sink_state, uint64_t instrument,
                          const OvStoragePlugin_InstrumentDescriptorV1 *descriptor)
{
    (void)sink_state;
    (void)descriptor;
    return instrument != 0 ? true : false;
}

int ovstorage_c_source_header_ovstorage_c(void)
{
    /* A caller can mix the two spellings, including function pointers and
     * the original struct tag, without adapters or a second set of symbols. */
    struct OvStorage_Stack *(*create)(void) = ovstorage_stack_create;
    void (*destroy)(ovstorage_stack_t *) = ovstorage_destroy_stack;
    ovstorage_status_t status = OvStorage_Status_Ok;
    ovstorage_plugin_metrics_sink_t sink = {0};
    OvStoragePlugin_InstrumentDescriptorV1 descriptor = {0};
    bool accepted;
    bool refused;

    if (create != ovstorage_create_stack || destroy != ovstorage_stack_destroy ||
        status != OVSTORAGE_STATUS_OK) {
        return 1;
    }
    sink.struct_size = sizeof(sink);
    sink.register_instrument = accept_metric;
    accepted = sink.register_instrument(NULL, 1, &descriptor);
    refused = sink.register_instrument(NULL, 0, &descriptor);
    return original_names_match() && sizeof(OvStorage_Error) != 0 && accepted && !refused ? 0 : 1;
}
