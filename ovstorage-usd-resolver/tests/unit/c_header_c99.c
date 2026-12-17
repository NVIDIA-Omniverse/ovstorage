// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "ovstorage_usd_resolver/ovstorage_usd_resolver.h"

#include <string.h>

/* A negative array bound fails compilation in C99. */
#define CHECK_VALUE(name, value) \
    typedef char check_##name[(OVS_USD_RESOLVER_##name == (value) && \
                               OVSTORAGE_USD_RESOLVER_##name == (value)) ? 1 : -1]
CHECK_VALUE(API_VERSION, 1);
CHECK_VALUE(OK, 0);
CHECK_VALUE(INVALID_ARGUMENT, 1);
CHECK_VALUE(NOT_FOUND, 2);
CHECK_VALUE(BUILD_MISMATCH, 3);
CHECK_VALUE(TWO_OPENUSD, 4);
CHECK_VALUE(ABI_MISMATCH, 5);
CHECK_VALUE(LATE, 6);
CHECK_VALUE(ALREADY_INITIALIZED, 7);
CHECK_VALUE(LEASES_LIVE, 8);
CHECK_VALUE(INTERNAL, 99);

void check_c_api_signatures(void)
{
    uint32_t (*version)(void) = ovstorage_usd_resolver_api_version;
    ovstorage_usd_resolver_status_t (*initialize)(void*, const char*) = ovstorage_usd_resolver_initialize;
    ovstorage_usd_resolver_status_t (*shutdown)(int32_t*) = ovstorage_usd_resolver_shutdown;
    const char* (*last_error)(void) = ovstorage_usd_resolver_last_error;
    uint32_t (*get_version)(void) = ovstorage_usd_resolver_get_api_version;
    const char* (*get_last_error)(void) = ovstorage_usd_resolver_get_last_error;
    (void)get_version;
    (void)get_last_error;
    (void)version;
    (void)initialize;
    (void)shutdown;
    (void)last_error;
}

int main(void)
{
    const char* message;
    if (ovstorage_usd_resolver_get_api_version() != OVSTORAGE_USD_RESOLVER_API_VERSION ||
        ovstorage_usd_resolver_get_api_version() != ovstorage_usd_resolver_api_version())
        return 1;
    if (ovstorage_usd_resolver_initialize(NULL, NULL) != OVSTORAGE_USD_RESOLVER_INVALID_ARGUMENT)
        return 2;
    message = ovstorage_usd_resolver_get_last_error();
    if (!message || !*message || strcmp(message, ovstorage_usd_resolver_last_error()) != 0)
        return 3;
    return 0;
}
