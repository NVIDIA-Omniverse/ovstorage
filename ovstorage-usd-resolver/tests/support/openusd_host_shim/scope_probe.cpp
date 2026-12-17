// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "ovstorage_usd_resolver/configuration.hpp"
#include "ovstorage_usd_resolver/openusd_context.hpp"

#if defined(_WIN32)
#define OVS_TEST_SCOPE_API extern "C" __declspec(dllexport)
#else
#define OVS_TEST_SCOPE_API extern "C" __attribute__((visibility("default")))
#endif

namespace ovsr = ovstorage::usd_resolver;

OVS_TEST_SCOPE_API int ovs_test_scope_probe_scope(void)
{
    return static_cast<int>(ovsr::getDefaultResolverStorageScope());
}

OVS_TEST_SCOPE_API int ovs_test_scope_probe_has_default(void)
{
    return ovsr::getDefaultResolverStorage() != nullptr;
}

OVS_TEST_SCOPE_API int ovs_test_scope_probe_verifies_existence(void)
{
    const auto storage = ovsr::getDefaultResolverStorage();
    return storage && storage->resolveVerifiesExistence();
}

OVS_TEST_SCOPE_API void ovs_test_scope_probe_set_wait_hook(const ovsr::BlockingWaitHook* hook)
{
    ovsr::setBlockingWaitHook(hook ? *hook : ovsr::BlockingWaitHook{});
}
