// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

// Put CORE_API and OPENUSD_API on free functions and non-inline members.
// Put TYPE_VISIBLE between class/struct and the name of polymorphic or
// RTTI-compared classes. Never dllexport a class with std:: members.
// The concrete bridge is a static target for source builds only. HOST_API
// exposes host.hpp's exported-handle entry point from the OpenUSD plugin
// unless the caller links the static host target.
// TYPE_HIDDEN marks image-local types holding ovstorage_cxx17 wrapper members.
// The wrapper uses a hidden inline namespace; GCC warns when a default-visibility
// class holds one of its types.

#if defined(_WIN32)
#    if defined(OVS_USD_RESOLVER_CORE_EXPORTS)
#        define OVS_USD_RESOLVER_CORE_API __declspec(dllexport)
#    else
#        define OVS_USD_RESOLVER_CORE_API __declspec(dllimport)
#    endif
#    if defined(OVS_USD_RESOLVER_OPENUSD_EXPORTS)
#        define OVS_USD_RESOLVER_OPENUSD_API __declspec(dllexport)
#    else
#        define OVS_USD_RESOLVER_OPENUSD_API __declspec(dllimport)
#    endif
#    define OVS_USD_RESOLVER_TYPE_VISIBLE
#    define OVS_USD_RESOLVER_TYPE_HIDDEN
#else
#    define OVS_USD_RESOLVER_CORE_API __attribute__((visibility("default")))
#    define OVS_USD_RESOLVER_OPENUSD_API __attribute__((visibility("default")))
#    define OVS_USD_RESOLVER_TYPE_VISIBLE __attribute__((visibility("default")))
#    define OVS_USD_RESOLVER_TYPE_HIDDEN __attribute__((visibility("hidden")))
#endif

#if defined(OVS_USD_RESOLVER_HOST_STATIC)
#    define OVS_USD_RESOLVER_HOST_API
#else
#    define OVS_USD_RESOLVER_HOST_API OVS_USD_RESOLVER_OPENUSD_API
#endif
