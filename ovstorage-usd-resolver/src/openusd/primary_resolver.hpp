// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "ovstorage_usd_resolver/openusd_context.hpp"

#include <pxr/pxr.h>
#include <pxr/usd/ar/resolver.h>

#include <memory>
#include <string>
#include <string_view>

namespace ovstorage::usd_resolver::detail
{

enum class NoStorageCause { NoDefault, BoundContextWithoutStorage };

// Look up the serving storage once and, on refusal, capture the cause from the same lookup.
std::shared_ptr<ResolverStorage> storageForRead(const OpenUsdResolverContext* context, NoStorageCause* cause);
void postNoStorageDiagnostic(NoStorageCause cause, std::string_view identifier);
void postNoRouteDiagnostic(std::string_view identifier);

// Creates the internal routed engine owned by the chained primary resolver.
std::unique_ptr<PXR_NS::ArResolver> createRoutedResolver();

// Keep a handled miss quiet while resolving through the selected resolver.
PXR_NS::ArResolvedPath resolveForExistenceCheck(const PXR_NS::ArResolver& resolver, const std::string& assetPath);

} // namespace ovstorage::usd_resolver::detail
