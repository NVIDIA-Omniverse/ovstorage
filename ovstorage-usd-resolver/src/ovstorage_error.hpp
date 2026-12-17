// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include "ovstorage_usd_resolver/storage_bridge.hpp"
#include "ovstorage_cxx17.hpp"

namespace ovstorage::usd_resolver::detail
{

inline StorageErrorCode mapOvstorageError(const ovstorage_cxx17::Status& status)
{
    switch (status.code)
    {
        case OVSTORAGE_STATUS_NOT_FOUND:
        {
            // The coarse status also includes configuration failures. Missing
            // identity is not evidence of object absence. code_name is empty
            // when the C error carried no name or a host omitted it.
            const auto& name = status.code_name;
            if (name == "NotFound")
                return StorageErrorCode::NotFound;
            if (name == "NotConfigured" || name == "NoRoute")
                return StorageErrorCode::Unsupported;
            return StorageErrorCode::BackendError;
        }
        case OVSTORAGE_STATUS_PERMISSION_DENIED:
            return StorageErrorCode::PermissionDenied;
        case OVSTORAGE_STATUS_UNSUPPORTED:
        case OVSTORAGE_STATUS_NO_ROUTE:
        case OVSTORAGE_STATUS_PLUGIN_REJECTED:
            return StorageErrorCode::Unsupported;
        case OVSTORAGE_STATUS_INVALID_ARGUMENT:
            return StorageErrorCode::InvalidArgument;
        case OVSTORAGE_STATUS_TRANSIENT:
        case OVSTORAGE_STATUS_RESOURCE_EXHAUSTED:
            return StorageErrorCode::Timeout;
        case OVSTORAGE_STATUS_INCOMPATIBLE_TYPE:
            return StorageErrorCode::AbiMismatch;
        case OVSTORAGE_STATUS_ALREADY_EXISTS:
        case OVSTORAGE_STATUS_PRECONDITION_FAILED:
        case OVSTORAGE_STATUS_CONFLICT:
        case OVSTORAGE_STATUS_OBJECT_MODIFIED:
            return StorageErrorCode::Conflict;
        case OVSTORAGE_STATUS_CANCELLED:
            return StorageErrorCode::Cancelled;
        // Partial completion, internal and future errors are not
        // absence or safely retryable failures. Even a Status carrying Ok must
        // not manufacture a successful result without its expected value.
        default:
            return StorageErrorCode::BackendError;
    }
}

} // namespace ovstorage::usd_resolver::detail
