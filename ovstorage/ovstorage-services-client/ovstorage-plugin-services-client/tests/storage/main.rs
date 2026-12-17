// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Storage client discovery, identity and requests against local services.

#[path = "../support/mod.rs"]
mod support;

mod auth_root_readiness;
mod direct_endpoint;
mod discovery_auth_status;
mod fake_storage_objects;
mod list_backed_stat;
mod overload_retry;
mod product_identity;
mod redirect_identity;
