// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Host-owned content-cache keys and descriptor eligibility.

use crate::ConfigField;

/// cbindgen:ignore
/// Host-supplied forward-proxy URL.
pub const URL_KEY: &str = "content_cache_url";
/// cbindgen:ignore
/// Host-supplied proxy TLS verification policy.
pub const TLS_VERIFY_KEY: &str = "content_cache_tls_verify";

/// Whether a field belongs to the host content-cache policy.
pub fn is_host_owned_key(key: &str) -> bool {
    matches!(key, URL_KEY | TLS_VERIFY_KEY)
}

/// Whether a descriptor opts into the complete content-cache policy.
pub fn declares_fields(schema: &[ConfigField]) -> bool {
    [URL_KEY, TLS_VERIFY_KEY]
        .iter()
        .all(|key| schema.iter().any(|field| field.key == *key))
}
