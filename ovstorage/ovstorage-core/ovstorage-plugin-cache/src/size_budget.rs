// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use ovstorage_cache::CacheOptions;

/// The layer's default eviction target in bytes (50 GiB).
pub const DEFAULT_BYTE_CACHE_MAX_BYTES: u64 = 53_687_091_200;

/// Hosts opening a cache for a `byte_cache` layer build its options here.
pub fn byte_cache_size_options(configured: Option<u64>) -> CacheOptions {
    CacheOptions {
        max_bytes: Some(configured.unwrap_or(DEFAULT_BYTE_CACHE_MAX_BYTES)),
        max_bytes_defaulted: configured.is_none(),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ByteCacheWrapperFactory;
    use ovstorage_layer::WrapperFactory;
    #[test]
    fn resolver_supplies_the_default_only_when_none_is_configured() {
        assert_eq!(DEFAULT_BYTE_CACHE_MAX_BYTES, 53_687_091_200);
        for configured in [None, Some(7), Some(0), Some(53_687_091_200)] {
            assert_eq!(
                byte_cache_size_options(configured),
                CacheOptions {
                    max_bytes: Some(configured.unwrap_or(53_687_091_200)),
                    max_bytes_defaulted: configured.is_none(),
                    ..Default::default()
                }
            );
        }
    }
    #[test]
    fn descriptor_help_names_the_default() {
        let field = ByteCacheWrapperFactory::default()
            .descriptor()
            .config_schema
            .into_iter()
            .find(|f| f.key == "max_bytes")
            .unwrap();
        assert!(field.default.is_none());
        assert!(
            field
                .help
                .unwrap()
                .contains(&DEFAULT_BYTE_CACHE_MAX_BYTES.to_string())
        );
    }
}
