// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#![doc = include_str!("../README.md")]

use ovstorage_plugin::*;

mod alias;
mod copy_rename_fallback;
mod hide;
mod retry;
mod router;

pub use alias::{AliasRules, AliasWrapperFactory};
pub use copy_rename_fallback::{CopyRenameFallbackWrapperFactory, MAX_BUFFERED_TRANSFER_BYTES};
pub use hide::HideWrapperFactory;
pub use retry::RetryWrapperFactory;
pub use router::RouterFactoryImpl;

pub const ROUTER_KIND: &str = "router";
pub const COPY_RENAME_FALLBACK_KIND: &str = "copy_rename_fallback";
pub const ALIAS_KIND: &str = "alias";
pub const HIDE_KIND: &str = "hide";
pub const RETRY_KIND: &str = "retry";

pub const ALIAS_TO_METADATA_KEY: &str = "org.omniverse.ovstorage/alias-to";

pub(crate) mod layers {
    pub(crate) use crate::{
        ALIAS_KIND, ALIAS_TO_METADATA_KEY, COPY_RENAME_FALLBACK_KIND, HIDE_KIND, RETRY_KIND,
        descriptor,
    };
}

pub(crate) mod routing {
    pub(crate) use ovstorage_plugin::routing::fresh_id;
}

pub(crate) fn descriptor(
    kind: impl Into<String>,
    layer_type: LayerType,
    accepts_connections: bool,
) -> LayerKindDescriptor {
    let kind = kind.into();
    LayerKindDescriptor {
        display_name: kind.clone(),
        kind,
        layer_type,
        description: None,
        config_schema: Vec::new(),
        credential_schema: Vec::new(),
        credential_methods: Vec::new(),
        icon: None,
        accepts_connections,
        auth_capable: false,
        // The layers this crate registers own no storage, so none of them can
        // carry a write's `user_metadata`.
        supports_user_metadata: false,
    }
}

/// One [`ConfigField`] a wrapper in this crate declares. A host refuses a layer
/// config key its kind does not declare, so every key a factory here reads has
/// one of these in its descriptor.
pub(crate) fn config_field(
    key: &str,
    display_name: &str,
    kind: ConfigFieldKind,
    help: &str,
) -> ConfigField {
    ConfigField {
        key: key.to_string(),
        display_name: display_name.to_string(),
        kind,
        required: false,
        default: None,
        help: Some(help.to_string()),
        example: None,
        group: None,
        advanced: false,
    }
}

pub(crate) fn config_u64(value: &ConfigValue, key: &str) -> Result<u64> {
    match value {
        ConfigValue::Int(value) if *value >= 0 => Ok(*value as u64),
        _ => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("layer config `{key}` must be a non-negative integer"),
        )),
    }
}
