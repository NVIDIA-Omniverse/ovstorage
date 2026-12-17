// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ovstorage::ext::LayerExt;
use ovstorage::{
    ByteRange, Error, ErrorCode, EtagStrength, InfoFields, ListOptions, ObjectInfo, ReadOptions,
    StatOptions,
};
use rmcp::ErrorData;
use rmcp::handler::server::wrapper::Parameters;
use rmcp::model::CallToolResult;
use rmcp::{tool, tool_router};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::error_wrap::library_result_to_tool_result;
use crate::server::OvstorageServer;

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CapabilitiesParams {
    pub prefix: String,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct CapabilitiesResult {
    pub supports_if_match_write: bool,
    pub supports_no_overwrite_write: bool,
    pub supports_overwrite: bool,
    pub supports_native_metadata_patch: bool,
    pub supports_metadata_rewrite_emulation: bool,
    pub writes_are_atomic: bool,
    pub supports_copy: bool,
    pub supports_rename: bool,
    pub supports_server_side_copy: bool,
    pub supports_server_side_rename: bool,
    pub supports_atomic_rename: bool,
    pub has_real_directories: bool,
    pub supports_list: bool,
    pub wants_list_backed_stat: bool,
    pub supports_recursive_list: bool,
    pub populates_subdirectory_metadata: bool,
    pub supports_version_listing: bool,
    pub populates_effective_permissions_on_stat: bool,
    pub supports_access_check: bool,
    pub supports_watch_directory: bool,
    pub supports_if_match_delete: bool,
    pub watch_directory_max_lag_ms: Option<u128>,
    pub redirect_size_threshold: Option<u64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct StatParams {
    pub address: String,
    /// Request size, modification time, etag, permissions and last writer.
    #[serde(default)]
    pub full_metadata: bool,
    /// Pay for the version lookup so `versioned_address` is populated where
    /// it is not free.
    #[serde(default)]
    pub versioned_address: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct StatResult {
    pub address: String,
    /// Canonical snake-case [`ovstorage::ObjectKind`]: `file`,
    /// `directory`, `directory_marker`, or `directory_inferred`.
    /// Matches the REST `kind` field on `ObjectInfoResponse` exactly.
    pub kind: String,
    pub size: Option<u64>,
    pub mtime_unix_nanos: Option<i128>,
    pub etag: Option<String>,
    pub etag_strength: Option<String>,
    pub version: Option<String>,
    /// Address that names this version of the object (a pin, not an
    /// identity). On a `stat` answer, `null` means the backend does not
    /// version it, or the caller did not ask and the answer was not free. A
    /// write or copy result may carry the pin of the version that operation
    /// created; `null` there means only that the result supplies no known
    /// pin. It does not establish that the object is unversioned, and a
    /// later `stat` reports the version current at that time, which another
    /// writer may have created.
    pub versioned_address: Option<String>,
    pub user_metadata: serde_json::Map<String, serde_json::Value>,
    pub system_metadata: serde_json::Map<String, serde_json::Value>,
    pub modified_by: Option<String>,
}

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ListParams {
    pub prefix: String,
    #[serde(default)]
    pub recursive: bool,
    /// Upper bound on the entries collected into one result. Defaults to
    /// 1000. When the directory holds more, the result carries `truncated:
    /// true`; there is no continuation token, so narrow the prefix or turn
    /// off `recursive` to see the rest.
    pub max_results: Option<u32>,
    /// Request size, modification time, etag, permissions and last writer.
    #[serde(default)]
    pub full_metadata: bool,
    /// Pay for the version lookup so every item carries `versioned_address`
    /// where it is not free.
    #[serde(default)]
    pub versioned_address: bool,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ListEntry {
    pub kind: String,
    pub address: String,
    pub size: Option<u64>,
    pub mtime_unix_nanos: Option<i128>,
    pub etag: Option<String>,
    pub etag_strength: Option<String>,
    pub version: Option<String>,
    /// Address that names this version of the object (a pin, not an
    /// identity); `null` when absent.
    pub versioned_address: Option<String>,
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ListResult {
    pub items: Vec<ListEntry>,
    /// `true` when the directory holds more entries than `max_results`
    /// allowed into `items`. A truncated listing is not the whole directory.
    pub truncated: bool,
}

/// Entries collected by `ovstorage_list` when the caller sets no bound.
pub const DEFAULT_LIST_MAX_RESULTS: u32 = 1000;

#[derive(Debug, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadParams {
    pub address: String,
    pub max_bytes: u64,
    pub if_match: Option<String>,
    pub range_start: Option<u64>,
    pub range_end: Option<u64>,
}

/// JSON tagged-union for destination-existence preconditions on
/// `write` / `copy` / `move`. Mirrors the SPI enum
/// [`ovstorage::IfDestExists`] verbatim:
///
/// - `{"kind": "overwrite"}` — clobber unconditionally (default if omitted).
/// - `{"kind": "fail"}` — refuse to overwrite (`AlreadyExists` if present).
/// - `{"kind": "match_etag", "etag": "<s>"}` — overwrite only when the
///   destination's current etag matches `<s>` (`PreconditionFailed`
///   otherwise).
#[derive(Clone, Debug, Default, Deserialize, JsonSchema)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum IfDestExistsInput {
    #[default]
    Overwrite,
    Fail,
    MatchEtag {
        etag: String,
    },
}

impl From<IfDestExistsInput> for ovstorage::IfDestExists {
    fn from(value: IfDestExistsInput) -> Self {
        match value {
            IfDestExistsInput::Overwrite => Self::Overwrite,
            IfDestExistsInput::Fail => Self::Fail,
            IfDestExistsInput::MatchEtag { etag } => Self::MatchEtag(etag),
        }
    }
}

#[derive(Debug, Serialize, JsonSchema)]
pub struct ReadResult {
    pub data_base64: String,
    pub info: StatResult,
}

#[tool_router(router = read_tool_router, vis = "pub(crate)")]
impl OvstorageServer {
    #[tool(description = "Return capability bits for the backend serving `prefix`.")]
    pub async fn ovstorage_capabilities(
        &self,
        Parameters(params): Parameters<CapabilitiesParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let outcome = async {
            let prefix = ovstorage::address::parse(&params.prefix)?;
            let caps = self.stack().capabilities_for(&prefix, None).await?;
            Ok(CapabilitiesResult {
                supports_if_match_write: caps.supports_if_match_write,
                supports_no_overwrite_write: caps.supports_no_overwrite_write,
                supports_overwrite: true,
                supports_native_metadata_patch: caps.supports_native_metadata_patch,
                supports_metadata_rewrite_emulation: caps.supports_metadata_rewrite_emulation,
                writes_are_atomic: caps.writes_are_atomic,
                supports_copy: caps.supports_copy,
                supports_rename: caps.supports_rename,
                supports_server_side_copy: caps.supports_server_side_copy,
                supports_server_side_rename: caps.supports_server_side_rename,
                supports_atomic_rename: caps.supports_atomic_rename,
                has_real_directories: caps.has_real_directories,
                supports_list: caps.supports_list,
                wants_list_backed_stat: caps.wants_list_backed_stat,
                supports_recursive_list: caps.supports_recursive_list,
                populates_subdirectory_metadata: caps.populates_subdirectory_metadata,
                supports_version_listing: caps.supports_version_listing,
                populates_effective_permissions_on_stat: caps
                    .populates_effective_permissions_on_stat,
                supports_access_check: caps.supports_access_check,
                supports_watch_directory: caps.supports_watch_directory,
                supports_if_match_delete: caps.supports_if_match_delete,
                watch_directory_max_lag_ms: caps.watch_directory_max_lag.map(|d| d.as_millis()),
                redirect_size_threshold: caps.redirect_size_threshold,
            })
        }
        .await;
        library_result_to_tool_result("ovstorage_capabilities", outcome)
    }

    #[tool(description = "Return object metadata for `address`.")]
    pub async fn ovstorage_stat(
        &self,
        Parameters(params): Parameters<StatParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let outcome = async {
            let addr = ovstorage::address::parse(&params.address)?;
            let info = self
                .stack()
                .stat(
                    addr,
                    StatOptions {
                        fields: InfoFields::from_legacy_full_metadata(params.full_metadata),
                        versioned_address: params.versioned_address,
                    },
                    None,
                )
                .await?;
            Ok(info_to_result(info))
        }
        .await;
        library_result_to_tool_result("ovstorage_stat", outcome)
    }

    #[tool(
        description = "List up to `max_results` entries under `prefix` (default 1000); `truncated` reports when the directory holds more."
    )]
    pub async fn ovstorage_list(
        &self,
        Parameters(params): Parameters<ListParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let outcome = async {
            let prefix = ovstorage::address::parse(&params.prefix)?;
            let max_entries = params.max_results.unwrap_or(DEFAULT_LIST_MAX_RESULTS) as usize;
            let listing = self
                .stack()
                .list_collect(
                    prefix,
                    ListOptions {
                        recursive: params.recursive,
                        fields: InfoFields::from_legacy_full_metadata(params.full_metadata),
                        versioned_address: params.versioned_address,
                    },
                    max_entries,
                    None,
                )
                .await?;
            Ok(ListResult {
                items: listing.items.into_iter().map(info_to_list_entry).collect(),
                truncated: listing.truncated,
            })
        }
        .await;
        library_result_to_tool_result("ovstorage_list", outcome)
    }

    #[tool(description = "Read bytes from `address`, capped by required `max_bytes`.")]
    pub async fn ovstorage_read(
        &self,
        Parameters(params): Parameters<ReadParams>,
    ) -> Result<CallToolResult, ErrorData> {
        let outcome = async {
            let addr = ovstorage::address::parse(&params.address)?;
            let opts = ReadOptions {
                if_match: params.if_match,
                range: read_range(params.range_start, params.range_end)?,
                max_bytes: Some(params.max_bytes),
            };
            let (bytes, info) = self.stack().read_bytes(addr, opts, None).await?;
            Ok(ReadResult {
                data_base64: B64.encode(bytes),
                info: info_to_result(info),
            })
        }
        .await;
        library_result_to_tool_result("ovstorage_read", outcome)
    }
}

pub fn info_to_result(info: ObjectInfo) -> StatResult {
    StatResult {
        address: info.address.to_string(),
        kind: info.kind.as_str().to_string(),
        size: info.size,
        mtime_unix_nanos: info.mtime.and_then(system_time_to_unix_nanos),
        etag: info.etag,
        etag_strength: etag_strength_to_result(info.etag_strength),
        version: info.version,
        versioned_address: info.versioned_address.map(|url| url.to_string()),
        user_metadata: map_to_json(info.user_metadata),
        system_metadata: map_to_json(info.system_metadata),
        modified_by: info.modified_by,
    }
}

fn info_to_list_entry(info: ObjectInfo) -> ListEntry {
    ListEntry {
        kind: info.kind.as_str().to_string(),
        address: info.address.to_string(),
        size: info.size,
        mtime_unix_nanos: info.mtime.and_then(system_time_to_unix_nanos),
        etag: info.etag,
        etag_strength: etag_strength_to_result(info.etag_strength),
        version: info.version,
        versioned_address: info.versioned_address.map(|url| url.to_string()),
    }
}

fn etag_strength_to_result(strength: EtagStrength) -> Option<String> {
    match strength {
        EtagStrength::Unspecified => None,
        EtagStrength::Strong => Some("strong".to_owned()),
        EtagStrength::Weak => Some("weak".to_owned()),
    }
}

fn read_range(start: Option<u64>, end: Option<u64>) -> ovstorage::Result<Option<ByteRange>> {
    match (start, end) {
        (None, None) => Ok(None),
        (Some(start), end_inclusive) => {
            if let Some(end) = end_inclusive
                && end < start
            {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    "range_end must be greater than or equal to range_start",
                ));
            }
            Ok(Some(ByteRange {
                start,
                end_inclusive,
            }))
        }
        (None, Some(_)) => Err(Error::new(
            ErrorCode::InvalidArgument,
            "range_end requires range_start",
        )),
    }
}

fn map_to_json(
    map: Option<std::collections::HashMap<String, String>>,
) -> serde_json::Map<String, serde_json::Value> {
    map.unwrap_or_default()
        .into_iter()
        .map(|(key, value)| (key, serde_json::Value::String(value)))
        .collect()
}

fn system_time_to_unix_nanos(value: std::time::SystemTime) -> Option<i128> {
    value
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|duration| i128::try_from(duration.as_nanos()).ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stat_and_list_decode_the_legacy_metadata_flag() {
        let legacy_fields = InfoFields::SIZE
            | InfoFields::MTIME
            | InfoFields::ETAG
            | InfoFields::PERMISSIONS
            | InfoFields::MODIFIED_BY;
        for (value, expected) in [
            (None, InfoFields::empty()),
            (Some(false), InfoFields::empty()),
            (Some(true), legacy_fields),
        ] {
            let mut stat = serde_json::json!({"address": "file:///tmp/x"});
            let mut list = serde_json::json!({"prefix": "file:///tmp"});
            if let Some(value) = value {
                stat["full_metadata"] = value.into();
                list["full_metadata"] = value.into();
            }
            let stat: StatParams = serde_json::from_value(stat).unwrap();
            let list: ListParams = serde_json::from_value(list).unwrap();
            assert_eq!(
                InfoFields::from_legacy_full_metadata(stat.full_metadata),
                expected
            );
            assert_eq!(
                InfoFields::from_legacy_full_metadata(list.full_metadata),
                expected
            );
        }
    }

    #[test]
    fn etag_strength_projects_to_mcp_values() {
        assert_eq!(
            etag_strength_to_result(EtagStrength::Strong).as_deref(),
            Some("strong")
        );
        assert_eq!(
            etag_strength_to_result(EtagStrength::Weak).as_deref(),
            Some("weak")
        );
        assert_eq!(etag_strength_to_result(EtagStrength::Unspecified), None);
    }

    #[test]
    fn stat_and_list_project_etag_strength() {
        fn info(strength: EtagStrength) -> ObjectInfo {
            ObjectInfo {
                address: ovstorage::Url::parse("test://mcp/object").unwrap(),
                kind: ovstorage::ObjectKind::File,
                etag: Some("validator".into()),
                etag_strength: strength,
                version: None,
                size: Some(1),
                mtime: None,
                checksums: ovstorage::ChecksumSet::default(),
                effective_permissions: None,
                system_metadata: None,
                user_metadata: None,
                modified_by: None,
                versioned_address: None,
            }
        }

        assert_eq!(
            info_to_result(info(EtagStrength::Weak))
                .etag_strength
                .as_deref(),
            Some("weak")
        );
        assert_eq!(
            info_to_list_entry(info(EtagStrength::Strong))
                .etag_strength
                .as_deref(),
            Some("strong")
        );
        assert_eq!(
            info_to_list_entry(info(EtagStrength::Unspecified)).etag_strength,
            None
        );
    }

    #[test]
    fn stat_and_list_project_versioned_address() {
        fn info(versioned_address: Option<&str>) -> ObjectInfo {
            ObjectInfo {
                address: ovstorage::Url::parse("test://mcp/object").unwrap(),
                kind: ovstorage::ObjectKind::File,
                etag: None,
                etag_strength: EtagStrength::Unspecified,
                version: None,
                size: Some(1),
                mtime: None,
                checksums: ovstorage::ChecksumSet::default(),
                effective_permissions: None,
                system_metadata: None,
                user_metadata: None,
                modified_by: None,
                versioned_address: versioned_address
                    .map(|pin| ovstorage::address::parse(pin).unwrap()),
            }
        }

        let pin = "test://mcp/object?versionId=v1";
        assert_eq!(
            info_to_result(info(Some(pin))).versioned_address.as_deref(),
            Some(pin)
        );
        assert_eq!(
            info_to_list_entry(info(Some(pin)))
                .versioned_address
                .as_deref(),
            Some(pin)
        );
        assert_eq!(info_to_result(info(None)).versioned_address, None);
        assert_eq!(info_to_list_entry(info(None)).versioned_address, None);
    }
}
