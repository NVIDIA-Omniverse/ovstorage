// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! HTTP-response parsing for Azure Blob and ADLS Gen2 endpoints.
//!
//! Three layers, all called from `backend.rs`:
//!
//! - [`parse_object_info`] reads the vendor-header surface returned by
//!   `Get Blob Properties` / `HEAD Blob` / `Put Blob` and packs it into the
//!   provider-neutral `ObjectInfo`. The header pinning lives in this module
//!   so a renamed Azure header surfaces as one diff in one file.
//! - [`parse_blob_list_xml`] parses the `EnumerationResults` XML from
//!   `List Blobs`, including `Blobs`, `BlobPrefixes`, and version metadata.
//! - [`parse_dfs_path_list_json`] parses the JSON from
//!   `Filesystem - List Paths` (ADLS Gen2 HNS).

use std::collections::HashMap;
use std::time::SystemTime;

use base64::Engine as _;
use ovstorage_plugin::{
    ChecksumAlgorithm, ChecksumSet, Error, ErrorCode, EtagStrength, ObjectInfo, ObjectKind, Result,
    SystemMetadata, Url, UserMetadata, address, normalize_optional_wire_etag, normalize_wire_etag,
};
use quick_xml::Reader;
use quick_xml::events::Event;
use serde::Deserialize;

/// Headers recorded under `system_metadata` even if no specific column pulls them out by name.
pub(crate) const SYSTEM_METADATA_HEADERS: &[&str] = &[
    "x-ms-blob-type",
    "x-ms-access-tier",
    "x-ms-archive-status",
    "x-ms-server-encrypted",
    "x-ms-encryption-key-sha256",
    "x-ms-encryption-scope",
    "x-ms-copy-status",
    "x-ms-copy-id",
    "x-ms-lease-state",
    "x-ms-lease-status",
    "x-ms-blob-content-encoding",
    "content-type",
    "cache-control",
];

/// HNS path-properties extras kept under `system_metadata` for HNS routes.
pub(crate) const HNS_SYSTEM_METADATA_HEADERS: &[&str] =
    &["x-ms-permissions", "x-ms-owner", "x-ms-group", "x-ms-acl"];

/// Build an `ObjectInfo` from response headers (case-insensitive); address is caller-provided.
pub(crate) fn parse_object_info(
    address: Url,
    headers: &HeaderMap,
    include_hns_headers: bool,
) -> Result<ObjectInfo> {
    let (etag, etag_strength) = normalize_optional_wire_etag(headers.first("etag"));
    let version = headers.first("x-ms-version-id").map(str::to_string);
    let size = headers.first("content-length").and_then(|s| s.parse().ok());
    let mtime = headers
        .first("last-modified")
        .and_then(|s| httpdate::parse_http_date(s).ok());

    let mut checksums = ChecksumSet::new();
    if let Some(b64) = headers.first("content-md5")
        && let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64.trim())
    {
        checksums.insert(ChecksumAlgorithm::md5(), bytes);
    }
    if let Some(b64) = headers.first("x-ms-blob-content-md5")
        && let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64.trim())
    {
        checksums.insert(ChecksumAlgorithm::md5(), bytes);
    }
    if let Some(b64) = headers.first("x-ms-content-crc64")
        && let Ok(bytes) = base64::engine::general_purpose::STANDARD.decode(b64.trim())
    {
        checksums.insert(ChecksumAlgorithm::new("crc64nvme")?, bytes);
    }

    let mut system_metadata: SystemMetadata = HashMap::new();
    for key in SYSTEM_METADATA_HEADERS {
        if let Some(value) = headers.first(key) {
            system_metadata.insert((*key).to_string(), value.to_string());
        }
    }
    if include_hns_headers {
        for key in HNS_SYSTEM_METADATA_HEADERS {
            if let Some(value) = headers.first(key) {
                system_metadata.insert((*key).to_string(), value.to_string());
            }
        }
    }

    let mut user_metadata: UserMetadata = HashMap::new();
    for (name, value) in headers.iter() {
        let lower = name.to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("x-ms-meta-") {
            // Azure docs say preserve original casing; most stacks lowercase, so this is best-effort.
            if !rest.is_empty() {
                user_metadata.insert(rest.to_string(), value.to_string());
            }
        }
    }

    // ADLS Gen2 (HNS) `getStatus` populates `x-ms-resource-type`
    // (`"directory"` or `"file"`) — native directory inodes carry an
    // authoritative kind on HEAD, so use it when present. Flat
    // Azure-Blob HEADs never set this header; in that case the kind
    // is decided by the caller after a marker-style probe (the
    // `stat` site stamps `DirectoryMarker` for trailing-slash hits).
    let kind = match headers.first("x-ms-resource-type") {
        Some(value) if value.eq_ignore_ascii_case("directory") => ObjectKind::Directory,
        _ => ObjectKind::File,
    };
    Ok(ObjectInfo {
        etag_strength,
        address,
        kind,
        etag,
        version,
        size,
        mtime,
        checksums,
        effective_permissions: None,
        system_metadata: if system_metadata.is_empty() {
            None
        } else {
            Some(system_metadata)
        },
        user_metadata: if user_metadata.is_empty() {
            None
        } else {
            Some(user_metadata)
        },
        modified_by: None,
        versioned_address: None,
    })
}

/// Normalize an etag from an Azure list-response body.
///
/// Azure serializes the typed `Etag` / `etag` members in List Blobs XML and
/// List Paths JSON without the quotes required by an HTTP `ETag` header. The
/// member's schema still identifies it as Azure's strong object validator, so
/// a nonempty bare value is `Strong` at this provider-specific boundary. Raw
/// HTTP headers continue to use [`normalize_wire_etag`] directly and therefore
/// leave a nonconformant bare value `Unspecified`.
fn normalize_azure_list_etag(raw: &str) -> (String, EtagStrength) {
    let trimmed = raw.trim();
    let (etag, strength) = normalize_wire_etag(trimmed);
    let strength = if strength == EtagStrength::Unspecified
        && !etag.is_empty()
        && !trimmed.starts_with('"')
        && !trimmed.ends_with('"')
    {
        EtagStrength::Strong
    } else {
        strength
    };
    (etag, strength)
}

/// Case-insensitive header lookup that preserves insertion order.
#[derive(Default, Debug, Clone)]
pub(crate) struct HeaderMap {
    entries: Vec<(String, String)>,
}

impl HeaderMap {
    pub fn new() -> Self {
        Self::default()
    }

    #[allow(dead_code)]
    pub fn from_pairs<I, K, V>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let mut map = Self::new();
        for (name, value) in pairs {
            map.insert(name.as_ref(), value.as_ref());
        }
        map
    }

    pub fn insert(&mut self, name: &str, value: &str) {
        self.entries.push((name.to_string(), value.to_string()));
    }

    pub fn first(&self, name: &str) -> Option<&str> {
        let needle = name.to_ascii_lowercase();
        self.entries
            .iter()
            .find(|(n, _)| n.to_ascii_lowercase() == needle)
            .map(|(_, v)| v.as_str())
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries.iter().map(|(n, v)| (n.as_str(), v.as_str()))
    }
}

/// Result of parsing `EnumerationResults`.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ParsedBlobList {
    pub items: Vec<BlobListEntry>,
    pub prefixes: Vec<String>,
    pub next_marker: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct BlobListEntry {
    pub name: String,
    pub etag_strength: EtagStrength,
    pub etag: Option<String>,
    pub size: Option<u64>,
    pub last_modified: Option<SystemTime>,
    pub content_md5: Option<Vec<u8>>,
    pub content_type: Option<String>,
    pub user_metadata: UserMetadata,
    pub version_id: Option<String>,
    pub is_current_version: Option<bool>,
}

/// Hand-rolled `EnumerationResults` parser. `quick-xml` element-event mode handles
/// `Blobs/Blob/...` vs `Blobs/BlobPrefix` nesting that serde-derive doesn't capture cleanly.
pub(crate) fn parse_blob_list_xml(xml: &str) -> Result<ParsedBlobList> {
    let mut reader = Reader::from_str(xml);

    let mut out = ParsedBlobList::default();
    let mut path: Vec<String> = Vec::new();
    let mut current_blob: Option<BlobListEntry> = None;
    let mut text_buf: Vec<String> = Vec::new();

    loop {
        // Preserve whitespace and empty values in user metadata without
        // changing the parsing of Azure's property and pagination elements.
        let metadata_map =
            matches!(path.as_slice(), [.., blob, map] if blob == "Blob" && map == "Metadata");
        let metadata_value =
            matches!(path.as_slice(), [.., blob, map, _] if blob == "Blob" && map == "Metadata");
        reader.config_mut().trim_text(!metadata_value);
        reader.config_mut().expand_empty_elements = metadata_map;
        match reader.read_event() {
            Err(e) => {
                return Err(Error::new(
                    ErrorCode::Internal,
                    format!(
                        "failed to parse Azure blob list XML at position {}: {e}",
                        reader.buffer_position()
                    ),
                ));
            }
            Ok(Event::Eof) => break,
            Ok(Event::Start(start)) => {
                let name = std::str::from_utf8(start.name().as_ref())
                    .map_err(|_| invalid_xml("non-utf8 element name"))?
                    .to_string();
                if name == "Blob" && path.last().is_some_and(|parent| parent == "Blobs") {
                    current_blob = Some(BlobListEntry {
                        name: String::new(),
                        etag_strength: EtagStrength::Unspecified,
                        etag: None,
                        size: None,
                        last_modified: None,
                        content_md5: None,
                        content_type: None,
                        user_metadata: UserMetadata::new(),
                        version_id: None,
                        is_current_version: None,
                    });
                }
                path.push(name);
                text_buf.push(String::new());
            }
            Ok(Event::Text(text)) => {
                if let Some(top) = text_buf.last_mut() {
                    top.push_str(
                        text.unescape()
                            .map_err(|e| invalid_xml(&format!("escape error: {e}")))?
                            .as_ref(),
                    );
                }
            }
            Ok(Event::CData(text)) if metadata_value => {
                if let Some(top) = text_buf.last_mut() {
                    top.push_str(
                        std::str::from_utf8(&text)
                            .map_err(|_| invalid_xml("non-utf8 metadata value"))?,
                    );
                }
            }
            Ok(Event::End(end)) => {
                let name = std::str::from_utf8(end.name().as_ref())
                    .map_err(|_| invalid_xml("non-utf8 element name"))?
                    .to_string();
                let text = text_buf.pop().unwrap_or_default();
                if path.last().map(String::as_str) != Some(name.as_str()) {
                    return Err(invalid_xml("mismatched XML close tag"));
                }
                path.pop();

                match name.as_str() {
                    key if metadata_value => {
                        // Azure reports legacy invalid keys by name only.
                        if key != "x-ms-invalid-name"
                            && let Some(blob) = current_blob.as_mut()
                        {
                            blob.user_metadata.insert(key.to_ascii_lowercase(), text);
                        }
                    }
                    "NextMarker" if !text.is_empty() => {
                        out.next_marker = Some(text);
                    }
                    "Name" => {
                        // BlobPrefix/Name vs Blob/Name vs EnumerationResults/Name disambiguated by parent on stack.
                        if let Some(parent) = path.last() {
                            match parent.as_str() {
                                "Blob" => {
                                    if let Some(blob) = current_blob.as_mut() {
                                        blob.name = text;
                                    }
                                }
                                "BlobPrefix" => {
                                    out.prefixes.push(text);
                                }
                                _ => {}
                            }
                        }
                    }
                    "Etag" => {
                        if let Some(blob) = current_blob.as_mut() {
                            let (etag, strength) = normalize_azure_list_etag(&text);
                            blob.etag = Some(etag);
                            blob.etag_strength = strength;
                        }
                    }
                    "Last-Modified" => {
                        if let Some(blob) = current_blob.as_mut() {
                            blob.last_modified = httpdate::parse_http_date(&text).ok();
                        }
                    }
                    "Content-Length" => {
                        if let Some(blob) = current_blob.as_mut() {
                            blob.size = text.parse().ok();
                        }
                    }
                    "Content-MD5" => {
                        if let Some(blob) = current_blob.as_mut() {
                            blob.content_md5 = base64::engine::general_purpose::STANDARD
                                .decode(text.trim())
                                .ok();
                        }
                    }
                    "Content-Type" => {
                        if let Some(blob) = current_blob.as_mut() {
                            blob.content_type = Some(text);
                        }
                    }
                    "VersionId" => {
                        if let Some(blob) = current_blob.as_mut() {
                            blob.version_id = Some(text);
                        }
                    }
                    "IsCurrentVersion" => {
                        if let Some(blob) = current_blob.as_mut() {
                            blob.is_current_version = Some(text.eq_ignore_ascii_case("true"));
                        }
                    }
                    "Blob" => {
                        if let Some(blob) = current_blob.take() {
                            out.items.push(blob);
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }

    Ok(out)
}

fn invalid_xml(msg: &str) -> Error {
    Error::new(
        ErrorCode::Internal,
        format!("Azure blob list XML is malformed: {msg}"),
    )
}

/// Result of parsing the `Filesystem - List Paths` JSON returned by ADLS Gen2.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct ParsedPathList {
    pub paths: Vec<DfsPathEntry>,
    pub continuation: Option<String>,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct DfsPathEntry {
    pub name: String,
    pub is_directory: bool,
    pub etag_strength: EtagStrength,
    pub etag: Option<String>,
    pub size: Option<u64>,
    pub last_modified: Option<SystemTime>,
}

#[derive(Deserialize)]
struct RawPathList {
    paths: Vec<RawPath>,
}

#[derive(Deserialize)]
struct RawPath {
    name: String,
    #[serde(default)]
    #[serde(rename = "isDirectory")]
    is_directory: Option<String>,
    #[serde(default)]
    etag: Option<String>,
    #[serde(default, rename = "contentLength")]
    content_length: Option<serde_json::Value>,
    #[serde(default, rename = "lastModified")]
    last_modified: Option<String>,
}

/// Parse `Filesystem - List Paths` JSON. The continuation token arrives via the
/// `x-ms-continuation` response header (not in the body) and is plumbed in separately.
pub(crate) fn parse_dfs_path_list_json(
    body: &str,
    continuation: Option<String>,
) -> Result<ParsedPathList> {
    let raw: RawPathList = serde_json::from_str(body).map_err(|e| {
        Error::new(
            ErrorCode::Internal,
            format!("Azure ADLS Gen2 path list JSON is malformed: {e}"),
        )
    })?;
    let paths = raw
        .paths
        .into_iter()
        .map(|p| {
            let (etag, etag_strength) =
                p.etag
                    .as_deref()
                    .map_or((None, EtagStrength::Unspecified), |raw| {
                        let (etag, strength) = normalize_azure_list_etag(raw);
                        (Some(etag), strength)
                    });
            DfsPathEntry {
                name: p.name,
                is_directory: p
                    .is_directory
                    .map(|s| s.eq_ignore_ascii_case("true"))
                    .unwrap_or(false),
                etag_strength,
                etag,
                size: p.content_length.and_then(|value| match value {
                    serde_json::Value::Number(n) => n.as_u64(),
                    serde_json::Value::String(s) => s.parse().ok(),
                    _ => None,
                }),
                last_modified: p
                    .last_modified
                    .as_deref()
                    .and_then(|s| httpdate::parse_http_date(s).ok()),
            }
        })
        .collect();
    Ok(ParsedPathList {
        paths,
        continuation,
    })
}

/// Convert decoded `BlobListEntry`s into addressed `ObjectInfo`s.
/// `versions_requested` selects current entries from an `include=versions` page.
pub(crate) fn list_xml_to_object_infos(
    parsed: &ParsedBlobList,
    address_root: &Url,
    versions_requested: bool,
) -> Result<Vec<ObjectInfo>> {
    let mut items = Vec::new();
    let mut marker_addresses = std::collections::HashSet::new();
    for blob in &parsed.items {
        // Azure marks only the current version with IsCurrentVersion=true;
        // older versions omit that element. Filter before collecting marker
        // facts so a deleted marker cannot suppress a live BlobPrefix.
        // Entries without VersionId remain listable on unversioned containers
        // and when written before versioning was enabled.
        let current = if versions_requested {
            blob.is_current_version == Some(true) || blob.version_id.is_none()
        } else {
            blob.is_current_version != Some(false)
        };
        if !current {
            continue;
        }
        let Ok(blob_address) = address::join_relative(address_root, &blob.name) else {
            tracing::warn!(
                target: "ovstorage.azure.parse",
                plugin = "azure",
                key = %blob.name,
                "azure: blob name is not addressable as a URI path; omitted from listing",
            );
            continue;
        };
        let info = blob_to_object_info(blob, blob_address)?;
        if info.kind == ObjectKind::DirectoryMarker {
            marker_addresses.insert(info.address.as_str().to_string());
        }
        items.push(info);
    }
    for prefix in &parsed.prefixes {
        let Ok(address) = address::join_relative(address_root, prefix) else {
            tracing::warn!(
                target: "ovstorage.azure.parse",
                plugin = "azure",
                key = %prefix,
                "azure: prefix is not addressable as a URI path; omitted from listing",
            );
            continue;
        };
        if marker_addresses.contains(address.as_str()) {
            continue;
        }
        // Azure flat-blob `BlobPrefix` is the wire's `CommonPrefix` analogue —
        // there's no backing object, so tag the entry as `DirectoryInferred`.
        items.push(ObjectInfo {
            etag_strength: Default::default(),
            address,
            kind: ObjectKind::DirectoryInferred,
            etag: None,
            version: None,
            size: None,
            mtime: None,
            checksums: ChecksumSet::default(),
            effective_permissions: None,
            system_metadata: None,
            user_metadata: None,
            modified_by: None,
            versioned_address: None,
        });
    }
    Ok(items)
}

/// Convert a list of HNS path entries into addressed `ObjectInfo`s.
pub(crate) fn dfs_paths_to_object_infos(
    parsed: &ParsedPathList,
    address_root: &Url,
) -> Result<Vec<ObjectInfo>> {
    parsed
        .paths
        .iter()
        .filter_map(|path| {
            let Ok(address) = address::join_relative(address_root, &path.name) else {
                tracing::warn!(
                    target: "ovstorage.azure.parse",
                    plugin = "azure",
                    key = %path.name,
                    "azure: path name is not addressable as a URI path; omitted from listing",
                );
                return None;
            };
            // HNS reports real directory inodes via the filesystem path API; mark
            // `ObjectKind::Directory` so the host dispatcher skips the marker-fold pass.
            Some(Ok(ObjectInfo {
                etag_strength: path.etag_strength,
                address,
                kind: if path.is_directory {
                    ObjectKind::Directory
                } else {
                    ObjectKind::File
                },
                etag: path.etag.clone(),
                version: None,
                size: path.size,
                mtime: path.last_modified,
                checksums: ChecksumSet::default(),
                effective_permissions: None,
                system_metadata: None,
                user_metadata: None,
                modified_by: None,
                // The DFS path list carries no version id; HNS entries have
                // no pin.
                versioned_address: None,
            }))
        })
        .collect()
}

/// The pinned spelling of `addr` at `version_id`. Query and fragment are
/// rebuilt from the version id alone, so a caller's own pin re-spells to the
/// address the service's id produces.
pub(crate) fn version_address(addr: &Url, version_id: &str) -> Result<Url> {
    let mut base = addr.clone();
    base.set_query(None);
    base.set_fragment(None);
    address::with_query_pair(&base, "versionid", version_id)
}

pub(crate) fn blob_to_object_info(blob: &BlobListEntry, address: Url) -> Result<ObjectInfo> {
    let mut checksums = ChecksumSet::new();
    if let Some(md5) = &blob.content_md5 {
        checksums.insert(ChecksumAlgorithm::md5(), md5.clone());
    }
    let mut system_metadata: SystemMetadata = HashMap::new();
    if let Some(content_type) = &blob.content_type {
        system_metadata.insert("content-type".into(), content_type.clone());
    }
    let is_marker = blob.name.ends_with('/') && blob.size.unwrap_or(0) == 0;
    // A directory kind carries no pin; a File is pinned whenever the entry
    // carries a version id, which only an `include=versions` listing does.
    let versioned_address = if is_marker {
        None
    } else {
        blob.version_id
            .as_deref()
            .map(|version_id| version_address(&address, version_id))
            .transpose()?
    };
    Ok(ObjectInfo {
        etag_strength: blob.etag_strength,
        address,
        kind: if is_marker {
            ObjectKind::DirectoryMarker
        } else {
            ObjectKind::File
        },
        etag: blob.etag.clone(),
        version: blob.version_id.clone(),
        size: (!is_marker).then_some(blob.size).flatten(),
        mtime: blob.last_modified,
        checksums,
        effective_permissions: None,
        system_metadata: if system_metadata.is_empty() {
            None
        } else {
            Some(system_metadata)
        },
        user_metadata: (!blob.user_metadata.is_empty()).then(|| blob.user_metadata.clone()),
        modified_by: None,
        versioned_address,
    })
}

/// Build a pinned-address `ObjectInfo` from a parsed list entry (when XML carries `include=versions`).
/// Returns `None` for entries lacking a `versionid` since they can't be addressed via a query-pin.
pub(crate) fn blob_to_version_item(
    blob: &BlobListEntry,
    address_root: &Url,
) -> Result<Option<ObjectInfo>> {
    let Some(version_id) = blob.version_id.clone() else {
        return Ok(None);
    };
    let Ok(blob_address) = address::join_relative(address_root, &blob.name) else {
        // A version listing is a listing: omit the entry rather than failing
        // the page and hiding every other version with it. `None` is the skip
        // channel this function already has.
        tracing::warn!(
            target: "ovstorage.azure.parse",
            plugin = "azure",
            key = %blob.name,
            "azure: blob name is not addressable as a URI path; omitted from version listing",
        );
        return Ok(None);
    };
    let address = version_address(&blob_address, &version_id)?;
    let mut info = blob_to_object_info(blob, address)?;
    // A version item's address is already the pin.
    info.versioned_address = Some(info.address.clone());
    Ok(Some(info))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_lookup_is_case_insensitive() {
        let headers = HeaderMap::from_pairs([("Content-Length", "42"), ("ETag", "\"abc\"")]);
        assert_eq!(headers.first("content-length"), Some("42"));
        assert_eq!(headers.first("etag"), Some("\"abc\""));
        assert_eq!(headers.first("missing"), None);
    }

    #[test]
    fn parse_object_info_packs_etag_size_and_user_metadata() {
        let headers = HeaderMap::from_pairs([
            ("ETag", "\"0x8DBABCD\""),
            ("Content-Length", "1024"),
            ("Content-Type", "application/json"),
            ("Last-Modified", "Mon, 01 Jan 2024 00:00:00 GMT"),
            ("x-ms-version-id", "2024-01-01T00:00:00.0000000Z"),
            ("x-ms-meta-author", "Alice"),
            ("Content-MD5", "1B2M2Y8AsgTpgAmY7PhCfg=="),
        ]);
        let address = address::parse("azure://acct/container/blob").unwrap();
        let info = parse_object_info(address, &headers, false).unwrap();
        assert_eq!(info.etag.as_deref(), Some("0x8DBABCD"));
        assert_eq!(info.etag_strength, EtagStrength::Strong);
        assert_eq!(info.size, Some(1024));
        assert_eq!(
            info.version.as_deref(),
            Some("2024-01-01T00:00:00.0000000Z")
        );
        assert!(info.mtime.is_some());
        assert_eq!(
            info.system_metadata.unwrap()["content-type"],
            "application/json"
        );
        let metadata = info.user_metadata.unwrap();
        assert_eq!(metadata.get("author").map(String::as_str), Some("Alice"));
        assert!(info.checksums.get(&ChecksumAlgorithm::md5()).is_some());
    }

    #[test]
    fn parse_blob_list_xml_handles_prefixes_and_blobs() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<EnumerationResults ServiceEndpoint="https://acct.blob.core.windows.net/" ContainerName="container">
  <Prefix>logs/</Prefix>
  <Delimiter>/</Delimiter>
  <Blobs>
    <Blob>
      <Name>logs/2024-01-01.log</Name>
      <Properties>
        <Last-Modified>Mon, 01 Jan 2024 00:00:00 GMT</Last-Modified>
        <Etag>0x8DC0A</Etag>
        <Content-Length>500</Content-Length>
        <Content-Type>application/json</Content-Type>
        <Content-MD5>1B2M2Y8AsgTpgAmY7PhCfg==</Content-MD5>
      </Properties>
      <VersionId>2024-01-01T01:00:00.1234567Z</VersionId>
      <IsCurrentVersion>true</IsCurrentVersion>
    </Blob>
    <BlobPrefix>
      <Name>logs/sub/</Name>
    </BlobPrefix>
  </Blobs>
  <NextMarker>opaque-marker</NextMarker>
</EnumerationResults>"#;
        let parsed = parse_blob_list_xml(xml).unwrap();
        assert_eq!(parsed.items.len(), 1);
        let blob = &parsed.items[0];
        assert_eq!(blob.name, "logs/2024-01-01.log");
        assert_eq!(blob.size, Some(500));
        assert_eq!(blob.etag.as_deref(), Some("0x8DC0A"));
        assert_eq!(blob.etag_strength, EtagStrength::Strong);
        assert_eq!(blob.content_type.as_deref(), Some("application/json"));
        assert_eq!(
            blob.version_id.as_deref(),
            Some("2024-01-01T01:00:00.1234567Z")
        );
        assert_eq!(blob.is_current_version, Some(true));
        assert_eq!(parsed.prefixes, vec!["logs/sub/"]);
        assert_eq!(parsed.next_marker.as_deref(), Some("opaque-marker"));

        let root = address::parse("azure://acct/container/").unwrap();
        let infos = list_xml_to_object_infos(&parsed, &root, false).unwrap();
        let file = infos
            .iter()
            .find(|info| info.kind == ObjectKind::File)
            .unwrap();
        assert_eq!(file.etag_strength, EtagStrength::Strong);
        assert_eq!(
            file.system_metadata.as_ref().unwrap()["content-type"],
            "application/json"
        );
        let inferred = infos
            .iter()
            .find(|info| info.kind == ObjectKind::DirectoryInferred)
            .unwrap();
        assert_eq!(inferred.etag, None);
        assert_eq!(inferred.etag_strength, EtagStrength::Unspecified);
    }

    #[test]
    fn parse_dfs_path_list_handles_directories_and_files() {
        let body = r#"{
  "paths": [
    { "name": "data/file1.bin", "contentLength": "12345", "etag": "0x8DC1A", "lastModified": "Tue, 02 Jan 2024 00:00:00 GMT" },
    { "name": "data/sub", "isDirectory": "true", "lastModified": "Tue, 02 Jan 2024 01:00:00 GMT" }
  ]
}"#;
        let parsed = parse_dfs_path_list_json(body, Some("next-page".into())).unwrap();
        assert_eq!(parsed.continuation.as_deref(), Some("next-page"));
        assert_eq!(parsed.paths.len(), 2);
        assert!(!parsed.paths[0].is_directory);
        assert_eq!(parsed.paths[0].size, Some(12345));
        assert_eq!(parsed.paths[0].etag_strength, EtagStrength::Strong);
        assert!(parsed.paths[1].is_directory);
        assert_eq!(parsed.paths[1].etag_strength, EtagStrength::Unspecified);
        assert!(parsed.paths[1].size.is_none());

        let root = address::parse("azure://acct/container/").unwrap();
        let infos = dfs_paths_to_object_infos(&parsed, &root).unwrap();
        let file = &infos[0];
        assert_eq!(file.kind, ObjectKind::File);
        assert_eq!(file.size, Some(12345));
        assert_eq!(file.etag.as_deref(), Some("0x8DC1A"));
        assert_eq!(file.etag_strength, EtagStrength::Strong);
        assert!(file.mtime.is_some());
    }

    #[test]
    fn version_listing_uses_versionid_query_address() {
        let blob = BlobListEntry {
            name: "blob.bin".into(),
            etag_strength: EtagStrength::Strong,
            etag: Some("0x1".into()),
            size: Some(7),
            last_modified: None,
            content_md5: None,
            content_type: None,
            user_metadata: UserMetadata::new(),
            version_id: Some("v1".into()),
            is_current_version: Some(false),
        };
        let root = Url::parse("azure://acct/container/").unwrap();
        let item = blob_to_version_item(&blob, &root)
            .unwrap()
            .expect("expected version item");
        assert_eq!(
            item.address.as_str(),
            "azure://acct/container/blob.bin?versionid=v1"
        );
        assert_eq!(item.versioned_address.as_ref(), Some(&item.address));
    }

    /// A version listing omits an unaddressable blob instead of failing.
    ///
    /// A blob whose name contains `//` cannot be spelled as a URI path — the
    /// empty segment collapses, so the address would name a different blob.
    /// Propagating that would fail the whole page and hide every other version
    /// with it. Invisible beats mis-addressed, and it beats unavailable.
    #[test]
    fn a_version_whose_name_has_no_address_is_omitted_not_propagated() {
        let blob = BlobListEntry {
            name: "a//b.bin".into(),
            etag_strength: EtagStrength::Strong,
            etag: Some("0x1".into()),
            size: Some(7),
            last_modified: None,
            content_md5: None,
            content_type: None,
            user_metadata: UserMetadata::new(),
            version_id: Some("v1".into()),
            is_current_version: Some(false),
        };
        let root = Url::parse("azure://acct/container/").unwrap();
        assert!(
            blob_to_version_item(&blob, &root)
                .expect("an unaddressable name must not fail the page")
                .is_none(),
            "an unaddressable name must be omitted from the listing"
        );
    }

    /// One `include=versions` page: every version travels, only the current
    /// one is listable, and a superseded marker version is skipped before it
    /// can dedup a live BlobPrefix.
    #[test]
    fn versioned_listing_skips_superseded_versions_and_pins_current() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<EnumerationResults ServiceEndpoint="https://acct.blob.core.windows.net/" ContainerName="container">
  <Prefix></Prefix>
  <Blobs>
    <Blob>
      <Name>a.bin</Name>
      <Properties><Etag>0xA1</Etag><Content-Length>1</Content-Length></Properties>
      <VersionId>v1</VersionId>
    </Blob>
    <Blob>
      <Name>a.bin</Name>
      <Properties><Etag>0xA2</Etag><Content-Length>2</Content-Length></Properties>
      <VersionId>v2</VersionId>
      <IsCurrentVersion>true</IsCurrentVersion>
    </Blob>
    <Blob>
      <Name>b.bin</Name>
      <Properties><Etag>0xB3</Etag><Content-Length>3</Content-Length></Properties>
      <VersionId>v3</VersionId>
      <IsCurrentVersion>false</IsCurrentVersion>
    </Blob>
    <Blob>
      <Name>dir/</Name>
      <Properties><Etag>0xD1</Etag><Content-Length>0</Content-Length></Properties>
      <VersionId>m1</VersionId>
    </Blob>
    <Blob>
      <Name>dir/</Name>
      <Properties><Etag>0xD2</Etag><Content-Length>0</Content-Length></Properties>
      <VersionId>m2</VersionId>
      <IsCurrentVersion>true</IsCurrentVersion>
    </Blob>
    <Blob>
      <Name>old/</Name>
      <Properties><Etag>0xO1</Etag><Content-Length>0</Content-Length></Properties>
      <VersionId>o1</VersionId>
    </Blob>
    <BlobPrefix><Name>dir/</Name></BlobPrefix>
    <BlobPrefix><Name>old/</Name></BlobPrefix>
    <BlobPrefix><Name>sub/</Name></BlobPrefix>
  </Blobs>
  <NextMarker />
</EnumerationResults>"#;
        let parsed = parse_blob_list_xml(xml).unwrap();
        let root = address::parse("azure://acct/container/").unwrap();
        let infos = list_xml_to_object_infos(&parsed, &root, true).unwrap();
        let summary: Vec<(&str, ObjectKind, Option<&str>)> = infos
            .iter()
            .map(|info| {
                (
                    info.address.as_str(),
                    info.kind,
                    info.versioned_address.as_ref().map(Url::as_str),
                )
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                // The current version, pinned; `b.bin` has no current
                // version and is absent.
                (
                    "azure://acct/container/a.bin",
                    ObjectKind::File,
                    Some("azure://acct/container/a.bin?versionid=v2"),
                ),
                // The current marker version dedups its BlobPrefix and, as a
                // directory kind, carries no pin.
                (
                    "azure://acct/container/dir/",
                    ObjectKind::DirectoryMarker,
                    None
                ),
                // A superseded-only marker is skipped before dedup, so its
                // BlobPrefix survives.
                (
                    "azure://acct/container/old/",
                    ObjectKind::DirectoryInferred,
                    None
                ),
                (
                    "azure://acct/container/sub/",
                    ObjectKind::DirectoryInferred,
                    None
                ),
            ]
        );
        assert_eq!(infos[0].etag.as_deref(), Some("0xA2"));
        assert_eq!(infos[0].version.as_deref(), Some("v2"));
    }

    /// A container without versioning reports neither `VersionId` nor
    /// `IsCurrentVersion`; its entries are listed and carry no pin.
    #[test]
    fn unversioned_listing_keeps_entries_without_is_current_version() {
        let xml = r#"<?xml version="1.0" encoding="utf-8"?>
<EnumerationResults ServiceEndpoint="https://acct.blob.core.windows.net/" ContainerName="container">
  <Prefix>logs/</Prefix>
  <Delimiter>/</Delimiter>
  <Blobs>
    <Blob>
      <Name>logs/plain.log</Name>
      <Properties>
        <Etag>0x1</Etag>
        <Content-Length>5</Content-Length>
        <Last-Modified>Mon, 01 Jan 2024 00:00:00 GMT</Last-Modified>
      </Properties>
    </Blob>
    <BlobPrefix><Name>logs/sub/</Name></BlobPrefix>
  </Blobs>
  <NextMarker />
</EnumerationResults>"#;
        let parsed = parse_blob_list_xml(xml).unwrap();
        assert_eq!(parsed.items[0].is_current_version, None);
        let root = address::parse("azure://acct/container/").unwrap();
        let infos = list_xml_to_object_infos(&parsed, &root, false).unwrap();
        assert_eq!(infos.len(), 2);
        let file = &infos[0];
        assert_eq!(file.kind, ObjectKind::File);
        assert_eq!(file.size, Some(5));
        assert_eq!(file.etag.as_deref(), Some("0x1"));
        assert_eq!(file.etag_strength, EtagStrength::Strong);
        assert!(file.mtime.is_some());
        assert_eq!(file.system_metadata, None);
        assert_eq!(file.version, None);
        assert_eq!(file.versioned_address, None);
        assert_eq!(infos[1].kind, ObjectKind::DirectoryInferred);
        assert_eq!(infos[1].versioned_address, None);
    }

    #[test]
    fn versioned_listing_keeps_unversioned_blobs_and_omits_deleted_blobs() {
        let xml = r#"<EnumerationResults><Blobs>
<Blob><Name>plain.bin</Name><Properties><Content-Length>3</Content-Length></Properties></Blob>
<Blob><Name>gone.bin</Name><VersionId>old-1</VersionId><Properties><Content-Length>1</Content-Length></Properties></Blob>
<Blob><Name>gone.bin</Name><VersionId>old-2</VersionId><Properties><Content-Length>2</Content-Length></Properties></Blob>
</Blobs></EnumerationResults>"#;
        let parsed = parse_blob_list_xml(xml).unwrap();
        let root = address::parse("azure://acct/container/").unwrap();
        let infos = list_xml_to_object_infos(&parsed, &root, true).unwrap();
        assert_eq!(infos.len(), 1);
        assert_eq!(
            infos[0].address.as_str(),
            "azure://acct/container/plain.bin"
        );
        assert_eq!(infos[0].version, None);
        assert_eq!(infos[0].versioned_address, None);

        // Without include=versions, absence of IsCurrentVersion is not a filter.
        let unflagged = list_xml_to_object_infos(&parsed, &root, false).unwrap();
        assert_eq!(unflagged.len(), 3);
    }

    #[test]
    fn dfs_paths_report_no_versioned_address() {
        let body = r#"{
  "paths": [
    { "name": "data/file1.bin", "contentLength": "12345", "etag": "0x8DC1A" },
    { "name": "data/sub", "isDirectory": "true" }
  ]
}"#;
        let parsed = parse_dfs_path_list_json(body, None).unwrap();
        let root = address::parse("azure://acct/container/").unwrap();
        let infos = dfs_paths_to_object_infos(&parsed, &root).unwrap();
        assert_eq!(infos.len(), 2);
        assert!(infos.iter().all(|info| info.versioned_address.is_none()));
    }

    #[test]
    fn wire_etag_normalization_preserves_strength_out_of_band() {
        assert_eq!(
            normalize_optional_wire_etag(Some("\"abc\"")),
            (Some("abc".into()), EtagStrength::Strong)
        );
        assert_eq!(
            normalize_optional_wire_etag(Some("W/\"weak\"")),
            (Some("weak".into()), EtagStrength::Weak)
        );
        assert_eq!(
            normalize_optional_wire_etag(None),
            (None, EtagStrength::Unspecified)
        );
        assert_eq!(
            normalize_optional_wire_etag(Some("abc")),
            (Some("abc".into()), EtagStrength::Unspecified)
        );
        assert_eq!(
            normalize_azure_list_etag("abc"),
            ("abc".into(), EtagStrength::Strong)
        );
        assert_eq!(
            normalize_azure_list_etag("W/\"weak\""),
            ("weak".into(), EtagStrength::Weak)
        );
        assert_eq!(
            normalize_azure_list_etag(""),
            (String::new(), EtagStrength::Unspecified)
        );
    }

    #[test]
    fn parse_object_info_tags_hns_directory_kind_from_resource_type() {
        // ADLS Gen2 `getStatus` returns `x-ms-resource-type: directory`
        // on directory inodes. The dispatcher's marker-fold runs on
        // `list`, not `stat`, so the kind has to be authoritative here
        // or a direct `stat` call sees `File` for a real directory.
        let headers = HeaderMap::from_pairs([
            ("ETag", "\"0x8DC1B\""),
            ("Content-Length", "0"),
            ("x-ms-resource-type", "directory"),
        ]);
        let address = address::parse("azure://acct/container/dir").unwrap();
        let info = parse_object_info(address, &headers, true).unwrap();
        assert_eq!(info.kind, ObjectKind::Directory);
    }

    #[test]
    fn parse_object_info_files_remain_file_kind() {
        let headers = HeaderMap::from_pairs([
            ("ETag", "\"0x8DC1B\""),
            ("Content-Length", "42"),
            ("x-ms-resource-type", "file"),
        ]);
        let address = address::parse("azure://acct/container/x.txt").unwrap();
        let info = parse_object_info(address, &headers, true).unwrap();
        assert_eq!(info.kind, ObjectKind::File);
    }

    #[test]
    fn parse_object_info_without_resource_type_defaults_to_file() {
        // Flat Azure-Blob `Get Blob Properties` doesn't set
        // `x-ms-resource-type`; the kind defaults to `File` and the
        // `stat` call site stamps `DirectoryMarker` for a
        // trailing-slash address based on its own state.
        let headers = HeaderMap::from_pairs([("ETag", "\"0x8DC1B\""), ("Content-Length", "0")]);
        let address = address::parse("azure://acct/container/x.txt").unwrap();
        let info = parse_object_info(address, &headers, false).unwrap();
        assert_eq!(info.kind, ObjectKind::File);
    }
}
