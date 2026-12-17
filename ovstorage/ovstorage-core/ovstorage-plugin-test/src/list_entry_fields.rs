// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The `list-entry-fields-match-listing` rule: a plugin's
//! [`Capabilities::list_entry_fields`] names exactly the fields its listing
//! entries carry the way its `stat` reports them.
//!
//! A metadata cache answers a stat from a parent listing only when the
//! route's declared listing fields cover the request. Each side of the rule
//! guards one failure:
//!
//! - **Over-claim.** A declared field the entry lacks, or carries with a
//!   value its `stat` does not report, turns a cached stat wrong: the cache
//!   serves the listing's value (or its absence, which means "no value") as
//!   the stat's.
//! - **Under-claim.** A field the entry carries exactly as `stat` reports it,
//!   left undeclared, makes every stat that asks for it miss the listing and
//!   reach the backend. A plugin may leave such a field undeclared only with
//!   a stated reason, such as its protocol not promising the two answers
//!   agree, except the size, modification time and etag: those decide whether a
//!   listing can stand in for a stat at all, so an entry that carries them as
//!   `stat` does must declare them.
//!
//! A driver checks one listed `File` entry against a direct `stat` of the same
//! object, both answered from the same server state that reports every field
//! its protocol carries.

use std::collections::{BTreeMap, HashMap};

use ovstorage_plugin::{Capabilities, InfoFields, ObjectInfo, ObjectKind};

/// The fields that decide whether a listing entry can answer a stat. They
/// cannot be left undeclared when the entry carries them as `stat` does.
pub const STAT_FACT_FIELDS: InfoFields = InfoFields::from_bits_truncate(
    InfoFields::SIZE.bits() | InfoFields::MTIME.bits() | InfoFields::ETAG.bits(),
);

/// The comparable value an [`ObjectInfo`] holds for one field, `None` when it
/// holds none.
type FieldValue = Option<String>;

/// A metadata map spelled in key order, so equal maps compare equal.
fn sorted(map: &HashMap<String, String>) -> String {
    format!("{:?}", map.iter().collect::<BTreeMap<_, _>>())
}

/// The digests spelled in algorithm order, so equal sets compare equal
/// whatever order they were inserted in.
fn sorted_checksums(info: &ObjectInfo) -> String {
    let mut digests: Vec<String> = info
        .checksums
        .iter()
        .map(|(algorithm, digest)| format!("{algorithm:?}={digest:?}"))
        .collect();
    digests.sort_unstable();
    digests.join(", ")
}

/// Each named field with its spelling in findings and its value in `info`.
fn field_values(info: &ObjectInfo) -> [(InfoFields, &'static str, FieldValue); 10] {
    let content_type = info
        .system_metadata
        .as_ref()
        .and_then(|map| map.get("content-type").cloned());
    [
        (InfoFields::SIZE, "SIZE", info.size.map(|v| v.to_string())),
        (
            InfoFields::MTIME,
            "MTIME",
            info.mtime.map(|v| format!("{v:?}")),
        ),
        (
            InfoFields::ETAG,
            "ETAG",
            info.etag
                .as_ref()
                .map(|etag| format!("{etag:?} ({:?})", info.etag_strength)),
        ),
        (InfoFields::VERSION, "VERSION", info.version.clone()),
        (InfoFields::CONTENT_TYPE, "CONTENT_TYPE", content_type),
        (
            InfoFields::PERMISSIONS,
            "PERMISSIONS",
            info.effective_permissions.map(|v| format!("{v:?}")),
        ),
        (
            InfoFields::USER_METADATA,
            "USER_METADATA",
            info.user_metadata.as_ref().map(sorted),
        ),
        (
            InfoFields::SYSTEM_METADATA,
            "SYSTEM_METADATA",
            info.system_metadata.as_ref().map(sorted),
        ),
        (
            InfoFields::CHECKSUMS,
            "CHECKSUMS",
            (!info.checksums.is_empty()).then(|| sorted_checksums(info)),
        ),
        (
            InfoFields::MODIFIED_BY,
            "MODIFIED_BY",
            info.modified_by.clone(),
        ),
    ]
}

/// Check `caps.list_entry_fields` against one listed `File` entry and a direct
/// `stat` of the same object. `undeclared` names fields the entry carries as
/// `stat` does but the plugin leaves undeclared, each with its reason.
///
/// Returns one finding per violation; empty means the declaration holds.
pub fn list_entry_fields_findings(
    caps: &Capabilities,
    listed: &ObjectInfo,
    stat: &ObjectInfo,
    undeclared: &[(InfoFields, &str)],
) -> Vec<String> {
    let mut findings = Vec::new();
    if listed.kind != ObjectKind::File || stat.kind != ObjectKind::File {
        findings.push(format!(
            "the rule compares a File entry with a File stat, got {:?} and {:?}",
            listed.kind, stat.kind
        ));
        return findings;
    }
    let declared = caps.list_entry_fields;
    // Exemptions name whole fields: SYSTEM_METADATA's mask spans the
    // CONTENT_TYPE bit, so exempting one must neither exempt nor conflict
    // with the other.
    let is_exempt = |field: InfoFields| undeclared.iter().any(|(named, _)| *named == field);
    for (field, reason) in undeclared {
        if reason.trim().is_empty() {
            findings.push(format!("undeclared field {field:?} has no reason"));
        }
        if declared.contains(*field) {
            findings.push(format!("field {field:?} is both declared and exempted"));
        }
        if field.intersects(STAT_FACT_FIELDS) {
            findings.push(format!(
                "the size, modification time and etag cannot be exempted, got {field:?}: a \
                 listing that carries them as stat does must declare them, and one that does \
                 not is caught by the comparison"
            ));
        }
    }
    let listed_values = field_values(listed);
    let stat_values = field_values(stat);
    for ((field, name, from_list), (_, _, from_stat)) in listed_values.into_iter().zip(stat_values)
    {
        let agrees = from_list.is_some() && from_list == from_stat;
        // SYSTEM_METADATA spans the CONTENT_TYPE bit, so test the whole mask.
        let is_declared = declared.contains(field);
        if is_declared && !agrees {
            findings.push(format!(
                "declares {name}, but the listed entry carries {from_list:?} where stat \
                 reports {from_stat:?}"
            ));
        }
        if !is_declared && agrees && !is_exempt(field) {
            findings.push(format!(
                "the listed entry carries {name} ({from_list:?}) exactly as stat reports it, \
                 but list_entry_fields does not declare it"
            ));
        }
    }
    findings
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime};

    use ovstorage_plugin::{EffectivePermissions, EtagStrength, address};

    use super::*;

    fn file() -> ObjectInfo {
        ObjectInfo {
            address: address::parse("test://demo/a.usd").unwrap(),
            kind: ObjectKind::File,
            etag: Some("e1".into()),
            etag_strength: EtagStrength::Strong,
            version: None,
            size: Some(7),
            mtime: Some(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000)),
            checksums: Default::default(),
            effective_permissions: None,
            system_metadata: None,
            user_metadata: None,
            modified_by: None,
            versioned_address: None,
        }
    }

    fn caps(list_entry_fields: InfoFields) -> Capabilities {
        Capabilities {
            supports_list: true,
            wants_list_backed_stat: true,
            list_entry_fields,
            ..Capabilities::empty()
        }
    }

    #[test]
    fn a_declaration_matching_the_entry_holds() {
        let findings = list_entry_fields_findings(&caps(STAT_FACT_FIELDS), &file(), &file(), &[]);
        assert!(findings.is_empty(), "{findings:#?}");
    }

    /// The bug class this rule exists for: a plugin that wants list-backed
    /// stats but declares nothing, so no stat that asks for a field is ever
    /// answered from a listing.
    #[test]
    fn an_empty_declaration_over_a_described_entry_is_an_under_claim() {
        let findings =
            list_entry_fields_findings(&caps(InfoFields::empty()), &file(), &file(), &[]);
        assert_eq!(findings.len(), 3, "{findings:#?}");
        for name in ["SIZE", "MTIME", "ETAG"] {
            assert!(
                findings.iter().any(|finding| finding.contains(name)),
                "{name} missing from {findings:#?}"
            );
        }
    }

    #[test]
    fn a_declared_field_the_entry_lacks_is_an_over_claim() {
        let mut listed = file();
        listed.mtime = None;
        let findings = list_entry_fields_findings(&caps(STAT_FACT_FIELDS), &listed, &file(), &[]);
        assert_eq!(findings.len(), 1, "{findings:#?}");
        assert!(findings[0].contains("declares MTIME"), "{findings:#?}");
    }

    /// An entry whose modification time is coarser than the stat's carries a
    /// different value, which a declaration must not claim.
    #[test]
    fn a_declared_field_with_a_different_value_than_stat_is_an_over_claim() {
        let mut stat = file();
        stat.mtime = Some(SystemTime::UNIX_EPOCH + Duration::from_millis(1_700_000_000_250));
        let findings = list_entry_fields_findings(&caps(STAT_FACT_FIELDS), &file(), &stat, &[]);
        assert_eq!(findings.len(), 1, "{findings:#?}");
        assert!(findings[0].contains("declares MTIME"), "{findings:#?}");

        let mut weak = file();
        weak.etag_strength = EtagStrength::Weak;
        let findings = list_entry_fields_findings(&caps(STAT_FACT_FIELDS), &weak, &file(), &[]);
        assert!(findings[0].contains("declares ETAG"), "{findings:#?}");
    }

    #[test]
    fn a_field_carried_as_stat_carries_it_needs_a_declaration_or_a_reason() {
        let mut listed = file();
        listed.effective_permissions = Some(EffectivePermissions::READ);
        let stat = listed.clone();
        let findings = list_entry_fields_findings(&caps(STAT_FACT_FIELDS), &listed, &stat, &[]);
        assert_eq!(findings.len(), 1, "{findings:#?}");
        assert!(findings[0].contains("PERMISSIONS"), "{findings:#?}");

        let reason = [(InfoFields::PERMISSIONS, "the protocol does not promise it")];
        let findings = list_entry_fields_findings(&caps(STAT_FACT_FIELDS), &listed, &stat, &reason);
        assert!(findings.is_empty(), "{findings:#?}");
    }

    #[test]
    fn equal_metadata_maps_agree_whatever_their_order() {
        let mut listed = file();
        let mut stat = file();
        let pairs: Vec<(String, String)> =
            (0..16).map(|i| (format!("k{i}"), i.to_string())).collect();
        listed.user_metadata = Some(pairs.iter().cloned().collect());
        stat.user_metadata = Some(pairs.into_iter().rev().collect());
        let findings = list_entry_fields_findings(
            &caps(STAT_FACT_FIELDS | InfoFields::USER_METADATA),
            &listed,
            &stat,
            &[],
        );
        assert!(findings.is_empty(), "{findings:#?}");
    }

    #[test]
    fn equal_checksum_sets_agree_whatever_their_insertion_order() {
        use ovstorage_plugin::ChecksumAlgorithm;
        let mut listed = file();
        let mut stat = file();
        listed.checksums.insert(ChecksumAlgorithm::md5(), vec![1]);
        listed
            .checksums
            .insert(ChecksumAlgorithm::crc32c(), vec![2]);
        stat.checksums.insert(ChecksumAlgorithm::crc32c(), vec![2]);
        stat.checksums.insert(ChecksumAlgorithm::md5(), vec![1]);
        let findings = list_entry_fields_findings(
            &caps(STAT_FACT_FIELDS | InfoFields::CHECKSUMS),
            &listed,
            &stat,
            &[],
        );
        assert!(findings.is_empty(), "{findings:#?}");
    }

    /// SYSTEM_METADATA's mask spans CONTENT_TYPE; an exemption of one names
    /// that field alone.
    #[test]
    fn exemptions_name_whole_fields() {
        let mut listed = file();
        listed.system_metadata = Some([("content-type".to_string(), "a/b".to_string())].into());
        let stat = listed.clone();
        let reason = [(InfoFields::SYSTEM_METADATA, "the map is not promised")];
        let findings = list_entry_fields_findings(
            &caps(STAT_FACT_FIELDS | InfoFields::CONTENT_TYPE),
            &listed,
            &stat,
            &reason,
        );
        assert!(findings.is_empty(), "{findings:#?}");

        let findings = list_entry_fields_findings(&caps(STAT_FACT_FIELDS), &listed, &stat, &reason);
        assert_eq!(findings.len(), 1, "{findings:#?}");
        assert!(findings[0].contains("CONTENT_TYPE"), "{findings:#?}");
    }

    #[test]
    fn the_stat_facts_cannot_be_exempted() {
        let reason = [(InfoFields::ETAG, "not wanted")];
        let findings = list_entry_fields_findings(
            &caps(InfoFields::SIZE | InfoFields::MTIME),
            &file(),
            &file(),
            &reason,
        );
        assert!(
            findings.iter().any(|f| f.contains("cannot be exempted")),
            "{findings:#?}"
        );
    }

    #[test]
    fn an_undescribed_entry_supports_no_declaration() {
        let bare = ObjectInfo {
            etag: None,
            etag_strength: EtagStrength::Unspecified,
            size: None,
            mtime: None,
            ..file()
        };
        assert!(
            list_entry_fields_findings(&caps(InfoFields::empty()), &bare, &file(), &[]).is_empty()
        );
        assert_eq!(
            list_entry_fields_findings(&caps(STAT_FACT_FIELDS), &bare, &file(), &[]).len(),
            3
        );
    }
}
