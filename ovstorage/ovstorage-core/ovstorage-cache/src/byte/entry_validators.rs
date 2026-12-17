// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The validator a fill records with its `entries` row, and builds that share
//! the index without the columns that hold it.

use super::*;

fn config(root: &Path) -> CacheConfig {
    CacheConfig::new(root.join("cache"))
}

fn raw_connection(root: &Path) -> Connection {
    Connection::open(config(root).state_dir().join("index.sqlite")).unwrap()
}

fn strong(etag: &str, mtime_ns: Option<i64>) -> EntryValidator {
    EntryValidator {
        etag: Some(EntryEtag::Strong(etag.into())),
        mtime_ns,
    }
}

fn implicit(mtime_ns: i64) -> EntryValidator {
    EntryValidator {
        etag: None,
        mtime_ns: Some(mtime_ns),
    }
}

fn validator_columns(conn: &Connection) -> Vec<String> {
    let mut statement = conn
        .prepare(
            "SELECT name FROM pragma_table_info('entries') \
             WHERE name IN ('etag', 'etag_strength', 'mtime_ns', 'validator_cas_key') \
             ORDER BY cid",
        )
        .unwrap();
    statement
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

/// Rows, distinct blobs, and the byte total less the summed sizes, which is
/// zero while the total counts every row exactly once.
fn accounting(conn: &Connection) -> (i64, i64, i64) {
    conn.query_row(
        "SELECT (SELECT COUNT(*) FROM entries), \
                (SELECT COUNT(*) FROM cache_entries), \
                (SELECT bytes FROM entries_total) \
                - (SELECT COALESCE(SUM(size), 0) FROM entries)",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )
    .unwrap()
}

/// Turn the index under `root` into one a build without the validator
/// columns wrote: drop the columns, then add a row with that build's insert.
fn as_written_without_the_columns(root: &Path) {
    let conn = raw_connection(root);
    for (column, _) in migrations::ENTRIES_VALIDATOR_COLUMNS {
        conn.execute(&format!("ALTER TABLE entries DROP COLUMN {column}"), [])
            .unwrap();
    }
    assert!(validator_columns(&conn).is_empty());
    conn.execute(
        "INSERT INTO entries (resolved_target, cas_key, size, updated_unix_ms, last_access_unix_ms)
         SELECT 'file://older', cas_key, size, updated_unix_ms, last_access_unix_ms
         FROM entries WHERE resolved_target = 'file://first'",
        [],
    )
    .unwrap();
}

#[test]
fn an_index_without_the_columns_gains_them_on_open_and_its_rows_record_nothing() {
    let temp = tempfile::tempdir().unwrap();
    let cache = Cache::open(config(temp.path())).unwrap();
    cache
        .put_validated("file://first", b"body", Some(&strong("v1", Some(1))))
        .unwrap();
    drop(cache);
    as_written_without_the_columns(temp.path());

    let cache = Cache::open(config(temp.path())).unwrap();
    assert_eq!(
        validator_columns(&raw_connection(temp.path())),
        ["etag", "etag_strength", "mtime_ns", "validator_cas_key"]
    );
    for target in ["file://first", "file://older"] {
        let entry = cache.entry(target).unwrap().expect("the row survives");
        assert_eq!(entry.validator, None, "{target}");
        assert_eq!(
            cache.lookup(target).unwrap().unwrap().entry.validator,
            None,
            "{target}"
        );
    }
    // Opening again finds the columns and changes nothing.
    drop(cache);
    let cache = Cache::open(config(temp.path())).unwrap();
    assert_eq!(
        cache.entry("file://older").unwrap().unwrap().validator,
        None
    );
}

/// A row that records nothing is replaced through the target's upsert:
/// still one row and one blob, the byte total counting it once, and the
/// validator recorded.
#[test]
fn a_validated_put_replaces_a_row_that_records_nothing_in_place() {
    let temp = tempfile::tempdir().unwrap();
    let cache = Cache::open(config(temp.path())).unwrap();
    cache.put("file://first", b"body").unwrap();
    drop(cache);
    as_written_without_the_columns(temp.path());
    let cache = Cache::open(config(temp.path())).unwrap();
    let conn = raw_connection(temp.path());
    assert_eq!(accounting(&conn), (2, 1, 0));

    let recorded = implicit(1_700_000_000_999_999_999);
    let entry = cache
        .put_validated("file://older", b"body", Some(&recorded))
        .unwrap();
    assert_eq!(entry.validator.as_ref(), Some(&recorded));
    assert_eq!(
        cache.entry("file://older").unwrap().unwrap().validator,
        Some(recorded)
    );
    assert_eq!(accounting(&conn), (2, 1, 0));
}

/// Every content write records the validator it names, and a write that
/// names none clears what the row recorded, so a row never keeps a record
/// its bytes were not filled under.
#[test]
fn every_write_records_its_validator_or_clears_the_row_record() {
    let temp = tempfile::tempdir().unwrap();
    let cache = Arc::new(Cache::open(config(temp.path())).unwrap());
    let recorded = |target: &str| cache.entry(target).unwrap().unwrap().validator;
    let weak = EntryValidator {
        etag: Some(EntryEtag::Weak("w1".into())),
        mtime_ns: Some(-1_500_000_000),
    };

    cache
        .put_validated("file://a", b"one", Some(&strong("v1", Some(3))))
        .unwrap();
    assert_eq!(recorded("file://a"), Some(strong("v1", Some(3))));
    // Each column is replaced, not merged with what the row held.
    cache
        .put_validated("file://a", b"one", Some(&weak))
        .unwrap();
    assert_eq!(recorded("file://a"), Some(weak.clone()));
    cache
        .put_validated("file://a", b"one", Some(&strong("v1", None)))
        .unwrap();
    assert_eq!(recorded("file://a"), Some(strong("v1", None)));
    cache.put("file://a", b"one").unwrap();
    assert_eq!(recorded("file://a"), None);

    let source = temp.path().join("source");
    fs::write(&source, b"two").unwrap();
    let put = cache
        .put_path_and_lease_validated("file://b", &source, Some(3), Some(&weak))
        .unwrap();
    assert_eq!(put.entry.validator.as_ref(), Some(&weak));
    assert_eq!(recorded("file://b"), Some(weak.clone()));

    let mut streaming = cache.begin_streaming_put("file://c", None).unwrap();
    streaming.write_chunk(b"three").unwrap();
    streaming.set_validator(implicit(42));
    streaming.commit().unwrap();
    assert_eq!(recorded("file://c"), Some(implicit(42)));

    let mut streaming = cache
        .begin_streaming_put("file://provisional", None)
        .unwrap();
    streaming.write_chunk(b"four").unwrap();
    streaming.set_validator(strong("v4", Some(7)));
    streaming.commit_to("file://d").unwrap();
    assert_eq!(recorded("file://d"), Some(strong("v4", Some(7))));

    let mut streaming = cache.begin_streaming_put("file://d", None).unwrap();
    streaming.write_chunk(b"five").unwrap();
    streaming.commit().unwrap();
    assert_eq!(recorded("file://d"), None);

    assert!(
        cache
            .compare_and_put("file://b", Some(b"two"), Some(b"six"))
            .unwrap()
    );
    assert_eq!(recorded("file://b"), None);

    let removed = cache
        .put_validated("file://e", b"seven", Some(&weak))
        .and_then(|_| cache.remove_index_returning("file://e"))
        .unwrap()
        .unwrap();
    assert_eq!(removed.entry.validator, Some(weak));
}

/// A build with the original column set shares the index: its reads, its
/// insert and its upsert all run against the added columns. Its upsert keeps
/// the row's record, which still reads while the row names the blob the
/// record describes.
#[test]
fn a_build_with_the_original_columns_still_reads_and_writes_the_index() {
    let temp = tempfile::tempdir().unwrap();
    let cache = Cache::open(config(temp.path())).unwrap();
    let entry = cache
        .put_validated("file://first", b"body", Some(&strong("v1", Some(5))))
        .unwrap();
    let conn = raw_connection(temp.path());
    let (cas_key, size): (String, u64) = conn
        .query_row(
            "SELECT cas_key, size FROM entries WHERE resolved_target = ?1",
            params!["file://first"],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!((cas_key.as_str(), size), (entry.cas_key.as_str(), 4));
    conn.execute(
        "
        INSERT INTO entries (resolved_target, cas_key, size, updated_unix_ms, last_access_unix_ms)
        VALUES (?1, ?2, ?3, ?4, ?4)
        ON CONFLICT(resolved_target) DO UPDATE SET
            cas_key = excluded.cas_key,
            size = excluded.size,
            updated_unix_ms = excluded.updated_unix_ms,
            last_access_unix_ms = excluded.last_access_unix_ms
        ",
        params!["file://first", cas_key, size, 9],
    )
    .unwrap();
    assert_eq!(
        cache.entry("file://first").unwrap().unwrap().validator,
        Some(strong("v1", Some(5)))
    );
    conn.execute(
        "INSERT INTO entries (resolved_target, cas_key, size, updated_unix_ms, last_access_unix_ms)
         VALUES ('file://second', ?1, ?2, 9, 9)",
        params![cas_key, size],
    )
    .unwrap();
    assert_eq!(
        cache.entry("file://second").unwrap().unwrap().validator,
        None
    );
    assert_eq!(accounting(&conn), (2, 1, 0));
}

/// An older build's upsert that points the row at another blob leaves the
/// record of the previous one behind. Weak and implicit keys can name two
/// different bodies, so that record does not describe the new blob, and it
/// reads as none: the row is a miss, and the next validated fill records it
/// again.
#[test]
fn a_record_of_another_blob_reads_as_none() {
    let temp = tempfile::tempdir().unwrap();
    let cache = Cache::open(config(temp.path())).unwrap();
    let recorded = implicit(1_700_000_000_250_000_000);
    cache
        .put_validated("file://first", b"body", Some(&recorded))
        .unwrap();
    let other = cache.put("file://other", b"other body").unwrap();
    let conn = raw_connection(temp.path());
    conn.execute(
        "
        INSERT INTO entries (resolved_target, cas_key, size, updated_unix_ms, last_access_unix_ms)
        VALUES (?1, ?2, ?3, ?4, ?4)
        ON CONFLICT(resolved_target) DO UPDATE SET
            cas_key = excluded.cas_key,
            size = excluded.size,
            updated_unix_ms = excluded.updated_unix_ms,
            last_access_unix_ms = excluded.last_access_unix_ms
        ",
        params!["file://first", other.cas_key, other.size, 9],
    )
    .unwrap();
    let entry = cache.entry("file://first").unwrap().unwrap();
    assert_eq!(entry.cas_key, other.cas_key);
    assert_eq!(entry.validator, None);
    assert_eq!(
        cache
            .lookup("file://first")
            .unwrap()
            .unwrap()
            .entry
            .validator,
        None
    );

    cache
        .put_validated("file://first", b"body", Some(&recorded))
        .unwrap();
    assert_eq!(
        cache.entry("file://first").unwrap().unwrap().validator,
        Some(recorded)
    );
}

/// A record this build cannot read whole is no record: a strength without
/// its etag, an etag where `none` says there is none, a strength a later
/// build might write, or a column holding a value of the wrong type. Each is
/// a miss, not an error for the lookup.
#[test]
fn an_unrecognised_record_reads_as_none() {
    let temp = tempfile::tempdir().unwrap();
    let cache = Cache::open(config(temp.path())).unwrap();
    cache
        .put_validated("file://first", b"body", Some(&strong("v1", Some(1))))
        .unwrap();
    let conn = raw_connection(temp.path());
    for (etag, strength) in [
        (None, Some("strong")),
        (None, Some("weak")),
        (Some("v1"), Some("none")),
        (Some("v1"), Some("future")),
        (Some("v1"), None),
    ] {
        conn.execute(
            "UPDATE entries SET etag = ?1, etag_strength = ?2 WHERE resolved_target = 'file://first'",
            params![etag, strength],
        )
        .unwrap();
        assert_eq!(
            cache.entry("file://first").unwrap().unwrap().validator,
            None,
            "{etag:?} {strength:?}"
        );
    }
    conn.execute(
        "UPDATE entries SET etag = 'v1', etag_strength = 'strong' \
         WHERE resolved_target = 'file://first'",
        [],
    )
    .unwrap();
    assert!(
        cache
            .entry("file://first")
            .unwrap()
            .unwrap()
            .validator
            .is_some()
    );
    for (column, value) in [
        ("mtime_ns", "'yesterday'"),
        ("mtime_ns", "1.5"),
        // A TEXT column stores a number as text, so these are blobs: one
        // spelling `v1`, and the row's own digest as bytes.
        ("etag", "X'7631'"),
        ("etag_strength", "CAST('strong' AS BLOB)"),
        ("validator_cas_key", "CAST(cas_key AS BLOB)"),
    ] {
        let original: rusqlite::types::Value = conn
            .query_row(
                &format!("SELECT {column} FROM entries WHERE resolved_target = 'file://first'"),
                [],
                |row| row.get(0),
            )
            .unwrap();
        conn.execute(
            &format!(
                "UPDATE entries SET {column} = {value} WHERE resolved_target = 'file://first'"
            ),
            [],
        )
        .unwrap();
        assert_eq!(
            cache.entry("file://first").unwrap().unwrap().validator,
            None,
            "{column} = {value}"
        );
        assert!(
            cache.lookup("file://first").unwrap().is_some(),
            "{column} = {value}: the row still serves its blob"
        );
        conn.execute(
            &format!("UPDATE entries SET {column} = ?1 WHERE resolved_target = 'file://first'"),
            params![original],
        )
        .unwrap();
        assert!(
            cache
                .entry("file://first")
                .unwrap()
                .unwrap()
                .validator
                .is_some()
        );
    }
}
