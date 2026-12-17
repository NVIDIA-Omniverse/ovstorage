// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Versioned schema migrations.
//!
//! `schema_version` is a single-row table; `migrate` advances it through
//! each `up_vN` in order. Every step runs in its own IMMEDIATE transaction:
//! it takes the write lock, re-reads the version under it, applies the
//! step's DDL and data copy, writes the step's version last, and commits.
//!
//! - A step that fails, or a crash partway through one, commits nothing:
//!   the database stays at the prior version with none of the step's
//!   schema or rows. A partially applied schema is impossible.
//! - Openers that share a cache root (a broker, the CLI, Kit) can migrate
//!   the same database at once, each on its own connection. Whichever takes
//!   the write lock first applies the step; the others wait for the lock,
//!   re-read the version, and find the step applied, so each step runs
//!   exactly once and the version never moves backwards. The version read
//!   before the transaction only decides whether there is anything to do;
//!   no step trusts it.
//! - A database whose version is newer than this build supports is refused
//!   with `Unsupported`, both up front and if a newer opener migrated it
//!   past this build while this one waited for the lock.
//!
//! # Released builds that migrate the old way
//!
//! Every released build refuses a database newer than it supports, but it
//! checks only before it migrates. Its `migrate` reads the version once,
//! outside any transaction, then runs each step as plain autocommit
//! statements ending in an unconditional version write. A released v2 build
//! that read version 0 or 1 just before a v3 opener migrated the database
//! therefore reruns its own v1 and v2 steps afterwards. They tolerate a rerun
//! (`IF NOT EXISTS`, `INSERT OR IGNORE`), and their version writes record the
//! v3 schema as version 2. So in this one interleaving, a first open from
//! version 0 or 1, an older binary does write into a schema it does not know.
//!
//! The v3 step is therefore written to run again over its own schema: the
//! next v3 open reruns it, it keeps every row, and the database is current
//! again. Until then v2 binaries open the database as their own, and the
//! first of them to open it when it finds no other process alive can reset
//! every `lease_count` to 0, below the `cas_leases` counts of live v3 owners.
//! A blob only those leases hold then looks unleased to eviction until they
//! are released. The aggregate never goes negative: a release and recovery's
//! subtraction of a dead owner's counts both clamp at 0. Any later step must
//! be as safe to rerun as the v3 step.

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use ovstorage_layer::{Error, ErrorCode, Result};

use crate::errors::map_sql;

/// The on-disk schema version this build produces.
pub const CURRENT_SCHEMA_VERSION: i64 = 3;

const ENTRIES_TOTAL: &str = "entries_total";
const ENTRIES_TOTAL_ON_INSERT: &str = "entries_total_on_insert";
const ENTRIES_TOTAL_ON_DELETE: &str = "entries_total_on_delete";
const ENTRIES_TOTAL_ON_SIZE_UPDATE: &str = "entries_total_on_size_update";

/// Idempotent: callers invoke on every `Cache::open`.
pub fn migrate(conn: &Connection) -> Result<()> {
    migrate_to(conn, CURRENT_SCHEMA_VERSION)
}

/// [`migrate`] as a build whose current version is `supported` would run
/// it. Tests use a lower `supported` to stand in for an older binary.
fn migrate_to(conn: &Connection, supported: i64) -> Result<()> {
    ensure_schema_version_table(conn)?;
    // The common case, a current database, costs one read and no write
    // lock. This read is only a hint: another opener may migrate the
    // database before this one takes the lock, so each step re-reads the
    // version inside its own transaction.
    let version = current(conn)?;
    refuse_newer(version, supported)?;
    if version == supported {
        return Ok(());
    }
    #[cfg(test)]
    fire_migration_seam(conn, version);
    loop {
        // IMMEDIATE takes the write lock at BEGIN, so the version read
        // below cannot change before this transaction commits; a sibling
        // migrating at the same time waits here (up to the connection's
        // busy_timeout) rather than at a later statement. `new_unchecked`
        // because `migrate` borrows the connection shared; nothing else uses
        // it until `migrate` returns. On any error the transaction drops and
        // rolls back, leaving the connection in autocommit.
        let tx =
            Transaction::new_unchecked(conn, TransactionBehavior::Immediate).map_err(map_sql)?;
        let version = current(&tx)?;
        refuse_newer(version, supported)?;
        if version == supported {
            // Another opener applied the rest while this one waited.
            return Ok(());
        }
        match version {
            0 => up_v1_seed_initial_schema(&tx)?,
            1 => up_v2_add_cache_entries_table(&tx)?,
            2 => up_v3_add_owner_lease_tables(&tx)?,
            other => {
                return Err(Error::new(
                    ErrorCode::Internal,
                    format!("no migration registered for version {other}"),
                ));
            }
        }
        tx.commit().map_err(map_sql)?;
    }
}

/// Refuse a database a newer build has migrated past `supported`: this
/// build cannot know what the newer schema means for the rows it writes.
fn refuse_newer(version: i64, supported: i64) -> Result<()> {
    if version > supported {
        return Err(Error::new(
            ErrorCode::Unsupported,
            format!(
                "on-disk schema version {version} is newer than supported {supported}; \
                 upgrade the binary"
            ),
        ));
    }
    Ok(())
}

/// A test's interposition in `migrate` for one database. See
/// [`on_migration`].
#[cfg(test)]
type MigrationSeam = std::sync::Arc<dyn Fn(i64) + Send + Sync>;

/// Installed migration seams, each with the database it is for. Process-wide,
/// so each is matched to the connection's own file and tests running in
/// parallel never fire one another's.
#[cfg(test)]
static MIGRATION_SEAMS: std::sync::Mutex<Vec<(std::path::PathBuf, MigrationSeam)>> =
    std::sync::Mutex::new(Vec::new());

/// Run `seam` with the version found whenever `migrate` is about to upgrade
/// the database at `db`: once it has read a version older than
/// [`CURRENT_SCHEMA_VERSION`] and before it takes the write lock for its
/// first step, so a test can have a second opener migrate in between.
/// Removed when the guard drops.
#[cfg(test)]
pub(crate) fn on_migration(
    db: &std::path::Path,
    seam: impl Fn(i64) + Send + Sync + 'static,
) -> MigrationSeamGuard {
    MIGRATION_SEAMS
        .lock()
        .expect("migration seams lock")
        .push((db.to_path_buf(), std::sync::Arc::new(seam)));
    MigrationSeamGuard(db.to_path_buf())
}

/// Guard from [`on_migration`].
#[cfg(test)]
pub(crate) struct MigrationSeamGuard(std::path::PathBuf);

#[cfg(test)]
impl Drop for MigrationSeamGuard {
    fn drop(&mut self) {
        if let Ok(mut seams) = MIGRATION_SEAMS.lock() {
            seams.retain(|(db, _)| *db != self.0);
        }
    }
}

#[cfg(test)]
fn fire_migration_seam(conn: &Connection, version: i64) {
    let Some(path) = conn.path().map(std::path::Path::new) else {
        return;
    };
    let seams: Vec<MigrationSeam> = MIGRATION_SEAMS
        .lock()
        .map(|seams| {
            seams
                .iter()
                .filter(|(db, _)| same_file::is_same_file(db, path).unwrap_or(false))
                .map(|(_, seam)| std::sync::Arc::clone(seam))
                .collect()
        })
        .unwrap_or_default();
    for seam in seams {
        seam(version);
    }
}

/// Current schema version; `0` for a fresh DB.
pub fn current(conn: &Connection) -> Result<i64> {
    let value: Option<i64> = conn
        .query_row(
            "SELECT version FROM schema_version WHERE rowid = 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(map_sql)?;
    Ok(value.unwrap_or(0))
}

fn set_version(conn: &Connection, target: i64) -> Result<()> {
    conn.execute(
        "
        INSERT INTO schema_version (rowid, version) VALUES (1, ?1)
        ON CONFLICT(rowid) DO UPDATE SET version = excluded.version
        ",
        params![target],
    )
    .map_err(map_sql)?;
    Ok(())
}

/// Index `entries` by `cas_key`. Lease release, purge and reclaim ask whether
/// any target still names a blob; without this index that lookup can visit
/// every entry. An index changes no row or answer, so it is not a versioned
/// step: releases that share a cache root still open the database.
pub fn ensure_entries_cas_key_index(conn: &Connection) -> Result<()> {
    conn.execute_batch("CREATE INDEX IF NOT EXISTS entries_cas_key ON entries (cas_key);")
        .map_err(map_sql)?;
    Ok(())
}

/// Eviction walks `entries` least recently used first. Without this index,
/// every pass scans and sorts the table. SQLite appends the rowid to each
/// index entry, which breaks ties in the walk. An index changes no row or
/// answer, so it is not a versioned step.
pub fn ensure_entries_lru_index(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS entries_lru ON entries (last_access_unix_ms, updated_unix_ms);",
    )
    .map_err(map_sql)?;
    Ok(())
}

/// Maintain the sum of target sizes in a single row. This step is unversioned
/// so releases sharing a cache root still open the database. The table changes
/// nothing an older build reads, and the database triggers count its writes.
pub fn ensure_entries_total(conn: &Connection) -> Result<()> {
    if entries_total_installed(conn)? {
        return Ok(());
    }
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate).map_err(map_sql)?;
    if entries_total_installed(&tx)? {
        return Ok(());
    }
    // A surviving row may have missed writes while a trigger was absent.
    // Recount under the same write lock that installs the triggers.
    tx.execute_batch(&format!(
        "
        CREATE TABLE IF NOT EXISTS {ENTRIES_TOTAL} (
            rowid INTEGER PRIMARY KEY CHECK (rowid = 1),
            bytes INTEGER NOT NULL
        );
        CREATE TRIGGER IF NOT EXISTS {ENTRIES_TOTAL_ON_INSERT} AFTER INSERT ON entries
        BEGIN
            UPDATE {ENTRIES_TOTAL} SET bytes = bytes + NEW.size WHERE rowid = 1;
        END;
        CREATE TRIGGER IF NOT EXISTS {ENTRIES_TOTAL_ON_DELETE} AFTER DELETE ON entries
        BEGIN
            UPDATE {ENTRIES_TOTAL} SET bytes = bytes - OLD.size WHERE rowid = 1;
        END;
        CREATE TRIGGER IF NOT EXISTS {ENTRIES_TOTAL_ON_SIZE_UPDATE} AFTER UPDATE OF size ON entries
        BEGIN
            UPDATE {ENTRIES_TOTAL} SET bytes = bytes + (NEW.size - OLD.size) WHERE rowid = 1;
        END;
        INSERT INTO {ENTRIES_TOTAL} (rowid, bytes)
        VALUES (1, (SELECT COALESCE(SUM(size), 0) FROM entries))
        ON CONFLICT(rowid) DO UPDATE SET bytes = excluded.bytes;
        "
    ))
    .map_err(map_sql)?;
    tx.commit().map_err(map_sql)
}

/// The columns [`ensure_entries_validator_columns`] adds to `entries`, with
/// their declarations.
pub const ENTRIES_VALIDATOR_COLUMNS: [(&str, &str); 4] = [
    ("etag", "TEXT"),
    ("etag_strength", "TEXT"),
    ("mtime_ns", "INTEGER"),
    ("validator_cas_key", "TEXT"),
];

/// Add the nullable columns that record the validator a fill proved for its
/// row (see `ByteCacheEntry::validator`). The step is unversioned so releases
/// that support schema v3 keep sharing the root: their `INSERT`s name their
/// columns and leave these NULL, and their upserts leave them unchanged.
/// Readers treat a row whose `etag_strength` is NULL, or whose
/// `validator_cas_key` (the blob the record describes) is not its `cas_key`,
/// as recording nothing.
pub fn ensure_entries_validator_columns(conn: &Connection) -> Result<()> {
    if entries_validator_columns_present(conn)? {
        return Ok(());
    }
    let tx = Transaction::new_unchecked(conn, TransactionBehavior::Immediate).map_err(map_sql)?;
    for (column, declaration) in ENTRIES_VALIDATOR_COLUMNS {
        add_column_if_absent(&tx, "entries", column, declaration)?;
    }
    tx.commit().map_err(map_sql)
}

fn entries_validator_columns_present(conn: &Connection) -> Result<bool> {
    let mut present = 0usize;
    for (column, _) in ENTRIES_VALIDATOR_COLUMNS {
        let exists: bool = conn
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM pragma_table_info('entries') WHERE name = ?1)",
                params![column],
                |row| row.get(0),
            )
            .map_err(map_sql)?;
        present += usize::from(exists);
    }
    Ok(present == ENTRIES_VALIDATOR_COLUMNS.len())
}

fn entries_total_installed(conn: &Connection) -> Result<bool> {
    let has_objects: bool = conn
        .query_row(
            "SELECT COUNT(*) = 4 FROM sqlite_master
             WHERE (type = 'table' AND name = ?1)
                OR (type = 'trigger' AND tbl_name = 'entries' AND name IN (?2, ?3, ?4))",
            params![
                ENTRIES_TOTAL,
                ENTRIES_TOTAL_ON_INSERT,
                ENTRIES_TOTAL_ON_DELETE,
                ENTRIES_TOTAL_ON_SIZE_UPDATE
            ],
            |row| row.get(0),
        )
        .map_err(map_sql)?;
    if !has_objects {
        return Ok(false);
    }
    conn.query_row(
        &format!("SELECT EXISTS(SELECT 1 FROM {ENTRIES_TOTAL} WHERE rowid = 1)"),
        [],
        |row| row.get(0),
    )
    .map_err(map_sql)
}

/// Create the version table if this is the database's first open.
///
/// Safe when several first opens of one fresh database race, though it runs
/// as a plain autocommit statement. An opener that still has the table to
/// create needs the write lock to do it, so two such opens serialize, and
/// the one prepared before the other created the table finds the schema
/// changed once it gets the lock. SQLite then prepares the statement again,
/// `IF NOT EXISTS` sees the table, and the statement does nothing. The table
/// starts empty, and an empty table reads as version 0, so creating it never
/// seeds a version another opener has moved past.
fn ensure_schema_version_table(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS schema_version (
            rowid   INTEGER PRIMARY KEY CHECK (rowid = 1),
            version INTEGER NOT NULL
        );
        ",
    )
    .map_err(map_sql)?;
    Ok(())
}

// Each step below runs inside `migrate`'s transaction for that step and
// ends by writing its own version; none begins or commits a transaction of
// its own.

/// v0 → v1: stamp the legacy `entries` + `process_leases` shape as
/// v1. The `ALTER TABLE` adds `last_access_unix_ms` for DBs created
/// before the column existed; tolerated to fail when the column is
/// already there.
fn up_v1_seed_initial_schema(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS entries (
            resolved_target TEXT PRIMARY KEY NOT NULL,
            cas_key         TEXT NOT NULL,
            size            INTEGER NOT NULL,
            updated_unix_ms INTEGER NOT NULL,
            last_access_unix_ms INTEGER NOT NULL
        );
        CREATE TABLE IF NOT EXISTS process_leases (
            pid             INTEGER NOT NULL,
            started_unix_ms INTEGER NOT NULL,
            state_root      TEXT NOT NULL,
            PRIMARY KEY (pid, started_unix_ms)
        );
        ",
    )
    .map_err(map_sql)?;
    // A failed statement inside the step's transaction undoes only itself,
    // so tolerating this one leaves the rest of the step intact.
    let _ = conn.execute(
        "ALTER TABLE entries ADD COLUMN last_access_unix_ms INTEGER NOT NULL DEFAULT 0",
        [],
    );
    conn.execute(
        "
        UPDATE entries
        SET last_access_unix_ms = updated_unix_ms
        WHERE last_access_unix_ms = 0
        ",
        [],
    )
    .map_err(map_sql)?;
    set_version(conn, 1)?;
    Ok(())
}

/// v1 → v2: introduce `cache_entries` (CAS-keyed) alongside
/// `entries` (target-keyed). `cache_entries` is authoritative for
/// `pin_count` / `lease_count` / `verified_at`; existing rows are
/// mirrored over.
fn up_v2_add_cache_entries_table(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS cache_entries (
            cas_key       TEXT PRIMARY KEY NOT NULL,
            size          INTEGER NOT NULL,
            pin_count     INTEGER NOT NULL DEFAULT 0,
            lease_count   INTEGER NOT NULL DEFAULT 0,
            verified_at   INTEGER NOT NULL DEFAULT 0
        );
        ",
    )
    .map_err(map_sql)?;
    // One row per blob, however many targets name it.
    conn.execute(
        "
        INSERT OR IGNORE INTO cache_entries (cas_key, size)
        SELECT cas_key, size FROM entries
        ",
        [],
    )
    .map_err(map_sql)?;
    set_version(conn, 2)?;
    Ok(())
}

/// v2 → v3: attribute leases to the process that holds them.
///
/// - `cas_leases` counts each owner's leases on each blob. An owner is one
///   `CacheProcess`; the row goes away when its count does, hence the
///   `CHECK`.
/// - `cas_tombstones` marks a blob whose file a purge, or a publish that
///   could not replace it, had to leave in place, so the next publish of
///   that key replaces the file rather than adopting it.
///   `replace_failed_unix_ms` is when a publish last failed to replace it,
///   NULL until one has; publishes of the key back off for a while after
///   that (see `publish_cas` in the byte cache).
/// - `process_leases.owner` names the owner that wrote each row. Rows a v2
///   process wrote, before or after this step, have none.
///
/// `cache_entries.lease_count` stays the aggregate every eligibility check
/// reads, because a v2 process that was already running when this step ran
/// keeps counting its leases there, and only there. The step therefore keeps
/// every `lease_count` as it is: with no `cas_leases` rows yet, each one is
/// excess over the per-owner sum, belonging to v2 processes that may still
/// be alive. Recovery clears that excess once no v2 process can hold it;
/// nothing is dropped here.
///
/// # Why the step can run again over its own schema
///
/// A released v2 binary can record a database this step has migrated as
/// version 2 again (see the module docs), and the next v3 open then runs this
/// step over the tables and the column it created before. So each table is
/// created only if it is absent, the column is added only if it is absent,
/// and nothing already there is reset: the `cas_leases` rows are live owners'
/// leases, which recovery reaps by owner, and whatever a v2 binary added to
/// `lease_count` meanwhile is v2 excess, which recovery already treats as
/// such.
fn up_v3_add_owner_lease_tables(conn: &Connection) -> Result<()> {
    conn.execute_batch(
        "
        CREATE TABLE IF NOT EXISTS cas_leases (
            cas_key TEXT NOT NULL,
            owner   TEXT NOT NULL,
            count   INTEGER NOT NULL CHECK (count > 0),
            PRIMARY KEY (cas_key, owner)
        ) WITHOUT ROWID;
        CREATE TABLE IF NOT EXISTS cas_tombstones (
            cas_key                TEXT PRIMARY KEY,
            marked_unix_ms         INTEGER NOT NULL,
            replace_failed_unix_ms INTEGER
        ) WITHOUT ROWID;
        ",
    )
    .map_err(map_sql)?;
    add_column_if_absent(conn, "process_leases", "owner", "TEXT")?;
    set_version(conn, 3)?;
    Ok(())
}

/// Add `column`, declared as `declaration`, to `table` unless the table
/// already has it. Unlike the v1 step's `ALTER TABLE`, whose error is
/// ignored, this fails on any error, so a step that needs the column never
/// commits without it.
fn add_column_if_absent(
    conn: &Connection,
    table: &str,
    column: &str,
    declaration: &str,
) -> Result<()> {
    let present: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM pragma_table_info(?1) WHERE name = ?2)",
            params![table, column],
            |row| row.get(0),
        )
        .map_err(map_sql)?;
    if !present {
        conn.execute(
            &format!("ALTER TABLE {table} ADD COLUMN {column} {declaration}"),
            [],
        )
        .map_err(map_sql)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    //! `migrate`'s unit tests, then what it does when two openers of one
    //! database migrate it at the same time, and when a step stops partway.
    //!
    //! The race: hosts that share a cache root (a broker, the CLI, Kit) can
    //! open the cache together, each on its own connection. `migrate` used to
    //! read `schema_version` before it took any lock, and to apply each step
    //! as separate autocommit statements. Both openers could therefore read
    //! the same old version and both apply the same step: the later one reran
    //! the step's DDL and data copy over a database the other had already
    //! migrated. The v1 and v2 steps happen to tolerate a rerun (`IF NOT
    //! EXISTS`, `INSERT OR IGNORE`), so the visible damage was a version
    //! written twice or, from a fresh database, moved back to 1 underneath an
    //! opener already using version 2. A step that cannot rerun, as the v3
    //! step's `ALTER TABLE ... ADD COLUMN` could not before it checked for
    //! the column, makes the later opener fail outright. The same split meant a step that stopped partway, on an error
    //! or a crash, left its DDL and copied rows committed under the old
    //! version.
    //!
    //! The fix runs each step in one IMMEDIATE transaction that re-reads the
    //! version, runs the DDL and the copy, and bumps the version. A second
    //! opener then either finds the database current, or waits for the write
    //! lock and finds it current once the first commits. Both succeed, each
    //! step runs once, and a step that fails commits nothing.
    //!
    //! The race is driven through `on_migration`, which fires once the first
    //! opener has read the old version and before it applies anything. The
    //! seam starts the second opener on another thread and waits, bounded by
    //! [`WINDOW`], for the first thing that opener reports: its `migrate`
    //! returned, or its connection is waiting for the write lock. Before the
    //! fix, the second opener migrated the whole database inside that window
    //! and the first then reapplied the steps. Now the seam fires before the
    //! first opener takes the write lock, so the second still migrates inside
    //! the window, and the first, re-reading the version under the lock, finds
    //! nothing left to do. (Were the seam to fire inside the first step's
    //! transaction instead, the second would report its wait for the lock and
    //! the window would close at once; the tests pass either way.) A second
    //! opener that reports neither never raced the first, so the race tests
    //! fail their setup check rather than pass on a race that did not happen.
    //!
    //! Every step ends by writing its version, so the tests log each write to
    //! the `schema_version` row with a trigger. A step applied twice shows up
    //! as its version written twice; a version moved back shows up as a write
    //! lower than the one before it. The trigger lives in the database, so it
    //! sees both openers' writes, and it does not depend on how a step is
    //! written.

    use std::cell::RefCell;
    use std::path::Path;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, mpsc};
    use std::thread::JoinHandle;
    use std::time::Duration;

    use super::*;
    use rusqlite::Connection;

    /// How long the first opener's seam waits for the second opener to report
    /// that it finished or that it is waiting for the write lock. Either
    /// report arrives within milliseconds and ends the wait, so the bound only
    /// matters on a badly loaded machine, where a short one would fail the
    /// setup check spuriously.
    const WINDOW: Duration = crate::byte::TEST_EVENT_BOUND;

    /// Bound on collecting the second opener's result after the first opener's
    /// `migrate` returned. Nothing the second could wait on is held by then;
    /// its busy handler gives up after about five seconds regardless.
    const SETTLE: Duration = crate::byte::TEST_EVENT_BOUND;

    /// Three targets over two blobs, as an older binary's `entries` holds
    /// them; the v2 copy must produce one `cache_entries` row per blob.
    const SEEDED_TARGETS: i64 = 3;
    const SEEDED_BLOBS: [(&str, i64); 2] = [("aaaa", 4), ("bbbb", 7)];

    /// Open `db` with the pragmas `ByteCache` sets before it migrates.
    fn open_like_a_cache(db: &Path) -> Connection {
        let conn = Connection::open(db).unwrap();
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = NORMAL;
            PRAGMA busy_timeout = 5000;
            ",
        )
        .unwrap();
        conn
    }

    /// Log every write to the `schema_version` row, in order, from here on.
    /// Both triggers are needed: a step may insert the row or update it.
    fn log_version_writes(conn: &Connection) {
        conn.execute_batch(
            "
            CREATE TABLE version_writes (
                seq     INTEGER PRIMARY KEY,
                version INTEGER NOT NULL
            );
            CREATE TRIGGER version_write_by_insert AFTER INSERT ON schema_version
            BEGIN
                INSERT INTO version_writes (version) VALUES (NEW.version);
            END;
            CREATE TRIGGER version_write_by_update AFTER UPDATE ON schema_version
            BEGIN
                INSERT INTO version_writes (version) VALUES (NEW.version);
            END;
            ",
        )
        .unwrap();
    }

    fn version_writes(conn: &Connection) -> Vec<i64> {
        let mut statement = conn
            .prepare("SELECT version FROM version_writes ORDER BY seq")
            .unwrap();
        statement
            .query_map([], |row| row.get(0))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }

    /// A database at version 0 with only the version table, as `migrate`
    /// leaves one just before its first step, logging version writes.
    fn seed_fresh_database(db: &Path) {
        let conn = open_like_a_cache(db);
        ensure_schema_version_table(&conn).unwrap();
        assert_eq!(current(&conn).unwrap(), 0, "setup: a fresh database");
        log_version_writes(&conn);
    }

    /// A version-1 database as an older binary left it, with
    /// [`SEEDED_TARGETS`] targets over [`SEEDED_BLOBS`] in `entries`, logging
    /// version writes from here on.
    fn seed_v1_database(db: &Path) {
        let conn = open_like_a_cache(db);
        ensure_schema_version_table(&conn).unwrap();
        up_v1_seed_initial_schema(&conn).unwrap();
        conn.execute_batch(
            "
            INSERT INTO entries
                (resolved_target, cas_key, size, updated_unix_ms, last_access_unix_ms)
            VALUES
                ('file://a', 'aaaa', 4, 1, 1),
                ('file://b', 'aaaa', 4, 2, 2),
                ('file://c', 'bbbb', 7, 3, 3);
            ",
        )
        .unwrap();
        assert_eq!(current(&conn).unwrap(), 1, "setup: a version-1 database");
        log_version_writes(&conn);
    }

    fn table_count(conn: &Connection, name: &str) -> i64 {
        conn.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
            params![name],
            |row| row.get(0),
        )
        .unwrap()
    }

    fn stored_total(conn: &Connection) -> i64 {
        conn.query_row(
            "SELECT bytes FROM entries_total WHERE rowid = 1",
            [],
            |row| row.get(0),
        )
        .unwrap()
    }

    fn summed_sizes(conn: &Connection) -> i64 {
        conn.query_row("SELECT COALESCE(SUM(size), 0) FROM entries", [], |row| {
            row.get(0)
        })
        .unwrap()
    }

    fn insert_entry(conn: &Connection, target: &str, size: i64) {
        conn.execute(
            "INSERT INTO entries (resolved_target, cas_key, size, updated_unix_ms, last_access_unix_ms)
             VALUES (?1, ?1, ?2, 1, 1)",
            params![target, size],
        )
        .unwrap();
    }

    fn copied_blobs(conn: &Connection) -> Vec<(String, i64)> {
        let mut statement = conn
            .prepare("SELECT cas_key, size FROM cache_entries ORDER BY cas_key")
            .unwrap();
        statement
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap()
    }

    fn seeded_blobs() -> Vec<(String, i64)> {
        SEEDED_BLOBS
            .iter()
            .map(|(key, size)| ((*key).to_owned(), *size))
            .collect()
    }

    /// Each step must write its version once, in increasing order, ending at
    /// the current version: never a version again, never a lower one.
    fn assert_each_version_written_once(conn: &Connection, from: i64) {
        let writes = version_writes(conn);
        let in_order = writes.windows(2).all(|pair| pair[0] < pair[1]);
        assert!(
            in_order
                && writes.first().is_some_and(|first| *first > from)
                && writes.last() == Some(&CURRENT_SCHEMA_VERSION),
            "migrating from version {from}, each step must write its version once and in \
             increasing order, but the version writes were {writes:?}: an opener that had \
             read version {from} applied steps the other opener had already applied"
        );
    }

    /// What the second opener reports to the first opener's window.
    enum Report {
        /// Its connection is waiting for a lock the first opener holds.
        Waiting,
        /// Its `migrate` returned.
        Done(std::result::Result<(), String>),
    }

    thread_local! {
        /// Where the second opener's busy handler reports its first wait. The
        /// busy handler takes a function pointer, so the channel is reached
        /// through the second opener's own thread.
        static REPORT_WAIT: RefCell<Option<mpsc::Sender<Report>>> = const {
            RefCell::new(None)
        };
    }

    /// The second opener's busy handler: report the first wait, then retry
    /// every millisecond for about as long as the cache's `busy_timeout`.
    fn report_wait(attempts: i32) -> bool {
        REPORT_WAIT.with(|report| {
            if let Some(events) = report.borrow_mut().take() {
                let _ = events.send(Report::Waiting);
            }
        });
        std::thread::sleep(Duration::from_millis(1));
        attempts < 5_000
    }

    /// The second opener, started inside the first opener's window.
    struct SecondOpener {
        thread: JoinHandle<()>,
        reports: mpsc::Receiver<Report>,
        /// What it reported while the window was open, if anything.
        in_window: Option<Report>,
    }

    /// Both openers' results, and whether the second raced the first.
    struct Race {
        first: Result<()>,
        second: std::result::Result<(), String>,
        /// Whether the second opener reported anything inside the window:
        /// that it finished, or that it waited for the write lock.
        raced: bool,
    }

    impl Race {
        fn assert_raced(&self) {
            assert!(
                self.raced,
                "setup: the second opener neither finished nor waited for the write lock \
                 while the first opener was between reading the old version and migrating, \
                 so the two never raced; the first opener's migrate returned {:?} and the \
                 second's {:?}",
                self.first, self.second
            );
        }
    }

    /// Migrate `db` from one opener while a second opener, on its own
    /// connection and thread, migrates it from inside the first's window.
    fn race_two_openers(db: &Path) -> Race {
        let second: Arc<Mutex<Option<SecondOpener>>> = Arc::default();
        let seam = {
            let started = AtomicBool::new(false);
            let second = Arc::clone(&second);
            let second_db = db.to_path_buf();
            on_migration(db, move |_version| {
                // Only the first opener's migration opens the window; the
                // second opener's own migration fires this seam too.
                if started.swap(true, Ordering::SeqCst) {
                    return;
                }
                let (reports_tx, reports) = mpsc::channel();
                let db = second_db.clone();
                let thread = std::thread::spawn(move || {
                    let mut conn = open_like_a_cache(&db);
                    REPORT_WAIT.with(|report| *report.borrow_mut() = Some(reports_tx.clone()));
                    conn.busy_handler(Some(report_wait)).unwrap();
                    let result = migrate(&conn).map_err(|error| error.to_string());
                    let _ = reports_tx.send(Report::Done(result));
                });
                let in_window = reports.recv_timeout(WINDOW).ok();
                if let Ok(mut second) = second.lock() {
                    *second = Some(SecondOpener {
                        thread,
                        reports,
                        in_window,
                    });
                }
            })
        };

        let conn = open_like_a_cache(db);
        let first = migrate(&conn);
        drop(seam);

        let opener = crate::byte::seam_fired(
            second.lock().unwrap().take(),
            "migration",
            "the first opener's migrate",
            &first,
        );
        let raced = opener.in_window.is_some();
        let second = match opener.in_window {
            Some(Report::Done(result)) => result,
            _ => loop {
                match opener.reports.recv_timeout(SETTLE) {
                    Ok(Report::Done(result)) => break result,
                    Ok(Report::Waiting) => {}
                    Err(error) => panic!(
                        "the second opener's migrate must return once the first opener's \
                         has: {error}"
                    ),
                }
            },
        };
        opener.thread.join().expect("second opener thread");
        Race {
            first,
            second,
            raced,
        }
    }

    #[test]
    fn installing_the_entries_total_counts_existing_targets_and_starts_at_zero_on_a_fresh_database()
    {
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("index.sqlite");
        seed_v1_database(&db);
        let seeded = open_like_a_cache(&db);
        migrate(&seeded).unwrap();
        ensure_entries_total(&seeded).unwrap();
        assert_eq!(stored_total(&seeded), 15);

        let fresh = Connection::open_in_memory().unwrap();
        migrate(&fresh).unwrap();
        ensure_entries_total(&fresh).unwrap();
        assert_eq!(stored_total(&fresh), 0);
    }

    #[test]
    fn the_entries_total_tracks_inserts_publications_and_deletes_and_skips_touches() {
        let conn = Connection::open_in_memory().unwrap();
        migrate(&conn).unwrap();
        ensure_entries_total(&conn).unwrap();
        insert_entry(&conn, "a", 4);
        assert_eq!(stored_total(&conn), 4);
        conn.execute_batch(
            "INSERT INTO entries (resolved_target, cas_key, size, updated_unix_ms, last_access_unix_ms)
             VALUES ('a', 'bbbb', 7, 2, 2)
             ON CONFLICT(resolved_target) DO UPDATE SET
                 cas_key = excluded.cas_key, size = excluded.size,
                 updated_unix_ms = excluded.updated_unix_ms,
                 last_access_unix_ms = excluded.last_access_unix_ms;",
        )
        .unwrap();
        assert_eq!(stored_total(&conn), 7);
        let before_touch = conn.total_changes();
        conn.execute(
            "UPDATE entries SET last_access_unix_ms = 3 WHERE resolved_target = 'a'",
            [],
        )
        .unwrap();
        assert_eq!(conn.total_changes() - before_touch, 1);
        assert_eq!(stored_total(&conn), 7);

        insert_entry(&conn, "b", 5);
        insert_entry(&conn, "c", 6);
        conn.execute("DELETE FROM entries WHERE resolved_target = 'a'", [])
            .unwrap();
        assert_eq!(stored_total(&conn), 11);
        conn.execute("DELETE FROM entries", []).unwrap();
        assert_eq!(stored_total(&conn), 0);
    }

    #[test]
    fn rolling_back_a_transaction_or_publication_savepoint_restores_the_entries_total() {
        let mut conn = Connection::open_in_memory().unwrap();
        migrate(&conn).unwrap();
        ensure_entries_total(&conn).unwrap();
        insert_entry(&conn, "a", 4);

        let tx = conn.transaction().unwrap();
        insert_entry(&tx, "b", 7);
        assert_eq!(stored_total(&tx), 11);
        tx.rollback().unwrap();
        assert_eq!(stored_total(&conn), 4);

        let tx = conn.transaction().unwrap();
        tx.execute_batch("SAVEPOINT publication_rows; DELETE FROM entries;")
            .unwrap();
        assert_eq!(stored_total(&tx), 0);
        tx.execute_batch("ROLLBACK TO publication_rows; RELEASE publication_rows;")
            .unwrap();
        tx.commit().unwrap();
        assert_eq!(stored_total(&conn), 4);
        assert_eq!(stored_total(&conn), summed_sizes(&conn));
    }

    #[test]
    fn writes_from_a_connection_that_never_installed_the_total_are_counted() {
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("index.sqlite");
        let conn = open_like_a_cache(&db);
        migrate(&conn).unwrap();
        let writer = Connection::open(&db).unwrap();
        insert_entry(&writer, "a", 4);
        ensure_entries_total(&conn).unwrap();
        insert_entry(&writer, "b", 7);
        assert_eq!(stored_total(&conn), 11);
        assert_eq!(stored_total(&conn), summed_sizes(&conn));
    }

    #[test]
    fn checking_an_installed_entries_total_succeeds_while_a_writer_holds_the_lock() {
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("index.sqlite");
        let writer = open_like_a_cache(&db);
        migrate(&writer).unwrap();
        ensure_entries_total(&writer).unwrap();
        let conn = open_like_a_cache(&db);
        conn.busy_timeout(Duration::ZERO).unwrap();
        writer.execute_batch("BEGIN IMMEDIATE").unwrap();
        ensure_entries_total(&conn).unwrap();
        writer.execute_batch("ROLLBACK").unwrap();
    }

    #[test]
    fn repairing_an_incomplete_install_recounts_entries_and_tracks_subsequent_writes() {
        let conn = Connection::open_in_memory().unwrap();
        migrate(&conn).unwrap();
        ensure_entries_total(&conn).unwrap();
        conn.execute_batch("DROP TRIGGER entries_total_on_insert")
            .unwrap();
        insert_entry(&conn, "a", 4);
        assert_eq!(stored_total(&conn), 0);
        ensure_entries_total(&conn).unwrap();
        assert_eq!(stored_total(&conn), summed_sizes(&conn));
        insert_entry(&conn, "b", 7);
        assert_eq!(stored_total(&conn), 11);

        for damage in ["DELETE FROM entries_total", "DROP TABLE entries_total"] {
            conn.execute_batch(damage).unwrap();
            ensure_entries_total(&conn).unwrap();
            assert_eq!(stored_total(&conn), summed_sizes(&conn));
        }
    }

    #[test]
    fn concurrent_installers_count_each_existing_target_once() {
        const OPENERS: usize = 4;
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("index.sqlite");
        seed_v1_database(&db);
        let conn = open_like_a_cache(&db);
        migrate(&conn).unwrap();
        let start = std::sync::Barrier::new(OPENERS);
        let connections: Vec<_> = (0..OPENERS).map(|_| open_like_a_cache(&db)).collect();
        std::thread::scope(|scope| {
            for opener in connections {
                let start = &start;
                scope.spawn(move || {
                    start.wait();
                    ensure_entries_total(&opener).unwrap();
                });
            }
        });
        assert_eq!(stored_total(&conn), 15);
        assert_eq!(stored_total(&conn), summed_sizes(&conn));
    }

    #[test]
    fn migrate_starts_at_zero_and_advances_to_current() {
        let conn = Connection::open_in_memory().unwrap();
        // `current` needs the table to exist; pre-migrate it does not.
        ensure_schema_version_table(&conn).unwrap();
        assert_eq!(current(&conn).unwrap(), 0);
        migrate(&conn).unwrap();
        assert_eq!(current(&conn).unwrap(), CURRENT_SCHEMA_VERSION);
    }

    #[test]
    fn migrate_is_idempotent_on_repeat() {
        let conn = Connection::open_in_memory().unwrap();
        migrate(&conn).unwrap();
        migrate(&conn).unwrap();
        migrate(&conn).unwrap();
        assert_eq!(current(&conn).unwrap(), CURRENT_SCHEMA_VERSION);
    }

    #[test]
    fn migrate_rejects_newer_schema_version() {
        let conn = Connection::open_in_memory().unwrap();
        migrate(&conn).unwrap();
        conn.execute(
            "UPDATE schema_version SET version = ?1 WHERE rowid = 1",
            params![CURRENT_SCHEMA_VERSION + 1],
        )
        .unwrap();
        let err = migrate(&conn).unwrap_err();
        assert_eq!(err.code(), ErrorCode::Unsupported);
    }

    #[test]
    fn a_build_older_than_the_database_refuses_it_and_writes_nothing() {
        // A current database, opened by a build whose own current version is
        // one lower: a v2 binary meeting a v3 database.
        let conn = Connection::open_in_memory().unwrap();
        migrate(&conn).unwrap();
        log_version_writes(&conn);
        let older = CURRENT_SCHEMA_VERSION - 1;

        let error = migrate_to(&conn, older).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Unsupported);
        assert!(
            error.message().contains(&format!(
                "on-disk schema version {CURRENT_SCHEMA_VERSION} is newer than supported {older}"
            )),
            "the refusal must name both versions: {error}"
        );
        assert_eq!(current(&conn).unwrap(), CURRENT_SCHEMA_VERSION);
        assert!(
            version_writes(&conn).is_empty(),
            "a refused database must be left as it was found"
        );
        assert!(conn.is_autocommit());
    }

    #[test]
    fn an_older_opener_that_waited_out_a_newer_ones_migration_refuses_the_result() {
        // The newer build migrates the database past the older one between
        // the older one's first read and its first step, so only the version
        // re-read under the write lock can catch it.
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("index.sqlite");
        seed_v1_database(&db);
        let older = CURRENT_SCHEMA_VERSION - 1;
        let newer_ran = Arc::new(AtomicBool::new(false));
        let seam = {
            let newer_ran = Arc::clone(&newer_ran);
            let newer_db = db.clone();
            on_migration(&db, move |_version| {
                // The newer opener's own migration fires this seam too.
                if newer_ran.swap(true, Ordering::SeqCst) {
                    return;
                }
                let newer = open_like_a_cache(&newer_db);
                migrate(&newer).expect("the newer opener migrates the database");
            })
        };

        let conn = open_like_a_cache(&db);
        let migrated = migrate_to(&conn, older);
        drop(seam);
        // Setup: the older opener must have read version 1 and fired the seam.
        crate::byte::seam_fired(
            newer_ran.load(Ordering::SeqCst).then_some(()),
            "migration",
            "the older opener's migrate_to",
            &migrated,
        );
        let error = migrated.unwrap_err();
        assert_eq!(error.code(), ErrorCode::Unsupported, "{error}");
        assert!(conn.is_autocommit());
        assert_eq!(current(&conn).unwrap(), CURRENT_SCHEMA_VERSION);
        assert_each_version_written_once(&conn, 1);
    }

    #[test]
    fn cache_entries_table_seeds_from_entries() {
        let conn = Connection::open_in_memory().unwrap();
        ensure_schema_version_table(&conn).unwrap();
        up_v1_seed_initial_schema(&conn).unwrap();
        conn.execute(
            "INSERT INTO entries (resolved_target, cas_key, size, updated_unix_ms, last_access_unix_ms) \
             VALUES ('test://a/x', 'deadbeef', 4, 1, 1)",
            [],
        )
        .unwrap();
        migrate(&conn).unwrap();
        let count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM cache_entries WHERE cas_key = 'deadbeef'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);
    }

    #[test]
    fn a_v2_database_with_live_leases_migrates_to_v3_keeping_every_count_and_row() {
        let conn = Connection::open_in_memory().unwrap();
        migrate_to(&conn, 2).unwrap();
        assert_eq!(current(&conn).unwrap(), 2, "setup: a version-2 database");
        // What running v2 processes leave behind: a blob two leases and a
        // pin hold, an idle one, and the row of the process holding them.
        conn.execute_batch(
            "
            INSERT INTO cache_entries (cas_key, size, pin_count, lease_count, verified_at)
            VALUES ('aaaa', 4, 1, 2, 9), ('bbbb', 7, 0, 0, 0);
            INSERT INTO process_leases (pid, started_unix_ms, state_root)
            VALUES (4242, 17, '/state');
            ",
        )
        .unwrap();

        migrate(&conn).unwrap();
        assert_eq!(current(&conn).unwrap(), 3);

        let blobs: Vec<(String, i64, i64, i64, i64)> = conn
            .prepare(
                "SELECT cas_key, size, pin_count, lease_count, verified_at \
                 FROM cache_entries ORDER BY cas_key",
            )
            .unwrap()
            .query_map([], |row| {
                Ok((
                    row.get(0)?,
                    row.get(1)?,
                    row.get(2)?,
                    row.get(3)?,
                    row.get(4)?,
                ))
            })
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            blobs,
            vec![
                ("aaaa".to_owned(), 4, 1, 2, 9),
                ("bbbb".to_owned(), 7, 0, 0, 0)
            ],
            "the v2 counts must carry over as they were: a v2 process may still hold them"
        );
        let processes: Vec<(i64, i64, String, Option<String>)> = conn
            .prepare("SELECT pid, started_unix_ms, state_root, owner FROM process_leases")
            .unwrap()
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            processes,
            vec![(4242, 17, "/state".to_owned(), None)],
            "a v2 process's row must survive, with no owner"
        );
        // No owner holds the carried-over counts yet: they are all excess
        // over the per-owner sum, which is what marks them as v2 leases.
        for table in ["cas_leases", "cas_tombstones"] {
            assert_eq!(table_count(&conn, table), 1, "{table} must exist");
            let rows: i64 = conn
                .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(rows, 0, "{table} must start empty");
        }
        conn.execute(
            "INSERT INTO cas_leases (cas_key, owner, count) VALUES ('aaaa', '1-0f', 1)",
            [],
        )
        .expect("an owner's lease row");
        conn.execute(
            "INSERT INTO cas_leases (cas_key, owner, count) VALUES ('bbbb', '1-0f', 0)",
            [],
        )
        .expect_err("an owner with no leases has no row");
    }

    #[test]
    fn a_database_a_released_v2_binary_set_back_to_v2_migrates_to_v3_again_keeping_its_rows() {
        // The released v2 binary reads the version once, before it takes any
        // lock, and then runs its steps as plain autocommit statements, each
        // ending with an unconditional version write. One that read version 0
        // or 1 just before a v3 opener migrated the database therefore reruns
        // its v1 and v2 steps afterwards: their DDL is `IF NOT EXISTS` and
        // their copy `INSERT OR IGNORE`, so they succeed, and their version
        // writes leave a v3 schema recorded as version 2. Every v3 open then
        // reruns the v3 step over its own tables, and must heal the database
        // rather than fail on them, keeping the rows live v3 owners wrote.
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("index.sqlite");
        let conn = open_like_a_cache(&db);
        migrate(&conn).unwrap();
        conn.execute_batch(
            "
            INSERT INTO cache_entries (cas_key, size, lease_count) VALUES ('aaaa', 4, 3);
            INSERT INTO cas_leases (cas_key, owner, count) VALUES ('aaaa', '1-0f', 2);
            INSERT INTO cas_tombstones (cas_key, marked_unix_ms) VALUES ('bbbb', 5);
            INSERT INTO process_leases (pid, started_unix_ms, state_root, owner)
            VALUES (1, 17, '/state', '1-0f');
            ",
        )
        .unwrap();

        // The released v2 binary's steps, run as it runs them: outside any
        // transaction, after the v3 migration committed.
        up_v1_seed_initial_schema(&conn).unwrap();
        up_v2_add_cache_entries_table(&conn).unwrap();
        assert_eq!(
            current(&conn).unwrap(),
            2,
            "setup: the released v2 steps set the v3 database back to version 2"
        );

        migrate(&conn).expect(
            "a v3 open of a database a released v2 binary set back to version 2 must \
             migrate it again, not fail on the v3 tables already there",
        );
        assert_eq!(current(&conn).unwrap(), CURRENT_SCHEMA_VERSION);
        let leases: Vec<(String, String, i64)> = conn
            .prepare("SELECT cas_key, owner, count FROM cas_leases")
            .unwrap()
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
            .unwrap()
            .collect::<rusqlite::Result<_>>()
            .unwrap();
        assert_eq!(
            leases,
            vec![("aaaa".to_owned(), "1-0f".to_owned(), 2)],
            "a live owner's lease rows must survive the rerun"
        );
        let lease_count: i64 = conn
            .query_row(
                "SELECT lease_count FROM cache_entries WHERE cas_key = 'aaaa'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(lease_count, 3, "the aggregate must be kept as it is");
        let tombstones: i64 = conn
            .query_row("SELECT COUNT(*) FROM cas_tombstones", [], |row| row.get(0))
            .unwrap();
        assert_eq!(tombstones, 1, "a tombstone must survive the rerun");
        let owner: Option<String> = conn
            .query_row(
                "SELECT owner FROM process_leases WHERE pid = 1",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(owner.as_deref(), Some("1-0f"));
        migrate(&conn).unwrap();
        assert_eq!(current(&conn).unwrap(), CURRENT_SCHEMA_VERSION);
    }

    #[test]
    fn two_openers_racing_a_v1_database_both_succeed_and_migrate_it_once() {
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("index.sqlite");
        seed_v1_database(&db);

        let race = race_two_openers(&db);
        race.assert_raced();
        if let Err(error) = &race.first {
            panic!("the first opener's migration must succeed alongside the second's: {error}");
        }
        if let Err(error) = &race.second {
            panic!("the second opener's migration must succeed alongside the first's: {error}");
        }

        let conn = open_like_a_cache(&db);
        assert_eq!(
            current(&conn).unwrap(),
            CURRENT_SCHEMA_VERSION,
            "both openers returned, so the database must be current"
        );
        assert_each_version_written_once(&conn, 1);
        assert_eq!(
            table_count(&conn, "cache_entries"),
            1,
            "the v2 table must exist once the race settles"
        );
        assert_eq!(
            copied_blobs(&conn),
            seeded_blobs(),
            "the v2 copy must hold each seeded blob once, none duplicated or lost"
        );
        let targets: i64 = conn
            .query_row("SELECT COUNT(*) FROM entries", [], |row| row.get(0))
            .unwrap();
        assert_eq!(
            targets, SEEDED_TARGETS,
            "migrating must not add or drop target rows"
        );
    }

    #[test]
    fn two_openers_racing_a_fresh_database_never_move_its_version_backwards() {
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("index.sqlite");
        seed_fresh_database(&db);

        let race = race_two_openers(&db);
        race.assert_raced();
        if let Err(error) = &race.first {
            panic!("the first opener's migration must succeed alongside the second's: {error}");
        }
        if let Err(error) = &race.second {
            panic!("the second opener's migration must succeed alongside the first's: {error}");
        }

        let conn = open_like_a_cache(&db);
        assert_eq!(
            current(&conn).unwrap(),
            CURRENT_SCHEMA_VERSION,
            "both openers returned, so the database must be current"
        );
        assert_each_version_written_once(&conn, 0);
    }

    #[test]
    fn a_step_that_fails_before_its_version_bump_commits_none_of_its_schema_or_data() {
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("index.sqlite");
        seed_v1_database(&db);
        // The step stops at its last statement, after its DDL and its copy
        // ran, as a crash just before the bump would leave it.
        let conn = open_like_a_cache(&db);
        conn.execute_batch(
            "
            CREATE TRIGGER stop_bump_by_insert BEFORE INSERT ON schema_version
            WHEN NEW.version > 1
            BEGIN
                SELECT RAISE(ABORT, 'stopped before the version bump');
            END;
            CREATE TRIGGER stop_bump_by_update BEFORE UPDATE ON schema_version
            WHEN NEW.version > 1
            BEGIN
                SELECT RAISE(ABORT, 'stopped before the version bump');
            END;
            ",
        )
        .unwrap();

        let error = migrate(&conn).expect_err("a step stopped before its bump must fail migrate");
        assert!(
            error.message().contains("stopped before the version bump"),
            "setup: migrate must fail at the stopped bump, not elsewhere: {error}"
        );
        assert!(
            conn.is_autocommit(),
            "a failed migration must not leave its transaction open on the connection"
        );
        drop(conn);

        // What any other opener now finds.
        let conn = open_like_a_cache(&db);
        assert_eq!(
            current(&conn).unwrap(),
            1,
            "a step that failed must leave the database at its prior version"
        );
        assert_eq!(
            table_count(&conn, "cache_entries"),
            0,
            "a step that failed before its version bump must roll back its DDL and copy, but \
             the v2 table and its copied rows were committed under version 1: a partially \
             applied schema"
        );

        conn.execute_batch(
            "
            DROP TRIGGER stop_bump_by_insert;
            DROP TRIGGER stop_bump_by_update;
            ",
        )
        .unwrap();
        migrate(&conn).expect("a retry after the failed step must migrate cleanly");
        assert_eq!(current(&conn).unwrap(), CURRENT_SCHEMA_VERSION);
        assert_eq!(
            copied_blobs(&conn),
            seeded_blobs(),
            "the retried copy must hold each seeded blob once"
        );
    }

    #[test]
    fn many_first_opens_of_one_new_database_all_migrate_it() {
        // No seam: the openers start together on a file none of them has
        // created the version table in, so they also race that table's
        // creation and every step from version 0. Each checks the version as
        // soon as its own `migrate` returns, since that is when a sibling
        // still reapplying an early step would show as a version moved back.
        const OPENERS: usize = 8;
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("index.sqlite");
        let start = Arc::new(std::sync::Barrier::new(OPENERS));
        let openers: Vec<JoinHandle<std::result::Result<(), String>>> = (0..OPENERS)
            .map(|_| {
                let db = db.clone();
                let start = Arc::clone(&start);
                std::thread::spawn(move || {
                    // Opened as a cache opens it, so the openers' switches to
                    // WAL wait for, and retry past, one another too.
                    let conn = crate::byte::open_index_connection(&db).unwrap();
                    start.wait();
                    migrate(&conn).map_err(|error| error.to_string())?;
                    match current(&conn) {
                        Ok(CURRENT_SCHEMA_VERSION) => Ok(()),
                        other => Err(format!("migrate returned, then read version {other:?}")),
                    }
                })
            })
            .collect();
        for opener in openers {
            if let Err(error) = opener.join().expect("opener thread") {
                panic!("every first open of a new database must migrate it: {error}");
            }
        }
        let conn = open_like_a_cache(&db);
        assert_eq!(current(&conn).unwrap(), CURRENT_SCHEMA_VERSION);
    }
}
