# ovstorage-cache

> **Implementation status banner.** This document is largely **spec / target design**, not the current shipped behavior. The crate is a synchronous CAS-and-index helper with one SQLite file `index.sqlite` carrying seven tables: `entries` + `entries_total` + `process_leases` + `cache_entries` + `cas_leases` + `cas_tombstones` + `schema_version`. Each major section below is tagged: **(implemented)** = present, **(partial)** = shipped in reduced form, **(spec)** = designed but not in code, **(scaffolded)** = type/module skeleton present but not yet wired through the `Cache::open` happy path, **(deferred)** = explicitly out-of-scope for the bootstrap crate. Concrete implementation gaps are enumerated in [Implementation notes](#implementation-notes).
>
> **What's implemented.** Versioned `migrations` framework with `schema_version` table; `cache_entries` table with `cas_key` PK; `CURRENT_SCHEMA_VERSION = 3` exposed at the crate root. The byte cache implementation now lives behind `ByteCache`; `Cache` remains a compatibility alias for existing callers until the host cutover. The index transaction orders content writes. `lease::{CacheProcess, Lease}` (RAII drop semantics, cleanup-closure pattern), `fs_probe::{fs_kind, FsKind}` + `OVSTORAGE_ALLOW_NETWORK_FS` env override, `observer::{Observer, LookupOutcome, FillOutcome, EvictionReason, NoopObserver}` — all wired into `ByteCache::open` / `put` / `get_entry` / `evict_to_limit`. `CacheOptions` carries the `observer` field. The in-memory `MetadataCache` implementation and its TTL, budget, cost-flag coverage, and invalidation tests are also ported into this crate; `ovstorage` still owns the active host wiring until the factory cutover. Each `CacheProcess` is one lease owner with an id of its own (`<pid>_<16 hex digits>`, never reused), and owns its on-disk sentinel at `<cache_root>/ovcache-1/state/processes/<owner>.lock`; the on-disk file is unlinked (while still locked, then unlocked) only when the last `Arc<CacheProcess>` drops, so a live `Lease` or sibling `ByteCache` handle keeps the sentinel held across the originating cache's drop. An owner publishes its sentinel already locked (created and locked as `<owner>.lock.pending`, then renamed into place), so no reaper, a released v2 binary's included, ever finds a live owner's sentinel free; every sentinel holder of this release, including recovery reaping a dead one, unlinks before it unlocks, and a probe's lock counts only while the path still names the locked file. See [Lease owners](#lease-owners-implemented). `fs_kind` consults `statfs(2).f_type` on Linux against the NFS/CIFS/SMB/FUSE/Lustre/Ceph/GFS2/AFS/OCFS2 magic-number table; non-Linux targets fall back to the UNC string heuristic. The `ByteCache::lease(cas_key)` API mints leases that count in their owner's `cas_leases` row and in `cache_entries.lease_count`, and pin rows against eviction; `lease()` verifies the backing CAS file exists before minting so a stale `cache_entries` row never produces a lease pointing at nothing.
>
> `Cache::recover()` walks the `processes/` directory, reaps dead sentinels and the lease and process rows of the owners they belonged to (judged by sentinel, never by pid; see [Lease owners](#lease-owners-implemented)), and repairs the index by removing rows whose CAS files are missing (only while the row still names the missing blob). It also reaps the staging dirs of runs that died. A publication links its CAS file inside the transaction that writes its rows, so a committed row always has its file; for that span the staged blob is named `<cas_key>.<n>.pub` in the run's staging dir (`n` unique to the publication), and the name is removed once the rows commit; a publication whose COMMIT fails and whose blob cannot be reclaimed keeps its marker, and a clean drop then leaves the staging dir for the next recovery to settle. So a marker left in a dead run's dir names exactly a blob a crash may have stranded with no row. A `cache_root` has one index, `<cache_root>/ovcache-1/state/index.sqlite`, so every staging dir under the root is that index's to settle. Settling unlinks a marked blob only when the marker is that very file (the dead run's link created it, or its replace of a corrupt or wrong-size file put it there) and, rechecked under the SQLite write lock, no row tracks it. Recovery never walks `sha256/`. `Cache::sweep_rowless_blobs()` is the explicit full sweep for blobs no row tracks: ones left by an index that was started cold over an existing root. `Cache::doctor()` is the dry-run variant of recovery, and counts the rows recovery would tear down for dead owners and v2 processes and the publications settling would reclaim. Recovery runs automatically at every `Cache::open` / `open_with_options`, followed by an eviction pass, so a dry run on such a handle counts only what has gone stale since. `ByteCache::open_for_inspection(config, options)` opens the same way but skips that recovery and eviction, leaving a crash's sentinels, staging dirs, rows and stale counts for `doctor()` to count. It is not read-only: it still creates the missing store and index, holds its own sentinel, process row and staging dir until it drops, and an explicit `recover()` or `gc()` on it acts as on any handle.
>
> `CacheHandle::lookup` / `lease` / `gc` / `doctor` are additive methods on `Cache` alongside the `put` / `get` / `entry` surface. `CacheLookup { entry, lease }` pairs a checked entry with a pinning lease in one call; the check never buffers the blob (size from file metadata, the SHA-256 under `verify_checksums_on_read` over bounded chunks), so a hit costs the same memory at any object size. `get_entry` is the hit that returns the body in memory.
>
> A host calls `Cache::doctor`, `Cache::gc` and `Cache::status` through the Rust API. No CLI subcommand exposes them.
>
> `tests/multi_process.rs` exercises sentinel sharing across same-process opens, orphan-sentinel reaping by recovery, and lease-blocks-eviction lifecycle. `tests/crashed_lease_owner.rs` and `tests/crash_publication.rs` spawn child processes that abort mid-flight (holding a lease; between a publication's link and its commit) and check what recovery makes of what they left. `tests/one_index_per_root.rs` spawns a second process over one `cache_root` and checks that both write and read through its one index (an eviction in one keeps a blob the other leases). `tests/forked_lease_owner.rs` (Unix) spawns a child that opens the cache and forks, and checks that the forked child's leases are its own owner's and that dropping what it inherited leaves the parent's lease, sentinel and staging dir alone.
>
> **Remaining as (spec).** The `auth.sqlite` separation *as this crate's own second database* — the file itself ships, but `ovstorage` owns it and this crate neither creates nor locates it — the full `current_index` / `exact_index` / `guarded_index` schema split, the 11 metric families' field-level wiring (only the subset emitted by the current `Observer` calls is implemented), the `staging` / `policy_snapshots` / `routes` tables, and the dedicated `herd/<kind>/<key>.lock` / `gc.lock` directory trees remain spec-only.

## Purpose (partial)

`ovstorage-cache` runs inside client processes and the broker. It owns only the store in `<cache_root>/ovcache-1`. Processes share content-addressed bytes under `sha256/` and a SQLite WAL index under `state/` without a coordination daemon. The host library keeps its auth database in a separate directory.

Concretely the crate owns:

- CAS file lifecycle keyed on `content_digest`.
- SQLite WAL index for `current_index`, `exact_index`, `guarded_index`, `cache_entries`, `leases`, `staging`, `policy_snapshots`, `routes`. `auth.sqlite` is *not* one of them — it is `ovstorage`'s, under a directory of its own.
- `flock` (Linux/macOS) / `LockFileEx` (Windows) for cross-process serialization.
- Three-key herd-collapse (`current` / `guarded` / `exact`) with response-header cross-promotion.
- Atomic staging (write tee → digest → publish into CAS by rename).
- Crash recovery on startup.
- Network-FS refusal for `cache_root`, opt-in per host.

## Public surface [partial — see implementation note below]

The crate is consumed by `ovstorage` (one instance per process configuration) and by `ovstorage-broker` (against the broker's own roots). The two consumers see the same surface; the only difference is which `cache_root` they open. Plugins do not depend on `ovstorage-cache` directly — all plugin interaction with cache state goes through the host (`ovstorage` or `ovstorage-broker`).

The crate's API is an internal Rust API, but it is still a compatibility surface between workspace crates. It must stay small and stable enough that the dispatcher, broker, conformance harness, and bindings do not encode cache internals themselves. The durable shape is:

- **Open / close:** canonicalize roots, validate filesystem policy, create or migrate the two SQLite files, acquire the process sentinel, run bounded recovery, and expose a `CacheHandle`. Current `Cache::open` recovery is the lease-sentinel reap (`Cache::recover` walks `<cache_root>/ovcache-1/state/processes/`, drops rows owned by dead pids, and removes rows whose CAS files are missing) plus a per-instance staging reap that settles a dead run's in-flight publications (see the implementation note at the top). CAS verification is lazy on `Cache::get`. The richer scope advertised in this section ("create or migrate the two SQLite files, acquire the process sentinel, run bounded recovery") is the target shape; today only `index.sqlite` is created/migrated by this crate (`auth.sqlite` is owned by `ovstorage::auth::AuthRefreshLock`). Dropping the handle closes new cache operations but does not invalidate outstanding `Lease` or `LocalDelegate` values.
- **Lookup:** given a `ResolvedTarget`, `policy_partition`, and optional `if_match` etag precondition, return `Hit`, `Miss`, or `Pending` without contacting the backend. A hit always includes a lease and enough `ObjectInfo` to satisfy `materialize`, `read_bytes`, `read_stream`, and cheap `stat` after `get`.
- **Fill coordination:** given the same lookup inputs, create or join exactly one in-flight fetch per herd-collapse key. The host performs the network/plugin read; the cache crate owns the locks, waiters, response-header promotion, abort handoff, staging record, and CAS publish.
- **Commit / abort:** atomically publish staged bytes after digest verification and metadata capture, or discard staging on cancellation/error. Commits are idempotent by `txn_id`; aborts are best-effort because crash recovery owns the final cleanup.
- **Lease / GC:** hand back RAII leases for local files, track process liveness with one sentinel fd per canonical state dir, and evict only unleased CAS entries.
- **Auth state:** serialize OAuth refresh (cross-process) and persist credentials in `auth.sqlite`; the OAuth protocol itself remains in `ovstorage`. **(implemented)** — `ovstorage::auth` owns `auth.sqlite` (`refresh_records` for cross-process refresh coordination + `credential_records` for persisted credential metadata + `secrets` for the credential bytes + `connection_address_roots` for cached per-connection address roots). Two writers reach it: `ovstorage::auth::OAuthCredentialProvider` calls `SecretStore::put_many` directly and records the metadata row, and a loaded plugin persists its own refresh token through the host's `secret_put` callback, which the Rust host backs with the same `SecretStore`. Where the auth directory resolves is `ovstorage`'s decision and not this crate's. See "Secret handling on disk" below.
- **Policy and route snapshots:** store the policy and route epochs the host supplies, stamp cache metadata with them for diagnostics and broker-side coordination, but do not turn policy freshness into a library-side cache-hit gate.

Expected error mapping is also part of the surface: filesystem refusal returns `NetworkFilesystemRefused`; an unavailable index returns `StateRootUnavailable`; corrupt CAS bytes return `CacheCorrupt`; lock acquisition timeout returns `CacheLockContention`; ambiguous publish state returns `CommitAmbiguous`. Backend precondition failures remain `PreconditionFailed` / `NotFound` and are not synthesized by the cache unless the mismatch is between cached metadata and a caller-supplied `if_match`.

Implementation note: the crate provides one concrete slice of this design: one `cache_root`, CAS files under `cache_root/ovcache-1/sha256`, the index under `cache_root/ovcache-1/state`, SQLite WAL `index.sqlite` with versioned migrations (`entries` + `entries_total` + `process_leases` + `cache_entries` + `cas_leases` + `cas_tombstones` + `schema_version` tables), `<cache_root>/ovcache-1/state/processes/<owner>.lock` lease-owner sentinels via `Arc<CacheProcess>`, RAII `Lease` values counted per owner in `cas_leases` and in the aggregate `cache_entries.lease_count`, staging cleanup on open, atomic temp-file publish, lease-aware LRU eviction by byte cap, cache status reporting, index removal by exact key or prefix, CAS verification on read, `Cache::recover` / `Cache::doctor` startup sweep, `Observer` callbacks (`LookupOutcome` / `FillOutcome` / `EvictionReason` / `on_crash_recovery` / `on_lease`), and structured `fs_probe::fs_kind` plus the legacy UNC-string check for refusing network roots (with `OVSTORAGE_ALLOW_NETWORK_FS=1` override). `auth.sqlite` is owned by `ovstorage::auth::AuthRefreshLock` (cross-process OAuth refresh coordination via `refresh_records` + `OAuthCredentialProvider`'s credential metadata via `credential_records` + the credential bytes via `secrets` + the unused address-root seam `connection_address_roots`); the richer split `current_index` / `guarded_index` / `exact_index` families, policy snapshots, the dedicated `herd/`/`auth/`/`gc.lock` directory tree, age-aware GC sweep, and cross-host cache sharing are not implemented.

## Internals

### Store layout

The cache format contract in the maintainer docs defines the layout. `CacheConfig::store_dir()` names `<cache_root>/ovcache-1`. The store contains the blobs, staging directories and one index under `CacheConfig::state_dir()`. The auth directory is separate.

Lines marked `# spec` describe a target design outside `ovcache-1`.

```text
<cache_root>/ovcache-1/
  use.lock                            # shared while open, mtime records last ordinary use
  budget                              # bytes and format set by a later release
  limit                               # recorded root limit, never used for eviction
  apps/<32 hex>.app                   # product identity, library release and last use
  sha256/<2 hex>/<62 hex>             # CAS object bytes
  staging/<owner>-<seq>/...           # one dir per open cache, named after its lease owner (a v2
                                      #  run's: <pid>-<unix_ms>-<seq>); temp files, linked into
                                      #  sha256/ (spec: staging/<txn-id>/)
  state/
    index.sqlite                      # WAL-mode (cache_entries, entries, entries_total, process_leases,
                                      #           cas_leases, cas_tombstones, schema_version)
                                      # spec: also current_index/exact_index/guarded_index/leases/staging/
                                      #       policy_snapshots/routes
    index.sqlite-wal
    index.sqlite-shm
    locks/<sha256>.lock               # unregistered compare-and-swap
    locks/<sha256>.tracked-lock       # registration for availability swaps
    locks/<sha256>.live               # possible live availability row
    processes/<owner>.lock            # flock'd lease-owner sentinel, <owner> = <pid>_<16 hex digits>
                                      #  (one fd per process per state dir), locked as
                                      #  <owner>.lock.pending before it is renamed into place; a
                                      #  v2 process's is processes/<pid>.lock
    # spec: auth/<backend>.lock       # flock'd credential-refresh mutex (one per backend); the
                                      #  shipped equivalent is <auth_dir>/locks/auth/<sha256>.lock
                                      #  below, keyed per (backend_kind, connection_id)
    # spec: herd/<current|guarded|exact>/<key>.lock
                                      # flock'd herd-collapse sentinel
    # spec: gc.lock                   # flock'd GC mutex

<auth_dir>/                           # a separate directory; not derived from cache_root
  auth.sqlite                         # owned by ovstorage::auth::AuthRefreshLock (refresh_records,
                                      #  credential_records, secrets, connection_address_roots)
  auth.sqlite-wal
  auth.sqlite-shm
  locks/auth/<sha256>.lock            # flock'd refresh mutex, one per (backend_kind, connection_id)
```

`<auth_dir>` is not under this crate's root unless an operator points it
there — `OVSTORAGE_AUTH_DIR` and `ovstorage::init_auth_substrate` both take an
arbitrary path. What this crate guarantees is narrower: it never derives the
auth directory from `cache_root`, and no call site in this workspace does
either. Which directory a given process actually used is `ovstorage`'s to
answer — the substrate there resolves it, and `ovstorage-cache` has no code on
that path and cannot observe it.

Defaults:
- Linux: `cache_root = $XDG_CACHE_HOME/ovstorage/`.
- macOS: `cache_root = ~/Library/Caches/com.ovstorage/`.
- Windows: `cache_root = %LOCALAPPDATA%\ovstorage\Cache\`.

Override via configuration; `<auth_dir>` has its own, `OVSTORAGE_AUTH_DIR`, which this does not cover. Deleting `<cache_root>/ovcache-1` while no process uses it clears the cache and its index together; deleting only `<cache_root>/ovcache-1/state` discards the index and leaves blobs no row tracks, which `Cache::sweep_rowless_blobs` removes.

`cache = None` configures read-through (no byte caching) and opens no cache root.

#### One root (implemented)

Each ordinary open records the declared application name and version with the cache library release in `apps/`. A host with no declared identity records only the library release. A shared lock identifies active applications. The modification time records the last use. Inspection opens leave these records untouched. On Windows, record repair protects the `apps` directory itself against replacement. Keep the entire path through `<cache_root>/ovcache-1` stable while the cache is in use, including any Windows junctions.

Every open takes a shared whole-file lock on `use.lock` before accessing the store. An open waits about 30 seconds for a conflicting lock and then fails. The lock must be a regular file. A second hard link allows locking but prevents time updates, which would affect all names of the file. A symbolic link or Windows reparse point at its path waits out the same bound without resolving its target. The process holds its lock until its last handle and lease are gone. Ordinary opens update the modification time at acquisition and on final release. Inspection opens leave the time alone. The Unix epoch means no recorded use. While the creator initializes that time, a brief lock on the store directory on Unix or a denial of read sharing on Windows keeps other openers from stamping the file. Unix accounts need read and search permission on the store directory for this coordination, including on inspection opens.

On Linux and macOS, two copies of the cache library in one process cannot exclude each other’s index transactions. Load one copy per store in a process.

The store has one index under `<cache_root>/ovcache-1/state/`. Every process that opens this format shares it: the shared `use.lock`, the compare-and-swap locks under `state/locks/`, the lease-owner sentinels under `state/processes/`, and SQLite's own locking on `state/index.sqlite` coordinate access after initialization. Every path that unlinks a blob (eviction, reclaim, the corrupt-blob purge, crash settling, the rowless sweep) consults that one index's rows, leases and pins first. So no process can delete a blob another process has leased or pinned, and no configuration can put two indexes over one blob store.

No configuration surface takes a separate state directory for the byte cache. The `byte_cache` layer and the broker refuse a `state_root` key with `InvalidArgument` and this message (from `ovstorage_cache::state_root_refusal`):

```text
`state_root` is not a byte cache setting: the cache index lives in <cache_root>/ovcache-1/state (<path>). Drop `state_root`. An index kept in a state_root directory is not carried over
```

The store starts empty when only a root-level cache exists. Remove the separate `state_root` key. Delete earlier cache files only after all processes that use them have stopped. Each host uses a local cache root.

### Coordination primitives (partial)

> Content writes use unique staging files and rely on the index transaction for ordering. Compare-and-swap writers lock the registration or leave a `.lock` when unregistered. Each writer checks the path after locking and retries if it changed.

- **Herd-collapse, three keys** (`current`, `guarded`, `exact`). Each lock lives under `state/herd/<kind>/<stable-key>.lock`, where `<stable-key>` is a hex digest of the key tuple.
- **Lease tracking**: one lease-owner sentinel fd + `flock` per canonical state dir, shared by every cache handle in the process through an `Arc<CacheProcess>`. Individual `Lease` values are counted in SQLite rows owned by that owner's id. A live lease has no time-based maximum: it lasts until the host drops the `Lease` object and its count is given back, or until the owning process exits and the sentinel lock is released. The default 5-minute grace applies only to ambiguous orphan cleanup, not to active reads or returned `LocalDelegate` paths.
- **Credential refresh**: `flock` + SQLite `BEGIN EXCLUSIVE` against `auth/<backend>.lock` + the `refresh_records` row in `auth.sqlite`. In the shipped code that lock and that database are `ovstorage`'s, under `<auth_dir>`, not this crate's under `cache_root`. In the target shape here, the cache crate owns the lock file, the SQLite serialization, and the on-disk token-storage shape (see [SQLite schema](#sqlite-schema-sketch-spec--current-schema-is-much-smaller)); [ovstorage](../ovstorage/README.md) owns the credential flows (OAuth, S3 STS, Azure SAS, etc.) that drive the refresh. The same machinery serializes any backend whose credential is durable and needs single-writer refresh — not just OAuth.
- **GC**: `flock` on `gc.lock`.
- **Hot-path bookkeeping**: in-memory access-time queue, flushed once per second.

#### Lease owners (implemented)

- **Owners and sentinels.** Every cache this process opens over one canonical state dir shares one `Arc<CacheProcess>`: one lease owner. The owner has an id of its own, `<pid>_<16 hex digits>`, whose digits are random, so no two owners share an id: not two runs that reuse a pid (Windows reuses pids quickly, and every restart of a container is pid 1 again), and not two copies of the crate in one process (a host links the crate and also loads the plugin-cache cdylib, which carries another copy with a registry of its own; when sentinels were named by pid, the second copy's open blocked on the first's lock). The owner holds an exclusive `flock` (`LockFileEx` on Windows) on `<cache_root>/ovcache-1/state/processes/<owner>.lock` from before it writes any row until its last cache and last `Lease` are gone. Then it unlinks the file while still holding the lock, and only then releases it. The sentinel is published already locked: it is created and locked as `<owner>.lock.pending` and only then renamed to `<owner>.lock` (the lock goes with the file), so whoever finds `<owner>.lock` finds it locked for as long as the owner lives. That matters because a released v2 binary's recovery (v0.2.x, v0.3.0) takes any free `*.lock` for a dead process's and releases its lock before it unlinks the file: an owner that created `<owner>.lock` and then locked it could be found free in between and lose its sentinel to that unlink. Such a binary never looks at a `.pending` name, and recovery reaps a pending sentinel only once it is free and older than the 60 s setup grace (an owner that died before publishing). A sentinel is dead when a fresh descriptor can take its lock and the path still names the file the lock was taken on; recovery reaps a dead one in the same unlink-before-unlock order. That order spares a v2 process nothing: every released v2 binary opens its `<pid>.lock` and then locks it, and never looks at the path again once it has the lock, so one whose file is reaped in between (a dead process's whose pid it took over, or its own, found free between its create and its lock) runs on holding a file no path names and reads as dead from then on (see v2 processes below).
- **`fork()`.** Cache and lease handles do not cross `fork()`. An owner records the process that minted it, so a forked child (Python's `multiprocessing` with the `fork` start method, a daemonizing double fork) that opens the cache gets an owner of its own, with a sentinel of its own, although it inherited the parent's registry; counted under the parent's owner, its leases would read as dead once the parent's last cache dropped. Whatever the child inherited stays the parent's: dropping an inherited cache, a `Lease` the cache minted, or their `CacheProcess` in the child gives back no count and removes, deletes or unlocks nothing (the sentinel's lock lives on an open file description the child shares with the parent, so the child only closes its copy of the descriptor). The child must not otherwise use what it inherited, and a compare-and-swap operation or streaming put must not be held across a fork; a child that needs the cache opens its own.
- **Counting leases.** A lease counts twice, in one IMMEDIATE transaction: in its owner's `cas_leases(cas_key, owner, count)` row, and in the aggregate `cache_entries.lease_count`. Eviction, reclamation and the corrupt-blob purge read only the aggregate (`lease_count + pin_count = 0` means unpinned), and the aggregate is never below the sum of the owners' rows.
- **v2 processes.** A process of the previous release that already had the index open when it moved to schema v3 keeps running on it (a v2 binary refuses to open a v3 index, so no new one starts, short of the one first-open interleaving under [Schema invariants](#schema-invariants-spec) that sets the index back to version 2 until the next v3 open). It counts its leases only in `lease_count`, and names its sentinel `<cache_root>/ovcache-1/state/processes/<pid>.lock`: digits only, so never mistaken for an owner's. Its leases are therefore whatever an aggregate holds beyond the owners' sum, and since v3 leases count in the aggregate too, a v2 process honours them when it evicts. Recovery clears that excess only once no `<pid>.lock` is held. A v2 process can still lose its sentinel, and then reads as dead and has its counts cleared while it may still hold them: a v2 binary old enough to release its sentinel's lock before unlinking the file can lose it to its own unlink, and any released v2 binary loses it to a reap that finds it between creating the file and locking it. That window lasts only as long as such a binary keeps the index open. A v2 binary also writes its `process_leases` row before it creates its sentinel at all, so recovery takes a v2 row with no `<pid>.lock` for a dead process's only once the row is older than the 60 s setup grace.
- **Releasing.** Dropping a `Lease` gives its count back in one IMMEDIATE transaction on a connection of its own, which waits at most 1 s for the write lock: the owner's `cas_leases` row and the aggregate go down together, and if nothing else keeps the blob it is unlinked and untracked in the same transaction. A release the index refuses (the write lock held longer than that, a full disk, an I/O error) is queued on its owner, not lost: the next write by any cache of that owner retries it first, on that cache's own connection, waiting at most that same 1 s for the write lock before the write's own 5 s wait begins (so a lock still held costs the write, `lookup` included, at most a second more than it would anyway), and the owner's drop retries it once more before the sentinel goes. One still refused after that stays counted under the owner's name, and the next recovery takes it back with the rest of the dead owner's counts: the blob is over-retained for a while, never pinned for good.
- **Pinned delegates.** A leased blob may be a pinned delegate's file, which a consumer may have mapped (see `OvStorage_LocalDelegate` in `ovstorage.h`), so while `lease_count + pin_count > 0` nothing in this crate unlinks, renames over or writes it. Eviction, reclamation and the corrupt-blob purge already leave it in place; a publication that meets a leased file it must not adopt (tombstoned, or the wrong size) fails instead of replacing it, records no replace cooldown, and the caller serves that read uncached until the last lease is released and the next publication replaces the file. A published blob is read-only (its write bits cleared on POSIX, so `0444` from the usual `0644` while an owner-only blob stays owner-only; `FILE_ATTRIBUTE_READONLY` on Windows), set once its rows commit and its publication marker is gone; the crate clears the attribute itself before it unlinks or replaces a blob, which Windows requires. A `cache_root` has one index, so every process that could unlink the blob sees the lease.
- **Recovery.** Every open runs the same recovery, and `Cache::recover()` is the same pass. It judges each owner that has rows by its sentinel alone (missing or free is dead, held is live, its own owner is live; never a pid), takes each dead owner's counts out of the aggregate (clamped at zero) and deletes its `cas_leases` and `process_leases` rows, deletes the `process_leases` rows of v2 processes whose `<pid>.lock` is free, or missing with the latest row past the setup grace, and, once no `<pid>.lock` is held, sets every aggregate to its owners' sum. Both judgements start from the rows, not from the sentinels a pass reaped: recovery unlinks a dead sentinel before the transaction that deletes its rows, so rows a failed transaction kept are still found dead by the next recovery. The decision and the writes share one IMMEDIATE transaction, which `lease()`, `lookup()` and every release also take, so a lease taken while recovery decides is either seen or lands after the writes. Recovery surveys without the write lock first and takes it only when there is something to settle, deciding again under it before acting: a crashed owner's counts are reaped even while other processes stay open (a broker, say), and a recovery with nothing to settle neither waits for nor holds up any writer. `Cache::doctor()` counts the rows the same rules would tear down, without touching them.
- **Staging dirs.** Each cache's instance staging dir is `<cache_root>/ovcache-1/staging/<owner>-<seq>/`. Once its `.owner` lock is published, that lock decides whether the dir is live. Before then (an open still setting it up, or one that died first) the dir belongs to a dead run once its owner's sentinel is gone, with no grace, and while the owner lives a `.owner.pending` free for longer than the 60 s setup grace marks it dead. A v2 run's `<pid>-<unix_ms>-<seq>/` dir keeps the rules it had: its `.owner`, then its `.owner.pending` past the grace, then the run's `<pid>.lock` past the grace.

#### State machine and lifecycle (spec)

> The crate has no `Pending` / `Filling` / `Verifying` / `Publishing` / `Quarantined` states; `put` does staging-write → atomic rename → SQLite `INSERT … ON CONFLICT … DO UPDATE` synchronously, and `get` re-hashes the CAS file inline. There is no `staging` table, no `txn_id`, no `CommittedElsewhere` outcome, and no quarantine directory.

Each cacheable object moves through a small state machine. The state is split between SQLite rows and files so recovery can reconstruct the truth after a crash.

| State | Durable evidence | Allowed next states | Notes |
|-------|------------------|---------------------|-------|
| `Absent` | no index row points at a live `cas_key` | `Filling`, `Hit` | `Hit` can appear without a local fill when another process published first. |
| `Pending` | herd lock held by another process; no owned staging row | `Hit`, `Miss`, `Cancelled` | Waiters must not touch staging files directly; they observe completion through SQLite/index changes and waiter notification. |
| `Filling` | owned herd lock plus `staging(txn_id, ...)` row plus `staging/<txn-id>/bytes` | `Verifying`, `Aborted`, `RecoverableDebris` | The host may stream from plugin bytes, redirect bytes, or write-tee bytes. |
| `Verifying` | staging file closed; digest and response identity captured but CAS rename not yet committed | `Publishing`, `Aborted`, `RecoverableDebris` | Digest mismatch is `IntegrityFailure` or `CacheCorrupt` depending on whether bytes came from upstream or local disk. |
| `Publishing` | transaction updates `cache_entries` and one or more index rows, then atomically renames into `sha256/..` if absent | `Hit`, `CommittedElsewhere`, `CommitAmbiguous` | If the CAS file already exists with the same digest, reuse it and drop duplicate staging bytes. |
| `Hit` | index row points at `cas_key`, CAS file hashes to that `cas_key`, and a live lease row protects it | `Evictable`, `Invalidated`, `Quarantined` | A hit is exactness-gated only; policy epochs are diagnostics for library caches. |
| `Evictable` | `lease_count = 0` and no live lease rows reference `cas_key` | `Absent` | GC removes index references before unlinking the CAS file. |
| `Invalidated` | route or current-version rotation removes an index row but CAS may remain referenced elsewhere | `Absent`, `Hit` | Exact historical versions can stay valid after current rotates. |
| `Quarantined` | CAS file failed hash verification and was moved under `quarantine/` | `Absent` | All index references to the quarantined key are removed in the same recovery transaction. |

`CommittedElsewhere` is not an error. It is the normal result when two processes race and one publishes a CAS file before the other reaches rename. The loser must verify the existing file hashes to the expected `cas_key`, discard its staging directory, and return a lease on the existing entry.

#### Three-key herd-collapse rules (spec)

> Content fills run independently. The following coordination rules describe the target design.

The cache recognizes exactly three collapse keys:

- `current(resolved_target_hash, policy_partition)` for naked reads/stat-after-read with no populated `if_match`.
- `guarded(resolved_target_hash, identity_hash, policy_partition)` for reads with populated identity fields but no `version`.
- `exact(resolved_target_hash, version, policy_partition)` for reads where `if_match.version` is populated.

`policy_partition` separates callers whose cached bytes must not be shared even when they address the same resolved target. Direct mode normally uses one local partition per user/config profile. Broker-owned caches use the broker's route/tenant partition. `policy_partition` is not a freshness check; it is a storage namespace boundary.

Response headers can move waiters across keys, but never weaken exactness:

- A `current` fill that learns `identity` can satisfy matching `guarded` waiters once all populated identity fields match the response.
- A `current` or `guarded` fill that learns `version` can satisfy matching `exact` waiters for that version.
- If an `exact` fill for the learned version already exists, the weaker fill aborts its body transfer when the transport supports cancellation, hands waiters to the exact fill, and does not publish duplicate bytes.
- If a weaker fill finishes first, it may publish the CAS entry and populate all matching indexes in one transaction; the exact waiter then observes a hit.
- A mismatch on any populated `if_match` field fails the guarded/exact waiter with `PreconditionFailed` with `ErrorContext::Identity { new_etag }`; it does not fall back to current bytes.

The ordering of "weaker" to "stronger" is `current -> guarded -> exact`. Promotion may move waiters only to the same or stronger key. There is no demotion from `exact` to `guarded` or `current`.

#### Locking and transaction order (spec)

Every operation follows one lock order. This prevents deadlocks when a cache miss, OAuth refresh, GC, and process startup collide:

1. Process sentinel for the canonical state dir is acquired at open and held for the handle lifetime.
2. Operation-specific file lock: herd key, `auth/<backend>.lock`, or `gc.lock`.
3. SQLite transaction (`BEGIN IMMEDIATE` for index writes, `BEGIN EXCLUSIVE` for OAuth refresh).
4. CAS file handle or staging file handle.

The reverse order is forbidden. In particular, code must not open a CAS file, then wait on SQLite, then wait on a herd lock. Reads that already have a resolved hit may open the CAS file and create a lease inside one short transaction; once the lease row commits, the read can drop SQLite and stream/mmap under the lease.

Lock scope rules:

- Herd locks are held from "I am the elected filler" through commit/abort. They are not held while a waiter simply waits.
- SQLite write transactions are short: update staging progress, insert/delete lease rows, publish index rows, or advance GC. Long network reads happen outside SQLite transactions.
- OAuth refresh holds `auth/<backend>.lock` across the IdP call and the `auth.sqlite` commit because single-use refresh tokens require one in-flight refresh per backend.
- GC holds `gc.lock` while selecting candidates and deleting index rows, but drops it before slow directory sweeps that are not needed for correctness.
- Locks use canonical root paths. Symlinks, case aliases on Windows, and `..` segments must collapse to the same state dir before the sentinel path is chosen.

### SQLite schema (sketch) [spec — current schema is much smaller]

> The current schema is one DB file `<cache_root>/ovcache-1/state/index.sqlite` with these tables:
>
> ```sql
> CREATE TABLE entries (
>     resolved_target     TEXT PRIMARY KEY NOT NULL,
>     cas_key             TEXT NOT NULL,
>     size                INTEGER NOT NULL,
>     updated_unix_ms     INTEGER NOT NULL,
>     last_access_unix_ms INTEGER NOT NULL
> );
> CREATE TABLE process_leases (
>     pid             INTEGER NOT NULL,
>     started_unix_ms INTEGER NOT NULL,
>     state_root      TEXT NOT NULL,
>     PRIMARY KEY (pid, started_unix_ms)
> );
> ```
>
> The shape also has `cache_entries(cas_key PK, size, pin_count, lease_count, verified_at)` (used by `Cache::lease`, eviction, and recovery), `entries(resolved_target PK, cas_key, size, updated_unix_ms, last_access_unix_ms, etag, etag_strength, mtime_ns, validator_cas_key)`, `entries_total(rowid PK, bytes)`, `process_leases(pid, started_unix_ms, state_root, owner, PK (pid, started_unix_ms))`, `cas_leases(cas_key, owner, count CHECK (count > 0), PK (cas_key, owner)) WITHOUT ROWID`, `cas_tombstones(cas_key PK, marked_unix_ms, replace_failed_unix_ms) WITHOUT ROWID`, and `schema_version(rowid PK, version)`. Three triggers on `entries` maintain the single byte total after inserts, deletes, and updates to `size`, including writes from older releases. Like the `entries_cas_key` index, the cache installs the table, its triggers, and the `entries_lru` index on `entries(last_access_unix_ms, updated_unix_ms)` at open in an unversioned step so releases that support schema v3 can keep sharing the root. The nullable `entries` columns `etag`, `etag_strength`, `mtime_ns` and `validator_cas_key` record the validator the fill that wrote the row proved (`ByteCacheEntry::validator`), and are added at open the same unversioned way. `etag_strength` is `strong`, `weak`, or `none` for a validator without an etag; NULL means the row records nothing, which is how rows from a build without the columns read, and how a write that names no validator leaves the row. `mtime_ns` is the backend's modification time in nanoseconds since the Unix epoch. `validator_cas_key` is the blob the record describes. Every write of a row sets all four, so a replaced row never keeps an earlier fill's record. An older build's upsert leaves them unchanged while it may point the row at another blob (weak and implicit keys can name two bodies), so a record whose `validator_cas_key` is not the row's `cas_key` reads as none. So does a record this build does not recognise, including a column holding a value of the wrong type; only a failure to read the row is an error. The cache stores and returns the record without judging it; the byte-cache wrapper serves a hit only from a row whose record derives the key it is stored under. Eviction walks `entries_lru`, and SQLite maintains it for writes from older releases too. Schema v3 added `cas_leases` and `cas_tombstones` and `process_leases.owner` (NULL on rows a v2 process wrote); `cache_entries.lease_count` stays the aggregate every eligibility check reads, so a v3 lease counts in both `cas_leases` and `lease_count`, and a migrated v2 count is kept as excess over the per-owner sum. Every other table below (`current_index`, `exact_index`, `guarded_index`, `processes`, `leases`, `staging`, `policy_snapshots`, `routes`) and every secondary index listed are **(spec)**. Auth-DB tables are owned by `ovstorage::auth`, which creates four: `refresh_records`, `credential_records`, `secrets`, `connection_address_roots`.

**Two SQLite databases** (see [Why two SQLite files](#why-two-sqlite-files-spec--single-file-today)):

- `<cache_root>/ovcache-1/state/index.sqlite` — cache, routing, policy, leases, staging. `synchronous = NORMAL`.
- `<auth_dir>/auth.sqlite` — durable secret/token storage and cross-process refresh coordination for any backend whose credential needs single-writer refresh (OAuth refresh tokens, S3 STS session tokens, Azure SAS handles, etc.). `synchronous = FULL`. `<auth_dir>` is `ovstorage`'s, not derived from a cache root; see [Store layout](#store-layout).

Index DB tables:

- `cache_entries(cas_key PK, size, created_at, last_access_time, pin_count, lease_count, fetch_redirect_source, verified_at, format_version)` — `cas_key` is the SHA-256 of the cached bytes (the cache's content-addressed storage key; see [ovstorage-plugin](../ovstorage-plugin/README.md) for why this is internal and not surfaced as identity). The CAS algorithm is fixed to SHA-256 for the 1.x cache format; BLAKE3 is used for compact internal target hashes only, not as an alternate CAS key.
- `current_index(resolved_target_hash, policy_partition, cas_key, identity_json, version, normalized_address, backend_id, route_epoch, fetched_at, policy_epoch, response_headers_hash, PK(resolved_target_hash, policy_partition))` — drives herd-collapse key `current(resolved_target_hash, policy_partition)` and cheap `stat`-after-`get`. Keyed on **`resolved_target_hash`**, not on `normalized_address`, so a route rebinding (different `backend_id` or `route_epoch`) does not produce false hits against the old target's cached bytes. `normalized_address` and `backend_id` are carried for diagnostics and for operator-facing queries.
- `exact_index(resolved_target_hash, version, policy_partition, cas_key, identity_json, fetched_at, policy_epoch, PK(resolved_target_hash, version, policy_partition))` — drives herd-collapse key `exact(resolved_target_hash, version)` and serves `stat` / `get` requests where `ReadOptions.if_match.version` is populated (the precondition value doubles as the cache-collapse key; URL-level version selection folds into `resolved_target_hash` directly). Multiple rows per target are expected (one per version ever seen). Evictable independently of `current_index` because cache-GC is keyed on `cas_key` via `cache_entries`.
- `guarded_index(resolved_target_hash, identity_hash, policy_partition, cas_key, identity_json, fetched_at, policy_epoch, PK(resolved_target_hash, identity_hash, policy_partition))` — drives herd-collapse key `guarded(resolved_target_hash, identity)` for fetches that pass a `ReadOptions.if_match` without `version` populated. Cleared aggressively when a target's `current_index` row rotates.
- `processes(process_id PK, pid, process_start_time, executable_hash, lock_path, opened_at, last_seen_at)`
- `leases(lease_id PK, cas_key, process_id, created_at, purpose)`
- `staging(txn_id PK, owner_process_id, owner_pid, owner_start_time, key_kind, key_hash, target_cas_key_or_address, started_at, last_progress_at, bytes_written, expected_size, state)`
- `policy_snapshots(broker_id, policy_epoch, fetched_at, payload, PK(broker_id, policy_epoch))`
- `routes(scope, prefix, backend_id, route_epoch, source, source_priority, PK(scope, prefix, source))` — `route_epoch` bumps on every config reload that changes the prefix→backend binding, providing the epoch that `current_index` / `exact_index` / `guarded_index` stamp.

Auth DB tables:

- `refresh_records(backend_kind, connection_id, refreshed_unix_ms, expires_at_unix_ms, PK(backend_kind, connection_id))` — cross-process refresh coordination. Holds the timestamp of the last successful refresh and its expiry so concurrent processes can decide whether to skip a refresh round trip. Generic over the credential kind: OAuth, S3 STS, Azure SAS, or any other refresh-shaped credential funnels through here.
- `credential_records(backend_id, principal, cred_epoch, inserted_unix_ms, expires_at_unix_ms, secret_handle, source_name, PK(backend_id, principal))` — the durable index for persisted credentials. The row carries `secret_handle`, never the secret bytes; the bytes are a row in `secrets` under that handle. The table is credential-kind agnostic deliberately: the same row plumbs S3 STS session keys, Azure SAS strings, and bearer-style tokens just as well as OAuth refresh tokens. `cred_epoch` lets a callback advertise that already-issued credentials are now suspect (rotation, manual revocation) without dropping the row. It replaced a `secret_tokens` table whose handle named an OS-keyring entry; an `auth.sqlite` written by an older release still carries that table, unread.
- `connection_address_roots(identity_key PK, backend_kind, display_name, addresses_json, cached_unix_ms)` — the address roots last seen for a connection, cached as JSON so a host can present them before the backend is reachable. Carries no credential material. The table is created and its `load_address_roots` / `store_address_roots` / `delete_address_roots` accessors exist, but nothing in the workspace calls them outside this module's own round-trip test: the intent has shipped as a seam, not as a live cache.
- `secrets(backend_kind, connection_id, field, secret, updated_unix_ms, PK(backend_kind, connection_id, field))` — the credential bytes. Keyed on the plugin ABI's own composite key, so the `secret_get` / `secret_put` / `secret_delete` host callbacks map onto rows one-to-one and the host's own `OAuthCredentialProvider` addresses the same table. A `secret_blobs(handle, …)` table was specified here previously and is **withdrawn**: it was keyed on a handle, which only the host pipeline mints, so a plugin reaching the store across the ABI would have had nowhere to write.

`resolved_target_hash` is `BLAKE3(backend_id || 0x00 || resolved_address)` — a compact 32-byte identifier for a `ResolvedTarget`. The three collapse keys all use this so the cache never keys on the caller-facing address, which can be rewritten by local routes.

`process_id` is a random 128-bit id generated when the first cache handle for a canonical state dir opens in the process. The process sentinel is opened at `<cache_root>/ovcache-1/state/processes/<process_id>.lock` and stays locked through a shared `Arc<CacheProcess>` until the last cache handle, staging guard, or `Lease` that depends on that state root drops. Normal `Lease` drop is exact: it deletes the row and decrements `cache_entries.lease_count`. If a live process leaks a row, the cache over-retains that CAS entry until process exit; this is diagnostics-only and not grounds for age-based eviction.

Indexes (the hot paths the library issues on every request must not be a table scan):

- `cache_entries(last_access_time)` — LRU-order eviction scans.
- `cache_entries(lease_count, last_access_time)` — "oldest idle entry" for GC.
- `current_index(cas_key)` — reverse lookup during eviction (which targets still point here?).
- `current_index(fetched_at)` — age-based metadata refresh and stale-row cleanup.
- `current_index(backend_id, route_epoch)` — sweep after a route rebinding.
- `exact_index(cas_key)` — reverse lookup during eviction.
- `exact_index(resolved_target_hash)` — enumerate all known versions of a target.
- `guarded_index(resolved_target_hash)` — blanket invalidation on current-version rotation.
- `leases(cas_key)` — "is this entry pinned by any live lease?" pre-check before the process-sentinel sweep.
- `leases(process_id)` — group rows by owning process during startup and GC sweeps.
- `processes(pid, process_start_time)` — diagnostic fallback when a process-sentinel probe is indeterminate.
- `staging(owner_pid, owner_start_time)` — startup sweep of dead stagers.
- `staging(last_progress_at)` — ambiguous unlocked staging cleanup after the 5-minute grace.
- `policy_snapshots(broker_id, fetched_at)` — newest-first reads.

Page size 4096, auto-vacuum incremental on both DBs.

### Why two SQLite files [spec — single file today]

SQLite `PRAGMA synchronous` is connection-scoped, not table-scoped. The index DB sees thousands of writes per second under load — running it at `FULL` pays an fsync per commit and is unnecessary for cache bookkeeping where losing the last ~1 s of access-time updates is fine. OAuth refresh, by contrast, must never lose a single-use refresh-token rotation: a crash with a fresh refresh token in the page cache but not on disk leaves the durable record naming a token the IdP has already retired, and whether anything can be done about that is the IdP's rule on single-use rotation, not ours.

Splitting OAuth into `auth.sqlite` makes the durability contract obviously correct: the auth DB is opened with `synchronous = FULL` and `journal_mode = WAL`, one fsync per OAuth write, and the hot cache path never touches it. Cross-DB consistency is not required — OAuth tokens have no foreign-key relationship with cache or routing state.

Both DBs share the same crash-recovery sweep (see [Crash recovery](#crash-recovery-spec--only-staging-cleanup-is-implemented)). They do **not** share a root: `index.sqlite` is under `<cache_root>/ovcache-1/state`, `auth.sqlite` is under `<auth_dir>` (see [Store layout](#store-layout)), so a backup that covers `cache_root` covers only the first of them.

### Schema invariants (spec)

Implementations may rename columns during migrations, but the following invariants are part of the design:

- Every `current_index`, `exact_index`, and `guarded_index` row must reference an existing `cache_entries.cas_key`. Foreign keys are enabled for SQLite connections that mutate index rows.
- `cache_entries.lease_count` is a denormalized count of live `leases` rows. A recovery sweep may recompute it from `leases`; normal lease create/drop updates both in the same transaction. **Current:** the per-owner rows are `cas_leases`, and `lease_count` is never below their sum; anything beyond it is a v2 process's, and recovery recomputes the count from `cas_leases` once no v2 process is live (see [Lease owners](#lease-owners-implemented)).
- `cache_entries.pin_count` is reserved for explicit user/operator pins. It is not a substitute for `lease_count`; pins survive process death, leases do not.
- `identity_json` is the canonical serialization of the cached entry's identity fields (`etag`, `version`, `size`, `mtime`): absent fields omitted, keys sorted, time values normalized to UTC nanoseconds, no backend-specific metadata mixed in. `identity_hash` is BLAKE3 over that canonical serialization.
- `identity_json.version`, when present, must equal `exact_index.version` for exact rows. If a backend reports a version in headers, exact and current rows carry the same canonical identity record for that fetch.
- `resolved_target_hash` is always derived after routing from `ResolvedTarget`; caller-facing aliases and `normalized_address` never participate in hit identity.
- `route_epoch` records the route table epoch that produced the `ResolvedTarget`. Route rebinding does not delete historical exact rows immediately, but it prevents false current hits because the new resolved target hashes differently when the backend id or resolved address changes.
- `policy_epoch` is a stamp, not a library-side authorization gate. It exists for diagnostics, broker-owned cache coordination, and policy-snapshot cleanup.
- `staging.state` is one of `filling`, `verifying`, `publishing`, `aborting`. No committed staging row remains after successful publish; recovery treats leftover rows according to the state machine above.
- `auth.sqlite` contains auth state only — today `refresh_records`, `credential_records`, `secrets`, and `connection_address_roots`. No cache, lease, or policy table may be added to it; otherwise the durability split stops being meaningful.

Migrations are monotonic and root-local. Opening a newer schema with an older binary fails with a typed compatibility error; opening an older schema runs the migration while holding `gc.lock` plus a SQLite exclusive transaction, before recovery starts. Migrations stay within the store. Operators can wipe `<cache_root>/ovcache-1` while no process uses it, leaving sibling formats intact.

> **Current:** `migrate` runs on every `Cache::open`, before recovery, and needs no `gc.lock`. Each step runs in its own SQLite IMMEDIATE transaction that takes the write lock, re-reads `schema_version` under it, applies the step's DDL and data copy, and writes the new version last. A step that fails or crashes commits nothing, and processes that open the same `index.sqlite` at once (a broker, the CLI, Kit) apply each step exactly once: the others wait for the lock and find the step done. An `index.sqlite` newer than `CURRENT_SCHEMA_VERSION` is refused with `Unsupported`, both before migrating and if a newer process migrated it while this one waited. A v2 binary therefore cannot open a v3 `index.sqlite`; the v2 → v3 step drops no data. One interleaving gets past that refusal: a released build checks the version only before it migrates, and runs its steps outside any transaction, so a v2 binary that read version 0 or 1 just before a v3 process migrated the index reruns its v1 and v2 steps afterwards and records the v3 schema as version 2. The v3 step is written to run again over its own tables (`CREATE TABLE IF NOT EXISTS`, the `owner` column added only if absent), so the next v3 open migrates the index again and keeps every row. Until then v2 binaries open it as their own, and one that finds no other process alive can reset every `lease_count` to 0 below the `cas_leases` counts of live v3 owners; a release and recovery both clamp the aggregate at 0.

### Crash recovery [spec — only staging cleanup is implemented]

> Recovery reaps dead lease owners (their sentinels, their `cas_leases` and `process_leases` rows, and their counts in `lease_count`; see [Lease owners](#lease-owners-implemented)), repairs rows whose CAS file is missing, reclaims tracked blobs no row names, and reaps dead runs' instance staging dirs, settling the publications such a run of this index left in flight (see the implementation note at the top); there is no CAS verification sweep, no quarantine directory, and no `gc.lock`. CAS verification is lazy in `Cache::get` — a verification failure deletes the corrupt CAS file plus its `entries`/`cache_entries` rows in one transaction, emits `EvictionReason::Corrupt`, and turns the read into a miss so the next call self-heals via refetch. `Cache::recover` reaps `cache_entries` rows whose `cas_key` references no `entries` row. Schema migrations refuse to open an `index.sqlite` whose recorded version is newer than `CURRENT_SCHEMA_VERSION` (typed `Unsupported` error). CAS publish uses `fs::hard_link` so two writers racing on identical bytes both observe success without overwriting an already-good file; a file it meets that it must not adopt is replaced instead (see the next paragraph). `remove_index` and `remove_prefix` capture the affected `cas_key`s, then prune `cache_entries` rows + unlink the CAS file when no other `entries` row references them and no leases/pins are held.

> **Corrupt blobs left in place (implemented).** There is no quarantine directory; the purge that a failed verification runs deletes the reading target's row and unlinks the file, but it must leave the file where it is when a lease or pin holds it (and `Cache::lookup` always holds one, its own, while it reads) or when the unlink fails. It then records the key in `cas_tombstones` in the same transaction. Until the tombstone is lifted, `Cache::lease` and `Cache::lookup` treat the key as a miss, so every target still naming the blob refetches. A publish whose hard link meets an existing file replaces that file, rather than adopting it, when the key is tombstoned or the file's size differs from the staged copy's (one stat, which also catches a damaged file an older release left). The replace hard-links the publication marker to a fresh name in the instance staging dir and renames that over the CAS path, inside the publishing transaction, so a crash before COMMIT is settled exactly like a fresh link. On Windows the rename is retried, like a CAS unlink, for up to a second while another handle holds the old file open without `FILE_SHARE_DELETE`. A replace that fails (on Windows, for example, while such a hold outlasts that retry) fails the publish: its rows roll back and the file stays as it was, and before the write lock is released the key is tombstoned, if only its size condemned it, and the failure's time is stamped in `cas_tombstones.replace_failed_unix_ms`. For 30 s after that every publish of the key fails at once without trying the replace, so a hold that never ends costs one retry budget of write-lock time per key every 30 s, not one per refetch. The caller serves the object uncached, and it never adopts. A same-size file with no tombstone is still adopted unread, since hashing it would hold SQLite's cross-process write lock across a full read on the common dedup path, and adoption does not stamp `cache_entries.verified_at` (only a publish that put its own bytes at the path does). Every unlink or replace of a CAS file deletes the key's tombstone in the transaction that performs it.
>
> **A corrupt blob Windows will not delete (implemented).** A rename over a file deletes the file it replaces, and Windows refuses that with `ERROR_ACCESS_DENIED` while a section of the old file is in use (a mapped image, or a data section the file system cannot purge), with no handle open and for as long as the section lives. A replace that is denied the rename therefore moves the old file to a name in the instance staging dir (`<cas_key>.<n>.aside`) and links the publication marker at the vacated CAS path, inside the same transaction and without waiting. The file set aside is unlinked at once when nothing uses it any more; otherwise it goes with the staging dir, which the cache's drop and recovery remove. A file another handle holds open without `FILE_SHARE_DELETE` refuses the move as well; the publication waits that hold out off the write lock, and the replace fails if the hold outlasts the wait. Only a regular file is set aside; anything else at the path stays, and the replace fails. Between the move and the link the CAS path names no file: a reader that looks in that instant gets a miss, and neither it nor a recovery drops a row for what it saw, because both look for the file again under the write lock before they delete a row. A process of an older release that shares the index has no such recheck: its recovery or read landing in that instant can drop the republished row, and its recovery can then unlink the republished file if no other row names the key, which costs a refetch.

At process startup, `ovstorage-cache` opens the state DB and runs recovery before it reports the cache handle as ready. Recovery is bounded so application startup is predictable; any sweep can resume in a later startup or background GC pass. Correctness must not depend on finishing the optional full sweep.

1. **Root and DB sanity.** Canonicalize roots, verify they still satisfy filesystem policy, open `index.sqlite` and `auth.sqlite` with their required PRAGMAs, enable foreign keys, and run migrations if needed.
2. **CAS verification sweep.** Re-hash a capped batch of CAS files. A file whose path digest and byte digest disagree is moved into `quarantine/<timestamp>/`, all index references to that `cas_key` are removed in one transaction, and a `CacheCorrupt` event is emitted. Missing CAS files referenced by SQLite are treated the same way minus quarantine.
3. **Staging sweep.** Rows whose process sentinel proves the owner is dead get their staging dirs unlinked immediately. Rows whose herd/staging lock is held are preserved regardless of age. Rows whose owner cannot be proven alive or dead are ambiguous debris and are removed only after `last_progress_at + 5 minutes`.
4. **Lease sweep.** Lease rows are grouped by `process_id` and checked against the owning process sentinel. If the sentinel is locked by another process, every row owned by that process is live regardless of wall-clock age. If the sweep can acquire the sentinel, the owner is dead; it deletes that process's lease rows, decrements the affected `cache_entries.lease_count` values, removes the `processes` row, and unlinks the sentinel lock file. If the sentinel probe is indeterminate, PID/start-time is used only as a diagnostic fallback; rows are preserved until the 5-minute ambiguous-orphan grace has elapsed and are cleaned only when the owner cannot be proven alive.
5. **Index repair.** Recompute denormalized `lease_count` for touched CAS keys, delete index rows that reference missing entries, and clear guarded rows for targets whose current identity does not match.
6. **GC of expired entries.** Enforce age cap first, then size cap. GC deletes index references and lease-free `cache_entries` rows before unlinking the CAS file, so a crash between DB update and unlink produces harmless unreferenced bytes rather than dangling DB rows.

Crash points have explicit outcomes:

- Crash before staging row commit: the staging directory is untracked debris and is removed by directory sweep after the grace period.
- Crash after staging row commit but before publish: the row proves ownership and is removed only when the owner is dead or ambiguous beyond grace.
- Crash after CAS rename but before index commit: the CAS file is unreferenced and may be adopted by a later fill with the same digest or removed by GC.
- Crash after index commit but before staging cleanup: the committed row is authoritative; cleanup removes only the duplicate staging bytes.
- Crash during OAuth refresh: `auth.sqlite` is the durable record; after restart, the refresh path re-reads the row under `auth/<backend>.lock` before deciding whether to call the IdP again.

### Network filesystem handling [implemented, refused by default]

`cache_root` holds the index as well as the blobs, so it is designed around assumptions that network filesystems routinely violate: SQLite WAL requires reliable `fsync` on a single-host page cache and shared memory coherent between its clients, `flock`/`LockFileEx` advisory locks must serialize across contending processes, and atomic `rename` must be atomic with respect to all readers. NFSv3, SMB with opportunistic locking, Lustre, and most HPC parallel filesystems break at least one of these, and two hosts sharing one index there can corrupt it, or read each other's live lease-owner sentinels as free and unlink leased blobs.

**Detection** (`src/fs_probe.rs`). Every open probes `cache_root`, resolved against the working directory when it is relative, or its nearest existing ancestor when the root does not exist yet:

- Every platform: a UNC-shaped path (`\\server\share`, `//server/share`, `\\?\UNC\...`).
- Linux: `statfs(2).f_type` against NFS, SMB, SMB2, CIFS, 9P, FUSE, AFS, Lustre, Ceph, GFS2 and OCFS2. FUSE is treated as network whatever it serves (sshfs, s3fs, and local FUSE filesystems alike).
- macOS: `statfs(2)`: a mount without `MNT_LOCAL` (NFS, SMB, AFP, WebDAV), or a FUSE mount.
- Windows: a drive letter whose root `GetDriveTypeW` reports as `DRIVE_REMOTE` (a mapped network drive).

Not detected: a Windows `subst` drive, symlink or junction that points at a share; an overlay mount whose lower layer is a network filesystem; and any other target, where only the UNC check applies.

**Policy.** Refusal is the default for every open (`Cache::open`, `open_with_options`, `open_for_inspection`), so the `byte_cache` layer and the broker's byte cache refuse a network root with `NetworkFilesystemRefused`. The message names the root, says why, and says how to override:

```text
cache_root /mnt/nfs/ovstorage-cache is on a network filesystem, which the byte cache refuses: its SQLite WAL index and the flocks that guard its leases are not reliable across hosts there, ...
```

**Override.** One override, under the name each configuration surface uses: `allow_network_filesystem = true` on the `byte_cache` layer (read by the layer factory and the broker), `CacheOptions::allow_network_filesystem` in Rust, or `OVSTORAGE_ALLOW_NETWORK_FS=1` (any non-empty value) for every cache in the process. Supported for a root used by one host at a time and for filesystems the probe misclassifies; not for an index several hosts share.

**Degrading instead of failing.** The `when_unusable` policy key has two exact values: `"fail"` (the default) and `"pass_through"`. The `byte_cache` layer factory applies this policy once at stack construction. With `"pass_through"`, every operation forwards unchanged to the inner layer if opening the cache root fails, including network filesystem refusal, directory creation or write failures, a store locked for 30 seconds, incompatible cache releases, and index-open failures. Configuration errors are excluded from this policy. In Rust, `WhenUnusable` provides the shared policy parser. The broker opens its cache itself, so this key does not apply there.

**Fleet guidance.** A cache is per host: give each host, or each container, its own `cache_root` on local disk (node-local NVMe, a local-SSD PVC, an `emptyDir` volume). Processes on one host that should share a cache open the same `cache_root`. Hosts that need to share fetched bytes do so through a broker, whose byte cache serves its clients, not by pointing several hosts' caches at one shared directory.

### Cache-hit validity [spec — current API has no `if_match` / identity / version surface]

> `Cache::get` is keyed by an opaque `resolved_target: &str` only; it does not know about `if_match`, etag, `version`, `policy_partition`, route epoch, or policy epoch. Every behavior described below — exactness gating, guarded vs current decision, range slicing, write-populates-cache rules — is **(spec)**.

The library's local cache has one validity concern: **data exactness**. Do the cached bytes match the caller's `if_match` etag (or `IfDestExists::MatchEtag(etag)` on writes)? If no etag was supplied, any cached bytes for the address are eligible. That's the whole rule.

In particular, a cache hit doesn't depend on whether the broker-issued redirect that originally fetched the bytes is still fresh, whether the broker is reachable right now, or whether the caller's broker-side authorization has changed since the fetch. Once bytes are in the local cache, they live on local disk and the library can serve them without a network round-trip. A broker can refuse to mediate *new* fetches for an unauthorized caller, but it has no way to reach into a client's local cache to invalidate or re-gate already-fetched bytes.

Redirect expiry, on its own, doesn't invalidate cached bytes. In brokered mode, an expired redirect just means the *next uncached fetch* needs a new redirect; cached reads are unaffected. Direct mode has no redirect to expire.

**Broker-side caches are different.** The broker maintains its own small-object byte cache and metadata cache for downstream clients, and those *do* run a per-client authorization check on every hit: the broker doesn't serve cached bytes to a client whose current authorization doesn't cover them. The broker's lease mechanics and the policy-epoch / grace-window mechanics in the host authz layer apply to the broker's caches, not to the library's.

**Underlying principle.** A library cache hit is a local disk read. Anything that requires rechecking authorization against a remote service is a *broker-side* concern. (The library does keep leases on cache entries — see [Coordination primitives](#coordination-primitives-partial) — but those are RAII-bound SQLite rows tied to a process-sentinel lock that prevents eviction of in-use files, unrelated to authorization.)

Exactness decision table:

| Caller precondition | Eligible index | Hit condition | Miss/failure condition |
|---------------------|----------------|---------------|------------------------|
| `if_match = None` or all fields empty | `current_index` | row exists, CAS file verifies, same `policy_partition` | no row, missing/corrupt CAS, or route resolution changed |
| `if_match.version = Some(v)` | `exact_index` | row for `(resolved_target_hash, v, policy_partition)`, CAS verifies, all other populated fields match stored identity | no exact row is a miss; stored identity mismatch is `PreconditionFailed` |
| `if_match` populated without version | `guarded_index`, then `current_index` if identity matches | stored identity contains every populated field and values match exactly | mismatch is `PreconditionFailed`; absent row is a miss |
| Range read | same as above | range slices verified CAS bytes after whole-object exactness passes | invalid range is `InvalidArgument`; no partial-object cache identity exists |

The cache stores whole-object bytes only in this design. A range read can be served from a whole-object hit; a range miss fetches according to host policy but may publish only a complete object with a complete identity. See the [`byte_cache` ranged-read policy](../../docs/public/configuration.md#byte_cache-ranged-reads) for `range_miss`, its whole-object bound, and its transfer cost. Partial-body redirects, HTTP 206 responses, and streaming truncation must not create `cache_entries` rows unless the host also obtains and verifies the complete object.

Write-populates-cache follows the same exactness rules. A successful write may publish the teed bytes into CAS and update `current_index` plus `exact_index` when the `WriteResult.info.identity.version` is known. A failed or ambiguous write never publishes bytes as current. If the backend accepts a write but does not return enough identity to prove exactness, the cache may store the CAS entry for deduplication but must not create a hit-producing index row until a later `stat` or read supplies identity.

Route and policy changes affect library cache hits differently:

- Route rebinding changes the `ResolvedTarget` or `route_epoch`; new calls resolve to a new `resolved_target_hash` and do not hit stale current rows for the old target.
- Policy epoch changes are recorded on rows and spans but do not invalidate library-side hits. In broker-owned caches, the broker performs its own authorization check before it asks this crate to serve bytes.
- Redirect expiry invalidates redirect reuse, not CAS byte validity.
- Version-selected `ObjectAddress` values plus an `if_match` etag must resolve to exact keys or fail; the cache must not reinterpret exact-version reads as guarded/current lookups.

### Observability and operations [spec — no metrics or tracing emitted]

> A host calls `Cache::doctor`, `Cache::gc` and `Cache::status` through the Rust API. No CLI subcommand exposes them. The metric families listed below are **(spec)**.

`ovstorage-cache` emits metrics and tracing through the host's observability sink; it does not open sockets, start exporters, or own a runtime. Direct Stack hosts inherit the opt-in client metrics surface from [ovstorage](../ovstorage/README.md); brokers inherit their own always-on broker metrics surface.

Required metric families:

- `ovstorage_cache_lookup_total{result="hit|miss|pending|corrupt", key_kind, mode}`
- `ovstorage_cache_fill_total{result="committed|joined|aborted|error", key_kind}`
- `ovstorage_cache_fill_wait_seconds_bucket{key_kind}`
- `ovstorage_cache_bytes{state="cas|staging|quarantine"}`
- `ovstorage_cache_entries{state="indexed|leased|pinned|orphaned"}`
- `ovstorage_cache_gc_total{result="evicted|skipped_leased|skipped_pinned|error"}`
- `ovstorage_cache_recovery_total{action="staging_removed|lease_reaped|cas_quarantined|index_repaired"}`
- `ovstorage_cache_lock_wait_seconds_bucket{lock_kind}`
- `ovstorage_cache_sqlite_busy_total{db="index|auth"}`
- `ovstorage_auth_refresh_total{result="rotated|reused|error"}`
- `ovstorage_network_fs_refusal_total{fs_kind}`

Required tracing attributes on cache spans:

- `cache_root.hash`, never raw paths by default.
- `resolved_target_hash`, `backend_id`, `route_epoch`, `policy_epoch`, and `policy_partition.hash`.
- `cache.key_kind`, `cache.hit`, `cache.cas_key.prefix` (first 12 hex chars only), `cache.lease_id.hash`.
- `cache.fs_risk = "local|network|unknown"`.
- `cache.recovery.action` for startup/background sweeps.

Logs and errors must redact query strings, authorization headers, cookie headers, OAuth material, and full local paths unless an operator enables debug path logging. CAS keys are not secrets, but full keys still create durable access fingerprints, so user-facing logs print a short prefix by default.

Operational expectations:

- `Cache::doctor` can run the same recovery checks in dry-run mode and report counts without mutating state.
- `Cache::status` reports the indexed bytes, entry count and live processes.
- Manual deletion of `<cache_root>/ovcache-1` is supported while no process is actively using that root. Deletion during active use can produce misses or `CacheCorrupt`. A cache wipe is not the operation for clearing credentials: nothing here puts the auth database under either root — though an operator who pointed `OVSTORAGE_AUTH_DIR` at one has put it in the blast radius themselves.
- Manual deletion of `<cache_root>/ovcache-1/state` discards the cache index and the coordination state, leaving blobs no row tracks for `Cache::sweep_rowless_blobs`; it is a supported recovery action. Clearing stored credentials is a separate operation on separate storage, which this crate neither owns nor locates; deleting the cache is not it.

## Dependencies [implemented — minus `blake3` and `tokio`]

> Actual `Cargo.toml` deps: `fs2`, `ovstorage-plugin`, `rusqlite`, `sha2`. No `blake3`, no `winapi` (UNC string detection only), no `zeroize` direct dep, no `tokio`.

In-workspace: `ovstorage-plugin` (types, error taxonomy).

External (target — notable): `rusqlite` (SQLite WAL driver), `fs2` / `winapi` (advisory locks), `blake3` (target-hash for collapse keys), `sha2` (CAS-key digest), `zeroize` (used via `SecretBytes` from `ovstorage-plugin`), `tokio` (host-supplied async runtime; the crate itself does not own the runtime).

## Threat model

`ovstorage-cache` sits inside the trust boundary of whichever process loads it (the library process in Direct mode, the broker process in Brokered mode). It does not itself authenticate callers — it trusts the host to have already done so.

**Secret handling on disk.** Credential bytes live in `auth.sqlite`, in a `secrets` table keyed `(backend_kind, connection_id, field)`. `credential_records` holds metadata beside them — expiry, `cred_epoch`, and a `secret_handle` naming the bytes — and never the bytes themselves. Both are in the same database and the same WAL, so a credential and its metadata commit together.

They are stored **unencrypted**, and this repository makes no encryption-at-rest claim. On Linux this is a change: an earlier release put the bytes in the kernel keyutils store, where they were held in kernel memory and a refresh token never reached disk. That was traded deliberately. Keyutils was a real secret store on only two of the four host substrates this workspace ships, its per-user quota (`maxbytes=20000`, shared across the whole login session with Kerberos, NFS and containers) capped a user at roughly five to nine connections, and its durability was a runtime property the process could not interrogate — where the kernel offered no persistent keyring, commonly in exactly the containers and CI runners that most wanted one, a credential did not survive the session. Encrypting the database under a key held in that same store was considered and rejected: on Linux the key would have been the volatile part, so after a reboot the database would be present and unreadable.

**Who may read the bytes is decided by file permissions.** The auth directory is created `0700` and `auth.sqlite` `0600`, with an owner-only DACL on Windows, and both are corrected on every open rather than only on the one that creates them — an operator upgrading from a release that created the directory at the default umask gets it tightened before any credential byte is written into it. That permission is the whole of the separation: it stops another OS user on the box reading the credentials, and it stops them landing in a backup or disk image readable by someone else. It does not stop a process running as the same user, and nothing here claims to. Cache CAS bytes never contain credential material — provider replies are filtered against the response-parsing rules in [ovstorage-plugin](../ovstorage-plugin/README.md) before any byte is staged.

**`cache_root` content.** Cache files are byte-identical copies of objects fetched on the caller's behalf; whoever can read `cache_root` can read those objects. Operators rely on filesystem permissions on `cache_root` for that boundary — `0700` is the recommendation, not a mode the crate applies; it creates these directories with the process umask and sets nothing. The cache crate does not encrypt at rest.

**`<cache_root>/ovcache-1/state` content.** The state dir may contain policy snapshots, route metadata, and the herd-collapse / lease bookkeeping. None of that is sensitive on its own, but it does fingerprint what the caller has been reading; it is under `cache_root`, so the permissions an operator puts on `cache_root` cover it.

**What the cache root does not cover.** The credential rows described above are in `auth.sqlite`, which this crate does not create, locate, or protect. Unless an operator has deliberately pointed the auth directory inside it, permissions applied to `cache_root` do not reach it, and an operator who wants that file protected has to do it separately.

## Conformance tests [spec — current test count: 7]

> Unit tests cover independent content writes, path checks for compare-and-swap locks, lease protection and eviction.

This crate's conformance surface:

**Multi-process coordination**
- Herd-collapse `exact`: N processes race for the same address with the same `if_match.version`; one fetch reaches the backend.
- Herd-collapse `guarded`: N processes race for the same address with the same `if_match` identity fields and no version-selecting field; one fetch.
- Herd-collapse `current`: N processes race for naked `read_*(address)` with no precondition; one fetch.
- Cross-key promotion: process A starts a `current(...)` fetch; once response headers arrive, process B's `guarded(...)` request (same target, same identity B learned out of band) joins A's in-flight fetch instead of issuing its own.
- Cross-key abort: process A starts `current(...)`; concurrently process B started `exact(...)` for a version A also learns from headers. A aborts its body transfer, hands its waiters to B, and the backend sees one fetch.
- Lease cleanup on SIGKILL: killing a process with live leases releases its process sentinel; the next startup or GC sweep deletes that process's lease rows and can evict unreferenced CAS files.
- Lease fd budget: one process acquires many cache leases and opens only one lease-liveness sentinel fd for that cache root.
- Process-sentinel sharing: multiple cache handles in one process and one canonical cache root share one sentinel.
- `LocalDelegate` lifetime: dropping the originating Stack while a `LocalDelegate` survives keeps the sentinel live and prevents eviction.
- Lease drop exactness: dropping a `Lease` deletes its row, decrements `lease_count`, and allows later GC once no other row references the CAS key.
- Live-process leak policy: an intentionally leaked lease row owned by a still-running process over-retains the cache entry until process exit; GC must not expire it by age.
- Live leases have no wall-clock expiry: a row owned by a live process sentinel is not evicted solely because the row is older than the 5-minute ambiguous-orphan grace.
- OAuth refresh race on near-expiry token.
- Staging cleanup on SIGKILL mid-commit.
- Ambiguous unlocked staging cleanup waits until `last_progress_at + 5 minutes`; locked staging is preserved regardless of age.
- Lock-order stress: one workload interleaves cache fills, GC, OAuth refresh, and startup recovery without deadlock; lock wait metrics identify the contended lock.
- Commit race: two elected fillers reach the same CAS digest; one publishes, the other verifies existing bytes and returns `CommittedElsewhere` behavior without corrupting indexes.
- Crash matrix: kill at every state-machine transition (`filling`, `verifying`, `publishing`, post-index/pre-cleanup) and verify recovery outcome.

**Cache-vs-auth separation**
- `cache = None` works (read-through).
- `<cache_root>/ovcache-1/state` corruption recovery: deleting it starts an empty index, and the rowless sweep reclaims the old blobs.
- `<cache_root>/ovcache-1` wipe does not invalidate OAuth tokens.
- `auth.sqlite` contains no cache/index tables and `index.sqlite` contains no token material.
- Schema downgrade refusal and upgrade migration are both typed and recoverable.

**Stack-side cache validity**
- Cache hit + data exact + broker reachable: serves from cache without contacting broker.
- Cache hit + data exact + broker unreachable: serves from cache (library does not consult broker on hits).
- Cache hit + `if_match` mismatch: re-fetches (or fails if upstream unreachable, per the cache-miss path).
- Cache miss + broker unreachable: fails with `BrokerUnavailable`.
- Versioned exactness: multiple `exact_index` rows for one target survive current-version rotation and serve only matching `if_match.version`.
- Guarded mismatch: a cached current row whose identity disagrees with a populated non-version field returns `PreconditionFailed` for a guarded read, not stale bytes.
- Range hit: range reads slice complete-object cached bytes and do not create partial CAS entries.
- Policy epoch change: library cache hit remains a hit; broker-owned cache hit still goes through broker authorization before serving.
- Redirect expiry: expired redirect causes a new redirect only on miss; cached bytes remain valid.

**Filesystem coverage** (cache-relevant slice)
- SQLite WAL on Linux ext4/xfs/btrfs, macOS APFS, Windows NTFS.
- The lock, rename and crash-recovery protocols on Windows as well as Linux. **Current:** CI runs `cargo test -p ovstorage-cache --features test-seams` in `verify.yml`'s `c-source-windows` job as well as in `test`, because `LockFileEx` locks are mandatory and per handle where `flock` is advisory, and a delete or rename there is refused by any open handle that does not share it. A blocking `LockFileEx` has no timeout, so that step carries one of its own. macOS is not run.
- NFS/SMB/FUSE refusal for `cache_root` when refusal is enabled.
- Digest reverification catches a tampered shared-cache file before a lease is returned.

**Observability**
- Metrics are emitted for hit/miss/pending/fill/GC/recovery/auth-refresh paths with no raw secrets or full local paths.
- Tracing spans include `resolved_target_hash`, key kind, route epoch, policy epoch, and fs-risk attributes.
- The `Cache::doctor` dry run reports the same corrupt/staging/lease findings as startup recovery without mutating state.

## Implementation notes

The cache crate provides a small synchronous CAS index: `Cache::open` / `Cache::open_with_options`, `put`, `get`, `get_entry`, `entry`, `remove_index`, `remove_prefix`, and `status`. It stores bytes under `<cache_root>/ovcache-1/sha256/<aa>/<rest>` and tracks entries in `<cache_root>/ovcache-1/state/index.sqlite` (`entries` rows, their byte total in `entries_total`, and process leases in `process_leases`) behind an in-process `Mutex<Connection>` so composed wrappers and REST hosts can share one cache. The list-backed object-stat cache lives in `ovstorage` as an in-memory TTL/LRU cache of parent listings; it is not persisted in `ovstorage-cache`. Cross-process OAuth/STS refresh coalescing lives in `ovstorage::auth::AuthRefreshLock` (see [ovstorage](../ovstorage/README.md)), which owns the `auth.sqlite` snapshot table and the per-`(backend_kind, connection_id)` advisory file lock; the cache crate hosts the `index.sqlite` half and does not duplicate that surface. The cache crate does not implement split `index.sqlite` / `auth.sqlite`, full schema migrations beyond the present versioning, full lease lifecycle, staging recovery, herd-collapse, GC, or network-filesystem refusal in target form.

Size-pressure eviction walks the `entries_lru` index in LRU order, reading pages of up to 32 rows until the indexed total fits the effective limit or the walk reaches the last LRU key captured at its start. Each page is read in full before its first victim's transaction begins. When every candidate is eligible, a fill at the cap reads the victims it drops plus at most one page of other rows. The walk skips leased and pinned blobs, so if they keep the cache over budget, every fill walks all the rows. A sibling cache hit updates `last_access_unix_ms` in the index. If that moves an unread row past the captured endpoint, the pass can finish over budget. The next fill or `gc()` considers that row again. Eviction takes an IMMEDIATE transaction for each victim. It rechecks the lease and pin under the write lock, drops the row only while it still names the blob it was selected with (a target a sibling has repointed since keeps its new row, leased or not), checks for another row naming the blob and, finding none, unlinks the file and drops its tracking row before it commits. The write lock is taken per victim, never across the victim list. `Observer::on_eviction(SizePressure, size)`, and so `ovstorage_cache_evicted_bytes_total`, counts only blobs that actually left the disk, each once, by the evicter whose transaction unlinked it: a victim whose blob another target still names, a lease taken after selection holds, or whose unlink fails keeps its bytes and is not reported, and one whose file was already gone (a purge, an earlier eviction whose COMMIT failed after its unlink, a file removed from outside) is untracked without being reported. Nothing runs between a blob's last reference going and its unlink, so no sibling's open-time recovery or lease release can reclaim the blob first, and no fill of the same content can adopt the file for a sibling evicter to evict and report in between (such a fill either commits first and keeps the blob, or waits and links its own copy). Of several caches on sibling connections exactly one sees each last reference go, and an evicter whose DELETE finds the row already gone or repointed reports nothing and re-reads the indexed total. Both this recheck and the per-fill budget check read the single `entries_total` row in O(1) without summing `entries`. A failed unlink is deferred and skipped; the victim's row drop commits, the blob stays tracked in `cache_entries`, and the start of each later write of that cache retries the unlink, reporting the bytes as evicted once they leave the disk. A `put` whose rows have committed, and `Cache::open` once recovery has finished, log any eviction failure instead of returning it, since the fill is already readable and the cache already usable; only `Cache::gc` returns a failure to select victims. On Windows another process (an antivirus scanner, the indexer, a reader without `FILE_SHARE_DELETE`) can hold a file the cache renames or unlinks; `src/fs_retry.rs` documents what a hold means for each mutation. Nothing waits out a hold under SQLite's write lock: a CAS unlink there retries a sharing or lock violation with 1 ms to 50 ms backoff for at most 1 s. A publication's renames, and the renames an open or a new lease owner makes, wait off the lock for up to 30 s (the C file backend's `held_name_wait_ms` default) and then fail naming the operation and the path. A CAS unlink (eviction, reclaim, a lease release's reclaim, a corrupt blob's purge) that a hold still refuses is deferred: the blob stays tracked, the start of each later write of that cache retries it once for up to 30 s, and recovery reclaims whatever is left. Staging and CAS writes that fail with `ErrorKind::StorageFull` (or a raw `ENOSPC`) map to `ResourceExhausted` on every platform, not the retryable `Transient`. Each pass first reads `budget`. A valid record naming another existing format directory lowers the eviction target to the smaller of its byte count and the handle’s `max_bytes`, or supplies the target alone for a handle with no figure.

The store has no default of its own, so a host supplying one sets `max_bytes_defaulted`.

Design constraints carried by the crate:

- The `CacheHandle` surface is small: `open_roots`, `lookup`, `begin_fill`, `commit_fill`, `lease`, `release`, `gc`, `doctor`. Plugin-facing code stays out of this crate. OAuth/STS coalescing routes through `ovstorage::auth::AuthRefreshLock` rather than a separate cache helper.
- The schema uses versioned migrations from the start. `index.sqlite` and `auth.sqlite` each carry a `schema_version` row plus upgrade tests from every checked-in fixture version. **Current:** only `index.sqlite` has `schema_version`; `auth.sqlite` is created by `CREATE TABLE IF NOT EXISTS` with no version row.
- Herd-collapse is built around explicit fill guards. A winner owns the upstream fetch and commit; waiters only observe `Pending` and re-read the index after notification.
- Crash injection is part of development: kill during staging write, CAS rename, index commit, lease release, OAuth refresh before keyring write, and OAuth refresh after keyring write but before SQLite commit.
- Filesystem probing is isolated behind a platform module so Linux `statfs`, macOS `statfs`, and Windows volume checks can be tested with fakes.

### Out of scope

- **Cache sharing across UIDs.** Cache roots are per-user; one user cannot share their `cache_root` with another. Multi-user nodes run one cache per user.
- **`lmdb` fallback evaluation.** The crate's persistence layer is SQLite; alternative key-value stores are not on the roadmap.

## Risks

### SQLite contention under high concurrency

**Status:** spec-extending

**Concern.** Many concurrent client processes — CLIs, fork-server workers, push `watch_directory` listeners — contending for the state-DB writer lock could degrade latency below the herd-collapse benefit on heavily-shared hosts.

**Why this mitigation is sound.** SQLite WAL mode permits concurrent readers with a single writer ([sqlite.org/wal.html](https://www.sqlite.org/wal.html)) and is the documented choice for the "many short-lived processes, one DB" pattern that git, git-lfs, rustup, and Mozilla's certificate-store all ship in production. The cache byte path avoids long writer transactions: reads acquire a short lease transaction, then stream or mmap the CAS file under the lease; writes batch metadata updates per fsync; per-herd-key locks keep writer contention to genuinely-conflicting fills, not coordinator metadata. Benchmarks measure whether this holds for the project's peak target before 1.0 freezes the schema.

**Alternatives considered and rejected.**

- **lmdb instead of SQLite.** Single-writer-MVCC; no WAL story for our crash-recovery shape; pulls a C dependency the project otherwise avoids. Kept as a fallback if benchmarks fail.
- **Per-process state-DB shards.** Defeats herd-collapse cross-process — the entire point of the shared state-DB is that two processes converging on the same CAS key collapse into one upstream fetch.
- **Daemon-required state.** Explicit non-goal; the project's commitment is that direct-mode CLIs work without a daemon. A per-host broker over UDS is the operator's tool for daemon-shaped workloads, not a library requirement.
- **Postgres / sqlite-replication.** Single-host scope only; cross-host state is the broker's job.

**What this mitigation does NOT cover.**

- Network-mounted `cache_root`: refused at open with `NetworkFilesystemRefused` when refusal is enabled; see "Network filesystem handling" above for the rationale and the override path.
- Pathological single-key writer storms (10,000 procs all writing to the same CAS key): bounded by herd-collapse coordination, not by WAL — the storm collapses to one upstream fetch and the rest wait on the per-key flock.
- Linux-specific `flock` semantics over remote-fuse mounts: the same NFS/SMB refusal logic catches the common cases; exotic filesystems (CIFS variants, Docker volume drivers) may need an explicit allowlist.

**Implementor checklist.**

- `index.sqlite` opened with `journal_mode=WAL`, `synchronous=NORMAL`, `busy_timeout=5000`, `cache_size=-20000` (20 MB cache).
- `auth.sqlite` is a separate file with `synchronous=FULL` (see [OAuth single-use refresh token durability](#oauth-single-use-refresh-token-durability)).
- Hot cache-read path: short SQLite lease transaction, verify/open `sha256/<aa>/<bb>/<cas_key>`, then stream or mmap under the lease; no long SQLite transaction while bytes are read.
- Writes batched per fsync barrier; cap one transaction per 100 cache entries or per 50ms, whichever comes first.
- Per-key advisory `flock(state/herd/<kind>/<key>.lock, LOCK_EX)` for herd-collapse coordination; held only across election, upstream fetch, and commit/abort.
- One configurable `cache_root`; `cache = None` is supported and skips the cache layer entirely (auth state is in a separate database under its own directory and is unaffected either way).

**Verification.**

- Bench `cache_contention_1000procs`: p99 cache-hit ≤ 5ms, p99 cache-miss-coordinated ≤ 50ms over 1000 concurrent procs on a 32-core host with cold cache.
- Bench `cache_contention_writer_storm`: 100 concurrent writers to distinct CAS keys; writer p99 ≤ 200ms.
- Conformance test `cache_root_nfs_refusal`: with refusal enabled, `cache_root = /mnt/nfs/cache` fails open with `NetworkFilesystemRefused`; the override path opens it.
- Reassessment gate: if either bench misses the target by > 2×, ship lmdb fallback before 1.0.

### OAuth single-use refresh token durability

**Status:** defensive-depth

**Concern.** OAuth refresh tokens are typically single-use — every refresh rotates the token, and the previous one is invalidated server-side. A crash between writing the new token and using it (or, worse, between issuing the refresh request and persisting the response) leaves the principal locked out: the old token is dead at the IdP, the new token never landed on disk.

**Why this mitigation is sound.** The OAuth state lives in `auth.sqlite`, opened with `synchronous = FULL` (every commit fsyncs the DB and the journal), separately from `index.sqlite` whose hot cache path uses `synchronous = NORMAL`. The split keeps the durability cost paid only on auth events (a handful per process per hour) and never on the cache hot path (millions per process per hour). The pattern matches systemd-cred and `gh auth`, both of which fsync per credential mutation but batch unrelated state writes.

**Alternatives considered and rejected.**

- **Single SQLite file with `synchronous = FULL`.** Pays the durability cost on every cache-metadata write; benchmarks show this turns the cache writer into the bottleneck under realistic load.
- **A secret store with no SQLite coordination.** A store holds refresh-token bytes; it is not a cross-process refresh protocol. The SQLite row plus the per-backend advisory lock (shipped as `<auth_dir>/locks/auth/<sha256>.lock`) gives every process the same refresh metadata, timestamps, and serialization point, and the token bytes are a row in the same database.
- **Ephemeral refresh tokens (re-prompt on every restart).** Defeats unattended workloads (CI bots, push `watch_directory` listeners) that the project explicitly supports.

**What this mitigation does NOT cover.**

- An IdP whose refresh-token rotation is not actually atomic (rare, but observed in some on-prem Keycloak configurations): the IdP's bug, not solvable client-side.
- Power loss between issuing the refresh request and the IdP's server-side persistence: caller sees a transient error and retries with the old token; if the IdP rotated server-side but lost the response, the principal is locked out and must re-authenticate. This is fundamental to single-use refresh as a protocol.

**Implementor checklist (target).** This list describes the intended end-state; current behavior diverges as flagged inline.

- `auth.sqlite` schema: `refresh_records(backend_kind, connection_id, refreshed_unix_ms, expires_at_unix_ms)`, `credential_records(backend_id, principal, cred_epoch, inserted_unix_ms, expires_at_unix_ms, secret_handle, source_name)`, `secrets(backend_kind, connection_id, field, secret, updated_unix_ms)`. Generic over the credential kind — OAuth, S3 STS, Azure SAS, etc. — so a single durable shape covers every refresh-shaped credential the workspace plumbs. **Current:** all four are created, `secrets` and `credential_records` by `ovstorage::auth`, and the database is opened `0600` under a `0700` directory.
- `BEGIN EXCLUSIVE` around every refresh: fetch the current row, perform the IdP refresh request, write the new secret handle/timestamps, commit. The exclusive transaction serializes refresh attempts within a single process; cross-process serialization uses `flock(<auth_dir>/auth/<backend>.lock, LOCK_EX)` held across the entire refresh. **Current:** the per-`(backend_kind, connection_id)` advisory file lock ships, but under `<auth_dir>/locks/auth/<sha256>.lock` rather than the path above, and the SQLite write does **not** wrap in `BEGIN EXCLUSIVE` — it relies on a single `INSERT ... ON CONFLICT DO UPDATE`.
- `synchronous = FULL`, `journal_mode = WAL`, `busy_timeout = 30000` (refresh can wait up to 30s for the lock).
- The refreshed token bytes are written before the metadata row is committed, and the commit publishes the new durable handle. Both are rows in one database now, so a single transaction can carry them together; `SecretStore::put_many` gives that guarantee across the fields of one connection. If SQLite commit succeeds, every process must be able to resolve the committed handle.
- There is no `ovstorage`-level backend selector, on either path. Both live writers — `OAuthCredentialProvider` and the host's `secret_put` callback — go to `SqliteSecretStore`, and nothing in this repository's configuration can redirect them; `SecretStore` is a trait, so a different backing is a code change rather than a config one. Nothing reports which store is in use. A database-resident backend and an encrypted-file backend both remain **(spec)**; each would need a selector, a startup diagnostic and a status field to report the choice — none of which exist.

**Verification.**

- Conformance property test `oauth_refresh_durability_under_crash`: N=20 trials, kill -9 the process at randomly-chosen instants between SPI call and SPI return during refresh; the post-restart state is either (a) the old token still valid, or (b) the new token persisted — never "both dead."
- Conformance test `oauth_refresh_cross_process_serialized`: 4 processes race a refresh against a near-expiry token; exactly one IdP `POST /token` fires and exactly one rotation lands.
- Tracked in this crate's "Implementation gaps" as `OAuth refresh race conformance test passes`.
