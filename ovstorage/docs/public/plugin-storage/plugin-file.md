# Local filesystem backend (`file`)

The `file` backend is **built in** to the library: kind `"file"`
is served natively, in-Stack, with no cdylib to build or load.
There is no `ovstorage-plugin-file` crate to `cargo build` and no
`libovstorage_plugin_file.so` to pass to `load_plugin` — a
`backend_kind = "file"` connection with a `root` config just works
once the library is open. See
[`../configuration.md`](../configuration.md) for the `[ovstorage]` stack
schema and a copyable `file`-backend default config. It reads and writes
the local filesystem,
publishing bytes atomically via the temp + fsync + rename +
parent-fsync sequence (Windows equivalents on Windows). Every
conformance test runs against `file` first; behavior the tests
don't pin against `file` is behavior other backends are not
required to provide either.

The built-in backend does not define a separate exact-reference
API. Exactness flows through the `etag` returned on `ObjectInfo`
from `stat` and reads; for `file` that etag is the synthesized
string `"size:N,mtime:T"` the filesystem can produce without
hashing the file.

**Public surface**

- **Schemes**: `file:`.
- **Descriptor**: `kind = "file"`, `display_name = "Local files"`,
  `supports_runtime_add = true`. A gateway's `GET /v1/backend-kinds` reports
  that flag as `true` only once the stack declares a `file` layer for a new
  connection to bind against.
- **Config keys**:
  - `root` (required) — filesystem directory this connection may
    serve. Must already exist; the connection's serving identity
    needs read+write permission on it. Non-existent roots, paths
    outside the operator-permitted prefix, or insufficient
    permissions surface `InvalidArgument` at instantiate time.
  - `prefix` (optional) — caller-facing route prefix as a `file:`
    URL; defaults to `file:<root>/`. The prefix must resolve under
    the configured `root`; cross-root rewriting is not supported
    and is rejected with `InvalidArgument` at instantiate time.
  - `case_insensitive` (optional, boolean, Rust and C host default `true` on
    Windows, `false` elsewhere) — compares root and request paths with
    ASCII case folding. Set it per connection in static config or runtime
    `add_connection` config; either boolean overrides the platform default.
    A folded match accesses the configured root directory plus the request's
    relative suffix; a request for `data/x` under a configured `Data/` root
    accesses `Data/x`, even when a distinct sibling `data/` exists. Returned
    addresses keep the caller's spelling, including listing and watch
    prefixes. The suffix retains its spelling and uses the filesystem's own
    case rules. The `confine_to_root` realpath jail checks the resolved native
    path exactly. An unscoped Windows backend applies the configured bit to
    its synthetic `file:/` root as well (the C host accepts no Layer config,
    so its synthetic root uses the platform default).
    The built-in auth Layer resolves the selected file root and applies
    ASCII folding to policy denies when this bit is set, including on POSIX.
    Allows retain their existing case semantics, so enabling root folding
    cannot grant a spelling the policy does not allow.
  - `held_name_wait_ms` (optional, non-negative integer, default `30000`;
    C host on Windows) — how long a delete, rename, `delete_directory` or
    write/copy publish waits for another process to stop holding the name
    without sharing delete, before reporting `PermissionDenied`. Holders that
    share delete (an antivirus scanner, the search indexer) do not block these
    operations at all: the C host deletes and renames with POSIX semantics.
    The wait occupies neither the layer nor a runtime worker, and the
    caller's cancel token ends it sooner (`Cancelled`). `0` makes a single
    attempt. The Rust host makes a single attempt today and ignores the key.
  - `confine_to_root` (optional, boolean, default `false`) — when
    `true`, applies a realpath jail so an in-root symlink whose
    target resolves outside `root` is denied with `PermissionDenied`.
    Off by default: operator-configured in-root symlinks may form a
    virtual tree that redirects to real data outside `root` (see the
    *Threat model* and *Canonical scope* sections). Meaningful only
    for Brokered deployments under a privileged service account.
    Leaving it unset means such symlinks are followed. The Rust and C
    hosts read the key the same way, from a connection's config: a root
    that leaves it unset follows such a symlink in both, and a root that
    sets it refuses the address with `PermissionDenied` in both.
    A recursive listing under a root that sets it leaves such an entry
    out. In the C host a directory watch does not go on past one: the
    watch ends with `PermissionDenied`.
- **Credential keys**: none. POSIX / NTFS owns access; no
  application-level credentials are collected.

**URL format**

Per RFC 8089, a `file:` URL has three valid shapes:

- `file:/path` — minimal form, no authority component.
- `file:///path` — empty authority (`localhost` implied);
  equivalent to the minimal form.
- `file://hostname/path` — explicit hostname; only `localhost` and
  the empty hostname are honored.

`file://path` (two slashes, no hostname) is the common mistake: a
strict parser reads `path` as the hostname and leaves the path
component empty. The plugin rejects any non-empty authority that is
not `localhost` (case-insensitive) with `InvalidArgument`, naming
the offending host in the error message.

Windows drive paths use the RFC form `file:///C:/path/to/object`.
In the Rust and C hosts, the drive designator and path are matched
case-insensitively (ASCII) on Windows by default.
UNC paths (`file://server/share/...`) are rejected uniformly by the
same authority check — the built-in `file` backend does not
serve UNC shares. Percent-encoded characters in the path are
decoded, then the path is checked against the configured canonical
`root_path`.

URL normalization happens **before** the plugin sees the URL: the
host's `address::parse` / `address::join_relative` apply RFC 3986
path resolution, collapsing `..` / `.` / double-slash segments
while preserving every other byte of the path. The plugin then
accepts the canonicalized `file:` URL, takes the percent-decoded
URL key, normalizes backslashes to forward slashes, strips a
Windows drive-letter leading slash (`/C:/...` → `C:/...`), maps to
native separators, **rejects** any `..` components that survived,
rejects an address whose final component matches the atomic-write
staging pattern described under *Internals* (with `InvalidArgument`;
the check is final-component-only), and verifies the resulting path
matches the configured `root` **lexically** (by name). It then accesses that
root's native directory with the request's relative suffix, so a case-folded
root match cannot select a differently cased sibling directory. With the
optional `confine_to_root` knob enabled it
additionally requires the canonical target or nearest existing
ancestor to resolve under the canonical `root` (a realpath jail); by
default that realpath check is off so operator-configured in-root
symlinks may redirect to real data outside `root` — see *Canonical
scope* below.

**Serving the whole filesystem**

On Windows, in both the Rust and C hosts, `file:///` names no native path, so a `file` Layer serves it as a synthetic directory whose entries are the logical drives. A Layer serves the whole local filesystem this way in two configurations, which behave the same at the scheme root:

- **No root**: no connection and, in the Rust host, no static `root` config. The Layer publishes one root, `file:///`, which no connection owns (static programmatic source, no connection id).
- **`file:///` as a root**: a connection (or, in the Rust host, a static `root`) whose root is the scheme root. The Layer publishes `file:///` as that connection's root, with its connection id. Other roots on the same Layer keep their own scopes: an address under a narrower root resolves through it, and `file:///` owns every address no narrower root claims. In the Rust host a `prefix` under a `file:///` root may name any local path.

The published root advertises the backend's capabilities. Every `file:///X:/...` address it owns resolves with no containment scope (a `confine_to_root` jail on a `file:///` root has nothing to contain). `stat` of `file:///` answers a directory with no metadata, at the spelling `file:///` whichever scheme-root spelling the caller used, and `root_info_for` answers the published root. A non-recursive `list` of `file:///` yields one `file:///X:/` directory per logical drive that `GetLogicalDrives()` reports at the time of the call, in drive-letter order. The root is a directory listing rather than one route per drive, so the published route topology does not depend on which drives the machine happens to have. A recursive `list` of `file:///` itself is refused with `Unsupported` ("recursive listing is not supported for the synthetic file root"); recursive listing below a drive works as anywhere else. Operations that need a native path at the root itself — `read`, `write`, `delete`, `create_directory`, `watch_directory` and the rest — answer `InvalidArgument` ("URL is not a valid file path"). A Layer whose roots are all narrower than `file:///` does not serve it: the Layer publishes its configured roots, and `file:///` answers `InvalidArgument` ("URL is not a valid file path").

`file:`, `file:/` and `file:///` are one root, as a connection root and as an address, in both hosts and on every platform. The Rust host recognizes the root on its parsed URL (host-less, path `/`). The C host recognizes it with a scanner that accepts an absent, empty or `localhost` authority, `/` and `\` as separators, `.` and `..` segments (either dot possibly spelled `%2e`), `..` removing the segment before it without climbing above `/` or removing a drive-letter segment, and empty segments, which are dropped while the path is empty and count as segments after that: `file:`, `file://`, `file:///`, `file:///.`, `file:///folder/..` and `file://localhost/` all name the root, and `file:///a/../b` and `file:///a//..` do not. The C host does not apply a query or fragment (it refuses either with `InvalidArgument`, as on every file address), nor the URL parser's input preprocessing (stripping control characters and spaces, removing tabs and newlines, percent-decoding the host).

On POSIX `file:///` is the filesystem root `/` and an ordinary connection root, and a `file` Layer with no root publishes none, so nothing routes to it.

**Internals**

Atomic publish via the temp + fsync + rename + parent-fsync
sequence (Windows equivalents on Windows). Temp files are created
in the destination directory so the final rename is same-filesystem
and atomic. On overwrite, the old file remains visible until the
rename commits. Temp files use the dotted name pattern
`.<basename>.<unix-nanos>.<pid>.<counter>.tmp` (the per-process
atomic counter and pid prevent same-millisecond writers from
colliding on a temp sibling), and `list` / `watch_directory` filter
that pattern out, so partial files never surface to callers. The
temp file is opened with `create_new(true)` in a small retry loop
so duplicate names error out instead of silently truncating a peer
writer's staging file. A `TempFileGuard` Drop impl unlinks the
staged temp on every error path; a successful rename disarms the
guard before commit, so the renamed file survives. The writer holds
an exclusive lock on the staging file from its creation until the
rename publishes it: `flock` on Unix, and on Windows a `LockFileEx`
range of one byte far past any possible end of file, since Windows
locks are mandatory and a whole-file lock would refuse a reader that
finds the published object before the writer's handle closes. That
lock, not the pid in the name, is how `delete_directory` tells a
write in flight from a temp left behind by a writer that died
without unwinding. Over a network filesystem the lock is only as
reliable as that filesystem's lock support, and a filesystem with no
advisory locks stages unlocked. The dotted three-digit-group `.tmp`
shape is a backend-owned namespace: an unlocked regular file wearing
it is what `delete_directory` may remove.

`writes_are_atomic` covers the whole write — the rename publishes
the byte image as a single inode swap, and no second stage follows
it. A non-empty `WriteOptions.user_metadata` is refused with
`Unsupported` before the plugin touches the filesystem: no parent
directory is created and no temp sibling is staged. An absent or
empty map proceeds. `WriteOptions.message` is dropped, which the
contract permits for a backend with no annotation slot.

Concurrency: every `IfDestExists` precondition re-checks the
destination under a per-target async mutex held across the
precondition check and the final rename. This closes the most
common race — concurrent writers in the same ovstorage process
colliding on the same address. Cross-process races on the same filesystem still
require kernel atomic primitives (Linux `renameat2 RENAME_NOREPLACE`,
Windows `MoveFileExW` without `MOVEFILE_REPLACE_EXISTING`) that the
plugin does not invoke. **Operators are responsible for
enforcement**: the host serving this backend (broker / REST gateway)
must run with OS-level write permissions that exclude every other
writer to the served root.

Cancellation: `materialize`, `write`, `delete`, `create_directory`,
`delete_directory` and `rename` answer a token that is already
cancelled with `Cancelled` before they touch the filesystem. `delete`,
`create_directory`, `delete_directory` and `rename` check the token
again once they hold the lock that serializes them, so a call
cancelled while it waits for that lock changes nothing. `write` checks
it again before each chunk it stages (in the Rust host, each chunk of
a streamed body) and once the bytes are staged, before the rename: a
write cancelled by then publishes nothing and removes its staging
temp, and ancestor directories it created remain.

Populates `etag = "size:N,mtime:T"` (synthesized from the file size and
mtime in nanoseconds since the Unix epoch) on every `stat` and read response.
`version` is `None` (the filesystem has no per-object version concept; cache
CAS keys are not part of backend identity); `size` and `mtime` are also
populated on `ObjectInfo` for callers that want descriptive metadata without
parsing the etag. `versioned_address` is `None` on every answer, flag or not:
the filesystem has no version to pin.

The file backend declares this etag `Weak`: a same-size rewrite within the
filesystem clock's mtime granularity can reproduce the token, so it is valid
for the backend's precondition checks but not as a content-cache key.
Consequently, a byte-cache wrapper over a `file://` root bypasses byte-cache
lookups and fills; it does not cache file content under this validator.

`ReadOptions::if_match` and `DeleteOptions::if_match` compare the
supplied etag string against the freshly synthesized etag before the
operation. A mismatch on read, `materialize`, `get_latest_version` or
delete fails with `PreconditionFailed`. `materialize` hands out the
file's own path, so it checks `if_match` before returning it, as `read`
does. `get_latest_version` returns the live file's `ObjectInfo`, the
only version a filesystem has, and checks `if_match` against the same
stat that answers the call.
`UpdateMetadataOptions::if_match` is never evaluated:
`update_metadata` resolves the address and then returns `Unsupported`
without reading the etag. Writes use `WriteOptions::if_dest`:
`IfDestExists::Fail` fails with `AlreadyExists` if the destination
exists; `IfDestExists::MatchEtag(s)` fails with `PreconditionFailed` if
the destination's current etag differs.

`CopyOptions::if_source` is checked twice: once before the read, which
fails with `PreconditionFailed`, and again after the bytes are staged
and before the destination is committed, which fails with
`ObjectModified` — there the source changed *during* the copy. The
second check narrows that window rather than closing it; the source
lock excludes only writers inside this process.

`copy` answers its preconditions in one order, in the Rust and C
hosts alike. A set `if_source` answers first: a missing source is
`NotFound` and a stale etag is `PreconditionFailed` carrying the
source's etag, whatever the destination holds. `if_dest` is evaluated
once `if_source` passes. A copy without `if_source` evaluates `if_dest`
first, so `IfDestExists::Fail` onto an existing destination is
`AlreadyExists` even when the source is missing. Either way, each
precondition the call sets is first evaluated before the source is
opened for reading, so it answers ahead of the refusal of a source
that cannot be copied, such as a directory.

The backend stores no user metadata. A POSIX or NTFS file has no
native, atomic, crash-durable home for a metadata map, and a reader
that opens the file directly on disk would not see one, so the
plugin declares `supports_native_metadata_patch = false`,
`update_metadata` returns `Unsupported`, and `stat` / `list` report
an empty map. The kind descriptor declares
`supports_user_metadata = false`, so a broker or REST host composes
a sanitize-only attribution instance over a `file` branch. It strips
inbound reserved `ovstorage_*` keys without stamping, asserting,
harvesting or hiding: a brokered write's principal is not stamped as
`ovstorage_modified_by`, and
`modified_by` on `file` reflects the filesystem owner of the file —
the broker process's user, for a brokered write. A `.ovstorage-meta`
directory under the root is ordinary content: `list` shows it, its
entries are addressable, and `delete_directory` counts it.

Canonical scope: the caller-supplied path must stay under the
configured `root` **lexically** (by name). URL-level normalization
collapses `..` / `.` / double-slash segments before they reach the
plugin, and any `..` that survives is rejected, so a caller cannot
name a path outside the served namespace.

A valid `file:` address that no configured root owns is a routing
miss for `root_info_for`, which answers `NoRoute` in both hosts, so
a caller that asks which provider serves an address can try the
next one. The data operations refuse such an address: the Rust host
with `InvalidArgument` ("file URL is outside the configured roots"),
the C host with `NoRoute`. An address that is not a valid local file
path, one whose final component matches the atomic-write staging
pattern, or one a `confine_to_root` jail refuses keeps its own error
on `root_info_for` as on every operation. The staging-pattern check
runs before the roots are consulted, so such an address is refused
outside every configured root too, and is never a routing miss.

**Virtual tree (default).** By default the backend *follows*
operator-configured in-root symlinks, including ones whose target
resolves outside `root`. This lets an operator compose a virtual
tree — symlinks inside the served root that point at where the real
data lives (`served/vdir -> /data/real`). This is safe because there
is **no Layer or public API to create symlinks** through the backend: the
only links in a served tree are ones the operator pre-configured on
disk by explicit intent, so following them reaches only paths the
operator deliberately wired up. It is operator-controlled
indirection, not a path by which an untrusted client can escape to
arbitrary host files.

**`confine_to_root` (opt-in realpath jail).** In both hosts, setting
`confine_to_root = true` applies a realpath check: the resolved
native path, after following symlinks for existing components, must
remain under the canonical `root`. A direct object operation
(`stat`/`read`/`write`/`delete`/`copy`/`rename`/…) on an in-root
symlink that points outside fails with `PermissionDenied`, and the
recursive `list` / `watch_directory` walkers apply the same check to
every descended entry — an entry whose realpath resolves outside the
root is **omitted** from the listing / change snapshot rather than
enumerated, so a walk through an escaping directory symlink cannot
disclose the outside tree's entry metadata. The C host's
`watch_directory` differs on this point: it ends the watch with
`PermissionDenied` at such an entry instead of leaving it out. Use it
for deployments
that run the backend under a privileged service account (Brokered
mode) and want defense in depth against a mis-wired on-disk symlink.
Direct mode runs in-process under the app's own UID (no privilege
boundary), so the jail buys nothing there.

The flag is per **root**: it is read from the static
`[ovstorage.root]` / Stack config at instantiation *and* from each
runtime `add_connection` config, so a brokered host can arm the jail
on the connection it adds (a wrong-typed value is rejected on both
paths). A backend serving several connections can mix policies per
contributed root.

Read-side following and write-side commit are independent.
Write-like operations (`write`, `copy`) always commit through a temp
sibling plus `rename`, which *replaces* a final-component symlink
entry rather than following it — so a final-component in-root link
never redirects written bytes regardless of `confine_to_root`. A
*directory* symlink earlier in the path is still followed, so
`write served/vdir/obj` lands in `/data/real/obj` — the intended
virtual tree — unless `confine_to_root` denies the escape.

Directories are real: `has_real_directories = true`.
`create_directory` is `tokio::fs::create_dir_all` against the
resolved path, so it accepts an existing target directory and
creates missing ancestors. `delete_directory` first scans the
directory and returns `DirectoryNotEmpty` if any entry other than an
atomic-write staging temp remains; every such entry counts as content,
a `.ovstorage-meta` directory included. A staging temp is hidden from
enumeration but is a real entry the kernel counts, so the scan sets it
aside and decides it by the lock its writer holds. A temp whose lock is
held is a write in flight; it blocks the removal and is reported as
`DirectoryNotEmpty` with a message naming the in-flight write, before
anything is touched. A temp whose lock is free was left by a writer
that died, and the removal clears it, so the directory is deletable
through the API without host filesystem access. Only a name the
backend's own generator can emit is treated this way: exact-case
`.tmp`, exactly three trailing digit groups, and a non-empty segment
before them, the same rule on both hosts. Any other entry, a link,
directory or fifo wearing that name, one that cannot be opened, or a
temp on a filesystem without advisory locks cannot be classified and
blocks the removal with the honest `DirectoryNotEmpty`; the probe
classifies without following a link and never blocks on a fifo. Every
temp is probed before any is removed, one descriptor at a time, so the
count of orphans a removal can clear is not bounded by the descriptor
limit. A temp the scan saw that is gone by the time it is probed was
published as a child by its writer, so the removal refuses with
`DirectoryNotEmpty` and a hint to retry rather than carry the scan's
verdict forward. Before that scan,
`delete_directory` classifies the addressed entry without following
it. If that entry is a symlink, the call returns `InvalidArgument`:
in-root symlinks are operator state (as described under **Virtual
tree**) that no API creates. `delete_directory` does not remove or
follow the link. A host-side recursive delete can therefore remove the
linked directory's contents, but ends at the link with
`InvalidArgument` once those contents are gone.
`delete_directory` on a directory that does not exist returns
`NotFound`; the call is not idempotent.
Subtree recursion is host-side composition, not a plugin flag.
Non-recursive `list` emits directory-kind `ObjectInfo` values for
child directories alongside file `ObjectInfo` values; recursive
`list` walks the subtree and emits both descendant files and real
directories with `ObjectKind::Directory`.

`read` first applies the canonical root gate, then opens a
`tokio::fs::File`, derives the `etag` from the open handle (so the
returned etag describes the same inode whose bytes are read), and
checks `if_match` against that etag. On Unix, FIFOs, sockets, and
device nodes are rejected with `Unsupported` before opening so a
served directory cannot hang a reader on a special file. An address
that names a directory is refused with `InvalidArgument` and guidance
to use `list`, and `materialize` applies the same guard.
`materialize` refuses a `ReadOptions::range` with `InvalidArgument`
before it resolves the address or stats the file: the delegate is the
whole file, and a ranged `read` is what returns a window.
Whole-object reads return
`ReadResult::LocalDelegate { path, info, guard: None }` so the host
can stream bytes off the filesystem directly without copying through
the plugin. With no guard the delegate is unpinned: its path is the
user's file itself, which any other writer may replace or modify while
the delegate is held. The plugin's own writes replace a file
atomically by rename, so on POSIX an open handle or mapping keeps the
old version. Ranged reads return `ReadResult::Stream` driven by an
open-then-seek-then-take handle. Permissions advertised via
`populates_effective_permissions_on_stat = true` use a readonly
approximation: readonly entries emit `EffectivePermissions::READ`;
writable entries emit the full set. On Windows the read-only flag is
`FILE_ATTRIBUTE_READONLY`, which Windows enforces on a file but not on
the entries of a directory (the shell sets it on Documents, Desktop and
any folder customized with a `desktop.ini`). In both hosts a
directory carrying it emits `READ`, `WRITE` and `UPDATE_METADATA`, and
`check_access` denies only that directory's own `delete` for it, never
`write` into it or `delete` of an entry in it; the directory's ACL
decides.

Although `file` supports one-level list, it sets
`wants_list_backed_stat = false`. Native filesystem `stat` is cheap
and more precise than enumerating the containing directory, so
public file stats dispatch to the plugin's normal `stat` path.

Capability bits are intentionally narrow: `supports_if_match_write`,
`supports_no_overwrite_write`, `writes_are_atomic`,
`supports_copy`, `supports_rename`, `supports_server_side_copy`,
`supports_server_side_rename`,
`supports_atomic_rename`, `has_real_directories`, `supports_list`,
`supports_recursive_list`, `populates_subdirectory_metadata`,
`populates_effective_permissions_on_stat`, and
`supports_access_check` are true. User metadata
(`supports_native_metadata_patch`), version listing, redirect-based
reads/writes, metadata-rewrite emulation, and broker-managed
credentials are not part of the plugin.

`supports_watch_directory` is **true** for the pure-C file backend: `watch_directory` and the push-watch surface are implemented, and on Linux and Windows the backend has a native change source. The Rust file backend reports the bit as **false** and serves the verb by polling, so a caller that gates on the bit will skip a verb that would have succeeded; call it anyway and handle `Unsupported`.

Every C file watch is served by the Layer's scan hub: subscriptions with the same resolved path and `recursive` setting form one group, and a scan of the group snapshots the directory, diffs it against each member's private baseline, and emits `Created`, `Modified` and `Deleted` object events under the prefix each member opened. A native change source only decides *when* a group scans. It never produces an event itself, so the event shapes, `size` and `etag`, root confinement, recursive semantics and each member's `NotFound` terminal are the same whether the group is woken by the kernel or by its timer.

On Linux the hub uses `inotify`. A group arms the source on its first scan: it watches its directory and, for a recursive watch, every subdirectory the scan descended into, and reconciles that watch set from each later scan's directory list (new subdirectories gain a watch and a follow-up scan covers anything created in them before the watch existed; a directory replaced at the same path, or moved away, is re-watched by inode). A notification wakes the group for an immediate scan, wake-ups during a scan coalesce into one follow-up scan, and a kernel queue overflow rescans every group. An armed group keeps a backstop rescan at the larger of its fastest member's `poll_interval_ms` and `OVSTORAGE_C_WATCH_NATIVE_BACKSTOP_MS` (1000 ms by default), so the idle cost of a 10 ms subscriber is one scan per second, and a notification the kernel dropped costs at most one backstop interval. The hub adds no thread for this: its scheduler waits on the inotify descriptor and its timer together.

On Windows the hub uses `ReadDirectoryChangesW` over one I/O completion port per Layer, which the scheduler waits on with a timeout equal to the next deadline, so it adds no thread either. A group arms the source on its first scan: it opens its directory with `FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE` and keeps one overlapped read (64 KiB buffer) outstanding on it, covering the whole subtree for a recursive watch and re-issued after every completion. Because the handle grants delete sharing, a watched directory and everything in it stay deletable and renamable while watched: deleting the watched directory completes its read, the handle closes and the rescan reports each member's `NotFound`; renaming it away is noticed by the backstop rescan, which finds nothing at the path; a directory replaced at the same path is noticed by that rescan's identity check and re-armed. A buffer overflow (`ERROR_NOTIFY_ENUM_DIR`, or a completion with no records) rescans the group in full. Cancelling the last member of a group cancels its read and closes the handle only after that read's completion has been dequeued, so no completion ever reaches freed memory. The same wake-up, coalescing and backstop rules as on Linux apply.

A group polls at its members' interval instead, and says so once in the plugin log, when the source is unavailable to it: on Linux, the directory, or a filesystem mounted inside a recursive watch, is on a network or userspace filesystem (NFS, SMB/CIFS, 9p, AFS, Ceph, FUSE), where `inotify` cannot see other clients' changes, or `inotify_init1` or `inotify_add_watch` fails (the `fs.inotify.max_user_watches` limit, or memory); on Windows, the directory is on a network share (a UNC path, or a drive whose type is `DRIVE_REMOTE`, such as a mapped drive), or the directory cannot be opened or read for change notification; on both, `OVSTORAGE_C_WATCH_NATIVE=0` is set in the environment, which turns the source off for the process. The fallback is final for that group. macOS polls: the hub there sleeps for `max(poll_interval_ms, 10ms)` between scans.

`MetadataChanged` is never emitted: the backend has no user-metadata channel to observe. `WatchDirectoryOptions.include_metadata_changes` is accepted and changes nothing.
In the pure-C source distribution, `recursive = false` watches direct children, including directory creation, deletion, and rename lifecycle events, but excludes their descendants. A stable direct-child directory does not emit a `Modified` roll-up when a descendant changes, and directory change events omit `size`. The Rust library host excludes directory entries from watch snapshots. `recursive = true` walks the subtree. A watch starts from the
snapshot taken at open and emits only changes after it. The cancellation token
passed to `watch_directory` is threaded into the stream and checked
both before and after each poll-interval sleep.
Rust subscriptions keep separate snapshots and do not share scans; the Rust file backend has no native change source and polls on every platform. A native source for the Rust backend is not implemented.

**Threat model**

In Direct mode the backend runs in the application process and
inherits its UID; access is whatever the OS already enforces. In
Brokered mode it runs broker-side and the broker enforces
principal-aware policy; the backend itself enforces lexical scope
under the configured `root` (caller paths cannot name their way out
of the served namespace).

Symlinks inside a served tree are **operator state, not client
state**: there is no Layer or public API to create a symlink through the
backend, so the only links present are ones the operator wired up on
disk. Following them is therefore operator-controlled indirection
(the virtual-tree model), not a client-reachable escape — which is
why in-root symlinks that redirect outside `root` are followed by
default. Deployments that nonetheless want the backend to refuse any
symlink escaping `root` (e.g. a Brokered host under a service
account, defending against a mis-configured on-disk link) set
`confine_to_root = true` on the connection to apply the realpath
jail. See *Canonical scope* above.
