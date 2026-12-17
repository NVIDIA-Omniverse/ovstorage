# ovstorage-plugin-huggingface

> Canonical user-facing reference lives in
> [`docs/public/plugin-storage/plugin-huggingface.md`](../../docs/public/plugin-storage/plugin-huggingface.md).

Hugging Face Hub backend (`huggingface`). One connection serves one Hub
repository (model, dataset, or space) under
`hf://{models|datasets|spaces}/<namespace>/<name>/`, or one Storage Bucket
(`repo_type = "bucket"`) under `hf://buckets/<namespace>/<name>/`, speaking the
Hub REST API over `reqwest`. Supported operations: `stat`, `read` (streamed,
ranged, and redirected via signed CDN URLs for LFS and bucket files), `list` and
`list_stream` (one-level and recursive), on a repository `list_versions`
and `get_latest_version`, and, with a token, `write`, `delete`, `copy` and
`rename` on a repository branch or a Storage Bucket, `write_stream` on
both, and `watch_directory` on a Storage Bucket; repository version pins ride as a `?revision=<ref>`
address query, while a bucket is flat and unversioned and refuses every address
query. A repository connection that carries a token and serves a branch (not a
commit sha, not a `refs/…` name, not configured `read_only = true`) also
implements `write`, `write_stream`, `delete`, `copy` and `rename`: a write and a delete are
each one Hub commit on that branch, made
with `preupload` and the NDJSON `commit` endpoint, with `IfDestExists::Fail`,
`MatchEtag` and a delete's `if_match` judged at the branch head the commit
names as `parentCommit`. A regular file is committed inline; one the Hub
refuses at the commit as binary content is uploaded through LFS instead; a path
the Hub classifies as LFS is uploaded first through the repository's Git LFS batch API
(one basic `PUT`, or multipart `PUT`s and a completion `POST`, then a verify
`POST` when offered) and committed as an `lfsFile` line. `rename` is one commit
that moves the file (`oldPath`), atomic for regular and LFS files; `copy` of an
LFS file is one commit naming the object already in the store, and `copy` of a
regular file answers `Unsupported` so a `copy_rename_fallback` layer can
emulate it. Every copy and rename commit names the branch head it judged as
`parentCommit`. A `Body::Stream` is read ahead 10 MiB: one that ends within
that is written as its bytes would be; a longer one is uploaded to the Hub's
Xet content store through `hf-xet` as it is read, under a token from
`GET …/xet-write-token/{rev}`, and committed as an `lfsFile` line naming the
SHA-256 the client computed. A pinned mutation target is refused before
any commit; a `copy` source may carry a pin and is then read at that revision. A Storage Bucket connection that
carries a token (and is not `read_only`) implements `write`, `write_stream`,
`delete`, `copy` and `rename`:
a write fetches a short-lived token for the Hub's Xet content store from
`GET …/xet-write-token`, uploads the content to that store through the
`hf-xet` client (the Hub's own Rust client, the crate's one vendor
dependency), binds the path to the content's hash with one NDJSON `addFile`
line on `POST …/batch`, checks that the Hub serves the content by asking the
store for its hash with one request (uploading bytes or a local file again, at
most twice, when the store confirms it does not hold it, and otherwise looking
the path up and asking the store once more, removing the object and answering
`Transient` when the store still does not hold it; a first check that gives no
verdict leaves the write `Ok` with its readability unverified), and reads the
entry back with
`paths-info`; a
delete
checks the path with `paths-info`, posts one `deleteFile` line when a file is
present, and on an empty answer runs the one-entry tree probe `stat` uses
(`GET …/tree/{path}%2F?recursive=true&limit=1`): a directory prefix is refused
with `InvalidArgument`, a missing path answers `Ok(())`. A bucket write takes
no precondition — `IfDestExists::Fail`,
`MatchEtag` and a delete's `if_match` answer `Unsupported` before any request
— and drops `WriteOptions::message`; it accepts `Body::Stream`, uploading it
chunk by chunk, and refuses a non-empty `user_metadata`; a same-bucket `copy`
is one `copyFile` batch line naming the source's Xet hash, with `if_source`
compared against it, reported as done only when the Hub's answer counts the
line as succeeded or, on an accepted answer that counts none, when the
destination's read-back shows the copied hash there (`Internal` otherwise,
with the source untouched and the destination's state unknown), and a
`rename` is that copy followed by a `deleteFile`
batch, sent only once the copy is confirmed on those same two grounds
(`Internal` otherwise, with the source untouched) and itself confirmed
by its answer's count or, on an accepted answer that counts none, by a
lookup showing no file at the source; a rename whose delete is not
confirmed is `CommitAmbiguous`, with the source's state unknown; the
connection caps the client's upload
concurrency ceiling at 8, which the `HF_XET_*` environment can lower and
cannot raise, so a write holds at most nine 64 MiB xorbs (576 MiB)
in flight; the store's token and the Hub bearer each travel to their
own service only, the client's telemetry is disabled, and its cache directory
is a plugin-owned temporary directory removed with the connection. Under an
`alias` layer the connection also answers
the Hub's own URL (`https://huggingface.co/<namespace>/<name>/…` with its
`http://`, `www.` and `hf.co` twins, and the `datasets/` / `spaces/` /
`buckets/` forms) as generated spellings of that root. A Storage Bucket
connection that carries a token, `read_only` or not, implements
`watch_directory`: every watch on the connection shares one
`GET …/events` stream (`Accept: text/event-stream`), the Hub's `add`,
`update` and `delete` arrive as `Created`, `Modified` and `Deleted`, and the
plugin reopens the stream itself, resuming from its private cursor while the
Hub honours it and reporting `Lapsed` otherwise: the Hub refuses a cursor
15 minutes after it issued it and ends a stream after 20, so a watch on a
bucket that does not change reports `Lapsed` about three times an hour.
`watch_directory` answers `Unsupported` on a repository and on a bucket
connection added without a token. Every other mutating operation keeps
the `Layer` trait default and answers `Unsupported`.
