---
name: ovstorage-user-write-safely
description: Use when writing a new object without clobbering or updating an existing object with optimistic concurrency.
license: CC-BY-4.0
version: "0.1.0"
author: NVIDIA Omniverse
tags: [ovstorage, write, safety]
tools: [Read]
compatibility: Requires ovstorage MCP tools or equivalent library calls and an already-configured backend route with write permission.
---

# Write Safely (No Clobbering)

**Goal:** Upload an object's bytes to a path. By default, fail
loudly if the destination already exists rather than silently
overwriting.

**When to use this:** You're writing something new and the destination
should not exist yet, OR you're updating an existing object and want
to verify it hasn't changed since you last looked.

## Recipe — new file, refuse to clobber

Pass `if_dest: { "kind": "fail" }` to refuse to overwrite. The call
fails with `AlreadyExists` if the address is taken.

```json
{
  "tool": "ovstorage_write",
  "arguments": {
    "address": "s3://my-bucket/output/report.json",
    "data_base64": "ewogICJyZXN1bHQiOiAib2sifQo=",
    "if_dest": { "kind": "fail" }
  }
}
```

## Recipe — update with optimistic concurrency

Pass `if_dest: { "kind": "match_etag", "etag": "<s>" }` with the etag
you read earlier. If another writer has changed the object since then,
the call fails with `PreconditionFailed` and you can decide whether to
merge or restart. Nothing was written — the destination is checked
before anything is committed.

```json
{
  "tool": "ovstorage_write",
  "arguments": {
    "address": "s3://my-bucket/state/counter.json",
    "data_base64": "eyJjIjogN30=",
    "if_dest": { "kind": "match_etag", "etag": "\"abc123\"" }
  }
}
```

## Recipe — intentional overwrite

The default behavior when `if_dest` is omitted is to overwrite. Pass
`if_dest: { "kind": "overwrite" }` explicitly to document intent.

```json
{
  "tool": "ovstorage_write",
  "arguments": {
    "address": "s3://my-bucket/cache/latest.json",
    "data_base64": "...",
    "if_dest": { "kind": "overwrite" }
  }
}
```

## What success looks like

```json
{
  "v": "0.1",
  "ok": true,
  "operation": "ovstorage_write",
  "result": {
    "info": {
      "address": "s3://my-bucket/output/report.json",
      "size": 4231,
      "etag": "\"def456\"",
      "version": null
    }
  }
}
```

Save `info.etag` (and `info.version` if your backend has it) — you
need them for any later optimistic-concurrency write or `if_match`
read.

## Optional parameters

- **`user_metadata`** — map of `{key: value}` strings attached to the object. Treated as opaque by ovstorage; the backend persists what it can.
- **`message`** — an annotation associated with the write (used as a commit message by backends that version objects, e.g. Nucleus checkpoints; a Hugging Face Hub repository takes its first line as the commit summary and the rest as the description, on `write`, `copy` and `rename` alike, while a Hugging Face Storage Bucket write drops it).

## Backend notes — Hugging Face Hub

On a tokened `huggingface` repository connection on a branch, every
`write` is one Hub commit — a regular file rides inline in the commit,
and a file the Hub classifies as LFS, by a `.gitattributes` pattern or
by its content and size, is uploaded with Git LFS first, or, for a
streamed body longer than 10 MiB, uploaded to the Hub's Xet content
store as it is read, so the commit carries a pointer to it — and the
recipes above map onto it directly:

- `if_dest: {"kind": "fail"}` and `{"kind": "match_etag"}` are judged
  at the branch head, and the commit names that head as its
  `parentCommit`, so a commit that lands has applied on exactly the
  state that was checked. A head that moves in between answers the
  commit with a stale-parent status; the plugin re-reads the head,
  re-judges the precondition and re-commits, at most three attempts,
  then reports `Conflict` with nothing committed.
- `{"kind": "match_etag"}` on a path that is absent reports `NotFound`;
  a stale etag reports `PreconditionFailed` with the current etag in
  `error.context` as `Identity { new_etag }`.
- A write whose bytes already sit at the path (the same git blob)
  returns the existing entry at the branch head without a commit.
- `info.version` is the commit sha the write landed as (or the head
  when nothing was committed) and `info.etag` is the file's git blob
  oid for a regular file and the SHA-256 of its content for an LFS
  file; save both as usual. `info.mtime` is the commit's date when the
  write committed, and absent when nothing was committed, when the
  commit was reconciled after a lost answer, or when the follow-up
  lookup failed.
- A `message` becomes the commit summary (first line) and description
  (the rest); without one the Hub shows `Upload <path> with ovstorage`.
- A file the Hub classifies as LFS is uploaded before the commit:
  a local file is read twice (once to hash it, once to stream it to
  the upload URL in the slices the Hub names), no byte of the content
  is uploaded before `if_dest` is judged at the branch head, an object
  the Hub already stores under the same SHA-256 is not uploaded again,
  and the upload requests carry no total timeout. `ObjectModified` on
  such a write means the local file changed after the Hub classified
  it; retry the whole call.
- A streamed body is accepted on `write` and `write_stream`. The
  plugin reads ahead 10 MiB: a stream that ends within it is written
  exactly as its bytes would be; a longer one is uploaded as it is read
  and committed as an LFS file, so `info.etag` is the SHA-256 of its
  content. `if_dest` is judged at the branch head after that prefix and
  before anything more is read or uploaded; if the branch moves during
  a long upload the precondition is judged again, and a refusal then
  comes after the upload. A streamed write cannot be repeated without a
  fresh stream.
- A file the Hub classifies as regular from its first 512 bytes and
  then refuses at the commit as binary content (text at the start,
  binary after) is uploaded with Git LFS instead and committed as an
  LFS file, with `if_dest` judged again at the branch head first; its
  `info.etag` is the SHA-256 of the content.
- An LFS write to a path no `.gitattributes` pattern tracks also
  changes `.gitattributes`: the Hub was observed to append a line for
  that path in the same commit, so a saved etag for `.gitattributes`
  goes stale, and deleting the file does not remove the line.
- A non-empty `user_metadata` map answers `Unsupported` because the Hub
  keeps no per-object metadata; an address with a `?revision=` pin and
  a directory path each answer `InvalidArgument`.
- Writes need a token with write scope on the repository. The plugin
  does not probe the scope, so a read-scoped token is refused by the
  Hub at commit time with `PermissionDenied`. Anonymous, `read_only`,
  commit-sha and `refs/` connections answer `Unsupported` before any
  request.
- On a repository, `rename` is one atomic commit: the source disappears
  and the destination appears together, under `if_source`, `fail` and
  `match_etag` alike. `copy` of an LFS file is one commit with no
  upload; `copy` of a regular file answers `Unsupported` unless the
  stack carries `copy_rename_fallback`, which reads it and writes it as
  a streamed write. A
  copy or rename onto the same path answers `Conflict`. Both name the
  branch head they judged, so a branch that moves three times in a row
  answers `Conflict` with nothing committed. A `copy` source may carry
  a `?revision=` pin, which restores an LFS file from an earlier
  commit; a pin on a `rename` source or on either destination answers
  `InvalidArgument`.

On a tokened `huggingface` Storage Bucket connection (`repo_type =
"bucket"`, not `read_only`), `write` uploads the content (bytes, a
local file or a streamed body) to the Hub's Xet content store through
the Hub's own `hf-xet` client and binds the path to the content's hash
with one request to the bucket batch API, `delete` is one line on the
same API, `copy` within the bucket is one line naming the source's
content hash, and `rename` is that copy followed by a delete. The
recipes above map onto it only in part:

- Only `if_dest: {"kind": "overwrite"}` (or no `if_dest`) is accepted.
  `{"kind": "fail"}`, `{"kind": "match_etag"}` and a delete's
  `if_match` answer `Unsupported` before any request, because the
  bucket batch API carries no precondition; the matching capability
  bits are false, so check `ovstorage_capabilities` first. Hugging
  Face documents an S3-compatible gateway for Storage Buckets on which
  `If-Match` / `If-None-Match` are honoured for `PutObject`; ovstorage
  has not verified the gateway and documents no recipe for it. A
  read-then-write through this plugin is not a precondition.
- `info.etag` is the file's Xet content hash, the same value `stat`
  reports as the etag and as `hf.xet-hash`; `info.version` is `None`,
  because a bucket keeps no history, and a second write to the path
  replaces the content outright.
- A `message` is dropped (the batch line has no annotation slot); a
  non-empty `user_metadata` map answers `Unsupported`. A streamed body
  is uploaded chunk by chunk and stamps the time the write began; a
  failed or cancelled stream leaves the bucket unchanged. The
  connection caps the client's upload concurrency ceiling at 8; the
  `HF_XET_*` environment can lower it and cannot raise it, so a write
  holds at most nine 64 MiB xorbs (576 MiB) in flight. A local file is handed to the client by path and
  uploaded from disk; the file's modification time becomes the
  object's `mtime`, and a `Body::Bytes` write stamps the current time.
- A `delete` of a path that is already gone answers `Ok(())` without a
  batch request. An `InvalidArgument` whose message says the Hub
  refused the Storage Bucket write of this path as an invalid file
  path means the Hub's path rules refuse the path: write to another
  path. An `Internal` whose message says the Hub reported the write of
  this path as failed is any other failed batch line; the Hub's own
  text is not echoed, so `ovstorage_stat` the path to see what landed.
  A delete the Hub reports as failed is `Internal`. A `Transient` from a batch request
  whose answer is lost may be repeated as is: the batch line is
  idempotent, so nothing is reconciled and no `CommitAmbiguous` arises
  on a bucket write or delete. A streamed write cannot be repeated
  without a fresh stream.
- After its batch is accepted, a bucket write asks the Hub's Xet store
  whether it holds the content (one request), because the Hub can
  accept a write for content it then does not serve. When the store
  answers `404`, bytes and a local file are uploaded again in place,
  at most twice. A write the store confirms as still unserved, and a
  streamed write the store confirms as unserved, look the path up and
  ask the store once more. If the store holds the content by then and
  the path still shows it, the write is `Ok`. If the store still
  answers `404`, the write deletes the object and answers `Transient`
  with a message beginning
  `Hugging Face accepted the Storage Bucket write but does not serve
  the content it bound`: repeat the write (with a fresh stream for a
  streamed body). The write's object is gone, and what the path held
  before the write is not restored. If the message says `the path no
  longer shows that content and was left as it is`, the path holds
  nothing or other content the write did not remove. If it says `the
  path may still list that content`, the cleanup's outcome is not
  confirmed: the delete was skipped (the last ask of the store gave no
  verdict, or the lookup failed or listed the path with no hash), or
  it was sent and its answer does not show it applied.
  `ovstorage_stat` may show the object while a read answers `NotFound`, until
  the write is repeated; a repeated upload that could not be checked
  ends this way too. When the in-place repeat itself failed, the
  error has that failure's code and typed context instead of
  `Transient` and its message
  after `the repeat this write made failed:`. The check never waits
  more than five seconds. A first check that gives no verdict (a
  store that refuses or fails the request, or whose `404` is one it
  gives for the route itself) leaves the accepted write `Ok` with its
  readability unverified, a streamed write included, and a write
  cancelled during its first check returns the landed object
  unchecked.
- A bucket `rename` is two batch requests, and the delete is sent only
  once the copy is confirmed: the Hub's answer counts it as applied or,
  when an accepted answer counts nothing as applied, a read-back of the
  destination shows the copied content hash there. A copy that neither
  confirms is `Internal`, with the source untouched. The delete is
  confirmed the same way, by the answer's count or by a lookup that
  shows no file at the source. When the copy landed and the
  delete was not confirmed it answers `CommitAmbiguous`, naming both
  paths and the etag of the copied object. The destination is
  committed; whether the source was deleted is unknown. Stat both
  before deleting either, and treat the source as the renamed object
  only while its etag is the one the error names: a bucket delete
  takes no precondition, so do not delete a source another writer may
  have replaced. `copy` accepts `if_source`; `if_dest` other than
  overwrite, and `if_source` on `rename`, answer `Unsupported`; a copy
  or rename onto the same path answers `Conflict`.
- A bucket `copy` reports the destination as written only when the
  Hub's answer counts the copy as applied or, when an accepted answer
  counts nothing as applied, when a read-back of the destination shows
  the copied content hash there. Otherwise it answers `Internal` with
  the message `Hugging Face answered the Storage Bucket copy batch
  without reporting its line as applied, and the destination's
  read-back did not show the copied content`: the source is untouched
  and the destination's state is unknown. `ovstorage_stat` the
  destination before relying on it or deleting the source, so a move
  built from `copy` then `delete` does not lose the object. Repeating
  the copy is safe; nothing repeats it for you, because `Internal` is
  not retryable.

## When things go wrong

| `error.code` | Likely cause | What to do |
|---|---|---|
| `AlreadyExists` | `if_dest: {"kind": "fail"}` and the destination exists | Pick a different address, or drop `if_dest` (or set `{"kind": "overwrite"}`) after confirming you really want to clobber |
| `PreconditionFailed` | `if_dest: {"kind": "match_etag", ...}` didn't match current identity; nothing was written | Re-read with `ovstorage_stat`, decide whether to merge, retry with the new etag |
| `NotFound` | `if_dest: {"kind": "match_etag", ...}` and nothing is at the destination; nothing was written | Re-read with `ovstorage_stat`; write with `{"kind": "fail"}` if the object is meant to be created |
| `ObjectModified` | The object moved *during* a call that had already started — a read whose bytes shifted, or a copy source replaced after staging | Retry the whole call; the new etag rides `Error.context` as `Identity { new_etag }` |
| `Conflict` | The destination kept changing under the write — on the Hugging Face Hub, the branch head moved past `parentCommit` on three attempts in a row, or a repository copy or rename whose commit the Hub refused as naming an occupied destination path that the lookup at the same branch head did not show; nothing was committed | Repeat the write when the destination is quieter; re-read first if a precondition matters |
| `CommitAmbiguous` | The commit was sent but its outcome is unknown, and the backend's current state does not show it — on the Hugging Face Hub, a commit whose answer was lost on the wire, answered with a 5xx, or answered with a success the plugin could not read (no decodable body, or no commit id in it), and whose bytes the branch head does not carry, or a write under `fail` or `match_etag` whatever the head carries, because a concurrent write of the same bytes under the same precondition is indistinguishable from this one; the write may or may not have landed. A repository rename without a precondition is checked by `stat` of both paths: it landed if the source is gone and the destination carries the etag the error's next action names. Under `if_source`, `fail` or `match_etag` the same state may come from a concurrent rename, so do not treat the exclusive move as won | Never `Transient`, so no retry wrapper replays it. `ovstorage_stat` the address and compare `info.etag` with the content id of the bytes you wrote (for a Hugging Face regular file the etag is the git blob sha1 of the content: the SHA-1 of the text `blob <length>`, one NUL byte, then the content; for a file stored with LFS it is the SHA-256 of the content). Equal, for a write without a precondition: the commit landed and nothing is left to do. Equal, for a write under `fail` or `match_etag`: the content is in place, but whether this call or a concurrent writer of the same bytes put it there cannot be told, so do not treat an exclusive create or a compare-and-swap as won. Otherwise do **not** repeat with `{"kind": "overwrite"}`: repeat with `if_dest: {"kind": "match_etag", "etag": "<the etag stat returned>"}` when the object exists, so a write that landed between your attempts is not clobbered, or with `{"kind": "fail"}` when `stat` answers `NotFound`; fall back to overwrite only after deciding the current content may be replaced |
| `PermissionDenied` | Credentials can't write here | Check `ovstorage_doctor` connection state |
| `IntegrityFailure` | Bytes received didn't match a checksum (rare) | Retry the write |
| `Transient` | Backend hiccup | `retryable: true` — try again |
| `Unsupported` | Backend doesn't support etag-conditional writes | Drop `if_dest` (or use `{"kind": "overwrite"}`); you lose the concurrency guarantee. Check `ovstorage_capabilities` to verify in advance |

## See also

- [ovstorage-user-read-bytes](../ovstorage-user-read-bytes/SKILL.md) — read identity (`info.etag`) for `if_match`
- [ovstorage-user-delete-safely](../ovstorage-user-delete-safely/SKILL.md) — symmetric concern for removal
- [ovstorage-user-handle-errors](../ovstorage-user-handle-errors/SKILL.md) — error structure
