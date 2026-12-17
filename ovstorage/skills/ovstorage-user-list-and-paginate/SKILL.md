---
name: ovstorage-user-list-and-paginate
description: Use when enumerating objects under a prefix with a bounded collection, and when deciding what to do once a listing reports it was truncated.
license: CC-BY-4.0
version: "0.2.0"
author: NVIDIA Omniverse
tags: [ovstorage, listing, bounded-collection]
tools: [Read]
compatibility: Requires ovstorage MCP tools or equivalent library calls and an already-configured backend route.
---

# List a Prefix With a Bound

**Goal:** Enumerate the objects under a prefix without ever mistaking a
partial listing for the whole directory.

**When to use this:** Anytime you need to walk objects — copying a
tree, building an index, finding the latest, summarizing a directory.

## Recipe

The library lists as a stream: entries arrive one at a time and a backend
that pages natively follows its own continuation inside the stream. Over
MCP, `ovstorage_list` collects that stream for you, up to `max_results`,
and tells you whether it stopped early.

```json
{
  "tool": "ovstorage_list",
  "arguments": {
    "prefix": "s3://my-bucket/logs/",
    "recursive": false,
    "max_results": 200
  }
}
```

To traverse all children at any depth, pass `recursive: true`.

## What success looks like

```json
{
  "v": "0.1",
  "ok": true,
  "operation": "ovstorage_list",
  "result": {
    "items": [
      {"kind": "Object", "address": "s3://my-bucket/logs/2026-05-14.json", "size": 4231, "etag": "..."},
      {"kind": "Directory", "address": "s3://my-bucket/logs/archive/", "size": null, "etag": null}
    ],
    "truncated": false
  }
}
```

`truncated: false` means `items` is the complete listing under the prefix.
`truncated: true` means the prefix holds more entries than `max_results`
allowed: `items` is a prefix of the listing, and there is no token to fetch
the rest. Decide what to do about it explicitly:

- **Narrow the prefix.** List `logs/archive/` and `logs/2026-05/` separately
  instead of `logs/` as a whole.
- **Walk one level at a time.** With `recursive: false` each directory-kind
  item is a prefix you can list next, so a large tree becomes many bounded
  calls rather than one unbounded one.
- **Raise `max_results`** when the total is known to be modest and you want
  it in one call.

## Walking a tree one level at a time

In Python (over MCP):

```python
def walk(prefix: str, bound: int = 1000) -> list[dict]:
    res = call_tool("ovstorage_list", {
        "prefix": prefix,
        "recursive": False,
        "max_results": bound,
    })
    result = res["result"]
    if result["truncated"]:
        raise RuntimeError(f"{prefix} holds more than {bound} entries; narrow it")
    found = []
    for item in result["items"]:
        if item["kind"] == "Object":
            found.append(item)
        else:
            found.extend(walk(item["address"], bound))
    return found
```

**Always set `max_results`** even if it's a generous number (e.g.,
1000). It is the memory bound of the collection, and a missing
`max_results` makes performance characteristics hard to reason about.

## What NOT to do

- **Don't ignore `truncated`.** Treating a truncated result as the full
  listing is the worst kind of bug because the partial result looks valid.
- **Don't recursively list a prefix with millions of entries in one
  call.** Walk it level by level, or narrow the prefix, so each call stays
  under its bound.

## When things go wrong

| `error.code` | Likely cause | What to do |
|---|---|---|
| `NotFound` | Prefix doesn't exist | Check that the prefix exists with `ovstorage_stat` |
| `PermissionDenied` | Credentials can't list this prefix | See `auth_state_kind` in `ovstorage_doctor` |
| `Unsupported` | Backend doesn't support recursive listing | Drop `recursive: true`, walk manually one level at a time |
| `Transient` | Backend hiccup | Retry the same call — a listing is idempotent |

## See also

- [ovstorage-user-getting-started](../ovstorage-user-getting-started/SKILL.md) — confirm what prefixes are addressable
- [ovstorage-user-read-bytes](../ovstorage-user-read-bytes/SKILL.md) — once you've found the address you want
- [ovstorage-user-delete-safely](../ovstorage-user-delete-safely/SKILL.md) — `delete-directory --dry-run` builds on list internally
