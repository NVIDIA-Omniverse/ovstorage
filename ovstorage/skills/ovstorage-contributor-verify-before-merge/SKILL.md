---
name: ovstorage-contributor-verify-before-merge
description: Use before opening or merging an ovstorage PR to run the project verification gate and inspect risky diffs.
license: CC-BY-4.0
version: "0.1.0"
author: NVIDIA Omniverse
tags: [ovstorage, ci, verification]
tools: [Read, Bash]
compatibility: Requires an ovstorage checkout and local toolchains needed by make verify and make test.
---

# Verify Before Merge

## Goal

Run the same checks CI uses and catch common mistakes before review.

## Recipe

1. Run `git status --short` and make sure only intended files changed.
2. Run `make verify`. If it fails in `cargo-deny`, the notices table,
   rustfmt, taplo or the generated headers, run `make autofix`, which applies
   the mechanical fix and reports anything that needs a decision, then rerun
   `make verify`.
3. Run `make test`.
4. If skills changed, run `make validate-skills`.
5. Unless the change is a refresh from upstream, confirm the vendored service
   contracts are unchanged since the branch left `main`. Both commands print
   nothing when they are: the first compares committed, staged and unstaged
   changes with the merge base, the second lists untracked files.
   `git diff --name-only "$(git merge-base origin/main HEAD)" -- ovstorage-services-client/ovstorage-services-protos/proto/`
   `git status --short --untracked-files=all -- ovstorage-services-client/ovstorage-services-protos/proto/`
6. If generated headers changed, verify they were regenerated with
   `make verify-headers-clean`.

## References

- [`docs/public/agent/README.md`](../../docs/public/agent/README.md) for the agent skill
  surface.
