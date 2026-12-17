<!--
SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
SPDX-License-Identifier: CC-BY-4.0
-->

# ovstorage Skills

This directory is the external-publication review surface for ovstorage agent
skills. Public skill names are product-scoped so they can be registered in a
shared catalog without colliding with other libraries.

These skills cover the ovstorage library, MCP server, plugins, broker daemon,
and repo workflows. None of them deploys or operates the external Storage,
Notifications, or Permissions services; those services' API contracts and
deployment guidance are published in the
[Omniverse Storage Developer Guide](https://docs.omniverse.nvidia.com/ovstorage/ovstorage-guide/latest/index.html).

## Working directory

Run skill commands from the component root: the directory that contains this
`skills/` directory and the ovstorage `README.md`. In a standalone checkout
that is the repository root; when ovstorage is nested inside a larger
checkout, it is that nested directory. Commands and relative paths in a
skill, such as `make dist`, resolve from there.

## User skills

`ovstorage-user-*` — runtime storage-client workflows. These are the only
skills that should be considered for a future `pip install ovstorage` bundle.

| Skill | Use when |
|---|---|
| [`ovstorage-user-connect-via-mcp`](ovstorage-user-connect-via-mcp/SKILL.md) | Connecting an agent client to the MCP stdio server |
| [`ovstorage-user-getting-started`](ovstorage-user-getting-started/SKILL.md) | Discovering configured backends and routes |
| [`ovstorage-user-read-bytes`](ovstorage-user-read-bytes/SKILL.md) | Reading one bounded object into memory |
| [`ovstorage-user-list-and-paginate`](ovstorage-user-list-and-paginate/SKILL.md) | Listing a prefix with a bounded collection |
| [`ovstorage-user-write-safely`](ovstorage-user-write-safely/SKILL.md) | Writing without accidental clobbering |
| [`ovstorage-user-delete-safely`](ovstorage-user-delete-safely/SKILL.md) | Deleting objects or directories safely |
| [`ovstorage-user-materialize`](ovstorage-user-materialize/SKILL.md) | Getting a stable local path for large/random-access reads |
| [`ovstorage-user-handle-errors`](ovstorage-user-handle-errors/SKILL.md) | Interpreting `ok: false` envelope errors |
| [`ovstorage-user-authenticate-to-backend`](ovstorage-user-authenticate-to-backend/SKILL.md) | Configuring credentials or auth flows |
| [`ovstorage-user-choose-a-backend`](ovstorage-user-choose-a-backend/SKILL.md) | Choosing between available backends |

## Operator skills

`ovstorage-operator-*` — broker daemon deployment, policy, monitoring, and
debugging workflows. These ship in release archives and can be cataloged
after public-safe review. They apply to an existing broker deployment: the
broker is not recommended for new deployments, and library or MCP use does
not need one.

| Skill | Use when |
|---|---|
| [`ovstorage-operator-deploy-broker`](ovstorage-operator-deploy-broker/SKILL.md) | Deploying or updating an existing `ovstorage-broker` deployment |
| [`ovstorage-operator-configure-broker-policy`](ovstorage-operator-configure-broker-policy/SKILL.md) | Authoring or rotating the broker's authz policy |
| [`ovstorage-operator-monitor-broker`](ovstorage-operator-monitor-broker/SKILL.md) | Wiring Prometheus, tracing, and audit-log surfaces |
| [`ovstorage-operator-debug-broker`](ovstorage-operator-debug-broker/SKILL.md) | Triaging startup failures, denies, listener mismatches, lifecycle misfires |

## Contributor skills

`ovstorage-contributor-*` — source-tree workflows for repository developers.
These stay repo-only unless the contribution posture changes, so release
archives omit them and these links resolve in a source checkout.

| Skill | Use when |
|---|---|
| [`ovstorage-contributor-author-storage-plugin`](ovstorage-contributor-author-storage-plugin/SKILL.md) | Adding or reviewing a storage backend plugin |
| [`ovstorage-contributor-modify-authz-layer`](ovstorage-contributor-modify-authz-layer/SKILL.md) | Changing the built-in auth Layer or policy engine |
| [`ovstorage-contributor-run-broker-locally`](ovstorage-contributor-run-broker-locally/SKILL.md) | Standing up a local broker for development or integration testing |
| [`ovstorage-contributor-run-integration-tests`](ovstorage-contributor-run-integration-tests/SKILL.md) | Running the app-level suite hermetically or against live cloud fixtures |
| [`ovstorage-contributor-regenerate-c-headers`](ovstorage-contributor-regenerate-c-headers/SKILL.md) | Refreshing generated C/C++ headers |
| [`ovstorage-contributor-verify-before-merge`](ovstorage-contributor-verify-before-merge/SKILL.md) | Running checks before review or merge |
| [`ovstorage-contributor-services-client-conformance`](ovstorage-contributor-services-client-conformance/SKILL.md) | Checking the Storage API contract that the services-client plugin depends on |

## Distribution

Runtime wheels do not install skills today. Skills are distributed through the
source tree and release archives unless a future packaging decision says
otherwise. The skills are licensed under CC BY 4.0; see
[`LICENSE.txt`](LICENSE.txt) and [`NOTICE.txt`](NOTICE.txt).
