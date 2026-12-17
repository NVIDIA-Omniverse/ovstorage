# ovstorage Agent Entry

You are in the ovstorage repository. This is the canonical agent-neutral entry
point; [`CLAUDE.md`](CLAUDE.md) is only a forwarding entrypoint.

`ovstorage` is a portable storage abstraction with a stable plugin ABI. The
core Rust library, CLI, MCP server, result-envelope contract, C/C++/Python
bindings, and first-party `file://` and HTTP(S) plugins live in
[`ovstorage-core/`](ovstorage-core/). The remote-deployment surface — gRPC
broker daemon, REST gateway, built-in auth Layer, and TOML policy engine —
lives in [`ovstorage-remote/`](ovstorage-remote/). The client plugin for a
deployed Omniverse Storage Service lives in
[`ovstorage-services-client/`](ovstorage-services-client/).

The Omniverse Storage Service itself is not part of this repository. Its
Storage, Notifications, and Permissions API contracts, conformance suites,
generated API docs, and deployment guidance are published in the
[Omniverse Storage Developer Guide](https://docs.omniverse.nvidia.com/ovstorage/ovstorage-guide/latest/index.html).
The only service material in the source repository is the set of `.proto`
contracts the client plugin compiles, vendored in `ovstorage-services-client/ovstorage-services-protos/proto/`
(release archives carry no `.proto` sources, only the services-client plugin
compiled from them).
Using ovstorage as a library needs neither a deployed service nor a broker.

**Working directory.** Commands in this file, the docs it routes to, and the
root skills run from the *component root*: the directory that contains this
`AGENTS.md` and the ovstorage `README.md`. In a standalone checkout that is
the repository root; when ovstorage is nested inside a larger checkout, it is
that nested directory, not the outer repository root.

**Start here.** For the grounding fact — what ovstorage *is* — read
[`README.md`](README.md) §1 ("What is ovstorage?") first: ovstorage is a
specification realized by two or more independent host implementations, kept
aligned to one contract. The Rust host runs the conformance suite today; the C
baseline has separate ABI and round-trip tests while shared scenario coverage
is extended to it. Then pick one route from the table below.

> **RFC-0066 (layered architecture).** The operational surface is `Layer`,
> composed by the immutable `Stack` builder and extended by ABI-v2 storage
> plugins. For layer-design or migration work, load
> [`docs/rfcs/0066-layered-architecture.md`](docs/rfcs/0066-layered-architecture.md)
> (the decision record).

## Route by Task

| You want to... | Load |
|---|---|
| Use or modify the Rust library surface | [`docs/public/library-rust/AGENTS.md`](docs/public/library-rust/AGENTS.md) |
| Use or modify the Python binding | [`docs/public/library-python/AGENTS.md`](docs/public/library-python/AGENTS.md) |
| Run or extend Python examples | [`docs/public/library-python/AGENTS.md`](docs/public/library-python/AGENTS.md) and [`ovstorage-core/examples/python/README.md`](ovstorage-core/examples/python/README.md) |
| Use or modify the C++ binding | [`docs/public/library-cpp/AGENTS.md`](docs/public/library-cpp/AGENTS.md) |
| Call ovstorage over HTTP/REST | [`docs/public/library-web/AGENTS.md`](docs/public/library-web/AGENTS.md) (not recommended for new deployments) |
| Work on storage plugin behavior | [`docs/public/plugin-storage/AGENTS.md`](docs/public/plugin-storage/AGENTS.md) and [`docs/public/plugin-development/AGENTS.md`](docs/public/plugin-development/AGENTS.md) |
| Add a capability bit, implement a Layer slot, or move behavior between a backend and a wrapper | [`docs/public/plugin-storage/OWNERSHIP.md`](docs/public/plugin-storage/OWNERSHIP.md) first, then [`docs/public/plugin-storage/AGENTS.md`](docs/public/plugin-storage/AGENTS.md) |
| Work on the Omniverse Storage Service client plugin | [`docs/public/plugin-storage/plugin-services-client.md`](docs/public/plugin-storage/plugin-services-client.md) |
| Work on the broker-client plugin | [`docs/public/plugin-storage/plugin-broker.md`](docs/public/plugin-storage/plugin-broker.md) plus [`docs/public/plugin-storage/AGENTS.md`](docs/public/plugin-storage/AGENTS.md) (not recommended for new deployments) |
| Configure or modify authorization policy | [`docs/public/authz-policy/AGENTS.md`](docs/public/authz-policy/AGENTS.md) |
| Operate the broker daemon | [`docs/public/broker-operator/AGENTS.md`](docs/public/broker-operator/AGENTS.md) (not recommended for new deployments) |
| Operate the REST gateway | [`docs/public/library-web/AGENTS.md`](docs/public/library-web/AGENTS.md) (not recommended for new deployments) |
| Work on repository maintenance or CI | Source-developer skills under [`skills/`](skills/) |
| Claim issues or review PRs as an AI harness | The Protocol section of `MAINTAINERS.md` (internal) |
| Run or troubleshoot app-level integration tests | [`ovstorage-contributor-run-integration-tests`](skills/ovstorage-contributor-run-integration-tests/SKILL.md) |
| Use the MCP tools or result-envelope contract | [`docs/public/agent/README.md`](docs/public/agent/README.md) |
| Read the Storage, Notifications, or Permissions API contracts | The [Omniverse Storage Developer Guide](https://docs.omniverse.nvidia.com/ovstorage/ovstorage-guide/latest/index.html); the contracts the client plugin compiles are vendored in the source repository's `ovstorage-services-client/ovstorage-services-protos/proto/` |
| Check a Storage API service against the contract the services-client plugin depends on | The Storage API conformance suite, documented in the [Omniverse Storage Developer Guide](https://docs.omniverse.nvidia.com/ovstorage/ovstorage-guide/latest/index.html); in a source checkout, the `ovstorage-contributor-services-client-conformance` skill under `skills/` runs it |
| Read service implementation or deployment guidance | The [Omniverse Storage Developer Guide](https://docs.omniverse.nvidia.com/ovstorage/ovstorage-guide/latest/index.html) (external services, not a library setup step) |

## Personas

The five user-facing personas (one persona doc per audience):

| Persona | Audience |
|---|---|
| [`library-rust`](docs/public/library-rust/README.md) | Rust applications linking the `ovstorage` crate |
| [`library-python`](docs/public/library-python/README.md) | Python applications using the abi3-py310 wheel |
| [`library-cpp`](docs/public/library-cpp/README.md) | C / C++ applications using the C ABI cdylib + C++20 header |
| [`library-web`](docs/public/library-web/README.md) | HTTP callers using `ovstorage-rest` (not recommended for new deployments) |
| [`agent`](docs/public/agent/README.md) | MCP / result-envelope consumers |

Plus three plugin / operator personas:

| Persona | Audience |
|---|---|
| [`plugin-storage`](docs/public/plugin-storage/README.md) | Storage backend plugin authors |
| [`authz-policy`](docs/public/authz-policy/README.md) | Authorization policy operators and contributors |
| [`broker-operator`](docs/public/broker-operator/README.md) | `ovstorage-broker` deployment + policy management (not recommended for new deployments) |

## Invocable Skills

Root [`skills/`](skills/) covers the ovstorage client library, MCP surface,
plugins, broker, and repo workflows; [`skills/README.md`](skills/README.md) is
the same catalogue grouped by audience. No root skill deploys or operates the
external Storage, Notifications, or Permissions services. Skill commands run
from the component root.

User-facing skills:

| Skill | Use when |
|---|---|
| [`ovstorage-user-connect-via-mcp`](skills/ovstorage-user-connect-via-mcp/SKILL.md) | Connecting an agent client to the MCP stdio server |
| [`ovstorage-user-getting-started`](skills/ovstorage-user-getting-started/SKILL.md) | Discovering configured backends and routes |
| [`ovstorage-user-read-bytes`](skills/ovstorage-user-read-bytes/SKILL.md) | Reading one bounded object into memory |
| [`ovstorage-user-list-and-paginate`](skills/ovstorage-user-list-and-paginate/SKILL.md) | Listing a prefix with a bounded collection |
| [`ovstorage-user-write-safely`](skills/ovstorage-user-write-safely/SKILL.md) | Writing without accidental clobbering |
| [`ovstorage-user-delete-safely`](skills/ovstorage-user-delete-safely/SKILL.md) | Deleting objects or directories safely |
| [`ovstorage-user-materialize`](skills/ovstorage-user-materialize/SKILL.md) | Getting a stable local path for large/random-access reads |
| [`ovstorage-user-handle-errors`](skills/ovstorage-user-handle-errors/SKILL.md) | Interpreting `ok: false` envelope errors |
| [`ovstorage-user-authenticate-to-backend`](skills/ovstorage-user-authenticate-to-backend/SKILL.md) | Configuring credentials or auth flows |
| [`ovstorage-user-choose-a-backend`](skills/ovstorage-user-choose-a-backend/SKILL.md) | Choosing between available backends |

Operator-facing skills apply to an existing broker deployment. The broker is
not recommended for new deployments, and library or MCP use does not need one.

| Skill | Use when |
|---|---|
| [`ovstorage-operator-deploy-broker`](skills/ovstorage-operator-deploy-broker/SKILL.md) | Deploying or updating an existing `ovstorage-broker` deployment |
| [`ovstorage-operator-configure-broker-policy`](skills/ovstorage-operator-configure-broker-policy/SKILL.md) | Authoring or rotating the broker's authz policy |
| [`ovstorage-operator-monitor-broker`](skills/ovstorage-operator-monitor-broker/SKILL.md) | Wiring Prometheus, tracing, and audit-log surfaces |
| [`ovstorage-operator-debug-broker`](skills/ovstorage-operator-debug-broker/SKILL.md) | Triaging startup failures, denies, listener mismatches, lifecycle misfires |

Source-developer skills:

| Skill | Use when |
|---|---|
| [`ovstorage-contributor-author-storage-plugin`](skills/ovstorage-contributor-author-storage-plugin/SKILL.md) | Adding or reviewing a storage backend plugin |
| [`ovstorage-contributor-modify-authz-layer`](skills/ovstorage-contributor-modify-authz-layer/SKILL.md) | Changing the built-in auth Layer or policy engine |
| [`ovstorage-contributor-run-broker-locally`](skills/ovstorage-contributor-run-broker-locally/SKILL.md) | Standing up a local broker for development or integration testing |
| [`ovstorage-contributor-run-integration-tests`](skills/ovstorage-contributor-run-integration-tests/SKILL.md) | Running the app-level suite hermetically or against live cloud fixtures |
| [`ovstorage-contributor-regenerate-c-headers`](skills/ovstorage-contributor-regenerate-c-headers/SKILL.md) | Refreshing generated C/C++ headers |
| [`ovstorage-contributor-verify-before-merge`](skills/ovstorage-contributor-verify-before-merge/SKILL.md) | Running checks before review or merge |
| [`ovstorage-contributor-services-client-conformance`](skills/ovstorage-contributor-services-client-conformance/SKILL.md) | Checking the Storage API contract that the services-client plugin depends on |

## Fresh-Agent Walkthrough

When checking public readiness, start from only the public preview tree or an
unpacked release archive. Do not rely on private staging docs, private PR
history, or maintainer chat. Verify that a fresh agent can route these tasks
without guesswork:

1. Use the Rust, Python, C++, or HTTP library surfaces.
2. Choose and configure a storage backend.
3. Use MCP tools and understand the v=0.1 result envelope.
4. Author or inspect a storage plugin.
5. Distinguish the client/runtime workspaces from the Omniverse Storage
   Service they can connect to.
6. Find the license and third-party notice that applies to each subtree.

If a route points at an excluded private path or requires unpublished context,
fix the public doc or skill route before publication.

## House Rules

- Run `make verify` after every change and before finalizing any work. This is
  the non-test CI gate (skills + public-doc lint + source notices + headers +
  Rust/TOML format checks + cargo-deny + cargo-machete + clippy + doc), so it
  catches formatting and basic issues before review. Fix anything it reports and
  re-run until it passes. See
  [`ovstorage-contributor-verify-before-merge`](skills/ovstorage-contributor-verify-before-merge/SKILL.md)
  for the full pre-merge sequence, including `make test`.
- **Docs and comments describe the code as it is today.** Present tense, no
  framing against past states ("no longer", "used to"), and no embedded
  tracking identifiers — Jira keys, PR-series labels, or design-decision
  numbers. A GitHub issue number appears only as a live pointer to open,
  unfinished work. The maintainer guide carries the full norms under
  "Commenting and file-size norms".
- Treat the contracts in `ovstorage-services-client/ovstorage-services-protos/proto/` (source repository)
  as vendored source-of-truth material. Do not modify them in place: a
  service-mode wire-contract change goes to the upstream API first and
  arrives here as a refresh, as that directory's README describes.
- The broker is single-tenant by design. Separate trust scopes are
  separate `ovstorage-broker` deployments, not in-broker tenancy.
- Root [`skills/`](skills/) is the agent skill surface for source, user, and
  operator workflows. Keep release archives focused on user/operator skills
  unless a future publication decision says otherwise.
