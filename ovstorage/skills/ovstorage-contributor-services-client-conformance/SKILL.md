---
name: ovstorage-contributor-services-client-conformance
description: Use when checking the Storage API wire contract that ovstorage-plugin-services-client depends on.
license: CC-BY-4.0
version: "0.1.0"
author: NVIDIA Omniverse
tags: [ovstorage, services, conformance]
tools: [Read, Bash]
compatibility: Requires the Storage API release bundle's conformance suite, Python and Poetry, and a local or deployed Storage API service. Deployment credentials are user-supplied.
---

# Services-client conformance check

The Omniverse Storage API ships its own pytest-bdd conformance
suite (Gherkin features, executed via the `run-conformance-tests` Poetry
script). In the root ovstorage repo, use it to check the wire contract that
`ovstorage-plugin-services-client/` depends on: after refreshing the vendored
contracts, before relying on a deployed Omniverse Storage Service endpoint, or
when investigating whether a services-client failure is caused by server/API
drift.

Keep three things apart:

- The Storage API release bundle holds the API contracts, this conformance
  suite, and the reference filesystem example it runs against. It is published
  outside this repository, as the NGC resource
  [`omniverse/storage-api`](https://catalog.ngc.nvidia.com/orgs/nvidia/teams/omniverse/resources/storage-api); the
  [Omniverse Storage Developer Guide](https://docs.omniverse.nvidia.com/ovstorage/ovstorage-guide/latest/index.html)
  documents it. Download and unpack the release recorded in
  [`ovstorage-services-client/ovstorage-services-protos/proto/README.md`](../../ovstorage-services-client/ovstorage-services-protos/proto/README.md),
  the one whose contracts the plugin compiles.
- `ovstorage-services-client/` holds the client plugin that talks to a
  deployed Storage API service. Its behavior is what this check protects.
- `ovstorage-remote/` holds the broker, its broker-client plugin, and the REST
  gateway. They are separate from the services-client plugin and play no
  part in this check.

This skill is not a service deployment runbook. Deploying the external
services happens outside this repository.

## When to run

- After refreshing the vendored contracts to a newer Storage API release (the
  contracts or the suite itself may have moved).
- Against a deployed Omniverse Storage Service server before depending on it from the
  services-client plugin.
- Periodically against the reference filesystem implementation to
  smoke-test the suite itself.

## How to run

The suite is a black-box pytest run against a separately-running
Storage API service. It does NOT boot an in-process server — you
start one first, then point the suite at it.

Open both terminals at the root of the unpacked Storage API release bundle, the
directory that contains its `conformance_tests/` and `filesystem_example/`
directories. The reference service and the suite are separate Poetry
projects. Poetry is installed at a pinned version into `ovstorage-poetry` under
your user cache directory. With
`POETRY_VIRTUALENVS_IN_PROJECT=false`, each project's environment goes to
Poetry's own virtualenv cache (`poetry env info --path` prints it). Neither
lands inside the unpacked bundle.

```bash
# Second terminal: install and start the reference Storage API service
POETRY_VENV="${XDG_CACHE_HOME:-$HOME/.cache}/ovstorage-poetry"
export POETRY_VIRTUALENVS_IN_PROJECT=false
[ -x "$POETRY_VENV/bin/pip" ] || python -m venv "$POETRY_VENV"
"$POETRY_VENV/bin/pip" install "poetry==2.3.4"
cd filesystem_example
"$POETRY_VENV/bin/poetry" install
# A fresh per-user directory (mode 0700) rather than a fixed path under /tmp
STORAGE_DIR="$(mktemp -d)"
"$POETRY_VENV/bin/poetry" run local-filesystem-service filesystem --static-dir "$STORAGE_DIR"
# Default endpoints: REST http://localhost:8011, gRPC localhost:50051
```

```bash
# First terminal: install and run the suite
POETRY_VENV="${XDG_CACHE_HOME:-$HOME/.cache}/ovstorage-poetry"
export POETRY_VIRTUALENVS_IN_PROJECT=false
[ -x "$POETRY_VENV/bin/pip" ] || python -m venv "$POETRY_VENV"
"$POETRY_VENV/bin/pip" install "poetry==2.3.4"
cd conformance_tests
"$POETRY_VENV/bin/poetry" install
"$POETRY_VENV/bin/poetry" run run-conformance-tests
```

Each block bootstraps Poetry on its own: it creates the Poetry environment if
it is missing and installs the pinned Poetry, which is a no-op once that
version is present. Both blocks share that environment: on a first run, let
one block finish its Poetry setup before starting the other. The suite also
needs a running server: the reference service from the other block, or a
deployed one with the `TEST_STORAGE_API_*` endpoint variables below exported.
Each `poetry install` is one-time setup per project.

`run-conformance-tests` is a Poetry-script entrypoint installed by
`poetry install`. It wraps `pytest` and pre-loads the default
`storageapi_testdata_generator` plugin; any extra args pass through to
pytest, e.g. `"$POETRY_VENV/bin/poetry" run run-conformance-tests -k stat -vv`.

To target a deployed server instead of the reference filesystem,
override the endpoints via environment variables before running:

- `TEST_STORAGE_API_REST_ENDPOINT` (default `http://localhost:8011`)
- `TEST_STORAGE_API_GRPC_ENDPOINT` (default `localhost:50051`)
- `TEST_STORAGE_API_RESOURCE_BASE` (default `file-storage://fileservice`)

The suite's own `conformance_tests/README.md` in the bundle covers the
alternative `boto3` test-data generator and the OpenAPI schema-diff hooks.

## What it covers

The suite's Gherkin features live under
`conformance_tests/src/conformance_tests/features/`. The current
coverage areas are:

- `capabilities/` — `ListTopLevelAddresses` responses and capability
  discovery.
- `filefolder/` (v1alpha + v1beta) — folder creation, `ListStat`,
  delete-folder semantics.
- `fileobject/` (v1alpha + v1beta) — `Stat`, `ReadFromAddress`,
  `Write`, `Copy`, `Delete`, `FetchWriteTypeInfo`.
- `metadata/v1alpha` — `GetMetadata` / `UpdateMetadata`.
- `versioning/v1beta` — `EnumerateVersions`.

Watches (`EventConsumerService`) and ACL-specific behavior are NOT
covered by this suite today.

## Interpreting failures

A test failure either (a) flags a real plugin/server bug, or (b)
indicates the conformance suite has been updated and the
implementation under test hasn't caught up. The pytest output names
the scenario; read the matching `.feature` and step-definitions under
`conformance_tests/src/conformance_tests/features/` for the expected
behavior.

## Related reading

- Plugin user reference:
  [`docs/public/plugin-storage/plugin-services-client.md`](../../docs/public/plugin-storage/plugin-services-client.md)
- Plugin internals:
  [`ovstorage-services-client/ovstorage-plugin-services-client/README.md`](../../ovstorage-services-client/ovstorage-plugin-services-client/README.md)
- Storage API contracts, conformance material, and deployment guidance:
  the [Omniverse Storage Developer Guide](https://docs.omniverse.nvidia.com/ovstorage/ovstorage-guide/latest/index.html)
