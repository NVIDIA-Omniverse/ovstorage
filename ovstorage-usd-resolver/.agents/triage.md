# Triage

Start with:

1. [`docs/cli-reference.md`](../docs/cli-reference.md)
2. [`docs/configuration.md`](../docs/configuration.md)
3. [`docs/test-strategy.md`](../docs/test-strategy.md)

Classify failures by owner:

- CLI exit 4 `scheme_not_owned` (category `configuration`) means the scheme
  is outside the CLI's fixed remote schemes (`s3`, `http`, `https`, `hf`).
  For an additional scheme, check that the host selects
  `OvStorageUsdPrimaryResolver` and its stack routes the identifier. A CLI
  probe of a fixed remote scheme with no matching route reports category `route`;
- OpenUSD: plugin discovery, resolver selection, package resolver behavior,
  composition errors;
- resolver: identifier normalization, relative joins, package identifier
  preservation, bridge-lease materialization, Resolve-existence metadata
  caching, diagnostics;
- ovstorage: backend route selection, read/stat/range behavior, auth,
  provider errors;
- storage backend: object not found, permissions, region, redirects, service
  availability.

Always capture:

- input identifier;
- normalized identifier;
- base asset/context if relevant;
- operation type;
- ovstorage status;
- the CLI's fixed scheme list (`doctor --json` field `supported_remote_schemes`);
- whether the failure occurs for a local file, a fixed remote scheme, a
  provider-specific route, or a package path.
