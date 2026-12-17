Up: [ovstorage-expert](../../SKILL.md)

# Configure the resolver

The resolver has no configuration file of its own. Behavior comes from three places. Contract: [configuration.md](../../../../ovstorage-usd-resolver/docs/configuration.md).

## 1. Select the primary and configure routes

The plugin registers one chained primary resolver. Select `OvStorageUsdPrimaryResolver` before the first resolver use. To serve an additional scheme such as `az`, configure a provider route for the address in the host's ovstorage stack. The same resolver build serves the new route.

## 2. Registration: how OpenUSD finds the plugin

- Source builds: set `PXR_PLUGINPATH_NAME` to the build tree's `resources/` directory (or the installed plugin directory) before OpenUSD starts.
- Optional locally built Python package (no published resolver wheel): call `ovstorage_usd_resolver_kit_25_11.register_plugin(usd_sdk_root=…)`, then select the primary in the nopy host's C++ integration before binding storage or otherwise using the resolver ([embed.md](embed.md)).
- `plugInfo.json` is generated from `resources/plugInfo.json.in`; its library, resource, and root paths come from the `OVS_USD_RESOLVER_*_PATH` and `OVS_USD_RESOLVER_PLUGIN_ROOT` cache variables.

## 3. ResolverStorage: ovstorage and options

- **Storage:** an `ovstorage.toml` Stack ([storage/configure.md](../storage/configure.md)) plus a trusted provider directory (`OVSTORAGE_PLUGIN_DIR`, or the `pluginDirectory` option). Embedding hosts may instead pass a pre-built `LayerHandle`.
- **`ResolverOptions`** (`include/ovstorage_usd_resolver/configuration.hpp`): `remoteUriSchemes` (narrows the fixed remote schemes `s3`, `http`, `https`, and `hf`), `isolationKey`, `storageBridgeFactory`, `traceSink` (identifiers are redacted first), `resolveVerifiesExistence` with its TTL and size settings.

## CLI

`ovstorage-usd-resolver` (built at the build-tree root) has `doctor`, `resolve`, `materialize`, `trace`, `put`, and `benchmark`. Every command takes `--json` (`schema_version` `"1"`) and uses stable error categories and exit codes. Reference: [cli-reference.md](../../../../ovstorage-usd-resolver/docs/cli-reference.md).

```sh
export OVSTORAGE_PLUGIN_DIR="$PWD/../ovstorage/plugins"
./build-openusd-ovstorage/ovstorage-usd-resolver doctor --stack-config ovstorage.toml --json
./build-openusd-ovstorage/ovstorage-usd-resolver materialize <uri> --out /tmp/asset --stack-config ovstorage.toml
```

Read-only Hugging Face and other worked configuration examples are in the configuration contract.
