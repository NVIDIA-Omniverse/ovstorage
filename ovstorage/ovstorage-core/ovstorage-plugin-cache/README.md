# ovstorage-plugin-cache

This Rust implementation crate provides the `metadata_cache` and `byte_cache`
wrapper Layers. The sibling `ovstorage-plugin-cache-abi` package exports them
as the shipped `libovstorage_plugin_cache` ABI-v2 cdylib.

`metadata_cache` caches `stat` and `list` results. `byte_cache` stores validated
object content in a local content-addressed cache. Ranged reads can be served
from cached full objects when a successful `stat` confirms a current strong
validator, but never fill the cache; conditional reads with `if_match` bypass
the cache. Streaming ranged hits read bounded chunks, while buffering callers
load the requested window subject to their `max_bytes` limit, when supplied.
Both wrappers preserve the request extension envelope and invalidate entries
when mutations or watch events pass through them.
