# Agent routing — library-cpp persona

You're working on behalf of a C++20 application using `ovstorage.hpp`, or a
C++17 one using `ovstorage_cxx17.hpp`, over the C sources it ships beside.
Use this file to route quickly; the [README](README.md) carries the
user-facing narrative.

## What's where

Everything is in one tree, `ovstorage-c-source/`. There is no
`ovstorage-capi` crate and no precompiled cdylib; the C/C++ surface ships as
source.

- **C++20 wrapper:** `include/ovstorage.hpp` — header-only, hand-written,
  async-only. `StackConfig` is the declarative TOML-to-Stack path; `Stack` is
  the imperative builder.
- **C++17 wrapper:** `include/ovstorage_cxx17.hpp` — header-only,
  hand-written, a documented subset of the C API in blocking and callback
  forms. `StackConfig` is the TOML path, `StackBuilder` the imperative
  builder, and `Stack` the built root.
- **C API it sits on:** `include/ovstorage.h`, implemented by `src/*.c`.
  The wrapper surface mirrors the C API, so any new C++ method needs a
  corresponding C entry point. Both are hand-maintained and edited
  together.
- **Plugin ABI:** `include/ovstorage_plugin.h` — this one IS generated,
  from the `ovstorage-plugin` crate, and byte-copied here. Do not edit it.
- **Working example:** `examples/cpp20_roundtrip.cpp`, plus
  `Makefile.example` and `CMakeLists.txt.example`.
- **Authoritative surface doc:** [README.md](README.md) — § *Surface
  inventory*, § *Coroutine internals*, and § *STL mismatch posture*
  are the canonical references.

## Build / link recipe

There is nothing to link. Compile the C sources into your own build and
include the header:

```sh
cd ovstorage-c-source
make -f Makefile.example check    # builds and runs both examples
```

For ad-hoc projects: add `ovstorage-c-source/src/*.c` to the build as
C99, put `ovstorage-c-source/include` on the include path, and
`#include "ovstorage.hpp"`. On POSIX the sources need
`_POSIX_C_SOURCE=200809L`, `_XOPEN_SOURCE=700`, `_FILE_OFFSET_BITS=64`,
and `-lpthread -ldl`; both example build files show the full set.

There is no cdylib, no separate Cargo crate for the C++ wrapper, no `.cpp`
translation unit, and no pkg-config / CMake package files.

## Compiler floor

`ovstorage.hpp`: C++20 with `<coroutine>`, `<span>`, `<concepts>`. Targets:

- GCC 13+
- Clang 17+
- MSVC 19.40+ (Visual Studio 2022 17.10+)

`ovstorage_cxx17.hpp`: C++17 and its standard library; it builds under
`-fno-exceptions -fno-rtti`. CI compiles it and runs its contract test on
GCC 11 and GCC 13 at `-std=c++17 -Wall -Wextra -Werror -pedantic-errors` and
on MSVC at `/std:c++17 /W4 /WX`; on both GCC versions the `-fno-exceptions
-fno-rtti` build runs under ASan, UBSan and LSan.

GCC 15.2 and later, including GCC 16, are *within* the floor version range but
have a known compiler defect that causes a ThreadSanitizer data race on
coroutine frames resumed on another thread before the ramp returns
(callback-driven awaiters); see
[Known toolchain defects](README.md#known-toolchain-defects) in the README.
Affected local hosts can set `OVSTORAGE_ACKNOWLEDGE_UNSUPPORTED_TOOLCHAIN=1`
for that diagnosed race, while the relevant Linux CI jobs pin `g++-13`.

Both example build files probe the floor by compiling `ovstorage.hpp`
itself and report it if the compiler cannot — a narrower coroutine probe
is not equivalent, since it passes on compilers that then reject the
header. Below the floor the CMake example omits the C++ target and still
generates the C99 ones.

CI compiles the C++17 header and runs its contract test on GCC 11, GCC 13
and MSVC, and builds and runs `ovstorage.hpp`'s coverage on the pinned
`g++-13` and on MSVC; there is no libc++ or Clang matrix, so the shipped
examples are the smoke target for other toolchains. C++ application authors
should test on at least their
target compiler before shipping; building `examples/cpp20_roundtrip.cpp`, or
a translation unit that includes `ovstorage_cxx17.hpp`, against your
toolchain confirms the wrapper compiles cleanly on that compiler / STL
combination.

## Common routing decisions

| Question | Route to |
|---|---|
| Is method X exposed in C++? | Search `ovstorage.hpp` for `task<...> X(`; if absent, check `ovstorage.h` first (C API gap, not just C++ gap). |
| Host is C++17 (GCC 11, say)? | `ovstorage_cxx17.hpp`: blocking and callback forms of a documented subset; see the `ovstorage-c-source/README.md` section "C++17 wrapper". |
| Is method X exposed in C++17? | Search `ovstorage_cxx17.hpp` for `X(`; it is a subset, so anything absent there stays reachable through `ovstorage.h` in the same translation unit. |
| Does this need a new C API entry point? | Yes if the method isn't in `ovstorage.h`. Adding one means declaring it there AND implementing it in `src/`; the link-completeness gate fails otherwise. |
| Should an app translate `[ovstorage]` TOML itself? | No. Use `StackConfig::from_toml_path` and build through the app-owned `Registry`; use imperative `Stack` only for programmatically generated topology. |
| Does a string argument need a NUL check? | No — each header defines its own `detail::invalid_c_input` (`ovstorage.hpp` and `ovstorage_cxx17.hpp` are independent; neither includes the other), and it is the single chokepoint every entry point in that header routes through, rejecting an embedded NUL and invalid UTF-8. Add the guard line in the header you are editing, don't write a new check. |
| Streaming reads — per-chunk? | Not provided; aggregates to `std::vector<std::byte>`. Punt to C ABI multi-fire callback. |
| Cancellation across multiple ops? | One `CancelToken` shared by reference; see README § *Cancellation*. |
| Which route owns one address? | `LayerHandle::root_info_for()`; do not raw-prefix-match a `list_address_roots()` snapshot. |
| STL mismatch concern? | Route to [README.md § STL mismatch posture](README.md#stl-mismatch-posture) — already-decided posture. |
| Plugin author wants to use C++ internally? | `-static-libstdc++` (GCC) or `-stdlib=libc++ -lc++abi --whole-archive` (Clang); manifest types stay POD C. |

## Hard rules

- **No exceptions across the C library boundary.** Storage failures come
  back as `ovstorage::Result<T>`; allocating C++ operations, including an owned
  `Error::code_name()` copy, can throw locally. Plugins that
  use C++ internally must catch internally and translate to the C
  error shape before returning.
- **Error names preserve origin data, not guaranteed precision.** Plugin
  errors retain finer names; C-host errors carry coarse names; wrapper
  preflight errors constructed from status/message carry no name. The one
  name a wrapper mints itself is `ovstorage_cxx17.hpp`'s
  `Registry::load_plugin_dir`, which spells its directory failures
  `"NotConfigured"` as the C host does. Use status
  for portable policy, and operation context plus diagnostics where the name
  is ambiguous. A setup `NotFound` is not evidence of a missing asset.
- **Move-only handles.** Every wrapper type is move-only; a moved-from
  handle is null and methods on it return failed `Result` rather than
  hanging.
- **Don't add STL types to plugin manifests.** POD C only.
  `plugin_manifest_pod_check` enforces it.
- **Don't drain `Body::Stream` to `Vec<u8>` at the host or plugin.**
  True-streaming applies to the broker REST gateway too. The C++
  wrapper's vector aggregation for `read_stream` is a known gap, not a
  sanctioned pattern to extend.

## What's not configured

- Compiler-matrix CI across STLs: there is no libc++ (Clang) coverage. CI
  covers libstdc++ on the pinned `g++-13` (both headers) and GCC 11
  (`ovstorage_cxx17.hpp`), and the MSVC STL on MSVC (both headers).
- A dedicated sanitizer job; ASan/LSan run inside `c-source-linux` for the C
  contracts and ASan/UBSan/LSan for the C++17 wrapper's `-fno-exceptions`
  build on both GCC 13 (`cargo test`) and GCC 11 (`make c-source-cxx17
  CXX17_SANITIZE=address,undefined`).
- Symbol versioning, pkg-config, generated CMake package files.
- Per-chunk `AsyncStream<Bytes>` C++ surface.
