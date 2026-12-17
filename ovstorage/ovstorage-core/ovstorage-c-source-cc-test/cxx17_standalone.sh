#!/usr/bin/env bash
# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
#
# Build, and optionally run, the ovstorage_cxx17.hpp contract test outside
# cargo: the shipped C sources as C99 plus tests/cc/cxx17_wrapper.cpp as C++17
# under -Wall -Wextra -Werror -pedantic-errors. It serves GCC- and
# Clang-compatible Unix toolchains the cargo harness does not drive, such as a
# C++17-only GCC 11 host; MSVC is covered by `cargo test` (the c-source-windows
# CI job), not by this script. `make c-source-cxx17`
# runs it twice, with and without exceptions; a container works the same way:
#
#   podman run --rm -v "$REPO:/src:ro" -v "$PLUGINS:/plugins:ro" <image> \
#     bash /src/ovstorage-core/ovstorage-c-source-cc-test/cxx17_standalone.sh \
#       --out /tmp/cxx17 --plugins /plugins --cross-copy --run -- --isolated-env
#
# Options:
#   --out DIR         build directory (default: $TMPDIR/ovstorage-cxx17-standalone);
#                     objects and binaries land in it; a --run keeps its
#                     scratch in a fresh .ovstorage-cxx17-run.XXXXXX
#                     subdirectory it alone owns and removes on exit
#   --sanitize LIST   e.g. address,undefined: every compile and link carries
#                     -fsanitize=LIST -fno-omit-frame-pointer
#   --no-exceptions   compile the wrapper TU with -fno-exceptions -fno-rtti
#   --c-werror        -Werror on the shipped C sources too; the wrapper TU and
#                     the two-copy C++ TU always carry it
#   --cross-copy      also build the two-copy check (ELF only): two shared
#                     libraries, each with its own runtime copy (hidden) and the
#                     wrapper included at DEFAULT visibility, plus a driver that
#                     hands a Stack between them
#   --plugins DIR     plugin directory for the contract's plugin leg, handed to
#                     the wrapper binary: exactly the core, http and test_abi
#                     plugin libraries (libovstorage_plugin_*.so, or .dylib on
#                     macOS, from target/<profile> after `cargo test`), since
#                     the leg asserts two loaded and one refused by policy
#   --run             run what was built; arguments after `--` go to the wrapper
#                     binary verbatim (for example --isolated-env). With
#                     --cross-copy this also checks with `nm -D` that neither
#                     library exports an ovstorage symbol, then runs the driver.
#                     Both binaries run with OVSTORAGE_AUTH_DIR under --out,
#                     NO_PROXY for the loopback origin, and sanitizer options
#                     that make every report fatal: the build adds no
#                     -fno-sanitize-recover, so the environment is what fails a
#                     UBSan finding.
# Environment: CC (default cc), CXX (default c++), NM (default nm), CXXFLAGS
# (extra flags for every C++ compile).
set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$here/../.." && pwd)
src="$repo/ovstorage-c-source"
out="${TMPDIR:-/tmp}/ovstorage-cxx17-standalone"
sanitize=""
no_exceptions=0
c_werror=0
cross_copy=0
plugins=""
run=0
need_value() {
  if [ $# -lt 2 ]; then
    echo "$1 needs a value" >&2
    exit 2
  fi
}
while [ $# -gt 0 ]; do
  case "$1" in
    --out) need_value "$@"; out=$2; shift 2 ;;
    --sanitize) need_value "$@"; sanitize=$2; shift 2 ;;
    --no-exceptions) no_exceptions=1; shift ;;
    --c-werror) c_werror=1; shift ;;
    --cross-copy) cross_copy=1; shift ;;
    --plugins) need_value "$@"; plugins=$2; shift 2 ;;
    --run) run=1; shift ;;
    --) shift; break ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
if [ -z "$out" ]; then
  echo "--out needs a non-empty directory" >&2
  exit 2
fi

CC=${CC:-cc}
CXX=${CXX:-c++}
NM=${NM:-nm}
read -r -a cxxflags <<<"${CXXFLAGS:-}"
defs=(-D_POSIX_C_SOURCE=200809L -D_XOPEN_SOURCE=700 -D_FILE_OFFSET_BITS=64)
common=(-O1 -g -I"$src/include")
san=()
link_check=(-Wl,--no-undefined)
if [ -n "$sanitize" ]; then
  san=(-fsanitize="$sanitize" -fno-omit-frame-pointer)
  # A sanitizer runtime's references stay unresolved in a shared object until
  # the executable loads it.
  link_check=()
fi
c_warnings=(-Wall -Wextra)
if [ "$c_werror" = 1 ]; then
  c_warnings+=(-Werror)
fi
cxx_warnings=(-Wall -Wextra -Werror -pedantic-errors)
# Only the wrapper TU takes -fno-exceptions -fno-rtti; the two-copy C++ TU
# keeps the defaults, so one invocation covers the header both ways.
wrapper_flags=()
if [ "$no_exceptions" = 1 ]; then
  wrapper_flags=(-fno-exceptions -fno-rtti)
  # The vptr check needs RTTI.
  case ",$sanitize," in
    *,undefined,*) wrapper_flags+=(-fno-sanitize=vptr) ;;
  esac
fi

mkdir -p "$out/obj"
"$CC" --version | sed -n '1p'
"$CXX" --version | sed -n '1p'
objs=()
for c in "$src"/src/*.c "$here/tests/cc/streams_c.c"; do
  o="$out/obj/$(basename "${c%.c}").o"
  "$CC" -std=c99 "${c_warnings[@]}" "${defs[@]}" "${common[@]}" ${san[@]+"${san[@]}"} \
    -c "$c" -o "$o"
  objs+=("$o")
done
"$CXX" -std=c++17 "${cxx_warnings[@]}" ${wrapper_flags[@]+"${wrapper_flags[@]}"} \
  ${cxxflags[@]+"${cxxflags[@]}"} -DOVSTORAGE_CXX17_STANDALONE \
  "${defs[@]}" "${common[@]}" ${san[@]+"${san[@]}"} \
  -c "$here/tests/cc/cxx17_wrapper.cpp" -o "$out/obj/cxx17_wrapper.o"
"$CXX" ${cxxflags[@]+"${cxxflags[@]}"} ${san[@]+"${san[@]}"} "$out/obj/cxx17_wrapper.o" \
  "${objs[@]}" -lpthread -ldl -o "$out/cxx17_wrapper"
echo "built $out/cxx17_wrapper"

xc="$out/two_copy"
if [ "$cross_copy" = 1 ]; then
  # The runtime once, hidden, as the README's embedding section requires; each
  # library links its own copy of these objects.
  mkdir -p "$xc/obj"
  rt_objs=()
  for c in "$src"/src/*.c; do
    o="$xc/obj/$(basename "${c%.c}").o"
    "$CC" -std=c99 "${c_warnings[@]}" -fPIC -fvisibility=hidden \
      "${defs[@]}" "${common[@]}" ${san[@]+"${san[@]}"} -c "$c" -o "$o"
    rt_objs+=("$o")
  done
  # The wrapper TU at default visibility: only the header keeps it private.
  for copy in a b; do
    "$CXX" -std=c++17 "${cxx_warnings[@]}" ${cxxflags[@]+"${cxxflags[@]}"} -fPIC -shared \
      "${defs[@]}" "${common[@]}" ${san[@]+"${san[@]}"} -I"$here/tests/cc" \
      -DOVSTORAGE_CXX17_COPY_PREFIX="cxx17_copy_${copy}_" \
      "$here/tests/cc/two_copy_cxx17_lib.cpp" "${rt_objs[@]}" \
      -Wl,-soname,"libovstorage_two_copy_cxx17_${copy}.so" ${link_check[@]+"${link_check[@]}"} \
      -o "$xc/libovstorage_two_copy_cxx17_${copy}.so" -lpthread -ldl
  done
  "$CC" -std=c99 -Wall -Wextra -Werror "${defs[@]}" "${common[@]}" ${san[@]+"${san[@]}"} \
    -I"$here/tests/cc" "$here/tests/cc/two_copy_cxx17_main.c" -L"$xc" \
    -lovstorage_two_copy_cxx17_a -lovstorage_two_copy_cxx17_b -Wl,-rpath,"$xc" \
    -ldl -lpthread -o "$xc/two_copy_cxx17"
  echo "built $xc/two_copy_cxx17"
fi

if [ "$run" = 1 ]; then
  # Pinned for both binaries: the auth substrate must never resolve the
  # developer's real directory, the http leg's loopback origin must bypass any
  # proxy, and a sanitizer report must fail the run rather than print. The
  # run's scratch (credential store, two-copy work directory) is a fresh
  # mktemp directory under --out that only this run owns and that is removed
  # when the run ends, so nothing of the caller's is ever deleted and no
  # credential-store state outlives a run, as under the cargo harness.
  scratch=$(mktemp -d "$out/.ovstorage-cxx17-run.XXXXXX")
  trap 'rm -rf "$scratch"' EXIT
  mkdir -p "$scratch/auth"
  export OVSTORAGE_AUTH_DIR="$scratch/auth"
  export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
  export ASAN_OPTIONS=detect_leaks=1 LSAN_OPTIONS= UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
  plugin_args=()
  if [ -n "$plugins" ]; then
    plugin_args=(--plugins "$plugins")
  fi
  "$out/cxx17_wrapper" ${plugin_args[@]+"${plugin_args[@]}"} "$@"
  if [ "$cross_copy" = 1 ]; then
    for lib in "$xc"/libovstorage_two_copy_cxx17_a.so "$xc"/libovstorage_two_copy_cxx17_b.so; do
      exports=$("$NM" -D --defined-only -C "$lib" | cut -d' ' -f3-)
      if ! grep -q '_adopt$' <<<"$exports"; then
        echo "FAIL: $NM found none of $lib's own exports" >&2
        exit 1
      fi
      leaked=$(grep -E 'ovstorage_cxx17|^ovstorage_|^ovc_' <<<"$exports" || true)
      if [ -n "$leaked" ]; then
        echo "FAIL: $lib exports ovstorage symbols:" >&2
        echo "$leaked" >&2
        exit 1
      fi
      echo "nm -D: no ovstorage symbols exported from $(basename "$lib")"
    done
    mkdir -p "$scratch/two_copy_work"
    "$xc/two_copy_cxx17" "$scratch/two_copy_work"
  fi
fi
