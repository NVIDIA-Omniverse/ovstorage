# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Exercise the installed core with both usd-core and the Kit host's OpenUSD loaded."""
import argparse
import asyncio
import ctypes
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from importlib import metadata
import os
from pathlib import Path
import tempfile
import threading


def check_loaded_libraries(usd_core, host_path):
    # Use the wheel's file inventory so a pxr extension or a Kit SDK dependency
    # cannot stand in for usd-core's actual OpenUSD shared library.
    wheel_paths = {
        file.locate().resolve() for file in usd_core.files
        if file.match("libusd_ms*.so*") or file.match("usd_ms.dll")
    }
    host = Path(host_path.decode("utf-8")).resolve()
    if os.name == "nt":
        # An absolute-path lookup queries the module list without loading a DLL.
        get_module = ctypes.windll.kernel32.GetModuleHandleW
        get_module.argtypes = [ctypes.c_wchar_p]
        get_module.restype = ctypes.c_void_p
        loaded = {path for path in wheel_paths | {host} if get_module(str(path))}
    else:
        loaded = set()
        for line in Path("/proc/self/maps").read_bytes().splitlines():
            fields = line.split(None, 5)
            if len(fields) == 6 and fields[5].startswith(b"/"):
                loaded.add(Path(os.fsdecode(fields[5])))

    assert host in loaded, f"host OpenUSD is missing from the process module list: {host}"
    wheel_modules = loaded & (wheel_paths - {host})
    assert wheel_modules, f"no distinct usd-core OpenUSD library is loaded from {wheel_paths}"
    print(f"Loaded OpenUSD libraries: Kit {host}, usd-core {sorted(wheel_modules)[0]}", flush=True)


async def build_http_stack(provider_dir, port):
    import ovstorage

    config = f"""[ovstorage]
root = "http"
[ovstorage.layers.http]
[[ovstorage.connections]]
backend_kind = "http"
[ovstorage.connections.config]
root_url = "http://127.0.0.1:{port}/"
prefix = "http://wheel.example/"
"""
    registry = ovstorage.PluginRegistry([provider_dir])
    return await ovstorage.Stack.from_config(toml=config).with_registry(registry).build()


def exercise_core(runtime, probe, usd_core, provider_dir, port):
    import ovstorage

    # LOAD_WITH_ALTERED_SEARCH_PATH lets the shim find the SDK on the host's PATH.
    shim = ctypes.CDLL(str(probe.resolve()), winmode=0x8 if os.name == "nt" else None)
    shim.ovs_test_host_openusd_library_path.argtypes = []
    shim.ovs_test_host_openusd_library_path.restype = ctypes.c_char_p
    shim.ovs_test_host_open_layer.argtypes = [ctypes.c_char_p]
    shim.ovs_test_host_open_layer.restype = ctypes.c_int
    host_path = shim.ovs_test_host_openusd_library_path()
    assert host_path, "host shim could not locate its OpenUSD library"

    name = "ovstorage_usd_resolver_core.dll" if os.name == "nt" else "libovstorage_usd_resolver_core.so"
    core = ctypes.CDLL(str(runtime.resolve() / "lib" / name))
    core.ovstorage_usd_resolver_initialize.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    core.ovstorage_usd_resolver_initialize.restype = ctypes.c_int32
    core.ovstorage_usd_resolver_shutdown.argtypes = [ctypes.POINTER(ctypes.c_int32)]
    core.ovstorage_usd_resolver_shutdown.restype = ctypes.c_int32
    core.ovstorage_usd_resolver_last_error.argtypes = []
    core.ovstorage_usd_resolver_last_error.restype = ctypes.c_char_p

    stack = asyncio.run(build_http_stack(provider_dir, port))
    check_loaded_libraries(usd_core, host_path)
    status = None
    address = stack.export_handle()
    try:
        status = core.ovstorage_usd_resolver_initialize(address, host_path)
        assert status == 0, (status, core.ovstorage_usd_resolver_last_error())
    finally:
        try:
            if status != 0:
                ovstorage.LayerBase.import_handle(address)
        except ovstorage.InvalidArgumentError:
            pass  # The core consumed the pair before reporting an error.
        finally:
            ovstorage.free_exported_handle(address)

    try:
        assert shim.ovs_test_host_open_layer(b"http://wheel.example/root.usda") == 1, "remote layer open failed"
    finally:
        leases = ctypes.c_int32(-1)
        status = core.ovstorage_usd_resolver_shutdown(ctypes.byref(leases))
        assert status == 0, (status, core.ovstorage_usd_resolver_last_error())
        assert leases.value == 0, f"shutdown reported {leases.value} live leases"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--probe", type=Path, required=True)
    parser.add_argument("--runtime", type=Path, help="defaults to the installed Kit wheel's package directory")
    parser.add_argument("--provider-dir", type=Path, required=True)
    parser.add_argument("--require-usd-core", action="store_true")
    args = parser.parse_args()
    try:
        usd_core = metadata.distribution("usd-core")
    except metadata.PackageNotFoundError:
        if args.require_usd_core:
            parser.exit(1, "usd-core is required but is not installed\n")
        print("Skipped because usd-core is not installed")
        return

    from pxr import Usd

    stage = Usd.Stage.CreateInMemory()
    assert stage, "usd-core could not open an in-memory stage"
    runtime = args.runtime
    if runtime is None:
        import ovstorage_usd_resolver_kit_25_11 as kit

        runtime = Path(kit.__file__).parent

    with tempfile.TemporaryDirectory() as directory:
        (Path(directory) / "root.usda").write_bytes(b'#usda 1.0\ndef Xform "Root" {}\n')
        handler = partial(SimpleHTTPRequestHandler, directory=directory)
        with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
            thread = threading.Thread(target=server.serve_forever)
            thread.start()
            try:
                exercise_core(runtime, args.probe, usd_core, args.provider_dir, server.server_port)
            finally:
                server.shutdown()
                thread.join()
    print("usd-core coexistence passed: initialize, remote layer open, shutdown with zero live leases")


if __name__ == "__main__":
    main()
