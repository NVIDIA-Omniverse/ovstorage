# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""An application on the installed wheels attaches the resolver and ovstage opens stages through it.

Run it with ``python -I`` from outside the source tree, in a fresh environment
with ``ovstorage-usd-resolver``, ``ovstorage`` (with its bundled providers),
``ovstage`` and ``ovstage-usd`` installed from wheels. A pinned ``ovstage-usd``
supplies the ovstage flavour. With the test-only stand-in,
``ovstorage-usd-resolver-ovstage`` supplies it. The test needs no GPU and no
network beyond loopback.

The application does what the documented order says: it builds one
ovstorage stack, calls ``ovstorage_usd_resolver.initialize(stack)`` before
its first stage, and opens stages with ovstage-usd's population. A purely
local stage opens; a local root layer whose reference names
``http://ovstage-host.example/``, a host name nothing resolves, composes
because the stack routes that prefix to a loopback HTTP origin, so only the
resolver attached over that stack can have served it. Population uses strict
resolution, so an unresolved reference fails the open. Fresh interpreters
check the refusals: a stage opened before ``initialize`` makes the call fail
with ``[late]``, and a build whose recorded OpenUSD identity differs from the
host's library is never selected.

With ``OVS_ACCEPTANCE_OVSTAGE_USD_POPULATION=required``, ovstage-usd must serve
population; otherwise an ovstage built before the ovstage-usd split may serve
it, as with the test-only stand-in (``standin/``).
"""
import argparse
import asyncio
import functools
import http.server
from importlib import metadata
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import threading

REMOTE_HOST = "http://ovstage-host.example/"
UNROUTED_HOST = "http://unrouted.example/"
LOCAL_LAYER = """#usda 1.0
(
    defaultPrim = "World"
)

def Xform "World"
{
    def Cube "Local"
    {
        double size = 1.5
    }
}
"""
REMOTE_LAYER = """#usda 1.0
(
    defaultPrim = "Box"
)

def Xform "Box"
{
    def Cube "Geom"
    {
        double size = 3.25
    }
}
"""


def root_layer(host):
    return f"""#usda 1.0
(
    defaultPrim = "World"
)

def Xform "World"
{{
    def "Remote" (
        references = @{host}remote.usda@
    )
    {{
    }}
}}
"""


class Origin:
    """A loopback HTTP origin that records the paths ovstorage asked for."""

    def __init__(self, directory):
        self.requests = []
        recorded = self.requests

        class Handler(http.server.SimpleHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_HEAD(self):
                recorded.append(("HEAD", self.path))
                super().do_HEAD()

            def do_GET(self):
                recorded.append(("GET", self.path))
                super().do_GET()

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0),
                                                      functools.partial(Handler, directory=str(directory)))
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}/"

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()


def open_stage(stage, path):
    """Populate ``stage`` from ``path`` at ordinal 1 with ovstage-usd's population."""
    import ovstage_usd

    population = getattr(ovstage_usd, "population", None)
    if population is not None:
        population.open_from_file(stage, str(path), ordinal=1)
    elif os.environ.get("OVS_ACCEPTANCE_OVSTAGE_USD_POPULATION") == "required":
        raise AssertionError("the installed ovstage-usd serves no population")
    else:
        # ovstage before the ovstage-usd split serves population itself.
        import ovstage

        ovstage.population.open_usd(stage, str(path), ordinal=1)


def read_size(stage, paths, prim):
    from ovstage import OrdinalRange

    values = []
    with paths.create_path_list_from_strings([prim]) as selected:
        with stage.query_from_path_list(selected) as query:
            with stage.read_attributes(query, [paths.intern_token("size")], OrdinalRange.latest(1)) as read:
                read.wait()
                for group in read.groups():
                    with group:
                        for column in group.columns:
                            if not column.is_delete:
                                values.extend(float(value) for value in column.array(0))
    return values


def populate_and_read(path, prim, name):
    import ovstage

    config = ovstage.StageConfig(population_strict_resolution=True)
    with ovstage.Stage(name, config=config) as stage, ovstage.PathDictionary(stage) as paths:
        open_stage(stage, path)
        stage.advance_write_floor(ordinal=1).wait()
        return read_size(stage, paths, prim)


def build_stack(config, auth_dir):
    import ovstorage

    ovstorage.init_auth_substrate(auth_dir=str(auth_dir))
    registry = ovstorage.PluginRegistry([ovstorage.bundled_plugins_dir()])
    return asyncio.run(ovstorage.Stack.from_config(str(config)).with_registry(registry).build())


def run_child(code, *arguments):
    """A fresh interpreter: OpenUSD fixes its primary resolver once per process."""
    return subprocess.run([sys.executable, "-I", "-c", code, *map(str, arguments)], text=True,
                          capture_output=True, timeout=600)


CHILD_PRELUDE = f"""
import sys
sys.path.insert(0, {str(Path(__file__).resolve().parent)!r})
import acceptance
"""


def check_late_initialize_is_refused(root, config):
    completed = run_child(CHILD_PRELUDE + """
import ovstorage_usd_resolver
from pathlib import Path
root = Path(sys.argv[1])
assert acceptance.populate_and_read(root / "local.usda", "/World/Local", "resolver-late") == [1.5]
stack = acceptance.build_stack(sys.argv[2], root / "auth-late")
try:
    ovstorage_usd_resolver.initialize(stack)
except RuntimeError as error:
    print("refused:", error)
    raise SystemExit(3)
""", root, config)
    assert completed.returncode == 3, completed.stdout + completed.stderr
    assert "[late]" in completed.stdout, completed.stdout
    return completed.stdout.strip()


def installed_ovstage_flavour():
    import ovstorage_usd_resolver

    entries = metadata.entry_points(group=ovstorage_usd_resolver.FLAVOUR_GROUP)
    assert len(entries) == 1, f"expected exactly one resolver flavour, found {entries!r}"
    entry, = entries
    assert entry.name == "ovstage", f"expected the ovstage flavour, found {entry.name!r}"
    return entry, entry.load()


def check_other_build_is_not_selected(root):
    import ovstorage_usd_resolver

    _, flavour = installed_ovstage_flavour()
    builds = list(flavour.build_directories())
    assert builds, "the ovstage flavour lists no build directory"
    other = root / "other-build"
    shutil.copytree(builds[0], other)
    receipt = other / "build-info.json"
    info = json.loads(receipt.read_text(encoding="utf-8"))
    kind = info["openusd"]["build_id"].split(":", 1)[0]
    info["openusd"]["build_id"] = f"{kind}:{'0' * 40}"
    receipt.write_text(json.dumps(info), encoding="utf-8")
    try:
        ovstorage_usd_resolver.select_build([other], flavour.host_openusd_library())
    except RuntimeError as error:
        assert "No resolver build matches" in str(error), str(error)
        return
    raise AssertionError("a build recording another OpenUSD identity was selected")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--keep", action="store_true", help="keep the temporary directory")
    args = parser.parse_args()
    root = Path(tempfile.mkdtemp(prefix="resolver-ovstage-acceptance-"))
    origin = None
    try:
        remote = root / "remote"
        remote.mkdir()
        (remote / "remote.usda").write_text(REMOTE_LAYER, encoding="utf-8")
        (root / "local.usda").write_text(LOCAL_LAYER, encoding="utf-8")
        (root / "root.usda").write_text(root_layer(REMOTE_HOST), encoding="utf-8")
        (root / "unrouted.usda").write_text(root_layer(UNROUTED_HOST), encoding="utf-8")
        origin = Origin(remote)
        config = root / "stack.toml"
        config.write_text(
            '[ovstorage]\nroot = "http"\n[ovstorage.layers.http]\n[[ovstorage.connections]]\n'
            'backend_kind = "http"\nconfig = { root_url = ' + json.dumps(origin.url)
            + ", prefix = " + json.dumps(REMOTE_HOST) + " }\n", encoding="utf-8")

        late = check_late_initialize_is_refused(root, config)
        check_other_build_is_not_selected(root)

        # The documented order: one stack, initialize before the first stage.
        import ovstorage_usd_resolver

        entry, flavour = installed_ovstage_flavour()
        stack = build_stack(config, root / "auth")
        ovstorage_usd_resolver.initialize(stack)
        library = flavour.host_openusd_library()

        assert populate_and_read(root / "local.usda", "/World/Local", "resolver-local") == [1.5], \
            "the local stage did not open"
        assert populate_and_read(root / "root.usda", "/World/Remote/Geom", "resolver-remote") == [3.25], \
            "the remote layer did not compose"
        assert ("GET", "/remote.usda") in origin.requests, origin.requests
        served = len(origin.requests)
        try:
            populate_and_read(root / "unrouted.usda", "/World/Remote/Geom", "resolver-unrouted")
            raise AssertionError("a reference no route serves was opened")
        except Exception as error:  # noqa: BLE001 -- ovstage reports the failed open
            if isinstance(error, AssertionError):
                raise
            assert UNROUTED_HOST + "remote.usda" in str(error), str(error)
        assert len(origin.requests) == served, "the unrouted host reached the origin"

        live = ovstorage_usd_resolver.shutdown()
        assert live == 0, f"{live} materialization leases are still live after the last stage"
        packages = ("ovstorage-usd-resolver", entry.dist.name, "ovstorage", "ovstage", "ovstage-usd")
        versions = ", ".join(f"{name} {metadata.version(name)}" for name in dict.fromkeys(packages))
        print(f"ovstage acceptance: {versions}; OpenUSD {library}; local stage opened; remote reference "
              f"composed through the application's stack ({served} origin requests); unrouted reference "
              f"refused; other OpenUSD build not selected; {late}")
    finally:
        if origin is not None:
            origin.close()
        if args.keep:
            print(f"kept {root}")
        else:
            shutil.rmtree(root, ignore_errors=True)


if __name__ == "__main__":
    main()
