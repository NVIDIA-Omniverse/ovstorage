# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Run task examples using an installed ovstorage package, without cloud accounts.

Run: python -m unittest discover -s tools/ovtasks/tests -p test_task_examples.py
Optional usd-core enables the interim USD recipe check.
"""

import asyncio
import functools
import http.server
import importlib.util
import json
import os
import re
import subprocess
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
TASKS = ROOT / "docs/public/tasks"
EXAMPLES = TASKS / "examples"
spec = importlib.util.spec_from_file_location("task_cloud", EXAMPLES / "read_cloud_objects.py")
try:
    import ovstorage
except ImportError:
    ovstorage = None


def python_blocks(name):
    return re.findall(r"```python\n(.*?)```", (TASKS / f"{name}.md").read_text(), re.S)


@unittest.skipIf(ovstorage is None, "install the released ovstorage wheel")
class TaskExamples(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cloud = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cls.cloud)

    def test_offline_documented_examples(self):
        for name in ("read-remote-objects", "materialize-large-assets", "load-remote-mdl-assets"):
            with self.subTest(name=name):
                # Run every block in-process so embedding hosts can supply plugin discovery.
                for code in python_blocks(name):
                    exec(compile(code, name, "exec"), {"__name__": "__main__"})

    def test_streaming_recipe(self):
        namespace = {"__name__": "__main__"}
        exec(compile(python_blocks("materialize-large-assets")[1], "stream", "exec"), namespace)
        with tempfile.TemporaryDirectory() as directory:
            body = bytes(range(256)) * 4096
            Path(directory, "large.bin").write_bytes(body)
            handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=directory)
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{server.server_address[1]}/"
            config = Path(directory) / "config.json"
            config.write_text(json.dumps([{"kind": "http", "config": {"root_url": base}}]))

            async def check():
                storage = await self.cloud.build_storage(config)
                if not hasattr(storage, "read_stream"):
                    # The page states the released 0.3.0 package lacks this verb.
                    with self.assertRaises(AttributeError):
                        await namespace["stream_object"](storage, base + "large.bin")
                    return
                self.assertEqual(await namespace["stream_object"](storage, base + "large.bin"),
                                 len(body))

            try:
                asyncio.run(check())
            finally:
                server.shutdown()
                server.server_close()
                thread.join()

    def test_manifest_rejects_unsafe_paths(self):
        with tempfile.TemporaryDirectory() as root:
            for relative in ("", "../outside", "/outside", "https://host/a", "//host/a",
                             "C:/outside", "C:outside", "dir\\outside", "a?query", "a#fragment"):
                with self.subTest(relative=relative), self.assertRaises(ValueError):
                    self.cloud.destination(root, relative)
            self.assertEqual(self.cloud.destination(root, "textures/a.png"),
                             Path(root).resolve() / "textures/a.png")
            (Path(root) / "escape").symlink_to(Path(root).parent, target_is_directory=True)
            with self.assertRaises(ValueError):
                self.cloud.destination(root, "escape/outside")

    def test_revision_and_literal_asset_address(self):
        self.assertEqual(
            self.cloud.asset_address("hf://datasets/org/repo/scene/?revision=commit", "texture #1.png"),
            "hf://datasets/org/repo/scene/texture%20%231.png?revision=commit",
        )

    def test_cloud_helper_against_http_fixture(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            origin = root / "origin"
            origin.mkdir()
            (origin / "textures").mkdir()
            scene = '#usda 1.0\n(defaultPrim = "World")\ndef Xform "World" {}\n'
            (origin / "scene.usda").write_text(scene)
            (origin / "textures/a.png").write_bytes(b"fixture texture bytes")
            handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=origin)
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            base = f"http://127.0.0.1:{server.server_address[1]}/"
            config = root / "config.json"
            config.write_text(json.dumps([{"kind": "http", "config": {"root_url": base}}]))

            async def check():
                storage = await self.cloud.build_storage(config)
                output = root / "output"
                await self.cloud.fetch_tree(storage, base, ["scene.usda", "textures/a.png"], output)
                self.assertEqual((output / "scene.usda").read_text(), scene)
                self.assertEqual((output / "textures/a.png").read_bytes(), b"fixture texture bytes")
                # Verify invalid manifests write nothing, even if a valid entry comes first.
                invalid = root / "invalid"
                with self.assertRaises(ValueError):
                    await self.cloud.fetch_tree(storage, base, ["scene.usda", "../escape"], invalid)
                self.assertFalse(invalid.exists())
                try:
                    from pxr import Usd
                except ImportError:
                    return
                stage = Usd.Stage.Open(str(output / "scene.usda"))
                self.assertEqual(str(stage.GetDefaultPrim().GetPath()), "/World")

            try:
                asyncio.run(check())
            finally:
                server.shutdown()
                server.server_close()
                thread.join()

    def test_nucleus_example_config_is_accepted(self):
        # No server: a config the released plugin accepts fails at sign-in,
        # whereas an unknown credential field fails with InvalidArgument.
        code = python_blocks("access-nucleus")[0]
        saved = {key: os.environ.get(key) for key in ("NUCLEUS_SERVER", "NUCLEUS_TOKEN")}
        os.environ.update(NUCLEUS_SERVER="127.0.0.1:1", NUCLEUS_TOKEN="offline-check")
        try:
            with self.assertRaises(ovstorage.AuthRequiredError):
                exec(compile(code, "access-nucleus", "exec"), {"__name__": "__main__"})
        finally:
            for key, value in saved.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value

    @unittest.skipUnless(importlib.util.find_spec("pxr"), "install usd-core for stage opening")
    def test_offline_usd_example(self):
        for code in python_blocks("open-usd-stage-remote"):
            exec(compile(code, "open-usd-stage-remote", "exec"), {"__name__": "__main__"})


def _sibling_plugins():
    """The `plugins` directory beside TASK_MCP_EXE, as a release archive lays it out."""
    exe = os.environ.get("TASK_MCP_EXE")
    return exe is not None and (Path(exe).parent / "plugins").is_dir()


class McpPackaging(unittest.TestCase):
    @unittest.skipUnless(os.environ.get("TASK_MCP_EXE") and os.environ.get("OVSTORAGE_PLUGIN_DIR"),
                         "set TASK_MCP_EXE and OVSTORAGE_PLUGIN_DIR for MCP smoke")
    def test_documented_mcp_config(self):
        self._run_documented_config(plugin_dir_override=True)

    @unittest.skipUnless(_sibling_plugins(),
                         "set TASK_MCP_EXE to an executable with a plugins directory beside it")
    def test_documented_mcp_config_finds_the_plugins_beside_the_executable(self):
        self._run_documented_config(plugin_dir_override=False)

    def _run_documented_config(self, plugin_dir_override):
        text = (TASKS / "use-mcp-server.md").read_text()
        template = re.search(r"<<TOML\n(.*?)\nTOML", text, re.S)[1]
        with tempfile.TemporaryDirectory() as directory:
            config = Path(directory) / "ovstorage.toml"
            data = Path(directory) / "data"
            data.mkdir()
            config.write_text(template.replace("$work", directory))
            environment = dict(os.environ, OVSTORAGE_CONFIG=str(config),
                               OVSTORAGE_AUTH_DIR=str(Path(directory) / "auth"))
            environment.pop("OVSTORAGE_MCP_NO_CONFIG", None)
            if not plugin_dir_override:
                environment.pop("OVSTORAGE_PLUGIN_DIR", None)
            process = subprocess.Popen(
                [os.environ["TASK_MCP_EXE"]], cwd=data, env=environment,
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True,
            )
            def rpc(message):
                process.stdin.write(json.dumps(message) + "\n")
                process.stdin.flush()
                response = json.loads(process.stdout.readline())
                self.assertNotIn("error", response)
                return response["result"]
            try:
                rpc({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                    "protocolVersion": "2024-11-05", "capabilities": {},
                    "clientInfo": {"name": "task-smoke", "version": "1"}}})
                process.stdin.write(json.dumps({"jsonrpc": "2.0", "method":
                                                "notifications/initialized"}) + "\n")
                process.stdin.flush()
                result = rpc({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
                    "name": "ovstorage_doctor", "arguments": {}}})
                self.assertFalse(result["isError"])
                envelope = json.loads(result["content"][0]["text"])
                self.assertTrue(envelope["ok"])
                self.assertEqual(envelope["result"]["address_roots"][0]["address"],
                                 data.as_uri() + "/")
            finally:
                process.stdin.close()
                try:
                    process.wait(timeout=10)
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait()
                    process.stdout.close()
                    process.stderr.close()


if __name__ == "__main__":
    unittest.main()
