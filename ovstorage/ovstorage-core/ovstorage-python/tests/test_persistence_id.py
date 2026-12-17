# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Stack persistence identity reaches eligible native connections."""

import inspect
import json
from pathlib import Path

import pytest

import conftest
import ovstorage

pytestmark = pytest.mark.asyncio


@pytest.fixture
def test_registry():
    # conftest fails collection for missing required plugins under CI.
    path = conftest._TEST_PLUGIN
    if path is None or not path.is_file():
        pytest.skip("test plugin not built; run make build-test-plugins")
    return conftest.standard_registry(conftest._TEST_PLUGIN)


async def test_constructor_signature() -> None:
    parameters = inspect.signature(ovstorage.Stack).parameters
    assert parameters["persistence_id"].default is None
    names = list(parameters)
    assert names.index("persistence_id") == names.index("product_version") + 1


@pytest.mark.parametrize(
    ("root", "stack_id", "connection_id", "expected"),
    [
        ("test://demo-1/", "app-a", None, "app-a"),
        ("test://demo-2/", "app-a", "mine", "mine"),
        ("test://demo-3/", "", None, None),
        ("test://demo-4/", "app-a", "", ""),
        ("test://demo-5/", None, None, None),
    ],
)
async def test_connection_inherits_persistence_id(
    test_registry, root, stack_id, connection_id, expected
) -> None:
    request = ovstorage.ConnectionRequest("test")
    request.add_config("test_root", ovstorage.ConfigValue.string(root))
    if connection_id is not None:
        request.add_config("persistence_id", ovstorage.ConfigValue.string(connection_id))
    stack = await (
        ovstorage.Stack(root="test", persistence_id=stack_id, allow_test_plugins=True)
        .with_registry(test_registry)
        .backend(ovstorage.plugin.PluginBackend("test", "test"))
        .connection("test", request)
        .build()
    )
    data, _ = await stack.read_bytes(root + "__test_meta/connection_config.json", max_bytes=4096)
    config = json.loads(data)
    if expected is None:
        assert "persistence_id" not in config
    else:
        assert config["persistence_id"] == expected


@pytest.mark.parametrize("value", [" padded ", " padded", "padded ", "tab\t", "line\n"])
async def test_invalid_persistence_id_rejected_by_build(value) -> None:
    composer = ovstorage.Stack(persistence_id=value).backend(ovstorage.file.FileBackend("file"))
    with pytest.raises(ovstorage.InvalidArgumentError):
        await composer.build()


async def test_from_config_leaves_persistence_id_unset(test_registry) -> None:
    stack = await (
        ovstorage.Stack.from_config(
            toml='''
[ovstorage]
root = "test"
[ovstorage.layers.test]
[[ovstorage.connections]]
backend_kind = "test"
[ovstorage.connections.config]
test_root = "test://demo-6/"
''',
            allow_test_plugins=True,
        )
        .with_registry(test_registry)
        .build()
    )
    data, _ = await stack.read_bytes(
        "test://demo-6/__test_meta/connection_config.json", max_bytes=4096
    )
    assert "persistence_id" not in json.loads(data)


async def test_persistence_id_does_not_affect_file_backend(tmp_path: Path) -> None:
    request = ovstorage.ConnectionRequest("file")
    request.add_config("root", ovstorage.ConfigValue.string(str(tmp_path)))
    stack = await (
        ovstorage.Stack(root="file", persistence_id="app-a")
        .backend(ovstorage.file.FileBackend("file"))
        .connection("file", request)
        .build()
    )
    address = (tmp_path / "example.txt").as_uri()
    payload = b"file backend accepts the stack persistence identity"
    await stack.write(address, payload)
    assert (await stack.stat(address)).size == len(payload)
