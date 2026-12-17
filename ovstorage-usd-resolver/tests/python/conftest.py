# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""Inputs for installed-wheel tests driven by the independent USD host."""

from pathlib import Path

import pytest


def pytest_addoption(parser):
    parser.addoption("--probe", type=Path, default=None,
                     help="Path to the USD-only test host shared library")
    parser.addoption("--usd-sdk", type=Path, default=None,
                     help="Path to the wheel's matching Kit OpenUSD SDK")


@pytest.fixture(scope="session")
def probe_path(pytestconfig) -> Path:
    value = pytestconfig.getoption("--probe")
    if value is None:
        pytest.skip("--probe is required for installed-wheel tests")
    return value.resolve()


@pytest.fixture(scope="session")
def usd_sdk_root(pytestconfig) -> Path:
    value = pytestconfig.getoption("--usd-sdk")
    if value is None:
        pytest.skip("--usd-sdk is required for installed-wheel tests")
    return value.resolve()
