# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""The packaging tools' handle on the wheel's build-identity reader.

One implementation serves the wheel runtime check and the release tools: this
loads python/ovstorage_usd_resolver_kit_25_11/_build_identity.py by path, so the tools
never import (or need) the resolver package itself.
"""
from __future__ import annotations

import importlib.util
from pathlib import Path
import sys

_SOURCE = Path(__file__).resolve().parents[2] / "python" / "ovstorage_usd_resolver_kit_25_11" / "_build_identity.py"
_spec = importlib.util.spec_from_file_location("_ovs_build_identity", _SOURCE)
_module = importlib.util.module_from_spec(_spec)
# dataclasses resolves annotations through sys.modules while the module executes.
sys.modules[_spec.name] = _module
_spec.loader.exec_module(_module)

BuildIdentity = _module.BuildIdentity
identify = _module.identify
read_build_identity = _module.read_build_identity
fallback_message = _module.fallback_message
is_identity = _module.is_identity
SOURCE = _SOURCE
