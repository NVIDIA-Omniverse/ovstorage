# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Put the ovtasks directory on sys.path so the tests import the task lib
modules (``_version``, ``_repo``, …) the same way the command scripts do, and
the ``tools`` directory so ``osrb`` imports without ``PYTHONPATH=tools``."""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
