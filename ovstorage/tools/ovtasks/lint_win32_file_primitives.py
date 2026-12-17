# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Fail if C or C++ source calls a Win32 by-name file mutator directly."""

import _win32_file_primitives
from _repo import run_task

if __name__ == "__main__":
    run_task(_win32_file_primitives.validate)
