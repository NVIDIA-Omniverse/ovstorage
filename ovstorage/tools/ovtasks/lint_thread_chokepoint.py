# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Fail if the C runtime starts a thread outside ovc_thread_create."""

import _thread_chokepoint
from _repo import run_task

if __name__ == "__main__":
    run_task(_thread_chokepoint.validate)
