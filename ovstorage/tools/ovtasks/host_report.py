# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Print the facts about this host that explain a file-system test result.

`make test-c-source` runs this before the cc-test contracts, so a CI log
records which machine ran them: the runner name, the OS build, and the temp
directory's volume and file system (the contracts' fixtures live there, and
whether delete and rename can use POSIX semantics depends on it). On Windows
it adds whether Defender real-time protection is on, the scanner whose holds
the Win32 file primitives wait out. See `_host_report`.
"""

import _host_report
from _repo import run_task

if __name__ == "__main__":
    run_task(_host_report.report)
