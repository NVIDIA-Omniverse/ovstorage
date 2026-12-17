# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Fail if ovstorage logs at Error at a site not on the reviewed list."""

import _error_log_sites
from _repo import run_task

if __name__ == "__main__":
    run_task(_error_log_sites.validate)
