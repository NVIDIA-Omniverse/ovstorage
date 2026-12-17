# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Compile the C sources with clang's type-mismatch errors, syntax only."""

import _c_type_parity
from _repo import run_task

if __name__ == "__main__":
    run_task(_c_type_parity.run)
