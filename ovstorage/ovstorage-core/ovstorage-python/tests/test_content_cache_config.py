# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Exercise the native composer cache-policy preparation in the Python gate."""

import ovstorage.ovstorage as _native


def test_file_backed_composer_prepares_host_owned_content_cache_config():
    _native._probe_file_backed_composer_content_cache_config()
