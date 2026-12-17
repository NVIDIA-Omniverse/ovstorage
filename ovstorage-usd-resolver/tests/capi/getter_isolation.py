# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0
"""An earlier global core must not supply another core's version or diagnostic."""

import ctypes
import sys
from unittest import TestCase


def check_getters(fixture, library):
    check = TestCase()
    other = ctypes.CDLL(fixture, mode=ctypes.RTLD_GLOBAL)
    core = ctypes.CDLL(library)
    for api in (other, core):
        api.ovstorage_usd_resolver_api_version.restype = ctypes.c_uint32
        api.ovstorage_usd_resolver_last_error.restype = ctypes.c_char_p
    core.ovstorage_usd_resolver_get_api_version.restype = ctypes.c_uint32
    core.ovstorage_usd_resolver_get_last_error.restype = ctypes.c_char_p
    core.ovstorage_usd_resolver_initialize.argtypes = (ctypes.c_void_p, ctypes.c_char_p)
    check.assertEqual(core.ovstorage_usd_resolver_initialize(None, None), 1)
    message = core.ovstorage_usd_resolver_last_error()
    version = core.ovstorage_usd_resolver_api_version()
    check.assertTrue(message)
    check.assertNotEqual(message, other.ovstorage_usd_resolver_last_error())
    check.assertNotEqual(version, other.ovstorage_usd_resolver_api_version())
    check.assertEqual((core.ovstorage_usd_resolver_get_api_version(), core.ovstorage_usd_resolver_get_last_error()),
                      (version, message))


if __name__ == "__main__":
    check_getters(*sys.argv[1:])
