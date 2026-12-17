// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "capi/build_identity.hpp"

#include <iostream>

#ifdef _WIN32
int wmain(int argc, wchar_t* argv[])
#else
int main(int argc, char* argv[])
#endif
{
    if (argc != 2)
        return 1;

    const auto result = ovstorage::usd_resolver::capi::readBuildIdentity(argv[1]);
    std::cout << (result.identity.empty() ? "none" : result.identity) << '\n';
    return 0;
}
