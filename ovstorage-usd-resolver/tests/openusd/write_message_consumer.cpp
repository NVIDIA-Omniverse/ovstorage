// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

// Compile and link all three APIs using only the public context header.
#include "ovstorage_usd_resolver/openusd_context.hpp"

int main()
{
    ovstorage::usd_resolver::setDefaultWriteMessage("consumer default");
    {
        ovstorage::usd_resolver::ScopedWriteMessage scope("consumer override");
    }
    ovstorage::usd_resolver::clearDefaultWriteMessage();
    return 0;
}
