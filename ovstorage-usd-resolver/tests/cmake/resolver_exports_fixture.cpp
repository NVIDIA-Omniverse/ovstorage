// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#include "ovstorage_usd_resolver/identifier.hpp"

namespace ovstorage::usd_resolver
{

// This library is inspected with nm, never loaded. One inventoried entry point
// proves the version script retains annotated exports.
bool hasUriScheme(std::string_view)
{
    return false;
}

// Default visibility alone must not export an unlisted function, even when its
// name starts with an inventoried entry point's name.
OVS_USD_RESOLVER_CORE_API bool hasUriSchemeUnlisted(std::string_view)
{
    return false;
}

// TYPE_VISIBLE also gives members default visibility. Neither those members
// nor this unlisted class's RTTI/vtable may escape the version script.
class OVS_USD_RESOLVER_TYPE_VISIBLE ExportPolicyProbe
{
public:
    virtual ~ExportPolicyProbe();
    void unlistedMember() const;
};

ExportPolicyProbe::~ExportPolicyProbe() = default;

void ExportPolicyProbe::unlistedMember() const
{
}

} // namespace ovstorage::usd_resolver
