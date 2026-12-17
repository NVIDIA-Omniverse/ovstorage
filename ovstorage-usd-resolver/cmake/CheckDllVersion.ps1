# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

param([string]$Path, [string]$Version, [string]$Description)
$ErrorActionPreference = 'Stop'
$fixed = "$Version.0"
$file = Get-Item -LiteralPath $Path
$info = $file.VersionInfo
$fileVersion = "$($info.FileMajorPart).$($info.FileMinorPart).$($info.FileBuildPart).$($info.FilePrivatePart)"
$productVersion = "$($info.ProductMajorPart).$($info.ProductMinorPart).$($info.ProductBuildPart).$($info.ProductPrivatePart)"
if ($fileVersion -cne $fixed -or $productVersion -cne $fixed -or
    $info.CompanyName -cne 'NVIDIA Corporation' -or
    $info.ProductName -cne 'NVIDIA ovstorage-usd-resolver' -or
    $info.FileDescription -cne "ovstorage-usd-resolver $Description" -or
    $info.OriginalFilename -cne $file.Name -or
    $info.FileVersion -cne $Version -or $info.ProductVersion -cne $Version) {
    throw "Incorrect Windows version resource for $Path (expected $Version): $info"
}
