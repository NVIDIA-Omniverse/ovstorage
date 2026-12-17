// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Stack operations through the staged backend plugins.

#[path = "../support/mod.rs"]
mod support;

mod stack_plugin_azure;
mod stack_plugin_gcs;
mod stack_plugin_nucleus;
mod stack_plugin_opendal;
mod stack_plugin_s3;
