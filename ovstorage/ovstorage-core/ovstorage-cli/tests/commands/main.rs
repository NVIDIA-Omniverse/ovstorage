// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! CLI behavior in child processes and configuration checks against the staged plugins.

#[path = "../support/mod.rs"]
mod support;

mod broken_pipe;
mod cancellation;
mod cli_connect_refused_credential;
mod cli_connect_without_auth_flow;
mod cli_delete_directory;
mod cli_doctor;
mod cli_stat;
mod cli_two_tenant_boot;
mod cli_two_tenant_collision;
mod default_config;
mod support_selftest;
