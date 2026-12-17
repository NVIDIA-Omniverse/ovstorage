// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! HTTP requests, caching, redirects and credentials against local fixtures.

#[path = "../support/mod.rs"]
mod support;

mod content_cache_follower;
mod credentialed_startup;
mod follower_parallel_ranged_reads;
mod http_parallel_ranged_reads;
mod redirect_read_cancellation;
mod redirect_read_errors;
mod signed_query_credentials;
mod support_selftest;
