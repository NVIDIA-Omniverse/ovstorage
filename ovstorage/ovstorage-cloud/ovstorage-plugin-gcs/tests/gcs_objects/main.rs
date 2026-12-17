// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! GCS object operations and notifications against scripted endpoints.

#[path = "../support/mod.rs"]
mod support;

mod annotated_rewrite;
mod content_cache;
mod layer_connection_lifecycle;
mod parallel_ranged_reads;
mod pinned_read_redirect;
mod precondition;
mod pubsub_watch_subscription;
