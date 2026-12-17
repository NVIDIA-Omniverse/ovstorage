// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Azure Blob operations against scripted endpoints.

#[path = "../support/mod.rs"]
mod support;

mod azurite_endpoint;
mod change_feed_watch;
mod content_cache;
mod error_redaction;
mod layer_connection_lifecycle;
mod message_annotation;
mod precondition;
mod redirect_continuation;
