// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! S3 object operations and notifications against scripted endpoints.

#[path = "../support/mod.rs"]
mod support;

mod content_cache;
mod copy_destination_fallback;
mod copy_destination_preflight;
mod multipart_state_machine;
mod precondition;
mod redirect_minio;
mod sqs_watch_subscription;
