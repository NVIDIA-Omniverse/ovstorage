// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Stack construction, dispatch and handoff through the public Rust API.

mod anonymous_fallback;
mod build_stack;
mod build_stack_cancel;
mod case_insensitive_roots;
mod default_stack;
mod dispatcher_streaming_seam;
mod handoff_extensions;
mod handoff_lease;
mod introspection_cancel;
mod layer_ext;
