// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use super::*;

#[test]
fn private_names_match_their_literals() {
    assert_eq!(STATE_DIR, "state");
    assert_eq!(INSTANCE_OWNER_LOCK, ".owner");
    assert_eq!(INSTANCE_OWNER_LOCK_PENDING, ".owner.pending");
    assert_eq!(SENTINEL_PENDING_SUFFIX, ".lock.pending");
    assert_eq!(PUBLICATION_MARKER_SUFFIX, ".pub");
    assert_eq!(CAS_REPLACEMENT_EXTENSION, "replace");
    assert_eq!(replace_aside::CAS_SET_ASIDE_EXTENSION, "aside");
}
