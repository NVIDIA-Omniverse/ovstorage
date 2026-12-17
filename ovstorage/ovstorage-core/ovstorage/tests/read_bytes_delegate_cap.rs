// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `LayerExt::read_bytes` bounds LocalDelegate consumption by `max_bytes`,
//! even when the delegate's size metadata is stale or missing.
//! Keep sibling tests limited to tiny reads: Linux rchar accounting is process-wide.

use std::path::PathBuf;
use std::sync::Arc;

use async_trait::async_trait;
use ovstorage::ext::LayerExt;
use ovstorage::{
    CancellationToken, ChecksumSet, ErrorCode, Layer, LayerKindDescriptor, LayerType,
    LocalDelegate, ObjectInfo, ObjectKind, ReadOptions, ReadRequest, ReadResult, Request, Result,
    Url,
};

struct DelegateProbe {
    path: PathBuf,
    declared_size: Option<u64>,
}

impl DelegateProbe {
    fn info(&self, address: Url) -> ObjectInfo {
        ObjectInfo {
            etag_strength: Default::default(),
            address,
            kind: ObjectKind::File,
            etag: None,
            version: None,
            size: self.declared_size,
            mtime: None,
            checksums: ChecksumSet::default(),
            effective_permissions: None,
            system_metadata: None,
            user_metadata: None,
            modified_by: None,
            versioned_address: None,
        }
    }
}

#[async_trait]
impl Layer for DelegateProbe {
    fn name(&self) -> &str {
        "backend"
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        LayerKindDescriptor {
            display_name: "delegate_probe".into(),
            kind: "delegate_probe".into(),
            layer_type: LayerType::Backend,
            description: None,
            config_schema: Vec::new(),
            credential_schema: Vec::new(),
            credential_methods: Vec::new(),
            icon: None,
            accepts_connections: false,
            auth_capable: false,
            supports_user_metadata: true,
        }
    }

    async fn read(
        &self,
        request: Request<ReadRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        Ok(ReadResult::LocalDelegate(LocalDelegate {
            path: self.path.clone(),
            info: self.info(request.input.address),
            guard: None,
        }))
    }
}

#[cfg(target_os = "linux")]
fn process_rchar() -> Option<u64> {
    std::fs::read_to_string("/proc/self/io")
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("rchar: ")?.trim().parse().ok())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn read_bytes_rejects_an_over_cap_delegate_with_bounded_consumption() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("large.bin");
    std::fs::write(&path, vec![b'x'; 16 << 20]).unwrap();
    let url = Url::from_file_path(&path).unwrap();

    for declared_size in [Some(1), None] {
        let case = if declared_size.is_some() {
            "stale info.size"
        } else {
            "missing info.size"
        };
        let probe = Arc::new(DelegateProbe {
            path: path.clone(),
            declared_size,
        });
        #[cfg(target_os = "linux")]
        let before = process_rchar();
        let result = probe
            .read_bytes(
                url.clone(),
                ReadOptions {
                    max_bytes: Some(16),
                    ..Default::default()
                },
                None,
            )
            .await;
        #[cfg(target_os = "linux")]
        let after = process_rchar();

        let err = result.expect_err(case);
        assert_eq!(
            err.code(),
            ErrorCode::ReadCapExceeded,
            "{case}: expected the read cap to reject the delegate: {err:?}"
        );

        #[cfg(target_os = "linux")]
        if let (Some(before), Some(after)) = (before, after) {
            let delta = after - before;
            assert!(
                delta < 1 << 20,
                "{case}: capped read consumed {delta} bytes according to rchar"
            );
        } else {
            eprintln!("{case}: rchar accounting skipped because /proc/self/io is unavailable");
        }
        #[cfg(not(target_os = "linux"))]
        eprintln!("{case}: rchar accounting skipped because it requires Linux");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn read_bytes_keeps_in_cap_delegate_reads_unchanged() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("small.bin");
    let payload = vec![b'x'; 64];
    std::fs::write(&path, &payload).unwrap();
    let url = Url::from_file_path(&path).unwrap();
    let probe = Arc::new(DelegateProbe {
        path,
        declared_size: Some(64),
    });

    for max_bytes in [Some(64), None, Some(u64::MAX)] {
        let (bytes, info) = probe
            .read_bytes(
                url.clone(),
                ReadOptions {
                    max_bytes,
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
        assert_eq!(bytes, payload, "max_bytes: {max_bytes:?}");
        assert_eq!(info.size, Some(64));
        assert_eq!(info, probe.info(url.clone()));
    }

    let err = probe
        .read_bytes(
            url,
            ReadOptions {
                max_bytes: Some(63),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code(), ErrorCode::ReadCapExceeded);

    let path = tmp.path().join("empty.bin");
    std::fs::write(&path, []).unwrap();
    let url = Url::from_file_path(&path).unwrap();
    let probe = Arc::new(DelegateProbe {
        path,
        declared_size: Some(0),
    });
    let (bytes, info) = probe
        .read_bytes(
            url.clone(),
            ReadOptions {
                max_bytes: Some(0),
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
    assert!(bytes.is_empty());
    assert_eq!(info, probe.info(url));
}
