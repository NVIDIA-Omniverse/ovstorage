// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! End-to-end follower throughput against a loopback origin paced per connection.
//! See “Parallel ranged reads” in `docs/public/configuration.md` for the live
//! S3 comparison through the plugin ABI.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use futures::StreamExt;
use ovstorage_plugin::content_cache::reqwest::parallel::ParallelReadConfig;
use ovstorage_plugin::{AccessOps, HttpRequest, ReadRedirect, RedirectCredential, RedirectScope};
use ovstorage_plugin_http::{RedirectTransport, follow_read_redirect_streaming_with_transport};
use ovstorage_plugin_test::{RangeOrigin, RangeOriginConfig};
use ovstorage_retry::RetryConfig;
use tokio::runtime::{Builder, Runtime};
use url::Url;

const MIB: u64 = 1024 * 1024;
const OBJECT_LEN: usize = 64 * 1024 * 1024;

fn runtime(workers: usize) -> Runtime {
    Builder::new_multi_thread()
        .worker_threads(workers)
        .enable_all()
        .build()
        .expect("build benchmark runtime")
}

fn redirect(origin: &RangeOrigin) -> ReadRedirect {
    let expires_at = SystemTime::now() + Duration::from_secs(3600);
    ReadRedirect {
        request: HttpRequest {
            method: "GET".into(),
            url: origin.url("object"),
            headers: Vec::new(),
        },
        response_parsing: Default::default(),
        expires_at,
        scope: RedirectScope {
            physical_url_prefix: origin.url(""),
            operations: AccessOps {
                read: true,
                ..Default::default()
            },
            expires_at,
            credential: RedirectCredential::None,
        },
        audit_id: "parallel-read-bench".into(),
        policy_epoch: 0,
    }
}

async fn drain_object(transport: RedirectTransport, address: Url, redirect: ReadRedirect) {
    let mut read = follow_read_redirect_streaming_with_transport(
        &transport,
        address,
        &redirect,
        None,
        None,
        &RetryConfig::NONE,
        None,
    )
    .await
    .expect("open benchmark object");
    let mut bytes = 0;
    while let Some(chunk) = read.stream.next().await {
        bytes += chunk.expect("read benchmark chunk").len();
    }
    assert_eq!(bytes, OBJECT_LEN);
}

fn parallel_read(c: &mut Criterion) {
    let origin_runtime = runtime(2);
    let origin = origin_runtime.block_on(RangeOrigin::spawn(RangeOriginConfig {
        object: Arc::new(vec![0; OBJECT_LEN]),
        etag: Some("v1".into()),
        bytes_per_tick: 256 * 1024,
        tick: Duration::from_millis(4),
        ..Default::default()
    }));
    let redirect = redirect(&origin);
    let address = Url::parse(&redirect.request.url).expect("loopback object URL");

    for (name, workers, limits) in [
        ("parallel_read/follower", 1, &[0, 1, 2, 4, 8][..]),
        ("parallel_read/follower_multi_worker", 4, &[8][..]),
    ] {
        let reader = runtime(workers);
        let mut group = c.benchmark_group(name);
        group.throughput(Throughput::BytesDecimal(OBJECT_LEN as u64));
        group.sample_size(10);
        group.measurement_time(Duration::from_secs(4));
        for (part_mib, max_in_flight) in [1, 4]
            .into_iter()
            .flat_map(|part| limits.iter().map(move |&limit| (part, limit)))
        {
            // The single-stream baseline is independent of the part size.
            if part_mib == 4 && max_in_flight == 0 {
                continue;
            }
            let transport = RedirectTransport::with_parallel_reads(
                None,
                ParallelReadConfig {
                    part_bytes: part_mib * MIB,
                    max_in_flight,
                },
            )
            .expect("build follower transport");
            let id = match part_mib {
                1 => format!("limit_{max_in_flight}"),
                _ => format!("part_{part_mib}_mib_limit_{max_in_flight}"),
            };
            group.bench_function(id, |b| {
                b.iter(|| {
                    // Poll the consumer on a reader worker, alongside the part tasks.
                    let read = reader.spawn(drain_object(
                        transport.clone(),
                        address.clone(),
                        redirect.clone(),
                    ));
                    reader.block_on(read).expect("join follower read");
                });
            });
        }
        group.finish();
    }
}

criterion_group!(benches, parallel_read);
criterion_main!(benches);
