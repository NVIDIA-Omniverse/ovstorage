// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use ovstorage_plugin::{BodyStream, Error, ErrorCode, Result};
use tokio::sync::{mpsc, oneshot};

const DEVELOPMENT_GUIDE: &str =
    include_str!("../../../../docs/public/plugin-development/README.md");
const STORAGE_GUIDE: &str = include_str!("../../../../docs/public/plugin-storage/README.md");

fn snippet<'a>(guide: &'a str, name: &str) -> &'a str {
    let start = format!("<!-- {name}:start -->\n```rust\n");
    guide
        .split_once(&start)
        .expect("documented snippet start")
        .1
        .split_once(&format!("```\n<!-- {name}:end -->"))
        .expect("documented snippet end")
        .0
}

#[test]
fn minimal_plugin_is_the_compiled_example_verbatim() {
    assert_eq!(
        snippet(DEVELOPMENT_GUIDE, "minimal-plugin-source"),
        include_str!("../src/lib.rs"),
    );
}

// body-pump:start
type PumpOutput = (mpsc::Receiver<Result<Vec<u8>>>, oneshot::Receiver<()>);

fn pump_body(body: BodyStream) -> Result<PumpOutput> {
    let (tx, rx) = mpsc::channel(2);
    let (done, pump) = oneshot::channel();
    std::thread::Builder::new()
        .name("upload-body-pump".into())
        .spawn(move || {
            let mut body = body;
            while !tx.is_closed() {
                let Some(chunk) = body.next_chunk() else {
                    break;
                };
                let failed = chunk.is_err();
                if tx.blocking_send(chunk).is_err() || failed {
                    break;
                }
            }
            let _ = done.send(());
        })
        .map_err(|err| {
            Error::new(
                ErrorCode::Internal,
                format!("body pump spawn failed: {err}"),
            )
        })?;
    Ok((rx, pump))
}
// body-pump:end

#[test]
fn body_pump_is_the_compiled_implementation() {
    let source = include_str!("docs.rs");
    let implementation = source
        .split_once("// body-pump:start\n")
        .unwrap()
        .1
        .split_once("// body-pump:end")
        .unwrap()
        .0;
    let documented = snippet(STORAGE_GUIDE, "body-pump");
    assert_eq!(
        documented,
        format!(
            "use ovstorage_plugin::{{BodyStream, Error, ErrorCode, Result}};\nuse tokio::sync::{{mpsc, oneshot}};\n\n{implementation}"
        )
    );
}

#[tokio::test]
async fn pump_preserves_chunks_and_stops_after_an_error() {
    let (mut rx, pump) = pump_body(BodyStream::from_iter(
        [
            Ok(vec![1, 2]),
            Err(Error::new(ErrorCode::Transient, "producer failed")),
            Ok(vec![3]),
        ]
        .into_iter()
        .inspect(|_| assert!(tokio::runtime::Handle::try_current().is_err())),
    ))
    .unwrap();
    assert_eq!(rx.recv().await.unwrap().unwrap(), vec![1, 2]);
    assert_eq!(
        rx.recv().await.unwrap().unwrap_err().code(),
        ErrorCode::Transient
    );
    assert!(rx.recv().await.is_none());
    pump.await.unwrap();
}

#[tokio::test]
async fn dropping_receiver_stops_a_backpressured_pump() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    let count = Arc::new(AtomicUsize::new(0));
    let produced = count.clone();
    let (ready, backpressured) = tokio::sync::oneshot::channel();
    let mut ready = Some(ready);
    let (rx, pump) = pump_body(BodyStream::from_iter(std::iter::from_fn(move || {
        if produced.fetch_add(1, Ordering::SeqCst) == 2 {
            ready.take().unwrap().send(()).unwrap();
        }
        Some(Ok(vec![0]))
    })))
    .unwrap();
    backpressured.await.unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 3);
    drop(rx);
    pump.await.unwrap();
    assert_eq!(count.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn iterator_panic_is_reported_by_completion() {
    let (mut rx, pump) = pump_body(BodyStream::from_iter(std::iter::from_fn(|| {
        panic!("producer panicked");
    })))
    .unwrap();
    assert!(rx.recv().await.is_none());
    assert!(pump.await.is_err());
}
