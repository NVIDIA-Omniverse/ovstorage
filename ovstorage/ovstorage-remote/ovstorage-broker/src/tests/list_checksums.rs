// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use super::{Broker, default_context};
use ovstorage::{
    BackendItemInfo, CancellationToken, InfoFields, Layer, LayerKindDescriptor, LayerType,
    ListOptions, ListRequest, ListStream, ObjectInfo, Request, Result, Stack, StatRequest, address,
    collect_complete_list_stream,
};
use std::sync::{Arc, Mutex};

struct RecordingListing {
    entry: ObjectInfo,
    requests: Mutex<Vec<ListRequest>>,
}

#[async_trait::async_trait]
impl Layer for RecordingListing {
    fn name(&self) -> &str {
        "listing"
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        LayerKindDescriptor {
            kind: self.name().into(),
            display_name: self.name().into(),
            layer_type: LayerType::Backend,
            description: None,
            config_schema: vec![],
            credential_schema: vec![],
            credential_methods: vec![],
            icon: None,
            accepts_connections: false,
            auth_capable: false,
            supports_user_metadata: true,
        }
    }

    async fn list_stream(
        &self,
        request: Request<ListRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        self.requests.lock().unwrap().push(request.input);
        Ok(Box::pin(futures::stream::iter([Ok(self.entry.clone())])))
    }

    async fn stat(
        &self,
        request: Request<StatRequest>,
        _cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        panic!("unexpected stat during list of {}", request.input.address)
    }
}

#[tokio::test]
async fn broker_forwards_list_options_and_returns_the_backend_entry() {
    let prefix = address::parse("test://root/").unwrap();
    let file = address::join_relative(&prefix, "file").unwrap();
    let pin = address::with_query_pair(&file, "checkpoint", "7").unwrap();
    let backend = Arc::new(RecordingListing {
        entry: ObjectInfo::from((
            file,
            BackendItemInfo {
                size: Some(12),
                version: Some("7".into()),
                versioned_address: Some(pin),
                ..Default::default()
            },
        )),
        requests: Mutex::default(),
    });
    let stack = Stack::builder("listing")
        .attach("listing", backend.clone())
        .build()
        .await
        .unwrap();
    let broker = Broker::new(Arc::new(stack));

    let mut expected = Vec::new();
    for fields in [
        InfoFields::empty(),
        InfoFields::USER_METADATA | InfoFields::CONTENT_TYPE,
        InfoFields::CHECKSUMS,
        InfoFields::all(),
    ] {
        for versioned_address in [false, true] {
            for recursive in [false, true] {
                let options = ListOptions {
                    fields,
                    versioned_address,
                    recursive,
                };
                expected.push(ListRequest {
                    prefix: prefix.clone(),
                    options: options.clone(),
                });
                let stream = broker
                    .list(&default_context(), prefix.clone(), options, None)
                    .await
                    .unwrap();
                let entries = collect_complete_list_stream(stream, 1).await.unwrap();
                assert_eq!(entries.as_slice(), std::slice::from_ref(&backend.entry));
            }
        }
    }
    assert_eq!(*backend.requests.lock().unwrap(), expected);
}
