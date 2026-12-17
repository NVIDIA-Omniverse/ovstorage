// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Retry ownership on native reads forwarded by a Python override.

use std::sync::Arc;

use pyo3::prelude::*;
use pyo3_async_runtimes::TaskLocals;

use crate::ovs;

/// Context copies made by asyncio tasks share the same revocable token.
/// Native forwards between Python wrappers also carry it in a local extension.
#[pyclass(frozen)]
#[derive(Clone)]
pub(super) struct RetryOwner {
    live: ovs::CancellationToken,
    collecting: bool,
}

impl RetryOwner {
    pub(super) fn from_request(
        extensions: &ovs::Extensions,
        cancel: &ovs::CancellationToken,
    ) -> Option<Self> {
        extensions.get(ovstorage_layer::ext::RETRY_OWNED)?;
        Some(
            extensions
                .get_local::<Self>()
                .cloned()
                .unwrap_or_else(|| Self {
                    live: cancel.clone(),
                    collecting: false,
                }),
        )
    }
}

/// Owned by one dispatch, or by its listing producer through the first entry.
pub(super) struct RetryScope {
    pub(super) locals: TaskLocals,
    owner: RetryOwner,
}

impl RetryScope {
    pub(super) fn collecting(&self) -> bool {
        self.owner.collecting
    }
}

impl Drop for RetryScope {
    fn drop(&mut self) {
        self.owner.live.cancel();
    }
}

pub(super) struct RetryForward {
    owned: Py<PyAny>,
    inner: ovs::LayerHandle,
}

impl RetryForward {
    /// Each bound wrapper has its own context variable. Concurrent calls to
    /// the same wrapper select their handle through the current asyncio task.
    pub(super) fn new(py: Python<'_>, inner: ovs::LayerHandle) -> PyResult<Self> {
        let owned = py
            .import_bound("contextvars")?
            .getattr("ContextVar")?
            .call1((ovstorage_layer::ext::RETRY_OWNED,))?;
        Ok(Self {
            owned: owned.unbind(),
            inner,
        })
    }

    pub(super) fn begin(
        &self,
        py: Python<'_>,
        locals: &TaskLocals,
        parent: &RetryOwner,
    ) -> PyResult<RetryScope> {
        let owner = RetryOwner {
            live: parent.live.child_token(),
            collecting: parent.collecting,
        };
        let context = locals.context(py).call_method0("copy")?;
        context.call_method1(
            "run",
            (
                self.owned.bind(py).getattr("set")?,
                Py::new(py, owner.clone())?,
            ),
        )?;
        Ok(RetryScope {
            locals: locals.clone().with_context(context),
            owner,
        })
    }

    pub(super) fn marked_inner(
        &self,
        py: Python<'_>,
        collecting: bool,
    ) -> PyResult<Option<ovs::LayerHandle>> {
        let scope: Option<Py<RetryOwner>> = self
            .owned
            .bind(py)
            .call_method1("get", (py.None(),))?
            .extract()?;
        Ok(scope
            .filter(|scope| !scope.get().live.is_cancelled())
            .map(|scope| {
                Arc::new(MarkedReads {
                    inner: self.inner.clone(),
                    owner: RetryOwner {
                        live: scope.get().live.clone(),
                        // A streaming forward can still be inside an outer collector.
                        collecting: collecting || scope.get().collecting,
                    },
                }) as ovs::LayerHandle
            }))
    }
}

struct MarkedReads {
    inner: ovs::LayerHandle,
    owner: RetryOwner,
}

// The base methods build fresh requests. Compound copy and rename forwards
// carry the rider too, so their fallback source reads share the host budget.
macro_rules! forward_reads {
    ($( $slot:ident($request:ident) -> $result:ty ),+ $(,)?) => {
        #[async_trait::async_trait]
        impl ovs::Layer for MarkedReads {
            fn name(&self) -> &str {
                self.inner.name()
            }

            fn descriptor(&self) -> ovs::LayerKindDescriptor {
                self.inner.descriptor()
            }

            $(
                async fn $slot(
                    &self,
                    mut request: ovs::Request<ovs::$request>,
                    cancel: Option<ovs::CancellationToken>,
                ) -> ovs::Result<$result> {
                    // A coroutine can be created during an attempt and awaited after it ends.
                    if !self.owner.live.is_cancelled() {
                        request.extensions.insert(ovstorage_layer::ext::RETRY_OWNED, Vec::new());
                        request.extensions.insert_local(self.owner.clone());
                    }
                    self.inner.$slot(request, cancel).await
                }
            )+
        }
    };
}

forward_reads! {
    stat(StatRequest) -> ovs::ObjectInfo,
    read(ReadRequest) -> ovs::ReadResult,
    materialize(ReadRequest) -> ovs::LocalDelegate,
    list_stream(ListRequest) -> ovs::ListStream,
    list_versions(ListVersionsRequest) -> ovs::ListStream,
    get_latest_version(ReadRequest) -> ovs::ObjectInfo,
    check_access(CheckAccessRequest) -> ovs::AccessDecision,
    copy(CopyRequest) -> ovs::WriteStep,
    rename(RenameRequest) -> (),
}
