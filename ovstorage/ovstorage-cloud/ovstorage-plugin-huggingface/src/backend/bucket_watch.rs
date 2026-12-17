// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `watch_directory` on a Storage Bucket connection, and the hook that ends
//! the connection's watches when it is removed. The stream itself, and the
//! one-stream-per-connection sharing, live in [`crate::watch`].

use ovstorage_plugin::*;
use tracing::Instrument;

use super::HfBackend;

impl HfBackend {
    /// Watch the bucket for changes under the addressed prefix.
    ///
    /// The prefix is taken as a directory: a key given without a trailing
    /// slash is watched as the prefix of the same name. A bucket is flat, so
    /// whether anything exists under the prefix is not checked, and a prefix
    /// is watchable before its first object. No request is made for the
    /// prefix itself; `NotFound` from this call means the bucket.
    ///
    /// `options.recursive` is honoured by the per-watch filter.
    /// `include_metadata_changes` changes nothing, because the feed reports
    /// no metadata-only change, and `poll_interval` is ignored, because the
    /// feed is pushed.
    pub async fn watch_directory(
        &self,
        target: ResolvedTarget,
        options: WatchDirectoryOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendChangeStream> {
        let span = tracing::debug_span!(
            "huggingface.watch_directory",
            op = "watch_directory",
            plugin = "huggingface",
            object.address = %RedactedUrl(&target.resolved_address),
        );
        async move {
            // A bucket address carries no modifier; one is refused here,
            // before any request.
            let entry_ref = self.config.parse_hf_address(&target.resolved_address)?;
            let prefix = address::join_relative(
                &self.config.address_root,
                &address::directory_key(&entry_ref.path),
            )?;
            self.watch.subscribe(prefix, options, cancel).await
        }
        .instrument(span)
        .await
    }

    /// End every watch on this connection and refuse further ones. A clone
    /// of the backend held elsewhere (a list stream that is not yet drained
    /// owns one) would otherwise keep the connection's events stream
    /// delivering, under its bearer, after the connection was removed.
    pub(crate) fn close_watches(&self) {
        self.watch.shutdown();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    /// A bucket backend whose endpoint is `listener`.
    fn backend_at(listener: &ovstorage_plugin_test::PollingListener) -> HfBackend {
        let mut config = HashMap::new();
        config.insert("repo_id".into(), ConfigValue::String("acme/demo".into()));
        config.insert("repo_type".into(), ConfigValue::String("bucket".into()));
        config.insert(
            "endpoint".into(),
            ConfigValue::String(format!("http://{}", listener.local_addr().unwrap())),
        );
        let config = crate::__test_only_parse_config(&config).unwrap();
        crate::__test_only_backend(config, Some(b"hf_tok".to_vec())).unwrap()
    }

    fn target(address: &str) -> ResolvedTarget {
        ResolvedTarget {
            backend_id: BackendId("huggingface:test".into()),
            resolved_address: address::parse(address).unwrap(),
        }
    }

    #[tokio::test]
    async fn a_watch_on_a_retired_backend_answers_cancelled_and_sends_nothing() {
        let listener = ovstorage_plugin_test::PollingListener::bind_loopback().unwrap();
        let backend = backend_at(&listener);
        // A clone shares the connection's watches, so retiring through one
        // retires them for every holder.
        backend.clone().close_watches();
        let error = backend
            .watch_directory(
                target("hf://buckets/acme/demo/d/"),
                WatchDirectoryOptions::default(),
                None,
            )
            .await
            .err()
            .expect("a retired backend opens no watch");
        assert_eq!(error.code(), ErrorCode::Cancelled);
        assert!(listener.try_accept().unwrap().is_none(), "nothing was sent");
    }

    #[tokio::test]
    async fn a_prefix_with_a_modifier_is_refused_before_any_request() {
        let listener = ovstorage_plugin_test::PollingListener::bind_loopback().unwrap();
        let backend = backend_at(&listener);
        let error = backend
            .watch_directory(
                target("hf://buckets/acme/demo/d/?revision=main"),
                WatchDirectoryOptions::default(),
                None,
            )
            .await
            .err()
            .expect("a bucket address carries no modifier");
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
        assert!(listener.try_accept().unwrap().is_none(), "nothing was sent");
    }
}
