// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! omni1.idl.ts specifies the request shapes. ReadAssetVersionRequest.cpp's
//! history walk skips entries through the cursor, then sends Latest. The
//! server-wide counter and mount exception are described in plugin-nucleus.md.

use ovstorage_plugin_nucleus::test_support::*;
use ovstorage_plugin_test::{
    CannedHttpResponse, Scenario, ScenarioOutcome, ScenarioReport, ScriptedHttpServer,
};
use serde_json::json;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Path {
    Inline,
    Lft,
    Mount,
}
#[derive(Default)]
struct Assets {
    names: BTreeMap<String, u64>,
    bytes: BTreeMap<u64, Vec<u8>>,
    latest: u64,
}
impl Assets {
    fn rpc(&mut self, r: &RecordedRequest, mode: Path, origin: &str) -> Vec<RawFrame> {
        let p = &r.params;
        let path = p["path"]["path"].as_str().unwrap_or_default();
        let frame = match r.method.as_str() {
            "create_directory" => json!({"status":"OK","ts":{}}),
            "create_asset" | "update_asset" => {
                self.latest += 1;
                self.names.insert(path.into(), self.latest);
                self.bytes.insert(self.latest, r.blob.clone().unwrap());
                json!({"status":"OK","etag":(mode!=Path::Mount).then(||self.latest.to_string()),"transaction_id":self.latest})
            }
            "stat2" | "read_asset_version" => {
                let Some(id) = self.names.get(path) else {
                    return vec![RawFrame::from_json(&json!({"status":"NOT_FOUND"}))];
                };
                let tag = (mode != Path::Mount).then(|| id.to_string());
                let body = &self.bytes[id];
                let mut meta =
                    json!({"status":"OK","type":"asset","uri":path,"etag":tag,"size":body.len()});
                if r.method == "read_asset_version" {
                    let mut frames = vec![];
                    if !cursor_skips(tag.as_deref(), p["etag"].as_str()) {
                        // Lft and Mount answer an LFT redirect; Mount carries no omni1 etag.
                        frames.push(if mode != Path::Inline {
                            meta["uri_redirection"] = json!(format!("{origin}/{id}"));
                            RawFrame::from_json(&meta)
                        } else {
                            RawFrame::from_json_with_blob(&meta, body.clone())
                        });
                    }
                    frames.push(RawFrame::read_latest());
                    return frames;
                }
                meta
            }
            "copy2" | "rename2" => {
                let rename = r.method == "rename2";
                let pair = &p[if rename {
                    "paths_to_rename"
                } else {
                    "paths_to_copy"
                }][0];
                let src = pair["src"]["path"].as_str().unwrap();
                let dst = pair["dst"]["path"].as_str().unwrap();
                let id = self.names[src];
                if rename {
                    self.names.remove(src);
                }
                self.names.insert(dst.into(), id);
                json!({"status":"OK","responses":["OK"],"ts":{}})
            }
            "delete2" => {
                self.names
                    .remove(p["paths_to_delete"][0]["path"].as_str().unwrap());
                json!({"status":"OK","responses":["OK"],"ts":{}})
            }
            "list2" => {
                json!({"status":"DONE","entries":self.names.iter().map(|(path,id)| json!({"path":path,"path_type":"asset","etag":id.to_string(),"size":self.bytes[id].len()})).collect::<Vec<_>>() })
            }
            _ => panic!("unexpected omni1 request: {r:?}"),
        };
        vec![RawFrame::from_json(&frame)]
    }
}

pub async fn drive(s: &Scenario) -> ScenarioReport {
    for mode in [Path::Inline, Path::Lft, Path::Mount] {
        let assets = Arc::new(Mutex::new(Assets::default()));
        let http = assets.clone();
        let origin = ScriptedHttpServer::spawn_handler(move |raw| {
            let id: u64 = raw
                .split_whitespace()
                .nth(1)
                .unwrap()
                .trim_start_matches('/')
                .parse()
                .unwrap();
            CannedHttpResponse::new(
                "200 OK",
                String::from_utf8(http.lock().unwrap().bytes[&id].clone()).unwrap(),
            )
        });
        let mock = Arc::new(MockTransport::new());
        let url = origin.endpoint().to_owned();
        mock.on_request(move |r| assets.lock().unwrap().rpc(r, mode, &url));
        let lft_origin = (mode != Path::Inline).then(|| origin.endpoint());
        let layer = connected_layer(mock, lft_origin).await;
        let addr = ovstorage_plugin::Url::parse("omniverse://srv.invalid/identity").unwrap();
        if s.name == "list-stream-parity-and-cancel" {
            use ovstorage_plugin_test::identity::IdentitySeed;
            for key in ["a", "b", "c"] {
                ().put(layer.as_ref(), &addr.join(key).unwrap(), b"data")
                    .await
                    .unwrap();
            }
            return s
                .drive_list_stream_parity_and_cancel(layer.as_ref(), addr.join("/").unwrap())
                .await;
        }
        let entry = super::identity_stack::drive(s, layer, addr, &()).await;
        assert_eq!(
            origin.hits() > 0,
            mode != Path::Inline,
            "{mode:?}: {}",
            s.name
        );
        let expected = if mode == Path::Mount {
            Some(match s.name {
                "pinned-read" => "stat reports no etag to pin",
                "byte-cache-outcome" => "no_etag",
                "strong-etag-content" => "no Strong etag reported",
                _ => unreachable!(),
            })
        } else {
            None
        };
        match (expected, &entry.outcome) {
            (None, ScenarioOutcome::Passed) => {}
            (Some(want), ScenarioOutcome::Skipped { reason }) if want == reason => {
                return ScenarioReport::skipped(s, format!("mounted path: {reason}"));
            }
            _ => {
                return ScenarioReport::failed(s, format!("{mode:?}: {:?}", entry.outcome), vec![]);
            }
        }
    }
    unreachable!()
}
