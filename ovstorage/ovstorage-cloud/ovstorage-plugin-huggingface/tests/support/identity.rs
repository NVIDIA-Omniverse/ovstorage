// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Wire shapes: Hub `api/{commit,bucket,repo}.rs`; direct Git resolves use
//! blob oids, bucket resolves carry the Xet hash in the redirect metadata.
use super::*;
use base64::Engine as _;
use ovstorage_plugin_test::identity::IdentitySeed;
use sha1::Digest;
use std::sync::{Arc, Mutex};
use xet_core_structures::merklehash::{compute_data_hash, file_hash};

type Blobs = Arc<Mutex<HashMap<String, String>>>;
// A CAS registration names uploaded bytes by hash. Keep the corresponding
// payload for the download origin (MockCas itself only records registrations).
#[derive(Default)]
struct Seed {
    pending: Arc<Mutex<String>>,
}
#[async_trait::async_trait]
impl IdentitySeed for Seed {
    async fn put(
        &self,
        l: &dyn ovstorage_plugin::Layer,
        a: &Url,
        b: &[u8],
    ) -> ovstorage_plugin::Result<Option<ovstorage_plugin::ObjectInfo>> {
        *self.pending.lock().unwrap() = String::from_utf8(b.to_vec()).unwrap();
        ().put(l, a, b).await
    }
}

/// The Xet hash hf-xet registers for a payload below the chunker's minimum
/// chunk size: one data leaf, then the file aggregate (`xet-data`
/// `data_client::hash_single_file`). Computed here from the bytes, not read
/// from any registration, so a commit naming another payload's hash is caught
/// even where the shard carries no SHA-256.
fn xet_hash(bytes: &str) -> String {
    file_hash(&[(compute_data_hash(bytes.as_bytes()), bytes.len() as u64)]).hex()
}

// The bytes this fixture serves under a committed hash are the ones the driver
// meant to write, so the registration has to prove they are the ones uploaded:
// the hash must be registered, be the hash of exactly these bytes, and agree
// with the registered size and (when the shard carries one) SHA-256.
fn registered_payload(files: &[support::mock_cas::ShardFile], hash: &str, bytes: &str) -> bool {
    hash == xet_hash(bytes)
        && files.iter().any(|file| {
            file.xet_hash == hash
                && file.size == bytes.len() as u64
                && file.sha256.as_ref().is_none_or(|sha| {
                    *sha == format!("{:x}", sha2::Sha256::digest(bytes.as_bytes()))
                })
        })
}

#[test]
fn bucket_commits_require_registered_hash_of_the_served_bytes() {
    let registered = |bytes: &str, sha256: bool| support::mock_cas::ShardFile {
        xet_hash: xet_hash(bytes),
        size: bytes.len() as u64,
        sha256: sha256.then(|| format!("{:x}", sha2::Sha256::digest(bytes.as_bytes()))),
    };
    let first = registered("first", true);
    assert!(!registered_payload(&[], &first.xet_hash, "first"));
    assert!(!registered_payload(
        std::slice::from_ref(&first),
        &xet_hash("unknown"),
        "first"
    ));
    assert!(!registered_payload(
        std::slice::from_ref(&first),
        &first.xet_hash,
        "shorter"
    ));
    assert!(!registered_payload(
        std::slice::from_ref(&first),
        &first.xet_hash,
        "other"
    ));
    assert!(registered_payload(
        std::slice::from_ref(&first),
        &first.xet_hash,
        "first"
    ));
    // No SHA-256 in the shard: the digest cannot object, but the hash still
    // has to be the served bytes' own. `wrong` has the length of `first`.
    let wrong = registered("wrong", false);
    assert_eq!(wrong.size, first.size);
    assert!(!registered_payload(
        std::slice::from_ref(&wrong),
        &wrong.xet_hash,
        "first"
    ));
    assert!(registered_payload(
        std::slice::from_ref(&wrong),
        &wrong.xet_hash,
        "wrong"
    ));
    assert!(registered_payload(
        &[registered("first", false)],
        &first.xet_hash,
        "first"
    ));
}

pub(super) async fn fixture(s: &Scenario, shape: Shape, lfs: bool) -> ScenarioReport {
    let cas = Arc::new(MockCas::start());
    let hub_cas = cas.clone();
    let cas_url = cas.url().to_owned();
    let seed = Seed::default();
    let pending = seed.pending.clone();
    let blobs = Blobs::default();
    let store = blobs.clone();
    let cdn = ScriptedHttpServer::spawn_handler(move |raw| {
        let key = request_target(raw).unwrap().trim_start_matches('/');
        if raw.starts_with("PUT ") {
            store
                .lock()
                .unwrap()
                .insert(key.into(), raw.split_once("\r\n\r\n").unwrap().1.into());
            CannedHttpResponse::new("200 OK", "")
        } else {
            CannedHttpResponse::object(raw, &store.lock().unwrap()[key])
        }
    });
    let cdn_url = cdn.endpoint().to_owned();
    let mut files = HashMap::<String, String>::new();
    let mut revision = 0;
    let bucket = shape == Shape::TokenedBucket;
    let hub = ScriptedHttpServer::spawn_handler(move |raw| {
        let path = request_target(raw).unwrap().split('?').next().unwrap();
        let body = raw.split_once("\r\n\r\n").unwrap().1;
        let parse = |s: &str| serde_json::from_str::<serde_json::Value>(s).unwrap();
        let reply = if path == "/api/whoami-v2" {
            json!({"name":"alice"})
        } else if path == BUCKET_WRITE_TOKEN {
            support::mock_hub::write_token_json(&cas_url, far_future_exp(), CAS_TOKEN)
        } else if path == BUCKET_BATCH {
            for line in body.lines().map(parse) {
                let key = line["path"].as_str().unwrap();
                match line["type"].as_str().unwrap() {
                    "addFile" | "copyFile" => {
                        let id = line["xetHash"].as_str().unwrap().to_owned();
                        if line["type"] == "addFile" {
                            let bytes = pending.lock().unwrap().clone();
                            if !registered_payload(&hub_cas.registered_files(), &id, &bytes) {
                                return CannedHttpResponse::new(
                                    "400 Bad Request",
                                    "unregistered or mismatched CAS file",
                                );
                            }
                            blobs.lock().unwrap().insert(id.clone(), bytes);
                        }
                        files.insert(key.into(), id);
                    }
                    "deleteFile" => {
                        files.remove(key);
                    }
                    other => panic!("unexpected batch line: {other}"),
                }
            }
            support::mock_hub::batch_result_json(true, 1, 1, &[])
        } else if path.contains("/paths-info") {
            let body = parse(body);
            let objects = blobs.lock().unwrap();
            let entries = body["paths"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|key| {
                    let key = key.as_str()?;
                    let tag = files.get(key)?;
                    let size = objects[tag].len() as u64;
                    Some(if bucket {
                        bucket_file_entry(key, size, tag)
                    } else {
                        with_last_commit(
                            if lfs {
                                support::mock_hub::lfs_file_entry(key, "pointer", tag, size)
                            } else {
                                json!({"type":"file","path":key,"oid":tag,"size":size})
                            },
                            &format!("{revision:040x}"),
                            "identity",
                            COMMIT_DATE,
                        )
                    })
                })
                .collect::<Vec<_>>();
            json!(entries)
        } else if path == REVISION {
            json!({"sha":format!("{revision:040x}")})
        } else if path.ends_with("/info/lfs/objects/batch") {
            let mut obj = parse(body)["objects"][0].clone();
            obj["actions"] =
                json!({"upload":{"href":format!("{cdn_url}/{}",obj["oid"].as_str().unwrap())}});
            json!({"transfer":"basic","objects":[obj]})
        } else if path == PREUPLOAD {
            json!({"files":[{"path":parse(body)["files"][0]["path"],"uploadMode":if lfs {"lfs"}else{"regular"},"shouldIgnore":false}]})
        } else if path == COMMIT {
            for line in body.lines().map(parse) {
                let val = &line["value"];
                let key = val["path"].as_str().unwrap_or_default();
                match line["key"].as_str().unwrap() {
                    "header" => {}
                    "lfsFile" => {
                        files.insert(key.into(), val["oid"].as_str().unwrap().into());
                    }
                    "deletedFile" => {
                        files.remove(key);
                    }
                    "file" => {
                        let id = if let Some(old) = val["oldPath"].as_str() {
                            files.remove(old).unwrap()
                        } else {
                            let bytes = base64::engine::general_purpose::STANDARD
                                .decode(val["content"].as_str().unwrap())
                                .unwrap();
                            let mut hash = sha1::Sha1::new();
                            hash.update(format!("blob {}\0", bytes.len()));
                            hash.update(&bytes);
                            let id = format!("{:x}", hash.finalize());
                            blobs
                                .lock()
                                .unwrap()
                                .insert(id.clone(), String::from_utf8(bytes).unwrap());
                            id
                        };
                        files.insert(key.into(), id);
                    }
                    other => panic!("unexpected commit line: {other}"),
                }
            }
            revision += 1;
            json!({"commitOid":format!("{revision:040x}")})
        } else if path.contains("/resolve/") {
            let key = path.rsplit('/').next().unwrap();
            let tag = &files[key];
            let objects = blobs.lock().unwrap();
            return if bucket || lfs {
                CannedHttpResponse::new("302 Found", "")
                    .with_header("Location", format!("{cdn_url}/{tag}"))
                    .with_header(
                        if bucket {
                            "x-xet-hash"
                        } else {
                            "x-linked-etag"
                        },
                        tag,
                    )
                    .with_header("x-linked-size", objects[tag].len().to_string())
            } else {
                CannedHttpResponse::object(raw, &objects[tag])
                    .with_header("ETag", format!("\"{tag}\""))
            };
        } else {
            return CannedHttpResponse::new(
                "404 Not Found",
                format!("unknown fixture route {path}"),
            );
        };
        CannedHttpResponse::json("200 OK", reply.to_string())
    });
    let layer = empty_layer().await;
    let mut config = (if bucket { BUCKET_CONFIG } else { REPO_CONFIG })
        .iter()
        .map(|(k, v)| (k.to_string(), ConfigValue::String(v.to_string())))
        .collect::<HashMap<_, _>>();
    config.insert(
        "endpoint".into(),
        ConfigValue::String(hub.endpoint().into()),
    );
    add_connection(
        &layer,
        ConnectionRequest {
            backend_kind: "huggingface".into(),
            config,
            credentials: token_bundle(TOKEN),
            persist: false,
            display_name: None,
        },
    )
    .await
    .unwrap();
    identity_stack::drive_with_ranges(s, layer, shape.object_address("identity.bin"), &seed).await
}

pub(super) async fn drive(s: &Scenario, shape: Shape) -> ScenarioReport {
    if shape == Shape::TokenedRepo {
        let direct = fixture(s, shape, false).await;
        let expected = if s.name == "strong-etag-content" {
            ScenarioOutcome::Skipped {
                reason: "copy unsupported for fixture object".into(),
            }
        } else {
            ScenarioOutcome::Passed
        };
        if direct.outcome != expected {
            return fail(s, format!("direct Git blob: {:?}", direct.outcome));
        }
        let lfs = fixture(s, shape, true).await;
        if !lfs.is_pass() {
            return fail(s, format!("LFS: {:?}", lfs.outcome));
        }
        return direct;
    }
    fixture(s, shape, false).await
}
