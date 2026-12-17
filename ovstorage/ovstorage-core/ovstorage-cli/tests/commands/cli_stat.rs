// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Stat etags drive conditional reads, writes, and copies without another API.

use std::process::Command;

#[test]
fn stat_etag_drives_cli_preconditions() {
    let tmp = tempfile::tempdir().unwrap();
    let plugins = tmp.path().join("plugins");
    std::fs::create_dir(&plugins).unwrap();
    let config = tmp.path().join("ovstorage.toml");
    std::fs::write(
        &config,
        format!(
            r#"[ovstorage]
root = "file"
[ovstorage.layers.file]
[[ovstorage.connections]]
backend_kind = "file"
[ovstorage.connections.config]
root = {}
"#,
            ovstorage::toml_path_literal(tmp.path()).unwrap()
        ),
    )
    .unwrap();
    let destination = tmp.path().join("destination.bin");
    let source = tmp.path().join("source.bin");
    let replacement = tmp.path().join("replacement.bin");
    std::fs::write(&source, b"copy").unwrap();
    std::fs::write(&replacement, b"replacement").unwrap();
    let dest_url = ovstorage::Url::from_file_path(&destination).unwrap();
    let source_url = ovstorage::Url::from_file_path(&source).unwrap();
    let run = |args: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_ovstorage"))
            .env("OVSTORAGE_PLUGIN_DIR", &plugins)
            .arg("--config")
            .arg(&config)
            .args(args)
            .output()
            .unwrap()
    };
    for json in [false, true] {
        std::fs::write(&destination, b"original").unwrap();
        let mut args = vec!["stat", dest_url.as_str()];
        if json {
            args.push("--json");
        }
        let output = run(&args);
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let etag = if json {
            let info: serde_json::Value = serde_json::from_str(&stdout).unwrap();
            assert_eq!(info["address"], dest_url.as_str());
            assert_eq!(info["size"], 8);
            assert!(info.get("version").is_none());
            info["etag"].as_str().unwrap().to_string()
        } else {
            stdout
                .lines()
                .find_map(|line| line.strip_prefix("etag="))
                .expect("stat reports an etag")
                .to_string()
        };
        let output = run(&["read", dest_url.as_str(), "--if-match", &etag]);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(output.stdout, b"original");
        let output = run(&[
            "write",
            dest_url.as_str(),
            "-i",
            replacement.to_str().unwrap(),
            "--if-match",
            &etag,
        ]);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(std::fs::read(&destination).unwrap(), b"replacement");
        let output = run(&[
            "write",
            dest_url.as_str(),
            "-i",
            source.to_str().unwrap(),
            "--if-match",
            &etag,
        ]);
        assert_eq!(output.status.code(), Some(4), "{output:?}");
        assert_eq!(std::fs::read(&destination).unwrap(), b"replacement");
        let stale = format!("match:{etag}");
        let output = run(&[
            "cp",
            source_url.as_str(),
            dest_url.as_str(),
            "--if-dest",
            &stale,
        ]);
        assert_eq!(output.status.code(), Some(4), "{output:?}");
        assert_eq!(std::fs::read(&destination).unwrap(), b"replacement");
        let output = run(&["stat", dest_url.as_str(), "--json"]);
        assert!(output.status.success(), "{output:?}");
        let info: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        let current = format!("match:{}", info["etag"].as_str().unwrap());
        let output = run(&[
            "cp",
            source_url.as_str(),
            dest_url.as_str(),
            "--if-dest",
            &current,
        ]);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(std::fs::read(&destination).unwrap(), b"copy");
    }
}
