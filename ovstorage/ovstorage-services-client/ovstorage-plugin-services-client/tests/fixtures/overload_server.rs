// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Loopback Storage Service for the Python retry-forwarding test. Report the
//! endpoint at startup, then accept the number of requests to shed after
//! setup. Report ReadFromAddress and Stat calls during shedding when stdin closes.

#[path = "../support/mod.rs"]
mod support;

use std::io::{self, Write};

use ovstorage_plugin::ConfigValue;
use support::{FakeStorageObjects, deployment_with_objects};

#[tokio::main(worker_threads = 2)]
async fn main() {
    let objects = FakeStorageObjects::identity_fixture(false);
    let config = deployment_with_objects(objects.clone()).await;
    let ConfigValue::String(endpoint) = &config["address"] else {
        panic!("expected a gRPC endpoint");
    };
    println!("{endpoint} {}object", support::ROOT);
    io::stdout().flush().unwrap();
    let mut count = String::new();
    io::stdin().read_line(&mut count).unwrap();
    let before = objects.snapshot();
    objects.shed_next(count.trim().parse().expect("number of requests to shed"));
    println!("ready");
    io::stdout().flush().unwrap();
    io::copy(&mut io::stdin().lock(), &mut io::sink()).unwrap();
    let after = objects.snapshot();
    println!(
        "{} {}",
        after.read_from_address_calls - before.read_from_address_calls,
        after.stat_calls - before.stat_calls
    );
}
