// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

pub fn status_with_timeout(
    command: &mut std::process::Command,
) -> Result<std::process::ExitStatus, String> {
    eprintln!("running {command:?}");
    let mut child = command
        .spawn()
        .map_err(|error| format!("failed to launch {command:?}: {error}"))?;
    let timeout = std::time::Duration::from_secs(120);
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if std::time::Instant::now() < deadline => {
                std::thread::sleep(std::time::Duration::from_millis(50));
            }
            result => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(match result {
                    Err(error) => format!("failed to poll {command:?}: {error}"),
                    _ => format!("{command:?} hung for {}s", timeout.as_secs()),
                });
            }
        }
    }
}
