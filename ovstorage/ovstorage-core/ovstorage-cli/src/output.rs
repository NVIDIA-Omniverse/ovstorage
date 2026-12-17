// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! CLI stdout policy: an early-closing reader is a successful, quiet exit.
//!
//! These macros shadow the standard print macros in command modules, so
//! formatted output and streamed reads use the same writer on every platform.
//! Other I/O errors retain their usual handling; stderr is independent.

use std::fmt;
use std::io::{self, Write};

macro_rules! print {
    ($($arg:tt)*) => {
        $crate::output::print(format_args!($($arg)*))
    };
}

macro_rules! println {
    () => {
        print!("\n")
    };
    ($($arg:tt)*) => {
        print!("{}\n", format_args!($($arg)*))
    };
}

pub(crate) fn print(args: fmt::Arguments<'_>) {
    // libtest captures the standard print macros, not direct stdout writes.
    if cfg!(test) {
        std::print!("{args}");
    } else {
        stdout().write_fmt(args).expect("failed printing to stdout");
    }
}

pub(crate) fn stdout() -> impl Write {
    QuietPipe(io::stdout().lock())
}

struct QuietPipe<W>(W);

impl<W: Write> Write for QuietPipe<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        exit_on_broken_pipe(self.0.write(buf))
    }

    fn flush(&mut self) -> io::Result<()> {
        exit_on_broken_pipe(self.0.flush())
    }
}

fn exit_on_broken_pipe<T>(result: io::Result<T>) -> io::Result<T> {
    if let Err(error) = &result
        && error.kind() == io::ErrorKind::BrokenPipe
    {
        std::process::exit(0);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writer_preserves_bytes() {
        let mut writer = QuietPipe(Vec::new());
        writer.write_all(b"abc\0\xff").unwrap();
        writer.write_fmt(format_args!("{}\n", 42)).unwrap();
        writer.flush().unwrap();
        assert_eq!(writer.0, b"abc\0\xff42\n");
    }

    #[test]
    fn errors_other_than_broken_pipe_are_preserved() {
        struct FailingWriter;
        impl Write for FailingWriter {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            }

            fn flush(&mut self) -> io::Result<()> {
                Err(io::Error::from(io::ErrorKind::WriteZero))
            }
        }

        let mut writer = QuietPipe(FailingWriter);
        assert_eq!(
            writer.write_all(b"abc").unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert_eq!(writer.flush().unwrap_err().kind(), io::ErrorKind::WriteZero);
    }
}
