// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Incremental verification of whole-object HTTP reads.

use ::reqwest::header::HeaderMap;
use base64::{Engine, engine::general_purpose::STANDARD};

use crate::{Error, ErrorCode, ReadStream, Result};

/// Decode an HTTP `Content-MD5` value, the base64 encoding of a 16-byte digest.
pub fn parse_content_md5(raw: &str) -> Option<Vec<u8>> {
    let digest = STANDARD.decode(raw.trim()).ok()?;
    (digest.len() == 16).then_some(digest)
}

/// The digest and expected bytes for an ordered whole-object read.
/// cbindgen:ignore
pub enum StreamingVerifier {
    Inactive,
    Sha256 {
        hasher: sha2::Sha256,
        expected: Vec<u8>,
    },
    Md5 {
        hasher: md5::Md5,
        expected: Vec<u8>,
    },
    /// Castagnoli CRC32C (polynomial 0x1EDC6F41); `expected` is the
    /// 4 big-endian wire bytes.
    Crc32c {
        state: u32,
        expected: Vec<u8>,
    },
}

impl StreamingVerifier {
    /// Select a supported digest from the initial GCS media response.
    /// GCS sends base64 CRC32C (big-endian) or MD5 in repeated or comma-separated fields.
    /// A whole-object `Content-MD5` supplies the digest when neither GCS checksum is usable.
    pub fn for_goog_hash(headers: &HeaderMap) -> Self {
        let expected = |tag, len| {
            let values = headers
                .get_all("x-goog-hash")
                .iter()
                .filter_map(|v| v.to_str().ok());
            goog_hash_values(values, tag).find_map(|value| {
                STANDARD
                    .decode(value)
                    .ok()
                    .filter(|bytes| bytes.len() == len)
            })
        };
        if let Some(expected) = expected("crc32c", 4) {
            Self::Crc32c { state: 0, expected }
        } else if let Some(expected) = expected("md5", 16).or_else(|| {
            let raw = headers.get("content-md5")?.to_str().ok()?;
            parse_content_md5(raw)
        }) {
            Self::Md5 {
                hasher: Default::default(),
                expected,
            }
        } else {
            Self::Inactive
        }
    }

    pub fn update(&mut self, chunk: &[u8]) {
        match self {
            Self::Inactive => {}
            Self::Sha256 { hasher, .. } => {
                use sha2::Digest;
                hasher.update(chunk);
            }
            Self::Md5 { hasher, .. } => {
                use md5::Digest;
                hasher.update(chunk);
            }
            Self::Crc32c { state, .. } => {
                *state = crc32c::crc32c_append(*state, chunk);
            }
        }
    }

    pub fn finalize(self) -> Result<()> {
        match self {
            Self::Inactive => Ok(()),
            Self::Sha256 { hasher, expected } => {
                use sha2::Digest;
                let actual = hasher.finalize();
                if actual.as_slice() == expected.as_slice() {
                    Ok(())
                } else {
                    Err(Error::new(
                        ErrorCode::ContentChecksumMismatch,
                        "streamed body sha256 did not match the upstream content-checksum header",
                    ))
                }
            }
            Self::Md5 { hasher, expected } => {
                use md5::Digest;
                let actual = hasher.finalize();
                if actual.as_slice() == expected.as_slice() {
                    Ok(())
                } else {
                    Err(Error::new(
                        ErrorCode::ContentChecksumMismatch,
                        "streamed body md5 did not match the upstream content-checksum header",
                    ))
                }
            }
            Self::Crc32c { state, expected } => {
                let actual = state.to_be_bytes();
                if actual.as_slice() == expected.as_slice() {
                    Ok(())
                } else {
                    Err(Error::new(
                        ErrorCode::ContentChecksumMismatch,
                        "streamed body crc32c did not match the upstream content-checksum header",
                    ))
                }
            }
        }
    }
}

/// Verify every emitted byte and report a checksum mismatch at EOF.
pub fn verified_stream(mut stream: ReadStream, mut verifier: StreamingVerifier) -> ReadStream {
    use futures::StreamExt;
    if matches!(verifier, StreamingVerifier::Inactive) {
        return stream;
    }
    Box::pin(async_stream::try_stream! {
        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            verifier.update(&chunk);
            yield chunk;
        }
        verifier.finalize()?;
    })
}

/// Find the first tagged checksum across the values of a GCS `x-goog-hash` header.
pub fn goog_hash_value<'a>(values: impl Iterator<Item = &'a str>, tag: &str) -> Option<&'a str> {
    goog_hash_values(values, tag).next()
}

fn goog_hash_values<'a>(
    values: impl Iterator<Item = &'a str>,
    tag: &str,
) -> impl Iterator<Item = &'a str> {
    values
        .flat_map(|value| value.split(','))
        .filter_map(move |item| {
            let (name, checksum) = item.trim().split_once('=')?;
            (name == tag).then_some(checksum)
        })
}
