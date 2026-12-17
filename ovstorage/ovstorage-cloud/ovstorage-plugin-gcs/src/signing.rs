// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Constant-time RS256 signing with the service-account private key.
//!
//! The GCS plugin is the only workspace crate that performs RSA private-key
//! operations: it RS256-signs its own OAuth JWT assertions (`auth.rs`) and the
//! V4 signed-URL string-to-sign (`sign.rs`). Both run `ring`'s PKCS#1 v1.5 RSA
//! signer, which is constant-time, rather than the `rsa` crate reached through
//! jsonwebtoken's `rust_crypto` backend (RUSTSEC-2023-0071, the Marvin timing
//! side channel). The V4 path is remotely timeable — a client behind the
//! broker or REST gateway chooses the object path and observes latency — so the
//! signer must not leak key bits through timing. See `deny.toml`.

use ovstorage_plugin::{Error, ErrorCode, Result};
use ring::rand::SystemRandom;
use ring::signature::{RSA_PKCS1_SHA256, RsaKeyPair};

use crate::auth::ServiceAccountKey;

/// RS256-sign `message` with `sa`'s RSA private key, returning the raw
/// (non-base64) signature bytes.
pub(crate) fn rs256_sign(sa: &ServiceAccountKey, message: &[u8]) -> Result<Vec<u8>> {
    let key_pair = load_key_pair(sa)?;
    let rng = SystemRandom::new();
    let mut signature = vec![0u8; key_pair.public().modulus_len()];
    key_pair
        .sign(&RSA_PKCS1_SHA256, &rng, message, &mut signature)
        .map_err(|_| {
            Error::new(
                ErrorCode::CredentialUnavailable,
                "GCS service-account RSA signing failed",
            )
        })?;
    Ok(signature)
}

/// Parse the PEM-wrapped PKCS#8 private key GCP issues for service accounts.
/// Errors mirror the two failure modes callers previously reported through
/// jsonwebtoken: a malformed PEM envelope and a key `ring` will not load.
fn load_key_pair(sa: &ServiceAccountKey) -> Result<RsaKeyPair> {
    let parsed = pem::parse(sa.private_key.as_bytes()).map_err(|err| {
        Error::new(
            ErrorCode::CredentialUnavailable,
            format!("GCS service-account private key is not valid PEM: {err}"),
        )
    })?;
    RsaKeyPair::from_pkcs8(parsed.contents()).map_err(|err| {
        Error::new(
            ErrorCode::CredentialUnavailable,
            format!("GCS service-account private key is not a usable PKCS#8 RSA key: {err}"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{RSA_PKCS1_2048_8192_SHA256, UnparsedPublicKey};

    const SYNTHETIC_PEM: &str = include_str!("../tests/synthetic_rsa_pkcs8.pem");

    fn fixture_sa() -> ServiceAccountKey {
        ServiceAccountKey {
            client_email: "tester@example.iam.gserviceaccount.com".into(),
            private_key: SYNTHETIC_PEM.into(),
            token_uri: "https://oauth2.example/token".into(),
            private_key_id: None,
        }
    }

    #[test]
    fn rs256_signature_verifies_against_the_public_key() {
        let sa = fixture_sa();
        let message = b"the message the v4 signer and jwt issuer both sign";
        let signature = rs256_sign(&sa, message).expect("sign");

        // Recover the public key from the same PKCS#8 key pair and confirm the
        // ring-produced PKCS#1 v1.5 signature verifies, proving the signer is a
        // correct drop-in for the previous jsonwebtoken RS256 path.
        let key_pair = load_key_pair(&sa).expect("key pair");
        let public_key =
            UnparsedPublicKey::new(&RSA_PKCS1_2048_8192_SHA256, key_pair.public().as_ref());
        public_key
            .verify(message, &signature)
            .expect("signature verifies");
    }

    #[test]
    fn malformed_pem_reports_credential_unavailable() {
        let mut sa = fixture_sa();
        sa.private_key = "-----BEGIN PRIVATE KEY-----not base64-----END PRIVATE KEY-----".into();
        let err = rs256_sign(&sa, b"x").expect_err("must reject malformed PEM");
        assert_eq!(err.code(), ErrorCode::CredentialUnavailable);
    }
}
