// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Resource identity across successive HTTP range requests and redirect renewals.

use std::collections::HashMap;

use url::Url;

use crate::ReadRedirect;

/// Compare settled HTTP resources, allowing authentication fields to rotate only
/// when both URLs use the signing format of the HTTPS storage endpoint.
pub fn same_http_resource(first: &Url, replay: &Url) -> bool {
    same_resource(first, replay, None)
}

/// Compare two producer-issued S3 grants, including S3-compatible endpoints
/// with private hostnames, HTTP, or custom ports. The caller establishes the
/// S3 protocol and request scope for both grants.
pub fn same_s3_resource(first: &Url, replay: &Url) -> bool {
    Presign::S3.same_resource(first, replay)
}

fn same_resource(first: &Url, replay: &Url, producer_format: Option<Presign>) -> bool {
    use url::Position;
    if first[..Position::AfterPath] != replay[..Position::AfterPath] {
        return false;
    }
    if first.query() == replay.query() {
        return true;
    }
    let Some(format) = producer_format.or_else(|| {
        [Presign::S3, Presign::Gcs, Presign::AzureBlob]
            .into_iter()
            .find(|format| format.owns_endpoint(first))
    }) else {
        return false;
    };
    // A custom S3 gateway can select the bucket namespace by signing account.
    let pin_s3_access_key = format == Presign::S3 && !format.owns_endpoint(first);
    let selectors = |query| presign_selectors(str::split(query, '&'), &format, pin_s3_access_key);
    let Some(expected) = first.query().and_then(selectors) else {
        return false;
    };
    replay
        .query()
        .and_then(selectors)
        .is_some_and(|actual| expected == actual)
}

/// V4 signs with a principal scoped to a date, region and service. Recognize
/// the complete scope before interpreting a direct alias's query as a credential.
fn has_v4_scope(credential: &str, service: &str, terminator: &str) -> bool {
    let decoded = credential.replace("%2F", "/").replace("%2f", "/");
    let mut fields = decoded.split('/');
    let nonempty = |value: &str| !value.is_empty();
    fields.next().is_some_and(nonempty)
        && fields
            .next()
            .is_some_and(|date| date.len() == 8 && date.bytes().all(|byte| byte.is_ascii_digit()))
        && fields.next().is_some_and(nonempty)
        && fields.next() == Some(service)
        && fields.next() == Some(terminator)
        && fields.next().is_none()
}

/// Storage signing protocol identified by a redirect producer or a public endpoint.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Presign {
    S3,
    Gcs,
    AzureBlob,
}

impl Presign {
    /// A storage producer identifies its protocol even when a key is unversioned.
    pub fn for_redirect(redirect: &ReadRedirect) -> Option<Self> {
        let header = redirect.response_parsing.version_header.as_deref()?;
        [
            ("x-amz-version-id", Self::S3),
            ("x-goog-generation", Self::Gcs),
            ("x-ms-version-id", Self::AzureBlob),
        ]
        .into_iter()
        .find_map(|(name, format)| header.eq_ignore_ascii_case(name).then_some(format))
    }

    /// Compare request-scoped grants from the same producer on its configured endpoint.
    pub fn same_resource(self, first: &Url, replay: &Url) -> bool {
        matches!(first.scheme(), "http" | "https") && same_resource(first, replay, Some(self))
    }

    /// Whether the URL uses the provider's known HTTPS storage authority.
    pub fn owns_endpoint(&self, url: &Url) -> bool {
        let Some(host) = url.domain() else {
            return false;
        };
        if url.scheme() != "https" || url.port().is_some() {
            return false;
        }
        match self {
            Self::S3 => {
                if host == "r2.cloudflarestorage.com" || host.ends_with(".r2.cloudflarestorage.com")
                {
                    return true;
                }
                let Some(service) = host
                    .strip_suffix(".amazonaws.com")
                    .or_else(|| host.strip_suffix(".amazonaws.com.cn"))
                else {
                    return false;
                };
                let mut labels = service.rsplit('.');
                let last = labels.next().unwrap_or_default();
                if last == "s3"
                    || last == "s3-accelerate"
                    || host.ends_with(".s3-accelerate.dualstack.amazonaws.com")
                {
                    return true;
                }
                if let Some(region) = last.strip_prefix("s3-") {
                    return aws_region(region);
                }
                let mut service = labels.next();
                if service == Some("dualstack") {
                    service = labels.next();
                }
                service == Some("s3") && aws_region(last)
            }
            Self::Gcs => {
                host == "storage.googleapis.com" || host.ends_with(".storage.googleapis.com")
            }
            Self::AzureBlob => [
                ".blob.core.windows.net",
                ".blob.core.chinacloudapi.cn",
                ".blob.core.usgovcloudapi.net",
                ".blob.core.cloudapi.de",
            ]
            .iter()
            .any(|suffix| {
                host.strip_suffix(suffix).is_some_and(|prefix| {
                    let account = prefix.strip_suffix(".privatelink").unwrap_or(prefix);
                    !account.is_empty() && !account.contains('.')
                })
            }),
        }
    }
}

fn aws_region(value: &str) -> bool {
    let Some((area, rest)) = value.split_once('-') else {
        return false;
    };
    let Some((name, number)) = rest.rsplit_once('-') else {
        return false;
    };
    area.len() == 2
        && area.bytes().all(|b| b.is_ascii_lowercase())
        && name
            .split('-')
            .all(|word| !word.is_empty() && word.bytes().all(|b| b.is_ascii_lowercase()))
        && !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit())
}

fn presign_selectors<'a>(
    pairs: impl Iterator<Item = &'a str> + Clone,
    format: &Presign,
    pin_s3_access_key: bool,
) -> Option<(Option<&'a str>, Vec<&'a str>)> {
    const S3: &[&str] = &[
        "X-Amz-Signature",
        "X-Amz-Date",
        "X-Amz-Expires",
        "X-Amz-Credential",
        "X-Amz-Security-Token",
    ];
    const GCS: &[&str] = &[
        "X-Goog-Signature",
        "X-Goog-Date",
        "X-Goog-Expires",
        "X-Goog-Algorithm",
        "X-Goog-SignedHeaders",
    ];
    const BLOB: &[&str] = &["sig", "sv", "st", "se", "sp", "spr"];

    // Only singleton, nonempty fields can identify or renew a grant. Index
    // the known names once so filtering repeated fields never rescans the URL.
    let mut fields = HashMap::new();
    for (key, value) in pairs.clone().filter_map(|pair| pair.split_once('=')) {
        if S3.contains(&key)
            || GCS.contains(&key)
            || BLOB.contains(&key)
            || matches!(
                key,
                "X-Amz-Algorithm" | "X-Amz-SignedHeaders" | "X-Goog-Credential" | "sr"
            )
        {
            fields
                .entry(key)
                .and_modify(|single| *single = "")
                .or_insert(value);
        }
    }
    let field = |name: &str| fields.get(name).copied().filter(|value| !value.is_empty());
    let scope_start = |value: &str| {
        ["/", "%2F", "%2f"]
            .into_iter()
            .filter_map(|separator| value.find(separator))
            .min()
    };
    let s3 = field("X-Amz-Algorithm") == Some("AWS4-HMAC-SHA256")
        && field("X-Amz-Credential").is_some_and(|v| has_v4_scope(v, "s3", "aws4_request"))
        && [
            "X-Amz-Date",
            "X-Amz-Expires",
            "X-Amz-SignedHeaders",
            "X-Amz-Signature",
        ]
        .iter()
        .all(|name| field(name).is_some());
    let gcs = matches!(
        field("X-Goog-Algorithm"),
        Some("GOOG4-RSA-SHA256" | "GOOG4-HMAC-SHA256")
    ) && field("X-Goog-Credential")
        .is_some_and(|v| has_v4_scope(v, "storage", "goog4_request"))
        && [
            "X-Goog-Date",
            "X-Goog-Expires",
            "X-Goog-SignedHeaders",
            "X-Goog-Signature",
        ]
        .iter()
        .all(|name| field(name).is_some());
    let blob = field("sig").is_some() && field("sv").is_some() && field("sr") == Some("b");
    let signing_keys = match (format, s3, gcs, blob) {
        (Presign::S3, true, false, false) => S3,
        (Presign::Gcs, false, true, false) => GCS,
        (Presign::AzureBlob, false, false, true) => BLOB,
        _ => return None,
    };
    // Compare the access key independently of the credential's position and daily scope.
    let access_key = if pin_s3_access_key {
        let credential = field("X-Amz-Credential")?;
        Some(&credential[..scope_start(credential)?])
    } else {
        None
    };
    // Preserve the spelling and order of selectors, including duplicate or
    // percent-encoded query fields. Only the resource comparison is filtered.
    let selectors = pairs
        .filter_map(|pair| {
            let Some((key, value)) = pair.split_once('=') else {
                return Some(pair);
            };
            if signing_keys.contains(&key) && field(key).is_some() {
                return None;
            }
            if *format == Presign::Gcs
                && key == "X-Goog-Credential"
                && let Some(index) = scope_start(value)
            {
                // V4 credentials name the principal before the first slash.
                return Some(&pair[..key.len() + 1 + index]);
            }
            Some(pair)
        })
        .collect();
    Some((access_key, selectors))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn different_signing_formats_cannot_share_wire_validators() {
        let common = "https://s3.amazonaws.com/key?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-SignedHeaders=host&sr=b&versionId=7";
        let s3 = Url::parse(&format!(
            "{common}&X-Amz-Credential=key%2F20260101%2Fregion%2Fs3%2Faws4_request\
             &X-Amz-Date=20260101T000000Z&X-Amz-Expires=60&X-Amz-Signature=old"
        ))
        .unwrap();
        let azure = Url::parse(&format!("{common}&sv=2023-11-03&sig=new")).unwrap();
        let unsigned = Url::parse(common).unwrap();
        // All three URLs have identical selectors once their respective signing
        // fields are removed. Only a pair using the same format can rotate them.
        assert!(!same_http_resource(&s3, &azure));
        assert!(!same_http_resource(&s3, &unsigned));
        assert!(!same_http_resource(&unsigned, &azure));

        let mixed = format!("{s3}&sv=2023-11-03&sig=azure");
        let renewed = mixed.replace("X-Amz-Signature=old", "X-Amz-Signature=new");
        assert!(!same_http_resource(
            &Url::parse(&mixed).unwrap(),
            &Url::parse(&renewed).unwrap()
        ));
    }

    #[test]
    fn repeated_optional_signing_fields_preserve_exact_selectors_with_linear_work() {
        for (format, base, signature, optional) in [
            (
                Presign::S3,
                "https://bucket.s3.amazonaws.com/key?X-Amz-Algorithm=AWS4-HMAC-SHA256\
              &X-Amz-Credential=reader%2F20260101%2Fregion%2Fs3%2Faws4_request\
              &X-Amz-Date=20260101T000000Z&X-Amz-Expires=60&X-Amz-SignedHeaders=host",
                "X-Amz-Signature",
                "X-Amz-Security-Token",
            ),
            (
                Presign::AzureBlob,
                "https://account.blob.core.windows.net/key?sv=2023-11-03&sr=b",
                "sig",
                "st",
            ),
        ] {
            let grant = |sig, suffix: &str| {
                Url::parse(&format!("{base}&{signature}={sig}&{suffix}")).unwrap()
            };
            let signed = grant("old", "id=1");
            let optional_pair = format!("{optional}=b");
            for size in [16, 64, 256] {
                // Each repeated optional field follows a growing prefix of ordinary selectors.
                let pairs = signed
                    .query()
                    .unwrap()
                    .split('&')
                    .chain(std::iter::repeat_n("id=1", size))
                    .chain(std::iter::repeat_n(optional_pair.as_str(), size));
                let length = pairs.clone().count();
                let visits = std::cell::Cell::new(0);
                let counted = pairs.inspect(|_| visits.set(visits.get() + 1));
                assert!(presign_selectors(counted, &format, false).is_some());
                assert!(
                    (length..=2 * length).contains(&visits.get()),
                    "{length} query fields required {} visits",
                    visits.get()
                );
            }
            let suffix = format!("{optional}=%2b&id=1&{optional}=b");
            let first = grant("old", &suffix);
            let renewed = grant("new", &suffix);
            assert!(same_http_resource(&first, &renewed));
            for changed in [
                format!("{optional}=b&id=1&{optional}=%2b"),
                format!("{optional}=%2b&{optional}=b&id=1"),
                format!("{optional}=%2B&id=1&{optional}=b"),
                format!("{optional}=%2b&id=1"),
            ] {
                assert!(!same_http_resource(&first, &grant("new", &changed)));
            }
            let mut custom = first;
            let mut custom_renewed = renewed;
            custom.set_host(Some("download.example.org")).unwrap();
            custom_renewed
                .set_host(Some("download.example.org"))
                .unwrap();
            assert!(!same_http_resource(&custom, &custom_renewed));
            assert_eq!(
                same_s3_resource(&custom, &custom_renewed),
                format == Presign::S3
            );
        }
    }

    #[test]
    fn direct_resource_comparison_preserves_opaque_queries_and_object_selectors() {
        let signed = "key?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-SignedHeaders=host\
                      &X-Amz-Credential=alice%2F20260101%2Fus-east-1%2Fs3%2Faws4_request\
                      &X-Amz-Security-Token=old&X-Amz-Date=20260101T000000Z&X-Amz-Expires=300&X-Amz-Signature=x&id=%2b&id=a";
        let url = |target: &str| {
            Url::parse(&format!(
                "https://bucket.s3.us-east-1.amazonaws.com/{target}"
            ))
            .unwrap()
        };
        for (first, replay) in [
            ("key?sig=old", "key?sig=new"),
            ("key?X-Amz-Signature=x", "key?X-Amz-Signature=y"),
            (
                "key?X-Amz-Credential=id%2Faws4_request&X-Amz-Signature=x",
                "key?X-Amz-Credential=id%2Faws4_request&X-Amz-Signature=y",
            ),
            ("key?X-Goog-Date=x", "key?X-Goog-Date=y"),
            ("key?sv=x&sig=y&sr=b", "key?sr=b"),
        ] {
            assert!(!same_http_resource(&url(first), &url(replay)));
        }
        for changed in [
            signed.replace("AWS4-HMAC-SHA256", "custom"),
            signed.replace("s3%2Faws4_request", "other%2Faws4_request"),
            signed.replace("key?", "other?"),
            signed.replace("%2b", "%2B"),
            signed.replace("id=%2b&id=a", "id=a&id=%2b"),
        ] {
            assert!(!same_http_resource(&url(signed), &url(&changed)));
        }
        assert!(same_http_resource(
            &url(signed),
            &url(&signed.replace("alice", "bob").replace("old", "new"))
        ));
        assert!(same_http_resource(
            &url(signed),
            &url(&format!("{signed}#fragment"))
        ));
    }

    #[test]
    fn renewed_s3_presigns_preserve_the_object_version_and_custom_endpoint_signer() {
        let grant = |endpoint: &str, day: &str, access_key: &str, version: &str| {
            let credential =
                format!("X-Amz-Credential={access_key}%2F{day}%2Fus-east-1%2Fs3%2Faws4_request");
            // The signer may place the credential anywhere in the query.
            let resource = if day == "20260101" {
                format!("versionId={version}&{credential}")
            } else {
                format!("{credential}&versionId={version}")
            };
            Url::parse(&format!(
                "{endpoint}/key?{resource}\
                 &X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-SignedHeaders=host\
                 &X-Amz-Date={day}T000000Z&X-Amz-Expires=300\
                 &X-Amz-Security-Token=token-{day}&X-Amz-Signature=signature-{day}"
            ))
            .unwrap()
        };
        for (endpoint, provider_https) in [
            ("https://bucket.s3-accelerate.dualstack.amazonaws.com", true),
            ("http://minio.test:9000/bucket", false),
        ] {
            let original = grant(endpoint, "20260101", "reader", "7");
            let fresh = grant(endpoint, "20260102", "reader", "7");
            let other_version = grant(endpoint, "20260102", "reader", "8");
            let other_signer = grant(endpoint, "20260102", "other", "7");
            assert!(same_s3_resource(&original, &fresh));
            assert!(!same_s3_resource(&original, &other_version));
            assert_eq!(same_s3_resource(&original, &other_signer), provider_https);
            assert_eq!(same_http_resource(&original, &fresh), provider_https);
            assert!(!same_http_resource(&original, &other_version));
        }
    }

    #[test]
    fn signing_formats_are_specific_to_their_storage_authorities() {
        let endpoint = |host: &str| Url::parse(&format!("https://{host}/object")).unwrap();
        for host in [
            "s3.amazonaws.com",
            "bucket.s3-us-west-2.amazonaws.com",
            "s3.cn-north-1.amazonaws.com.cn",
            "bucket.s3.dualstack.us-gov-east-1.amazonaws.com",
            "account.r2.cloudflarestorage.com",
        ] {
            assert!(Presign::S3.owns_endpoint(&endpoint(host)), "{host}");
        }
        for host in ["storage.googleapis.com", "bucket.storage.googleapis.com"] {
            assert!(Presign::Gcs.owns_endpoint(&endpoint(host)), "{host}");
        }
        for host in [
            "account.blob.core.windows.net",
            "account.privatelink.blob.core.usgovcloudapi.net",
            "account.blob.core.chinacloudapi.cn",
        ] {
            assert!(Presign::AzureBlob.owns_endpoint(&endpoint(host)), "{host}");
        }
        for host in [
            "origin.test",
            "bucket.s3.amazonaws.com.example.org",
            "bucket.s3.execute-api.amazonaws.com",
            "bucket.s3-website-us-east-1.amazonaws.com",
            "compute.googleapis.com",
            "example.windows.net",
            "storage.googleapis.com:8443",
        ] {
            for format in [Presign::S3, Presign::Gcs, Presign::AzureBlob] {
                assert!(!format.owns_endpoint(&endpoint(host)), "{host}");
            }
        }
        assert!(!Presign::S3.owns_endpoint(&Url::parse("http://s3.amazonaws.com/object").unwrap()));
    }
}
