//! Clean-room pure-Rust AWS Signature Version 4 (`HMAC-SHA256`) presigner for R2/S3 mirrors.

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use thiserror::Error;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

/// Hard cap on presigned mirror URL lifetime (`1 h`).
pub const MAX_PRESIGN_EXPIRES_SECS: u32 = 3_600;

/// Inputs for signing a read-only `GET` presigned URL for Cloudflare R2 or S3.
pub struct SigV4PresignRequest<'a> {
    pub host: &'a str,
    pub path: &'a str,
    pub region: &'a str,
    pub service: &'a str,
    pub access_key_id: &'a str,
    pub secret_access_key: &'a Zeroizing<String>,
    pub amz_date: &'a str,
    pub expires_secs: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum SigV4Error {
    #[error("expires_secs must be within 1..={MAX_PRESIGN_EXPIRES_SECS}")]
    InvalidExpiry,
    #[error("invalid SigV4 field '{field}'")]
    InvalidField { field: &'static str },
}

fn hmac_sha256(key: &[u8], msg: &[u8]) -> Result<[u8; 32], SigV4Error> {
    let mut mac =
        HmacSha256::new_from_slice(key).map_err(|_| SigV4Error::InvalidField { field: "key" })?;
    mac.update(msg);
    Ok(mac.finalize().into_bytes().into())
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn uri_encode_query_value(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            let _ = std::fmt::Write::write_fmt(&mut out, format_args!("{b:02X}"));
        }
    }
    out
}

const MAX_HOST_BYTES: usize = 255;
const MAX_PATH_BYTES: usize = 2_048;
const MAX_SCOPE_TOKEN_BYTES: usize = 64;
const MAX_ACCESS_KEY_BYTES: usize = 128;
const MAX_SECRET_KEY_BYTES: usize = 256;

fn is_valid_host_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && !label.starts_with('-')
        && !label.ends_with('-')
        && label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn is_public_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_broadcast()
        && !ip.is_documentation()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && o[0] != 0
        && !(o[0] == 100 && (64..=127).contains(&o[1]))
        && !(o[0] == 192 && o[1] == 0 && o[2] == 0)
        && !(o[0] == 198 && matches!(o[1], 18 | 19))
        && o[0] < 240
}

fn is_valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > MAX_HOST_BYTES || !host.bytes().all(|b| b.is_ascii_graphic())
    {
        return false;
    }
    let name = match host.split_once(':') {
        Some((h, port_str)) => {
            if port_str.is_empty()
                || port_str.starts_with('0')
                || !port_str.bytes().all(|b| b.is_ascii_digit())
                || port_str.parse::<u16>().is_err()
            {
                return false;
            }
            h
        }
        None => host,
    };
    if name.is_empty() || name.starts_with('.') || name.ends_with('.') {
        return false;
    }
    if let Ok(v4) = name.parse::<std::net::Ipv4Addr>() {
        return is_public_ipv4(v4);
    }
    let lower = name.to_ascii_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".home.arpa")
        || !lower.contains('.')
    {
        return false;
    }
    let mut last_label = "";
    for label in name.split('.') {
        if !is_valid_host_label(label) {
            return false;
        }
        last_label = label;
    }
    !last_label.bytes().all(|b| b.is_ascii_digit())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_valid_path(path: &str) -> bool {
    if !path.starts_with('/')
        || path.len() > MAX_PATH_BYTES
        || path.contains("//")
        || !path
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'?' | b'#' | b'\\'))
        || path.split('/').any(|seg| seg == "." || seg == "..")
    {
        return false;
    }
    let bytes = path.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let (Some(&hi_b), Some(&lo_b)) = (bytes.get(i + 1), bytes.get(i + 2)) else {
                return false;
            };
            let (Some(hi), Some(lo)) = (hex_nibble(hi_b), hex_nibble(lo_b)) else {
                return false;
            };
            let decoded = (hi << 4) | lo;
            if matches!(decoded, 0 | b'.' | b'/' | b'\\') {
                return false;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    true
}

fn is_valid_scope_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_SCOPE_TOKEN_BYTES
        && !token.starts_with('-')
        && !token.ends_with('-')
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn is_valid_access_key_id(key_id: &str) -> bool {
    !key_id.is_empty()
        && key_id.len() <= MAX_ACCESS_KEY_BYTES
        && key_id.bytes().all(|b| b.is_ascii_graphic() && b != b'/')
}

fn is_valid_secret_access_key(secret: &str) -> bool {
    !secret.is_empty()
        && secret.len() <= MAX_SECRET_KEY_BYTES
        && secret.bytes().all(|b| b.is_ascii_graphic())
}

fn days_in_month(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

fn is_valid_amz_date(raw: &str) -> bool {
    let b = raw.as_bytes();
    if b.len() != 16
        || !b[..8].iter().all(u8::is_ascii_digit)
        || b[8] != b'T'
        || !b[9..15].iter().all(u8::is_ascii_digit)
        || b[15] != b'Z'
    {
        return false;
    }
    let (Ok(year), Ok(month), Ok(day), Ok(hour), Ok(minute), Ok(second)) = (
        raw[0..4].parse::<u16>(),
        raw[4..6].parse::<u8>(),
        raw[6..8].parse::<u8>(),
        raw[9..11].parse::<u8>(),
        raw[11..13].parse::<u8>(),
        raw[13..15].parse::<u8>(),
    ) else {
        return false;
    };
    let max_day = days_in_month(year, month);
    (1970..=9999).contains(&year)
        && max_day > 0
        && (1..=max_day).contains(&day)
        && hour <= 23
        && minute <= 59
        && second <= 59
}

/// Generates a deterministic SigV4 presigned `https://` `GET` URL (`UNSIGNED-PAYLOAD`).
pub fn presign_r2_get_url(req: &SigV4PresignRequest<'_>) -> Result<String, SigV4Error> {
    if req.expires_secs == 0 || req.expires_secs > MAX_PRESIGN_EXPIRES_SECS {
        return Err(SigV4Error::InvalidExpiry);
    }
    if !is_valid_host(req.host) {
        return Err(SigV4Error::InvalidField { field: "host" });
    }
    if !is_valid_path(req.path) {
        return Err(SigV4Error::InvalidField { field: "path" });
    }
    if !is_valid_scope_token(req.region) {
        return Err(SigV4Error::InvalidField { field: "region" });
    }
    if !is_valid_scope_token(req.service) {
        return Err(SigV4Error::InvalidField { field: "service" });
    }
    if !is_valid_access_key_id(req.access_key_id) {
        return Err(SigV4Error::InvalidField {
            field: "access_key_id",
        });
    }
    if !is_valid_secret_access_key(req.secret_access_key.as_str()) {
        return Err(SigV4Error::InvalidField {
            field: "secret_access_key",
        });
    }
    if !is_valid_amz_date(req.amz_date) {
        return Err(SigV4Error::InvalidField { field: "amz_date" });
    }
    let host_lower = req.host.to_ascii_lowercase();
    let date_stamp = &req.amz_date[..8];
    let scope = format!("{date_stamp}/{}/{}/aws4_request", req.region, req.service);
    let credential = format!("{}/{scope}", req.access_key_id);
    let canonical_query = format!(
        "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={}&X-Amz-Date={}&X-Amz-Expires={}&X-Amz-SignedHeaders=host",
        uri_encode_query_value(&credential),
        req.amz_date,
        req.expires_secs
    );
    let canonical_request = format!(
        "GET\n{}\n{}\nhost:{}\n\nhost\nUNSIGNED-PAYLOAD",
        req.path, canonical_query, host_lower
    );
    let req_hash = hex_lower(&Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        req.amz_date, scope, req_hash
    );

    let k_secret = Zeroizing::new(format!("AWS4{}", req.secret_access_key.as_str()));
    let k_date = Zeroizing::new(hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes())?);
    let k_region = Zeroizing::new(hmac_sha256(k_date.as_slice(), req.region.as_bytes())?);
    let k_service = Zeroizing::new(hmac_sha256(k_region.as_slice(), req.service.as_bytes())?);
    let k_signing = Zeroizing::new(hmac_sha256(k_service.as_slice(), b"aws4_request")?);
    let signature = hex_lower(&hmac_sha256(
        k_signing.as_slice(),
        string_to_sign.as_bytes(),
    )?);

    Ok(format!(
        "https://{}{}?{}&X-Amz-Signature={}",
        host_lower, req.path, canonical_query, signature
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presign_rejects_multibyte_and_malformed_amz_date_without_panic() {
        let secret = Zeroizing::new("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned());
        // 16 UTF-8 bytes ending in 'Z' where byte offset 8 splits a 4-byte character.
        let multibyte_16 = "aaaaaaa\u{1F389}aaaaZ";
        assert_eq!(multibyte_16.len(), 16);
        let req_utf8 = SigV4PresignRequest {
            host: "r2.example.invalid",
            path: "/objects/model.bin",
            region: "auto",
            service: "s3",
            access_key_id: "AKIAEXAMPLE",
            secret_access_key: &secret,
            amz_date: multibyte_16,
            expires_secs: 300,
        };
        assert_eq!(
            presign_r2_get_url(&req_utf8),
            Err(SigV4Error::InvalidField { field: "amz_date" })
        );

        let req_injected = SigV4PresignRequest {
            amz_date: "20260101\nX-Bad!Z",
            ..req_utf8
        };
        assert_eq!(
            presign_r2_get_url(&req_injected),
            Err(SigV4Error::InvalidField { field: "amz_date" })
        );

        let req_ok = SigV4PresignRequest {
            amz_date: "20261224T120000Z",
            ..req_utf8
        };
        assert!(presign_r2_get_url(&req_ok).is_ok());
    }

    #[test]
    fn presign_validates_credentials_scope_host_path_and_calendar_dates() {
        let secret = Zeroizing::new("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY".to_owned());
        let base = SigV4PresignRequest {
            host: "bucket.r2.cloudflarestorage.com:443",
            path: "/objects/v1/model%20file.bin",
            region: "us-east-1",
            service: "s3",
            access_key_id: "AKIAIOSFODNN7EXAMPLE",
            secret_access_key: &secret,
            amz_date: "20240229T235959Z",
            expires_secs: 300,
        };
        assert!(presign_r2_get_url(&base).is_ok());

        for bad_host in [
            "",
            ".example.com",
            "example.com.",
            "a..b.com",
            "-bad.example.com",
            "example.com#frag",
            "example.com\\path",
            "example.com:0",
            "example.com:0443",
            "example.com:70000",
            "example.com\u{200B}",
            "localhost",
            "sub.localhost",
            "box.local",
            "meta.internal",
            "nas.home.arpa",
            "127.0.0.1",
            "169.254.169.254",
            "10.0.0.1",
            "127.1",
            "0177.0.0.1",
            "169.254.43518",
        ] {
            let req = SigV4PresignRequest {
                host: bad_host,
                ..base
            };
            assert_eq!(
                presign_r2_get_url(&req),
                Err(SigV4Error::InvalidField { field: "host" }),
                "host should be rejected: {bad_host:?}"
            );
        }

        for bad_path in [
            "objects/model.bin",
            "/objects/../secret",
            "/objects/./model.bin",
            "/objects//model.bin",
            "/objects/model\\file",
            "/objects/%2e%2e/secret",
            "/objects/%2fsecret",
            "/objects/%5csecret",
            "/objects/%00null",
            "/objects/%ZZbad",
            "/objects/\tbad",
            "/objects/\u{202E}bad",
        ] {
            let req = SigV4PresignRequest {
                path: bad_path,
                ..base
            };
            assert_eq!(
                presign_r2_get_url(&req),
                Err(SigV4Error::InvalidField { field: "path" }),
                "path should be rejected: {bad_path:?}"
            );
        }

        for bad_region in ["", "auto/s3", "us east", "-auto", "auto\ns3"] {
            let req = SigV4PresignRequest {
                region: bad_region,
                ..base
            };
            assert_eq!(
                presign_r2_get_url(&req),
                Err(SigV4Error::InvalidField { field: "region" })
            );
        }

        for bad_service in ["", "s3/aws4_request", "s3\r\n", "-s3"] {
            let req = SigV4PresignRequest {
                service: bad_service,
                ..base
            };
            assert_eq!(
                presign_r2_get_url(&req),
                Err(SigV4Error::InvalidField { field: "service" })
            );
        }

        for bad_ak in ["", "AKIA/SLASH", "AKIA SPACE", "AKIA\nNEWLINE"] {
            let req = SigV4PresignRequest {
                access_key_id: bad_ak,
                ..base
            };
            assert_eq!(
                presign_r2_get_url(&req),
                Err(SigV4Error::InvalidField {
                    field: "access_key_id"
                })
            );
        }

        for bad_sk in ["", "   ", "secret with space", "secret\nkey"] {
            let sk = Zeroizing::new(bad_sk.to_owned());
            let req = SigV4PresignRequest {
                secret_access_key: &sk,
                ..base
            };
            assert_eq!(
                presign_r2_get_url(&req),
                Err(SigV4Error::InvalidField {
                    field: "secret_access_key"
                })
            );
        }

        for bad_date in [
            "19691231T235959Z",
            "20260001T000000Z",
            "20261301T000000Z",
            "20260229T000000Z",
            "20260431T000000Z",
            "20260101T240000Z",
            "20260101T006000Z",
            "20260101T000060Z",
        ] {
            let req = SigV4PresignRequest {
                amz_date: bad_date,
                ..base
            };
            assert_eq!(
                presign_r2_get_url(&req),
                Err(SigV4Error::InvalidField { field: "amz_date" }),
                "date should be rejected: {bad_date:?}"
            );
        }

        let upper_host = SigV4PresignRequest {
            host: "Bucket.R2.CloudflareStorage.COM:443",
            ..base
        };
        assert_eq!(
            presign_r2_get_url(&upper_host),
            presign_r2_get_url(&base),
            "SigV4 must canonicalize host to lowercase"
        );
    }
}
