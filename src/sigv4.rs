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

fn is_valid_amz_date(raw: &str) -> bool {
    let b = raw.as_bytes();
    b.len() == 16
        && b[..8].iter().all(u8::is_ascii_digit)
        && b[8] == b'T'
        && b[9..15].iter().all(u8::is_ascii_digit)
        && b[15] == b'Z'
}

/// Generates a deterministic SigV4 presigned `https://` `GET` URL (`UNSIGNED-PAYLOAD`).
pub fn presign_r2_get_url(req: &SigV4PresignRequest<'_>) -> Result<String, SigV4Error> {
    if req.expires_secs == 0 || req.expires_secs > MAX_PRESIGN_EXPIRES_SECS {
        return Err(SigV4Error::InvalidExpiry);
    }
    if req.host.is_empty()
        || req.host.contains(['/', '@', ' ', '?'])
        || req.host.chars().any(char::is_control)
    {
        return Err(SigV4Error::InvalidField { field: "host" });
    }
    if !req.path.starts_with('/')
        || req.path.contains(['?', '#', ' '])
        || req.path.chars().any(char::is_control)
    {
        return Err(SigV4Error::InvalidField { field: "path" });
    }
    if !is_valid_amz_date(req.amz_date) {
        return Err(SigV4Error::InvalidField { field: "amz_date" });
    }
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
        req.path, canonical_query, req.host
    );
    let req_hash = hex_lower(&Sha256::digest(canonical_request.as_bytes()));
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{}\n{}",
        req.amz_date, scope, req_hash
    );

    let k_secret = format!("AWS4{}", req.secret_access_key.as_str());
    let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes())?;
    let k_region = hmac_sha256(&k_date, req.region.as_bytes())?;
    let k_service = hmac_sha256(&k_region, req.service.as_bytes())?;
    let k_signing = hmac_sha256(&k_service, b"aws4_request")?;
    let signature = hex_lower(&hmac_sha256(&k_signing, string_to_sign.as_bytes())?);

    Ok(format!(
        "https://{}{}?{}&X-Amz-Signature={}",
        req.host, req.path, canonical_query, signature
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
}
