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

/// Generates a deterministic SigV4 presigned `https://` `GET` URL (`UNSIGNED-PAYLOAD`).
pub fn presign_r2_get_url(req: &SigV4PresignRequest<'_>) -> Result<String, SigV4Error> {
    if req.expires_secs == 0 || req.expires_secs > MAX_PRESIGN_EXPIRES_SECS {
        return Err(SigV4Error::InvalidExpiry);
    }
    if req.host.is_empty() || req.host.contains(['/', '@', ' ', '?']) {
        return Err(SigV4Error::InvalidField { field: "host" });
    }
    if !req.path.starts_with('/') || req.path.contains(['?', '#', ' ']) {
        return Err(SigV4Error::InvalidField { field: "path" });
    }
    if req.amz_date.len() != 16 || !req.amz_date.ends_with('Z') {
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
