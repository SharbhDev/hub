//! Byte-exact `DSSE` v1.0 PAE and strict RFC 4648 Base64 codec shared with `srx-policy::hub`.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;

const MAX_DSSE_SIGNATURES: usize = 32;
const B64_ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Detached Ed25519 signature entry inside a [`HubDsseEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubDsseSignature {
    pub keyid: String,
    pub sig: String,
}

/// `DSSE` v1.0 envelope carrying an unparsed Base64 payload and detached Ed25519 signatures.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubDsseEnvelope {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<HubDsseSignature>,
}

/// Threshold signing delegation for one `TUF` role.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TufRoleDelegation {
    pub threshold: u8,
    pub key_ids: Vec<String>,
}

/// Errors emitted during `DSSE` envelope decoding or verification.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum DsseError {
    #[error("invalid encoding: {detail}")]
    InvalidEncoding { detail: String },
    #[error("unexpected DSSE payloadType '{actual}', expected '{expected}'")]
    PayloadTypeMismatch { expected: String, actual: String },
    #[error("DSSE signature invalid: {detail}")]
    SignatureInvalid { detail: String },
    #[error("role '{role}' threshold not met: verified {verified} of {required}")]
    ThresholdNotMet {
        role: String,
        verified: usize,
        required: usize,
    },
    #[error("signing key '{key_id}' is revoked")]
    KeyRevoked { key_id: String },
    #[error("key '{key_id}' is not authorized for role '{role}'")]
    CrossClassKeyViolation { key_id: String, role: String },
}

pub(crate) fn is_unsafe_text(s: &str) -> bool {
    s.trim().is_empty()
        || s.trim() != s
        || s.chars().any(|c| {
            c == '\0'
                || c.is_control()
                || matches!(
                    c,
                    '\u{00AD}'
                        | '\u{034F}'
                        | '\u{061C}'
                        | '\u{115F}'..='\u{1160}'
                        | '\u{17B4}'..='\u{17B5}'
                        | '\u{180E}'
                        | '\u{200B}'..='\u{200F}'
                        | '\u{2028}'..='\u{202E}'
                        | '\u{2060}'..='\u{206F}'
                        | '\u{3164}'
                        | '\u{FEFF}'
                        | '\u{FFA0}'
                        | '\u{E0000}'..='\u{E007F}'
                )
        })
}

/// Computes exact `DSSE` v1.0 Pre-Authentication Encoding (`PAE`).
pub fn dsse_pae(payload_type: &str, payload_bytes: &[u8]) -> Vec<u8> {
    let type_len = payload_type.len().to_string();
    let body_len = payload_bytes.len().to_string();
    let total =
        7 + type_len.len() + 1 + payload_type.len() + 1 + body_len.len() + 1 + payload_bytes.len();
    let mut out = Vec::with_capacity(total);
    out.extend_from_slice(b"DSSEv1 ");
    out.extend_from_slice(type_len.as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload_type.as_bytes());
    out.push(b' ');
    out.extend_from_slice(body_len.as_bytes());
    out.push(b' ');
    out.extend_from_slice(payload_bytes);
    out
}

/// Encodes raw bytes with standard RFC 4648 Base64.
pub fn encode_base64(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map(u32::from).unwrap_or(0);
        let b2 = chunk.get(2).copied().map(u32::from).unwrap_or(0);
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHA[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_ALPHA[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_ALPHA[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_ALPHA[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strictly decodes standard RFC 4648 Base64 bounded to `max_bytes`.
pub fn decode_base64_bounded(input: &str, max_bytes: usize) -> Result<Vec<u8>, DsseError> {
    let raw = input.as_bytes();
    if raw.is_empty() || !raw.len().is_multiple_of(4) {
        return Err(DsseError::InvalidEncoding {
            detail: "base64 length must be a positive multiple of 4".to_owned(),
        });
    }
    if raw.len() > max_bytes.div_ceil(3).saturating_mul(4) {
        return Err(DsseError::InvalidEncoding {
            detail: format!("base64 input exceeds {max_bytes} bytes"),
        });
    }
    let mut out = Vec::with_capacity((raw.len() / 4) * 3);
    let mut iter = raw.as_chunks::<4>().0.iter().peekable();
    while let Some(q) = iter.next() {
        let is_last = iter.peek().is_none();
        let v0 = b64_val(q[0]).ok_or_else(|| DsseError::InvalidEncoding {
            detail: "invalid base64 char".to_owned(),
        })?;
        let v1 = b64_val(q[1]).ok_or_else(|| DsseError::InvalidEncoding {
            detail: "invalid base64 char".to_owned(),
        })?;
        if q[2] == b'=' {
            if !is_last || q[3] != b'=' || (v1 & 0x0f) != 0 {
                return Err(DsseError::InvalidEncoding {
                    detail: "invalid base64 padding".to_owned(),
                });
            }
            out.push((v0 << 2) | (v1 >> 4));
        } else if q[3] == b'=' {
            let v2 = b64_val(q[2]).ok_or_else(|| DsseError::InvalidEncoding {
                detail: "invalid base64 char".to_owned(),
            })?;
            if !is_last || (v2 & 0x03) != 0 {
                return Err(DsseError::InvalidEncoding {
                    detail: "invalid base64 padding".to_owned(),
                });
            }
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
        } else {
            let v2 = b64_val(q[2]).ok_or_else(|| DsseError::InvalidEncoding {
                detail: "invalid base64 char".to_owned(),
            })?;
            let v3 = b64_val(q[3]).ok_or_else(|| DsseError::InvalidEncoding {
                detail: "invalid base64 char".to_owned(),
            })?;
            out.push((v0 << 2) | (v1 >> 4));
            out.push((v1 << 4) | (v2 >> 2));
            out.push((v2 << 6) | v3);
        }
    }
    if out.len() > max_bytes {
        return Err(DsseError::InvalidEncoding {
            detail: format!("decoded payload exceeds {max_bytes} bytes"),
        });
    }
    Ok(out)
}

pub(crate) fn decode_hex_32(hex: &str) -> Result<[u8; 32], DsseError> {
    if hex.len() != 64 {
        return Err(DsseError::InvalidEncoding {
            detail: format!("expected 64 lowercase hex chars, got {}", hex.len()),
        });
    }
    let bytes = hex.as_bytes();
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = match bytes[i * 2] {
            b'0'..=b'9' => bytes[i * 2] - b'0',
            b'a'..=b'f' => bytes[i * 2] - b'a' + 10,
            _ => {
                return Err(DsseError::InvalidEncoding {
                    detail: "expected lowercase hex digit".to_owned(),
                });
            }
        };
        let lo = match bytes[i * 2 + 1] {
            b'0'..=b'9' => bytes[i * 2 + 1] - b'0',
            b'a'..=b'f' => bytes[i * 2 + 1] - b'a' + 10,
            _ => {
                return Err(DsseError::InvalidEncoding {
                    detail: "expected lowercase hex digit".to_owned(),
                });
            }
        };
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

/// Signs `payload` under `DSSE` v1.0 PAE using one or more Ed25519 keys.
pub fn sign_dsse_envelope(
    payload_type: &str,
    payload: &[u8],
    signers: &[(&str, &SigningKey)],
) -> Result<HubDsseEnvelope, DsseError> {
    if is_unsafe_text(payload_type) {
        return Err(DsseError::InvalidEncoding {
            detail: "unsafe DSSE payloadType".to_owned(),
        });
    }
    if payload.is_empty() {
        return Err(DsseError::InvalidEncoding {
            detail: "DSSE payload must not be empty".to_owned(),
        });
    }
    if signers.is_empty() || signers.len() > MAX_DSSE_SIGNATURES {
        return Err(DsseError::SignatureInvalid {
            detail: format!("signer count must be 1..={MAX_DSSE_SIGNATURES}"),
        });
    }
    let pae = dsse_pae(payload_type, payload);
    let mut seen = BTreeSet::new();
    let mut signatures = Vec::with_capacity(signers.len());
    for &(key_id, sk) in signers {
        if is_unsafe_text(key_id) || !seen.insert(key_id) {
            return Err(DsseError::SignatureInvalid {
                detail: format!("invalid or duplicate keyid '{key_id}'"),
            });
        }
        let sig = sk.sign(&pae);
        signatures.push(HubDsseSignature {
            keyid: key_id.to_owned(),
            sig: encode_base64(&sig.to_bytes()),
        });
    }
    Ok(HubDsseEnvelope {
        payload_type: payload_type.to_owned(),
        payload: encode_base64(payload),
        signatures,
    })
}

/// Verifies a `DSSE` v1.0 envelope strictly against one `TUF` role delegation.
pub fn verify_dsse_threshold(
    role: &str,
    expected_payload_type: &str,
    envelope: &HubDsseEnvelope,
    keys: &BTreeMap<String, String>,
    delegation: &TufRoleDelegation,
    revoked_keys: &BTreeSet<String>,
    max_payload_bytes: usize,
) -> Result<(Vec<u8>, Vec<String>), DsseError> {
    if envelope.payload_type != expected_payload_type {
        return Err(DsseError::PayloadTypeMismatch {
            expected: expected_payload_type.to_owned(),
            actual: envelope.payload_type.clone(),
        });
    }
    if envelope.signatures.is_empty() || envelope.signatures.len() > MAX_DSSE_SIGNATURES {
        return Err(DsseError::SignatureInvalid {
            detail: format!("signature count must be 1..={MAX_DSSE_SIGNATURES}"),
        });
    }
    if delegation.key_ids.iter().any(|k| is_unsafe_text(k)) {
        return Err(DsseError::SignatureInvalid {
            detail: format!("unsafe delegation keyid for role '{role}'"),
        });
    }
    let allowed: BTreeSet<&str> = delegation.key_ids.iter().map(String::as_str).collect();
    if delegation.threshold == 0 || usize::from(delegation.threshold) > allowed.len() {
        return Err(DsseError::SignatureInvalid {
            detail: format!("invalid threshold for role '{role}'"),
        });
    }
    let payload_bytes = decode_base64_bounded(&envelope.payload, max_payload_bytes)?;
    let pae = dsse_pae(&envelope.payload_type, &payload_bytes);

    let mut seen = BTreeSet::new();
    let mut verified_key_ids = Vec::with_capacity(envelope.signatures.len());
    for entry in &envelope.signatures {
        if is_unsafe_text(&entry.keyid) || !seen.insert(entry.keyid.as_str()) {
            return Err(DsseError::SignatureInvalid {
                detail: format!("invalid or duplicate signature keyid '{}'", entry.keyid),
            });
        }
        if revoked_keys.contains(&entry.keyid) {
            return Err(DsseError::KeyRevoked {
                key_id: entry.keyid.clone(),
            });
        }
        if !allowed.contains(entry.keyid.as_str()) {
            if keys.contains_key(&entry.keyid) {
                return Err(DsseError::CrossClassKeyViolation {
                    key_id: entry.keyid.clone(),
                    role: role.to_owned(),
                });
            }
            return Err(DsseError::SignatureInvalid {
                detail: format!("unknown signer keyid '{}'", entry.keyid),
            });
        }
        let Some(pk_hex) = keys.get(&entry.keyid) else {
            return Err(DsseError::SignatureInvalid {
                detail: format!("missing key '{}'", entry.keyid),
            });
        };
        let pk_bytes = decode_hex_32(pk_hex)?;
        let vk = VerifyingKey::from_bytes(&pk_bytes).map_err(|e| DsseError::SignatureInvalid {
            detail: format!("invalid Ed25519 key '{}': {e}", entry.keyid),
        })?;
        if vk.is_weak() {
            return Err(DsseError::SignatureInvalid {
                detail: format!("weak Ed25519 key '{}'", entry.keyid),
            });
        }
        let sig_bytes = decode_base64_bounded(&entry.sig, 64)?;
        let sig_arr: [u8; 64] = sig_bytes
            .try_into()
            .map_err(|_| DsseError::SignatureInvalid {
                detail: "Ed25519 signature must be 64 bytes".to_owned(),
            })?;
        let sig = Signature::from_bytes(&sig_arr);
        vk.verify_strict(&pae, &sig)
            .map_err(|e| DsseError::SignatureInvalid {
                detail: format!("DSSE signature mismatch for '{}': {e}", entry.keyid),
            })?;
        verified_key_ids.push(entry.keyid.clone());
    }

    if verified_key_ids.len() < usize::from(delegation.threshold) {
        return Err(DsseError::ThresholdNotMet {
            role: role.to_owned(),
            verified: verified_key_ids.len(),
            required: usize::from(delegation.threshold),
        });
    }
    Ok((payload_bytes, verified_key_ids))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_unsafe_payload_type_and_invisible_keyids() {
        let sk = SigningKey::from_bytes(&[3u8; 32]);
        for bad in ["", "   ", " type", "type\u{200B}", "type\u{E0041}"] {
            assert!(matches!(
                sign_dsse_envelope(bad, b"ok", &[("k1", &sk)]),
                Err(DsseError::InvalidEncoding { .. })
            ));
            assert!(matches!(
                sign_dsse_envelope("application/vnd.srx+json", b"ok", &[(bad, &sk)]),
                Err(DsseError::SignatureInvalid { .. })
            ));
        }
    }

    #[test]
    fn rejects_duplicate_delegation_keyids_exceeding_unique_threshold() {
        let sk = SigningKey::from_bytes(&[5u8; 32]);
        let pk_hex: String = sk
            .verifying_key()
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let env = match sign_dsse_envelope("application/vnd.srx+json", b"{}", &[("k1", &sk)]) {
            Ok(e) => e,
            Err(e) => panic!("sign failed: {e}"),
        };
        let mut keys = BTreeMap::new();
        keys.insert("k1".to_owned(), pk_hex);
        let del = TufRoleDelegation {
            threshold: 2,
            key_ids: vec!["k1".to_owned(), "k1".to_owned()],
        };
        let res = verify_dsse_threshold(
            "root",
            "application/vnd.srx+json",
            &env,
            &keys,
            &del,
            &BTreeSet::new(),
            1024,
        );
        assert!(matches!(res, Err(DsseError::SignatureInvalid { .. })));
    }

    #[test]
    fn rejects_weak_ed25519_verifying_key() {
        let sk = SigningKey::from_bytes(&[11u8; 32]);
        let env = match sign_dsse_envelope("application/vnd.srx+json", b"{}", &[("weak", &sk)]) {
            Ok(e) => e,
            Err(e) => panic!("sign failed: {e}"),
        };
        let mut keys = BTreeMap::new();
        keys.insert(
            "weak".to_owned(),
            "0100000000000000000000000000000000000000000000000000000000000000".to_owned(),
        );
        let del = TufRoleDelegation {
            threshold: 1,
            key_ids: vec!["weak".to_owned()],
        };
        let res = verify_dsse_threshold(
            "root",
            "application/vnd.srx+json",
            &env,
            &keys,
            &del,
            &BTreeSet::new(),
            1024,
        );
        assert!(matches!(res, Err(DsseError::SignatureInvalid { .. })));
    }

    #[test]
    fn rejects_empty_payload_hangul_filler_and_unsafe_delegation_keyids() {
        let sk = SigningKey::from_bytes(&[13u8; 32]);
        assert!(matches!(
            sign_dsse_envelope("application/vnd.srx+json", b"", &[("k1", &sk)]),
            Err(DsseError::InvalidEncoding { .. })
        ));
        assert!(matches!(
            sign_dsse_envelope("application/vnd.srx\u{3164}+json", b"{}", &[("k1", &sk)]),
            Err(DsseError::InvalidEncoding { .. })
        ));

        let pk_hex: String = sk
            .verifying_key()
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let env = match sign_dsse_envelope("application/vnd.srx+json", b"{}", &[("k1", &sk)]) {
            Ok(e) => e,
            Err(e) => panic!("sign failed: {e}"),
        };
        let mut keys = BTreeMap::new();
        keys.insert("k1".to_owned(), pk_hex);
        let bad_del = TufRoleDelegation {
            threshold: 1,
            key_ids: vec!["k1".to_owned(), "bad\u{3164}k".to_owned()],
        };
        let res = verify_dsse_threshold(
            "root",
            "application/vnd.srx+json",
            &env,
            &keys,
            &bad_del,
            &BTreeSet::new(),
            1024,
        );
        assert!(matches!(res, Err(DsseError::SignatureInvalid { .. })));
    }
}
