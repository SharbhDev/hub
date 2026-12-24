//! Manifest content rules of `srx-policy::hub::validate_manifest_contents`, shared by
//! `catalog-check` and the snapshot verifier so the hub signs only manifests clients accept.

use crate::dsse::is_unsafe_text;
use crate::tuf::{
    HUB_MAX_WEIGHT_CHUNKS, HUB_SNAPSHOT_SCHEMA_VERSION, HUB_WEIGHT_CHUNK_BYTES, HubArtifactClass,
    HubError, HubManifest, is_invisible_format, is_valid_sha256_lower,
};

const MAX_MIRROR_URL_BYTES: usize = 2048;
const MAX_MANIFEST_MIRRORS: usize = 16;
const FORBIDDEN_WEIGHT_EXTS: &[&str] = &[".pkl", ".pickle", ".bin", ".pt", ".pth", ".ckpt"];
const ALLOWED_WEIGHT_EXTS: &[&str] = &[".gguf", ".safetensors"];

fn has_unsafe_text(s: &str) -> bool {
    is_unsafe_text(s) || s.chars().any(is_invisible_format)
}

fn is_valid_commit_oid_lower(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_strict_port(port_s: &str) -> bool {
    !port_s.is_empty()
        && port_s.bytes().all(|b| b.is_ascii_digit())
        && port_s.parse::<u16>().is_ok_and(|p| p > 0)
}

fn is_valid_hostname(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && !host.ends_with('.')
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !label.starts_with('-')
                && !label.ends_with('-')
        })
}

/// Returns the lowercase host of a strict `https://` mirror URL, or the reason it is rejected.
fn https_mirror_host(url: &str) -> Result<String, &'static str> {
    if url.is_empty()
        || url.len() > MAX_MIRROR_URL_BYTES
        || url
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || is_invisible_format(c))
    {
        return Err("contains invalid length, whitespace, control, or BiDi characters");
    }
    let Some(rest) = url.strip_prefix("https://") else {
        return Err("must use https:// scheme");
    };
    let (authority, path_part) = match rest.find(['/', '?', '#']) {
        Some(idx) => rest.split_at(idx),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') || authority.contains('\\') {
        return Err("invalid authority or embedded credentials");
    }
    let host = if let Some(h) = authority.strip_prefix('[') {
        let Some((inner, tail)) = h.split_once(']') else {
            return Err("unclosed IPv6 bracket");
        };
        if inner.parse::<std::net::Ipv6Addr>().is_err() {
            return Err("invalid IPv6 literal");
        }
        if !tail.is_empty() && !tail.strip_prefix(':').is_some_and(is_strict_port) {
            return Err("invalid port after IPv6 literal");
        }
        inner
    } else {
        if authority.contains(['[', ']']) {
            return Err("unexpected IPv6 bracket in authority");
        }
        let h = match authority.split_once(':') {
            Some((h, port_s)) if is_strict_port(port_s) => h,
            Some(_) => return Err("invalid port"),
            None => authority,
        };
        if !is_valid_hostname(h) {
            return Err("invalid host");
        }
        h
    };
    let path_only = path_part.split(['?', '#']).next().unwrap_or("");
    if path_part.contains('\\') || path_only.split('/').any(|s| s == "..") {
        return Err("path traversal rejected");
    }
    Ok(host.to_ascii_lowercase())
}

fn is_safe_weight_path(url: &str) -> bool {
    let path_only = url
        .strip_prefix("https://")
        .and_then(|rest| rest.find('/').map(|idx| &rest[idx..]))
        .unwrap_or("/")
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    !FORBIDDEN_WEIGHT_EXTS
        .iter()
        .any(|ext| path_only.ends_with(ext))
        && ALLOWED_WEIGHT_EXTS
            .iter()
            .any(|ext| path_only.ends_with(ext))
}

/// Applies the client manifest content rules: schema version, version text, digests, size,
/// mirror URLs and providers, weight formats, Hugging Face commit pins, and chunk layout.
pub fn validate_manifest_contents(manifest: &HubManifest) -> Result<(), HubError> {
    let invalid = |detail: String| HubError::InvalidManifest {
        id: manifest.id.clone(),
        detail,
    };
    if manifest.schema_version != HUB_SNAPSHOT_SCHEMA_VERSION {
        return Err(invalid(format!(
            "unsupported manifest schema_version {}",
            manifest.schema_version
        )));
    }
    if has_unsafe_text(&manifest.version) {
        return Err(invalid(
            "version is empty or contains unsafe characters".to_owned(),
        ));
    }
    if !is_valid_sha256_lower(&manifest.sha256) {
        return Err(invalid(format!("invalid sha256 '{}'", manifest.sha256)));
    }
    if manifest.byte_size == 0 {
        return Err(invalid("byte_size must not be 0".to_owned()));
    }
    if manifest.mirrors.is_empty() || manifest.mirrors.len() > MAX_MANIFEST_MIRRORS {
        return Err(invalid(format!(
            "manifest must declare 1..={MAX_MANIFEST_MIRRORS} mirrors"
        )));
    }
    let is_weight = manifest.class == HubArtifactClass::ModelWeight;
    for mirror in &manifest.mirrors {
        if has_unsafe_text(&mirror.provider) {
            return Err(invalid(format!(
                "mirror provider for '{}' is empty or contains unsafe characters",
                mirror.url
            )));
        }
        let commit_oid_ok = mirror
            .commit_oid
            .as_deref()
            .is_some_and(is_valid_commit_oid_lower);
        if mirror.commit_oid.is_some() && !commit_oid_ok {
            return Err(invalid(format!("invalid commit_oid for '{}'", mirror.url)));
        }
        let host = https_mirror_host(&mirror.url)
            .map_err(|detail| invalid(format!("invalid mirror URL '{}': {detail}", mirror.url)))?;
        if is_weight {
            if !is_safe_weight_path(&mirror.url) {
                return Err(invalid(format!(
                    "unsafe weight artifact format in URL '{}'",
                    mirror.url
                )));
            }
            let norm_host = host.trim_end_matches('.');
            let is_hugging_face =
                norm_host == "huggingface.co" || norm_host.ends_with(".huggingface.co");
            if is_hugging_face && !commit_oid_ok {
                return Err(invalid(format!(
                    "Hugging Face mirror '{}' must pin a commit_oid",
                    mirror.url
                )));
            }
        }
    }
    if is_weight {
        if manifest.chunk_size == 0 || manifest.chunk_size > HUB_WEIGHT_CHUNK_BYTES {
            return Err(invalid(format!(
                "chunk_size must be 1..={HUB_WEIGHT_CHUNK_BYTES}"
            )));
        }
        let expected_chunks = manifest.byte_size.div_ceil(u64::from(manifest.chunk_size));
        let chunk_count_ok = expected_chunks <= HUB_MAX_WEIGHT_CHUNKS as u64
            && manifest.chunk_sha256s.len() as u64 == expected_chunks;
        if !chunk_count_ok {
            return Err(invalid(format!(
                "expected {expected_chunks} chunk hashes, got {}",
                manifest.chunk_sha256s.len()
            )));
        }
        if let Some(bad) = manifest
            .chunk_sha256s
            .iter()
            .find(|d| !is_valid_sha256_lower(d))
        {
            return Err(invalid(format!("invalid chunk sha256 '{bad}'")));
        }
    }
    Ok(())
}
