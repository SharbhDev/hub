//! Manifest content rules of `srx-policy::hub::validate_manifest_contents`, shared by
//! `catalog-check` and the snapshot verifier so the hub signs only manifests clients accept.

use crate::dsse::is_unsafe_text;
use crate::tuf::{
    HUB_MAX_WEIGHT_CHUNKS, HUB_SNAPSHOT_SCHEMA_VERSION, HUB_WEIGHT_CHUNK_BYTES, HubArtifactClass,
    HubError, HubManifest, is_invisible_format, is_valid_sha256_lower,
};
use std::collections::BTreeSet;
use std::net::{Ipv4Addr, Ipv6Addr};

const MAX_MIRROR_URL_BYTES: usize = 2048;
const MAX_MANIFEST_MIRRORS: usize = 16;
const FORBIDDEN_WEIGHT_EXTS: &[&str] = &[".pkl", ".pickle", ".bin", ".pt", ".pth", ".ckpt"];
const ALLOWED_WEIGHT_EXTS: &[&str] = &[".gguf", ".safetensors"];

fn has_unsafe_text(s: &str) -> bool {
    is_unsafe_text(s) || s.chars().any(is_invisible_format)
}

fn is_valid_manifest_id(id: &str) -> bool {
    !has_unsafe_text(id)
        && !id.chars().any(char::is_whitespace)
        && !id.starts_with('/')
        && !id.ends_with('/')
        && !id.contains('\\')
        && id
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

fn is_valid_commit_oid_lower(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_strict_port(port_s: &str) -> bool {
    !port_s.is_empty()
        && !port_s.starts_with('0')
        && port_s.bytes().all(|b| b.is_ascii_digit())
        && port_s.parse::<u16>().is_ok_and(|p| p > 0)
}

fn is_public_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_broadcast()
        && !ip.is_documentation()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && o[0] != 0
        && !(o[0] == 100 && (o[1] & 0xc0) == 64)
        && !(o[0] == 192 && o[1] == 0 && o[2] == 0)
        && !(o[0] == 198 && (o[1] == 18 || o[1] == 19))
        && o[0] < 240
}

fn is_public_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_ipv4(v4);
    }
    let s = ip.segments();
    let is_ipv4_compat = s[..6] == [0; 6];
    let is_nat64_well_known = s[..6] == [0x0064, 0xff9b, 0, 0, 0, 0];
    let is_nat64_local = s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001;
    let is_ula = (s[0] & 0xfe00) == 0xfc00;
    let is_link_local = (s[0] & 0xffc0) == 0xfe80;
    let is_doc = s[0] == 0x2001 && s[1] == 0x0db8;
    !ip.is_loopback()
        && !ip.is_unspecified()
        && !ip.is_multicast()
        && !is_ipv4_compat
        && !is_nat64_well_known
        && !is_nat64_local
        && !is_ula
        && !is_link_local
        && !is_doc
}

fn is_public_host(host: &str) -> bool {
    if let Ok(v4) = host.parse::<Ipv4Addr>() {
        return is_public_ipv4(v4);
    }
    if let Ok(v6) = host.parse::<Ipv6Addr>() {
        return is_public_ipv6(v6);
    }
    let lower = host.to_ascii_lowercase();
    !(lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".home.arpa"))
}

fn has_path_traversal(path_only: &str) -> bool {
    if path_only.split('/').any(|s| s == "." || s == "..") {
        return true;
    }
    let lower = path_only.to_ascii_lowercase();
    lower.contains("%2e") || lower.contains("%2f") || lower.contains("%5c") || lower.contains("%00")
}

fn is_valid_hostname(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 || host.ends_with('.') {
        return false;
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return true;
    }
    let mut last_label = "";
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || label.starts_with('-')
            || label.ends_with('-')
        {
            return false;
        }
        last_label = label;
    }
    // Reject all-numeric final labels (blocks shorthand/octal/hex IPv4 like 127.1, 0177.0.0.1,
    // 169.254.43518, and 0x7f.0.0.1 per RFC 3696 / WHATWG URL host parsing).
    !last_label.bytes().all(|b| b.is_ascii_digit())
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
        if inner.parse::<Ipv6Addr>().is_err() {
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
    if !is_public_host(host) {
        return Err("non-public or loopback mirror host rejected");
    }
    let path_only = path_part.split(['?', '#']).next().unwrap_or("");
    if path_part.contains('\\') || has_path_traversal(path_only) {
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

/// Applies the client manifest content rules: schema version, id, version text, digests, size,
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
    if !is_valid_manifest_id(&manifest.id) {
        return Err(invalid(
            "manifest id is empty or contains unsafe or traversal characters".to_owned(),
        ));
    }
    if has_unsafe_text(&manifest.version) {
        return Err(invalid(
            "version is empty or contains unsafe characters".to_owned(),
        ));
    }
    if has_unsafe_text(&manifest.license_spdx) {
        return Err(invalid(
            "license_spdx is empty or contains unsafe characters".to_owned(),
        ));
    }
    if let Some(ref tmpl) = manifest.canonical_chat_template
        && (tmpl.is_empty()
            || tmpl.chars().any(|c| {
                (c.is_control() && !matches!(c, '\n' | '\r' | '\t')) || is_invisible_format(c)
            }))
    {
        return Err(invalid(
            "canonical_chat_template is empty or contains control/invisible characters".to_owned(),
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
    let mut seen_urls = BTreeSet::new();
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
        let canonical_url = mirror
            .url
            .strip_prefix("https://")
            .map(|rest| {
                let (auth, tail) = match rest.find(['/', '?', '#']) {
                    Some(idx) => rest.split_at(idx),
                    None => (rest, ""),
                };
                format!("https://{}{tail}", auth.to_ascii_lowercase())
            })
            .unwrap_or_else(|| mirror.url.clone());
        if !seen_urls.insert(canonical_url) {
            return Err(invalid(format!("duplicate mirror URL '{}'", mirror.url)));
        }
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
    } else if manifest.chunk_size != 0 || !manifest.chunk_sha256s.is_empty() {
        return Err(invalid(
            "non-weight manifest must not declare chunk_size or chunk_sha256s".to_owned(),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::validate_manifest_contents;
    use crate::tuf::{
        HUB_SNAPSHOT_SCHEMA_VERSION, HubArtifactClass, HubManifest, MirrorLocator, sha256_hex_lower,
    };

    fn sample_theme_manifest() -> HubManifest {
        HubManifest {
            schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
            id: "themes/demo".to_owned(),
            class: HubArtifactClass::Theme,
            version: "1.0.0".to_owned(),
            license_spdx: "MIT".to_owned(),
            sha256: sha256_hex_lower(b"demo-theme"),
            byte_size: 10,
            chunk_size: 0,
            chunk_sha256s: vec![],
            mirrors: vec![MirrorLocator {
                url: "https://hub.sharbh.dev/objects/themes/demo.toml".to_owned(),
                commit_oid: None,
                provider: "r2".to_owned(),
            }],
            canonical_chat_template: None,
            is_blind_holdout: false,
            wasi_capability_proof: None,
        }
    }

    #[test]
    fn rejects_unsafe_manifest_ids() {
        for bad_id in [
            "",
            " themes/demo",
            "themes/demo ",
            "/themes/demo",
            "themes/demo/",
            "themes//demo",
            "themes/../evil",
            "themes/./demo",
            "themes\\demo",
            "themes/demo\u{200B}",
            "themes/demo\n",
        ] {
            let mut m = sample_theme_manifest();
            m.id = bad_id.to_owned();
            assert!(
                validate_manifest_contents(&m).is_err(),
                "expected reject for manifest id {bad_id:?}"
            );
        }
    }

    #[test]
    fn rejects_non_public_mirror_hosts_encoded_traversal_and_leading_zero_ports() {
        for bad_url in [
            "https://localhost/objects/a.toml",
            "https://sub.localhost/objects/a.toml",
            "https://printer.local/objects/a.toml",
            "https://meta.internal/objects/a.toml",
            "https://127.0.0.1/objects/a.toml",
            "https://169.254.169.254/latest/meta-data",
            "https://10.0.0.1/objects/a.toml",
            "https://100.64.0.1/objects/a.toml",
            "https://[::1]/objects/a.toml",
            "https://[fe80::1]/objects/a.toml",
            "https://[fd00::1]/objects/a.toml",
            "https://[::ffff:127.0.0.1]/objects/a.toml",
            "https://hub.sharbh.dev:0443/objects/a.toml",
            "https://hub.sharbh.dev/objects/%2e%2e/secret.toml",
            "https://hub.sharbh.dev/objects/./a.toml",
            "https://hub.sharbh.dev/objects/a%2fb.toml",
            "https://hub.sharbh.dev/objects/a%5cb.toml",
            "https://hub.sharbh.dev/objects/a%00.toml",
        ] {
            let mut m = sample_theme_manifest();
            m.mirrors[0].url = bad_url.to_owned();
            assert!(
                validate_manifest_contents(&m).is_err(),
                "expected reject for mirror URL {bad_url:?}"
            );
        }
    }

    #[test]
    fn rejects_duplicate_mirror_urls_and_non_weight_chunk_fields() {
        let mut dup = sample_theme_manifest();
        dup.mirrors.push(dup.mirrors[0].clone());
        assert!(validate_manifest_contents(&dup).is_err());

        let mut with_chunk_size = sample_theme_manifest();
        with_chunk_size.chunk_size = 4096;
        assert!(validate_manifest_contents(&with_chunk_size).is_err());

        let mut with_chunk_hashes = sample_theme_manifest();
        with_chunk_hashes.chunk_sha256s = vec![sha256_hex_lower(b"chunk0")];
        assert!(validate_manifest_contents(&with_chunk_hashes).is_err());

        let mut dup_case = sample_theme_manifest();
        dup_case.mirrors.push(MirrorLocator {
            url: "https://HUB.SHARBH.DEV/objects/themes/demo.toml".to_owned(),
            commit_oid: None,
            provider: "r2-dup".to_owned(),
        });
        assert!(validate_manifest_contents(&dup_case).is_err());
    }

    #[test]
    fn rejects_shorthand_ipv4_nat64_zero_net_and_unsafe_license_spdx() {
        for bad_url in [
            "https://0.1.2.3/objects/a.toml",
            "https://127.1/objects/a.toml",
            "https://127.0.1/objects/a.toml",
            "https://0177.0.0.1/objects/a.toml",
            "https://0x7f.0.0.1/objects/a.toml",
            "https://169.254.43518/latest/meta-data",
            "https://[64:ff9b::127.0.0.1]/objects/a.toml",
            "https://[64:ff9b:1::169.254.169.254]/objects/a.toml",
            "https://[::127.0.0.1]/objects/a.toml",
            "https://nas.home.arpa/objects/a.toml",
        ] {
            let mut m = sample_theme_manifest();
            m.mirrors[0].url = bad_url.to_owned();
            assert!(
                validate_manifest_contents(&m).is_err(),
                "expected reject for SSRF mirror URL {bad_url:?}"
            );
        }

        for bad_lic in ["", "   ", "MIT\r\n", "MIT\u{202E}", "MIT\u{3164}"] {
            let mut m = sample_theme_manifest();
            m.license_spdx = bad_lic.to_owned();
            assert!(
                validate_manifest_contents(&m).is_err(),
                "expected reject for license_spdx {bad_lic:?}"
            );
        }

        let mut bad_tmpl = sample_theme_manifest();
        bad_tmpl.canonical_chat_template = Some("hi\u{202E}there".to_owned());
        assert!(validate_manifest_contents(&bad_tmpl).is_err());
    }
}
