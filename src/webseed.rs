//! Streaming pure-Rust `BEP 52` WebSeed piece and Merkle root hasher for `srx-hub`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::Path;

#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0o400000;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;

#[cfg(target_os = "linux")]
const UNIX_O_NONBLOCK: i32 = 0x800;
#[cfg(any(
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(all(
    unix,
    not(any(
        target_os = "linux",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))
))]
const UNIX_O_NONBLOCK: i32 = 0;

/// `BEP 52` fixed leaf block size (`16 KiB`).
pub const BEP52_BLOCK_BYTES: u32 = 16 * 1024;
/// Maximum permitted WebSeed piece length (`4 MiB`), matching `srx-sandbox`.
pub const MAX_WEBSEED_PIECE_BYTES: u32 = 4 * 1024 * 1024;
const MAX_WEBSEED_PIECES: usize = 16_384;
const MAX_MIRROR_URL_BYTES: usize = 2048;

/// JSON manifest emitted by `srx-hub webseed-hash` for `srx hub webseed-pull`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebSeedHashManifest {
    pub bytes: u64,
    pub piece_length: u32,
    pub piece_hashes: Vec<String>,
    pub merkle_root: String,
    pub sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pull_command: Option<String>,
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn sha256_pair(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn reduce_merkle_level(mut level: Vec<[u8; 32]>) -> [u8; 32] {
    if level.is_empty() {
        return [0u8; 32];
    }
    if level.len() == 1 {
        return level[0];
    }
    let target_len = level.len().next_power_of_two();
    level.resize(target_len, [0u8; 32]);
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.as_chunks::<2>().0 {
            next.push(sha256_pair(&pair[0], &pair[1]));
        }
        level = next;
    }
    level[0]
}

/// Computes the `BEP 52` `16 KiB`-block `SHA-256` Merkle root for one piece.
pub fn compute_bep52_piece_hash(piece_bytes: &[u8]) -> [u8; 32] {
    if piece_bytes.is_empty() {
        return [0u8; 32];
    }
    let level: Vec<[u8; 32]> = piece_bytes
        .chunks(BEP52_BLOCK_BYTES as usize)
        .map(|chunk| Sha256::digest(chunk).into())
        .collect();
    reduce_merkle_level(level)
}

/// Reduces piece-layer `SHA-256` hashes into the full-file `BEP 52` Merkle root.
pub fn compute_bep52_merkle_root_from_pieces(piece_hashes: &[[u8; 32]]) -> [u8; 32] {
    reduce_merkle_level(piece_hashes.to_vec())
}

const MAX_HOST_BYTES: usize = 255;

fn is_non_public_ipv4(ip: std::net::Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || o[0] == 0
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 198 && matches!(o[1], 18 | 19))
        || o[0] >= 240
}

fn is_valid_public_host(host: &str) -> bool {
    if host.is_empty()
        || host.len() > MAX_HOST_BYTES
        || host.starts_with('.')
        || host.ends_with('.')
    {
        return false;
    }
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        return !is_non_public_ipv4(ip);
    }
    let lower = host.to_ascii_lowercase();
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
    for label in host.split('.') {
        if label.is_empty()
            || label.len() > 63
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return false;
        }
        last_label = label;
    }
    !last_label.bytes().all(|b| b.is_ascii_digit())
}

fn ensure_no_symlink_parent(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && let Ok(meta) = fs::symlink_metadata(parent)
        && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
    {
        return Err(format!(
            "parent path '{}' must not be a symlink",
            parent.display()
        ));
    }
    Ok(())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn is_safe_mirror_path(path: &str) -> bool {
    if !path.starts_with('/')
        || path.len() < 2
        || path.contains("//")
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

fn validate_mirror_url(raw: &str) -> Result<(), String> {
    let Some(rest) = raw.strip_prefix("https://") else {
        return Err("mirror URL must use https://".to_owned());
    };
    if raw.len() > MAX_MIRROR_URL_BYTES
        || !raw.bytes().all(|b| {
            b.is_ascii_graphic()
                && !matches!(
                    b,
                    b'\''
                        | b'"'
                        | b'`'
                        | b'$'
                        | b';'
                        | b'&'
                        | b'|'
                        | b'<'
                        | b'>'
                        | b'('
                        | b')'
                        | b'{'
                        | b'}'
                        | b'\\'
                        | b'*'
                        | b'?'
                        | b'#'
                        | b'!'
                        | b'['
                        | b']'
                        | b'@'
                )
        })
    {
        return Err(
            "mirror URL must be printable ASCII without whitespace, controls, userinfo, or shell metacharacters"
                .to_owned(),
        );
    }
    let Some(slash_idx) = rest.find('/') else {
        return Err("mirror URL must include a non-empty object path".to_owned());
    };
    let authority = &rest[..slash_idx];
    let path = &rest[slash_idx..];
    let host = match authority.split_once(':') {
        Some((h, port_str)) => {
            if port_str.is_empty()
                || port_str.starts_with('0')
                || !port_str.bytes().all(|b| b.is_ascii_digit())
                || port_str.parse::<u16>().is_err()
            {
                return Err("mirror URL port must be a valid decimal port in 1..=65535".to_owned());
            }
            h
        }
        None => authority,
    };
    if !is_valid_public_host(host) {
        return Err("mirror URL host must be a valid public DNS name or IPv4 address".to_owned());
    }
    if !is_safe_mirror_path(path) {
        return Err(
            "mirror URL path must not contain empty, traversal, or encoded separator segments"
                .to_owned(),
        );
    }
    Ok(())
}

/// Streams `path` in a single pass, returning exact `BEP 52` piece hashes and Merkle root.
pub fn hash_file_bep52(
    path: &Path,
    piece_length: u32,
    mirror_url: Option<&str>,
) -> Result<WebSeedHashManifest, String> {
    if !(BEP52_BLOCK_BYTES..=MAX_WEBSEED_PIECE_BYTES).contains(&piece_length)
        || !piece_length.is_power_of_two()
    {
        return Err(format!(
            "piece_length {piece_length} must be power of 2 in {BEP52_BLOCK_BYTES}..={MAX_WEBSEED_PIECE_BYTES}"
        ));
    }
    if let Some(url) = mirror_url {
        validate_mirror_url(url)?;
    }
    ensure_no_symlink_parent(path)?;
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat file '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("input path must be a regular non-symlink file".to_owned());
    }
    if meta.len() == 0 {
        return Err("cannot hash empty file".to_owned());
    }

    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let mut file = opts
        .open(path)
        .map_err(|e| format!("cannot open file '{}': {e}", path.display()))?;
    let post = file
        .metadata()
        .map_err(|e| format!("cannot fstat file '{}': {e}", path.display()))?;
    if !post.file_type().is_file() {
        return Err("opened descriptor is not a regular file".to_owned());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if meta.dev() != post.dev() || meta.ino() != post.ino() {
            return Err("input file changed identity while opening".to_owned());
        }
    }
    if post.len() == 0 {
        return Err("cannot hash empty file".to_owned());
    }
    let mut buf = vec![0u8; piece_length as usize];
    let mut linear = Sha256::new();
    let mut total_bytes = 0u64;
    let mut decoded_pieces: Vec<[u8; 32]> = Vec::new();

    loop {
        let mut filled = 0usize;
        while filled < buf.len() {
            let n = match file.read(&mut buf[filled..]) {
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(format!("read error on '{}': {e}", path.display())),
            };
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            break;
        }
        if decoded_pieces.len() >= MAX_WEBSEED_PIECES {
            return Err(format!(
                "file exceeds maximum supported piece count ({MAX_WEBSEED_PIECES})"
            ));
        }
        let piece = &buf[..filled];
        linear.update(piece);
        total_bytes = total_bytes.saturating_add(filled as u64);
        decoded_pieces.push(compute_bep52_piece_hash(piece));
    }

    if total_bytes == 0 {
        return Err("cannot hash empty file".to_owned());
    }

    let piece_hashes: Vec<String> = decoded_pieces.iter().map(|d| encode_hex_lower(d)).collect();
    let merkle_root = encode_hex_lower(&compute_bep52_merkle_root_from_pieces(&decoded_pieces));
    let sha256 = encode_hex_lower(&linear.finalize());
    let pull_command = mirror_url.map(|url| {
        let mut cmd = format!(
            "srx hub webseed-pull --url {url} --bytes {total_bytes} --piece-length {piece_length}"
        );
        for h in &piece_hashes {
            cmd.push_str(" --piece-hash ");
            cmd.push_str(h);
        }
        cmd.push_str(" --merkle-root ");
        cmd.push_str(&merkle_root);
        cmd.push_str(" --egress-tier internet_relay --dest <output-path>");
        cmd
    });

    Ok(WebSeedHashManifest {
        bytes: total_bytes,
        piece_length,
        piece_hashes,
        merkle_root,
        sha256,
        pull_command,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn hash_file_bep52_hashes_regular_file_and_rejects_symlink() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-hub-webseed-{}-{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        if let Err(e) = fs::create_dir_all(&dir) {
            panic!("mkdir failed: {e}");
        }
        let target = dir.join("payload.bin");
        if let Err(e) = fs::write(&target, b"hello webseed") {
            panic!("write failed: {e}");
        }
        let manifest = match hash_file_bep52(&target, BEP52_BLOCK_BYTES, None) {
            Ok(m) => m,
            Err(e) => panic!("hash failed: {e}"),
        };
        assert_eq!(manifest.bytes, 13);
        assert_eq!(manifest.piece_hashes.len(), 1);

        #[cfg(unix)]
        {
            let link = dir.join("link.bin");
            if let Err(e) = std::os::unix::fs::symlink(&target, &link) {
                panic!("symlink failed: {e}");
            }
            assert!(hash_file_bep52(&link, BEP52_BLOCK_BYTES, None).is_err());

            let real_sub = dir.join("real_sub");
            if let Err(e) = fs::create_dir_all(&real_sub) {
                panic!("mkdir real_sub failed: {e}");
            }
            let nested = real_sub.join("nested.bin");
            if let Err(e) = fs::write(&nested, b"nested") {
                panic!("write nested failed: {e}");
            }
            let link_dir = dir.join("link_sub");
            if let Err(e) = std::os::unix::fs::symlink(&real_sub, &link_dir) {
                panic!("symlink dir failed: {e}");
            }
            assert!(
                hash_file_bep52(&link_dir.join("nested.bin"), BEP52_BLOCK_BYTES, None).is_err()
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_mirror_url_accepts_public_https_and_rejects_injection_or_ssrf() {
        assert!(validate_mirror_url("https://hub.sharbh.dev/webseed/demo.bin").is_ok());
        assert!(
            validate_mirror_url("https://cdn.example.com:8443/objects/model%20v1.gguf").is_ok()
        );
        assert!(validate_mirror_url("https://93.184.216.34/weights/model.gguf").is_ok());

        for bad in [
            "http://hub.sharbh.dev/webseed/demo.bin",
            "https://hub.sharbh.dev",
            "https://hub.sharbh.dev/",
            "https:///webseed/demo.bin",
            "https://user:pass@hub.sharbh.dev/webseed/demo.bin",
            "https://hub.sharbh.dev/a;rm${IFS}-rf${IFS}/",
            "https://hub.sharbh.dev/a$(id)",
            "https://hub.sharbh.dev/a`id`",
            "https://hub.sharbh.dev/a|cat",
            "https://hub.sharbh.dev/a&bg",
            "https://hub.sharbh.dev/a'quote",
            "https://hub.sharbh.dev/a\"quote",
            "https://hub.sharbh.dev/a\\b",
            "https://hub.sharbh.dev/a?q=1",
            "https://hub.sharbh.dev/a#frag",
            "https://hub.sharbh.dev/a[0]",
            "https://localhost/demo.bin",
            "https://sub.localhost/demo.bin",
            "https://box.local/demo.bin",
            "https://svc.internal/demo.bin",
            "https://metadata/computeMetadata/v1",
            "https://127.0.0.1/demo.bin",
            "https://10.0.0.5/demo.bin",
            "https://169.254.169.254/latest/meta-data",
            "https://100.64.0.1/demo.bin",
            "https://0.0.0.1/demo.bin",
            "https://240.0.0.1/demo.bin",
            "https://127.1/demo.bin",
            "https://127.0.1/demo.bin",
            "https://0177.0.0.1/demo.bin",
            "https://0x7f.0.0.1/demo.bin",
            "https://169.254.43518/latest/meta-data",
            "https://hub.sharbh.dev:0/demo.bin",
            "https://hub.sharbh.dev:0443/demo.bin",
            "https://hub.sharbh.dev:70000/demo.bin",
            "https://hub.sharbh.dev/../secret.bin",
            "https://hub.sharbh.dev/a//b.bin",
            "https://hub.sharbh.dev/%2e%2e/secret.bin",
            "https://hub.sharbh.dev/%2fsecret.bin",
            "https://hub.sharbh.dev/%5csecret.bin",
            "https://hub.sharbh.dev/%00secret.bin",
            "https://hub.sharbh.dev/demo\u{202E}.bin",
        ] {
            assert!(
                validate_mirror_url(bad).is_err(),
                "mirror URL should be rejected: {bad:?}"
            );
        }
    }
}
