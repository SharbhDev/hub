//! Streaming pure-Rust `BEP 52` WebSeed piece and Merkle root hasher for `srx-hub`.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::Read;
use std::path::Path;

#[cfg(target_os = "linux")]
const UNIX_O_NOFOLLOW: i32 = 0x20000;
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

fn validate_mirror_url(raw: &str) -> Result<(), String> {
    if !raw.starts_with("https://")
        || raw.len() > MAX_MIRROR_URL_BYTES
        || raw.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err(
            "mirror URL must use https:// and contain no whitespace or controls".to_owned(),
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
            let n = file
                .read(&mut buf[filled..])
                .map_err(|e| format!("read error on '{}': {e}", path.display()))?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            break;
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
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
