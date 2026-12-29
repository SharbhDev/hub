//! File-based catalog publisher and env-only R2 SigV4 presigner for `srx-hub` operators.

use crate::dsse::TufRoleDelegation;
use crate::manifest::validate_manifest_contents;
use crate::marketplace::{
    CatalogListingMeta, HubBrand, PackageSourcePreview, SiteMode,
    build_marketplace_shards_with_context,
};
use crate::publish::emit_static_site_dir_with_fonts;
use crate::sigv4::{SigV4Error, SigV4PresignRequest, presign_r2_get_url};
use crate::tuf::{
    HUB_DEFAULT_TAP_ID, HUB_SNAPSHOT_SCHEMA_VERSION, HubArtifactClass, HubDisplayShardDigest,
    HubError, HubManifest, HubSnapshotSigningKeys, HubSnapshotVersions, HubVerifyOptions,
    TufClientState, TufRevocationMetadata, TufRootMetadata, build_signed_hub_snapshot_with_shards,
    is_allowed_hub_spdx, is_valid_sha256_lower, validate_display_shard, verify_static_hub_snapshot,
};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use thiserror::Error;
use zeroize::Zeroizing;

pub const R2_ACCESS_KEY_ENV: &str = "SRX_HUB_R2_ACCESS_KEY_ID";
pub const R2_SECRET_KEY_ENV: &str = "SRX_HUB_R2_SECRET_ACCESS_KEY";
pub const DEFAULT_CATALOG_KEY_IDS: [&str; 5] =
    ["evals-1", "policies-1", "root-1", "skills-1", "themes-1"];
const MAX_SOURCE_PREVIEW_BYTES: usize = 16 * 1024;
const MAX_STATIC_OBJECT_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SIGNING_KEY_FILE_BYTES: usize = 1024;
const MAX_CATALOG_JSON_BYTES: usize = 16 * 1024 * 1024;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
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

fn build_source_preview(rel_path: &str, bytes: &[u8]) -> Option<PackageSourcePreview> {
    if bytes.is_empty() {
        return None;
    }
    let truncated = bytes.len() > MAX_SOURCE_PREVIEW_BYTES;
    let slice = if truncated {
        let mut end = MAX_SOURCE_PREVIEW_BYTES;
        while end > 0
            && end > MAX_SOURCE_PREVIEW_BYTES.saturating_sub(4)
            && (bytes[end] & 0xC0) == 0x80
        {
            end -= 1;
        }
        &bytes[..end]
    } else {
        bytes
    };
    let text = std::str::from_utf8(slice).ok()?;
    if text.chars().any(|c| c == '\0') {
        return None;
    }
    Some(PackageSourcePreview {
        rel_path: rel_path.to_owned(),
        content: text.to_owned(),
        truncated,
    })
}

const fn default_one() -> u8 {
    1
}

fn default_tap_id() -> String {
    HUB_DEFAULT_TAP_ID.to_owned()
}

/// Errors emitted by `srx-hub` operator publish and presign commands.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum HubOpsError {
    #[error("I/O error on '{path}': {detail}")]
    Io { path: String, detail: String },
    #[error("invalid catalog JSON: {detail}")]
    Parse { detail: String },
    #[error(transparent)]
    Hub(#[from] HubError),
    #[error(transparent)]
    SigV4(#[from] SigV4Error),
    #[error("symlink rejected for '{path}'")]
    SymlinkRejected { path: String },
    #[error("signing key file '{path}' has unsafe permissions {mode:#o}; require 0600 or stricter")]
    UnsafeKeyFilePermissions { path: String, mode: u32 },
    #[error("invalid 64-character lowercase hex signing key seed in '{path}'")]
    InvalidKeySeed { path: String },
    #[error("missing signing key file '{path}'")]
    MissingKeyFile { path: String },
    #[error("missing required environment variable '{name}'")]
    MissingEnvVar { name: &'static str },
    #[error("environment variable '{name}' must not be empty")]
    EmptyEnvVar { name: &'static str },
    #[error("signing key file '{path}' already exists; pass --force to overwrite")]
    KeyFileExists { path: String },
    #[error("CSPRNG entropy error: {detail}")]
    EntropyFailed { detail: String },
}

/// Declarative JSON input for `srx-hub publish`. Contains zero private keys.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogPublishSpec {
    pub root_version: u64,
    pub snapshot_version: u64,
    pub timestamp_version: u64,
    pub revocation_epoch: u64,
    pub expires_utc_secs: i64,
    #[serde(default = "default_one")]
    pub root_threshold: u8,
    pub root_key_ids: Vec<String>,
    pub target_delegations: BTreeMap<HubArtifactClass, TufRoleDelegation>,
    #[serde(default)]
    pub revoked_key_ids: Vec<String>,
    #[serde(default)]
    pub revoked_manifest_sha256s: Vec<String>,
    #[serde(default = "default_tap_id")]
    pub tap_id: String,
    #[serde(default)]
    pub listings: Vec<CatalogListingMeta>,
    pub manifests: Vec<HubManifest>,
}

fn check_no_symlink(path: &Path) -> Result<fs::Metadata, HubOpsError> {
    let meta = fs::symlink_metadata(path).map_err(|e| HubOpsError::Io {
        path: path.display().to_string(),
        detail: e.to_string(),
    })?;
    if meta.file_type().is_symlink() {
        return Err(HubOpsError::SymlinkRejected {
            path: path.display().to_string(),
        });
    }
    Ok(meta)
}

fn read_regular_file_capped_nofollow(
    path: &Path,
    max_bytes: usize,
    require_secret_mode: bool,
) -> Result<Vec<u8>, HubOpsError> {
    let pre = check_no_symlink(path)?;
    if !pre.file_type().is_file() {
        return Err(HubOpsError::Io {
            path: path.display().to_string(),
            detail: "expected a regular non-symlink file".to_owned(),
        });
    }
    #[cfg(unix)]
    if require_secret_mode {
        use std::os::unix::fs::PermissionsExt;
        let mode = pre.permissions().mode() & 0o777;
        if (mode & 0o077) != 0 {
            return Err(HubOpsError::UnsafeKeyFilePermissions {
                path: path.display().to_string(),
                mode,
            });
        }
    }
    #[cfg(not(unix))]
    let _ = require_secret_mode;
    if pre.len() > max_bytes as u64 {
        return Err(HubOpsError::Io {
            path: path.display().to_string(),
            detail: format!("file exceeds {max_bytes} byte cap ({} bytes)", pre.len()),
        });
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let file = opts.open(path).map_err(|e| HubOpsError::Io {
        path: path.display().to_string(),
        detail: e.to_string(),
    })?;
    let post = file.metadata().map_err(|e| HubOpsError::Io {
        path: path.display().to_string(),
        detail: e.to_string(),
    })?;
    if !post.file_type().is_file() {
        return Err(HubOpsError::Io {
            path: path.display().to_string(),
            detail: "opened descriptor is not a regular file".to_owned(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if pre.dev() != post.dev() || pre.ino() != post.ino() {
            return Err(HubOpsError::Io {
                path: path.display().to_string(),
                detail: "file changed identity while opening".to_owned(),
            });
        }
        if require_secret_mode {
            use std::os::unix::fs::PermissionsExt;
            let mode = post.permissions().mode() & 0o777;
            if (mode & 0o077) != 0 {
                return Err(HubOpsError::UnsafeKeyFilePermissions {
                    path: path.display().to_string(),
                    mode,
                });
            }
        }
    }
    if post.len() > max_bytes as u64 {
        return Err(HubOpsError::Io {
            path: path.display().to_string(),
            detail: format!("file exceeds {max_bytes} byte cap ({} bytes)", post.len()),
        });
    }
    let cap = (max_bytes as u64).saturating_add(1);
    let mut buf = Vec::with_capacity((post.len() as usize).min(max_bytes));
    file.take(cap)
        .read_to_end(&mut buf)
        .map_err(|e| HubOpsError::Io {
            path: path.display().to_string(),
            detail: e.to_string(),
        })?;
    if buf.len() > max_bytes {
        return Err(HubOpsError::Io {
            path: path.display().to_string(),
            detail: format!("file exceeded {max_bytes} byte cap while reading"),
        });
    }
    Ok(buf)
}

fn check_target_regular_or_missing(path: &Path) -> Result<(), HubOpsError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(HubOpsError::SymlinkRejected {
                    path: path.display().to_string(),
                });
            }
            if !meta.file_type().is_file() {
                return Err(HubOpsError::Io {
                    path: path.display().to_string(),
                    detail: "target path is not a regular file".to_owned(),
                });
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(HubOpsError::Io {
            path: path.display().to_string(),
            detail: err.to_string(),
        }),
    }
}

fn write_file_atomic_nofollow(
    path: &Path,
    bytes: &[u8],
    secret_mode: bool,
    force: bool,
) -> Result<(), HubOpsError> {
    if !force {
        match fs::symlink_metadata(path) {
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(HubOpsError::SymlinkRejected {
                    path: path.display().to_string(),
                });
            }
            Ok(_) => {
                return Err(HubOpsError::KeyFileExists {
                    path: path.display().to_string(),
                });
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(HubOpsError::Io {
                    path: path.display().to_string(),
                    detail: err.to_string(),
                });
            }
        }
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(if secret_mode { 0o600 } else { 0o644 })
                .custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
        }
        let mut file = opts.open(path).map_err(|e| {
            if e.kind() == io::ErrorKind::AlreadyExists {
                HubOpsError::KeyFileExists {
                    path: path.display().to_string(),
                }
            } else {
                HubOpsError::Io {
                    path: path.display().to_string(),
                    detail: e.to_string(),
                }
            }
        })?;
        let meta = file.metadata().map_err(|e| HubOpsError::Io {
            path: path.display().to_string(),
            detail: e.to_string(),
        })?;
        if !meta.file_type().is_file() {
            return Err(HubOpsError::Io {
                path: path.display().to_string(),
                detail: "opened descriptor is not a regular file".to_owned(),
            });
        }
        file.write_all(bytes).map_err(|e| HubOpsError::Io {
            path: path.display().to_string(),
            detail: e.to_string(),
        })?;
        file.sync_all().map_err(|e| HubOpsError::Io {
            path: path.display().to_string(),
            detail: e.to_string(),
        })?;
        return Ok(());
    }

    check_target_regular_or_missing(path)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let base = path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("hub-ops");
    let pid = std::process::id();
    let mut opened = None;
    for _ in 0..64u32 {
        let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".{base}.tmp.{pid}.{seq}"));
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(if secret_mode { 0o600 } else { 0o644 })
                .custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
        }
        match opts.open(&tmp) {
            Ok(file) => {
                opened = Some((tmp, file));
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(HubOpsError::Io {
                    path: tmp.display().to_string(),
                    detail: err.to_string(),
                });
            }
        }
    }
    let Some((tmp, mut file)) = opened else {
        return Err(HubOpsError::Io {
            path: path.display().to_string(),
            detail: "failed allocating unique temporary file".to_owned(),
        });
    };
    let write_res = (|| -> Result<(), HubOpsError> {
        let meta = file.metadata().map_err(|e| HubOpsError::Io {
            path: tmp.display().to_string(),
            detail: e.to_string(),
        })?;
        if !meta.file_type().is_file() {
            return Err(HubOpsError::Io {
                path: tmp.display().to_string(),
                detail: "temporary file is not regular".to_owned(),
            });
        }
        file.write_all(bytes).map_err(|e| HubOpsError::Io {
            path: tmp.display().to_string(),
            detail: e.to_string(),
        })?;
        file.sync_all().map_err(|e| HubOpsError::Io {
            path: tmp.display().to_string(),
            detail: e.to_string(),
        })
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = check_target_regular_or_missing(path) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(HubOpsError::Io {
            path: path.display().to_string(),
            detail: err.to_string(),
        });
    }
    #[cfg(not(unix))]
    let _ = secret_mode;
    Ok(())
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

fn key_hex(sk: &SigningKey) -> String {
    encode_hex_lower(&sk.verifying_key().to_bytes())
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Generates a CSPRNG Ed25519 seed file (`0600` on Unix) inside `keys_dir` and returns `(path, pubkey_hex)`.
pub fn generate_signing_key_file(
    keys_dir: &Path,
    key_id: &str,
    force: bool,
) -> Result<(PathBuf, String), HubOpsError> {
    validate_key_id(key_id)?;
    check_ancestors_no_symlink(keys_dir)?;
    if let Ok(meta) = fs::symlink_metadata(keys_dir) {
        if meta.file_type().is_symlink() {
            return Err(HubOpsError::SymlinkRejected {
                path: keys_dir.display().to_string(),
            });
        }
        if !meta.file_type().is_dir() {
            return Err(HubOpsError::Io {
                path: keys_dir.display().to_string(),
                detail: "keys_dir must be a directory".to_owned(),
            });
        }
    } else {
        fs::create_dir_all(keys_dir).map_err(|e| HubOpsError::Io {
            path: keys_dir.display().to_string(),
            detail: e.to_string(),
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(keys_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
                HubOpsError::Io {
                    path: keys_dir.display().to_string(),
                    detail: e.to_string(),
                }
            })?;
        }
    }

    let key_path = keys_dir.join(format!("{key_id}.key"));
    if let Ok(meta) = fs::symlink_metadata(&key_path) {
        if meta.file_type().is_symlink() {
            return Err(HubOpsError::SymlinkRejected {
                path: key_path.display().to_string(),
            });
        }
        if !force {
            return Err(HubOpsError::KeyFileExists {
                path: key_path.display().to_string(),
            });
        }
    }

    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed).map_err(|e| HubOpsError::EntropyFailed {
        detail: e.to_string(),
    })?;
    if seed.iter().all(|&b| b == 0) {
        return Err(HubOpsError::EntropyFailed {
            detail: "CSPRNG returned all-zero key seed".to_owned(),
        });
    }
    let mut hex_line = Zeroizing::new(encode_hex_lower(&*seed));
    hex_line.push('\n');

    write_file_atomic_nofollow(&key_path, hex_line.as_bytes(), true, force)?;

    let sk = SigningKey::from_bytes(&seed);
    Ok((key_path, key_hex(&sk)))
}

/// Loads a restricted (`0600` on Unix) 64-character hex Ed25519 signing seed from disk.
pub fn load_signing_key_file(path: &Path) -> Result<SigningKey, HubOpsError> {
    if let Err(err) = fs::symlink_metadata(path) {
        if err.kind() == io::ErrorKind::NotFound {
            return Err(HubOpsError::MissingKeyFile {
                path: path.display().to_string(),
            });
        }
        return Err(HubOpsError::Io {
            path: path.display().to_string(),
            detail: err.to_string(),
        });
    }
    let raw_bytes = Zeroizing::new(read_regular_file_capped_nofollow(
        path,
        MAX_SIGNING_KEY_FILE_BYTES,
        true,
    )?);
    let raw =
        Zeroizing::new(
            String::from_utf8(raw_bytes.to_vec()).map_err(|e| HubOpsError::Io {
                path: path.display().to_string(),
                detail: e.to_string(),
            })?,
        );
    let trimmed = raw.trim();
    if trimmed.len() != 64 {
        return Err(HubOpsError::InvalidKeySeed {
            path: path.display().to_string(),
        });
    }
    let bytes = trimmed.as_bytes();
    let mut seed = Zeroizing::new([0u8; 32]);
    for (i, slot) in seed.iter_mut().enumerate() {
        let hi = hex_nibble(bytes[i * 2]).ok_or_else(|| HubOpsError::InvalidKeySeed {
            path: path.display().to_string(),
        })?;
        let lo = hex_nibble(bytes[i * 2 + 1]).ok_or_else(|| HubOpsError::InvalidKeySeed {
            path: path.display().to_string(),
        })?;
        *slot = (hi << 4) | lo;
    }
    if seed.iter().all(|&b| b == 0) {
        return Err(HubOpsError::InvalidKeySeed {
            path: path.display().to_string(),
        });
    }
    Ok(SigningKey::from_bytes(&seed))
}

fn is_system_root_symlink(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        matches!(path.to_str(), Some("/var" | "/tmp" | "/etc"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

fn check_ancestors_no_symlink(path: &Path) -> Result<(), HubOpsError> {
    for ancestor in path.ancestors() {
        if ancestor.as_os_str().is_empty() || is_system_root_symlink(ancestor) {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(ancestor) {
            if meta.file_type().is_symlink() {
                return Err(HubOpsError::SymlinkRejected {
                    path: ancestor.display().to_string(),
                });
            }
            if !meta.file_type().is_dir() {
                return Err(HubOpsError::Io {
                    path: ancestor.display().to_string(),
                    detail: "ancestor path must be a regular directory".to_owned(),
                });
            }
        }
    }
    Ok(())
}

fn validate_key_id(key_id: &str) -> Result<(), HubOpsError> {
    if key_id.is_empty()
        || key_id.len() > 128
        || key_id.starts_with('.')
        || key_id.ends_with('.')
        || key_id.contains("..")
        || !key_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(HubOpsError::Parse {
            detail: format!("unsafe key_id '{key_id}'"),
        });
    }
    Ok(())
}

/// Builds, self-verifies, and emits a static Hub directory from a JSON catalog and key folder.
pub fn publish_catalog_from_files(
    catalog_path: &Path,
    keys_dir: &Path,
    out_dir: &Path,
    now_utc: i64,
) -> Result<usize, HubOpsError> {
    publish_catalog_from_files_with_options(
        catalog_path,
        keys_dir,
        out_dir,
        now_utc,
        HubBrand::Sharbh,
        SiteMode::Hub,
    )
}

/// Builds, self-verifies, and emits a branded static Hub or Marketplace site from catalog files.
pub fn publish_catalog_from_files_with_options(
    catalog_path: &Path,
    keys_dir: &Path,
    out_dir: &Path,
    now_utc: i64,
    brand: HubBrand,
    mode: SiteMode,
) -> Result<usize, HubOpsError> {
    publish_catalog_from_files_with_artifacts(
        catalog_path,
        keys_dir,
        None,
        out_dir,
        now_utc,
        brand,
        mode,
    )
}

/// Builds, self-verifies, and emits a branded static site, optionally publishing verified `/objects/` and source previews.
pub fn publish_catalog_from_files_with_artifacts(
    catalog_path: &Path,
    keys_dir: &Path,
    artifacts_dir: Option<&Path>,
    out_dir: &Path,
    now_utc: i64,
    brand: HubBrand,
    mode: SiteMode,
) -> Result<usize, HubOpsError> {
    publish_catalog_from_files_with_fonts(
        catalog_path,
        keys_dir,
        artifacts_dir,
        None,
        out_dir,
        now_utc,
        brand,
        mode,
    )
}

fn discover_peer_trinity_taps(
    catalog_path: &Path,
    current_brand: HubBrand,
) -> BTreeMap<String, Vec<HubBrand>> {
    let mut peers: BTreeMap<String, Vec<HubBrand>> = BTreeMap::new();
    let Some(parent) = catalog_path.parent() else {
        return peers;
    };
    for (filename, peer_brand) in [
        ("catalog.json", HubBrand::Sharbh),
        ("shulni.json", HubBrand::Shulni),
        ("prangri.json", HubBrand::Prangri),
    ] {
        if peer_brand == current_brand {
            continue;
        }
        let sibling = parent.join(filename);
        let Ok(raw_bytes) =
            read_regular_file_capped_nofollow(&sibling, MAX_CATALOG_JSON_BYTES, false)
        else {
            continue;
        };
        let Ok(raw) = String::from_utf8(raw_bytes) else {
            continue;
        };
        let Ok(spec) = serde_json::from_str::<CatalogPublishSpec>(&raw) else {
            continue;
        };
        for manifest in spec.manifests {
            let entry = peers.entry(manifest.id).or_default();
            if !entry.contains(&peer_brand) {
                entry.push(peer_brand);
            }
        }
    }
    peers
}

/// Builds, self-verifies, and emits a branded static site, optionally publishing `/objects/`, source previews, and self-hosted WOFF 1.0 webfonts.
#[allow(clippy::too_many_arguments)]
pub fn publish_catalog_from_files_with_fonts(
    catalog_path: &Path,
    keys_dir: &Path,
    artifacts_dir: Option<&Path>,
    fonts_dir: Option<&Path>,
    out_dir: &Path,
    now_utc: i64,
    brand: HubBrand,
    mode: SiteMode,
) -> Result<usize, HubOpsError> {
    let _ = check_no_symlink(keys_dir)?;
    let raw_bytes = read_regular_file_capped_nofollow(catalog_path, MAX_CATALOG_JSON_BYTES, false)?;
    let raw = String::from_utf8(raw_bytes).map_err(|e| HubOpsError::Io {
        path: catalog_path.display().to_string(),
        detail: e.to_string(),
    })?;
    let spec: CatalogPublishSpec = serde_json::from_str(&raw).map_err(|e| HubOpsError::Parse {
        detail: e.to_string(),
    })?;

    let mut needed_ids = BTreeSet::new();
    for id in &spec.root_key_ids {
        validate_key_id(id)?;
        needed_ids.insert(id.clone());
    }
    for delegation in spec.target_delegations.values() {
        for id in &delegation.key_ids {
            validate_key_id(id)?;
            needed_ids.insert(id.clone());
        }
    }

    let mut loaded_keys = BTreeMap::new();
    let mut public_keys = BTreeMap::new();
    for id in &needed_ids {
        let key_path = keys_dir.join(format!("{id}.key"));
        let sk = load_signing_key_file(&key_path)?;
        public_keys.insert(id.clone(), key_hex(&sk));
        loaded_keys.insert(id.clone(), sk);
    }

    let root_del = TufRoleDelegation {
        threshold: spec.root_threshold,
        key_ids: spec.root_key_ids.clone(),
    };
    let root = TufRootMetadata {
        schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
        version: spec.root_version,
        expires_utc_secs: spec.expires_utc_secs,
        keys: public_keys,
        root: root_del.clone(),
        timestamp: root_del.clone(),
        snapshot: root_del.clone(),
        revocation: root_del,
        targets: spec.target_delegations.clone(),
    };
    let rev = TufRevocationMetadata {
        epoch: spec.revocation_epoch,
        expires_utc_secs: spec.expires_utc_secs,
        revoked_key_ids: spec.revoked_key_ids,
        revoked_manifest_sha256s: spec.revoked_manifest_sha256s,
    };

    let root_signers: Vec<(&str, &SigningKey)> = spec
        .root_key_ids
        .iter()
        .filter_map(|id| loaded_keys.get(id).map(|sk| (id.as_str(), sk)))
        .collect();
    let mut target_signers: BTreeMap<HubArtifactClass, Vec<(&str, &SigningKey)>> = BTreeMap::new();
    let mut targets_versions = BTreeMap::new();
    for (class, delegation) in &spec.target_delegations {
        let signers: Vec<(&str, &SigningKey)> = delegation
            .key_ids
            .iter()
            .filter_map(|id| loaded_keys.get(id).map(|sk| (id.as_str(), sk)))
            .collect();
        target_signers.insert(*class, signers);
        targets_versions.insert(*class, spec.snapshot_version);
    }

    let mut source_previews: BTreeMap<String, PackageSourcePreview> = BTreeMap::new();
    let mut verified_objects: Vec<(String, Vec<u8>)> = Vec::new();
    if let Some(art_dir) = artifacts_dir {
        let dir_meta = check_no_symlink(art_dir)?;
        if !dir_meta.file_type().is_dir() {
            return Err(HubOpsError::Parse {
                detail: format!("artifacts_dir '{}' must be a directory", art_dir.display()),
            });
        }
        for manifest in &spec.manifests {
            let Some(ext) = local_artifact_ext(manifest.class) else {
                continue;
            };
            validate_catalog_manifest_id(&manifest.id, manifest.class)?;
            let rel_path = format!("{}{ext}", manifest.id);
            let art_path = art_dir.join(&rel_path);
            let art_meta = check_no_symlink(&art_path)?;
            if !art_meta.file_type().is_file() {
                return Err(HubOpsError::Parse {
                    detail: format!(
                        "artifact '{}' must be a regular non-symlink file",
                        art_path.display()
                    ),
                });
            }
            if art_meta.len() != manifest.byte_size {
                return Err(HubOpsError::Parse {
                    detail: format!(
                        "size mismatch for '{}': got {} bytes, want {} bytes",
                        art_path.display(),
                        art_meta.len(),
                        manifest.byte_size
                    ),
                });
            }
            let got_sha = stream_file_sha256_hex(&art_path)?;
            if got_sha != manifest.sha256 {
                return Err(HubOpsError::Parse {
                    detail: format!(
                        "sha256 mismatch for '{}': got {got_sha}, want {}",
                        art_path.display(),
                        manifest.sha256
                    ),
                });
            }
            if manifest.byte_size <= MAX_STATIC_OBJECT_BYTES {
                let bytes = read_regular_file_capped_nofollow(
                    &art_path,
                    MAX_STATIC_OBJECT_BYTES as usize,
                    false,
                )?;
                let digest: [u8; 32] = Sha256::digest(&bytes).into();
                let mem_sha = encode_hex_lower(&digest);
                if mem_sha != manifest.sha256 {
                    return Err(HubOpsError::Parse {
                        detail: format!(
                            "sha256 mismatch for '{}': got {mem_sha}, want {}",
                            art_path.display(),
                            manifest.sha256
                        ),
                    });
                }
                if let Some(preview) = build_source_preview(&rel_path, &bytes) {
                    source_previews.insert(manifest.id.clone(), preview);
                }
                if mode == SiteMode::Hub {
                    verified_objects.push((rel_path, bytes));
                }
            }
        }
    }

    let font_css = match fonts_dir {
        Some(dir) => {
            check_ancestors_no_symlink(out_dir)?;
            let (_emitted, css) = crate::webfont::stage_webfonts(dir, out_dir)?;
            css
        }
        None => String::new(),
    };

    let peer_taps = discover_peer_trinity_taps(catalog_path, brand);
    let marketplace = build_marketplace_shards_with_context(
        &spec.tap_id,
        &spec.manifests,
        &spec.listings,
        &rev.revoked_manifest_sha256s,
        spec.root_version,
        spec.snapshot_version,
        spec.revocation_epoch,
        brand,
        mode,
        &source_previews,
        &peer_taps,
        &font_css,
    )?;
    let shard_digests: Vec<HubDisplayShardDigest> = marketplace
        .shards
        .iter()
        .map(|s| s.digest.clone())
        .collect();

    let snap = build_signed_hub_snapshot_with_shards(
        &root,
        &rev,
        &spec.manifests,
        &shard_digests,
        &HubSnapshotVersions {
            generated_utc_secs: now_utc,
            expires_utc_secs: spec.expires_utc_secs,
            timestamp_version: spec.timestamp_version,
            snapshot_version: spec.snapshot_version,
            targets_versions,
        },
        &HubSnapshotSigningKeys {
            root: root_signers.clone(),
            timestamp: root_signers.clone(),
            snapshot: root_signers.clone(),
            revocation: root_signers,
            targets: target_signers,
        },
    )?;

    let snap_bytes = serde_json::to_vec(&snap).map_err(|e| {
        HubOpsError::Hub(HubError::InvalidMetadata {
            detail: e.to_string(),
        })
    })?;
    let allow_wasi_plugins = spec
        .manifests
        .iter()
        .any(|m| m.class == HubArtifactClass::WasiPlugin);
    let verified = verify_static_hub_snapshot(
        &snap_bytes,
        &root,
        &TufClientState::default(),
        now_utc,
        HubVerifyOptions { allow_wasi_plugins },
    )?;
    for gen_shard in &marketplace.shards {
        let Some(expected) = verified
            .snapshot
            .display_shards
            .iter()
            .find(|d| d.shard_id == gen_shard.shard.shard_id)
        else {
            return Err(HubOpsError::Hub(HubError::InvalidMetadata {
                detail: format!(
                    "verified snapshot missing display shard '{}'",
                    gen_shard.shard.shard_id
                ),
            }));
        };
        validate_display_shard(
            &gen_shard.shard,
            Some(expected),
            Some(&gen_shard.json_bytes),
        )?;
    }

    let written = emit_static_site_dir_with_fonts(
        out_dir,
        &root,
        &snap,
        Some(&marketplace),
        brand,
        mode,
        &font_css,
    )?;
    if mode == SiteMode::Hub && !verified_objects.is_empty() {
        let objects_root = out_dir.join("objects");
        for (rel_path, bytes) in verified_objects {
            let dest = objects_root.join(&rel_path);
            if let Some(parent) = dest.parent() {
                check_ancestors_no_symlink(parent)?;
                fs::create_dir_all(parent).map_err(|e| HubOpsError::Io {
                    path: parent.display().to_string(),
                    detail: e.to_string(),
                })?;
                let pm = check_no_symlink(parent)?;
                if !pm.file_type().is_dir() {
                    return Err(HubOpsError::Io {
                        path: parent.display().to_string(),
                        detail: "object output parent must be a real directory".to_owned(),
                    });
                }
            }
            write_file_atomic_nofollow(&dest, &bytes, false, true)?;
        }
    }
    Ok(written)
}

/// Generates a SigV4 presigned `GET` URL reading R2 credentials strictly from environment vars.
pub fn presign_from_env<F>(
    host: &str,
    path: &str,
    region: &str,
    amz_date: &str,
    expires_secs: u32,
    env_lookup: F,
) -> Result<String, HubOpsError>
where
    F: Fn(&str) -> Option<String>,
{
    let access_key = env_lookup(R2_ACCESS_KEY_ENV).ok_or(HubOpsError::MissingEnvVar {
        name: R2_ACCESS_KEY_ENV,
    })?;
    if access_key.trim().is_empty() {
        return Err(HubOpsError::EmptyEnvVar {
            name: R2_ACCESS_KEY_ENV,
        });
    }
    let secret_key = Zeroizing::new(env_lookup(R2_SECRET_KEY_ENV).ok_or(
        HubOpsError::MissingEnvVar {
            name: R2_SECRET_KEY_ENV,
        },
    )?);
    if secret_key.trim().is_empty() {
        return Err(HubOpsError::EmptyEnvVar {
            name: R2_SECRET_KEY_ENV,
        });
    }
    let secret_trimmed = Zeroizing::new(secret_key.trim().to_owned());
    let url = presign_r2_get_url(&SigV4PresignRequest {
        host,
        path,
        region,
        service: "s3",
        access_key_id: access_key.trim(),
        secret_access_key: &secret_trimmed,
        amz_date,
        expires_secs,
    })?;
    Ok(url)
}

/// Packs restricted (`0600`) Ed25519 signing seed files into a `0600` `SRX_HUB_KEYS_JSON` file.
/// Returns only non-secret `(key_id -> pubkey_hex)` pairs.
pub fn pack_signing_keys_json(
    keys_dir: &Path,
    key_ids: &[String],
    out_path: &Path,
    force: bool,
) -> Result<BTreeMap<String, String>, HubOpsError> {
    let dir_meta = check_no_symlink(keys_dir)?;
    if !dir_meta.file_type().is_dir() {
        return Err(HubOpsError::Io {
            path: keys_dir.display().to_string(),
            detail: "keys_dir must be a real directory".to_owned(),
        });
    }
    if let Some(parent) = out_path.parent()
        && !parent.as_os_str().is_empty()
    {
        check_ancestors_no_symlink(parent)?;
        if let Ok(pm) = fs::symlink_metadata(parent) {
            if pm.file_type().is_symlink() {
                return Err(HubOpsError::SymlinkRejected {
                    path: parent.display().to_string(),
                });
            }
            if !pm.file_type().is_dir() {
                return Err(HubOpsError::Io {
                    path: parent.display().to_string(),
                    detail: "output parent must be a real directory".to_owned(),
                });
            }
        } else {
            fs::create_dir_all(parent).map_err(|e| HubOpsError::Io {
                path: parent.display().to_string(),
                detail: e.to_string(),
            })?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(|e| {
                    HubOpsError::Io {
                        path: parent.display().to_string(),
                        detail: e.to_string(),
                    }
                })?;
            }
        }
    }
    if let Ok(meta) = fs::symlink_metadata(out_path) {
        if meta.file_type().is_symlink() {
            return Err(HubOpsError::SymlinkRejected {
                path: out_path.display().to_string(),
            });
        }
        if !force {
            return Err(HubOpsError::KeyFileExists {
                path: out_path.display().to_string(),
            });
        }
    }

    let mut selected = BTreeSet::new();
    if key_ids.is_empty() {
        for id in DEFAULT_CATALOG_KEY_IDS {
            selected.insert(id.to_owned());
        }
    } else {
        for id in key_ids {
            validate_key_id(id)?;
            selected.insert(id.clone());
        }
    }

    let mut pubkeys = BTreeMap::new();
    let mut json_buf = Zeroizing::new(String::from("{\n"));
    let total = selected.len();
    for (idx, key_id) in selected.into_iter().enumerate() {
        let key_path = keys_dir.join(format!("{key_id}.key"));
        let sk = load_signing_key_file(&key_path)?;
        let seed_bytes = Zeroizing::new(sk.to_bytes());
        let seed_hex = Zeroizing::new(encode_hex_lower(&*seed_bytes));
        let key_json = serde_json::to_string(&key_id).map_err(|e| HubOpsError::Parse {
            detail: format!("encode key_id JSON: {e}"),
        })?;
        json_buf.push_str("  ");
        json_buf.push_str(&key_json);
        json_buf.push_str(": \"");
        json_buf.push_str(&seed_hex);
        json_buf.push('"');
        if idx + 1 < total {
            json_buf.push(',');
        }
        json_buf.push('\n');
        pubkeys.insert(key_id, key_hex(&sk));
    }
    json_buf.push_str("}\n");

    write_file_atomic_nofollow(out_path, json_buf.as_bytes(), true, force)?;
    Ok(pubkeys)
}

/// Unpacks an `SRX_HUB_KEYS_JSON` object into restricted (`0600`) `<key_id>.key` files.
/// Validates every key ID and hex seed without echoing secret bytes in errors or return values.
pub fn unpack_signing_keys_json(
    raw_json: &str,
    keys_dir: &Path,
    force: bool,
) -> Result<Vec<String>, HubOpsError> {
    if let Ok(meta) = fs::symlink_metadata(keys_dir) {
        if meta.file_type().is_symlink() {
            return Err(HubOpsError::SymlinkRejected {
                path: keys_dir.display().to_string(),
            });
        }
        if !meta.file_type().is_dir() {
            return Err(HubOpsError::Io {
                path: keys_dir.display().to_string(),
                detail: "keys_dir must be a real directory".to_owned(),
            });
        }
    } else {
        fs::create_dir_all(keys_dir).map_err(|e| HubOpsError::Io {
            path: keys_dir.display().to_string(),
            detail: e.to_string(),
        })?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(keys_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
                HubOpsError::Io {
                    path: keys_dir.display().to_string(),
                    detail: e.to_string(),
                }
            })?;
        }
    }
    check_no_symlink(keys_dir)?;

    let entries: BTreeMap<String, String> =
        serde_json::from_str(raw_json).map_err(|_| HubOpsError::Parse {
            detail: "SRX_HUB_KEYS_JSON must be a JSON object mapping key_id to hex seed".to_owned(),
        })?;
    if entries.is_empty() {
        return Err(HubOpsError::Parse {
            detail: "SRX_HUB_KEYS_JSON must contain at least one signing key".to_owned(),
        });
    }

    let mut unpacked = Vec::with_capacity(entries.len());
    for (key_id, raw_seed) in entries {
        validate_key_id(&key_id)?;
        let key_path = keys_dir.join(format!("{key_id}.key"));
        let trimmed = Zeroizing::new(raw_seed.trim().to_owned());
        if trimmed.len() != 64 {
            return Err(HubOpsError::InvalidKeySeed {
                path: key_path.display().to_string(),
            });
        }
        let bytes = trimmed.as_bytes();
        let mut all_zero = true;
        for i in 0..32 {
            let hi = hex_nibble(bytes[i * 2]).ok_or_else(|| HubOpsError::InvalidKeySeed {
                path: key_path.display().to_string(),
            })?;
            let lo = hex_nibble(bytes[i * 2 + 1]).ok_or_else(|| HubOpsError::InvalidKeySeed {
                path: key_path.display().to_string(),
            })?;
            if (hi | lo) != 0 {
                all_zero = false;
            }
        }
        if all_zero {
            return Err(HubOpsError::InvalidKeySeed {
                path: key_path.display().to_string(),
            });
        }
        let content = Zeroizing::new(format!("{}\n", *trimmed));
        write_file_atomic_nofollow(&key_path, content.as_bytes(), true, force)?;
        unpacked.push(key_id);
    }
    Ok(unpacked)
}

/// Summary emitted by [`verify_catalog_artifacts`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CatalogCheckReport {
    pub catalog_path: String,
    pub tap_id: String,
    pub manifests_checked: usize,
    pub listings_checked: usize,
    pub classes: BTreeSet<String>,
}

fn validate_catalog_manifest_id(id: &str, class: HubArtifactClass) -> Result<(), HubOpsError> {
    if id.is_empty()
        || id.starts_with('/')
        || id.contains(['\\', '\0'])
        || id
            .split('/')
            .any(|seg| seg.is_empty() || seg == "." || seg == "..")
    {
        return Err(HubOpsError::Parse {
            detail: format!("unsafe manifest id '{id}'"),
        });
    }
    let prefix = class.delegation_prefix();
    if !id.starts_with(prefix) {
        return Err(HubOpsError::Parse {
            detail: format!(
                "manifest '{id}' must start with delegation prefix '{prefix}' for class '{}'",
                class.as_str()
            ),
        });
    }
    Ok(())
}

fn local_artifact_ext(class: HubArtifactClass) -> Option<&'static str> {
    match class {
        HubArtifactClass::Theme => Some(".toml"),
        HubArtifactClass::Skill => Some(".md"),
        HubArtifactClass::CedarPolicyPack => Some(".cedar"),
        HubArtifactClass::EvalSmokeSuite => Some(".json"),
        HubArtifactClass::WasiPlugin => Some(".wasm"),
        HubArtifactClass::ModelWeight => None,
    }
}

fn stream_file_sha256_hex(path: &Path) -> Result<String, HubOpsError> {
    let pre = check_no_symlink(path)?;
    if !pre.file_type().is_file() {
        return Err(HubOpsError::Io {
            path: path.display().to_string(),
            detail: "expected a regular non-symlink file".to_owned(),
        });
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let mut file = opts.open(path).map_err(|e| HubOpsError::Io {
        path: path.display().to_string(),
        detail: e.to_string(),
    })?;
    let post = file.metadata().map_err(|e| HubOpsError::Io {
        path: path.display().to_string(),
        detail: e.to_string(),
    })?;
    if !post.file_type().is_file() {
        return Err(HubOpsError::Io {
            path: path.display().to_string(),
            detail: "opened descriptor is not a regular file".to_owned(),
        });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if pre.dev() != post.dev() || pre.ino() != post.ino() {
            return Err(HubOpsError::Io {
                path: path.display().to_string(),
                detail: "file changed identity while opening".to_owned(),
            });
        }
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 16 * 1024];
    loop {
        let n = file.read(&mut buf).map_err(|e| HubOpsError::Io {
            path: path.display().to_string(),
            detail: e.to_string(),
        })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest: [u8; 32] = hasher.finalize().into();
    Ok(encode_hex_lower(&digest))
}

/// Audits a `CatalogPublishSpec` JSON file and verifies every local artifact digest and size.
pub fn verify_catalog_artifacts(
    catalog_path: &Path,
    artifacts_dir: &Path,
) -> Result<CatalogCheckReport, HubOpsError> {
    let dir_meta = check_no_symlink(artifacts_dir)?;
    if !dir_meta.file_type().is_dir() {
        return Err(HubOpsError::Io {
            path: artifacts_dir.display().to_string(),
            detail: "artifacts_dir must be a real directory".to_owned(),
        });
    }

    let raw_bytes = read_regular_file_capped_nofollow(catalog_path, MAX_CATALOG_JSON_BYTES, false)?;
    let raw = String::from_utf8(raw_bytes).map_err(|e| HubOpsError::Io {
        path: catalog_path.display().to_string(),
        detail: e.to_string(),
    })?;
    let spec: CatalogPublishSpec = serde_json::from_str(&raw).map_err(|e| HubOpsError::Parse {
        detail: e.to_string(),
    })?;
    if spec.root_key_ids.is_empty() {
        return Err(HubOpsError::Parse {
            detail: "root_key_ids must not be empty".to_owned(),
        });
    }
    if spec.manifests.is_empty() {
        return Err(HubOpsError::Parse {
            detail: "manifests must not be empty".to_owned(),
        });
    }

    let mut seen_ids = BTreeSet::new();
    let mut classes = BTreeSet::new();
    for manifest in &spec.manifests {
        validate_catalog_manifest_id(&manifest.id, manifest.class)?;
        if !seen_ids.insert(manifest.id.clone()) {
            return Err(HubOpsError::Parse {
                detail: format!("duplicate manifest id '{}'", manifest.id),
            });
        }
        let Some(delegation) = spec.target_delegations.get(&manifest.class) else {
            return Err(HubOpsError::Parse {
                detail: format!(
                    "missing target_delegations entry for class '{}'",
                    manifest.class.as_str()
                ),
            });
        };
        if delegation.threshold == 0 || delegation.key_ids.is_empty() {
            return Err(HubOpsError::Parse {
                detail: format!(
                    "invalid target_delegations entry for class '{}'",
                    manifest.class.as_str()
                ),
            });
        }
        if manifest.is_blind_holdout {
            return Err(HubOpsError::Parse {
                detail: format!(
                    "manifest '{}' sets is_blind_holdout=true (forbidden on public Hub)",
                    manifest.id
                ),
            });
        }
        if !is_allowed_hub_spdx(&manifest.license_spdx, manifest.class) {
            return Err(HubOpsError::Parse {
                detail: format!(
                    "manifest '{}' uses disallowed SPDX license '{}'",
                    manifest.id, manifest.license_spdx
                ),
            });
        }
        if !is_valid_sha256_lower(&manifest.sha256) {
            return Err(HubOpsError::Parse {
                detail: format!("manifest '{}' has invalid sha256 digest", manifest.id),
            });
        }
        if manifest.byte_size == 0 {
            return Err(HubOpsError::Parse {
                detail: format!("manifest '{}' has zero byte_size", manifest.id),
            });
        }
        if manifest.mirrors.is_empty() {
            return Err(HubOpsError::Parse {
                detail: format!(
                    "manifest '{}' must declare at least one mirror",
                    manifest.id
                ),
            });
        }
        validate_manifest_contents(manifest).map_err(|e| HubOpsError::Parse {
            detail: e.to_string(),
        })?;
        if let Some(ext) = local_artifact_ext(manifest.class) {
            let art_path = artifacts_dir.join(format!("{}{ext}", manifest.id));
            let art_meta = check_no_symlink(&art_path)?;
            if !art_meta.file_type().is_file() {
                return Err(HubOpsError::Parse {
                    detail: format!(
                        "artifact '{}' must be a regular non-symlink file",
                        art_path.display()
                    ),
                });
            }
            if art_meta.len() != manifest.byte_size {
                return Err(HubOpsError::Parse {
                    detail: format!(
                        "size mismatch for '{}': got {} bytes, want {} bytes",
                        art_path.display(),
                        art_meta.len(),
                        manifest.byte_size
                    ),
                });
            }
            let got_sha = stream_file_sha256_hex(&art_path)?;
            if got_sha != manifest.sha256 {
                return Err(HubOpsError::Parse {
                    detail: format!(
                        "sha256 mismatch for '{}': got {got_sha}, want {}",
                        art_path.display(),
                        manifest.sha256
                    ),
                });
            }
        }
        classes.insert(manifest.class.as_str().to_owned());
    }

    for listing in &spec.listings {
        if !seen_ids.contains(&listing.id) {
            return Err(HubOpsError::Parse {
                detail: format!("listing '{}' references missing manifest id", listing.id),
            });
        }
    }

    Ok(CatalogCheckReport {
        catalog_path: catalog_path.display().to_string(),
        tap_id: spec.tap_id,
        manifests_checked: spec.manifests.len(),
        listings_checked: spec.listings.len(),
        classes,
    })
}

#[cfg(test)]
mod ops_hardening_tests {
    use super::*;

    #[test]
    fn ops_rejects_bad_key_ids_all_zero_seed_and_symlink_ancestors() {
        for bad in ["", ".hidden", "a..b", "bad key", "bad\u{202E}id", "a/b"] {
            assert!(validate_key_id(bad).is_err(), "expected reject for {bad:?}");
        }
        assert!(validate_key_id("root-1").is_ok());

        let base = std::env::temp_dir().join(format!("srx-hub-ops-sec-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let _ = fs::create_dir_all(&base);

        let zero_key = base.join("zero.key");
        let _ = fs::write(&zero_key, format!("{}\n", "0".repeat(64)));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&zero_key, fs::Permissions::from_mode(0o600));
        }
        assert!(matches!(
            load_signing_key_file(&zero_key),
            Err(HubOpsError::InvalidKeySeed { .. })
        ));

        #[cfg(unix)]
        {
            let real = base.join("real");
            let link = base.join("link");
            let _ = fs::create_dir_all(&real);
            let _ = std::os::unix::fs::symlink(&real, &link);
            assert!(matches!(
                generate_signing_key_file(&link.join("nested"), "root-1", false),
                Err(HubOpsError::SymlinkRejected { .. })
            ));
            let keys_dir = base.join("keys");
            let _ = generate_signing_key_file(&keys_dir, "root-1", false);
            assert!(matches!(
                pack_signing_keys_json(
                    &keys_dir,
                    &["root-1".to_owned()],
                    &link.join("nested-pack").join("keys.json"),
                    false,
                ),
                Err(HubOpsError::SymlinkRejected { .. })
            ));
            assert!(!real.join("nested-pack").exists());
        }
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn unpack_signing_keys_round_trips_and_rejects_bad_inputs_without_leaks() {
        let base = std::env::temp_dir().join(format!("srx-hub-unpack-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let src_dir = base.join("src-keys");
        let dst_dir = base.join("dst-keys");
        let bundle = base.join("bundle.json");
        let ids: Vec<String> = vec!["root-1".to_owned(), "themes-1".to_owned()];
        for id in &ids {
            assert!(generate_signing_key_file(&src_dir, id, true).is_ok());
        }
        let packed = pack_signing_keys_json(&src_dir, &ids, &bundle, true);
        assert!(packed.is_ok());
        let Ok(raw_json) = fs::read_to_string(&bundle) else {
            panic!("bundle missing");
        };
        let unpacked = unpack_signing_keys_json(&raw_json, &dst_dir, true);
        assert_eq!(unpacked.ok(), Some(ids.clone()));
        for id in &ids {
            let path = dst_dir.join(format!("{id}.key"));
            let loaded = load_signing_key_file(&path);
            assert!(loaded.is_ok());
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = fs::symlink_metadata(&path) {
                    assert_eq!(meta.permissions().mode() & 0o777, 0o600);
                }
            }
        }

        let secret = "deadbeef_secret_not_hex_marker";
        let bad_hex = format!(r#"{{"root-1":"{secret}"}}"#);
        let err = unpack_signing_keys_json(&bad_hex, &dst_dir, true);
        assert!(matches!(err, Err(HubOpsError::InvalidKeySeed { .. })));
        if let Err(e) = err {
            assert!(!e.to_string().contains(secret));
        }
        let bad_id = format!(r#"{{"../escape":"{}"}}"#, "1".repeat(64));
        assert!(unpack_signing_keys_json(&bad_id, &dst_dir, true).is_err());

        let _ = fs::remove_dir_all(&base);
    }
}
