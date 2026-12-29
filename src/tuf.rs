//! Wire-identical `TUF` catalog metadata, snapshot builder, and verifier (`ADR-0014`).

use crate::dsse::{
    DsseError, HubDsseEnvelope, TufRoleDelegation, decode_hex_32, is_unsafe_text,
    sign_dsse_envelope, verify_dsse_threshold,
};
use crate::manifest::validate_manifest_contents;
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use subtle::ConstantTimeEq;
use thiserror::Error;

pub const HUB_SNAPSHOT_SCHEMA_VERSION: u32 = 1;
pub const HUB_MAX_SNAPSHOT_BYTES: usize = 2 * 1024 * 1024;
pub const HUB_WEIGHT_CHUNK_BYTES: u32 = 4 * 1024 * 1024;
pub const HUB_MAX_WEIGHT_CHUNKS: usize = 16_384;
pub const HUB_WASI_MAX_CAPABILITIES: usize = 64;
pub const HUB_WASI_HARD_MAX_FUEL_BUDGET: u64 = 100_000_000;
pub const HUB_WASI_HARD_MAX_LINEAR_MEMORY_BYTES: u64 = 256 * 1024 * 1024;
pub const HUB_WASI_HARD_MAX_WALL_TIMEOUT_MS: u64 = 300_000;
pub const HUB_WASI_HARD_MAX_TABLE_ELEMENTS: u32 = 65_536;
pub const HUB_DISPLAY_SHARD_SCHEMA_VERSION: u32 = 1;
pub const HUB_MAX_DISPLAY_SHARD_ROWS: usize = 100;
pub const HUB_MAX_DISPLAY_SHARD_GZIP_BYTES: usize = 120 * 1024;
pub const HUB_DEFAULT_TAP_ID: &str = "hub";

const MAX_DISPLAY_SUMMARY_BYTES: usize = 512;

pub const HUB_DSSE_ROOT_PAYLOAD_TYPE: &str = "application/vnd.sharbh.hub.tuf.root.v1+json";
pub const HUB_DSSE_TARGETS_PAYLOAD_TYPE: &str = "application/vnd.sharbh.hub.tuf.targets.v1+json";
pub const HUB_DSSE_SNAPSHOT_PAYLOAD_TYPE: &str = "application/vnd.sharbh.hub.tuf.snapshot.v1+json";
pub const HUB_DSSE_TIMESTAMP_PAYLOAD_TYPE: &str =
    "application/vnd.sharbh.hub.tuf.timestamp.v1+json";
pub const HUB_DSSE_REVOCATION_PAYLOAD_TYPE: &str =
    "application/vnd.sharbh.hub.tuf.revocation.v1+json";
pub const HUB_DSSE_MANIFEST_PAYLOAD_TYPE: &str = "application/vnd.sharbh.hub.manifest.v1+json";

const MAX_TUF_METADATA_BYTES: usize = 1024 * 1024;
const ALLOWED_BASE_SPDX: &[&str] = &[
    "MIT",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "Unlicense",
    "CC0-1.0",
    "Apache-2.0 WITH LLVM-exception",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HubArtifactClass {
    ModelWeight,
    Skill,
    CedarPolicyPack,
    Theme,
    EvalSmokeSuite,
    WasiPlugin,
}

impl HubArtifactClass {
    pub const fn delegation_prefix(self) -> &'static str {
        match self {
            Self::ModelWeight => "weights/",
            Self::Skill => "skills/",
            Self::CedarPolicyPack => "policies-cedar/",
            Self::Theme => "themes/",
            Self::EvalSmokeSuite => "evals-smoke/",
            Self::WasiPlugin => "plugins-wasi/",
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ModelWeight => "model_weight",
            Self::Skill => "skill",
            Self::CedarPolicyPack => "cedar_policy_pack",
            Self::Theme => "theme",
            Self::EvalSmokeSuite => "eval_smoke_suite",
            Self::WasiPlugin => "wasi_plugin",
        }
    }
}

/// Capability proof and resource bounds required for `WASI 0.3` Hub plugin manifests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WasiCapabilityProof {
    pub wit_world: String,
    pub declared_capabilities: Vec<String>,
    pub cedar_policy_sha256: String,
    pub max_fuel_budget: u64,
    pub max_linear_memory_bytes: u64,
    pub max_wall_timeout_ms: u64,
    pub max_table_elements: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TufRootMetadata {
    pub schema_version: u32,
    pub version: u64,
    pub expires_utc_secs: i64,
    pub keys: BTreeMap<String, String>,
    pub root: TufRoleDelegation,
    pub timestamp: TufRoleDelegation,
    pub snapshot: TufRoleDelegation,
    pub revocation: TufRoleDelegation,
    pub targets: BTreeMap<HubArtifactClass, TufRoleDelegation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TufTimestampMetadata {
    pub version: u64,
    pub expires_utc_secs: i64,
    pub snapshot_version: u64,
    pub snapshot_sha256: String,
    pub revocation_epoch: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TufTargetFileMeta {
    pub version: u64,
    pub sha256: String,
    pub bytes: u64,
}

/// Three-tier Hub artifact trust lattice shared with `srx-proto::hub`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HubTrustTier {
    Blocked,
    UserPinned,
    SignedManifest,
}

impl HubTrustTier {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blocked => "blocked",
            Self::UserPinned => "user_pinned",
            Self::SignedManifest => "signed_manifest",
        }
    }
}

/// Catalog listing visibility state inside a decoupled [`HubDisplayShard`] (`FF-173`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HubListingStatus {
    Active,
    Yanked,
    Tombstone,
}

impl HubListingStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Yanked => "yanked",
            Self::Tombstone => "tombstone",
        }
    }
}

/// Signed digest pointer binding a static [`HubDisplayShard`] outside the `2 MiB` snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubDisplayShardDigest {
    pub shard_id: String,
    pub facet: String,
    pub page: u32,
    pub sha256: String,
    pub gzip_bytes: u32,
    pub row_count: u16,
}

/// Display-only catalog row inside a paginated [`HubDisplayShard`] (`FF-173`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubDisplayRow {
    pub coordinate: String,
    pub id: String,
    pub class: HubArtifactClass,
    pub version: String,
    pub summary: String,
    pub license_spdx: String,
    pub trust_tier: HubTrustTier,
    pub status: HubListingStatus,
    pub byte_size: u64,
    pub sha256: String,
}

impl HubDisplayRow {
    /// Returns a copyable `srx plugin add` command unless tombstoned or blocked.
    pub fn install_command(&self) -> Option<String> {
        if self.status == HubListingStatus::Tombstone || self.trust_tier == HubTrustTier::Blocked {
            return None;
        }
        Some(format!("srx plugin add {}", self.coordinate))
    }
}

/// Paginated static display shard (`<= 100` rows, `<= 120 KiB` gzip) decoupled from snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubDisplayShard {
    pub schema_version: u32,
    pub shard_id: String,
    pub facet: String,
    pub page: u32,
    pub total_pages: u32,
    pub rows: Vec<HubDisplayRow>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TufSnapshotMetadata {
    pub version: u64,
    pub expires_utc_secs: i64,
    pub targets_versions: BTreeMap<HubArtifactClass, TufTargetFileMeta>,
    pub revocation_epoch: u64,
    pub revocation_sha256: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub display_shards: Vec<HubDisplayShardDigest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TufRevocationMetadata {
    pub epoch: u64,
    pub expires_utc_secs: i64,
    pub revoked_key_ids: Vec<String>,
    pub revoked_manifest_sha256s: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubTargetDigest {
    pub sha256: String,
    pub byte_size: u64,
    pub license_spdx: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TufTargetsMetadata {
    pub class: HubArtifactClass,
    pub version: u64,
    pub expires_utc_secs: i64,
    pub manifests: BTreeMap<String, HubTargetDigest>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MirrorLocator {
    pub url: String,
    pub commit_oid: Option<String>,
    pub provider: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HubManifest {
    pub schema_version: u32,
    pub id: String,
    pub class: HubArtifactClass,
    pub version: String,
    pub license_spdx: String,
    pub sha256: String,
    pub byte_size: u64,
    pub chunk_size: u32,
    pub chunk_sha256s: Vec<String>,
    pub mirrors: Vec<MirrorLocator>,
    pub canonical_chat_template: Option<String>,
    pub is_blind_holdout: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wasi_capability_proof: Option<WasiCapabilityProof>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticHubSnapshot {
    pub schema_version: u32,
    pub generated_utc_secs: i64,
    pub root_envelope: HubDsseEnvelope,
    pub timestamp_envelope: HubDsseEnvelope,
    pub snapshot_envelope: HubDsseEnvelope,
    pub revocation_envelope: HubDsseEnvelope,
    pub targets_envelopes: BTreeMap<HubArtifactClass, HubDsseEnvelope>,
    pub manifest_envelopes: BTreeMap<String, HubDsseEnvelope>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TufClientState {
    pub root_version: u64,
    pub timestamp_version: u64,
    pub snapshot_version: u64,
    pub revocation_epoch: u64,
    pub targets_versions: BTreeMap<HubArtifactClass, u64>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HubVerifyOptions {
    pub allow_wasi_plugins: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedHubSnapshot {
    pub root: TufRootMetadata,
    pub timestamp: TufTimestampMetadata,
    pub snapshot: TufSnapshotMetadata,
    pub revocation: TufRevocationMetadata,
    pub manifests: BTreeMap<String, HubManifest>,
    pub next_client_state: TufClientState,
}

#[derive(Debug)]
pub struct HubSnapshotSigningKeys<'a> {
    pub root: Vec<(&'a str, &'a SigningKey)>,
    pub timestamp: Vec<(&'a str, &'a SigningKey)>,
    pub snapshot: Vec<(&'a str, &'a SigningKey)>,
    pub revocation: Vec<(&'a str, &'a SigningKey)>,
    pub targets: BTreeMap<HubArtifactClass, Vec<(&'a str, &'a SigningKey)>>,
}

#[derive(Debug, Clone)]
pub struct HubSnapshotVersions {
    pub generated_utc_secs: i64,
    pub expires_utc_secs: i64,
    pub timestamp_version: u64,
    pub snapshot_version: u64,
    pub targets_versions: BTreeMap<HubArtifactClass, u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum HubError {
    #[error("snapshot size {actual} exceeds limit {max}")]
    SnapshotTooLarge { actual: usize, max: usize },
    #[error("DSSE error: {0}")]
    Dsse(#[from] DsseError),
    #[error("invalid hub metadata: {detail}")]
    InvalidMetadata { detail: String },
    #[error("rollback detected for '{role}': incoming {incoming} < pinned {pinned}")]
    RollbackDetected {
        role: String,
        incoming: u64,
        pinned: u64,
    },
    #[error("metadata '{role}' expired at {expires_utc_secs}")]
    MetadataExpired { role: String, expires_utc_secs: i64 },
    #[error("manifest digest '{sha256}' is revoked")]
    ManifestRevoked { sha256: String },
    #[error("digest mismatch for '{context}'")]
    DigestMismatch { context: String },
    #[error("license '{spdx}' not allowed for '{class}'")]
    LicenseNotAllowed { spdx: String, class: String },
    #[error("blind holdout artifact '{id}' forbidden on public Hub")]
    BlindHoldoutForbidden { id: String },
    #[error("WASI 0.3 plugin '{id}' rejected because allow_wasi_plugins is false")]
    WasiPluginDisabled { id: String },
    #[error("invalid WASI 0.3 capability proof for '{id}': {detail}")]
    InvalidWasiCapabilityProof { id: String, detail: String },
    #[error("invalid manifest '{id}': {detail}")]
    InvalidManifest { id: String, detail: String },
}

/// Computes lowercase SHA-256 hex digest.
pub fn sha256_hex_lower(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub(crate) fn is_valid_sha256_lower(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn is_invisible_format(ch: char) -> bool {
    matches!(
        ch,
        '\u{00AD}'
            | '\u{034F}'
            | '\u{061C}'
            | '\u{115F}'..='\u{1160}'
            | '\u{17B4}'..='\u{17B5}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{2029}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{206F}'
            | '\u{3164}'
            | '\u{FEFF}'
            | '\u{FFA0}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// Validates an `ADR-0015` tap identifier (`1..=64` lowercase ASCII `[a-z0-9][a-z0-9_-]*`).
pub fn is_valid_tap_id(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'-' | b'_'))
}

/// Validates display shard digest commitments inside [`TufSnapshotMetadata`].
pub fn validate_display_shard_digests(digests: &[HubDisplayShardDigest]) -> Result<(), HubError> {
    let mut seen_ids = BTreeSet::new();
    for shard in digests {
        if is_unsafe_text(&shard.shard_id) || is_unsafe_text(&shard.facet) {
            return Err(HubError::InvalidMetadata {
                detail: "display shard id or facet is empty or unsafe".to_owned(),
            });
        }
        if !seen_ids.insert(shard.shard_id.as_str()) {
            return Err(HubError::InvalidMetadata {
                detail: format!("duplicate display shard_id '{}'", shard.shard_id),
            });
        }
        if usize::from(shard.row_count) > HUB_MAX_DISPLAY_SHARD_ROWS {
            return Err(HubError::InvalidMetadata {
                detail: format!(
                    "display shard '{}' row_count {} exceeds {HUB_MAX_DISPLAY_SHARD_ROWS}",
                    shard.shard_id, shard.row_count
                ),
            });
        }
        if shard.gzip_bytes as usize > HUB_MAX_DISPLAY_SHARD_GZIP_BYTES {
            return Err(HubError::InvalidMetadata {
                detail: format!(
                    "display shard '{}' gzip_bytes {} exceeds {HUB_MAX_DISPLAY_SHARD_GZIP_BYTES}",
                    shard.shard_id, shard.gzip_bytes
                ),
            });
        }
        if !is_valid_sha256_lower(&shard.sha256) {
            return Err(HubError::InvalidMetadata {
                detail: format!(
                    "invalid sha256 digest for display shard '{}'",
                    shard.shard_id
                ),
            });
        }
    }
    Ok(())
}

/// Validates a decoupled paginated [`HubDisplayShard`] against `FF-173` bounds and optional digest.
pub fn validate_display_shard(
    shard: &HubDisplayShard,
    expected_digest: Option<&HubDisplayShardDigest>,
    shard_bytes: Option<&[u8]>,
) -> Result<(), HubError> {
    if shard.schema_version != HUB_DISPLAY_SHARD_SCHEMA_VERSION {
        return Err(HubError::InvalidMetadata {
            detail: format!(
                "unsupported display shard schema_version {}",
                shard.schema_version
            ),
        });
    }
    if is_unsafe_text(&shard.shard_id) || is_unsafe_text(&shard.facet) {
        return Err(HubError::InvalidMetadata {
            detail: "display shard id or facet is empty or unsafe".to_owned(),
        });
    }
    if shard.total_pages == 0 || shard.page >= shard.total_pages {
        return Err(HubError::InvalidMetadata {
            detail: format!(
                "invalid display shard pagination page={} total_pages={}",
                shard.page, shard.total_pages
            ),
        });
    }
    if shard.rows.len() > HUB_MAX_DISPLAY_SHARD_ROWS {
        return Err(HubError::InvalidMetadata {
            detail: format!(
                "display shard '{}' rows {} exceeds {HUB_MAX_DISPLAY_SHARD_ROWS}",
                shard.shard_id,
                shard.rows.len()
            ),
        });
    }
    if let Some(digest) = expected_digest {
        validate_display_shard_digests(std::slice::from_ref(digest))?;
        if digest.shard_id != shard.shard_id
            || digest.facet != shard.facet
            || digest.page != shard.page
            || usize::from(digest.row_count) != shard.rows.len()
        {
            return Err(HubError::DigestMismatch {
                context: format!("display shard metadata for '{}'", shard.shard_id),
            });
        }
        if let Some(raw) = shard_bytes {
            ct_eq_sha256(raw, &digest.sha256, &shard.shard_id)?;
        }
    }
    let mut seen_coordinates = BTreeSet::new();
    let mut seen_ids = BTreeSet::new();
    for row in &shard.rows {
        if is_unsafe_text(&row.coordinate)
            || is_unsafe_text(&row.id)
            || is_unsafe_text(&row.version)
            || row.summary.len() > MAX_DISPLAY_SUMMARY_BYTES
            || row
                .summary
                .chars()
                .any(|c| c == '\0' || c.is_control() || is_invisible_format(c))
        {
            return Err(HubError::InvalidMetadata {
                detail: format!("invalid display row text for '{}'", row.id),
            });
        }
        if !seen_coordinates.insert(row.coordinate.as_str()) || !seen_ids.insert(row.id.as_str()) {
            return Err(HubError::InvalidMetadata {
                detail: format!("duplicate display row '{}' ({})", row.id, row.coordinate),
            });
        }
        if !is_valid_sha256_lower(&row.sha256) || row.sha256.bytes().all(|b| b == b'0') {
            return Err(HubError::InvalidMetadata {
                detail: format!("invalid sha256 digest for display row '{}'", row.id),
            });
        }
        let Some((lhs, ver)) = row.coordinate.split_once('@') else {
            return Err(HubError::InvalidMetadata {
                detail: format!("coordinate '{}' missing '@version'", row.coordinate),
            });
        };
        if ver != row.version || lhs.contains("..") || lhs.contains('\\') || lhs.contains(' ') {
            return Err(HubError::InvalidMetadata {
                detail: format!("invalid coordinate '{}'", row.coordinate),
            });
        }
        let Some(tap_prefix) = lhs.strip_suffix(&format!("/{}", row.id)) else {
            return Err(HubError::InvalidMetadata {
                detail: format!(
                    "coordinate '{}' does not match id '{}'",
                    row.coordinate, row.id
                ),
            });
        };
        if !is_valid_tap_id(tap_prefix) {
            return Err(HubError::InvalidMetadata {
                detail: format!("invalid tap_id '{tap_prefix}' in coordinate"),
            });
        }
        if !row.id.starts_with(row.class.delegation_prefix()) {
            return Err(HubError::InvalidMetadata {
                detail: format!(
                    "id '{}' violates prefix {}",
                    row.id,
                    row.class.delegation_prefix()
                ),
            });
        }
        if row.status != HubListingStatus::Tombstone
            && !is_allowed_hub_spdx(&row.license_spdx, row.class)
        {
            return Err(HubError::LicenseNotAllowed {
                spdx: row.license_spdx.clone(),
                class: row.class.as_str().to_owned(),
            });
        }
    }
    Ok(())
}

fn ct_eq_sha256(bytes: &[u8], expected_hex: &str, context: &str) -> Result<(), HubError> {
    let expected = decode_hex_32(expected_hex)?;
    let actual: [u8; 32] = Sha256::digest(bytes).into();
    if actual.ct_eq(&expected).unwrap_u8() != 1 {
        return Err(HubError::DigestMismatch {
            context: context.to_owned(),
        });
    }
    Ok(())
}

/// Closed `P-13` SPDX allowlist (`CC-BY-4.0` allowed strictly for `ModelWeight`).
pub fn is_allowed_hub_spdx(spdx: &str, class: HubArtifactClass) -> bool {
    if is_unsafe_text(spdx) || spdx.trim() != spdx {
        return false;
    }
    ALLOWED_BASE_SPDX.contains(&spdx)
        || (class == HubArtifactClass::ModelWeight && spdx == "CC-BY-4.0")
}

fn is_valid_kebab(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !s.starts_with('-')
        && !s.ends_with('-')
}

fn is_valid_wit_world(raw: &str) -> bool {
    let Some((left, version)) = raw.split_once('@') else {
        return false;
    };
    let mut parts = version.split('.');
    let (Some(maj), Some(min), Some(pat), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    if ![maj, min, pat]
        .iter()
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
    {
        return false;
    }
    let Some((ns_pkg, iface)) = left.split_once('/') else {
        return false;
    };
    let Some((ns, pkg)) = ns_pkg.split_once(':') else {
        return false;
    };
    is_valid_kebab(ns) && is_valid_kebab(pkg) && is_valid_kebab(iface)
}

fn is_valid_capability(cap: &str) -> bool {
    if is_unsafe_text(cap) || cap.contains('*') {
        return false;
    }
    if matches!(
        cap,
        "blob_read" | "blob_write" | "event_emit" | "clock_read"
    ) {
        return true;
    }
    if let Some(tool) = cap.strip_prefix("tool_invoke:") {
        return !tool.is_empty()
            && tool.len() <= 64
            && !tool.contains("..")
            && tool
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-' || b == b'.');
    }
    if let Some(wit) = cap.strip_prefix("custom:") {
        return is_valid_wit_world(wit);
    }
    false
}

fn is_valid_https_wasi_mirror_url(raw: &str) -> bool {
    const MAX_MIRROR_URL_BYTES: usize = 2048;
    if raw.len() > MAX_MIRROR_URL_BYTES
        || raw.contains('\\')
        || raw
            .chars()
            .any(|c| c == '\0' || c.is_control() || c.is_whitespace() || is_invisible_format(c))
    {
        return false;
    }
    let Some(rest) = raw.strip_prefix("https://") else {
        return false;
    };
    let Some(slash_idx) = rest.find('/') else {
        return false;
    };
    let authority = &rest[..slash_idx];
    if authority.is_empty() || authority.contains('@') || authority.contains(['?', '#']) {
        return false;
    }
    let (host, port_opt) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = after_open.split_once(']') else {
            return false;
        };
        if ipv6.parse::<std::net::Ipv6Addr>().is_err() {
            return false;
        }
        let port = if tail.is_empty() {
            None
        } else if let Some(p) = tail.strip_prefix(':') {
            Some(p)
        } else {
            return false;
        };
        (ipv6, port)
    } else if let Some((h, p)) = authority.split_once(':') {
        (h, Some(p))
    } else {
        (authority, None)
    };
    if !authority.starts_with('[')
        && (host.is_empty()
            || host.starts_with('-')
            || host.starts_with('.')
            || host.ends_with('.')
            || host.ends_with('-')
            || host.contains("..")
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-'))
    {
        return false;
    }
    if let Some(port_str) = port_opt {
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return false;
        }
        if !port_str.parse::<u16>().is_ok_and(|p| p > 0) {
            return false;
        }
    }
    let path_only = rest[slash_idx..]
        .split(['?', '#'])
        .next()
        .unwrap_or("")
        .to_ascii_lowercase();
    !path_only.contains("//")
        && !path_only.contains("%2e")
        && !path_only.contains("%2f")
        && !path_only.contains("%5c")
        && !path_only.contains("%00")
        && !path_only.split('/').any(|seg| seg == "." || seg == "..")
        && path_only.ends_with(".wasm")
}

/// Validates a `WASI 0.3` plugin's [`WasiCapabilityProof`] and `.wasm` mirror URLs.
pub fn validate_wasi_manifest(manifest: &HubManifest) -> Result<(), HubError> {
    let Some(proof) = &manifest.wasi_capability_proof else {
        return Err(HubError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: "missing wasi_capability_proof".to_owned(),
        });
    };
    if !is_valid_wit_world(&proof.wit_world) {
        return Err(HubError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: format!("invalid wit_world '{}'", proof.wit_world),
        });
    }
    if proof.declared_capabilities.is_empty()
        || proof.declared_capabilities.len() > HUB_WASI_MAX_CAPABILITIES
    {
        return Err(HubError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: format!("capability count must be 1..={HUB_WASI_MAX_CAPABILITIES}"),
        });
    }
    let mut seen = BTreeSet::new();
    for cap in &proof.declared_capabilities {
        if !is_valid_capability(cap) || !seen.insert(cap.as_str()) {
            return Err(HubError::InvalidWasiCapabilityProof {
                id: manifest.id.clone(),
                detail: format!("invalid or duplicate capability '{cap}'"),
            });
        }
    }
    if !is_valid_sha256_lower(&proof.cedar_policy_sha256) {
        return Err(HubError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: "invalid cedar_policy_sha256".to_owned(),
        });
    }
    if proof.max_fuel_budget == 0 || proof.max_fuel_budget > HUB_WASI_HARD_MAX_FUEL_BUDGET {
        return Err(HubError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: "max_fuel_budget out of bounds".to_owned(),
        });
    }
    if proof.max_linear_memory_bytes == 0
        || proof.max_linear_memory_bytes > HUB_WASI_HARD_MAX_LINEAR_MEMORY_BYTES
    {
        return Err(HubError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: "max_linear_memory_bytes out of bounds".to_owned(),
        });
    }
    if proof.max_wall_timeout_ms == 0
        || proof.max_wall_timeout_ms > HUB_WASI_HARD_MAX_WALL_TIMEOUT_MS
    {
        return Err(HubError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: "max_wall_timeout_ms out of bounds".to_owned(),
        });
    }
    if proof.max_table_elements > HUB_WASI_HARD_MAX_TABLE_ELEMENTS {
        return Err(HubError::InvalidWasiCapabilityProof {
            id: manifest.id.clone(),
            detail: "max_table_elements out of bounds".to_owned(),
        });
    }
    for mirror in &manifest.mirrors {
        if !is_valid_https_wasi_mirror_url(&mirror.url) {
            return Err(HubError::InvalidWasiCapabilityProof {
                id: manifest.id.clone(),
                detail: format!(
                    "WASI plugin mirror '{}' must be a valid https:// URL ending with .wasm",
                    mirror.url
                ),
            });
        }
    }
    Ok(())
}

/// Verifies a static signed [`StaticHubSnapshot`] against a pinned `TUF` root.
pub fn verify_static_hub_snapshot(
    snapshot_json: &[u8],
    pinned_root: &TufRootMetadata,
    local_state: &TufClientState,
    now_utc_secs: i64,
    opts: HubVerifyOptions,
) -> Result<VerifiedHubSnapshot, HubError> {
    if snapshot_json.len() > HUB_MAX_SNAPSHOT_BYTES {
        return Err(HubError::SnapshotTooLarge {
            actual: snapshot_json.len(),
            max: HUB_MAX_SNAPSHOT_BYTES,
        });
    }
    let pkg: StaticHubSnapshot =
        serde_json::from_slice(snapshot_json).map_err(|e| HubError::InvalidMetadata {
            detail: format!("snapshot JSON: {e}"),
        })?;
    if pkg.schema_version != HUB_SNAPSHOT_SCHEMA_VERSION {
        return Err(HubError::InvalidMetadata {
            detail: format!("unsupported snapshot schema_version {}", pkg.schema_version),
        });
    }
    let empty_rev = BTreeSet::new();
    if pkg.root_envelope.signatures.len() > 32 {
        return Err(HubError::Dsse(DsseError::SignatureInvalid {
            detail: "root signature count must be 1..=32".to_owned(),
        }));
    }
    let pinned_root_keys: BTreeSet<&str> = pinned_root
        .root
        .key_ids
        .iter()
        .map(String::as_str)
        .collect();
    let mut pinned_sigs = Vec::new();
    let mut extra_sigs = Vec::new();
    let mut seen_root_keyids = BTreeSet::new();
    for sig in &pkg.root_envelope.signatures {
        if !seen_root_keyids.insert(sig.keyid.as_str()) {
            return Err(HubError::Dsse(DsseError::SignatureInvalid {
                detail: format!("duplicate root signature keyid '{}'", sig.keyid),
            }));
        }
        if pinned_root_keys.contains(sig.keyid.as_str()) {
            pinned_sigs.push(sig.clone());
        } else {
            extra_sigs.push(sig.clone());
        }
    }
    let pinned_root_env = HubDsseEnvelope {
        payload_type: pkg.root_envelope.payload_type.clone(),
        payload: pkg.root_envelope.payload.clone(),
        signatures: pinned_sigs,
    };
    let (root_bytes, _) = verify_dsse_threshold(
        "root",
        HUB_DSSE_ROOT_PAYLOAD_TYPE,
        &pinned_root_env,
        &pinned_root.keys,
        &pinned_root.root,
        &empty_rev,
        MAX_TUF_METADATA_BYTES,
    )?;
    let active_root: TufRootMetadata =
        serde_json::from_slice(&root_bytes).map_err(|e| HubError::InvalidMetadata {
            detail: format!("root JSON: {e}"),
        })?;
    if active_root.schema_version != HUB_SNAPSHOT_SCHEMA_VERSION {
        return Err(HubError::InvalidMetadata {
            detail: format!(
                "unsupported root schema_version {}",
                active_root.schema_version
            ),
        });
    }
    let min_root = pinned_root.version.max(local_state.root_version);
    if active_root.version < min_root {
        return Err(HubError::RollbackDetected {
            role: "root".to_owned(),
            incoming: active_root.version,
            pinned: min_root,
        });
    }
    if active_root.version > pinned_root.version {
        let active_root_keys: BTreeSet<&str> = active_root
            .root
            .key_ids
            .iter()
            .map(String::as_str)
            .collect();
        for extra in &extra_sigs {
            if !active_root_keys.contains(extra.keyid.as_str()) {
                return Err(HubError::Dsse(DsseError::SignatureInvalid {
                    detail: format!("unauthorized root rotation signer '{}'", extra.keyid),
                }));
            }
        }
        let active_sigs: Vec<_> = pkg
            .root_envelope
            .signatures
            .iter()
            .filter(|sig| active_root_keys.contains(sig.keyid.as_str()))
            .cloned()
            .collect();
        let active_root_env = HubDsseEnvelope {
            payload_type: pkg.root_envelope.payload_type.clone(),
            payload: pkg.root_envelope.payload.clone(),
            signatures: active_sigs,
        };
        let _ = verify_dsse_threshold(
            "root",
            HUB_DSSE_ROOT_PAYLOAD_TYPE,
            &active_root_env,
            &active_root.keys,
            &active_root.root,
            &empty_rev,
            MAX_TUF_METADATA_BYTES,
        )?;
    } else if !extra_sigs.is_empty() {
        let _ = verify_dsse_threshold(
            "root",
            HUB_DSSE_ROOT_PAYLOAD_TYPE,
            &pkg.root_envelope,
            &pinned_root.keys,
            &pinned_root.root,
            &empty_rev,
            MAX_TUF_METADATA_BYTES,
        )?;
    }
    if active_root.expires_utc_secs <= now_utc_secs {
        return Err(HubError::MetadataExpired {
            role: "root".to_owned(),
            expires_utc_secs: active_root.expires_utc_secs,
        });
    }

    let (rev_bytes, _) = verify_dsse_threshold(
        "revocation",
        HUB_DSSE_REVOCATION_PAYLOAD_TYPE,
        &pkg.revocation_envelope,
        &active_root.keys,
        &active_root.revocation,
        &empty_rev,
        MAX_TUF_METADATA_BYTES,
    )?;
    let revocation: TufRevocationMetadata =
        serde_json::from_slice(&rev_bytes).map_err(|e| HubError::InvalidMetadata {
            detail: format!("revocation JSON: {e}"),
        })?;
    if revocation.epoch < local_state.revocation_epoch {
        return Err(HubError::RollbackDetected {
            role: "revocation".to_owned(),
            incoming: revocation.epoch,
            pinned: local_state.revocation_epoch,
        });
    }
    if revocation.expires_utc_secs <= now_utc_secs {
        return Err(HubError::MetadataExpired {
            role: "revocation".to_owned(),
            expires_utc_secs: revocation.expires_utc_secs,
        });
    }
    let revoked_keys: BTreeSet<String> = revocation.revoked_key_ids.iter().cloned().collect();
    let mut revoked_manifests = BTreeSet::new();
    for digest in &revocation.revoked_manifest_sha256s {
        if !is_valid_sha256_lower(digest) {
            return Err(HubError::InvalidMetadata {
                detail: format!("invalid revoked_manifest_sha256 '{digest}'"),
            });
        }
        revoked_manifests.insert(digest.clone());
    }

    let (ts_bytes, _) = verify_dsse_threshold(
        "timestamp",
        HUB_DSSE_TIMESTAMP_PAYLOAD_TYPE,
        &pkg.timestamp_envelope,
        &active_root.keys,
        &active_root.timestamp,
        &revoked_keys,
        MAX_TUF_METADATA_BYTES,
    )?;
    let timestamp: TufTimestampMetadata =
        serde_json::from_slice(&ts_bytes).map_err(|e| HubError::InvalidMetadata {
            detail: format!("timestamp JSON: {e}"),
        })?;
    if timestamp.version < local_state.timestamp_version {
        return Err(HubError::RollbackDetected {
            role: "timestamp".to_owned(),
            incoming: timestamp.version,
            pinned: local_state.timestamp_version,
        });
    }
    if timestamp.expires_utc_secs <= now_utc_secs {
        return Err(HubError::MetadataExpired {
            role: "timestamp".to_owned(),
            expires_utc_secs: timestamp.expires_utc_secs,
        });
    }

    let (snap_bytes, _) = verify_dsse_threshold(
        "snapshot",
        HUB_DSSE_SNAPSHOT_PAYLOAD_TYPE,
        &pkg.snapshot_envelope,
        &active_root.keys,
        &active_root.snapshot,
        &revoked_keys,
        MAX_TUF_METADATA_BYTES,
    )?;
    ct_eq_sha256(&snap_bytes, &timestamp.snapshot_sha256, "snapshot")?;
    let snapshot: TufSnapshotMetadata =
        serde_json::from_slice(&snap_bytes).map_err(|e| HubError::InvalidMetadata {
            detail: format!("snapshot role JSON: {e}"),
        })?;
    if snapshot.version < local_state.snapshot_version {
        return Err(HubError::RollbackDetected {
            role: "snapshot".to_owned(),
            incoming: snapshot.version,
            pinned: local_state.snapshot_version,
        });
    }
    if snapshot.expires_utc_secs <= now_utc_secs {
        return Err(HubError::MetadataExpired {
            role: "snapshot".to_owned(),
            expires_utc_secs: snapshot.expires_utc_secs,
        });
    }
    if snapshot.version != timestamp.snapshot_version {
        return Err(HubError::InvalidMetadata {
            detail: format!(
                "snapshot version {} does not match timestamp snapshot_version {}",
                snapshot.version, timestamp.snapshot_version
            ),
        });
    }
    if snapshot.revocation_epoch != timestamp.revocation_epoch {
        return Err(HubError::InvalidMetadata {
            detail: format!(
                "snapshot revocation_epoch {} does not match timestamp revocation_epoch {}",
                snapshot.revocation_epoch, timestamp.revocation_epoch
            ),
        });
    }
    if revocation.epoch != snapshot.revocation_epoch {
        return Err(HubError::InvalidMetadata {
            detail: format!(
                "revocation epoch {} does not match snapshot revocation_epoch {}",
                revocation.epoch, snapshot.revocation_epoch
            ),
        });
    }
    ct_eq_sha256(&rev_bytes, &snapshot.revocation_sha256, "revocation")?;
    validate_display_shard_digests(&snapshot.display_shards)?;

    if pkg.targets_envelopes.len() != snapshot.targets_versions.len() {
        return Err(HubError::InvalidMetadata {
            detail: format!(
                "targets_envelopes count {} does not match snapshot targets_versions count {}",
                pkg.targets_envelopes.len(),
                snapshot.targets_versions.len()
            ),
        });
    }
    let mut next_targets_versions = local_state.targets_versions.clone();
    let mut expected_manifests = BTreeMap::new();
    for (&class, meta) in &snapshot.targets_versions {
        let Some(delegation) = active_root.targets.get(&class) else {
            return Err(HubError::InvalidMetadata {
                detail: format!("missing delegation for {}", class.as_str()),
            });
        };
        let Some(env) = pkg.targets_envelopes.get(&class) else {
            return Err(HubError::DigestMismatch {
                context: format!("missing targets envelope {}", class.as_str()),
            });
        };
        let (t_bytes, _) = verify_dsse_threshold(
            class.as_str(),
            HUB_DSSE_TARGETS_PAYLOAD_TYPE,
            env,
            &active_root.keys,
            delegation,
            &revoked_keys,
            MAX_TUF_METADATA_BYTES,
        )?;
        ct_eq_sha256(&t_bytes, &meta.sha256, class.as_str())?;
        if t_bytes.len() as u64 != meta.bytes {
            return Err(HubError::DigestMismatch {
                context: format!("targets byte length for {}", class.as_str()),
            });
        }
        let targets: TufTargetsMetadata =
            serde_json::from_slice(&t_bytes).map_err(|e| HubError::InvalidMetadata {
                detail: format!("targets JSON: {e}"),
            })?;
        if targets.class != class {
            return Err(HubError::InvalidMetadata {
                detail: format!(
                    "targets class '{}' does not match delegated class '{}'",
                    targets.class.as_str(),
                    class.as_str()
                ),
            });
        }
        if targets.version != meta.version {
            return Err(HubError::InvalidMetadata {
                detail: format!(
                    "targets version {} for '{}' does not match snapshot version {}",
                    targets.version,
                    class.as_str(),
                    meta.version
                ),
            });
        }
        if targets.expires_utc_secs <= now_utc_secs {
            return Err(HubError::MetadataExpired {
                role: class.as_str().to_owned(),
                expires_utc_secs: targets.expires_utc_secs,
            });
        }
        if let Some(&prev) = local_state.targets_versions.get(&class)
            && targets.version < prev
        {
            return Err(HubError::RollbackDetected {
                role: class.as_str().to_owned(),
                incoming: targets.version,
                pinned: prev,
            });
        }
        next_targets_versions.insert(class, targets.version);
        for (id, digest) in targets.manifests {
            if !id.starts_with(class.delegation_prefix()) {
                return Err(HubError::InvalidMetadata {
                    detail: format!("id '{id}' violates prefix {}", class.delegation_prefix()),
                });
            }
            expected_manifests.insert(id, (class, digest));
        }
    }

    if pkg.manifest_envelopes.len() != expected_manifests.len() {
        return Err(HubError::InvalidMetadata {
            detail: format!(
                "manifest_envelopes count {} does not match expected manifest count {}",
                pkg.manifest_envelopes.len(),
                expected_manifests.len()
            ),
        });
    }
    let mut manifests = BTreeMap::new();
    for (id, (class, digest)) in expected_manifests {
        let Some(delegation) = active_root.targets.get(&class) else {
            return Err(HubError::InvalidMetadata {
                detail: format!("missing delegation for {}", class.as_str()),
            });
        };
        let Some(env) = pkg.manifest_envelopes.get(&id) else {
            return Err(HubError::DigestMismatch {
                context: format!("missing manifest envelope '{id}'"),
            });
        };
        let (m_bytes, _) = verify_dsse_threshold(
            class.as_str(),
            HUB_DSSE_MANIFEST_PAYLOAD_TYPE,
            env,
            &active_root.keys,
            delegation,
            &revoked_keys,
            MAX_TUF_METADATA_BYTES,
        )?;
        ct_eq_sha256(&m_bytes, &digest.sha256, &id)?;
        let m_sha = sha256_hex_lower(&m_bytes);
        if revoked_manifests.contains(&m_sha) {
            return Err(HubError::ManifestRevoked { sha256: m_sha });
        }
        let manifest: HubManifest =
            serde_json::from_slice(&m_bytes).map_err(|e| HubError::InvalidMetadata {
                detail: format!("manifest JSON '{id}': {e}"),
            })?;
        if manifest.id != id {
            return Err(HubError::InvalidManifest {
                id,
                detail: format!("manifest id '{}' does not match target key", manifest.id),
            });
        }
        if manifest.class != class {
            return Err(HubError::InvalidManifest {
                id,
                detail: format!(
                    "manifest class '{}' does not match delegated class '{}'",
                    manifest.class.as_str(),
                    class.as_str()
                ),
            });
        }
        if manifest.byte_size != digest.byte_size {
            return Err(HubError::DigestMismatch {
                context: format!("manifest byte_size for '{id}'"),
            });
        }
        if manifest.license_spdx != digest.license_spdx {
            return Err(HubError::InvalidManifest {
                id,
                detail: format!(
                    "manifest license_spdx '{}' does not match target digest '{}'",
                    manifest.license_spdx, digest.license_spdx
                ),
            });
        }
        if revoked_manifests.contains(&manifest.sha256) {
            return Err(HubError::ManifestRevoked {
                sha256: manifest.sha256,
            });
        }
        if manifest.is_blind_holdout {
            return Err(HubError::BlindHoldoutForbidden { id: manifest.id });
        }
        if !is_allowed_hub_spdx(&manifest.license_spdx, manifest.class) {
            return Err(HubError::LicenseNotAllowed {
                spdx: manifest.license_spdx,
                class: manifest.class.as_str().to_owned(),
            });
        }
        if manifest.class == HubArtifactClass::WasiPlugin {
            if !opts.allow_wasi_plugins {
                return Err(HubError::WasiPluginDisabled { id: manifest.id });
            }
            validate_wasi_manifest(&manifest)?;
        }
        validate_manifest_contents(&manifest)?;
        manifests.insert(id, manifest);
    }

    let next_client_state = TufClientState {
        root_version: active_root.version,
        timestamp_version: timestamp.version,
        snapshot_version: snapshot.version,
        revocation_epoch: revocation.epoch,
        targets_versions: next_targets_versions,
    };
    Ok(VerifiedHubSnapshot {
        root: active_root,
        timestamp,
        snapshot,
        revocation,
        manifests,
        next_client_state,
    })
}

/// Builds a deterministic, signed [`StaticHubSnapshot`] without display shard digests.
pub fn build_signed_hub_snapshot(
    root: &TufRootMetadata,
    revocation: &TufRevocationMetadata,
    manifests: &[HubManifest],
    versions: &HubSnapshotVersions,
    keys: &HubSnapshotSigningKeys<'_>,
) -> Result<StaticHubSnapshot, HubError> {
    build_signed_hub_snapshot_with_shards(root, revocation, manifests, &[], versions, keys)
}

/// Builds a deterministic, signed [`StaticHubSnapshot`] committing decoupled display shard digests.
pub fn build_signed_hub_snapshot_with_shards(
    root: &TufRootMetadata,
    revocation: &TufRevocationMetadata,
    manifests: &[HubManifest],
    display_shards: &[HubDisplayShardDigest],
    versions: &HubSnapshotVersions,
    keys: &HubSnapshotSigningKeys<'_>,
) -> Result<StaticHubSnapshot, HubError> {
    validate_display_shard_digests(display_shards)?;
    let root_bytes = serde_json::to_vec(root).map_err(|e| HubError::InvalidMetadata {
        detail: e.to_string(),
    })?;
    let root_envelope = sign_dsse_envelope(HUB_DSSE_ROOT_PAYLOAD_TYPE, &root_bytes, &keys.root)?;
    let rev_bytes = serde_json::to_vec(revocation).map_err(|e| HubError::InvalidMetadata {
        detail: e.to_string(),
    })?;
    let revocation_envelope = sign_dsse_envelope(
        HUB_DSSE_REVOCATION_PAYLOAD_TYPE,
        &rev_bytes,
        &keys.revocation,
    )?;
    let rev_sha = sha256_hex_lower(&rev_bytes);

    let mut grouped: BTreeMap<HubArtifactClass, BTreeMap<String, HubTargetDigest>> =
        BTreeMap::new();
    let mut manifest_envelopes = BTreeMap::new();
    for m in manifests {
        let Some(class_keys) = keys.targets.get(&m.class) else {
            return Err(HubError::InvalidMetadata {
                detail: format!("missing signing keys for {}", m.class.as_str()),
            });
        };
        let m_bytes = serde_json::to_vec(m).map_err(|e| HubError::InvalidMetadata {
            detail: e.to_string(),
        })?;
        let m_sha = sha256_hex_lower(&m_bytes);
        manifest_envelopes.insert(
            m.id.clone(),
            sign_dsse_envelope(HUB_DSSE_MANIFEST_PAYLOAD_TYPE, &m_bytes, class_keys)?,
        );
        grouped.entry(m.class).or_default().insert(
            m.id.clone(),
            HubTargetDigest {
                sha256: m_sha,
                byte_size: m.byte_size,
                license_spdx: m.license_spdx.clone(),
            },
        );
    }

    let mut targets_envelopes = BTreeMap::new();
    let mut targets_versions = BTreeMap::new();
    for (class, map) in grouped {
        let Some(class_keys) = keys.targets.get(&class) else {
            return Err(HubError::InvalidMetadata {
                detail: format!("missing signing keys for {}", class.as_str()),
            });
        };
        let version = versions.targets_versions.get(&class).copied().unwrap_or(1);
        let targets = TufTargetsMetadata {
            class,
            version,
            expires_utc_secs: versions.expires_utc_secs,
            manifests: map,
        };
        let t_bytes = serde_json::to_vec(&targets).map_err(|e| HubError::InvalidMetadata {
            detail: e.to_string(),
        })?;
        targets_versions.insert(
            class,
            TufTargetFileMeta {
                version,
                sha256: sha256_hex_lower(&t_bytes),
                bytes: t_bytes.len() as u64,
            },
        );
        targets_envelopes.insert(
            class,
            sign_dsse_envelope(HUB_DSSE_TARGETS_PAYLOAD_TYPE, &t_bytes, class_keys)?,
        );
    }

    let snapshot = TufSnapshotMetadata {
        version: versions.snapshot_version,
        expires_utc_secs: versions.expires_utc_secs,
        targets_versions,
        revocation_epoch: revocation.epoch,
        revocation_sha256: rev_sha,
        display_shards: display_shards.to_vec(),
    };
    let snap_bytes = serde_json::to_vec(&snapshot).map_err(|e| HubError::InvalidMetadata {
        detail: e.to_string(),
    })?;
    let snapshot_envelope =
        sign_dsse_envelope(HUB_DSSE_SNAPSHOT_PAYLOAD_TYPE, &snap_bytes, &keys.snapshot)?;

    let timestamp = TufTimestampMetadata {
        version: versions.timestamp_version,
        expires_utc_secs: versions.expires_utc_secs,
        snapshot_version: versions.snapshot_version,
        snapshot_sha256: sha256_hex_lower(&snap_bytes),
        revocation_epoch: revocation.epoch,
    };
    let ts_bytes = serde_json::to_vec(&timestamp).map_err(|e| HubError::InvalidMetadata {
        detail: e.to_string(),
    })?;
    let timestamp_envelope =
        sign_dsse_envelope(HUB_DSSE_TIMESTAMP_PAYLOAD_TYPE, &ts_bytes, &keys.timestamp)?;

    Ok(StaticHubSnapshot {
        schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
        generated_utc_secs: versions.generated_utc_secs,
        root_envelope,
        timestamp_envelope,
        snapshot_envelope,
        revocation_envelope,
        targets_envelopes,
        manifest_envelopes,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_pub(sk: &SigningKey) -> String {
        sk.verifying_key()
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    }

    fn base_fixture() -> (
        TufRootMetadata,
        SigningKey,
        SigningKey,
        TufRevocationMetadata,
        HubManifest,
    ) {
        let root_sk = SigningKey::from_bytes(&[0x11; 32]);
        let theme_sk = SigningKey::from_bytes(&[0x22; 32]);
        let mut keys = BTreeMap::new();
        keys.insert("root-1".to_owned(), hex_pub(&root_sk));
        keys.insert("theme-1".to_owned(), hex_pub(&theme_sk));
        let mut targets = BTreeMap::new();
        targets.insert(
            HubArtifactClass::Theme,
            TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["theme-1".to_owned()],
            },
        );
        let root_del = TufRoleDelegation {
            threshold: 1,
            key_ids: vec!["root-1".to_owned()],
        };
        let root = TufRootMetadata {
            schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
            version: 1,
            expires_utc_secs: 2_000_000_000,
            keys,
            root: root_del.clone(),
            timestamp: root_del.clone(),
            snapshot: root_del.clone(),
            revocation: root_del,
            targets,
        };
        let rev = TufRevocationMetadata {
            epoch: 1,
            expires_utc_secs: 2_000_000_000,
            revoked_key_ids: vec![],
            revoked_manifest_sha256s: vec![],
        };
        let manifest = HubManifest {
            schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
            id: "themes/sharbh".to_owned(),
            class: HubArtifactClass::Theme,
            version: "1.0.0".to_owned(),
            license_spdx: "Apache-2.0".to_owned(),
            sha256: sha256_hex_lower(b"theme-data"),
            byte_size: 256,
            chunk_size: 0,
            chunk_sha256s: vec![],
            mirrors: vec![MirrorLocator {
                url: "https://hub.sharbh.dev/objects/themes/sharbh.toml".to_owned(),
                commit_oid: None,
                provider: "r2".to_owned(),
            }],
            canonical_chat_template: None,
            is_blind_holdout: false,
            wasi_capability_proof: None,
        };
        (root, root_sk, theme_sk, rev, manifest)
    }

    fn sign_snapshot(
        root: &TufRootMetadata,
        root_sk: &SigningKey,
        theme_sk: &SigningKey,
        rev: &TufRevocationMetadata,
        manifests: &[HubManifest],
    ) -> StaticHubSnapshot {
        let mut tkeys = BTreeMap::new();
        tkeys.insert(HubArtifactClass::Theme, vec![("theme-1", theme_sk)]);
        let mut tvers = BTreeMap::new();
        tvers.insert(HubArtifactClass::Theme, 1);
        build_signed_hub_snapshot(
            root,
            rev,
            manifests,
            &HubSnapshotVersions {
                generated_utc_secs: 1_800_000_000,
                expires_utc_secs: 2_000_000_000,
                timestamp_version: 1,
                snapshot_version: 1,
                targets_versions: tvers,
            },
            &HubSnapshotSigningKeys {
                root: vec![("root-1", root_sk)],
                timestamp: vec![("root-1", root_sk)],
                snapshot: vec![("root-1", root_sk)],
                revocation: vec![("root-1", root_sk)],
                targets: tkeys,
            },
        )
        .unwrap_or_else(|e| panic!("build snapshot: {e}"))
    }

    #[test]
    fn rejects_expired_targets_mismatched_versions_bytes_and_cross_role_epochs() {
        let (root, root_sk, theme_sk, rev, manifest) = base_fixture();
        let manifests = std::slice::from_ref(&manifest);
        let snap = sign_snapshot(&root, &root_sk, &theme_sk, &rev, manifests);

        // 1. Unsupported snapshot schema_version rejected.
        let mut bad_schema = snap.clone();
        bad_schema.schema_version = HUB_SNAPSHOT_SCHEMA_VERSION + 1;
        let bytes = serde_json::to_vec(&bad_schema).unwrap_or_default();
        assert!(matches!(
            verify_static_hub_snapshot(
                &bytes,
                &root,
                &TufClientState::default(),
                1_800_000_001,
                HubVerifyOptions::default(),
            ),
            Err(HubError::InvalidMetadata { .. })
        ));

        // 2. Expired targets metadata rejected even when root/timestamp/snapshot are fresh.
        let m_bytes = serde_json::to_vec(&manifest).unwrap_or_default();
        let mut target_map = BTreeMap::new();
        target_map.insert(
            manifest.id.clone(),
            HubTargetDigest {
                sha256: sha256_hex_lower(&m_bytes),
                byte_size: manifest.byte_size,
                license_spdx: manifest.license_spdx.clone(),
            },
        );
        let expired_targets = TufTargetsMetadata {
            class: HubArtifactClass::Theme,
            version: 1,
            expires_utc_secs: 1_800_000_000,
            manifests: target_map.clone(),
        };
        let t_bytes = serde_json::to_vec(&expired_targets).unwrap_or_default();
        let mut targets_versions = BTreeMap::new();
        targets_versions.insert(
            HubArtifactClass::Theme,
            TufTargetFileMeta {
                version: 1,
                sha256: sha256_hex_lower(&t_bytes),
                bytes: t_bytes.len() as u64,
            },
        );
        let rev_bytes = serde_json::to_vec(&rev).unwrap_or_default();
        let snap_meta = TufSnapshotMetadata {
            version: 1,
            expires_utc_secs: 2_000_000_000,
            targets_versions,
            revocation_epoch: rev.epoch,
            revocation_sha256: sha256_hex_lower(&rev_bytes),
            display_shards: vec![],
        };
        let snap_meta_bytes = serde_json::to_vec(&snap_meta).unwrap_or_default();
        let ts_meta = TufTimestampMetadata {
            version: 1,
            expires_utc_secs: 2_000_000_000,
            snapshot_version: 1,
            snapshot_sha256: sha256_hex_lower(&snap_meta_bytes),
            revocation_epoch: rev.epoch,
        };
        let ts_bytes = serde_json::to_vec(&ts_meta).unwrap_or_default();
        let mut expired_snap = snap.clone();
        expired_snap.targets_envelopes.insert(
            HubArtifactClass::Theme,
            sign_dsse_envelope(
                HUB_DSSE_TARGETS_PAYLOAD_TYPE,
                &t_bytes,
                &[("theme-1", &theme_sk)],
            )
            .unwrap_or_else(|e| panic!("sign targets: {e}")),
        );
        expired_snap.snapshot_envelope = sign_dsse_envelope(
            HUB_DSSE_SNAPSHOT_PAYLOAD_TYPE,
            &snap_meta_bytes,
            &[("root-1", &root_sk)],
        )
        .unwrap_or_else(|e| panic!("sign snap: {e}"));
        expired_snap.timestamp_envelope = sign_dsse_envelope(
            HUB_DSSE_TIMESTAMP_PAYLOAD_TYPE,
            &ts_bytes,
            &[("root-1", &root_sk)],
        )
        .unwrap_or_else(|e| panic!("sign ts: {e}"));
        let expired_json = serde_json::to_vec(&expired_snap).unwrap_or_default();
        assert!(matches!(
            verify_static_hub_snapshot(
                &expired_json,
                &root,
                &TufClientState::default(),
                1_800_000_001,
                HubVerifyOptions::default(),
            ),
            Err(HubError::MetadataExpired { role, .. }) if role == "theme"
        ));

        // 3. Mismatched timestamp.snapshot_version vs snapshot.version rejected.
        let orig_snap_bytes =
            crate::dsse::decode_base64_bounded(&snap.snapshot_envelope.payload, 1024 * 1024)
                .unwrap_or_else(|e| panic!("decode orig snap: {e}"));
        let bad_ts_meta = TufTimestampMetadata {
            version: 1,
            expires_utc_secs: 2_000_000_000,
            snapshot_version: 99,
            snapshot_sha256: sha256_hex_lower(&orig_snap_bytes),
            revocation_epoch: rev.epoch,
        };
        let bad_ts_bytes = serde_json::to_vec(&bad_ts_meta).unwrap_or_default();
        let mut bad_ts_snap = snap.clone();
        bad_ts_snap.timestamp_envelope = sign_dsse_envelope(
            HUB_DSSE_TIMESTAMP_PAYLOAD_TYPE,
            &bad_ts_bytes,
            &[("root-1", &root_sk)],
        )
        .unwrap_or_else(|e| panic!("sign bad ts: {e}"));
        let bad_ts_json = serde_json::to_vec(&bad_ts_snap).unwrap_or_default();
        assert!(matches!(
            verify_static_hub_snapshot(
                &bad_ts_json,
                &root,
                &TufClientState::default(),
                1_800_000_001,
                HubVerifyOptions::default(),
            ),
            Err(HubError::InvalidMetadata { .. })
        ));

        // 4. Mismatched manifest class inside Theme delegation rejected.
        let mut forged_manifest = manifest.clone();
        forged_manifest.class = HubArtifactClass::Skill;
        let fm_bytes = serde_json::to_vec(&forged_manifest).unwrap_or_default();
        let mut bad_target_map = BTreeMap::new();
        bad_target_map.insert(
            manifest.id.clone(),
            HubTargetDigest {
                sha256: sha256_hex_lower(&fm_bytes),
                byte_size: forged_manifest.byte_size,
                license_spdx: forged_manifest.license_spdx.clone(),
            },
        );
        let bad_targets = TufTargetsMetadata {
            class: HubArtifactClass::Theme,
            version: 1,
            expires_utc_secs: 2_000_000_000,
            manifests: bad_target_map,
        };
        let bt_bytes = serde_json::to_vec(&bad_targets).unwrap_or_default();
        let mut bt_versions = BTreeMap::new();
        bt_versions.insert(
            HubArtifactClass::Theme,
            TufTargetFileMeta {
                version: 1,
                sha256: sha256_hex_lower(&bt_bytes),
                bytes: bt_bytes.len() as u64,
            },
        );
        let bt_snap_meta = TufSnapshotMetadata {
            version: 1,
            expires_utc_secs: 2_000_000_000,
            targets_versions: bt_versions,
            revocation_epoch: rev.epoch,
            revocation_sha256: sha256_hex_lower(&rev_bytes),
            display_shards: vec![],
        };
        let bt_snap_bytes = serde_json::to_vec(&bt_snap_meta).unwrap_or_default();
        let bt_ts_meta = TufTimestampMetadata {
            version: 1,
            expires_utc_secs: 2_000_000_000,
            snapshot_version: 1,
            snapshot_sha256: sha256_hex_lower(&bt_snap_bytes),
            revocation_epoch: rev.epoch,
        };
        let bt_ts_bytes = serde_json::to_vec(&bt_ts_meta).unwrap_or_default();
        let mut class_sub_snap = snap;
        class_sub_snap.targets_envelopes.insert(
            HubArtifactClass::Theme,
            sign_dsse_envelope(
                HUB_DSSE_TARGETS_PAYLOAD_TYPE,
                &bt_bytes,
                &[("theme-1", &theme_sk)],
            )
            .unwrap_or_else(|e| panic!("sign bt: {e}")),
        );
        class_sub_snap.manifest_envelopes.insert(
            manifest.id.clone(),
            sign_dsse_envelope(
                HUB_DSSE_MANIFEST_PAYLOAD_TYPE,
                &fm_bytes,
                &[("theme-1", &theme_sk)],
            )
            .unwrap_or_else(|e| panic!("sign fm: {e}")),
        );
        class_sub_snap.snapshot_envelope = sign_dsse_envelope(
            HUB_DSSE_SNAPSHOT_PAYLOAD_TYPE,
            &bt_snap_bytes,
            &[("root-1", &root_sk)],
        )
        .unwrap_or_else(|e| panic!("sign snap: {e}"));
        class_sub_snap.timestamp_envelope = sign_dsse_envelope(
            HUB_DSSE_TIMESTAMP_PAYLOAD_TYPE,
            &bt_ts_bytes,
            &[("root-1", &root_sk)],
        )
        .unwrap_or_else(|e| panic!("sign ts: {e}"));
        let class_sub_json = serde_json::to_vec(&class_sub_snap).unwrap_or_default();
        assert!(matches!(
            verify_static_hub_snapshot(
                &class_sub_json,
                &root,
                &TufClientState::default(),
                1_800_000_001,
                HubVerifyOptions::default(),
            ),
            Err(HubError::InvalidManifest { .. })
        ));
    }

    #[test]
    fn root_rotation_requires_new_root_threshold_signature() {
        let (pinned_root, old_root_sk, theme_sk, rev, manifest) = base_fixture();
        let new_root_sk = SigningKey::from_bytes(&[0x33; 32]);
        let mut new_root = pinned_root.clone();
        new_root.version = 2;
        new_root
            .keys
            .insert("root-2".to_owned(), hex_pub(&new_root_sk));
        new_root.root = TufRoleDelegation {
            threshold: 1,
            key_ids: vec!["root-2".to_owned()],
        };
        let new_root_bytes = serde_json::to_vec(&new_root).unwrap_or_default();

        // Signed ONLY by old root key (missing new root-2 self-signature) -> rejected.
        let mut snap = sign_snapshot(&new_root, &old_root_sk, &theme_sk, &rev, &[manifest]);
        snap.root_envelope = sign_dsse_envelope(
            HUB_DSSE_ROOT_PAYLOAD_TYPE,
            &new_root_bytes,
            &[("root-1", &old_root_sk)],
        )
        .unwrap_or_else(|e| panic!("sign old only: {e}"));
        let old_only_json = serde_json::to_vec(&snap).unwrap_or_default();
        assert!(matches!(
            verify_static_hub_snapshot(
                &old_only_json,
                &pinned_root,
                &TufClientState::default(),
                1_800_000_001,
                HubVerifyOptions::default(),
            ),
            Err(HubError::Dsse(_))
        ));

        // Signed by BOTH old root-1 and new root-2 -> accepted.
        snap.root_envelope = sign_dsse_envelope(
            HUB_DSSE_ROOT_PAYLOAD_TYPE,
            &new_root_bytes,
            &[("root-1", &old_root_sk), ("root-2", &new_root_sk)],
        )
        .unwrap_or_else(|e| panic!("sign both: {e}"));
        let both_json = serde_json::to_vec(&snap).unwrap_or_default();
        let verified = verify_static_hub_snapshot(
            &both_json,
            &pinned_root,
            &TufClientState::default(),
            1_800_000_001,
            HubVerifyOptions::default(),
        );
        assert!(verified.is_ok(), "rotated root signed by old+new must pass");
    }

    #[test]
    fn wasi_mirror_url_rejects_empty_host_userinfo_backslash_bidi_traversal_and_bad_ports() {
        assert!(is_valid_https_wasi_mirror_url(
            "https://hub.sharbh.dev/objects/plugin.wasm"
        ));
        assert!(is_valid_https_wasi_mirror_url(
            "https://mirror.example.com:8443/v1/plugin.wasm?v=1"
        ));
        assert!(is_valid_https_wasi_mirror_url(
            "https://[::1]:443/objects/plugin.wasm"
        ));
        for bad in [
            "http://hub.sharbh.dev/objects/plugin.wasm",
            "https:///plugin.wasm",
            "https://user:pass@hub.sharbh.dev/plugin.wasm",
            "https://evil.example\\@hub.sharbh.dev/plugin.wasm",
            "https://hub.sharbh.dev/../plugin.wasm",
            "https://hub.sharbh.dev/\u{202E}plugin.wasm",
            "https://hub.sharbh.dev/a\nb/plugin.wasm",
            "https://hub.sharbh.dev:0/plugin.wasm",
            "https://hub.sharbh.dev:+443/plugin.wasm",
            "https://hub.sharbh.dev/objects/plugin.tar.zst",
            "https://[:::]/objects/plugin.wasm",
            "https://hub.sharbh.dev/%2e%2e/plugin.wasm",
            "https://hub.sharbh.dev/a%2fb/plugin.wasm",
            "https://hub.sharbh.dev/a%5cb/plugin.wasm",
            "https://hub.sharbh.dev/a%00b/plugin.wasm",
            "https://hub.sharbh.dev/a//plugin.wasm",
            "https://hub.sharbh.dev/./plugin.wasm",
            "https://hub.sharbh.dev/\u{3164}plugin.wasm",
        ] {
            assert!(
                !is_valid_https_wasi_mirror_url(bad),
                "WASI mirror URL must reject: {bad:?}"
            );
        }
    }

    #[test]
    fn rejects_smuggled_envelopes_invalid_revocation_digests_and_duplicate_display_rows() {
        let (root, root_sk, theme_sk, rev, manifest) = base_fixture();
        let snap = sign_snapshot(
            &root,
            &root_sk,
            &theme_sk,
            &rev,
            std::slice::from_ref(&manifest),
        );

        // 1. Extra smuggled targets_envelope rejected.
        let mut extra_targets = snap.clone();
        extra_targets.targets_envelopes.insert(
            HubArtifactClass::Skill,
            snap.targets_envelopes[&HubArtifactClass::Theme].clone(),
        );
        let extra_targets_json = serde_json::to_vec(&extra_targets).unwrap_or_default();
        assert!(matches!(
            verify_static_hub_snapshot(
                &extra_targets_json,
                &root,
                &TufClientState::default(),
                1_800_000_001,
                HubVerifyOptions::default(),
            ),
            Err(HubError::InvalidMetadata { .. })
        ));

        // 2. Extra smuggled manifest_envelope rejected.
        let mut extra_manifest = snap.clone();
        extra_manifest.manifest_envelopes.insert(
            "themes/smuggled".to_owned(),
            snap.manifest_envelopes[&manifest.id].clone(),
        );
        let extra_manifest_json = serde_json::to_vec(&extra_manifest).unwrap_or_default();
        assert!(matches!(
            verify_static_hub_snapshot(
                &extra_manifest_json,
                &root,
                &TufClientState::default(),
                1_800_000_001,
                HubVerifyOptions::default(),
            ),
            Err(HubError::InvalidMetadata { .. })
        ));

        // 3. Uppercase / invalid revocation manifest digest rejected.
        let mut bad_rev = rev;
        bad_rev.revoked_manifest_sha256s = vec!["A".repeat(64)];
        let bad_rev_snap = sign_snapshot(&root, &root_sk, &theme_sk, &bad_rev, &[manifest]);
        let bad_rev_json = serde_json::to_vec(&bad_rev_snap).unwrap_or_default();
        assert!(matches!(
            verify_static_hub_snapshot(
                &bad_rev_json,
                &root,
                &TufClientState::default(),
                1_800_000_001,
                HubVerifyOptions::default(),
            ),
            Err(HubError::InvalidMetadata { .. })
        ));

        // 4. Duplicate display shard rows and all-zero sha256 rejected.
        let row = HubDisplayRow {
            coordinate: "sharbh-core/themes/sharbh@1.0.0".to_owned(),
            id: "themes/sharbh".to_owned(),
            class: HubArtifactClass::Theme,
            version: "1.0.0".to_owned(),
            summary: "Theme".to_owned(),
            license_spdx: "Apache-2.0".to_owned(),
            trust_tier: HubTrustTier::SignedManifest,
            status: HubListingStatus::Active,
            byte_size: 256,
            sha256: sha256_hex_lower(b"theme-data"),
        };
        let dup_shard = HubDisplayShard {
            schema_version: HUB_DISPLAY_SHARD_SCHEMA_VERSION,
            shard_id: "themes-0001".to_owned(),
            facet: "themes".to_owned(),
            page: 0,
            total_pages: 1,
            rows: vec![row.clone(), row.clone()],
        };
        assert!(matches!(
            validate_display_shard(&dup_shard, None, None),
            Err(HubError::InvalidMetadata { .. })
        ));

        let mut zero_row = row;
        zero_row.sha256 = "0".repeat(64);
        let zero_shard = HubDisplayShard {
            schema_version: HUB_DISPLAY_SHARD_SCHEMA_VERSION,
            shard_id: "themes-0001".to_owned(),
            facet: "themes".to_owned(),
            page: 0,
            total_pages: 1,
            rows: vec![zero_row],
        };
        assert!(matches!(
            validate_display_shard(&zero_shard, None, None),
            Err(HubError::InvalidMetadata { .. })
        ));
    }
}
