//! Static `< 2 MiB` Cloudflare Pages and Git sparse-index Hub snapshot publisher.

use crate::tuf::{HUB_MAX_SNAPSHOT_BYTES, HubError, StaticHubSnapshot, TufRootMetadata};
use serde::Serialize;
use std::fs;
use std::path::Path;

/// Strict Cloudflare Pages `_headers` enforcing `default-src 'none'` and immutable caching.
pub const HUB_PAGES_HEADERS: &str = "/*\n  Content-Security-Policy: default-src 'none'; frame-ancestors 'none'; base-uri 'none'\n  X-Content-Type-Options: nosniff\n  X-Frame-Options: DENY\n  Referrer-Policy: no-referrer\n\n/snapshot.json\n  Cache-Control: public, max-age=60, must-revalidate\n\n/root.json\n  Cache-Control: public, max-age=300, must-revalidate\n\n/objects/*\n  Cache-Control: public, max-age=31536000, immutable\n";

#[derive(Debug, Serialize)]
struct HubIndexSummary {
    schema_version: u32,
    generated_utc_secs: i64,
    root_version: u64,
    manifest_ids: Vec<String>,
    snapshot_bytes: usize,
}

/// Emits `root.json`, `snapshot.json`, `index.json`, and `_headers` to `out_dir`.
pub fn emit_static_hub_dir(
    out_dir: &Path,
    root: &TufRootMetadata,
    snapshot: &StaticHubSnapshot,
) -> Result<usize, HubError> {
    let snap_bytes = serde_json::to_vec(snapshot).map_err(|e| HubError::InvalidMetadata {
        detail: e.to_string(),
    })?;
    if snap_bytes.len() > HUB_MAX_SNAPSHOT_BYTES {
        return Err(HubError::SnapshotTooLarge {
            actual: snap_bytes.len(),
            max: HUB_MAX_SNAPSHOT_BYTES,
        });
    }
    let root_bytes = serde_json::to_vec_pretty(root).map_err(|e| HubError::InvalidMetadata {
        detail: e.to_string(),
    })?;
    let index = HubIndexSummary {
        schema_version: snapshot.schema_version,
        generated_utc_secs: snapshot.generated_utc_secs,
        root_version: root.version,
        manifest_ids: snapshot.manifest_envelopes.keys().cloned().collect(),
        snapshot_bytes: snap_bytes.len(),
    };
    let index_bytes = serde_json::to_vec_pretty(&index).map_err(|e| HubError::InvalidMetadata {
        detail: e.to_string(),
    })?;

    fs::create_dir_all(out_dir).map_err(|e| HubError::InvalidMetadata {
        detail: format!("mkdir {}: {e}", out_dir.display()),
    })?;
    fs::write(out_dir.join("root.json"), &root_bytes).map_err(|e| HubError::InvalidMetadata {
        detail: format!("write root.json: {e}"),
    })?;
    fs::write(out_dir.join("snapshot.json"), &snap_bytes).map_err(|e| {
        HubError::InvalidMetadata {
            detail: format!("write snapshot.json: {e}"),
        }
    })?;
    fs::write(out_dir.join("index.json"), &index_bytes).map_err(|e| HubError::InvalidMetadata {
        detail: format!("write index.json: {e}"),
    })?;
    fs::write(out_dir.join("_headers"), HUB_PAGES_HEADERS).map_err(|e| {
        HubError::InvalidMetadata {
            detail: format!("write _headers: {e}"),
        }
    })?;
    Ok(snap_bytes.len())
}
