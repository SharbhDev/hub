//! Static `< 2 MiB` Cloudflare Pages and Git sparse-index Hub snapshot publisher (`0 B JS`).

use crate::dsse::decode_base64_bounded;
use crate::tuf::{
    HUB_MAX_SNAPSHOT_BYTES, HubError, HubManifest, StaticHubSnapshot, TufRootMetadata,
};
use serde::Serialize;
use std::fs;
use std::path::Path;

/// Strict Cloudflare Pages `_headers` enforcing `0 B JS`, `style-src 'self'`, and caching.
pub const HUB_PAGES_HEADERS: &str = "/*\n  Content-Security-Policy: default-src 'none'; style-src 'self'; frame-ancestors 'none'; base-uri 'none'\n  X-Content-Type-Options: nosniff\n  X-Frame-Options: DENY\n  Referrer-Policy: no-referrer\n\n/index.html\n  Cache-Control: public, max-age=60, must-revalidate\n\n/style.css\n  Cache-Control: public, max-age=3600, must-revalidate\n\n/snapshot.json\n  Cache-Control: public, max-age=60, must-revalidate\n\n/root.json\n  Cache-Control: public, max-age=300, must-revalidate\n\n/objects/*\n  Cache-Control: public, max-age=31536000, immutable\n";

/// Compact accessible stylesheet with zero external fonts, images, or URLs.
pub const HUB_STATIC_CSS: &str = ":root{color-scheme:light dark;font-family:system-ui,-apple-system,sans-serif;line-height:1.5}body{margin:2rem auto;max-width:72rem;padding:0 1rem}h1,h2{line-height:1.2}code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.9rem}table{border-collapse:collapse;width:100%;margin-top:1rem}th,td{border:1px solid #8886;padding:.5rem;text-align:left;vertical-align:top;word-break:break-word}th{background:#8882}.meta{opacity:.8;font-size:.95rem}\n";

#[derive(Debug, Serialize)]
struct HubIndexSummary {
    schema_version: u32,
    generated_utc_secs: i64,
    root_version: u64,
    manifest_ids: Vec<String>,
    snapshot_bytes: usize,
}

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Renders a static zero-JS, zero-WASM HTML5 catalog page from verified snapshot metadata.
pub fn render_static_hub_html(
    root: &TufRootMetadata,
    snapshot: &StaticHubSnapshot,
) -> Result<String, HubError> {
    let mut rows = String::new();
    for env in snapshot.manifest_envelopes.values() {
        let payload =
            decode_base64_bounded(&env.payload, HUB_MAX_SNAPSHOT_BYTES).map_err(HubError::Dsse)?;
        let manifest: HubManifest =
            serde_json::from_slice(&payload).map_err(|e| HubError::InvalidMetadata {
                detail: format!("decode manifest payload: {e}"),
            })?;
        rows.push_str("<tr><td><code>");
        rows.push_str(&escape_html(&manifest.id));
        rows.push_str("</code></td><td>");
        rows.push_str(&escape_html(manifest.class.as_str()));
        rows.push_str("</td><td>");
        rows.push_str(&escape_html(&manifest.version));
        rows.push_str("</td><td>");
        rows.push_str(&escape_html(&manifest.license_spdx));
        rows.push_str("</td><td><code>");
        rows.push_str(&escape_html(&manifest.sha256));
        rows.push_str("</code></td></tr>\n");
    }

    let html = format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>Sharbh Hub Catalog</title>\n<link rel=\"stylesheet\" href=\"style.css\">\n</head>\n<body>\n<h1>Sharbh Hub Catalog</h1>\n<p class=\"meta\">Schema v{} | Root v{} | Generated {} UTC | Artifacts: {}</p>\n<p>Verify this snapshot offline:</p>\n<pre><code>srx hub verify --snapshot snapshot.json --root root.json</code></pre>\n<h2>Signed Artifacts</h2>\n<table>\n<thead><tr><th>ID</th><th>Class</th><th>Version</th><th>License</th><th>SHA-256</th></tr></thead>\n<tbody>\n{}</tbody>\n</table>\n</body>\n</html>\n",
        snapshot.schema_version,
        root.version,
        snapshot.generated_utc_secs,
        snapshot.manifest_envelopes.len(),
        rows
    );
    Ok(html)
}

/// Emits `root.json`, `snapshot.json`, `index.json`, `index.html`, `style.css`, and `_headers`.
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
    let html = render_static_hub_html(root, snapshot)?;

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
    fs::write(out_dir.join("index.html"), html.as_bytes()).map_err(|e| {
        HubError::InvalidMetadata {
            detail: format!("write index.html: {e}"),
        }
    })?;
    fs::write(out_dir.join("style.css"), HUB_STATIC_CSS.as_bytes()).map_err(|e| {
        HubError::InvalidMetadata {
            detail: format!("write style.css: {e}"),
        }
    })?;
    fs::write(out_dir.join("_headers"), HUB_PAGES_HEADERS).map_err(|e| {
        HubError::InvalidMetadata {
            detail: format!("write _headers: {e}"),
        }
    })?;
    Ok(snap_bytes.len())
}
