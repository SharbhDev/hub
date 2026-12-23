//! Static `< 2 MiB` Cloudflare Pages and Git sparse-index Hub snapshot publisher (`0 B JS`).

use crate::dsse::decode_base64_bounded;
use crate::marketplace::{GeneratedMarketplace, HubBrand, SiteMode};
use crate::tuf::{
    HUB_MAX_SNAPSHOT_BYTES, HubError, HubManifest, StaticHubSnapshot, TufRootMetadata,
};
use serde::Serialize;
use std::fs;
use std::path::Path;

/// Strict Cloudflare Pages `_headers` enforcing `0 B JS`, `style-src 'self'`, `connect-src 'none'`, and caching.
pub const HUB_PAGES_HEADERS: &str = "/*\n  Content-Security-Policy: default-src 'none'; style-src 'self'; connect-src 'none'; frame-ancestors 'none'; base-uri 'none'\n  X-Content-Type-Options: nosniff\n  X-Frame-Options: DENY\n  Referrer-Policy: no-referrer\n\n/index.html\n  Cache-Control: public, max-age=60, must-revalidate\n\n/marketplace/*\n  Cache-Control: public, max-age=60, must-revalidate\n\n/shards/*\n  Cache-Control: public, max-age=60, must-revalidate\n\n/style.css\n  Cache-Control: public, max-age=3600, must-revalidate\n\n/snapshot.json\n  Cache-Control: public, max-age=60, must-revalidate\n\n/root.json\n  Cache-Control: public, max-age=300, must-revalidate\n\n/objects/*\n  Cache-Control: public, max-age=31536000, immutable\n";

/// Compact accessible stylesheet with zero external fonts, images, or URLs.
pub const HUB_STATIC_CSS: &str = ":root{color-scheme:light dark;font-family:system-ui,-apple-system,sans-serif;line-height:1.5}body{margin:2rem auto;max-width:72rem;padding:0 1rem}h1,h2{line-height:1.2}code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.9rem}table{border-collapse:collapse;width:100%;margin-top:1rem}th,td{border:1px solid #8886;padding:.5rem;text-align:left;vertical-align:top;word-break:break-word}th{background:#8882}.meta{opacity:.8;font-size:.95rem}.nav,.pager{display:flex;gap:.75rem;align-items:center;flex-wrap:wrap;margin:1rem 0}.badge{display:inline-block;border:1px solid #8886;border-radius:999px;padding:.1rem .5rem;font-size:.78rem;font-weight:600}.badge-ok{border-color:#2e9e5b;color:#2e9e5b}.badge-warn{border-color:#c98a1c;color:#c98a1c}.badge-bad{border-color:#cc3b3b;color:#cc3b3b}details.listing{border:1px solid #8886;border-radius:.5rem;padding:.65rem .9rem;margin:.75rem 0}details.listing:target{border-color:#c98a1c;outline:2px solid #c98a1c66}details.listing summary{cursor:pointer;list-style:none}details.listing summary .anchor{text-decoration:none;opacity:.6;margin-right:.35rem}.meta-grid{display:grid;grid-template-columns:max-content 1fr;gap:.25rem .9rem;margin:.6rem 0}.meta-grid dt{font-weight:600;opacity:.85}.meta-grid dd{margin:0;word-break:break-word}\n";

/// Renders the static stylesheet with the selected Trinity brand `:target` accent color.
pub fn render_static_css(brand: HubBrand) -> String {
    let accent = brand.accent_hex();
    if brand == HubBrand::Sharbh {
        return HUB_STATIC_CSS.to_owned();
    }
    HUB_STATIC_CSS.replace(
        "details.listing:target{border-color:#c98a1c;outline:2px solid #c98a1c66}",
        &format!("details.listing:target{{border-color:{accent};outline:2px solid {accent}66}}"),
    )
}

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
    render_branded_hub_html(root, snapshot, HubBrand::Sharbh)
}

/// Renders a Trinity-branded zero-JS, zero-WASM HTML5 Hub catalog page.
pub fn render_branded_hub_html(
    root: &TufRootMetadata,
    snapshot: &StaticHubSnapshot,
    brand: HubBrand,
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

    let mut trinity_links = vec![format!(
        "<a href=\"{}\">{} Website</a>",
        brand.website_url(),
        brand.display_name()
    )];
    trinity_links.push(format!(
        "<a href=\"{}\">{} Marketplace</a>",
        brand.market_url(),
        brand.display_name()
    ));
    for other in HubBrand::ALL {
        if other != brand {
            trinity_links.push(format!(
                "<a href=\"{}\">{} Hub</a>",
                other.hub_url(),
                other.display_name()
            ));
        }
    }
    let footer_nav = format!(
        "<footer class=\"meta\"><nav class=\"nav\" aria-label=\"Sharbh Trinity\">{}</nav></footer>\n",
        trinity_links.join(" | ")
    );

    let html = format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>{} Hub Catalog</title>\n<link rel=\"stylesheet\" href=\"style.css\">\n</head>\n<body>\n<h1>{} Hub Catalog</h1>\n<p class=\"meta\">Schema v{} | Root v{} | Generated {} UTC | Artifacts: {}</p>\n<nav class=\"nav\"><a href=\"marketplace/index.html\">{} Marketplace (0 B JS)</a> | <a href=\"{}\">{}</a></nav>\n<p>Verify this snapshot offline:</p>\n<pre><code>srx hub verify --snapshot snapshot.json --root root.json</code></pre>\n<h2>Signed Artifacts</h2>\n<table>\n<thead><tr><th>ID</th><th>Class</th><th>Version</th><th>License</th><th>SHA-256</th></tr></thead>\n<tbody>\n{}</tbody>\n</table>\n{footer_nav}</body>\n</html>\n",
        brand.display_name(),
        brand.display_name(),
        snapshot.schema_version,
        root.version,
        snapshot.generated_utc_secs,
        snapshot.manifest_envelopes.len(),
        brand.display_name(),
        brand.market_url(),
        brand.market_url().trim_end_matches('/'),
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
    emit_static_site_dir(
        out_dir,
        root,
        snapshot,
        None,
        HubBrand::Sharbh,
        SiteMode::Hub,
    )
}

/// Emits static Hub snapshot files plus optional decoupled `/shards/` and `/marketplace/` pages.
pub fn emit_static_hub_dir_with_marketplace(
    out_dir: &Path,
    root: &TufRootMetadata,
    snapshot: &StaticHubSnapshot,
    marketplace: Option<&GeneratedMarketplace>,
) -> Result<usize, HubError> {
    emit_static_site_dir(
        out_dir,
        root,
        snapshot,
        marketplace,
        HubBrand::Sharbh,
        SiteMode::Hub,
    )
}

/// Emits static Hub or Marketplace files for any Trinity brand (`Sharbh`, `Shulni`, `Prangri`).
pub fn emit_static_site_dir(
    out_dir: &Path,
    root: &TufRootMetadata,
    snapshot: &StaticHubSnapshot,
    marketplace: Option<&GeneratedMarketplace>,
    brand: HubBrand,
    mode: SiteMode,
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
    let html = match mode {
        SiteMode::Hub => render_branded_hub_html(root, snapshot, brand)?,
        SiteMode::Market => marketplace.map(|mp| mp.index_html.clone()).ok_or_else(|| {
            HubError::InvalidMetadata {
                detail: "market mode requires generated marketplace output".to_owned(),
            }
        })?,
    };
    let css = render_static_css(brand);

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
    fs::write(out_dir.join("style.css"), css.as_bytes()).map_err(|e| {
        HubError::InvalidMetadata {
            detail: format!("write style.css: {e}"),
        }
    })?;
    fs::write(out_dir.join("_headers"), HUB_PAGES_HEADERS).map_err(|e| {
        HubError::InvalidMetadata {
            detail: format!("write _headers: {e}"),
        }
    })?;
    if let Some(mp) = marketplace {
        let shards_dir = out_dir.join("shards");
        fs::create_dir_all(&shards_dir).map_err(|e| HubError::InvalidMetadata {
            detail: format!("mkdir {}: {e}", shards_dir.display()),
        })?;
        match mode {
            SiteMode::Hub => {
                let market_dir = out_dir.join("marketplace");
                fs::create_dir_all(&market_dir).map_err(|e| HubError::InvalidMetadata {
                    detail: format!("mkdir {}: {e}", market_dir.display()),
                })?;
                fs::write(market_dir.join("index.html"), mp.index_html.as_bytes()).map_err(
                    |e| HubError::InvalidMetadata {
                        detail: format!("write marketplace/index.html: {e}"),
                    },
                )?;
                for shard in &mp.shards {
                    let shard_json_path = shards_dir.join(format!("{}.json", shard.shard.shard_id));
                    fs::write(&shard_json_path, &shard.json_bytes).map_err(|e| {
                        HubError::InvalidMetadata {
                            detail: format!("write {}: {e}", shard_json_path.display()),
                        }
                    })?;
                    let shard_html_dir = market_dir.join(&shard.shard.shard_id);
                    fs::create_dir_all(&shard_html_dir).map_err(|e| HubError::InvalidMetadata {
                        detail: format!("mkdir {}: {e}", shard_html_dir.display()),
                    })?;
                    fs::write(shard_html_dir.join("index.html"), shard.html.as_bytes()).map_err(
                        |e| HubError::InvalidMetadata {
                            detail: format!(
                                "write marketplace/{}/index.html: {e}",
                                shard.shard.shard_id
                            ),
                        },
                    )?;
                }
            }
            SiteMode::Market => {
                for shard in &mp.shards {
                    let shard_json_path = shards_dir.join(format!("{}.json", shard.shard.shard_id));
                    fs::write(&shard_json_path, &shard.json_bytes).map_err(|e| {
                        HubError::InvalidMetadata {
                            detail: format!("write {}: {e}", shard_json_path.display()),
                        }
                    })?;
                    let shard_html_dir = out_dir.join(&shard.shard.shard_id);
                    fs::create_dir_all(&shard_html_dir).map_err(|e| HubError::InvalidMetadata {
                        detail: format!("mkdir {}: {e}", shard_html_dir.display()),
                    })?;
                    fs::write(shard_html_dir.join("index.html"), shard.html.as_bytes()).map_err(
                        |e| HubError::InvalidMetadata {
                            detail: format!("write {}/index.html: {e}", shard.shard.shard_id),
                        },
                    )?;
                }
            }
        }
    }
    Ok(snap_bytes.len())
}
