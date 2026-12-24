//! Decoupled display shard and `0 B JS` `hub.sharbh.dev/marketplace/` HTML generator (`FF-173`).

use crate::dsse::is_unsafe_text;
use crate::tuf::{
    HUB_DISPLAY_SHARD_SCHEMA_VERSION, HUB_MAX_DISPLAY_SHARD_GZIP_BYTES, HUB_MAX_DISPLAY_SHARD_ROWS,
    HubArtifactClass, HubDisplayRow, HubDisplayShard, HubDisplayShardDigest, HubError,
    HubListingStatus, HubManifest, HubTrustTier, is_invisible_format, is_valid_sha256_lower,
    is_valid_tap_id, sha256_hex_lower, validate_display_shard,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const MAX_DISPLAY_SUMMARY_BYTES: usize = 512;
const MAX_INDEX_FEATURED_CARDS: usize = 24;
const AUTO_OPEN_SHARD_THRESHOLD: usize = 15;

/// Trinity brand identity emitted for dedicated static Hub and Marketplace origins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HubBrand {
    Sharbh,
    Shulni,
    Prangri,
}

impl HubBrand {
    pub const ALL: [Self; 3] = [Self::Sharbh, Self::Shulni, Self::Prangri];

    pub fn from_str_opt(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "sharbh" => Some(Self::Sharbh),
            "shulni" => Some(Self::Shulni),
            "prangri" => Some(Self::Prangri),
            _ => None,
        }
    }

    pub const fn slug(self) -> &'static str {
        match self {
            Self::Sharbh => "sharbh",
            Self::Shulni => "shulni",
            Self::Prangri => "prangri",
        }
    }

    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Sharbh => "Sharbh",
            Self::Shulni => "Shulni",
            Self::Prangri => "Prangri",
        }
    }

    pub const fn default_tap_id(self) -> &'static str {
        match self {
            Self::Sharbh => "hub",
            Self::Shulni => "shulni",
            Self::Prangri => "prangri",
        }
    }

    pub const fn website_url(self) -> &'static str {
        match self {
            Self::Sharbh => "https://sharbh.dev/",
            Self::Shulni => "https://shulni.dev/",
            Self::Prangri => "https://prangri.dev/",
        }
    }

    pub const fn investors_url(self) -> &'static str {
        match self {
            Self::Sharbh => "https://sharbh.dev/investors/",
            Self::Shulni => "https://shulni.dev/investors/",
            Self::Prangri => "https://prangri.dev/investors/",
        }
    }

    pub const fn hub_url(self) -> &'static str {
        match self {
            Self::Sharbh => "https://hub.sharbh.dev/",
            Self::Shulni => "https://hub.shulni.dev/",
            Self::Prangri => "https://hub.prangri.dev/",
        }
    }

    pub const fn market_url(self) -> &'static str {
        match self {
            Self::Sharbh => "https://market.sharbh.dev/",
            Self::Shulni => "https://market.shulni.dev/",
            Self::Prangri => "https://market.prangri.dev/",
        }
    }

    pub const fn app_url(self) -> &'static str {
        match self {
            Self::Sharbh => "https://app.sharbh.dev/",
            Self::Shulni => "https://app.shulni.dev/",
            Self::Prangri => "https://app.prangri.dev/",
        }
    }

    pub const fn repo_url(self) -> &'static str {
        match self {
            Self::Sharbh => "https://github.com/SharbhDev/sharbh",
            Self::Shulni => "https://github.com/SharbhDev/shulni",
            Self::Prangri => "https://github.com/SharbhDev/prangri",
        }
    }

    pub const fn origin_url(self, mode: SiteMode) -> &'static str {
        match mode {
            SiteMode::Hub => self.hub_url(),
            SiteMode::Market => self.market_url(),
            SiteMode::App => self.app_url(),
        }
    }

    pub const fn accent_hex(self) -> &'static str {
        match self {
            Self::Sharbh => "#EA580C",
            Self::Shulni => "#10B981",
            Self::Prangri => "#ED9C0A",
        }
    }
}

/// Static site layout mode emitted by `srx-hub`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SiteMode {
    Hub,
    Market,
    App,
}

impl SiteMode {
    pub fn from_str_opt(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "hub" => Some(Self::Hub),
            "market" => Some(Self::Market),
            "app" => Some(Self::App),
            _ => None,
        }
    }
}

const fn default_active_status() -> HubListingStatus {
    HubListingStatus::Active
}

/// Optional display-only listing metadata decoupled from signed `TUF` manifest envelopes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogListingMeta {
    pub id: String,
    #[serde(default)]
    pub summary: String,
    #[serde(default = "default_active_status")]
    pub status: HubListingStatus,
    #[serde(default)]
    pub facet: Option<String>,
    #[serde(default)]
    pub class: Option<HubArtifactClass>,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub license_spdx: Option<String>,
    #[serde(default)]
    pub byte_size: Option<u64>,
    #[serde(default)]
    pub sha256: Option<String>,
}

/// One generated paginated display shard with JSON payload, HTML page, and signed digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedDisplayShard {
    pub shard: HubDisplayShard,
    pub json_bytes: Vec<u8>,
    pub html: String,
    pub digest: HubDisplayShardDigest,
}

/// Verified UTF-8 artifact preview rendered on a `0 B JS` package detail page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackageSourcePreview {
    pub rel_path: String,
    pub content: String,
    pub truncated: bool,
}

/// One generated dedicated `0 B JS` package detail page emitted under `/p/<slug>/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedPackagePage {
    pub slug: String,
    pub id: String,
    pub facet: String,
    pub shard_id: String,
    pub html: String,
}

/// Complete static marketplace output emitted under `/shards/`, `/p/`, and `/marketplace/`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratedMarketplace {
    pub tap_id: String,
    pub shards: Vec<GeneratedDisplayShard>,
    pub packages: Vec<GeneratedPackagePage>,
    pub index_html: String,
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

pub(crate) fn package_slug(raw: &str) -> String {
    sanitize_slug(raw)
}

fn sanitize_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '-' || ch == '_' {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        "listing".to_owned()
    } else {
        trimmed.to_owned()
    }
}

const MAX_MIRROR_URL_BYTES: usize = 2048;

pub(crate) fn is_safe_https_mirror_url(raw: &str) -> bool {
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
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return false;
    }
    let (host, port_opt) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ipv6, tail)) = after_open.split_once(']') else {
            return false;
        };
        if ipv6.is_empty() || !ipv6.bytes().all(|b| b.is_ascii_hexdigit() || b == b':') {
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
        let Ok(port) = port_str.parse::<u16>() else {
            return false;
        };
        if port == 0 {
            return false;
        }
    }
    true
}

fn is_valid_facet(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    !bytes.is_empty()
        && bytes.len() <= 64
        && raw != "all"
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(*b, b'-' | b'_'))
}

fn validate_summary(raw: &str, id: &str) -> Result<(), HubError> {
    if raw.len() > MAX_DISPLAY_SUMMARY_BYTES
        || raw
            .chars()
            .any(|c| c == '\0' || c.is_control() || is_invisible_format(c))
    {
        return Err(HubError::InvalidMetadata {
            detail: format!("invalid display summary for '{id}'"),
        });
    }
    Ok(())
}

fn compute_shard_slugs(rows: &[HubDisplayRow]) -> Vec<Option<String>> {
    let mut used_slugs = BTreeSet::new();
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        if row.status == HubListingStatus::Tombstone {
            out.push(None);
            continue;
        }
        let base_slug = sanitize_slug(&row.id);
        let mut slug = base_slug.clone();
        let mut suffix = 1u32;
        while !used_slugs.insert(slug.clone()) {
            slug = format!("{base_slug}-{suffix}");
            suffix += 1;
        }
        out.push(Some(slug));
    }
    out
}

fn pretty_facet_label(facet: &str) -> String {
    match facet {
        "theme" => "Themes".to_owned(),
        "skill" => "Skills".to_owned(),
        "cedar_policy_pack" => "Cedar Policies".to_owned(),
        "eval_smoke_suite" => "Eval Suites".to_owned(),
        "wasi_plugin" => "WASI Plugins".to_owned(),
        other => other.replace('_', " "),
    }
}

fn friendly_listing_title(id: &str) -> String {
    let raw = id.rsplit('/').next().unwrap_or(id);
    raw.split(['-', '_'])
        .filter(|s| !s.is_empty())
        .map(|part| match part.to_ascii_lowercase().as_str() {
            "ste100" => "STE-100".to_owned(),
            "mdm" => "MDM".to_owned(),
            "ci" => "CI".to_owned(),
            "wasm" => "WASM".to_owned(),
            "wasi" => "WASI".to_owned(),
            "js" => "JS".to_owned(),
            "cvd" => "CVD".to_owned(),
            "cli" => "CLI".to_owned(),
            "tuf" => "TUF".to_owned(),
            "mcp" => "MCP".to_owned(),
            "sbc" => "SBC".to_owned(),
            "ui" => "UI".to_owned(),
            "ir" => "IR".to_owned(),
            "api" => "API".to_owned(),
            "dsse" => "DSSE".to_owned(),
            "crl" => "CRL".to_owned(),
            "oci" => "OCI".to_owned(),
            "spdx" => "SPDX".to_owned(),
            "ssh" => "SSH".to_owned(),
            _ => {
                let mut chars = part.chars();
                match chars.next() {
                    None => String::new(),
                    Some(first) => {
                        let mut out = first.to_ascii_uppercase().to_string();
                        out.push_str(chars.as_str());
                        out
                    }
                }
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

fn compute_global_package_slugs(shards: &[GeneratedDisplayShard]) -> BTreeMap<String, String> {
    let mut keys: Vec<(&str, &str)> = Vec::new();
    for s in shards {
        for row in &s.shard.rows {
            if row.status != HubListingStatus::Tombstone {
                keys.push((s.shard.facet.as_str(), row.id.as_str()));
            }
        }
    }
    keys.sort_unstable();
    let mut used = BTreeSet::new();
    let mut map = BTreeMap::new();
    for (_, id) in keys {
        let base = package_slug(id);
        let mut slug = base.clone();
        let mut suffix = 1u32;
        while !used.insert(slug.clone()) {
            slug = format!("{base}-{suffix}");
            suffix += 1;
        }
        map.insert(id.to_owned(), slug);
    }
    map
}

#[allow(clippy::too_many_arguments)]
fn render_package_detail_html(
    row: &HubDisplayRow,
    slug: &str,
    facet: &str,
    shard_id: &str,
    mirrors: &[(&str, &str)],
    source_preview: Option<&PackageSourcePreview>,
    related: &[(&HubDisplayRow, &str)],
    root_version: u64,
    snapshot_version: u64,
    revocation_epoch: u64,
    brand: HubBrand,
    mode: SiteMode,
    font_css: &str,
) -> String {
    let name = brand.display_name();
    let pretty_title = friendly_listing_title(&row.id);
    let facet_label = pretty_facet_label(facet);
    let short_query = row.id.rsplit('/').next().unwrap_or(&row.id);
    let market_rel = "../../";
    let facet_href = format!("{market_rel}{}/", escape_html(shard_id));
    let (canonical, shard_json_href, breadcrumb_html) = match mode {
        SiteMode::Hub => (
            format!("{}marketplace/p/{slug}/", brand.hub_url()),
            format!("../../../shards/{}.json", escape_html(shard_id)),
            format!(
                "<a href=\"../../../\">{name} Hub</a> / <a href=\"{market_rel}\">Marketplace</a> / <a href=\"{facet_href}\">{}</a> / <span>{}</span>",
                escape_html(&facet_label),
                escape_html(&pretty_title),
            ),
        ),
        SiteMode::Market | SiteMode::App => (
            format!("{}p/{slug}/", brand.market_url()),
            format!("../../shards/{}.json", escape_html(shard_id)),
            format!(
                "<a href=\"{market_rel}\">Marketplace</a> / <a href=\"{facet_href}\">{}</a> / <span>{}</span>",
                escape_html(&facet_label),
                escape_html(&pretty_title),
            ),
        ),
    };
    let visual_html = crate::ui::theme_swatch_bar(&row.id)
        .unwrap_or_else(|| crate::ui::class_icon_chip(row.class.as_str()).to_owned());
    let tier_badge = match row.trust_tier {
        HubTrustTier::SignedManifest => "<span class=\"badge badge-ok\">SignedManifest</span>",
        HubTrustTier::UserPinned => "<span class=\"badge badge-warn\">UserPinned</span>",
        HubTrustTier::Blocked => "<span class=\"badge badge-bad\">Blocked</span>",
    };
    let status_badge = match row.status {
        HubListingStatus::Active => "<span class=\"badge badge-ok\">Active</span>",
        HubListingStatus::Yanked => "<span class=\"badge badge-warn\">Yanked</span>",
        HubListingStatus::Tombstone => "<span class=\"badge badge-bad\">Tombstone</span>",
    };
    let summary_text = if row.summary.is_empty() {
        "Signed catalog artifact verified offline against the compiled-in Trinity TUF root."
    } else {
        row.summary.as_str()
    };
    let install_line = match row.install_command() {
        Some(cmd) => ("tc-dim", format!("$ {cmd} --egress-tier internet_relay")),
        None => (
            "tc-warn",
            "BLOCKED: install disabled for blocked or tombstoned entry.".to_owned(),
        ),
    };
    let term_stage = crate::ui::render_terminal_stage(
        &format!("srx · install & offline verify · {}", row.id),
        &[
            (install_line.0, &install_line.1),
            ("tc-dim", "$ srx hub verify --snapshot snapshot.json"),
            (
                "tc-ok",
                &format!(
                    "OK: root=v{root_version} snapshot=v{snapshot_version} revocation=e{revocation_epoch} policy=AirgapLocal"
                ),
            ),
            (
                "tc-info",
                &format!("$ srx hub search --snapshot snapshot.json --query {short_query}"),
            ),
        ],
    );
    let related_section = if related.is_empty() {
        String::new()
    } else {
        let mut cards = String::new();
        for (rel_row, rel_slug) in related {
            let rel_href = format!("../{}/", escape_html(rel_slug));
            let rel_visual = crate::ui::theme_swatch_bar(&rel_row.id)
                .unwrap_or_else(|| crate::ui::class_icon_chip(rel_row.class.as_str()).to_owned());
            let rel_title = friendly_listing_title(&rel_row.id);
            let rel_desc = if rel_row.summary.is_empty() {
                "Signed catalog artifact verified offline against the TUF root."
            } else {
                rel_row.summary.as_str()
            };
            cards.push_str(&format!(
                "<article class=\"pkg-card\">\n\
<div class=\"card-visual\">{rel_visual}</div>\n\
<div class=\"card-top\"><span class=\"badge\">{}</span> <span class=\"badge badge-ok\">SignedManifest</span></div>\n\
<div class=\"card-head\"><div class=\"card-title-row\"><a href=\"{rel_href}\">{}</a><span class=\"card-ver\">v{}</span></div><span class=\"card-id\">{}</span></div>\n\
<p class=\"card-desc\">{}</p>\n\
<div class=\"card-foot\"><span>{} &middot; {} B</span><a href=\"{rel_href}\">Inspect {}</a></div>\n\
</article>\n",
                escape_html(&facet_label),
                escape_html(&rel_title),
                escape_html(&rel_row.version),
                escape_html(&rel_row.id),
                escape_html(rel_desc),
                escape_html(&rel_row.license_spdx),
                rel_row.byte_size,
                crate::ui::ICON_ARROW_RIGHT,
            ));
        }
        format!(
            "<div class=\"section-head\"><div><h2>Related in {}</h2><p>Other signed packages verified in the same catalog facet.</p></div></div>\n\
<div class=\"card-grid spotlight-grid\">\n{cards}</div>\n",
            escape_html(&facet_label),
        )
    };
    let mirrors_row = if mirrors.is_empty() {
        String::new()
    } else {
        let mut items = String::new();
        for (provider, url) in mirrors {
            if is_safe_https_mirror_url(url) {
                items.push_str(&format!(
                    "<li><span class=\"badge\">{}</span> <a href=\"{}\" rel=\"noopener noreferrer\"><code>{}</code></a></li>",
                    escape_html(provider),
                    escape_html(url),
                    escape_html(url),
                ));
            } else {
                items.push_str(&format!(
                    "<li><span class=\"badge\">{}</span> <code>{}</code></li>",
                    escape_html(provider),
                    escape_html(url),
                ));
            }
        }
        format!("<dt>Signed Mirrors</dt><dd><ul class=\"mirror-list\">{items}</ul></dd>")
    };
    let source_section = match source_preview {
        Some(preview) => {
            let trunc_note = if preview.truncated {
                "<p class=\"meta\">Preview truncated to first 16 KiB. Download the full signed artifact from a mirror above.</p>\n"
            } else {
                ""
            };
            format!(
                "<div class=\"section-head\"><div><h2>Verified Signed Source</h2><p>Exact SHA-256-verified artifact bytes published at <code>objects/{}</code>.</p></div></div>\n\
<div class=\"source-panel\">\n\
<div class=\"source-bar\"><span>{}</span><span>{} B &middot; SHA-256 Verified</span></div>\n\
<pre class=\"source-code\"><code>{}</code></pre>\n\
</div>\n\
{trunc_note}",
                escape_html(&preview.rel_path),
                escape_html(&preview.rel_path),
                row.byte_size,
                escape_html(&preview.content),
            )
        }
        None => String::new(),
    };
    let css_href = format!(
        "/{}",
        crate::ui::css_asset_filename_with_fonts(brand, font_css)
    );
    let body = format!(
        "<nav class=\"breadcrumb\" aria-label=\"Breadcrumb\">{breadcrumb_html}</nav>\n\
<section class=\"detail-hero\">\n\
<div class=\"detail-visual\">{visual_html}</div>\n\
<div class=\"detail-badges\"><span class=\"badge\">{}</span> {tier_badge} {status_badge} <span class=\"badge\">v{}</span> <span class=\"badge\">{}</span></div>\n\
<h1 class=\"detail-title gradient-text\">{}</h1>\n\
<p class=\"card-id\">{}</p>\n\
<p class=\"lead\">{}</p>\n\
<div class=\"btn-row\">\
<a class=\"btn btn-primary\" href=\"{facet_href}\">Back to {}</a>\
<a class=\"btn\" href=\"{market_rel}\">All Marketplace</a>\
<a class=\"btn\" href=\"{}\">{name} Hub</a>\
</div>\n\
{term_stage}\
</section>\n\
<div class=\"section-head\"><div><h2>Cryptographic Provenance Ledger</h2><p>Verified metadata bound in <code>snapshot.json</code> under DSSE v1 Ed25519.</p></div></div>\n\
<dl class=\"meta-grid\">\
<dt>Coordinate</dt><dd><code>{}</code></dd>\
<dt>Package ID</dt><dd><code>{}</code></dd>\
<dt>Facet / Class</dt><dd>{} (<code>{}</code>)</dd>\
<dt>Version</dt><dd>{}</dd>\
<dt>License</dt><dd>{}</dd>\
<dt>Artifact Size</dt><dd>{} B</dd>\
<dt>SHA-256 Digest</dt><dd><code>{}</code></dd>\
<dt>TUF Root</dt><dd>v{root_version} (pinned in <code>srx</code>)</dd>\
<dt>Snapshot</dt><dd>v{snapshot_version}</dd>\
<dt>CRL Epoch</dt><dd>e{revocation_epoch}</dd>\
<dt>Security Posture</dt><dd>AirgapLocal default &middot; DSSE v1 Ed25519 &middot; 0 B JS &middot; 0 Zone 0 startup tokens</dd>\
{mirrors_row}\
<dt>Shard JSON</dt><dd><a href=\"{shard_json_href}\"><code>shards/{}.json</code></a></dd>\
</dl>\n\
{source_section}\
{related_section}",
        escape_html(&facet_label),
        escape_html(&row.version),
        escape_html(&row.license_spdx),
        escape_html(&pretty_title),
        escape_html(&row.id),
        escape_html(summary_text),
        escape_html(&facet_label),
        brand.hub_url(),
        escape_html(&row.coordinate),
        escape_html(&row.id),
        escape_html(&facet_label),
        escape_html(row.class.as_str()),
        escape_html(&row.version),
        escape_html(&row.license_spdx),
        row.byte_size,
        escape_html(&row.sha256),
        escape_html(shard_id),
    );
    let title = format!("{pretty_title} — {name} Marketplace");
    let desc = format!(
        "{pretty_title} ({}, v{}, {}): {summary_text}",
        row.id, row.version, row.license_spdx
    );
    crate::ui::render_foundry_page(&crate::ui::FoundryPage {
        brand,
        mode,
        title: &title,
        description: &desc,
        canonical: &canonical,
        css_href: &css_href,
        body_html: &body,
        pill_label: "Market · 0 B JS",
        pill_ok: true,
    })
}

#[allow(clippy::too_many_arguments)]
fn render_shard_html(
    shard: &HubDisplayShard,
    tap_id: &str,
    root_version: u64,
    snapshot_version: u64,
    revocation_epoch: u64,
    brand: HubBrand,
    mode: SiteMode,
    global_slugs: &BTreeMap<String, String>,
    font_css: &str,
) -> String {
    let slugs = compute_shard_slugs(&shard.rows);
    let visible_count = slugs.iter().filter(|s| s.is_some()).count();
    let hidden_tombstones = shard.rows.len() - visible_count;
    let open_attr = if visible_count <= AUTO_OPEN_SHARD_THRESHOLD {
        " open"
    } else {
        ""
    };
    let mut items = String::new();

    for (row, slug_opt) in shard.rows.iter().zip(slugs.iter()) {
        let Some(slug) = slug_opt else {
            continue;
        };
        let status_badge = match row.status {
            HubListingStatus::Active => "<span class=\"badge badge-ok\">Active</span>",
            HubListingStatus::Yanked => "<span class=\"badge badge-warn\">Yanked</span>",
            HubListingStatus::Tombstone => "<span class=\"badge badge-bad\">Tombstone</span>",
        };
        let tier_badge = match row.trust_tier {
            HubTrustTier::SignedManifest => "<span class=\"badge badge-ok\">SignedManifest</span>",
            HubTrustTier::UserPinned => "<span class=\"badge badge-warn\">UserPinned</span>",
            HubTrustTier::Blocked => "<span class=\"badge badge-bad\">Blocked</span>",
        };
        let summary_html = if row.summary.is_empty() {
            String::new()
        } else {
            format!("<p>{}</p>", escape_html(&row.summary))
        };
        let install_html = match row.install_command() {
            Some(cmd) => format!(
                "<p>Install command:</p><pre><code>{}</code></pre>",
                escape_html(&cmd)
            ),
            None => {
                "<p class=\"badge badge-bad\">Install disabled for blocked or tombstoned entry.</p>"
                    .to_owned()
            }
        };
        let detail_slug = global_slugs
            .get(&row.id)
            .map(String::as_str)
            .unwrap_or(slug.as_str());
        items.push_str(&format!(
            "<details class=\"listing\" id=\"{slug}\"{open_attr}>\n\
<summary><a class=\"anchor\" href=\"#{slug}\">#</a> <strong>{}</strong> {tier_badge} {status_badge} <span class=\"badge\">{}</span></summary>\n\
{summary_html}\
<dl class=\"meta-grid\">\
<dt>Coordinate</dt><dd><code>{}</code></dd>\
<dt>Class</dt><dd>{}</dd>\
<dt>Version</dt><dd>{}</dd>\
<dt>License</dt><dd>{}</dd>\
<dt>Size</dt><dd>{} B</dd>\
<dt>SHA-256</dt><dd><code>{}</code></dd>\
<dt>Offline check</dt><dd>Verify crlState and DSSE root offline before approval.</dd>\
</dl>\n\
{install_html}\
<p class=\"listing-actions\"><a class=\"btn btn-sm\" href=\"../p/{}/\">Details &rarr;</a></p>\n\
</details>\n",
            escape_html(&row.id),
            escape_html(&row.license_spdx),
            escape_html(&row.coordinate),
            escape_html(row.class.as_str()),
            escape_html(&row.version),
            escape_html(&row.license_spdx),
            row.byte_size,
            escape_html(&row.sha256),
            escape_html(detail_slug),
        ));
    }

    if visible_count == 0 {
        items.push_str("<p class=\"meta\">No active listings on this page.</p>\n");
    }

    let mut pager = String::new();
    if shard.total_pages > 1 {
        pager.push_str("<nav class=\"pager\" aria-label=\"Pagination\">");
        if shard.page > 0 {
            pager.push_str(&format!(
                "<a href=\"../{}-p{}/\">Previous</a>",
                escape_html(&shard.facet),
                shard.page - 1
            ));
        }
        pager.push_str(&format!(
            "<span>Page {} of {}</span>",
            shard.page + 1,
            shard.total_pages
        ));
        if shard.page + 1 < shard.total_pages {
            pager.push_str(&format!(
                "<a href=\"../{}-p{}/\">Next</a>",
                escape_html(&shard.facet),
                shard.page + 1
            ));
        }
        pager.push_str("</nav>\n");
    }

    let tomb_note = if hidden_tombstones > 0 {
        format!(" | Hidden tombstones: {hidden_tombstones}")
    } else {
        String::new()
    };

    let css_href = format!(
        "/{}",
        crate::ui::css_asset_filename_with_fonts(brand, font_css)
    );
    let hero_mark = crate::ui::brand_mark_svg(brand, "hero", "hero-mark", 56);
    let (breadcrumb_html, canonical) = match mode {
        SiteMode::Hub => (
            format!(
                "<a href=\"../../\">{} Hub</a> / <a href=\"../\">Marketplace</a> / <span>{}</span>",
                brand.display_name(),
                escape_html(&shard.shard_id)
            ),
            format!("{}marketplace/{}/", brand.hub_url(), shard.shard_id),
        ),
        SiteMode::Market | SiteMode::App => (
            format!(
                "<a href=\"{}\">{} Hub</a> / <a href=\"../\">Marketplace</a> / <span>{}</span>",
                brand.hub_url(),
                brand.display_name(),
                escape_html(&shard.shard_id)
            ),
            format!("{}{}/", brand.market_url(), shard.shard_id),
        ),
    };
    let facet_label = pretty_facet_label(&shard.facet);
    let body = format!(
        "<p class=\"breadcrumb\">{breadcrumb_html}</p>\n\
<section class=\"apple-hero apple-hero--compact\">\n\
{hero_mark}\
<div class=\"hero-badge\">{} MARKETPLACE SHARD &middot; PAGE {}/{}</div>\n\
<h1 class=\"gradient-text\">{}</h1>\n\
<p class=\"lead\">Static signed display shard verified offline against the {name} Hub DSSE snapshot{tomb_note}.</p>\n\
<div class=\"btn-row\">\
<a class=\"btn\" href=\"../\">Back to Marketplace</a>\
<a class=\"btn\" href=\"{}\">{name} Hub</a>\
</div>\n\
</section>\n\
<section class=\"telemetry-rail\" aria-label=\"Shard metrics\"><div class=\"rail-grid\">\
<div class=\"rail-cell\"><span class=\"rail-num\">{visible_count}</span><span class=\"rail-lbl\">Visible</span></div>\
<div class=\"rail-cell\"><span class=\"rail-num\">v{root_version}</span><span class=\"rail-lbl\">TUF Root</span></div>\
<div class=\"rail-cell\"><span class=\"rail-num\">v{snapshot_version}</span><span class=\"rail-lbl\">Snapshot</span></div>\
<div class=\"rail-cell\"><span class=\"rail-num\">{revocation_epoch}</span><span class=\"rail-lbl\">CRL Epoch</span></div>\
</div></section>\n\
<div class=\"panel\"><strong>Offline CLI Search</strong><p>Verify this shard locally before installing:</p>\
<pre class=\"card-cmd\"><code>srx hub search --snapshot snapshot.json --root root.json --class {} --query term</code></pre></div>\n\
{pager}{items}{pager}",
        brand.display_name().to_ascii_uppercase(),
        shard.page + 1,
        shard.total_pages,
        escape_html(&facet_label),
        brand.hub_url(),
        escape_html(&shard.facet),
        name = brand.display_name(),
    );
    let _ = tap_id;
    let title = format!("{} Marketplace — {}", brand.display_name(), shard.shard_id);
    let desc = format!(
        "{} zero-JS signed catalog shard '{}' (page {}/{}).",
        brand.display_name(),
        shard.shard_id,
        shard.page + 1,
        shard.total_pages
    );
    crate::ui::render_foundry_page(&crate::ui::FoundryPage {
        brand,
        mode,
        title: &title,
        description: &desc,
        canonical: &canonical,
        css_href: &css_href,
        body_html: &body,
        pill_label: "Market · 0 B JS",
        pill_ok: true,
    })
}

#[allow(clippy::too_many_arguments)]
fn render_marketplace_index_html(
    tap_id: &str,
    shards: &[GeneratedDisplayShard],
    global_slugs: &BTreeMap<String, String>,
    root_version: u64,
    snapshot_version: u64,
    revocation_epoch: u64,
    brand: HubBrand,
    mode: SiteMode,
    font_css: &str,
) -> String {
    let mut facet_cards = String::new();
    let mut featured_cards = String::new();
    let mut featured_count = 0usize;
    let mut total_visible_listings = 0usize;
    let mut by_facet: BTreeMap<&str, (usize, usize, usize, Option<&str>)> = BTreeMap::new();
    for s in shards {
        let slugs = compute_shard_slugs(&s.shard.rows);
        let visible = slugs.iter().filter(|x| x.is_some()).count();
        total_visible_listings += visible;
        let entry = by_facet
            .entry(s.shard.facet.as_str())
            .or_insert((0, 0, 0, None));
        entry.0 += 1;
        entry.1 += visible;
        entry.2 += s.shard.rows.len();
        if entry.3.is_none() {
            entry.3 = Some(s.shard.shard_id.as_str());
        }
        if featured_count < MAX_INDEX_FEATURED_CARDS {
            for (row, slug_opt) in s.shard.rows.iter().zip(slugs.iter()) {
                if featured_count >= MAX_INDEX_FEATURED_CARDS {
                    break;
                }
                let Some(slug) = slug_opt else {
                    continue;
                };
                featured_count += 1;
                let detail_slug = global_slugs
                    .get(&row.id)
                    .map(String::as_str)
                    .unwrap_or(slug.as_str());
                let href = format!("p/{}/", escape_html(detail_slug));
                let tier_badge = match row.trust_tier {
                    HubTrustTier::SignedManifest => {
                        "<span class=\"badge badge-ok\">SignedManifest</span>"
                    }
                    HubTrustTier::UserPinned => {
                        "<span class=\"badge badge-warn\">UserPinned</span>"
                    }
                    HubTrustTier::Blocked => "<span class=\"badge badge-bad\">Blocked</span>",
                };
                let status_badge = match row.status {
                    HubListingStatus::Active => "",
                    HubListingStatus::Yanked => " <span class=\"badge badge-warn\">Yanked</span>",
                    HubListingStatus::Tombstone => "",
                };
                let summary_text = if row.summary.is_empty() {
                    "Signed catalog artifact verified offline against the TUF root."
                } else {
                    row.summary.as_str()
                };
                let visual_html = crate::ui::theme_swatch_bar(&row.id)
                    .unwrap_or_else(|| crate::ui::class_icon_chip(row.class.as_str()).to_owned());
                let pretty_title = friendly_listing_title(&row.id);
                let cmd_html = match row.install_command() {
                    Some(cmd) => format!(
                        "<pre class=\"card-cmd\"><code>{}</code></pre>",
                        escape_html(&cmd)
                    ),
                    None => String::new(),
                };
                featured_cards.push_str(&format!(
                    "<article class=\"pkg-card\" data-facet=\"{}\">\n\
<div class=\"card-visual\">{visual_html}</div>\n\
<div class=\"card-top\"><span class=\"badge\">{}</span> {tier_badge}{status_badge}</div>\n\
<div class=\"card-head\"><div class=\"card-title-row\"><a href=\"{href}\">{}</a><span class=\"card-ver\">v{}</span></div><span class=\"card-id\">{}</span></div>\n\
<p class=\"card-desc\">{}</p>\n\
{cmd_html}\n\
<div class=\"card-foot\"><span>{} &middot; {} B</span><a href=\"{href}\">Inspect {}</a></div>\n\
</article>\n",
                    escape_html(&s.shard.facet),
                    escape_html(&pretty_facet_label(row.class.as_str())),
                    escape_html(&pretty_title),
                    escape_html(&row.version),
                    escape_html(&row.id),
                    escape_html(summary_text),
                    escape_html(&row.license_spdx),
                    row.byte_size,
                    crate::ui::ICON_ARROW_RIGHT,
                ));
            }
        }
    }

    let facet_count = by_facet.len();
    let mut filter_inputs = String::from(
        "<input class=\"filter-input\" type=\"radio\" name=\"cat-filter\" id=\"flt-all\" checked>\n",
    );
    let mut filter_pills = format!(
        "<label class=\"filter-pill\" for=\"flt-all\"><span>All</span><span class=\"facet-count\">{total_visible_listings}</span></label>\n"
    );
    for (facet, (pages, visible, total, first_id)) in &by_facet {
        let target = first_id.unwrap_or(*facet);
        let target_esc = escape_html(target);
        let facet_esc = escape_html(facet);
        let label_esc = escape_html(&pretty_facet_label(facet));
        filter_inputs.push_str(&format!(
            "<input class=\"filter-input\" type=\"radio\" name=\"cat-filter\" id=\"flt-{facet_esc}\">\n"
        ));
        filter_pills.push_str(&format!(
            "<label class=\"filter-pill\" for=\"flt-{facet_esc}\"><span>{label_esc}</span><span class=\"facet-count\">{visible}</span></label>\n"
        ));
        facet_cards.push_str(&format!(
            "<tr><td><a href=\"{target_esc}/\"><strong>{label_esc}</strong></a></td><td>{pages}</td><td>{visible}</td><td>{total}</td><td><code>srx hub search --class {facet_esc} --query term</code></td></tr>\n"
        ));
    }

    if facet_cards.is_empty() {
        facet_cards.push_str(
            "<tr><td colspan=\"5\" class=\"meta\">No marketplace display shards published yet.</td></tr>\n",
        );
    }

    let catalog_section = if featured_cards.is_empty() {
        String::new()
    } else {
        let more_note = if total_visible_listings > featured_count {
            format!(
                "<p class=\"meta\">Showing {featured_count} of {total_visible_listings} signed listings. Open a shard below for full paginated listings.</p>"
            )
        } else {
            "<p>Filter by facet instantaneously with pure CSS — zero JavaScript executed.</p>"
                .to_owned()
        };
        format!(
            "<div class=\"catalog-scope\">\n\
<div class=\"section-head\"><div><h2>Signed Catalog</h2>{more_note}</div></div>\n\
{filter_inputs}<div class=\"filter-bar\" role=\"group\" aria-label=\"Filter catalog by facet\">\n{filter_pills}</div>\n\
<div class=\"card-grid spotlight-grid\">\n{featured_cards}</div>\n\
</div>\n"
        )
    };

    let css_href = format!(
        "/{}",
        crate::ui::css_asset_filename_with_fonts(brand, font_css)
    );
    let hero_mark = crate::ui::brand_mark_img("hero-mark", 64);
    let brand_slug = brand.slug();
    let term_stage = crate::ui::render_terminal_stage(
        &format!("srx hub · {}", brand.display_name()),
        &[
            (
                "tc-dim",
                &format!("$ srx hub sync --brand {brand_slug} --egress-tier internet_relay"),
            ),
            (
                "tc-ok",
                &format!(
                    "OK: verified tap={tap_id} listings={total_visible_listings} facets={facet_count} root=v{root_version}"
                ),
            ),
            (
                "tc-info",
                &format!("$ srx hub search --brand {brand_slug} --query {brand_slug}"),
            ),
            ("tc-dim", "$ srx hub verify --snapshot snapshot.json"),
        ],
    );
    let (breadcrumb_html, canonical) = match mode {
        SiteMode::Hub => (
            format!(
                "<a href=\"../\">{} Hub</a> / <span>Marketplace</span>",
                brand.display_name()
            ),
            format!("{}marketplace/", brand.hub_url()),
        ),
        SiteMode::Market | SiteMode::App => (
            format!(
                "<a href=\"{}\">{} Hub</a> / <span>Marketplace</span>",
                brand.hub_url(),
                brand.display_name()
            ),
            brand.market_url().to_owned(),
        ),
    };
    let nx_sections = {
        use crate::nx::{
            NxAccordionItem, NxBadge, NxFlow, NxFlowNode, NxGauge, NxIslandCta, NxStep, NxStepper,
            NxTone, render_accordion, render_flow, render_gauges, render_island_cta,
            render_stepper,
        };
        let flow = render_flow(&NxFlow {
            id: "mkt-flow",
            aria_label: "Zero-trust package verification pipeline",
            nodes: &[
                NxFlowNode {
                    id: "mkt-f1",
                    eyebrow: "01 · Fetch",
                    title: "Signed Catalog",
                    sub: "snapshot.json + shards",
                    tone: NxTone::Info,
                },
                NxFlowNode {
                    id: "mkt-f2",
                    eyebrow: "02 · Verify",
                    title: "TUF + DSSE v1",
                    sub: "Ed25519 root-1 offline",
                    tone: NxTone::Ok,
                },
                NxFlowNode {
                    id: "mkt-f3",
                    eyebrow: "03 · Isolate",
                    title: "srx-proxy Pull",
                    sub: "Zero ambient auth",
                    tone: NxTone::Warn,
                },
                NxFlowNode {
                    id: "mkt-f4",
                    eyebrow: "04 · Seal",
                    title: "0400 CAS + CRL",
                    sub: "BLAKE3 + Fresh tap pin",
                    tone: NxTone::Accent,
                },
            ],
        });
        let sync_cmd = format!("srx hub sync --brand {brand_slug} --egress-tier internet_relay");
        let search_cmd = format!("srx hub search --brand {brand_slug} --query {brand_slug}");
        let install_cmd = match brand {
            HubBrand::Sharbh => {
                "srx plugin add hub/themes/aranya@0.0.1 --egress-tier internet_relay"
            }
            HubBrand::Shulni => {
                "srx plugin add shulni/skills/shulni-c11-audit@0.0.1 --egress-tier internet_relay"
            }
            HubBrand::Prangri => {
                "srx plugin add prangri/policies-cedar/airgap-default@0.0.1 --egress-tier internet_relay"
            }
        };
        let stepper = render_stepper(&NxStepper {
            id: "mkt-lifecycle",
            aria_label: "Package sync, search, install, and audit lifecycle",
            steps: &[
                NxStep {
                    label: "Sync",
                    eyebrow: "Step 01 · Per-Tap Cache",
                    title: "Sync signed snapshot to local cache",
                    body: "Fetch snapshot.json through isolated srx-proxy and verify against the compiled-in Trinity Ed25519 TUF root.",
                    code: Some(&sync_cmd),
                    badges: &[
                        NxBadge {
                            label: "Ed25519",
                            tone: NxTone::Ok,
                        },
                        NxBadge {
                            label: "0400 Cache",
                            tone: NxTone::Info,
                        },
                    ],
                },
                NxStep {
                    label: "Search",
                    eyebrow: "Step 02 · Offline Discovery",
                    title: "Search cached manifests with zero flags",
                    body: "Query themes, skills, Cedar policy packs, and eval smoke suites completely offline with copyable coordinates.",
                    code: Some(&search_cmd),
                    badges: &[
                        NxBadge {
                            label: "AirgapLocal",
                            tone: NxTone::Ok,
                        },
                        NxBadge {
                            label: "Zero Flags",
                            tone: NxTone::Accent,
                        },
                    ],
                },
                NxStep {
                    label: "Install",
                    eyebrow: "Step 03 · Verified CAS",
                    title: "Verify digests and persist tap CRL state",
                    body: "Download the signed artifact, verify exact SHA-256 and byte length, validate assets, and record Fresh CRL metadata.",
                    code: Some(install_cmd),
                    badges: &[
                        NxBadge {
                            label: "Dormant First",
                            tone: NxTone::Warn,
                        },
                        NxBadge {
                            label: "CRL Fresh",
                            tone: NxTone::Ok,
                        },
                    ],
                },
                NxStep {
                    label: "Audit",
                    eyebrow: "Step 04 · Doctor Gate",
                    title: "Confirm CAS integrity and zero stale CRLs",
                    body: "Inspect installed packages, bound tap versions, and BLAKE3 CAS digests directly inside srx-kernel.db.",
                    code: Some("srx plugin tap list --json && srx doctor --json"),
                    badges: &[
                        NxBadge {
                            label: "BLAKE3 CAS",
                            tone: NxTone::Info,
                        },
                        NxBadge {
                            label: "Rollback Guard",
                            tone: NxTone::Accent,
                        },
                    ],
                },
            ],
        });
        let gauges = render_gauges(&[
            NxGauge {
                value: "0 B",
                label: "Client JS & WASM",
                status: "Measured",
                pct: 100,
                tone: NxTone::Ok,
                aria_label: "0 bytes JavaScript and WebAssembly",
            },
            NxGauge {
                value: "100%",
                label: "Ed25519 DSSE Signed",
                status: "Enforced",
                pct: 100,
                tone: NxTone::Ok,
                aria_label: "100 percent Ed25519 DSSE signed manifests",
            },
            NxGauge {
                value: "On",
                label: "AirgapLocal Default",
                status: "Fail-Closed",
                pct: 100,
                tone: NxTone::Info,
                aria_label: "AirgapLocal default egress tier",
            },
            NxGauge {
                value: "100%",
                label: "CSP connect-src 'none'",
                status: "Active",
                pct: 100,
                tone: NxTone::Accent,
                aria_label: "Strict CSP connect-src none active",
            },
        ]);
        let faq = render_accordion(
            "mkt-faq",
            &[
                NxAccordionItem {
                    question: "How does AirgapLocal verification work offline?",
                    answer: "Every snapshot and manifest is verified offline against the compiled-in Trinity Ed25519 TUF root-1 before any artifact enters the local 0400 CAS.",
                    open: true,
                },
                NxAccordionItem {
                    question: "Can I pin a custom private TUF root?",
                    answer: "Yes. Pass --root root.json on srx hub verify, srx hub sync, srx hub search, or srx plugin add to bind a private organizational tap.",
                    open: false,
                },
                NxAccordionItem {
                    question: "How does instant facet filtering work with 0 B JS?",
                    answer: "Radio inputs paired with CSS :has() selectors toggle visible package cards in the browser compositor with zero script execution.",
                    open: false,
                },
                NxAccordionItem {
                    question: "Which SPDX licenses are permitted in the catalog?",
                    answer: "Only permissive licenses pass srx-hub catalog-check (MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Unlicense, CC0-1.0, and LLVM exception).",
                    open: false,
                },
            ],
        );
        let cta = render_island_cta(&NxIslandCta {
            eyebrow: "Sharbh Trinity Ecosystem",
            title: &format!("Verify, browse, and build across {}", brand.display_name()),
            body: "Every origin shares the exact same zero-JS Foundry design system, Morph Fidelity FX controls, and strict CSP posture.",
            primary_href: brand.hub_url(),
            primary_label: &format!("Open {} Hub", brand.display_name()),
            secondary_href: Some(brand.website_url()),
            secondary_label: Some(&format!("{} Website", brand.display_name())),
            badges: &[
                NxBadge {
                    label: "0 B JS",
                    tone: NxTone::Ok,
                },
                NxBadge {
                    label: "TUF + DSSE v1",
                    tone: NxTone::Info,
                },
                NxBadge {
                    label: "Apache-2.0",
                    tone: NxTone::Accent,
                },
            ],
        });
        format!(
            "<div class=\"nx-section\"><div class=\"section-head\"><div><h2>Zero-Trust Verification Pipeline</h2><p>Cryptographic chain from signed static catalog to sealed local CAS.</p></div></div>{flow}</div>\n\
<div class=\"nx-section\"><div class=\"section-head\"><div><h2>Four-Step CLI Workflow</h2><p>Zero-config commands using the compiled-in Trinity Ed25519 TUF root.</p></div></div>{stepper}</div>\n\
<div class=\"nx-section\"><div class=\"section-head\"><div><h2>Security &amp; Budget Posture</h2><p>Measured build invariants across every Trinity Hub and Marketplace origin.</p></div></div>{gauges}</div>\n\
<div class=\"nx-section\"><div class=\"section-head\"><div><h2>Frequently Asked Questions</h2><p>Offline verification, private taps, zero-JS filters, and licensing rules.</p></div></div>{faq}</div>\n\
<div class=\"nx-section\">{cta}</div>"
        )
    };
    let body = format!(
        "<p class=\"breadcrumb\">{breadcrumb_html}</p>\n\
<section class=\"apple-hero\">\n\
{hero_mark}\
<div class=\"hero-badge hero-badge--ok\"><span class=\"beacon-dot\" aria-hidden=\"true\"></span> LIVE SIGNED CATALOG &middot; {total_visible_listings} PACKAGES &middot; 0 B JS</div>\n\
<h1 class=\"gradient-text\">{} Marketplace</h1>\n\
<p class=\"lead\">Static, signed catalog discovery over DSSE v1 Ed25519 snapshots. Zero JavaScript, zero WebAssembly, zero cookies, and AirgapLocal verification by default.</p>\n\
<div class=\"btn-row\">\
<a class=\"btn btn-primary\" href=\"{}\">Open {} Hub {}</a>\
<a class=\"btn\" href=\"{}\">{} Website</a>\
<a class=\"btn\" href=\"{}\">{} App</a>\
</div>\n\
{term_stage}\
</section>\n\
<section class=\"telemetry-rail\" aria-label=\"Catalog metrics\"><div class=\"rail-grid\">\
<div class=\"rail-cell\"><span class=\"rail-num\">{total_visible_listings}</span><span class=\"rail-lbl\">Signed Listings</span></div>\
<div class=\"rail-cell\"><span class=\"rail-num\">{facet_count}</span><span class=\"rail-lbl\">Catalog Facets</span></div>\
<div class=\"rail-cell\"><span class=\"rail-num\">v{root_version}</span><span class=\"rail-lbl\">TUF Root</span></div>\
<div class=\"rail-cell\"><span class=\"rail-num\">{revocation_epoch}</span><span class=\"rail-lbl\">CRL Epoch</span></div>\
</div></section>\n\
{catalog_section}<div class=\"section-head\"><div><h2>Catalog Facets</h2><p>Direct links to paginated, offline-verifiable display shards.</p></div></div>\n\
<div class=\"table-scroll\"><table>\n<thead><tr><th>Facet</th><th>Pages</th><th>Visible</th><th>Total</th><th>Offline Search</th></tr></thead>\n<tbody>\n{facet_cards}</tbody>\n</table></div>\n\
{nx_sections}",
        brand.display_name(),
        brand.hub_url(),
        brand.display_name(),
        crate::ui::ICON_ARROW_RIGHT,
        brand.website_url(),
        brand.display_name(),
        brand.app_url(),
        brand.display_name(),
    );
    let title = format!("{} Marketplace", brand.display_name());
    let desc = format!(
        "Zero-JS static signed catalog discovery for {} (Root v{root_version}, Snapshot v{snapshot_version}, CRL epoch {revocation_epoch}).",
        brand.display_name()
    );
    crate::ui::render_foundry_page(&crate::ui::FoundryPage {
        brand,
        mode,
        title: &title,
        description: &desc,
        canonical: &canonical,
        css_href: &css_href,
        body_html: &body,
        pill_label: "Market · 0 B JS",
        pill_ok: true,
    })
}

/// Generates decoupled JSON display shards and `0 B JS` static HTML marketplace pages (`Sharbh`, `Hub`).
pub fn build_marketplace_shards(
    tap_id: &str,
    manifests: &[HubManifest],
    listings: &[CatalogListingMeta],
    revoked_manifest_sha256s: &[String],
    root_version: u64,
    snapshot_version: u64,
    revocation_epoch: u64,
) -> Result<GeneratedMarketplace, HubError> {
    build_marketplace_shards_for_site(
        tap_id,
        manifests,
        listings,
        revoked_manifest_sha256s,
        root_version,
        snapshot_version,
        revocation_epoch,
        HubBrand::Sharbh,
        SiteMode::Hub,
    )
}

/// Generates decoupled JSON display shards and `0 B JS` static HTML marketplace pages for a Trinity brand and layout mode.
#[allow(clippy::too_many_arguments)]
pub fn build_marketplace_shards_for_site(
    tap_id: &str,
    manifests: &[HubManifest],
    listings: &[CatalogListingMeta],
    revoked_manifest_sha256s: &[String],
    root_version: u64,
    snapshot_version: u64,
    revocation_epoch: u64,
    brand: HubBrand,
    mode: SiteMode,
) -> Result<GeneratedMarketplace, HubError> {
    build_marketplace_shards_with_previews(
        tap_id,
        manifests,
        listings,
        revoked_manifest_sha256s,
        root_version,
        snapshot_version,
        revocation_epoch,
        brand,
        mode,
        &BTreeMap::new(),
    )
}

/// Generates display shards, `0 B JS` HTML marketplace pages, and package detail pages with optional verified source previews.
#[allow(clippy::too_many_arguments)]
pub fn build_marketplace_shards_with_previews(
    tap_id: &str,
    manifests: &[HubManifest],
    listings: &[CatalogListingMeta],
    revoked_manifest_sha256s: &[String],
    root_version: u64,
    snapshot_version: u64,
    revocation_epoch: u64,
    brand: HubBrand,
    mode: SiteMode,
    source_previews: &BTreeMap<String, PackageSourcePreview>,
) -> Result<GeneratedMarketplace, HubError> {
    build_marketplace_shards_with_previews_and_fonts(
        tap_id,
        manifests,
        listings,
        revoked_manifest_sha256s,
        root_version,
        snapshot_version,
        revocation_epoch,
        brand,
        mode,
        source_previews,
        "",
    )
}

/// Generates display shards, `0 B JS` HTML marketplace pages, and package detail pages with optional source previews and `@font-face` CSS.
#[allow(clippy::too_many_arguments)]
pub fn build_marketplace_shards_with_previews_and_fonts(
    tap_id: &str,
    manifests: &[HubManifest],
    listings: &[CatalogListingMeta],
    revoked_manifest_sha256s: &[String],
    root_version: u64,
    snapshot_version: u64,
    revocation_epoch: u64,
    brand: HubBrand,
    mode: SiteMode,
    source_previews: &BTreeMap<String, PackageSourcePreview>,
    font_css: &str,
) -> Result<GeneratedMarketplace, HubError> {
    if !is_valid_tap_id(tap_id) {
        return Err(HubError::InvalidMetadata {
            detail: format!("invalid marketplace tap_id '{tap_id}'"),
        });
    }

    let revoked: BTreeSet<&str> = revoked_manifest_sha256s
        .iter()
        .map(String::as_str)
        .collect();
    let mut meta_by_id: BTreeMap<&str, &CatalogListingMeta> = BTreeMap::new();
    for meta in listings {
        if is_unsafe_text(&meta.id) {
            return Err(HubError::InvalidMetadata {
                detail: "listing metadata id is empty or unsafe".to_owned(),
            });
        }
        validate_summary(&meta.summary, &meta.id)?;
        if let Some(facet) = meta.facet.as_deref()
            && !is_valid_facet(facet)
        {
            return Err(HubError::InvalidMetadata {
                detail: format!("invalid facet '{facet}' for listing '{}'", meta.id),
            });
        }
        if meta_by_id.insert(meta.id.as_str(), meta).is_some() {
            return Err(HubError::InvalidMetadata {
                detail: format!("duplicate listing metadata for '{}'", meta.id),
            });
        }
    }

    let mut manifest_ids = BTreeSet::new();
    let mut mirrors_by_id: BTreeMap<&str, Vec<(&str, &str)>> = BTreeMap::new();
    let mut by_facet: BTreeMap<String, Vec<HubDisplayRow>> = BTreeMap::new();

    for manifest in manifests {
        if !manifest_ids.insert(manifest.id.as_str()) {
            return Err(HubError::InvalidMetadata {
                detail: format!("duplicate manifest id '{}'", manifest.id),
            });
        }
        let mirrors: Vec<(&str, &str)> = manifest
            .mirrors
            .iter()
            .filter(|m| is_safe_https_mirror_url(&m.url))
            .map(|m| (m.provider.as_str(), m.url.as_str()))
            .collect();
        mirrors_by_id.insert(manifest.id.as_str(), mirrors);
        let meta = meta_by_id.get(manifest.id.as_str()).copied();
        let is_revoked = revoked.contains(manifest.sha256.as_str());
        let status = if is_revoked {
            HubListingStatus::Tombstone
        } else {
            meta.map(|m| m.status).unwrap_or(HubListingStatus::Active)
        };
        let trust_tier = if is_revoked || status == HubListingStatus::Tombstone {
            HubTrustTier::Blocked
        } else {
            HubTrustTier::SignedManifest
        };
        let summary = meta.map(|m| m.summary.clone()).unwrap_or_default();
        let facet = meta
            .and_then(|m| m.facet.clone())
            .unwrap_or_else(|| manifest.class.as_str().to_owned());
        if !is_valid_facet(&facet) {
            return Err(HubError::InvalidMetadata {
                detail: format!("invalid facet '{facet}' for manifest '{}'", manifest.id),
            });
        }
        let coordinate = format!("{tap_id}/{}@{}", manifest.id, manifest.version);
        by_facet.entry(facet).or_default().push(HubDisplayRow {
            coordinate,
            id: manifest.id.clone(),
            class: manifest.class,
            version: manifest.version.clone(),
            summary,
            license_spdx: manifest.license_spdx.clone(),
            trust_tier,
            status,
            byte_size: manifest.byte_size,
            sha256: manifest.sha256.clone(),
        });
    }

    for meta in listings {
        if manifest_ids.contains(meta.id.as_str()) {
            continue;
        }
        if meta.status != HubListingStatus::Tombstone {
            return Err(HubError::InvalidMetadata {
                detail: format!(
                    "listing '{}' has no manifest; only tombstone takedowns may omit a manifest",
                    meta.id
                ),
            });
        }
        let (Some(class), Some(version), Some(license_spdx), Some(byte_size), Some(sha256)) = (
            meta.class,
            meta.version.as_deref(),
            meta.license_spdx.as_deref(),
            meta.byte_size,
            meta.sha256.as_deref(),
        ) else {
            return Err(HubError::InvalidMetadata {
                detail: format!(
                    "tombstone listing '{}' requires class, version, license_spdx, byte_size, and sha256",
                    meta.id
                ),
            });
        };
        if !is_valid_sha256_lower(sha256) {
            return Err(HubError::InvalidMetadata {
                detail: format!("invalid sha256 for tombstone listing '{}'", meta.id),
            });
        }
        let facet = meta
            .facet
            .clone()
            .unwrap_or_else(|| class.as_str().to_owned());
        let coordinate = format!("{tap_id}/{}@{version}", meta.id);
        by_facet.entry(facet).or_default().push(HubDisplayRow {
            coordinate,
            id: meta.id.clone(),
            class,
            version: version.to_owned(),
            summary: meta.summary.clone(),
            license_spdx: license_spdx.to_owned(),
            trust_tier: HubTrustTier::Blocked,
            status: HubListingStatus::Tombstone,
            byte_size,
            sha256: sha256.to_owned(),
        });
    }

    let mut shards = Vec::new();
    for (facet, mut rows) in by_facet {
        rows.sort_by(|a, b| a.id.cmp(&b.id));
        let total_pages =
            u32::try_from(rows.len().div_ceil(HUB_MAX_DISPLAY_SHARD_ROWS)).map_err(|_| {
                HubError::InvalidMetadata {
                    detail: format!("too many pages for facet '{facet}'"),
                }
            })?;
        for (idx, chunk) in rows.chunks(HUB_MAX_DISPLAY_SHARD_ROWS).enumerate() {
            let page = u32::try_from(idx).map_err(|_| HubError::InvalidMetadata {
                detail: format!("page overflow for facet '{facet}'"),
            })?;
            let shard_id = format!("{facet}-p{page}");
            let shard = HubDisplayShard {
                schema_version: HUB_DISPLAY_SHARD_SCHEMA_VERSION,
                shard_id: shard_id.clone(),
                facet: facet.clone(),
                page,
                total_pages,
                rows: chunk.to_vec(),
            };
            let json_bytes = serde_json::to_vec(&shard).map_err(|e| HubError::InvalidMetadata {
                detail: format!("serialize display shard '{shard_id}': {e}"),
            })?;
            if json_bytes.len() > HUB_MAX_DISPLAY_SHARD_GZIP_BYTES {
                return Err(HubError::InvalidMetadata {
                    detail: format!(
                        "display shard '{shard_id}' JSON {} bytes exceeds {HUB_MAX_DISPLAY_SHARD_GZIP_BYTES}",
                        json_bytes.len()
                    ),
                });
            }
            let html = String::new();
            let digest = HubDisplayShardDigest {
                shard_id,
                facet: facet.clone(),
                page,
                sha256: sha256_hex_lower(&json_bytes),
                gzip_bytes: 0,
                row_count: u16::try_from(chunk.len()).map_err(|_| HubError::InvalidMetadata {
                    detail: "shard row count overflow".to_owned(),
                })?,
            };
            shards.push(GeneratedDisplayShard {
                shard,
                json_bytes,
                html,
                digest,
            });
        }
    }

    let global_slugs = compute_global_package_slugs(&shards);
    for gen_shard in &mut shards {
        let html = render_shard_html(
            &gen_shard.shard,
            tap_id,
            root_version,
            snapshot_version,
            revocation_epoch,
            brand,
            mode,
            &global_slugs,
            font_css,
        );
        if html.len() > HUB_MAX_DISPLAY_SHARD_GZIP_BYTES {
            return Err(HubError::InvalidMetadata {
                detail: format!(
                    "display shard '{}' HTML {} bytes exceeds {HUB_MAX_DISPLAY_SHARD_GZIP_BYTES}",
                    gen_shard.shard.shard_id,
                    html.len()
                ),
            });
        }
        gen_shard.digest.gzip_bytes =
            u32::try_from(html.len()).map_err(|_| HubError::InvalidMetadata {
                detail: "shard html length overflow".to_owned(),
            })?;
        gen_shard.html = html;
        validate_display_shard(
            &gen_shard.shard,
            Some(&gen_shard.digest),
            Some(&gen_shard.json_bytes),
        )?;
    }

    let mut rows_by_facet: BTreeMap<&str, Vec<(&HubDisplayRow, &str)>> = BTreeMap::new();
    for gen_shard in &shards {
        for row in &gen_shard.shard.rows {
            if let Some(slug) = global_slugs.get(&row.id) {
                rows_by_facet
                    .entry(gen_shard.shard.facet.as_str())
                    .or_default()
                    .push((row, slug.as_str()));
            }
        }
    }

    let mut packages = Vec::new();
    for gen_shard in &shards {
        let facet = gen_shard.shard.facet.as_str();
        let siblings = rows_by_facet.get(facet).map(Vec::as_slice).unwrap_or(&[]);
        for row in &gen_shard.shard.rows {
            let Some(slug) = global_slugs.get(&row.id) else {
                continue;
            };
            let related: Vec<(&HubDisplayRow, &str)> = siblings
                .iter()
                .copied()
                .filter(|(r, _)| r.id != row.id)
                .take(4)
                .collect();
            let mirrors = mirrors_by_id
                .get(row.id.as_str())
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let preview = source_previews.get(&row.id);
            let html = render_package_detail_html(
                row,
                slug,
                facet,
                &gen_shard.shard.shard_id,
                mirrors,
                preview,
                &related,
                root_version,
                snapshot_version,
                revocation_epoch,
                brand,
                mode,
                font_css,
            );
            if html.len() > HUB_MAX_DISPLAY_SHARD_GZIP_BYTES {
                return Err(HubError::InvalidMetadata {
                    detail: format!(
                        "package detail page '{}' HTML {} bytes exceeds {HUB_MAX_DISPLAY_SHARD_GZIP_BYTES}",
                        row.id,
                        html.len()
                    ),
                });
            }
            packages.push(GeneratedPackagePage {
                slug: slug.clone(),
                id: row.id.clone(),
                facet: facet.to_owned(),
                shard_id: gen_shard.shard.shard_id.clone(),
                html,
            });
        }
    }

    let index_html = render_marketplace_index_html(
        tap_id,
        &shards,
        &global_slugs,
        root_version,
        snapshot_version,
        revocation_epoch,
        brand,
        mode,
        font_css,
    );
    if index_html.len() > HUB_MAX_DISPLAY_SHARD_GZIP_BYTES {
        return Err(HubError::InvalidMetadata {
            detail: format!(
                "marketplace index HTML {} bytes exceeds {HUB_MAX_DISPLAY_SHARD_GZIP_BYTES}",
                index_html.len()
            ),
        });
    }

    Ok(GeneratedMarketplace {
        tap_id: tap_id.to_owned(),
        shards,
        packages,
        index_html,
    })
}

#[cfg(test)]
mod tests {
    use super::{
        HubBrand, SiteMode, friendly_listing_title, is_safe_https_mirror_url,
        render_package_detail_html,
    };
    use crate::tuf::{HubArtifactClass, HubDisplayRow, HubListingStatus, HubTrustTier};

    #[test]
    fn safe_https_mirror_url_blocks_schemes_credentials_bidi_and_controls() {
        assert!(is_safe_https_mirror_url(
            "https://hub.sharbh.dev/objects/pkg.tar.zst"
        ));
        assert!(is_safe_https_mirror_url(
            "https://mirror.example.com:8443/v1/pkg.wasm"
        ));
        assert!(is_safe_https_mirror_url("https://[::1]:443/objects/a.bin"));
        for bad in [
            "",
            "http://hub.sharbh.dev/objects/a.bin",
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "//evil.example/objects/a.bin",
            "https://",
            "https:///path",
            "https://user:pass@hub.sharbh.dev/a",
            "https://evil.example\\@hub.sharbh.dev/a",
            "https://hub.sharbh.dev/a\u{202E}txt",
            "https://hub.sharbh.dev/a\nb",
            "https://hub.sharbh.dev:0/a",
            "https://hub.sharbh.dev:+443/a",
            "https://-bad.example/a",
            "https://bad..example/a",
        ] {
            assert!(
                !is_safe_https_mirror_url(bad),
                "mirror URL must reject: {bad:?}"
            );
        }
    }

    #[test]
    fn render_package_detail_does_not_link_unsafe_mirror_urls() {
        let row = HubDisplayRow {
            id: "skills/demo".to_owned(),
            class: HubArtifactClass::Skill,
            coordinate: "official/skills/demo@1.0.0".to_owned(),
            version: "1.0.0".to_owned(),
            sha256: "a".repeat(64),
            byte_size: 128,
            license_spdx: "Apache-2.0".to_owned(),
            trust_tier: HubTrustTier::SignedManifest,
            status: HubListingStatus::Active,
            summary: "Demo skill".to_owned(),
        };
        let html = render_package_detail_html(
            &row,
            "skills-demo",
            "skill",
            "skill",
            &[
                ("good", "https://hub.sharbh.dev/objects/demo.tar.zst"),
                ("xss", "javascript:alert(1)"),
                ("cred", "https://user:pass@evil.example/demo.tar.zst"),
            ],
            None,
            &[],
            1,
            1,
            0,
            HubBrand::Sharbh,
            SiteMode::Hub,
            "",
        );
        assert!(html.contains("href=\"https://hub.sharbh.dev/objects/demo.tar.zst\""));
        assert!(!html.contains("href=\"javascript:alert(1)\""));
        assert!(!html.contains("href=\"https://user:pass@evil.example/demo.tar.zst\""));
    }

    #[test]
    fn friendly_listing_title_preserves_canonical_acronyms() {
        assert_eq!(
            friendly_listing_title("policies-cedar/enterprise-mdm"),
            "Enterprise MDM"
        );
        assert_eq!(
            friendly_listing_title("policies-cedar/signed-only-ci"),
            "Signed Only CI"
        );
        assert_eq!(
            friendly_listing_title("policies-cedar/strict-wasm-sandbox"),
            "Strict WASM Sandbox"
        );
        assert_eq!(
            friendly_listing_title("evals-smoke/sharbh-ste100-smoke"),
            "Sharbh STE-100 Smoke"
        );
        assert_eq!(
            friendly_listing_title("skills/ste100-check"),
            "STE-100 Check"
        );
        assert_eq!(
            friendly_listing_title("skills/zero-js-audit"),
            "Zero JS Audit"
        );
        assert_eq!(
            friendly_listing_title("skills/shulni-wasi-sandbox"),
            "Shulni WASI Sandbox"
        );
        assert_eq!(
            friendly_listing_title("skills/prangri-cvd-proof"),
            "Prangri CVD Proof"
        );
        assert_eq!(friendly_listing_title("themes/aranya"), "Aranya");
    }
}
