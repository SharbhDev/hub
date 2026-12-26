//! Decoupled display shard and `0 B JS` `hub.sharbh.dev/marketplace/` HTML generator (`FF-173`).

use crate::dsse::is_unsafe_text;
use crate::tuf::{
    HUB_DISPLAY_SHARD_SCHEMA_VERSION, HUB_MAX_DISPLAY_SHARD_GZIP_BYTES, HUB_MAX_DISPLAY_SHARD_ROWS,
    HubArtifactClass, HubDisplayRow, HubDisplayShard, HubDisplayShardDigest, HubError,
    HubListingStatus, HubManifest, HubTrustTier, is_invisible_format, is_valid_sha256_lower,
    is_valid_tap_id, sha256_hex_lower, validate_display_shard,
};
use crate::ui::escape_html;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const MAX_DISPLAY_SUMMARY_BYTES: usize = 512;
const MAX_PACKAGE_SLUG_BYTES: usize = 128;
const MAX_PREVIEW_REL_PATH_BYTES: usize = 256;
const MAX_THEME_PREVIEW_VARIANTS: usize = 16;
const MAX_CEDAR_PREVIEW_RULES: usize = 64;
const MAX_CEDAR_RULE_LINES: usize = 64;
const MAX_EVAL_PREVIEW_CASES: usize = 64;
const MAX_CHECKLIST_PREVIEW_ITEMS: usize = 64;
const MAX_PREVIEW_CELL_CHARS: usize = 256;
const INDEX_INLINE_FILTER_CAP: usize = 48;
const INDEX_PAGINATED_PREVIEW_CAP: usize = 24;
const MAX_FACET_SLOTS: usize = 16;
const AUTO_OPEN_SHARD_THRESHOLD: usize = 3;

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

pub(crate) fn package_slug(raw: &str) -> String {
    sanitize_slug(raw)
}

fn sanitize_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_PACKAGE_SLUG_BYTES));
    for ch in raw.chars() {
        if out.len() >= MAX_PACKAGE_SLUG_BYTES {
            break;
        }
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

fn is_safe_preview_rel_path(raw: &str) -> bool {
    if raw.is_empty()
        || raw.len() > MAX_PREVIEW_REL_PATH_BYTES
        || is_unsafe_text(raw)
        || raw.starts_with('/')
        || raw.ends_with('/')
        || raw.contains('\\')
        || raw.contains(':')
    {
        return false;
    }
    raw.split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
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
    let joined = raw
        .split(['-', '_'])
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
        .join(" ");
    if joined.is_empty() {
        if raw.is_empty() {
            id.to_owned()
        } else {
            raw.to_owned()
        }
    } else {
        joined
    }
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

fn parse_hex_rgb(raw: &str) -> Option<(u8, u8, u8)> {
    let hex = raw.trim().strip_prefix('#')?;
    if hex.len() != 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
    let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
    let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
    Some((r, g, b))
}

fn srgb_channel_linear(channel: u8) -> f64 {
    let s = f64::from(channel) / 255.0;
    if s <= 0.04045 {
        s / 12.92
    } else {
        ((s + 0.055) / 1.055).powf(2.4)
    }
}

fn relative_luminance((r, g, b): (u8, u8, u8)) -> f64 {
    0.2126 * srgb_channel_linear(r)
        + 0.7152 * srgb_channel_linear(g)
        + 0.0722 * srgb_channel_linear(b)
}

fn wcag_contrast_ratio(fg_hex: &str, bg_hex: &str) -> Option<f64> {
    let l1 = relative_luminance(parse_hex_rgb(fg_hex)?);
    let l2 = relative_luminance(parse_hex_rgb(bg_hex)?);
    let (hi, lo) = if l1 >= l2 { (l1, l2) } else { (l2, l1) };
    Some((hi + 0.05) / (lo + 0.05))
}

fn truncate_preview_text(raw: &str, max_chars: usize) -> String {
    let mut chars = raw.chars();
    let mut out = String::new();
    for _ in 0..max_chars {
        let Some(ch) = chars.next() else {
            return out;
        };
        out.push(ch);
    }
    if chars.next().is_some() {
        out.push_str("...");
    }
    out
}

fn extract_toml_hex_value(raw: &str) -> &str {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('"')
        && let Some((quoted, _)) = rest.split_once('"')
    {
        return quoted.trim();
    }
    if let Some(rest) = trimmed.strip_prefix('\'')
        && let Some((quoted, _)) = rest.split_once('\'')
    {
        return quoted.trim();
    }
    trimmed.trim_matches('"')
}

fn starts_with_cedar_keyword(line: &str, keyword: &str) -> bool {
    line.strip_prefix(keyword).is_some_and(|rest| {
        rest.is_empty() || rest.starts_with('(') || rest.starts_with(char::is_whitespace)
    })
}

fn render_theme_contrast_card(content: &str) -> String {
    let mut chrome_maps: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut active_variant: Option<String> = None;
    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(section) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            active_variant = section
                .strip_prefix("themes.")
                .and_then(|s| s.strip_suffix(".chrome"))
                .map(|variant| {
                    if variant.ends_with("-dark") {
                        "Dark".to_owned()
                    } else if variant.ends_with("-light") {
                        "Light".to_owned()
                    } else {
                        variant.to_owned()
                    }
                });
            continue;
        }
        let Some(ref variant) = active_variant else {
            continue;
        };
        let Some((key, val)) = line.split_once('=') else {
            continue;
        };
        let clean_key = key.trim();
        let clean_val = extract_toml_hex_value(val);
        if parse_hex_rgb(clean_val).is_some() {
            if !chrome_maps.contains_key(variant) && chrome_maps.len() >= MAX_THEME_PREVIEW_VARIANTS
            {
                continue;
            }
            chrome_maps
                .entry(variant.clone())
                .or_default()
                .insert(clean_key.to_owned(), clean_val.to_ascii_uppercase());
        }
    }
    let pairs = [
        ("fg_primary", "bg_canvas", 4.5),
        ("fg_secondary", "bg_canvas", 4.5),
        ("accent_primary", "bg_canvas", 3.0),
        ("focus_ring", "bg_canvas", 3.0),
        ("status_pass", "bg_canvas", 3.0),
        ("status_warn", "bg_canvas", 3.0),
        ("status_fail", "bg_canvas", 3.0),
        ("accent_on_primary", "accent_primary", 4.5),
    ];
    let mut rows_html = String::new();
    for (variant, tokens) in &chrome_maps {
        for (fg_key, bg_key, floor) in pairs {
            let (Some(fg), Some(bg)) = (tokens.get(fg_key), tokens.get(bg_key)) else {
                continue;
            };
            let Some(ratio) = wcag_contrast_ratio(fg, bg) else {
                continue;
            };
            let badge = if ratio >= 7.0 {
                "<span class=\"badge badge-ok\">AAA</span>"
            } else if ratio >= 4.5 {
                "<span class=\"badge badge-ok\">AA</span>"
            } else if ratio >= floor {
                "<span class=\"badge badge-ok\">UI</span>"
            } else {
                "<span class=\"badge badge-warn\">Check</span>"
            };
            rows_html.push_str(&format!(
                "<tr><td>{}</td><td><code>{fg_key}</code> / <code>{bg_key}</code></td><td><code>{}</code> / <code>{}</code></td><td>{ratio:.2}:1</td><td>{badge}</td></tr>\n",
                escape_html(variant),
                escape_html(fg),
                escape_html(bg),
            ));
        }
    }
    if rows_html.is_empty() {
        return String::new();
    }
    format!(
        "<div class=\"section-head\"><div><h2>Palette &amp; WCAG Contrast Matrix</h2><p>Exact WCAG 2.1 luminance ratios computed from verified theme chrome tokens.</p></div></div>\n\
<div class=\"insight-panel\"><div class=\"table-wrap\"><table class=\"data-table\">\
<thead><tr><th>Variant</th><th>Token Pair</th><th>Hex Values</th><th>Contrast</th><th>WCAG</th></tr></thead>\
<tbody>\n{rows_html}</tbody></table></div></div>\n"
    )
}

fn render_cedar_policy_card(content: &str) -> String {
    let mut pending_comment = String::new();
    let mut rules: Vec<(&str, String, String, String)> = Vec::new();
    let mut total_rules = 0usize;
    let mut lines = content.lines().peekable();
    while let Some(raw_line) = lines.next() {
        let trimmed = raw_line.trim();
        if let Some(comment) = trimmed.strip_prefix("//") {
            let text = comment.trim();
            if !text.is_empty() {
                pending_comment = text.to_owned();
            }
            continue;
        }
        let effect = if starts_with_cedar_keyword(trimmed, "forbid") {
            "forbid"
        } else if starts_with_cedar_keyword(trimmed, "permit") {
            "permit"
        } else {
            continue;
        };
        let mut block = String::from(trimmed);
        let mut block_lines = 1usize;
        while !block.contains(';') && block_lines < MAX_CEDAR_RULE_LINES {
            let Some(&next_line) = lines.peek() else {
                break;
            };
            let next_trimmed = next_line.trim();
            if starts_with_cedar_keyword(next_trimmed, "forbid")
                || starts_with_cedar_keyword(next_trimmed, "permit")
            {
                break;
            }
            let _ = lines.next();
            block.push(' ');
            block.push_str(next_trimmed);
            block_lines += 1;
        }
        total_rules += 1;
        let intent = if pending_comment.is_empty() {
            "Signed Cedar rule".to_owned()
        } else {
            std::mem::take(&mut pending_comment)
        };
        if rules.len() >= MAX_CEDAR_PREVIEW_RULES {
            continue;
        }
        let action_summary = block
            .find("action")
            .and_then(|start| {
                let tail = &block[start..];
                let end = tail.find([',', ')']).unwrap_or(tail.len());
                let raw = tail[..end].trim();
                (!raw.is_empty()).then(|| truncate_preview_text(raw, MAX_PREVIEW_CELL_CHARS))
            })
            .unwrap_or_else(|| "all actions".to_owned());
        let condition = block
            .find("when")
            .and_then(|start| {
                let tail = &block[start..];
                let open = tail.find('{')?;
                let close = tail.rfind('}')?;
                let inner = tail.get(open + 1..close)?.trim();
                (!inner.is_empty()).then(|| truncate_preview_text(inner, MAX_PREVIEW_CELL_CHARS))
            })
            .unwrap_or_else(|| "unconditional".to_owned());
        rules.push((
            effect,
            action_summary,
            condition,
            truncate_preview_text(&intent, MAX_PREVIEW_CELL_CHARS),
        ));
    }
    if rules.is_empty() {
        return String::new();
    }
    let mut rows_html = String::new();
    for (effect, actions, condition, intent) in rules {
        let badge = if effect == "forbid" {
            "<span class=\"badge badge-bad\">forbid</span>"
        } else {
            "<span class=\"badge badge-ok\">permit</span>"
        };
        rows_html.push_str(&format!(
            "<tr><td>{badge}</td><td><code>{}</code></td><td><code>{}</code></td><td>{}</td></tr>\n",
            escape_html(&actions),
            escape_html(&condition),
            escape_html(&intent),
        ));
    }
    let summary_note = if total_rules > MAX_CEDAR_PREVIEW_RULES {
        format!(
            "Showing first {MAX_CEDAR_PREVIEW_RULES} of {total_rules} parsed rule declarations from the verified <code>.cedar</code> policy pack."
        )
    } else {
        "Parsed rule declarations from the verified <code>.cedar</code> policy pack.".to_owned()
    };
    format!(
        "<div class=\"section-head\"><div><h2>Cedar Policy Rule Summary</h2><p>{summary_note}</p></div></div>\n\
<div class=\"insight-panel\"><div class=\"table-wrap\"><table class=\"data-table\">\
<thead><tr><th>Effect</th><th>Actions</th><th>Condition</th><th>Intent</th></tr></thead>\
<tbody>\n{rows_html}</tbody></table></div></div>\n"
    )
}

fn render_eval_smoke_card(content: &str) -> String {
    let Ok(val) = serde_json::from_str::<serde_json::Value>(content) else {
        return String::new();
    };
    let Some(cases) = val.get("cases").and_then(serde_json::Value::as_array) else {
        return String::new();
    };
    if cases.is_empty() {
        return String::new();
    }
    let holdout = val
        .get("is_blind_holdout")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let base_note = if holdout {
        "Blind holdout suite."
    } else {
        "Public smoke suite (non-holdout)."
    };
    let suite_note = if cases.len() > MAX_EVAL_PREVIEW_CASES {
        format!(
            "{base_note} Showing first {MAX_EVAL_PREVIEW_CASES} of {} cases.",
            cases.len()
        )
    } else {
        base_note.to_owned()
    };
    let mut rows_html = String::new();
    for case in cases.iter().take(MAX_EVAL_PREVIEW_CASES) {
        let id = truncate_preview_text(
            case.get("id")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("-"),
            MAX_PREVIEW_CELL_CHARS,
        );
        let rule = truncate_preview_text(
            case.get("rule")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("-"),
            MAX_PREVIEW_CELL_CHARS,
        );
        let sample = truncate_preview_text(
            case.get("sample")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("-"),
            MAX_PREVIEW_CELL_CHARS,
        );
        let expected_raw = case
            .get("expected")
            .and_then(serde_json::Value::as_str)
            .unwrap_or("-");
        let expected = truncate_preview_text(expected_raw, MAX_PREVIEW_CELL_CHARS);
        let badge_cls = if expected_raw.contains("deny") || expected_raw.contains("reject") {
            "badge badge-warn"
        } else {
            "badge badge-ok"
        };
        rows_html.push_str(&format!(
            "<tr><td><code>{}</code></td><td><code>{}</code></td><td><code>{}</code></td><td><span class=\"{badge_cls}\">{}</span></td></tr>\n",
            escape_html(&id),
            escape_html(&rule),
            escape_html(&sample),
            escape_html(&expected),
        ));
    }
    format!(
        "<div class=\"section-head\"><div><h2>Smoke Eval Cases</h2><p>{suite_note} Deterministic checks parsed from the signed JSON suite.</p></div></div>\n\
<div class=\"insight-panel\"><div class=\"table-wrap\"><table class=\"data-table\">\
<thead><tr><th>Case ID</th><th>Rule</th><th>Sample</th><th>Expected</th></tr></thead>\
<tbody>\n{rows_html}</tbody></table></div></div>\n"
    )
}

fn render_skill_checklist_card(content: &str) -> String {
    let mut in_checklist = false;
    let mut items = Vec::new();
    for raw_line in content.lines() {
        let trimmed = raw_line.trim();
        if trimmed == "## Checklist" {
            in_checklist = true;
            continue;
        }
        if in_checklist && trimmed.starts_with("## ") {
            break;
        }
        if !in_checklist {
            continue;
        }
        let Some((num, rest)) = trimmed.split_once(". ") else {
            continue;
        };
        if !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()) {
            let step = rest.trim();
            if !step.is_empty() {
                if items.len() >= MAX_CHECKLIST_PREVIEW_ITEMS {
                    break;
                }
                let bounded = truncate_preview_text(step, MAX_PREVIEW_CELL_CHARS);
                items.push(format!("<li>{}</li>", escape_html(&bounded)));
            }
        }
    }
    if items.is_empty() {
        return String::new();
    }
    format!(
        "<div class=\"section-head\"><div><h2>Verification Checklist</h2><p>Structured operator steps extracted from the signed skill bundle.</p></div></div>\n\
<div class=\"insight-panel\"><ol class=\"check-list\">\n{}\n</ol></div>\n",
        items.join("\n")
    )
}

fn render_structured_artifact_card(
    class: HubArtifactClass,
    preview: &PackageSourcePreview,
) -> String {
    match class {
        HubArtifactClass::Theme => render_theme_contrast_card(&preview.content),
        HubArtifactClass::CedarPolicyPack => render_cedar_policy_card(&preview.content),
        HubArtifactClass::EvalSmokeSuite => render_eval_smoke_card(&preview.content),
        HubArtifactClass::Skill => render_skill_checklist_card(&preview.content),
        HubArtifactClass::ModelWeight | HubArtifactClass::WasiPlugin => String::new(),
    }
}

#[allow(clippy::too_many_arguments)]
fn render_package_detail_html(
    row: &HubDisplayRow,
    slug: &str,
    facet: &str,
    shard_id: &str,
    mirrors: &[(&str, &str)],
    source_preview: Option<&PackageSourcePreview>,
    peer_brands: &[HubBrand],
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
                "<ol><li><a href=\"../../../\">{name} Hub</a></li><li><a href=\"{market_rel}\">Marketplace</a></li><li><a href=\"{facet_href}\">{}</a></li><li aria-current=\"page\">{}</li></ol>",
                escape_html(&facet_label),
                escape_html(&pretty_title),
            ),
        ),
        SiteMode::Market | SiteMode::App => (
            format!("{}p/{slug}/", brand.market_url()),
            format!("../../shards/{}.json", escape_html(shard_id)),
            format!(
                "<ol><li><a href=\"{market_rel}\">Marketplace</a></li><li><a href=\"{facet_href}\">{}</a></li><li aria-current=\"page\">{}</li></ol>",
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
                &format!(
                    "$ srx hub search --brand {} --query {short_query}",
                    brand.slug()
                ),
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
    let mut unique_peers: Vec<HubBrand> = Vec::new();
    for &peer in peer_brands {
        if peer != brand && !unique_peers.contains(&peer) {
            unique_peers.push(peer);
        }
    }
    let (peer_hero_html, peer_meta_row) = if unique_peers.is_empty() {
        (String::new(), String::new())
    } else {
        let mut pills = String::new();
        for peer in unique_peers {
            let (peer_href, peer_site_label) = match mode {
                SiteMode::Hub => (format!("{}marketplace/p/{slug}/", peer.hub_url()), "Hub"),
                SiteMode::Market | SiteMode::App => {
                    (format!("{}p/{slug}/", peer.market_url()), "Market")
                }
            };
            pills.push_str(&format!(
                "<a class=\"peer-pill\" href=\"{}\" rel=\"noopener noreferrer\">{} {peer_site_label}</a>",
                escape_html(&peer_href),
                peer.display_name(),
            ));
        }
        (
            format!(
                "<div class=\"peer-taps\" aria-label=\"Also listed on\"><span class=\"badge\">Also Listed On</span>{pills}</div>\n"
            ),
            format!("<dt>Also Listed On</dt><dd><div class=\"peer-taps\">{pills}</div></dd>"),
        )
    };
    let insight_section = source_preview
        .map(|preview| render_structured_artifact_card(row.class, preview))
        .unwrap_or_default();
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
{peer_hero_html}\
<div class=\"btn-row\">\
<a class=\"btn btn-primary\" href=\"{facet_href}\">Back to {}</a>\
<a class=\"btn\" href=\"{market_rel}\">All Marketplace</a>\
<a class=\"btn\" href=\"{}\" rel=\"noopener noreferrer\">{name} Hub</a>\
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
{peer_meta_row}\
{mirrors_row}\
<dt>Shard JSON</dt><dd><a href=\"{shard_json_href}\"><code>shards/{}.json</code></a></dd>\
</dl>\n\
{insight_section}\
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
                "<p>Install command:</p><pre class=\"card-cmd\"><code>{} --egress-tier internet_relay</code></pre>",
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
<summary><strong>{}</strong> {tier_badge} {status_badge} <span class=\"badge\">{}</span></summary>\n\
{summary_html}\
<dl class=\"meta-grid\">\
<dt>Coordinate</dt><dd><code>{}</code></dd>\
<dt>Class</dt><dd>{}</dd>\
<dt>Version</dt><dd>{}</dd>\
<dt>License</dt><dd>{}</dd>\
<dt>Size</dt><dd>{} B</dd>\
<dt>SHA-256</dt><dd><code class=\"sha-cell\" title=\"{}\">{}</code></dd>\
<dt>Offline check</dt><dd>Verify revocation epoch and Ed25519 root offline before install.</dd>\
</dl>\n\
{install_html}\
<p class=\"listing-actions\"><a class=\"btn btn-sm\" href=\"../p/{}/\">Details &rarr;</a><a class=\"btn btn-sm\" href=\"#{slug}\">Permalink</a></p>\n\
</details>\n",
            escape_html(&row.id),
            escape_html(&row.license_spdx),
            escape_html(&row.coordinate),
            escape_html(row.class.as_str()),
            escape_html(&row.version),
            escape_html(&row.license_spdx),
            row.byte_size,
            escape_html(&row.sha256),
            escape_html(&row.sha256),
            escape_html(detail_slug),
        ));
    }

    if visible_count == 0 {
        items.push_str("<p class=\"meta\">No active listings on this page.</p>\n");
    }

    let make_pager = |label: &str| -> String {
        if shard.total_pages <= 1 {
            return String::new();
        }
        let mut p = format!("<nav class=\"pager\" aria-label=\"{label}\">");
        if shard.page > 0 {
            p.push_str(&format!(
                "<a href=\"../{}-p{}/\">Previous</a>",
                escape_html(&shard.facet),
                shard.page - 1
            ));
        }
        p.push_str(&format!(
            "<span>Page {} of {}</span>",
            shard.page + 1,
            shard.total_pages
        ));
        if shard.page + 1 < shard.total_pages {
            p.push_str(&format!(
                "<a href=\"../{}-p{}/\">Next</a>",
                escape_html(&shard.facet),
                shard.page + 1
            ));
        }
        p.push_str("</nav>\n");
        p
    };
    let pager_top = make_pager("Pagination top");
    let pager_bottom = make_pager("Pagination bottom");

    let tomb_chip = if hidden_tombstones > 0 {
        format!("<span class=\"meta-chip\">Hidden tombstones: {hidden_tombstones}</span>")
    } else {
        String::new()
    };

    let css_href = format!(
        "/{}",
        crate::ui::css_asset_filename_with_fonts(brand, font_css)
    );
    let (breadcrumb_html, canonical) = match mode {
        SiteMode::Hub => (
            format!(
                "<ol><li><a href=\"../../\">{} Hub</a></li><li><a href=\"../\">Marketplace</a></li><li aria-current=\"page\">{}</li></ol>",
                brand.display_name(),
                escape_html(&shard.shard_id)
            ),
            format!("{}marketplace/{}/", brand.hub_url(), shard.shard_id),
        ),
        SiteMode::Market | SiteMode::App => (
            format!(
                "<ol><li><a href=\"../\">Marketplace</a></li><li aria-current=\"page\">{}</li></ol>",
                escape_html(&shard.shard_id)
            ),
            format!("{}{}/", brand.market_url(), shard.shard_id),
        ),
    };
    let facet_label = pretty_facet_label(&shard.facet);
    let shard_id_esc = escape_html(&shard.shard_id);
    let facet_esc = escape_html(&shard.facet);
    let meta_html = format!(
        "<span class=\"meta-chip\">{visible_count} active</span>\
<span class=\"meta-chip\">Page {}/{}</span>\
<span class=\"meta-chip\">tap {}</span>\
<a class=\"meta-chip\" href=\"/root.json\">Root v{root_version}</a>\
<a class=\"meta-chip\" href=\"/snapshot.json\">Snap v{snapshot_version}</a>\
<span class=\"meta-chip\">CRL e{revocation_epoch}</span>\
{tomb_chip}",
        shard.page + 1,
        shard.total_pages,
        escape_html(tap_id),
    );
    let tap_switcher = crate::ui::render_trinity_tap_switcher(brand, SiteMode::Market);
    let controls_html = format!(
        "<div class=\"catalog-controls-row\">\n\
<div class=\"catalog-endpoints\">\
<a class=\"endpoint-chip\" href=\"../\">All Marketplace</a>\
<a class=\"endpoint-chip\" href=\"/shards/{shard_id_esc}.json\">shards/{shard_id_esc}.json</a>\
<a class=\"endpoint-chip\" href=\"{}\" rel=\"noopener noreferrer\">{} Hub</a>\
</div>\n\
{tap_switcher}\n\
</div>",
        brand.hub_url(),
        brand.display_name(),
    );
    let catalog_bar = crate::ui::render_catalog_bar(
        &facet_label,
        "Signed display shard verified offline against the pinned Ed25519 root.",
        &meta_html,
        &controls_html,
    );
    let brand_slug = brand.slug();
    let body = format!(
        "<nav class=\"breadcrumb\" aria-label=\"Breadcrumb\">{breadcrumb_html}</nav>\n\
{catalog_bar}\
{pager_top}{items}{pager_bottom}\
<section class=\"ops-section\" id=\"verify\">\
<div class=\"ops-inline\">\
<pre class=\"card-cmd\"><code>srx hub search --brand {brand_slug} --class {facet_esc} --query term</code></pre>\
<a class=\"endpoint-chip\" href=\"../#faq\">Verification FAQ</a>\
</div>\
</section>",
    );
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
    let mut total_visible_listings = 0usize;
    let mut by_facet: BTreeMap<&str, (usize, usize, usize, Option<&str>)> = BTreeMap::new();
    let mut rows_by_facet: BTreeMap<&str, Vec<(&HubDisplayRow, String)>> = BTreeMap::new();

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
        let bucket = rows_by_facet.entry(s.shard.facet.as_str()).or_default();
        for (row, slug_opt) in s.shard.rows.iter().zip(slugs.iter()) {
            let Some(slug) = slug_opt else {
                continue;
            };
            let detail_slug = global_slugs
                .get(&row.id)
                .cloned()
                .unwrap_or_else(|| slug.clone());
            bucket.push((row, detail_slug));
        }
    }

    let flagship_theme_id = format!("themes/{}", brand.slug());
    if let Some(theme_rows) = rows_by_facet.get_mut("theme") {
        theme_rows.sort_by(|(a, _), (b, _)| {
            let ka = u8::from(a.id != flagship_theme_id);
            let kb = u8::from(b.id != flagship_theme_id);
            ka.cmp(&kb).then_with(|| a.id.cmp(&b.id))
        });
    }

    fn facet_sort_key(facet: &str) -> (u8, &str) {
        let rank = match facet {
            "theme" => 0,
            "skill" => 1,
            "cedar_policy_pack" => 2,
            "eval_smoke_suite" => 3,
            "wasi_plugin" => 4,
            "model_weight" => 5,
            _ => 6,
        };
        (rank, facet)
    }
    let mut ordered_facets: Vec<&str> = by_facet.keys().copied().collect();
    ordered_facets.sort_by_key(|f| facet_sort_key(f));

    let facet_count = ordered_facets.len();
    let inline_filter =
        total_visible_listings <= INDEX_INLINE_FILTER_CAP && facet_count <= MAX_FACET_SLOTS;
    let slot_by_facet: BTreeMap<&str, usize> = ordered_facets
        .iter()
        .enumerate()
        .map(|(i, facet)| (*facet, i))
        .collect();

    let mut selected_cards: Vec<(&str, &HubDisplayRow, String)> = Vec::new();
    if inline_filter {
        for facet in &ordered_facets {
            if let Some(items) = rows_by_facet.get(facet) {
                for (row, detail_slug) in items {
                    selected_cards.push((*facet, *row, detail_slug.clone()));
                }
            }
        }
    } else {
        let mut cursor = 0usize;
        while selected_cards.len() < INDEX_PAGINATED_PREVIEW_CAP {
            let mut added = false;
            for facet in &ordered_facets {
                if let Some(items) = rows_by_facet.get(facet)
                    && let Some((row, detail_slug)) = items.get(cursor)
                {
                    selected_cards.push((*facet, *row, detail_slug.clone()));
                    added = true;
                    if selected_cards.len() >= INDEX_PAGINATED_PREVIEW_CAP {
                        break;
                    }
                }
            }
            if !added {
                break;
            }
            cursor += 1;
        }
    }

    let mut featured_cards = String::new();
    for (facet, row, detail_slug) in &selected_cards {
        let href = format!("p/{}/", escape_html(detail_slug));
        let tier_badge = match row.trust_tier {
            HubTrustTier::SignedManifest => "<span class=\"badge badge-ok\">SignedManifest</span>",
            HubTrustTier::UserPinned => "<span class=\"badge badge-warn\">UserPinned</span>",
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
                "<pre class=\"card-cmd\"><code>{} --egress-tier internet_relay</code></pre>",
                escape_html(&cmd)
            ),
            None => String::new(),
        };
        let slot_attr = slot_by_facet
            .get(facet)
            .filter(|_| inline_filter)
            .map(|slot| format!(" data-fslot=\"{slot}\""))
            .unwrap_or_default();
        featured_cards.push_str(&format!(
            "<article class=\"pkg-card\" data-facet=\"{}\"{slot_attr}>\n\
<div class=\"card-visual\">{visual_html}</div>\n\
<div class=\"card-top\"><span class=\"badge\">{}</span> {tier_badge}{status_badge}</div>\n\
<div class=\"card-head\"><div class=\"card-title-row\"><h3 class=\"card-title\"><a href=\"{href}\">{}</a></h3><span class=\"card-ver\">v{}</span></div><span class=\"card-id\">{}</span></div>\n\
<p class=\"card-desc\">{}</p>\n\
{cmd_html}\n\
<div class=\"card-foot\"><span>{} &middot; {} B</span><a href=\"{href}\">Inspect {}</a></div>\n\
</article>\n",
            escape_html(facet),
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

    let mut filter_inputs = String::new();
    let mut filter_pills = String::new();
    if inline_filter {
        filter_inputs.push_str(
            "<input class=\"filter-input\" type=\"radio\" name=\"cat-filter\" id=\"flt-all\" checked>\n",
        );
        filter_pills.push_str(&format!(
            "<label class=\"filter-pill\" for=\"flt-all\"><span>All</span><span class=\"facet-count\">{total_visible_listings}</span></label>\n"
        ));
    } else {
        filter_pills.push_str(&format!(
            "<a class=\"filter-pill\" href=\"#shards\"><span>All</span><span class=\"facet-count\">{total_visible_listings}</span></a>\n"
        ));
    }
    for facet in &ordered_facets {
        let Some((pages, visible, total, first_id)) = by_facet.get(facet) else {
            continue;
        };
        let target = first_id.unwrap_or(*facet);
        let target_esc = escape_html(target);
        let facet_esc = escape_html(facet);
        let label_esc = escape_html(&pretty_facet_label(facet));
        if inline_filter && let Some(slot) = slot_by_facet.get(facet) {
            filter_inputs.push_str(&format!(
                "<input class=\"filter-input\" type=\"radio\" name=\"cat-filter\" id=\"flt-s{slot}\">\n"
            ));
            filter_pills.push_str(&format!(
                "<label class=\"filter-pill\" for=\"flt-s{slot}\"><span>{label_esc}</span><span class=\"facet-count\">{visible}</span></label>\n"
            ));
        } else {
            filter_pills.push_str(&format!(
                "<a class=\"filter-pill\" href=\"{target_esc}/\"><span>{label_esc}</span><span class=\"facet-count\">{visible}</span></a>\n"
            ));
        }
        facet_cards.push_str(&format!(
            "<tr><td><a href=\"{target_esc}/\"><strong>{label_esc}</strong></a></td><td>{pages}</td><td>{visible}</td><td>{total}</td><td><code>srx hub search --brand {} --class {facet_esc} --query term</code></td></tr>\n",
            brand.slug()
        ));
    }

    if facet_cards.is_empty() {
        facet_cards.push_str(
            "<tr><td colspan=\"5\" class=\"meta\">No marketplace display shards published yet.</td></tr>\n",
        );
    }

    let css_href = format!(
        "/{}",
        crate::ui::css_asset_filename_with_fonts(brand, font_css)
    );
    let brand_slug = brand.slug();
    let name = brand.display_name();
    let canonical = match mode {
        SiteMode::Hub => format!("{}marketplace/", brand.hub_url()),
        SiteMode::Market | SiteMode::App => brand.market_url().to_owned(),
    };

    let meta_html = format!(
        "<span class=\"meta-chip\">{total_visible_listings} packages</span>\
<a class=\"meta-chip\" href=\"/root.json\">Root v{root_version}</a>\
<a class=\"meta-chip\" href=\"/snapshot.json\">Snap v{snapshot_version}</a>\
<a class=\"meta-chip\" href=\"#verify\">CRL e{revocation_epoch}</a>"
    );
    let tap_switcher = crate::ui::render_trinity_tap_switcher(brand, SiteMode::Market);
    let controls_html = if facet_count > 0 {
        format!(
            "<div class=\"catalog-controls-row\">\n\
<div class=\"filter-bar\" role=\"group\" aria-label=\"Filter catalog by facet\">\n{filter_pills}</div>\n\
{tap_switcher}\n\
</div>"
        )
    } else {
        format!("<div class=\"catalog-controls-row\">\n{tap_switcher}\n</div>")
    };
    let catalog_bar = crate::ui::render_catalog_bar(
        &format!("{name} Marketplace"),
        "Signed packages verified offline against pinned Ed25519 keys.",
        &meta_html,
        &controls_html,
    );

    let preview_note = if !inline_filter && total_visible_listings > selected_cards.len() {
        format!(
            "<p class=\"meta\">Preview shows {} of {total_visible_listings} packages across {facet_count} facets. Select a facet pill above or open a shard below for full pages.</p>\n",
            selected_cards.len(),
        )
    } else {
        String::new()
    };

    let cards_block = if featured_cards.is_empty() {
        "<p class=\"meta\">No signed packages published yet.</p>\n".to_owned()
    } else {
        format!(
            "<h2 class=\"sr-only\">Signed Catalog</h2>\n{preview_note}<div class=\"card-grid spotlight-grid\">\n{featured_cards}</div>\n"
        )
    };

    let faq = {
        use crate::nx::{NxAccordionItem, render_accordion};
        render_accordion(
            "mkt-faq",
            &[
                NxAccordionItem {
                    question: "How does AirgapLocal verification work offline?",
                    answer: "Every snapshot and manifest checks against the compiled-in Trinity Ed25519 root-1 before any file enters the local 0400 CAS.",
                    open: false,
                },
                NxAccordionItem {
                    question: "Can I pin a custom private TUF root?",
                    answer: "Yes. Pass --root root.json on srx hub verify, srx hub sync, srx hub search, or srx plugin add to bind a private tap.",
                    open: false,
                },
                NxAccordionItem {
                    question: "How do I sync all three Trinity catalogs at once?",
                    answer: "Run srx hub sync --brand all --egress-tier internet_relay to verify and cache Sharbh, Shulni, and Prangri snapshots under one state directory.",
                    open: false,
                },
                NxAccordionItem {
                    question: "Which SPDX licenses pass catalog checks?",
                    answer: "Only permissive licenses pass srx-hub catalog-check (MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, ISC, Unlicense, CC0-1.0, and LLVM exception).",
                    open: false,
                },
            ],
        )
    };

    let sync_cmd = format!("srx hub sync --brand {brand_slug} --egress-tier internet_relay");
    let search_cmd = format!("srx hub search --brand {brand_slug} --query {brand_slug}");
    let body = format!(
        "<div class=\"catalog-scope\">\n\
{filter_inputs}\
{catalog_bar}\
{cards_block}\
</div>\n\
<section class=\"ops-section\" id=\"shards\">\n\
<h2>Catalog Shards</h2>\n\
<p>Paginated display shards for offline search and tap {tap_id_esc}.</p>\n\
<div class=\"table-scroll\"><table>\n<thead><tr><th>Facet</th><th>Pages</th><th>Visible</th><th>Total</th><th>Offline Search</th></tr></thead>\n<tbody>\n{facet_cards}</tbody>\n</table></div>\n\
</section>\n\
<section class=\"ops-section\" id=\"verify\">\n\
<h2>CLI Quickstart &amp; Offline Verification</h2>\n\
<p>Use the compiled-in Trinity Ed25519 root or pass <code>--root root.json</code> for private taps. Add <code>--allow-wasi-plugins</code> when you verify WASI entries.</p>\n\
<div class=\"ops-grid\">\n\
<div class=\"ops-card\"><h3>1. Sync Snapshot</h3><pre class=\"card-cmd\"><code>{}</code></pre></div>\n\
<div class=\"ops-card\"><h3>2. Search Offline</h3><pre class=\"card-cmd\"><code>{}</code></pre></div>\n\
<div class=\"ops-card\"><h3>3. Verify Bundle</h3><pre class=\"card-cmd\"><code>srx hub verify --snapshot snapshot.json --root root.json</code></pre></div>\n\
</div>\n\
</section>\n\
<section class=\"ops-section\" id=\"faq\">\n\
<h2>Verification FAQ</h2>\n\
{faq}\n\
</section>",
        escape_html(&sync_cmd),
        escape_html(&search_cmd),
        tap_id_esc = escape_html(tap_id),
    );
    let title = format!("{name} Marketplace");
    let desc = format!(
        "Zero-JS static signed catalog discovery for {name} (Root v{root_version}, Snapshot v{snapshot_version}, CRL epoch {revocation_epoch})."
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
    build_marketplace_shards_with_context(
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
        &BTreeMap::new(),
        font_css,
    )
}

/// Generates display shards, `0 B JS` HTML marketplace pages, and package detail pages with source previews, peer tap links, and `@font-face` CSS.
#[allow(clippy::too_many_arguments)]
pub fn build_marketplace_shards_with_context(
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
    peer_taps: &BTreeMap<String, Vec<HubBrand>>,
    font_css: &str,
) -> Result<GeneratedMarketplace, HubError> {
    if !is_valid_tap_id(tap_id) {
        return Err(HubError::InvalidMetadata {
            detail: format!("invalid marketplace tap_id '{tap_id}'"),
        });
    }

    let mut revoked: BTreeSet<&str> = BTreeSet::new();
    for digest in revoked_manifest_sha256s {
        if !is_valid_sha256_lower(digest) {
            return Err(HubError::InvalidMetadata {
                detail: format!("invalid revoked manifest sha256 '{digest}'"),
            });
        }
        revoked.insert(digest.as_str());
    }
    for (id, preview) in source_previews {
        if !is_safe_preview_rel_path(&preview.rel_path) {
            return Err(HubError::InvalidMetadata {
                detail: format!("unsafe source preview path for '{id}'"),
            });
        }
        if preview.content.contains('\0') {
            return Err(HubError::InvalidMetadata {
                detail: format!("source preview content contains NUL byte for '{id}'"),
            });
        }
    }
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
        if is_unsafe_text(&manifest.id)
            || is_unsafe_text(&manifest.version)
            || is_unsafe_text(&manifest.license_spdx)
        {
            return Err(HubError::InvalidMetadata {
                detail: format!(
                    "manifest '{}' contains empty or unsafe id, version, or license_spdx",
                    manifest.id
                ),
            });
        }
        if !is_valid_sha256_lower(&manifest.sha256) {
            return Err(HubError::InvalidMetadata {
                detail: format!("invalid sha256 for manifest '{}'", manifest.id),
            });
        }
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
        if is_unsafe_text(version) || is_unsafe_text(license_spdx) {
            return Err(HubError::InvalidMetadata {
                detail: format!(
                    "tombstone listing '{}' has empty or unsafe version or license_spdx",
                    meta.id
                ),
            });
        }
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
            let peers = peer_taps.get(&row.id).map(Vec::as_slice).unwrap_or(&[]);
            let html = render_package_detail_html(
                row,
                slug,
                facet,
                &gen_shard.shard.shard_id,
                mirrors,
                preview,
                peers,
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
        HubBrand, PackageSourcePreview, SiteMode, friendly_listing_title, is_safe_https_mirror_url,
        render_package_detail_html, render_structured_artifact_card, wcag_contrast_ratio,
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
    fn structured_artifact_cards_and_peer_taps_render_without_inline_styles() {
        let ratio = wcag_contrast_ratio("#FFFFFF", "#000000")
            .unwrap_or_else(|| panic!("expected contrast ratio"));
        assert!(ratio >= 20.9, "unexpected white/black ratio: {ratio}");

        let theme_toml = "\
[themes.demo-dark.chrome]
bg_canvas = \"#0D1117\"
fg_primary = \"#F0F6FC\"
fg_secondary = \"#C9D1D9\"
accent_primary = \"#EA580C\"
accent_on_primary = \"#FFFFFF\"
focus_ring = \"#38BDF8\"
status_pass = \"#4ADE80\"
status_warn = \"#FDE68A\"
status_fail = \"#F87171\"
";
        let theme_preview = PackageSourcePreview {
            rel_path: "themes/demo.toml".to_owned(),
            content: theme_toml.to_owned(),
            truncated: false,
        };
        let theme_card = render_structured_artifact_card(HubArtifactClass::Theme, &theme_preview);
        assert!(theme_card.contains("Palette &amp; WCAG Contrast Matrix"));
        assert!(theme_card.contains("fg_primary"));
        assert!(!theme_card.contains("style="));

        let cedar = "\
// Block unsafe actions from repo configs.
forbid (
    principal,
    action == Action::\"hub_sync\",
    resource
)
when {
    context.config_layer == \"repo\"
};
";
        let cedar_preview = PackageSourcePreview {
            rel_path: "policies-cedar/demo.cedar".to_owned(),
            content: cedar.to_owned(),
            truncated: false,
        };
        let cedar_card =
            render_structured_artifact_card(HubArtifactClass::CedarPolicyPack, &cedar_preview);
        assert!(cedar_card.contains("Cedar Policy Rule Summary"));
        assert!(cedar_card.contains("badge-bad\">forbid</span>"));
        assert!(cedar_card.contains("Block unsafe actions from repo configs."));
        assert!(!cedar_card.contains("style="));

        let eval_json = r#"{"schema_version":1,"is_blind_holdout":false,"cases":[{"id":"c1","rule":"a == b","sample":"demo","expected":"deny_test"}]}"#;
        let eval_preview = PackageSourcePreview {
            rel_path: "evals-smoke/demo.json".to_owned(),
            content: eval_json.to_owned(),
            truncated: false,
        };
        let eval_card =
            render_structured_artifact_card(HubArtifactClass::EvalSmokeSuite, &eval_preview);
        assert!(eval_card.contains("Smoke Eval Cases"));
        assert!(eval_card.contains("deny_test"));
        assert!(!eval_card.contains("style="));

        let skill_md = "# Demo\n\n## Checklist\n\n1. Verify signed root.\n2. Run offline check.\n";
        let skill_preview = PackageSourcePreview {
            rel_path: "skills/demo.md".to_owned(),
            content: skill_md.to_owned(),
            truncated: false,
        };
        let skill_card = render_structured_artifact_card(HubArtifactClass::Skill, &skill_preview);
        assert!(skill_card.contains("Verification Checklist"));
        assert!(skill_card.contains("<ol class=\"check-list\">"));
        assert!(!skill_card.contains("style="));

        let row = HubDisplayRow {
            id: "skills/demo".to_owned(),
            class: HubArtifactClass::Skill,
            coordinate: "hub/skills/demo@0.0.1".to_owned(),
            version: "0.0.1".to_owned(),
            sha256: "b".repeat(64),
            byte_size: skill_md.len() as u64,
            license_spdx: "Apache-2.0".to_owned(),
            trust_tier: HubTrustTier::SignedManifest,
            status: HubListingStatus::Active,
            summary: "Demo".to_owned(),
        };
        let html = render_package_detail_html(
            &row,
            "skills-demo",
            "skill",
            "skill",
            &[],
            Some(&skill_preview),
            &[HubBrand::Shulni, HubBrand::Prangri],
            &[],
            1,
            5,
            1,
            HubBrand::Sharbh,
            SiteMode::Market,
            "",
        );
        assert!(html.contains("Also Listed On"));
        assert!(html.contains("https://market.shulni.dev/p/skills-demo/"));
        assert!(html.contains("https://market.prangri.dev/p/skills-demo/"));
        assert!(html.contains("Verification Checklist"));
        assert!(!html.to_ascii_lowercase().contains("style="));
        assert!(!html.to_ascii_lowercase().contains("<script"));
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
        assert_eq!(friendly_listing_title("themes/---"), "---");
    }

    #[test]
    fn preview_cards_enforce_bounds_word_boundaries_and_toml_comments() {
        let theme_toml = "\
[themes.demo-dark.chrome]
bg_canvas = \"#0D1117\" # dark canvas
fg_primary = \"#F0F6FC\" # primary ink
";
        let theme_preview = PackageSourcePreview {
            rel_path: "themes/demo.toml".to_owned(),
            content: theme_toml.to_owned(),
            truncated: false,
        };
        let theme_card = render_structured_artifact_card(HubArtifactClass::Theme, &theme_preview);
        assert!(theme_card.contains("#0D1117"));
        assert!(theme_card.contains("#F0F6FC"));

        let cedar = "\
// Not a real rule keyword.
forbid_override = true;
permitted_mode = \"strict\";
// Unterminated rule should not swallow next rule.
forbid (principal, action == Action::\"first\", resource)
// Valid rule follows.
permit (principal, action == Action::\"second\", resource);
";
        let cedar_preview = PackageSourcePreview {
            rel_path: "policies-cedar/edge.cedar".to_owned(),
            content: cedar.to_owned(),
            truncated: false,
        };
        let cedar_card =
            render_structured_artifact_card(HubArtifactClass::CedarPolicyPack, &cedar_preview);
        assert_eq!(cedar_card.matches("<tr><td><span class=\"badge").count(), 2);
        assert!(cedar_card.contains("first"));
        assert!(cedar_card.contains("second"));
        assert!(!cedar_card.contains("forbid_override"));

        let mut many_cases = Vec::new();
        for idx in 0..80 {
            many_cases.push(format!(
                r#"{{"id":"c{idx}","rule":"r","sample":"s","expected":"allow"}}"#
            ));
        }
        let eval_preview = PackageSourcePreview {
            rel_path: "evals-smoke/many.json".to_owned(),
            content: format!(r#"{{"cases":[{}]}}"#, many_cases.join(",")),
            truncated: false,
        };
        let eval_card =
            render_structured_artifact_card(HubArtifactClass::EvalSmokeSuite, &eval_preview);
        assert!(eval_card.contains("Showing first 64 of 80 cases."));
        assert_eq!(eval_card.matches("<tr><td><code>c").count(), 64);
    }

    #[test]
    fn peer_taps_deduplicate_exclude_self_and_slugs_are_bounded() {
        let long_slug = super::sanitize_slug(&"a".repeat(256));
        assert_eq!(long_slug.len(), super::MAX_PACKAGE_SLUG_BYTES);

        let row = HubDisplayRow {
            id: "skills/demo".to_owned(),
            class: HubArtifactClass::Skill,
            coordinate: "hub/skills/demo@0.0.1".to_owned(),
            version: "0.0.1".to_owned(),
            sha256: "b".repeat(64),
            byte_size: 16,
            license_spdx: "Apache-2.0".to_owned(),
            trust_tier: HubTrustTier::SignedManifest,
            status: HubListingStatus::Active,
            summary: "Demo".to_owned(),
        };
        let html = render_package_detail_html(
            &row,
            "skills-demo",
            "skill",
            "skill",
            &[],
            None,
            &[HubBrand::Sharbh, HubBrand::Shulni, HubBrand::Shulni],
            &[],
            1,
            5,
            1,
            HubBrand::Sharbh,
            SiteMode::Market,
            "",
        );
        assert!(html.contains("rel=\"noopener noreferrer\">Shulni Market</a>"));
        assert!(!html.contains("Sharbh Market</a>"));
        assert_eq!(
            html.matches("https://market.shulni.dev/p/skills-demo/")
                .count(),
            2
        );
    }

    #[test]
    fn build_marketplace_shards_rejects_unsafe_manifest_tombstone_revocation_and_preview() {
        use super::{CatalogListingMeta, build_marketplace_shards_with_context};
        use crate::tuf::HubManifest;
        use std::collections::BTreeMap;

        let valid_sha = "a".repeat(64);
        let base_manifest = HubManifest {
            schema_version: 1,
            id: "skills/demo".to_owned(),
            class: HubArtifactClass::Skill,
            version: "1.0.0".to_owned(),
            license_spdx: "Apache-2.0".to_owned(),
            sha256: valid_sha.clone(),
            byte_size: 16,
            chunk_size: 16,
            chunk_sha256s: vec![valid_sha.clone()],
            mirrors: Vec::new(),
            canonical_chat_template: None,
            is_blind_holdout: false,
            wasi_capability_proof: None,
        };

        let mut bad_manifest = base_manifest.clone();
        bad_manifest.version = "1.0.0\u{202E}".to_owned();
        assert!(
            build_marketplace_shards_with_context(
                "hub",
                &[bad_manifest],
                &[],
                &[],
                1,
                1,
                0,
                HubBrand::Sharbh,
                SiteMode::Hub,
                &BTreeMap::new(),
                &BTreeMap::new(),
                "",
            )
            .is_err()
        );

        let mut bad_sha_manifest = base_manifest.clone();
        bad_sha_manifest.sha256 = "not-a-sha256".to_owned();
        assert!(
            build_marketplace_shards_with_context(
                "hub",
                &[bad_sha_manifest],
                &[],
                &[],
                1,
                1,
                0,
                HubBrand::Sharbh,
                SiteMode::Hub,
                &BTreeMap::new(),
                &BTreeMap::new(),
                "",
            )
            .is_err()
        );

        let bad_tombstone = CatalogListingMeta {
            id: "skills/removed".to_owned(),
            facet: None,
            summary: "Removed".to_owned(),
            status: HubListingStatus::Tombstone,
            class: Some(HubArtifactClass::Skill),
            version: Some("1.0.0\n".to_owned()),
            license_spdx: Some("MIT".to_owned()),
            byte_size: Some(16),
            sha256: Some(valid_sha.clone()),
        };
        assert!(
            build_marketplace_shards_with_context(
                "hub",
                std::slice::from_ref(&base_manifest),
                &[bad_tombstone],
                &[],
                1,
                1,
                0,
                HubBrand::Sharbh,
                SiteMode::Hub,
                &BTreeMap::new(),
                &BTreeMap::new(),
                "",
            )
            .is_err()
        );

        assert!(
            build_marketplace_shards_with_context(
                "hub",
                std::slice::from_ref(&base_manifest),
                &[],
                &["UPPERCASE".to_owned()],
                1,
                1,
                0,
                HubBrand::Sharbh,
                SiteMode::Hub,
                &BTreeMap::new(),
                &BTreeMap::new(),
                "",
            )
            .is_err()
        );

        let mut bad_previews = BTreeMap::new();
        bad_previews.insert(
            "skills/demo".to_owned(),
            PackageSourcePreview {
                rel_path: "../etc/passwd".to_owned(),
                content: "ok".to_owned(),
                truncated: false,
            },
        );
        assert!(
            build_marketplace_shards_with_context(
                "hub",
                std::slice::from_ref(&base_manifest),
                &[],
                &[],
                1,
                1,
                0,
                HubBrand::Sharbh,
                SiteMode::Hub,
                &bad_previews,
                &BTreeMap::new(),
                "",
            )
            .is_err()
        );

        let mut nul_previews = BTreeMap::new();
        nul_previews.insert(
            "skills/demo".to_owned(),
            PackageSourcePreview {
                rel_path: "skills/demo.md".to_owned(),
                content: "hello\0world".to_owned(),
                truncated: false,
            },
        );
        assert!(
            build_marketplace_shards_with_context(
                "hub",
                &[base_manifest],
                &[],
                &[],
                1,
                1,
                0,
                HubBrand::Sharbh,
                SiteMode::Hub,
                &nul_previews,
                &BTreeMap::new(),
                "",
            )
            .is_err()
        );
    }
}
