//! Shared Trinity Foundry design system (`0 B JS`, `0 B WASM`, zero external assets) for
//! `hub.*`, `market.*`, and `app.*` static origins (`ADR-0014`, `FF-173`).

use crate::marketplace::{HubBrand, SiteMode};
use crate::tuf::{is_invisible_format, sha256_hex_lower};

const NX_CSS: &str = include_str!("../assets/nx.css");

const fn brand_showcase_url(brand: HubBrand) -> &'static str {
    match brand {
        HubBrand::Sharbh => "https://sharbh.dev/showcase/",
        HubBrand::Shulni => "https://shulni.dev/brand/",
        HubBrand::Prangri => "https://prangri.dev/brand/",
    }
}

fn sanitize_svg_id_prefix(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .collect();
    if cleaned.is_empty() {
        "mark".to_owned()
    } else {
        cleaned
    }
}

fn sanitize_css_class_list(raw: &str) -> String {
    let mut out = String::new();
    for token in raw.split_ascii_whitespace() {
        let cleaned: String = token
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
            .collect();
        if !cleaned.is_empty() {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(&cleaned);
        }
    }
    out
}

fn has_safe_http_authority(rest: &str) -> bool {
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

fn sanitize_link_href(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\\')
        || trimmed
            .chars()
            .any(|c| c == '\0' || c.is_control() || c.is_whitespace() || is_invisible_format(c))
    {
        return String::new();
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower
        .strip_prefix("https://")
        .or_else(|| lower.strip_prefix("http://"))
    {
        if has_safe_http_authority(rest) {
            return escape_html(trimmed);
        }
        return String::new();
    }
    if trimmed.starts_with("//") || trimmed.contains(':') {
        return String::new();
    }
    escape_html(trimmed)
}

/// Renders an inline `<img>` referencing `/mark.svg` matching the three parent sites.
pub fn brand_mark_img(class_name: &str, size: u32) -> String {
    let safe_class = sanitize_css_class_list(class_name);
    format!(
        "<img class=\"{safe_class}\" src=\"/mark.svg\" alt=\"\" width=\"{size}\" height=\"{size}\">"
    )
}

/// Escapes untrusted text for safe inclusion in HTML elements and attributes.
pub fn escape_html(input: &str) -> String {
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

struct Palette {
    d_canvas: &'static str,
    d_band: &'static str,
    d_panel: &'static str,
    d_elev: &'static str,
    d_overlay: &'static str,
    d_ink: &'static str,
    d_prose: &'static str,
    d_muted: &'static str,
    d_border: &'static str,
    d_border_strong: &'static str,
    d_specular: &'static str,
    d_grid: &'static str,
    d_accent: &'static str,
    d_accent_hi: &'static str,
    d_accent_deep: &'static str,
    d_accent_ink: &'static str,
    d_accent_soft: &'static str,
    d_accent_glow: &'static str,
    d_cta_bg: &'static str,
    d_cta_ink: &'static str,
    d_cta_hover: &'static str,
    d_grad_mid: &'static str,
    d_focus: &'static str,
    d_pass: &'static str,
    d_warn: &'static str,
    d_fail: &'static str,
    d_info: &'static str,
    d_aura_1: &'static str,
    d_aura_2: &'static str,
    l_canvas: &'static str,
    l_band: &'static str,
    l_panel: &'static str,
    l_elev: &'static str,
    l_overlay: &'static str,
    l_ink: &'static str,
    l_prose: &'static str,
    l_muted: &'static str,
    l_border: &'static str,
    l_border_strong: &'static str,
    l_specular: &'static str,
    l_grid: &'static str,
    l_accent: &'static str,
    l_accent_hi: &'static str,
    l_accent_deep: &'static str,
    l_accent_ink: &'static str,
    l_accent_soft: &'static str,
    l_accent_glow: &'static str,
    l_cta_bg: &'static str,
    l_cta_ink: &'static str,
    l_cta_hover: &'static str,
    l_grad_mid: &'static str,
    l_focus: &'static str,
    l_pass: &'static str,
    l_warn: &'static str,
    l_fail: &'static str,
    l_info: &'static str,
}

const fn palette(brand: HubBrand) -> Palette {
    match brand {
        HubBrand::Sharbh => Palette {
            d_canvas: "#0D1117",
            d_band: "#070A0F",
            d_panel: "#161D29",
            d_elev: "#1E293B",
            d_overlay: "#273449",
            d_ink: "#F8FAFC",
            d_prose: "#CBD5E1",
            d_muted: "#94A3B8",
            d_border: "rgba(148,163,184,0.30)",
            d_border_strong: "rgba(253,230,138,0.42)",
            d_specular: "rgba(248,250,252,0.08)",
            d_grid: "rgba(148,163,184,0.045)",
            d_accent: "#EA580C",
            d_accent_hi: "#F59E0B",
            d_accent_deep: "#C2410C",
            d_accent_ink: "#0D1117",
            d_accent_soft: "rgba(245,158,11,0.13)",
            d_accent_glow: "rgba(234,88,12,0.24)",
            d_cta_bg: "#F8FAFC",
            d_cta_ink: "#0D1117",
            d_cta_hover: "#FDE68A",
            d_grad_mid: "#CBD5E1",
            d_focus: "#FDE68A",
            d_pass: "#4ADE80",
            d_warn: "#F59E0B",
            d_fail: "#F87171",
            d_info: "#38BDF8",
            d_aura_1: "rgba(234,88,12,0.11)",
            d_aura_2: "rgba(56,189,248,0.07)",
            l_canvas: "#FFFFFF",
            l_band: "#F6F8FA",
            l_panel: "#EEF2F6",
            l_elev: "#FFFFFF",
            l_overlay: "#E2E8F0",
            l_ink: "#0F172A",
            l_prose: "#334155",
            l_muted: "#475569",
            l_border: "rgba(15,23,42,0.20)",
            l_border_strong: "rgba(194,65,12,0.40)",
            l_specular: "rgba(255,255,255,0.92)",
            l_grid: "rgba(15,23,42,0.04)",
            l_accent: "#C2410C",
            l_accent_hi: "#9A3412",
            l_accent_deep: "#7C2D12",
            l_accent_ink: "#FFFFFF",
            l_accent_soft: "rgba(194,65,12,0.09)",
            l_accent_glow: "rgba(194,65,12,0.14)",
            l_cta_bg: "#0F172A",
            l_cta_ink: "#FFFFFF",
            l_cta_hover: "#1E293B",
            l_grad_mid: "#334155",
            l_focus: "#0369A1",
            l_pass: "#166534",
            l_warn: "#92400E",
            l_fail: "#B91C1C",
            l_info: "#0369A1",
        },
        HubBrand::Shulni => Palette {
            d_canvas: "#08241A",
            d_band: "#041811",
            d_panel: "#0F2F23",
            d_elev: "#173D2F",
            d_overlay: "#1F4B3B",
            d_ink: "#ECFDF5",
            d_prose: "#CBE3D9",
            d_muted: "#9AB5AA",
            d_border: "rgba(110,231,183,0.22)",
            d_border_strong: "rgba(110,231,183,0.46)",
            d_specular: "rgba(236,253,245,0.08)",
            d_grid: "rgba(110,231,183,0.045)",
            d_accent: "#10B981",
            d_accent_hi: "#6EE7B7",
            d_accent_deep: "#047857",
            d_accent_ink: "#04110C",
            d_accent_soft: "rgba(16,185,129,0.14)",
            d_accent_glow: "rgba(16,185,129,0.26)",
            d_cta_bg: "#ECFDF5",
            d_cta_ink: "#041811",
            d_cta_hover: "#A7F3D0",
            d_grad_mid: "#A7F3D0",
            d_focus: "#6EE7B7",
            d_pass: "#4ADE80",
            d_warn: "#FDE68A",
            d_fail: "#F87171",
            d_info: "#5EEAD4",
            d_aura_1: "rgba(16,185,129,0.14)",
            d_aura_2: "rgba(94,234,212,0.08)",
            l_canvas: "#ECFDF5",
            l_band: "#DDF7EB",
            l_panel: "#CEEFE0",
            l_elev: "#F7FEFA",
            l_overlay: "#BCE5D2",
            l_ink: "#062016",
            l_prose: "#1A382C",
            l_muted: "#3B594D",
            l_border: "rgba(6,32,22,0.20)",
            l_border_strong: "rgba(6,95,70,0.42)",
            l_specular: "rgba(255,255,255,0.88)",
            l_grid: "rgba(6,95,70,0.045)",
            l_accent: "#065F46",
            l_accent_hi: "#047857",
            l_accent_deep: "#064E3B",
            l_accent_ink: "#FFFFFF",
            l_accent_soft: "rgba(6,95,70,0.10)",
            l_accent_glow: "rgba(6,95,70,0.16)",
            l_cta_bg: "#062016",
            l_cta_ink: "#ECFDF5",
            l_cta_hover: "#065F46",
            l_grad_mid: "#1A382C",
            l_focus: "#065F46",
            l_pass: "#14532D",
            l_warn: "#78350F",
            l_fail: "#991B1B",
            l_info: "#0D645E",
        },
        HubBrand::Prangri => Palette {
            d_canvas: "#051925",
            d_band: "#030F17",
            d_panel: "#0B2435",
            d_elev: "#123247",
            d_overlay: "#1A425D",
            d_ink: "#EBF3F9",
            d_prose: "#CBD6DE",
            d_muted: "#9EADB7",
            d_border: "rgba(125,211,252,0.24)",
            d_border_strong: "rgba(237,156,10,0.44)",
            d_specular: "rgba(235,243,249,0.08)",
            d_grid: "rgba(56,189,248,0.05)",
            d_accent: "#ED9C0A",
            d_accent_hi: "#38BDF8",
            d_accent_deep: "#B45309",
            d_accent_ink: "#051925",
            d_accent_soft: "rgba(56,189,248,0.14)",
            d_accent_glow: "rgba(237,156,10,0.24)",
            d_cta_bg: "#EBF3F9",
            d_cta_ink: "#051925",
            d_cta_hover: "#BAE6FD",
            d_grad_mid: "#BAE6FD",
            d_focus: "#FDE68A",
            d_pass: "#4ADE80",
            d_warn: "#ED9C0A",
            d_fail: "#ED537C",
            d_info: "#38BDF8",
            d_aura_1: "rgba(56,189,248,0.14)",
            d_aura_2: "rgba(237,156,10,0.08)",
            l_canvas: "#E4F4FF",
            l_band: "#D6ECFC",
            l_panel: "#C9E3F5",
            l_elev: "#F4FAFF",
            l_overlay: "#B6D9F1",
            l_ink: "#0D171E",
            l_prose: "#273A47",
            l_muted: "#445A68",
            l_border: "rgba(13,23,30,0.20)",
            l_border_strong: "rgba(127,86,0,0.40)",
            l_specular: "rgba(255,255,255,0.90)",
            l_grid: "rgba(3,105,161,0.045)",
            l_accent: "#7F5600",
            l_accent_hi: "#0369A1",
            l_accent_deep: "#614100",
            l_accent_ink: "#FFFFFF",
            l_accent_soft: "rgba(3,105,161,0.10)",
            l_accent_glow: "rgba(127,86,0,0.14)",
            l_cta_bg: "#0D171E",
            l_cta_ink: "#E4F4FF",
            l_cta_hover: "#1E3A8A",
            l_grad_mid: "#273A47",
            l_focus: "#0369A1",
            l_pass: "#14532D",
            l_warn: "#7F5600",
            l_fail: "#9D174D",
            l_info: "#0369A1",
        },
    }
}

/// Content-hashed stylesheet filename (`style-<sha256-12>.css`) to prevent stale CDN caching.
pub fn css_asset_filename(brand: HubBrand) -> String {
    css_asset_filename_with_fonts(brand, "")
}

/// Content-hashed stylesheet filename (`style-<sha256-12>.css`) incorporating self-hosted `@font-face` CSS.
pub fn css_asset_filename_with_fonts(brand: HubBrand, font_css: &str) -> String {
    let css = render_foundry_css_with_fonts(brand, font_css);
    let hex = sha256_hex_lower(css.as_bytes());
    format!("style-{}.css", &hex[..12])
}

/// Renders the self-contained Trinity Foundry stylesheet (dark/light/auto + CVD + orbital beam + pure-CSS facet filter).
pub fn render_foundry_css(brand: HubBrand) -> String {
    render_foundry_css_with_fonts(brand, "")
}

/// Renders the self-contained Trinity Foundry stylesheet with optional prepended `@font-face` rules.
pub fn render_foundry_css_with_fonts(brand: HubBrand, font_css: &str) -> String {
    let p = palette(brand);
    let accent = brand.accent_hex();
    let mut css = format!(
        "@property --srx-beam{{syntax:'<angle>';inherits:false;initial-value:0deg}}\n\
@keyframes orbit-beam{{to{{--srx-beam:360deg}}}}\n\
@keyframes pulse-beacon{{0%,100%{{box-shadow:0 0 0 0 rgba(74,222,128,.55);opacity:1}}50%{{box-shadow:0 0 0 7px rgba(74,222,128,0);opacity:.78}}}}\n\
@keyframes cursor-blink{{0%,49%{{opacity:1}}50%,100%{{opacity:0}}}}\n\
@keyframes progress-fill{{from{{transform:scaleX(0)}}to{{transform:scaleX(1)}}}}\n\
:root{{color-scheme:light dark;\
--bg:{};--band:{};--panel:{};--elev:{};--overlay:{};--hdr:{};\
--ink:{};--prose:{};--muted:{};--bd:{};--bd-hi:{};--spec:{};--grid:{};\
--ac:{};--ac-hi:{};--ac-deep:{};--ac-ink:{};--ac-soft:{};--ac-glow:{};\
--cta-bg:{};--cta-ink:{};--cta-hover:{};--grad-mid:{};--focus:{};\
--ok:{};--ok-soft:rgba(74,222,128,.12);--warn:{};--warn-soft:rgba(245,158,11,.12);--bad:{};--bad-soft:rgba(248,113,113,.12);--info:{};--info-soft:rgba(56,189,248,.12);\
--aura-1:{};--aura-2:{};\
--sh:0 24px 64px -24px rgba(0,0,0,.84),0 0 0 1px var(--bd);\
--sh-md:0 12px 32px -16px rgba(0,0,0,.72);\
--sh-glow:0 0 0 1px var(--bd-hi),0 18px 44px -20px var(--ac-glow);\
--ease:cubic-bezier(.22,1,.36,1);\
--spring:linear(0,0.015,0.06,0.24,0.56,0.88,1.04,1.07,1.04,1.01,0.996,1);\
--r-xs:4px;--r-sm:8px;--r-md:12px;--r-lg:20px;--pill:999px;\
--srx-r-xs:4px;--srx-r-sm:8px;--srx-r-md:12px;--srx-r-lg:20px;--srx-r-pill:999px;\
--sans:\"SF Pro Display\",\"Segoe UI Variable\",system-ui,-apple-system,BlinkMacSystemFont,\"Segoe UI\",sans-serif;\
--mono:\"Sharbh Mono Nerd Font\",\"Sharbh Symbols Nerd Font\",ui-monospace,\"SF Mono\",\"JetBrains Mono\",SFMono-Regular,Menlo,Monaco,Consolas,monospace;\
--nx-bg:var(--bg);--nx-band:var(--band);--nx-panel:var(--panel);--nx-elevated:var(--elev);\
--nx-ink:var(--ink);--nx-prose:var(--prose);--nx-muted:var(--muted);\
--nx-border:var(--bd);--nx-border-strong:var(--bd-hi);--nx-specular:var(--spec);\
--nx-accent:var(--ac);--nx-accent-hi:var(--ac-hi);--nx-accent-ink:var(--ac-ink);--nx-accent-soft:var(--ac-soft);\
--nx-ok:var(--ok);--nx-ok-soft:var(--ok-soft);--nx-warn:var(--warn);--nx-warn-soft:var(--warn-soft);\
--nx-danger:var(--bad);--nx-danger-soft:var(--bad-soft);--nx-info:var(--info);--nx-info-soft:var(--info-soft);\
--nx-focus:var(--focus);--nx-r-sm:var(--srx-r-sm);--nx-r-md:var(--srx-r-md);--nx-r-lg:var(--srx-r-lg);--nx-r-pill:var(--srx-r-pill);\
--nx-ease:var(--ease);--nx-shadow-md:var(--sh-md);--nx-shadow-lg:var(--sh);--nx-shadow-glow:var(--sh-glow);\
--nx-font-sans:var(--sans);--nx-font-mono:var(--mono)}}\n\
:root:has(#theme-light:checked){{color-scheme:light;\
--bg:{};--band:{};--panel:{};--elev:{};--overlay:{};--hdr:{};\
--ink:{};--prose:{};--muted:{};--bd:{};--bd-hi:{};--spec:{};--grid:{};\
--ac:{};--ac-hi:{};--ac-deep:{};--ac-ink:{};--ac-soft:{};--ac-glow:{};\
--cta-bg:{};--cta-ink:{};--cta-hover:{};--grad-mid:{};--focus:{};\
--ok:{};--ok-soft:rgba(22,101,52,.09);--warn:{};--warn-soft:rgba(146,64,14,.09);--bad:{};--bad-soft:rgba(185,28,28,.09);--info:{};--info-soft:rgba(3,105,161,.09);\
--aura-1:transparent;--aura-2:transparent;\
--sh:0 24px 60px -28px rgba(15,23,42,.16),0 0 0 1px var(--bd);\
--sh-md:0 12px 28px -18px rgba(15,23,42,.12);\
--sh-glow:0 0 0 1px var(--bd-hi),0 16px 36px -22px var(--ac-glow)}}\n\
@media(prefers-color-scheme:light){{:root:has(#theme-auto:checked),:root:not(:has(.theme-radio)){{color-scheme:light;\
--bg:{};--band:{};--panel:{};--elev:{};--overlay:{};--hdr:{};\
--ink:{};--prose:{};--muted:{};--bd:{};--bd-hi:{};--spec:{};--grid:{};\
--ac:{};--ac-hi:{};--ac-deep:{};--ac-ink:{};--ac-soft:{};--ac-glow:{};\
--cta-bg:{};--cta-ink:{};--cta-hover:{};--grad-mid:{};--focus:{};\
--ok:{};--ok-soft:rgba(22,101,52,.09);--warn:{};--warn-soft:rgba(146,64,14,.09);--bad:{};--bad-soft:rgba(185,28,28,.09);--info:{};--info-soft:rgba(3,105,161,.09);\
--aura-1:transparent;--aura-2:transparent;\
--sh:0 24px 60px -28px rgba(15,23,42,.16),0 0 0 1px var(--bd);\
--sh-md:0 12px 28px -18px rgba(15,23,42,.12);\
--sh-glow:0 0 0 1px var(--bd-hi),0 16px 36px -22px var(--ac-glow)}}}}\n\
:root:has(#cvd-safe:checked){{--ok:#56B4E9;--warn:#E69F00;--bad:#D55E00;--info:#CC79A7;--ok-soft:rgba(86,180,233,.14);--warn-soft:rgba(230,159,0,.14);--bad-soft:rgba(213,94,0,.14);--info-soft:rgba(204,121,167,.14)}}\n\
:root:has(#theme-light:checked):has(#cvd-safe:checked){{--ok:#0072B2;--warn:#8F5200;--bad:#9E3A00;--info:#823E63}}\n\
@media(prefers-color-scheme:light){{:root:has(#theme-auto:checked):has(#cvd-safe:checked){{--ok:#0072B2;--warn:#8F5200;--bad:#9E3A00;--info:#823E63}}}}\n\
*,*::before,*::after{{box-sizing:border-box}}\n\
html{{font-size:16px;scroll-padding-top:84px;background:var(--bg);overflow-x:clip}}\n\
body{{margin:0;min-height:100vh;display:flex;flex-direction:column;background:var(--bg);color:var(--ink);font-family:var(--sans);line-height:1.62;position:relative;overflow-x:clip;-webkit-font-smoothing:antialiased;transition:background-color 180ms ease,color 180ms ease}}\n\
img,svg{{max-width:100%;height:auto}}\n\
a{{color:var(--info);text-underline-offset:3px;transition:color 140ms ease}}\n\
a:hover{{color:var(--ink);text-decoration-thickness:2px}}\n\
:focus-visible{{outline:2px solid var(--focus);outline-offset:2px}}\n\
.sr-only,.theme-radio,.morph-radio,.filter-input{{position:absolute;width:1px;height:1px;margin:-1px;padding:0;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}}\n\
.skip-link{{position:absolute;left:-9999px;top:0;padding:.6rem 1.1rem;background:var(--ac);color:var(--ac-ink);font-weight:700;z-index:1000}}\n\
.skip-link:focus{{left:0;top:0}}\n\
.page-backdrop{{position:fixed;inset:0;pointer-events:none;z-index:-1;overflow:hidden;\
background-image:linear-gradient(to right,var(--grid) 1px,transparent 1px),linear-gradient(to bottom,var(--grid) 1px,transparent 1px);\
background-size:64px 64px;\
-webkit-mask-image:radial-gradient(ellipse 92% 72% at 50% 0%,#000 38%,transparent 100%);\
mask-image:radial-gradient(ellipse 92% 72% at 50% 0%,#000 38%,transparent 100%)}}\n\
.page-backdrop::before{{content:\"\";position:absolute;inset:-10% -10% auto -10%;height:680px;\
background:radial-gradient(ellipse 56% 52% at 50% 0%,var(--aura-1),transparent 72%),\
radial-gradient(ellipse 36% 42% at 24% 12%,var(--aura-2),transparent 72%),\
radial-gradient(ellipse 36% 42% at 76% 12%,var(--aura-2),transparent 72%)}}\n\
@media(prefers-reduced-motion:reduce){{*,*::before,*::after{{transition:none!important;animation:none!important}}}}\n\
code,pre{{font-family:var(--mono);font-size:.87rem}}\n\
code{{background:var(--panel);border:1px solid var(--bd);border-radius:var(--r-xs);padding:.1rem .35rem}}\n\
pre{{background:var(--band);border:1px solid var(--bd);border-radius:var(--r-sm);padding:.85rem 1rem;overflow-x:auto;margin:.6rem 0 0;color:var(--ink)}}\n\
pre code{{background:none;border:0;padding:0}}\n\
.icon{{width:16px;height:16px;flex-shrink:0;display:block}}\n\
.icon--sm{{width:15px;height:15px;flex-shrink:0;display:block}}\n\
.icon--lg{{width:18px;height:18px;flex-shrink:0;display:block}}\n\
.brand-mark{{width:30px;height:30px;flex-shrink:0;border-radius:var(--r-sm);box-shadow:0 0 0 1px var(--bd-hi);display:block}}\n\
.hero-mark{{width:64px;height:64px;display:block;border-radius:16px;margin:0 auto 1rem;box-shadow:0 14px 36px -12px var(--ac-glow),0 0 0 1px var(--bd-hi)}}\n\
.site-header{{position:sticky;top:0;z-index:80;min-height:64px;border-bottom:1px solid var(--bd);background:var(--hdr)}}\n\
.read-progress{{position:absolute;left:0;right:0;bottom:-1px;height:2px;background:linear-gradient(90deg,var(--ac-deep),var(--ac),var(--ac-hi));transform-origin:0 50%;transform:scaleX(0);pointer-events:none}}\n\
@supports(animation-timeline:scroll()){{@media(prefers-reduced-motion:no-preference){{.read-progress{{animation:progress-fill linear both;animation-timeline:scroll(root block)}}}}}}\n\
.header-inner,.container,.footer-inner{{max-width:1280px;margin:0 auto;padding-inline:clamp(14px,3.4vw,24px)}}\n\
.header-inner{{display:flex;align-items:center;justify-content:space-between;gap:.75rem;min-height:64px}}\n\
.brand-link{{display:inline-flex;align-items:center;gap:.58rem;text-decoration:none;color:var(--ink);font-weight:800;letter-spacing:.09em;font-size:.94rem;white-space:nowrap}}\n\
.status-pill{{display:inline-flex;align-items:center;gap:.32rem;padding:.2rem .58rem;border-radius:var(--pill);font-size:.71rem;font-weight:700;letter-spacing:.02em;border:1px solid var(--bd);color:var(--prose);background:var(--elev);white-space:nowrap}}\n\
.status-pill--accent{{border-color:var(--bd-hi);color:var(--ac-hi);background:var(--ac-soft)}}\n\
.status-pill--ok{{border-color:var(--ok);color:var(--ok);background:var(--ok-soft)}}\n\
.status-pill--info{{border-color:var(--info);color:var(--info);background:var(--info-soft)}}\n\
.nav-primary{{display:none;align-items:center;gap:.25rem}}\n\
.nav-primary a{{padding:.42rem .78rem;border-radius:var(--r-sm);text-decoration:none;color:var(--prose);font-size:.88rem;font-weight:560;white-space:nowrap;transition:background-color 140ms ease,color 140ms ease}}\n\
.nav-primary a:hover{{background:var(--elev);color:var(--ink)}}\n\
.nav-primary a[aria-current=\"page\"]{{background:var(--ac-soft);color:var(--ac-hi);box-shadow:inset 0 0 0 1px var(--bd-hi);font-weight:680}}\n\
.nav-actions{{display:inline-flex;align-items:center;gap:.48rem;flex-shrink:0}}\n\
.mode-switch{{display:inline-flex;align-items:center;gap:2px;height:36px;padding:3px;border-radius:var(--pill);border:1px solid var(--bd);background:var(--panel)}}\n\
.mode-opt{{display:inline-flex;align-items:center;justify-content:center;width:28px;height:28px;border-radius:var(--pill);color:var(--muted);cursor:pointer;border:1px solid transparent;transition:background-color 140ms ease,color 140ms ease}}\n\
.mode-opt:hover{{color:var(--ink);background:var(--elev)}}\n\
:root:has(#theme-light:checked) .mode-opt[for=\"theme-light\"],:root:has(#theme-auto:checked) .mode-opt[for=\"theme-auto\"],:root:has(#theme-dark:checked) .mode-opt[for=\"theme-dark\"]{{background:var(--cta-bg);color:var(--cta-ink)}}\n\
:root:has(#theme-light:focus-visible) label[for=\"theme-light\"],:root:has(#theme-auto:focus-visible) label[for=\"theme-auto\"],:root:has(#theme-dark:focus-visible) label[for=\"theme-dark\"],:root:has(#cvd-safe:focus-visible) label[for=\"cvd-safe\"]{{outline:2px solid var(--focus);outline-offset:2px}}\n\
.cvd-toggle{{display:inline-flex;align-items:center;justify-content:center;gap:.3rem;height:36px;padding:0 .65rem;border-radius:var(--pill);border:1px solid var(--bd);background:var(--panel);color:var(--muted);font-size:.78rem;font-weight:650;cursor:pointer;white-space:nowrap;transition:background-color 140ms ease,color 140ms ease,border-color 140ms ease}}\n\
.cvd-toggle:hover{{color:var(--ink);border-color:var(--bd-hi);background:var(--elev)}}\n\
:root:has(#cvd-safe:checked) .cvd-toggle{{background:var(--ac-soft);border-color:var(--bd-hi);color:var(--ink)}}\n\
.nav-icon-btn{{display:inline-flex;align-items:center;justify-content:center;width:36px;height:36px;border-radius:var(--r-sm);border:1px solid var(--bd);background:var(--panel);color:var(--prose);text-decoration:none;transition:border-color 140ms ease,color 140ms ease,transform 160ms var(--ease)}}\n\
.nav-icon-btn:hover{{color:var(--ink);border-color:var(--bd-hi);transform:translateY(-1px)}}\n\
.mobile-menu-btn{{display:inline-flex;align-items:center;justify-content:center;min-height:40px;padding:0 .78rem;border-radius:var(--r-sm);border:1px solid var(--bd);background:var(--panel);color:var(--ink);font:inherit;font-size:.84rem;font-weight:650;cursor:pointer}}\n\
@media(min-width:980px){{.header-inner{{display:grid;grid-template-columns:auto minmax(0,1fr) auto;align-items:center;gap:1rem}}.brand-link{{justify-self:start}}.nav-primary{{display:flex;justify-self:center}}.nav-actions{{justify-self:end}}.mobile-menu-btn{{display:none}}}}\n\
.mobile-nav{{width:min(320px,calc(100vw - 24px));margin:72px 12px auto auto;padding:.95rem;border-radius:var(--r-md);border:1px solid var(--bd-hi);background:var(--elev);box-shadow:var(--sh);color:var(--ink)}}\n\
.pop-head{{display:flex;align-items:center;justify-content:space-between;margin-bottom:.65rem;padding-bottom:.5rem;border-bottom:1px solid var(--bd)}}\n\
.pop-close{{border:1px solid var(--bd);background:var(--panel);color:var(--ink);border-radius:var(--r-sm);padding:.25rem .6rem;font:inherit;font-size:.78rem;font-weight:600;cursor:pointer}}\n\
.mobile-nav-list{{display:flex;flex-direction:column;gap:.2rem}}\n\
.mobile-nav-list a{{display:flex;align-items:center;min-height:42px;padding:0 .75rem;border-radius:var(--r-sm);text-decoration:none;color:var(--ink);font-size:.92rem;font-weight:600}}\n\
.mobile-nav-list a:hover,.mobile-nav-list a[aria-current=\"page\"]{{background:var(--ac-soft);color:var(--ac-hi)}}\n\
.mobile-mode-row{{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:.35rem;margin-top:.75rem;padding-top:.75rem;border-top:1px solid var(--bd)}}\n\
.mobile-mode-row .mode-opt{{width:100%;height:40px;gap:.3rem;border:1px solid var(--bd);background:var(--panel);font-size:.8rem;font-weight:600}}\n\
.mobile-cvd-btn{{display:flex;width:100%;height:40px;margin-top:.5rem;border-radius:var(--r-sm)}}\n\
main{{flex:1;padding:1.25rem 0 4rem}}\n\
.breadcrumb{{font-size:.82rem;color:var(--muted);margin:.25rem 0 .75rem}}\n\
.breadcrumb a{{color:var(--prose);text-decoration:none}}\n\
.breadcrumb a:hover{{color:var(--ink);text-decoration:underline}}\n\
.apple-hero{{text-align:center;padding:clamp(2.2rem,5vw,3.6rem) 0 clamp(1.6rem,3.6vw,2.6rem);display:flex;flex-direction:column;align-items:center}}\n\
.apple-hero--compact{{padding:clamp(1.4rem,3vw,2.2rem) 0 clamp(1rem,2.4vw,1.6rem)}}\n\
.hero-badge{{display:inline-flex;flex-wrap:wrap;align-items:center;justify-content:center;gap:.45rem;padding:.34rem .9rem;border-radius:var(--pill);border:1px solid var(--bd-hi);background:var(--panel);font-family:var(--mono);font-size:.72rem;font-weight:700;letter-spacing:.06em;color:var(--ac-hi);margin-bottom:.35rem}}\n\
.hero-badge--ok{{border-color:var(--ok);color:var(--ok);background:var(--ok-soft)}}\n\
.beacon-dot{{width:7px;height:7px;border-radius:50%;background:var(--ok);animation:pulse-beacon 2.8s ease-in-out infinite;flex-shrink:0}}\n\
h1,h2,h3,h4{{color:var(--ink);letter-spacing:-.028em;line-height:1.12}}\n\
.apple-hero h1{{font-size:clamp(2.35rem,5.2vw,4.15rem);font-weight:820;letter-spacing:-.04em;line-height:1.05;margin:.65rem 0 .9rem;max-width:20ch}}\n\
.apple-hero--compact h1{{font-size:clamp(1.9rem,3.8vw,3rem)}}\n\
.gradient-text{{background:linear-gradient(125deg,var(--ink) 0%,var(--grad-mid) 48%,var(--ac-hi) 100%);-webkit-background-clip:text;background-clip:text;color:transparent}}\n\
.lead{{margin:0 auto 1.35rem;max-width:60ch;color:var(--prose);font-size:clamp(1.01rem,1.4vw,1.16rem);line-height:1.56}}\n\
h2{{font-size:clamp(1.38rem,2.2vw,1.88rem);font-weight:760;margin:2.4rem 0 .85rem}}\n\
h3{{font-size:1.06rem;font-weight:700;margin:1.1rem 0 .4rem}}\n\
.meta{{color:var(--muted);font-size:.9rem}}\n\
.section-head{{display:flex;flex-wrap:wrap;align-items:flex-end;justify-content:space-between;gap:.75rem;margin:2.5rem 0 1rem}}\n\
.section-head h2{{margin:0}}\n\
.section-head p{{margin:0;color:var(--muted);font-size:.92rem}}\n\
.btn-row{{display:flex;flex-wrap:wrap;justify-content:center;gap:.7rem;margin:0 0 1.8rem;align-items:center}}\n\
.btn{{display:inline-flex;align-items:center;gap:.42rem;padding:.66rem 1.28rem;border-radius:var(--pill);font-weight:620;font-size:.91rem;text-decoration:none;border:1px solid var(--bd);color:var(--ink);background:var(--panel);box-shadow:inset 0 1px 0 var(--spec);cursor:pointer;white-space:nowrap;transition:transform 220ms var(--spring),border-color 160ms ease,background-color 160ms ease,box-shadow 160ms ease}}\n\
.btn:hover{{color:var(--ink);border-color:var(--bd-hi);background:var(--elev);transform:translateY(-2px);box-shadow:var(--sh-md)}}\n\
.btn-primary{{background:var(--cta-bg);color:var(--cta-ink);border-color:transparent;font-weight:680;box-shadow:0 10px 30px -14px rgba(0,0,0,.45)}}\n\
.btn-primary:hover{{color:var(--cta-ink);background:var(--cta-hover);border-color:transparent}}\n\
.arrow-glide{{transition:transform 180ms var(--spring)}}\n\
.btn:hover .arrow-glide,.card-foot a:hover .arrow-glide{{transform:translateX(3px)}}\n\
.apple-hero-stage{{width:100%;max-width:980px;margin:0 auto;text-align:left}}\n\
.forge-beam{{position:relative;border-radius:var(--r-lg)}}\n\
.forge-beam::before{{content:\"\";position:absolute;inset:-1.5px;border-radius:inherit;padding:1.5px;background:conic-gradient(from var(--srx-beam),transparent 0deg 268deg,var(--ac-deep) 312deg,var(--ac) 344deg,var(--ac-hi) 355deg,transparent 360deg);-webkit-mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0);-webkit-mask-composite:xor;mask:linear-gradient(#000 0 0) content-box,linear-gradient(#000 0 0);mask-composite:exclude;pointer-events:none;animation:orbit-beam 9s linear infinite}}\n\
@media(prefers-color-scheme:light){{:root:has(#theme-auto:checked) .forge-beam::before,:root:not(:has(.theme-radio)) .forge-beam::before{{opacity:.45}}}}\n\
:root:has(#theme-light:checked) .forge-beam::before{{opacity:.45}}\n\
.ade-stage{{background:var(--panel);border:1px solid var(--bd);border-radius:var(--r-lg);padding:.75rem;box-shadow:var(--sh)}}\n\
.ade-topbar{{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.5rem;padding:.2rem .35rem .65rem;border-bottom:1px solid var(--bd);margin-bottom:.7rem}}\n\
.ade-dots{{display:inline-flex;gap:.35rem;align-items:center}}\n\
.ade-dot{{width:9px;height:9px;border-radius:50%}}\n\
.ade-dot--r{{background:#FB7185}}.ade-dot--y{{background:#FBBF24}}.ade-dot--g{{background:#34D399}}\n\
.ade-label{{font-family:var(--mono);font-size:.73rem;color:var(--muted)}}\n\
.term-cinema{{background:var(--band);border:1px solid var(--bd);border-radius:var(--r-md);padding:.95rem 1.15rem;font-family:var(--mono);font-size:.82rem;line-height:1.7;color:var(--ink);overflow-x:auto}}\n\
.tc-line{{display:block;white-space:pre-wrap;overflow-wrap:anywhere}}\n\
.tc-ok{{color:var(--ok)}}.tc-info{{color:var(--info)}}.tc-warn{{color:var(--warn)}}.tc-dim{{color:var(--muted)}}\n\
.prompt-cursor{{display:inline-block;width:7px;height:1em;background:var(--ac-hi);animation:cursor-blink 1.2s step-end infinite;vertical-align:-2px}}\n\
.telemetry-rail{{border:1px solid var(--bd);border-radius:16px;overflow:hidden;background:var(--bd);margin:1.5rem 0 2.4rem}}\n\
.rail-grid{{display:grid;gap:1px;grid-template-columns:repeat(2,minmax(0,1fr))}}\n\
@media(min-width:720px){{.rail-grid{{grid-template-columns:repeat(4,minmax(0,1fr))}}}}\n\
.rail-cell{{padding:1.05rem .85rem;background:var(--panel);display:flex;flex-direction:column;align-items:center;text-align:center;gap:.16rem}}\n\
.rail-num{{font-family:var(--mono);font-size:1.38rem;font-weight:800;color:var(--ink);font-variant-numeric:tabular-nums}}\n\
.rail-lbl{{font-size:.71rem;font-weight:650;text-transform:uppercase;letter-spacing:.07em;color:var(--muted)}}\n\
.catalog-bar{{display:flex;flex-direction:column;gap:.65rem;padding:.75rem 0 .9rem;margin:0 0 .95rem;border-bottom:1px solid var(--bd)}}\n\
.catalog-bar-top{{display:flex;flex-wrap:wrap;align-items:baseline;justify-content:space-between;gap:.45rem 1rem}}\n\
.catalog-bar-title{{display:flex;flex-wrap:wrap;align-items:baseline;gap:.3rem .75rem;min-width:0}}\n\
.catalog-bar h1{{margin:0;font-size:clamp(1.32rem,2.3vw,1.72rem);line-height:1.18;letter-spacing:-.022em;color:var(--ink)}}\n\
.catalog-sub{{margin:0;font-size:.87rem;color:var(--muted);line-height:1.4}}\n\
.catalog-meta{{display:flex;flex-wrap:wrap;align-items:center;gap:.36rem;font-family:var(--mono);font-size:.73rem;color:var(--muted)}}\n\
.meta-chip,.endpoint-chip{{display:inline-flex;align-items:center;gap:.26rem;padding:.18rem .58rem;border-radius:var(--pill);border:1px solid var(--bd);background:var(--panel);color:var(--prose);text-decoration:none;font-family:var(--mono);font-size:.73rem;font-weight:650;white-space:nowrap;transition:border-color 140ms ease,color 140ms ease,background-color 140ms ease}}\n\
a.meta-chip:hover,.endpoint-chip:hover{{border-color:var(--bd-hi);color:var(--ac-hi);background:var(--elev)}}\n\
.catalog-endpoints{{display:flex;flex-wrap:wrap;align-items:center;gap:.38rem}}\n\
.catalog-controls-row{{display:flex;flex-wrap:wrap;align-items:center;justify-content:space-between;gap:.45rem .75rem}}\n\
.tap-switcher{{display:inline-flex;flex-wrap:wrap;align-items:center;gap:.3rem}}\n\
.tap-pill{{display:inline-flex;align-items:center;min-height:30px;padding:0 .66rem;border-radius:var(--pill);border:1px solid var(--bd);background:var(--panel);color:var(--prose);text-decoration:none;font-family:var(--mono);font-size:.74rem;font-weight:650;white-space:nowrap;transition:border-color 140ms ease,color 140ms ease,background-color 140ms ease}}\n\
.tap-pill:hover{{border-color:var(--bd-hi);color:var(--ac-hi);background:var(--elev)}}\n\
.tap-pill:focus-visible{{outline:2px solid var(--ac-hi);outline-offset:2px}}\n\
.tap-pill[aria-current=\"page\"]{{border-color:var(--ac);background:var(--ac-soft);color:var(--ac-hi)}}\n\
.filter-bar{{display:flex;flex-wrap:wrap;gap:.4rem;margin:0}}\n\
.filter-pill{{display:inline-flex;align-items:center;gap:.4rem;min-height:34px;padding:0 .78rem;border-radius:var(--pill);border:1px solid var(--bd);background:var(--panel);color:var(--prose);text-decoration:none;font-size:.82rem;font-weight:640;cursor:pointer;white-space:nowrap;transition:background-color 140ms ease,border-color 140ms ease,color 140ms ease}}\n\
.filter-pill:hover{{border-color:var(--bd-hi);color:var(--ink);background:var(--elev)}}\n\
.facet-count{{display:inline-flex;align-items:center;justify-content:center;min-width:1.36rem;height:1.22rem;padding:0 .34rem;border-radius:var(--pill);background:var(--elev);color:var(--muted);font-family:var(--mono);font-size:.7rem;font-weight:750}}\n\
.catalog-scope:has(#flt-all:checked) label[for=\"flt-all\"]{{background:var(--ac-soft);border-color:var(--bd-hi);color:var(--ac-hi)}}\n\
.catalog-scope:has(#flt-all:checked) label[for=\"flt-all\"] .facet-count{{background:var(--ac);color:var(--ac-ink)}}\n\
.catalog-scope:has(#flt-all:focus-visible) label[for=\"flt-all\"]{{outline:2px solid var(--focus);outline-offset:2px}}\n\
.grid-3{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,260px),1fr));gap:1rem;margin:1rem 0}}\n\
.card-grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(min(100%,300px),1fr));gap:1rem;margin:.25rem 0 1.5rem}}\n\
.pkg-card,.panel{{display:flex;flex-direction:column;background:linear-gradient(180deg,var(--elev) 0%,var(--panel) 100%);border:1px solid var(--bd);border-radius:var(--r-md);padding:1.1rem 1.18rem;box-shadow:inset 0 1px 0 var(--spec);transition:transform 220ms var(--spring),border-color 180ms ease,box-shadow 180ms ease,opacity 180ms ease}}\n\
.pkg-card{{gap:.66rem;height:100%;content-visibility:auto;contain-intrinsic-size:auto 220px}}\n\
.pkg-card:hover{{border-color:var(--bd-hi);transform:translateY(-3px);box-shadow:var(--sh-glow)}}\n\
@media(hover:hover) and (pointer:fine){{:root:not(:has(#morph-f0:checked,#morph-f1:checked,#morph-f2:checked)) .spotlight-grid:has(.pkg-card:hover) .pkg-card:not(:hover){{opacity:.76}}}}\n\
.panel p{{margin:.35rem 0 0;color:var(--prose);font-size:.92rem}}\n\
.card-visual{{display:flex;align-items:center;justify-content:space-between;gap:.6rem}}\n\
.swatch-bar{{display:inline-flex;align-items:center;width:100%;height:34px;border-radius:var(--r-sm);overflow:hidden;border:1px solid var(--bd)}}\n\
.swatch-bar span{{flex:1;height:100%}}\n\
.sw--sharbh .sw-a{{background:#0D1117}}.sw--sharbh .sw-b{{background:#161D29}}.sw--sharbh .sw-c{{background:#EA580C}}.sw--sharbh .sw-d{{background:#F59E0B}}.sw--sharbh .sw-e{{background:#38BDF8}}\n\
.sw--shulni .sw-a{{background:#08241A}}.sw--shulni .sw-b{{background:#0F2F23}}.sw--shulni .sw-c{{background:#10B981}}.sw--shulni .sw-d{{background:#6EE7B7}}.sw--shulni .sw-e{{background:#5EEAD4}}\n\
.sw--prangri .sw-a{{background:#051925}}.sw--prangri .sw-b{{background:#0B2435}}.sw--prangri .sw-c{{background:#ED9C0A}}.sw--prangri .sw-d{{background:#38BDF8}}.sw--prangri .sw-e{{background:#EBF3F9}}\n\
.sw--aranya .sw-a{{background:#06170F}}.sw--aranya .sw-b{{background:#0D2418}}.sw--aranya .sw-c{{background:#D97706}}.sw--aranya .sw-d{{background:#38BDF8}}.sw--aranya .sw-e{{background:#EBF4EF}}\n\
.sw--contrast .sw-a{{background:#000000}}.sw--contrast .sw-b{{background:#0D1117}}.sw--contrast .sw-c{{background:#FB923C}}.sw--contrast .sw-d{{background:#7DD3FC}}.sw--contrast .sw-e{{background:#FFFFFF}}\n\
.sw--nalanda .sw-a{{background:#240F0D}}.sw--nalanda .sw-b{{background:#301613}}.sw--nalanda .sw-c{{background:#F59E0B}}.sw--nalanda .sw-d{{background:#38BDF8}}.sw--nalanda .sw-e{{background:#FAEFED}}\n\
.sw--patra .sw-a{{background:#1E1810}}.sw--patra .sw-b{{background:#282015}}.sw--patra .sw-c{{background:#D97706}}.sw--patra .sw-d{{background:#38BDF8}}.sw--patra .sw-e{{background:#F7F1E9}}\n\
.sw--sandhya .sw-a{{background:#1A1B2E}}.sw--sandhya .sw-b{{background:#1F2235}}.sw--sandhya .sw-c{{background:#FB923C}}.sw--sandhya .sw-d{{background:#56CCF2}}.sw--sandhya .sw-e{{background:#F0F1FA}}\n\
.sw--shunya .sw-a{{background:#000000}}.sw--shunya .sw-b{{background:#141414}}.sw--shunya .sw-c{{background:#EA580C}}.sw--shunya .sw-d{{background:#38BDF8}}.sw--shunya .sw-e{{background:#CBD5E1}}\n\
.sw--sutra .sw-a{{background:#161C0B}}.sw--sutra .sw-b{{background:#1F2611}}.sw--sutra .sw-c{{background:#CA8A04}}.sw--sutra .sw-d{{background:#38BDF8}}.sw--sutra .sw-e{{background:#F0F3EB}}\n\
.sw--yantra .sw-a{{background:#061D1E}}.sw--yantra .sw-b{{background:#0B292B}}.sw--yantra .sw-c{{background:#EAB308}}.sw--yantra .sw-d{{background:#38BDF8}}.sw--yantra .sw-e{{background:#E9F4F5}}\n\
.icon-chip{{display:inline-flex;align-items:center;justify-content:center;width:36px;height:36px;border-radius:10px;background:var(--ac-soft);border:1px solid var(--bd-hi);color:var(--ac-hi);flex-shrink:0}}\n\
.icon-chip--ok{{background:var(--ok-soft);border-color:var(--ok);color:var(--ok)}}\n\
.icon-chip--info{{background:var(--info-soft);border-color:var(--info);color:var(--info)}}\n\
.card-top{{display:flex;flex-wrap:wrap;gap:.35rem;align-items:center}}\n\
.card-head{{display:flex;flex-direction:column;gap:.16rem}}\n\
.card-title-row{{display:flex;align-items:baseline;justify-content:space-between;gap:.5rem}}\n\
.card-title{{margin:0;font-size:1.02rem;line-height:1.25;font-weight:760}}\n\
.card-title-row a{{color:var(--ink);text-decoration:none;font-weight:760;font-size:1.02rem;line-height:1.25}}\n\
.card-title-row a:hover{{color:var(--ac-hi);text-decoration:underline}}\n\
.card-id{{font-family:var(--mono);font-size:.75rem;color:var(--muted);word-break:break-word}}\n\
.card-ver{{font-family:var(--mono);font-size:.74rem;color:var(--muted);white-space:nowrap}}\n\
.card-desc{{margin:0;color:var(--prose);font-size:.9rem;line-height:1.5;flex:1}}\n\
.card-cmd{{margin:0;padding:.58rem .72rem;border-radius:var(--r-sm);border:1px solid var(--bd);background:var(--band);font-size:.75rem;line-height:1.45;white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-word}}\n\
.card-cmd code{{white-space:pre-wrap;overflow-wrap:anywhere;word-break:break-word;user-select:all}}\n\
.card-foot{{display:flex;align-items:center;justify-content:space-between;gap:.6rem;padding-top:.62rem;border-top:1px solid var(--bd);font-size:.8rem;color:var(--muted)}}\n\
.card-foot a{{display:inline-flex;align-items:center;gap:.28rem;color:var(--ac-hi);text-decoration:none;font-weight:680;white-space:nowrap}}\n\
.card-foot a:hover{{text-decoration:underline}}\n\
.table-scroll{{overflow-x:auto;border-radius:var(--r-md);border:1px solid var(--bd);background:var(--panel);margin:.25rem 0 1.4rem;box-shadow:var(--sh-md)}}\n\
.sha-cell{{display:inline-block;max-width:14ch;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;vertical-align:bottom;user-select:all;font-family:var(--mono);font-size:.8rem}}\n\
.ops-section{{margin:1.75rem 0 0;padding-top:1.15rem;border-top:1px solid var(--bd)}}\n\
.ops-section h2{{margin:0 0 .5rem;font-size:1.15rem;letter-spacing:-.015em;color:var(--ink)}}\n\
.ops-section>p{{margin:0 0 .75rem;color:var(--muted);font-size:.88rem}}\n\
.ops-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,19rem),1fr));gap:.85rem;margin:.5rem 0}}\n\
.ops-card{{display:flex;flex-direction:column;gap:.45rem;padding:.9rem 1rem;border:1px solid var(--bd);border-radius:var(--r-md);background:var(--panel)}}\n\
.ops-card h3{{margin:0;font-size:.9rem;color:var(--ink)}}\n\
.ops-card p{{margin:0;font-size:.82rem;color:var(--muted)}}\n\
.ops-inline{{display:flex;flex-wrap:wrap;align-items:center;gap:.5rem .9rem;font-size:.85rem;color:var(--muted)}}\n\
.ops-inline pre{{margin:0;flex:1 1 20rem}}\n\
table{{border-collapse:collapse;width:100%;font-size:.9rem}}\n\
th,td{{padding:.74rem .9rem;text-align:left;vertical-align:top;border-bottom:1px solid var(--bd);word-break:break-word}}\n\
th{{background:var(--elev);color:var(--ink);font-size:.74rem;text-transform:uppercase;letter-spacing:.08em;font-weight:750}}\n\
tr:last-child td{{border-bottom:0}}\n\
.nav,.pager{{display:flex;gap:.75rem;align-items:center;flex-wrap:wrap;margin:1rem 0}}\n\
.badge{{display:inline-flex;align-items:center;border:1px solid var(--bd);border-radius:var(--pill);padding:.12rem .55rem;font-size:.72rem;font-weight:700;color:var(--prose);background:var(--band);white-space:nowrap}}\n\
.badge-ok{{border-color:var(--ok);color:var(--ok);background:var(--ok-soft)}}\n\
.badge-warn{{border-color:var(--warn);color:var(--warn);background:var(--warn-soft)}}\n\
.badge-bad{{border-color:var(--bad);color:var(--bad);background:var(--bad-soft)}}\n\
details.listing{{border:1px solid var(--bd);border-radius:var(--r-md);background:linear-gradient(180deg,var(--elev) 0%,var(--panel) 100%);padding:.78rem 1rem;margin:.55rem 0;box-shadow:inset 0 1px 0 var(--spec);content-visibility:auto;contain-intrinsic-size:auto 56px}}\n\
details.listing:target{{border-color:{accent};outline:2px solid {accent}66}}\n\
details.listing summary{{cursor:pointer;list-style:none;display:flex;flex-wrap:wrap;gap:.45rem;align-items:center;font-weight:680;color:var(--ink)}}\n\
.meta-grid{{display:grid;grid-template-columns:max-content 1fr;gap:.38rem 1rem;margin:.8rem 0;padding:.8rem .95rem;background:var(--band);border:1px solid var(--bd);border-radius:var(--r-sm);font-size:.87rem}}\n\
.meta-grid dt{{font-weight:700;color:var(--muted)}}\n\
.meta-grid dd{{margin:0;word-break:break-word;color:var(--prose)}}\n\
.breadcrumb{{margin:.1rem 0 .55rem;font-size:.82rem;color:var(--muted)}}\n\
.breadcrumb ol{{list-style:none;margin:0;padding:0;display:flex;flex-wrap:wrap;align-items:center;gap:.3rem}}\n\
.breadcrumb li{{display:inline-flex;align-items:center}}\n\
.breadcrumb li+li::before{{content:\"/\";margin-right:.3rem;color:var(--muted)}}\n\
.breadcrumb a{{color:var(--prose);text-decoration:none}}\n\
.breadcrumb a:hover{{color:var(--ac-hi);text-decoration:underline}}\n\
.detail-hero{{display:flex;flex-direction:column;gap:.85rem;padding:clamp(1.25rem,3vw,2rem);margin:0 0 1.8rem;border:1px solid var(--bd);border-radius:var(--r-lg);background:linear-gradient(180deg,var(--elev) 0%,var(--panel) 100%);box-shadow:inset 0 1px 0 var(--spec),var(--sh-md)}}\n\
.detail-visual{{max-width:420px}}\n\
.detail-badges{{display:flex;flex-wrap:wrap;gap:.45rem;align-items:center}}\n\
.detail-title{{margin:0;font-size:clamp(1.75rem,4vw,2.55rem);line-height:1.12;letter-spacing:-.025em}}\n\
.detail-hero .lead{{margin:0;max-width:66ch}}\n\
.detail-hero .btn-row{{justify-content:flex-start;margin-top:.35rem}}\n\
.peer-taps{{display:flex;flex-wrap:wrap;align-items:center;gap:.45rem}}\n\
.peer-pill{{display:inline-flex;align-items:center;gap:.35rem;padding:.24rem .62rem;border-radius:var(--pill);border:1px solid var(--bd);background:var(--band);color:var(--prose);font-family:var(--mono);font-size:.76rem;font-weight:650;text-decoration:none;transition:border-color 140ms ease,color 140ms ease,background-color 140ms ease}}\n\
.peer-pill:hover{{border-color:var(--ac);color:var(--ink);background:var(--elev)}}\n\
.insight-panel{{border:1px solid var(--bd);border-radius:var(--r-md);background:var(--panel);overflow:hidden;margin:.85rem 0 1.8rem;box-shadow:var(--sh-md)}}\n\
.table-wrap{{overflow-x:auto}}\n\
.data-table{{width:100%;border-collapse:collapse;font-size:.84rem}}\n\
.data-table th,.data-table td{{padding:.55rem .8rem;border-bottom:1px solid var(--bd);text-align:left;vertical-align:top;color:var(--prose)}}\n\
.data-table th{{background:var(--elev);color:var(--muted);font-family:var(--mono);font-size:.74rem;text-transform:uppercase;letter-spacing:.06em;font-weight:750;white-space:nowrap}}\n\
.data-table tbody tr:last-child td{{border-bottom:none}}\n\
.data-table code{{font-size:.79rem;word-break:break-word}}\n\
.check-list{{margin:0;padding:1rem 1.25rem 1rem 2.35rem;display:flex;flex-direction:column;gap:.55rem;color:var(--prose);font-size:.9rem;line-height:1.5}}\n\
.check-list li{{padding-left:.2rem}}\n\
.listing-actions{{margin-top:.85rem;display:flex;flex-wrap:wrap;gap:.5rem}}\n\
.btn-sm{{min-height:34px;padding:0 .82rem;font-size:.82rem;border-radius:var(--pill)}}\n\
.mirror-list{{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:.4rem}}\n\
.mirror-list li{{display:flex;flex-wrap:wrap;align-items:center;gap:.45rem}}\n\
.source-panel{{border:1px solid var(--bd);border-radius:var(--r-md);background:var(--panel);overflow:hidden;margin:.85rem 0 1.8rem;box-shadow:var(--sh-md)}}\n\
.source-bar{{display:flex;flex-wrap:wrap;justify-content:space-between;gap:.5rem;padding:.58rem .95rem;background:var(--elev);border-bottom:1px solid var(--bd);font-family:var(--mono);font-size:.78rem;color:var(--muted)}}\n\
.source-code{{margin:0;padding:1rem 1.05rem;overflow-x:auto;max-height:34rem;font-family:var(--mono);font-size:.82rem;line-height:1.55;color:var(--prose);background:var(--band);white-space:pre}}\n\
.site-footer{{border-top:1px solid var(--bd);background:var(--band);margin-top:auto}}\n\
.footer-cols{{max-width:1280px;margin:0 auto;padding:2.4rem clamp(14px,3.4vw,24px) 1.7rem;display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:1.6rem}}\n\
.footer-col .footer-heading{{margin:0 0 .7rem;font-family:var(--mono);font-size:.73rem;text-transform:uppercase;letter-spacing:.1em;color:var(--ac-hi);font-weight:750}}\n\
.footer-col ul{{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:.44rem}}\n\
.footer-col a{{color:var(--muted);text-decoration:none;font-size:.87rem}}\n\
.footer-col a:hover{{color:var(--ink);text-decoration:underline}}\n\
.footer-bottom{{border-top:1px solid var(--bd)}}\n\
.footer-inner{{padding-block:1rem;display:flex;flex-wrap:wrap;justify-content:space-between;gap:.6rem;font-size:.8rem;color:var(--muted)}}\n\
.nowrap{{white-space:nowrap}}\n\
.morph-trigger{{display:inline-flex;align-items:center;justify-content:center;gap:.34rem;height:36px;padding:0 .66rem;border-radius:var(--srx-r-pill);border:1px solid var(--bd);background:var(--panel);color:var(--muted);font-family:var(--mono);font-size:.72rem;font-weight:700;cursor:pointer;white-space:nowrap;transition:background-color 140ms ease,color 140ms ease,border-color 140ms ease}}\n\
.morph-trigger:hover{{color:var(--ink);border-color:var(--bd-hi);background:var(--elev)}}\n\
.morph-trigger-dot{{width:6px;height:6px;border-radius:50%;background:var(--ac);flex-shrink:0}}\n\
.morph-trigger-val{{color:var(--ink)}}\n\
:root:has(#morph-auto:checked) .morph-trigger-val::after{{content:\"Auto\"}}\n\
:root:has(#morph-f0:checked) .morph-trigger-val::after{{content:\"F0\"}}\n\
:root:has(#morph-f1:checked) .morph-trigger-val::after{{content:\"F1\"}}\n\
:root:has(#morph-f2:checked) .morph-trigger-val::after{{content:\"F2\"}}\n\
:root:has(#morph-f3:checked) .morph-trigger-val::after{{content:\"F3\"}}\n\
:root:has(#morph-f4:checked) .morph-trigger-val::after{{content:\"F4\"}}\n\
.morph-popover{{width:min(360px,calc(100vw - 24px));margin:auto;padding:1rem 1.05rem;border:1px solid var(--bd-hi);border-radius:var(--srx-r-lg);background:var(--panel);color:var(--ink);box-shadow:var(--sh)}}\n\
.morph-popover::backdrop{{background:rgba(0,0,0,.45)}}\n\
.morph-slider{{position:relative;display:grid;grid-template-columns:repeat(6,minmax(0,1fr));align-items:center;height:40px;padding:4px;border-radius:var(--srx-r-pill);border:1px solid var(--bd);background:var(--band)}}\n\
.morph-thumb{{position:absolute;top:4px;bottom:4px;left:4px;width:calc((100% - 8px)/6);border-radius:var(--srx-r-pill);background:var(--cta-bg);pointer-events:none;transition:transform 180ms var(--ease)}}\n\
:root:has(#morph-auto:checked) .morph-thumb{{transform:translateX(0%)}}\n\
:root:has(#morph-f0:checked) .morph-thumb{{transform:translateX(100%)}}\n\
:root:has(#morph-f1:checked) .morph-thumb{{transform:translateX(200%)}}\n\
:root:has(#morph-f2:checked) .morph-thumb{{transform:translateX(300%)}}\n\
:root:has(#morph-f3:checked) .morph-thumb{{transform:translateX(400%)}}\n\
:root:has(#morph-f4:checked) .morph-thumb{{transform:translateX(500%)}}\n\
.morph-opt{{position:relative;z-index:1;display:inline-flex;align-items:center;justify-content:center;height:30px;border-radius:var(--srx-r-pill);background:transparent;font-family:var(--mono);font-size:.72rem;font-weight:700;color:var(--muted);cursor:pointer;white-space:nowrap;transition:color 140ms ease}}\n\
.morph-opt:hover{{color:var(--ink)}}\n\
:root:has(#morph-auto:checked) .morph-opt[for=\"morph-auto\"],:root:has(#morph-f0:checked) .morph-opt[for=\"morph-f0\"],:root:has(#morph-f1:checked) .morph-opt[for=\"morph-f1\"],:root:has(#morph-f2:checked) .morph-opt[for=\"morph-f2\"],:root:has(#morph-f3:checked) .morph-opt[for=\"morph-f3\"],:root:has(#morph-f4:checked) .morph-opt[for=\"morph-f4\"]{{color:var(--cta-ink)}}\n\
:root:has(#morph-auto:focus-visible) .morph-opt[for=\"morph-auto\"],:root:has(#morph-f0:focus-visible) .morph-opt[for=\"morph-f0\"],:root:has(#morph-f1:focus-visible) .morph-opt[for=\"morph-f1\"],:root:has(#morph-f2:focus-visible) .morph-opt[for=\"morph-f2\"],:root:has(#morph-f3:focus-visible) .morph-opt[for=\"morph-f3\"],:root:has(#morph-f4:focus-visible) .morph-opt[for=\"morph-f4\"]{{outline:2px solid var(--focus);outline-offset:2px}}\n\
.morph-caption{{margin:.7rem 0 0;font-size:.8rem;line-height:1.45;color:var(--muted)}}\n\
.morph-cap{{display:none}}\n\
:root:has(#morph-auto:checked) .morph-cap--auto,:root:has(#morph-f0:checked) .morph-cap--f0,:root:has(#morph-f1:checked) .morph-cap--f1,:root:has(#morph-f2:checked) .morph-cap--f2,:root:has(#morph-f3:checked) .morph-cap--f3,:root:has(#morph-f4:checked) .morph-cap--f4{{display:inline}}\n\
.morph-pop-link{{display:inline-block;margin-top:.75rem;font-size:.82rem;font-weight:650;color:var(--ac-hi);text-decoration:none}}\n\
.morph-pop-link:hover{{text-decoration:underline}}\n\
:root:has(#morph-f0:checked){{--r-xs:0px;--r-sm:0px;--r-md:0px;--r-lg:0px;--pill:0px;--srx-r-xs:0px;--srx-r-sm:0px;--srx-r-md:0px;--srx-r-lg:0px;--srx-r-pill:0px}}\n\
:root:has(#morph-f0:checked) *,:root:has(#morph-f0:checked) *::before,:root:has(#morph-f0:checked) *::after{{animation:none!important;transition:none!important}}\n\
:root:has(#morph-f0:checked) body,:root:has(#morph-f0:checked) h1,:root:has(#morph-f0:checked) h2,:root:has(#morph-f0:checked) h3,:root:has(#morph-f0:checked) .btn,:root:has(#morph-f0:checked) .nav-primary a,:root:has(#morph-f0:checked) .status-pill{{font-family:var(--mono)}}\n\
:root:has(#morph-f0:checked) .gradient-text{{background:none;-webkit-background-clip:border-box;background-clip:border-box;-webkit-text-fill-color:currentColor;color:var(--ink)}}\n\
:root:has(#morph-f0:checked) .page-backdrop,:root:has(#morph-f0:checked) .read-progress,:root:has(#morph-f0:checked) .forge-beam::before{{display:none;animation:none}}\n\
:root:has(#morph-f0:checked) .site-header{{border-bottom:2px solid var(--bd-hi)}}\n\
:root:has(#morph-f0:checked) .pkg-card,:root:has(#morph-f0:checked) .panel,:root:has(#morph-f0:checked) .ops-card,:root:has(#morph-f0:checked) .meta-chip,:root:has(#morph-f0:checked) .endpoint-chip,:root:has(#morph-f0:checked) .nx-bento-card,:root:has(#morph-f0:checked) .nx-stepper,:root:has(#morph-f0:checked) .nx-compare,:root:has(#morph-f0:checked) .nx-gauge-card,:root:has(#morph-f0:checked) .nx-island{{background:var(--bg);border:1px dashed var(--bd-hi);box-shadow:none}}\n\
:root:has(#morph-f0:checked) .btn-primary{{box-shadow:none;border:1px solid var(--ac)}}\n\
:root:has(#morph-f0:checked) .morph-trigger-dot{{border-radius:0;background:var(--muted)}}\n\
:root:has(#morph-f1:checked){{--r-sm:2px;--r-md:3px;--r-lg:4px;--pill:4px;--srx-r-sm:2px;--srx-r-md:3px;--srx-r-lg:4px;--srx-r-pill:4px}}\n\
:root:has(#morph-f1:checked) .gradient-text{{background:none;-webkit-background-clip:border-box;background-clip:border-box;-webkit-text-fill-color:currentColor;color:var(--ink)}}\n\
:root:has(#morph-f1:checked) .page-backdrop,:root:has(#morph-f1:checked) .read-progress,:root:has(#morph-f1:checked) .forge-beam::before{{display:none;animation:none}}\n\
:root:has(#morph-f1:checked) .pkg-card,:root:has(#morph-f1:checked) .panel,:root:has(#morph-f1:checked) .ops-card,:root:has(#morph-f1:checked) .nx-bento-card,:root:has(#morph-f1:checked) .nx-stepper,:root:has(#morph-f1:checked) .nx-compare,:root:has(#morph-f1:checked) .nx-gauge-card,:root:has(#morph-f1:checked) .nx-island{{background:var(--band);border:1px solid var(--bd);box-shadow:none}}\n\
:root:has(#morph-f2:checked) .page-backdrop::before,:root:has(#morph-f2:checked) .forge-beam::before{{display:none;animation:none}}\n\
:root:has(#morph-f2:checked) .pkg-card,:root:has(#morph-f2:checked) .panel,:root:has(#morph-f2:checked) .ops-card,:root:has(#morph-f2:checked) .nx-bento-card,:root:has(#morph-f2:checked) .nx-stepper,:root:has(#morph-f2:checked) .nx-compare,:root:has(#morph-f2:checked) .nx-gauge-card,:root:has(#morph-f2:checked) .nx-island{{background:var(--panel);border:1px solid var(--bd-hi);box-shadow:none}}\n\
:root:has(#morph-f3:checked) .page-backdrop::before{{opacity:.55}}\n\
:root:has(#morph-f3:checked) .forge-beam::before{{opacity:.55;animation:none}}\n\
:root:has(#morph-f4:checked) .page-backdrop::before{{opacity:1;height:880px;filter:saturate(165%) brightness(1.18)}}\n\
@supports(backdrop-filter:blur(1px)){{:root:has(#morph-f4:checked) .site-header{{-webkit-backdrop-filter:blur(24px) saturate(190%);backdrop-filter:blur(24px) saturate(190%);background:color-mix(in srgb,var(--hdr) 92%,transparent)}}:root:has(#morph-f4:checked) .pkg-card,:root:has(#morph-f4:checked) .panel,:root:has(#morph-f4:checked) .nx-bento-card,:root:has(#morph-f4:checked) .nx-stepper,:root:has(#morph-f4:checked) .nx-compare,:root:has(#morph-f4:checked) .nx-gauge-card,:root:has(#morph-f4:checked) .nx-island{{-webkit-backdrop-filter:blur(14px) saturate(150%);backdrop-filter:blur(14px) saturate(150%)}}}}\n\
@media(max-width:560px){{.mode-switch,.cvd-toggle:not(.mobile-cvd-btn),.nav-pill-hide{{display:none}}.meta-grid{{grid-template-columns:1fr}}}}\n",
        // Dark variables
        p.d_canvas,
        p.d_band,
        p.d_panel,
        p.d_elev,
        p.d_overlay,
        p.d_canvas,
        p.d_ink,
        p.d_prose,
        p.d_muted,
        p.d_border,
        p.d_border_strong,
        p.d_specular,
        p.d_grid,
        p.d_accent,
        p.d_accent_hi,
        p.d_accent_deep,
        p.d_accent_ink,
        p.d_accent_soft,
        p.d_accent_glow,
        p.d_cta_bg,
        p.d_cta_ink,
        p.d_cta_hover,
        p.d_grad_mid,
        p.d_focus,
        p.d_pass,
        p.d_warn,
        p.d_fail,
        p.d_info,
        p.d_aura_1,
        p.d_aura_2,
        // Light explicit variables
        p.l_canvas,
        p.l_band,
        p.l_panel,
        p.l_elev,
        p.l_overlay,
        p.l_canvas,
        p.l_ink,
        p.l_prose,
        p.l_muted,
        p.l_border,
        p.l_border_strong,
        p.l_specular,
        p.l_grid,
        p.l_accent,
        p.l_accent_hi,
        p.l_accent_deep,
        p.l_accent_ink,
        p.l_accent_soft,
        p.l_accent_glow,
        p.l_cta_bg,
        p.l_cta_ink,
        p.l_cta_hover,
        p.l_grad_mid,
        p.l_focus,
        p.l_pass,
        p.l_warn,
        p.l_fail,
        p.l_info,
        // Auto-light variables
        p.l_canvas,
        p.l_band,
        p.l_panel,
        p.l_elev,
        p.l_overlay,
        p.l_canvas,
        p.l_ink,
        p.l_prose,
        p.l_muted,
        p.l_border,
        p.l_border_strong,
        p.l_specular,
        p.l_grid,
        p.l_accent,
        p.l_accent_hi,
        p.l_accent_deep,
        p.l_accent_ink,
        p.l_accent_soft,
        p.l_accent_glow,
        p.l_cta_bg,
        p.l_cta_ink,
        p.l_cta_hover,
        p.l_grad_mid,
        p.l_focus,
        p.l_pass,
        p.l_warn,
        p.l_fail,
        p.l_info,
    );
    css.push('\n');
    for i in 0..16 {
        css.push_str(&format!(
            ".catalog-scope:has(#flt-s{i}:checked) label[for=\"flt-s{i}\"]{{background:var(--ac-soft);border-color:var(--bd-hi);color:var(--ac-hi)}}\n\
.catalog-scope:has(#flt-s{i}:checked) label[for=\"flt-s{i}\"] .facet-count{{background:var(--ac);color:var(--ac-ink)}}\n\
.catalog-scope:has(#flt-s{i}:focus-visible) label[for=\"flt-s{i}\"]{{outline:2px solid var(--focus);outline-offset:2px}}\n\
.catalog-scope:has(#flt-s{i}:checked) .pkg-card:not([data-fslot=\"{i}\"]){{display:none}}\n"
        ));
    }
    css.push_str(NX_CSS);
    if !font_css.is_empty() {
        let mut combined = String::with_capacity(font_css.len() + css.len() + 1);
        combined.push_str(font_css);
        if !font_css.ends_with('\n') {
            combined.push('\n');
        }
        combined.push_str(&css);
        return combined;
    }
    css
}

fn brand_mark_inner(brand: HubBrand, id_prefix: &str) -> String {
    match brand {
        HubBrand::Sharbh => format!(
            "<defs>\
<linearGradient id=\"{id_prefix}-bg\" x1=\"0%\" y1=\"0%\" x2=\"0%\" y2=\"100%\"><stop offset=\"0%\" stop-color=\"#161D29\"/><stop offset=\"100%\" stop-color=\"#070A0F\"/></linearGradient>\
<linearGradient id=\"{id_prefix}-rim\" x1=\"0%\" y1=\"0%\" x2=\"0%\" y2=\"100%\"><stop offset=\"0%\" stop-color=\"#64748B\" stop-opacity=\".65\"/><stop offset=\"35%\" stop-color=\"#30363D\" stop-opacity=\".7\"/><stop offset=\"100%\" stop-color=\"#1E293B\" stop-opacity=\".5\"/></linearGradient>\
<radialGradient id=\"{id_prefix}-gl\" cx=\"35%\" cy=\"46%\" r=\"48%\"><stop offset=\"0%\" stop-color=\"#16A34A\" stop-opacity=\".22\"/><stop offset=\"100%\" stop-color=\"#070A0F\" stop-opacity=\"0\"/></radialGradient>\
<radialGradient id=\"{id_prefix}-gr\" cx=\"65%\" cy=\"46%\" r=\"48%\"><stop offset=\"0%\" stop-color=\"#38BDF8\" stop-opacity=\".22\"/><stop offset=\"100%\" stop-color=\"#070A0F\" stop-opacity=\"0\"/></radialGradient>\
<linearGradient id=\"{id_prefix}-bl\" x1=\"15%\" y1=\"0%\" x2=\"90%\" y2=\"100%\"><stop offset=\"0%\" stop-color=\"#86EFAC\"/><stop offset=\"48%\" stop-color=\"#16A34A\"/><stop offset=\"100%\" stop-color=\"#15803D\"/></linearGradient>\
<linearGradient id=\"{id_prefix}-br\" x1=\"85%\" y1=\"0%\" x2=\"10%\" y2=\"100%\"><stop offset=\"0%\" stop-color=\"#7DD3FC\"/><stop offset=\"48%\" stop-color=\"#38BDF8\"/><stop offset=\"100%\" stop-color=\"#0369A1\"/></linearGradient>\
<linearGradient id=\"{id_prefix}-st\" x1=\"0%\" y1=\"0%\" x2=\"0%\" y2=\"100%\"><stop offset=\"0%\" stop-color=\"#FFFFFF\"/><stop offset=\"55%\" stop-color=\"#E2E8F0\"/><stop offset=\"100%\" stop-color=\"#64748B\"/></linearGradient>\
</defs>\
<rect x=\"12\" y=\"12\" width=\"232\" height=\"232\" rx=\"54\" fill=\"url(#{id_prefix}-bg)\" stroke=\"url(#{id_prefix}-rim)\" stroke-width=\"2\"/>\
<rect x=\"16\" y=\"16\" width=\"224\" height=\"224\" rx=\"50\" fill=\"url(#{id_prefix}-gl)\"/>\
<rect x=\"16\" y=\"16\" width=\"224\" height=\"224\" rx=\"50\" fill=\"url(#{id_prefix}-gr)\"/>\
<path d=\"M66 15 H190\" stroke=\"#94A3B8\" stroke-opacity=\".34\" stroke-width=\"1.5\" stroke-linecap=\"round\"/>\
<g><path d=\"M106 146 C82 126 60 104 42 78 C54 114 74 142 100 160 Z\" fill=\"url(#{id_prefix}-bl)\"/>\
<path d=\"M104 166 C80 154 62 138 50 120 C62 148 80 170 104 180 Z\" fill=\"url(#{id_prefix}-bl)\" opacity=\".88\"/>\
<path d=\"M108 186 C92 180 78 171 68 159 C78 179 92 192 110 198 Z\" fill=\"url(#{id_prefix}-bl)\" opacity=\".72\"/>\
<path d=\"M150 146 C174 126 196 104 214 78 C202 114 182 142 156 160 Z\" fill=\"url(#{id_prefix}-br)\"/>\
<path d=\"M152 166 C176 154 194 138 206 120 C194 148 176 170 152 180 Z\" fill=\"url(#{id_prefix}-br)\" opacity=\".88\"/>\
<path d=\"M148 186 C164 180 178 171 188 159 C178 179 164 192 146 198 Z\" fill=\"url(#{id_prefix}-br)\" opacity=\".72\"/></g>\
<g fill=\"url(#{id_prefix}-st)\">\
<path d=\"M128 34 L137 68 L131.5 64 L131.5 198 L128 218 L124.5 198 L124.5 64 L119 68 Z\"/>\
<path d=\"M124 114 C106 114 96 104 94 86 L92 64 L103 82 C104 98 111 106 124 106 Z\"/>\
<path d=\"M132 114 C150 114 160 104 162 86 L164 64 L153 82 C152 98 145 106 132 106 Z\"/>\
<rect x=\"119\" y=\"106\" width=\"18\" height=\"6\" rx=\"3\"/></g>\
<path d=\"M100 134 C104 154 114 165 128 165 C142 165 152 154 156 134 C155 158 144 173 128 173 C112 173 101 158 100 134 Z\" fill=\"#FFFFFF\"/>"
        ),
        HubBrand::Shulni => format!(
            "<defs>\
<linearGradient id=\"{id_prefix}-bg\" x1=\"0%\" y1=\"0%\" x2=\"0%\" y2=\"100%\"><stop offset=\"0%\" stop-color=\"#0B241A\"/><stop offset=\"100%\" stop-color=\"#05130D\"/></linearGradient>\
<linearGradient id=\"{id_prefix}-rim\" x1=\"0%\" y1=\"0%\" x2=\"0%\" y2=\"100%\"><stop offset=\"0%\" stop-color=\"#6EE7B7\" stop-opacity=\".72\"/><stop offset=\"50%\" stop-color=\"#047857\" stop-opacity=\".75\"/><stop offset=\"100%\" stop-color=\"#0B241A\" stop-opacity=\".65\"/></linearGradient>\
<radialGradient id=\"{id_prefix}-gl\" cx=\"50%\" cy=\"48%\" r=\"46%\"><stop offset=\"0%\" stop-color=\"#10B981\" stop-opacity=\".24\"/><stop offset=\"100%\" stop-color=\"#05130D\" stop-opacity=\"0\"/></radialGradient>\
<linearGradient id=\"{id_prefix}-w\" x1=\"15%\" y1=\"0%\" x2=\"90%\" y2=\"100%\"><stop offset=\"0%\" stop-color=\"#A7F3D0\"/><stop offset=\"46%\" stop-color=\"#10B981\"/><stop offset=\"100%\" stop-color=\"#047857\"/></linearGradient>\
<linearGradient id=\"{id_prefix}-st\" x1=\"0%\" y1=\"0%\" x2=\"0%\" y2=\"100%\"><stop offset=\"0%\" stop-color=\"#FFFFFF\"/><stop offset=\"55%\" stop-color=\"#E2E8F0\"/><stop offset=\"100%\" stop-color=\"#64748B\"/></linearGradient>\
</defs>\
<rect x=\"12\" y=\"12\" width=\"232\" height=\"232\" rx=\"54\" fill=\"url(#{id_prefix}-bg)\" stroke=\"url(#{id_prefix}-rim)\" stroke-width=\"2\"/>\
<rect x=\"16\" y=\"16\" width=\"224\" height=\"224\" rx=\"50\" fill=\"url(#{id_prefix}-gl)\"/>\
<path d=\"M66 15 H190\" stroke=\"#6EE7B7\" stroke-opacity=\".42\" stroke-width=\"1.5\" stroke-linecap=\"round\"/>\
<g fill=\"url(#{id_prefix}-w)\"><path d=\"M126 142 C100 120 76 96 58 68 C70 108 92 138 120 158 Z\"/><path d=\"M124 166 C98 152 78 134 66 114 C78 144 98 168 124 180 Z\" opacity=\".90\"/></g>\
<g fill=\"url(#{id_prefix}-st)\"><path d=\"M148 34 L158 68 L151.5 64 L151.5 198 L148 218 L144.5 198 L144.5 64 L138 68 Z\"/>\
<path d=\"M152 114 C172 114 184 102 186 82 L188 58 L175 78 C174 96 166 106 152 106 Z\"/><rect x=\"137\" y=\"106\" width=\"22\" height=\"6\" rx=\"3\"/></g>\
<path d=\"M116 134 C120 156 132 169 148 169 C164 169 176 156 180 134 C179 160 166 177 148 177 C130 177 117 160 116 134 Z\" fill=\"#FFFFFF\" stroke=\"#34D399\" stroke-opacity=\".55\" stroke-width=\"1\"/>"
        ),
        HubBrand::Prangri => format!(
            "<defs>\
<linearGradient id=\"{id_prefix}-bg\" x1=\"0%\" y1=\"0%\" x2=\"0%\" y2=\"100%\"><stop offset=\"0%\" stop-color=\"#0B2435\"/><stop offset=\"100%\" stop-color=\"#051925\"/></linearGradient>\
<linearGradient id=\"{id_prefix}-rim\" x1=\"0%\" y1=\"0%\" x2=\"0%\" y2=\"100%\"><stop offset=\"0%\" stop-color=\"#7DD3FC\" stop-opacity=\".72\"/><stop offset=\"50%\" stop-color=\"#1D4ED8\" stop-opacity=\".75\"/><stop offset=\"100%\" stop-color=\"#0B2435\" stop-opacity=\".65\"/></linearGradient>\
<radialGradient id=\"{id_prefix}-gl\" cx=\"50%\" cy=\"48%\" r=\"46%\"><stop offset=\"0%\" stop-color=\"#38BDF8\" stop-opacity=\".22\"/><stop offset=\"100%\" stop-color=\"#051925\" stop-opacity=\"0\"/></radialGradient>\
<linearGradient id=\"{id_prefix}-w\" x1=\"85%\" y1=\"0%\" x2=\"10%\" y2=\"100%\"><stop offset=\"0%\" stop-color=\"#BAE6FD\"/><stop offset=\"46%\" stop-color=\"#38BDF8\"/><stop offset=\"100%\" stop-color=\"#1D4ED8\"/></linearGradient>\
<linearGradient id=\"{id_prefix}-st\" x1=\"0%\" y1=\"0%\" x2=\"0%\" y2=\"100%\"><stop offset=\"0%\" stop-color=\"#FFFFFF\"/><stop offset=\"55%\" stop-color=\"#E2E8F0\"/><stop offset=\"100%\" stop-color=\"#6C7F8A\"/></linearGradient>\
<linearGradient id=\"{id_prefix}-sp\" x1=\"0%\" y1=\"0%\" x2=\"0%\" y2=\"100%\"><stop offset=\"0%\" stop-color=\"#7DD3FC\"/><stop offset=\"50%\" stop-color=\"#2563EB\"/><stop offset=\"100%\" stop-color=\"#1E3A8A\"/></linearGradient>\
</defs>\
<rect x=\"12\" y=\"12\" width=\"232\" height=\"232\" rx=\"54\" fill=\"url(#{id_prefix}-bg)\" stroke=\"url(#{id_prefix}-rim)\" stroke-width=\"2\"/>\
<rect x=\"16\" y=\"16\" width=\"224\" height=\"224\" rx=\"50\" fill=\"url(#{id_prefix}-gl)\"/>\
<path d=\"M66 15 H190\" stroke=\"#7DD3FC\" stroke-opacity=\".42\" stroke-width=\"1.5\" stroke-linecap=\"round\"/>\
<g fill=\"url(#{id_prefix}-w)\"><path d=\"M130 142 C156 120 180 96 198 68 C186 108 164 138 136 158 Z\"/><path d=\"M132 166 C158 152 178 134 190 114 C178 144 158 168 132 180 Z\" opacity=\".90\"/></g>\
<g fill=\"url(#{id_prefix}-st)\"><path d=\"M111.5 96 L111.5 198 L108 218 L104.5 198 L104.5 96 Z\"/>\
<path d=\"M108 36 L136 52 L130 92 L108 112 L86 92 L80 52 Z\"/><rect x=\"97\" y=\"114\" width=\"22\" height=\"6\" rx=\"3\"/></g>\
<path d=\"M108 46 L127 57 L122.5 87 L108 101 L93.5 87 L89 57 Z\" fill=\"#051925\"/>\
<path d=\"M108 58 L118 73 L108 88 L98 73 Z\" fill=\"url(#{id_prefix}-sp)\"/>\
<path d=\"M76 134 C80 156 92 169 108 169 C124 169 136 156 140 134 C139 160 126 177 108 177 C90 177 77 160 76 134 Z\" fill=\"#FFFFFF\"/>"
        ),
    }
}

/// Sculpted inline SVG brand mark matching `brand/assets/mark.svg` across all 3 Trinity repos.
/// `id_prefix` prevents gradient ID collisions when rendered in both header and hero.
pub fn brand_mark_svg(brand: HubBrand, id_prefix: &str, class_name: &str, size: u32) -> String {
    let safe_prefix = sanitize_svg_id_prefix(id_prefix);
    let safe_class = sanitize_css_class_list(class_name);
    format!(
        "<svg class=\"{safe_class}\" viewBox=\"0 0 256 256\" width=\"{size}\" height=\"{size}\" role=\"img\" aria-hidden=\"true\">{}</svg>",
        brand_mark_inner(brand, &safe_prefix),
    )
}

/// Standalone XML-valid SVG brand favicon emitted at `/mark.svg`.
pub fn brand_favicon_svg(brand: HubBrand) -> String {
    format!(
        "<svg xmlns=\"http://www.w3.org/2000/svg\" viewBox=\"0 0 256 256\" width=\"256\" height=\"256\">{}</svg>\n",
        brand_mark_inner(brand, "fav"),
    )
}

/// Renders an inline icon chip for skill, Cedar policy, and WASI plugin cards.
pub fn class_icon_chip(class_slug: &str) -> &'static str {
    match class_slug {
        "cedar_policy_pack" => {
            "<span class=\"icon-chip icon-chip--ok\" aria-hidden=\"true\"><svg class=\"icon--lg\" viewBox=\"0 0 24 24\" width=\"18\" height=\"18\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.85\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z\"/><path d=\"m9 12 2 2 4-4\"/></svg></span>"
        }
        "skill" => {
            "<span class=\"icon-chip icon-chip--info\" aria-hidden=\"true\"><svg class=\"icon--lg\" viewBox=\"0 0 24 24\" width=\"18\" height=\"18\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.85\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><path d=\"M12 7v14\"/><path d=\"M3 18a1 1 0 0 1-1-1V4a1 1 0 0 1 1-1h5a4 4 0 0 1 4 4 4 4 0 0 1 4-4h5a1 1 0 0 1 1 1v13a1 1 0 0 1-1 1h-6a3 3 0 0 0-3 3 3 3 0 0 0-3-3z\"/></svg></span>"
        }
        "theme" => {
            "<span class=\"icon-chip\" aria-hidden=\"true\"><svg class=\"icon--lg\" viewBox=\"0 0 24 24\" width=\"18\" height=\"18\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.85\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><circle cx=\"13.5\" cy=\"6.5\" r=\".5\"/><circle cx=\"17.5\" cy=\"10.5\" r=\".5\"/><circle cx=\"8.5\" cy=\"7.5\" r=\".5\"/><circle cx=\"6.5\" cy=\"12.5\" r=\".5\"/><path d=\"M12 2C6.5 2 2 6.5 2 12s4.5 10 10 10c.926 0 1.648-.746 1.648-1.688 0-.437-.18-.835-.437-1.125-.29-.289-.438-.652-.438-1.125a1.64 1.64 0 0 1 1.668-1.668h1.996c3.051 0 5.555-2.503 5.555-5.554C21.965 6.012 17.461 2 12 2z\"/></svg></span>"
        }
        _ => {
            "<span class=\"icon-chip\" aria-hidden=\"true\"><svg class=\"icon--lg\" viewBox=\"0 0 24 24\" width=\"18\" height=\"18\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.85\" stroke-linecap=\"round\" stroke-linejoin=\"round\"><rect x=\"4\" y=\"4\" width=\"16\" height=\"16\" rx=\"2\"/><path d=\"M9 9h6v6H9z\"/></svg></span>"
        }
    }
}

/// Renders a 5-swatch palette preview bar for known Trinity theme listings (zero inline `style=`).
pub fn theme_swatch_bar(id: &str) -> Option<String> {
    let slug = id.strip_prefix("themes/")?;
    let valid = matches!(
        slug,
        "sharbh"
            | "shulni"
            | "prangri"
            | "aranya"
            | "contrast"
            | "nalanda"
            | "patra"
            | "sandhya"
            | "shunya"
            | "sutra"
            | "yantra"
    );
    if !valid {
        return None;
    }
    Some(format!(
        "<div class=\"swatch-bar sw--{slug}\" aria-hidden=\"true\"><span class=\"sw-a\"></span><span class=\"sw-b\"></span><span class=\"sw-c\"></span><span class=\"sw-d\"></span><span class=\"sw-e\"></span></div>"
    ))
}

/// Renders the animated `.forge-beam` terminal verification preview box matching `sharbh.dev`.
pub fn render_terminal_stage(label: &str, lines: &[(&str, &str)]) -> String {
    let mut body = String::new();
    for (cls, text) in lines {
        let safe_cls = sanitize_css_class_list(cls);
        if safe_cls.is_empty() {
            body.push_str(&format!(
                "<span class=\"tc-line\">{}</span>",
                escape_html(text)
            ));
        } else {
            body.push_str(&format!(
                "<span class=\"tc-line {safe_cls}\">{}</span>",
                escape_html(text)
            ));
        }
    }
    format!(
        "<div class=\"apple-hero-stage\"><div class=\"forge-beam\"><div class=\"ade-stage\">\
<div class=\"ade-topbar\"><div class=\"ade-dots\" aria-hidden=\"true\"><span class=\"ade-dot ade-dot--r\"></span><span class=\"ade-dot ade-dot--y\"></span><span class=\"ade-dot ade-dot--g\"></span></div>\
<span class=\"ade-label\">{}</span></div>\
<div class=\"term-cinema\">{body}<span class=\"tc-line tc-dim\">$ <span class=\"prompt-cursor\" aria-hidden=\"true\"></span></span></div>\
</div></div></div>",
        escape_html(label),
    )
}

/// Renders the zero-JS inline Trinity tap switcher links for `hub.*` and `market.*` catalog bars.
pub fn render_trinity_tap_switcher(active: HubBrand, mode: SiteMode) -> String {
    let mut out = String::from("<nav class=\"tap-switcher\" aria-label=\"Trinity taps\">");
    for b in HubBrand::ALL {
        let label = match b {
            HubBrand::Sharbh => "Sharbh (hub)",
            HubBrand::Shulni => "Shulni",
            HubBrand::Prangri => "Prangri",
        };
        let current = if b == active {
            " aria-current=\"page\""
        } else {
            ""
        };
        out.push_str(&format!(
            "<a class=\"tap-pill\" href=\"{}\"{current}>{label}</a>",
            b.origin_url(mode),
        ));
    }
    out.push_str("</nav>");
    out
}

/// Renders the compact single-band catalog header bar shared by `hub.*`, `market.*`, and shard pages.
pub fn render_catalog_bar(
    title: &str,
    subtitle: &str,
    meta_html: &str,
    controls_html: &str,
) -> String {
    let controls = if controls_html.is_empty() {
        String::new()
    } else {
        format!("\n{controls_html}")
    };
    format!(
        "<header class=\"catalog-bar\">\n\
<div class=\"catalog-bar-top\">\
<div class=\"catalog-bar-title\"><h1>{}</h1><p class=\"catalog-sub\">{}</p></div>\
<div class=\"catalog-meta\">{meta_html}</div>\
</div>{controls}\n\
</header>\n",
        escape_html(title),
        escape_html(subtitle),
    )
}

pub const ICON_ARROW_RIGHT: &str = "<svg class=\"icon--sm arrow-glide\" viewBox=\"0 0 24 24\" width=\"15\" height=\"15\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><path d=\"M5 12h14\"/><path d=\"m12 5 7 7-7 7\"/></svg>";
const ICON_SUN: &str = "<svg class=\"icon\" viewBox=\"0 0 24 24\" width=\"16\" height=\"16\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><circle cx=\"12\" cy=\"12\" r=\"4\"/><path d=\"M12 3v2M12 19v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M3 12h2M19 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4\"/></svg>";
const ICON_AUTO: &str = "<svg class=\"icon\" viewBox=\"0 0 24 24\" width=\"16\" height=\"16\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><path d=\"M12 4v16M12 8a4 4 0 0 0 0 8M4 12h2M12 7a5 5 0 0 1 7 6\"/></svg>";
const ICON_MOON: &str = "<svg class=\"icon\" viewBox=\"0 0 24 24\" width=\"16\" height=\"16\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><path d=\"M19 14a7 7 0 1 1-9-9 5.5 5.5 0 0 0 9 9Z\"/></svg>";
const ICON_EYE: &str = "<svg class=\"icon\" viewBox=\"0 0 24 24\" width=\"16\" height=\"16\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><path d=\"M2 12s3.8-7 10-7 10 7 10 7-3.8 7-10 7-10-7-10-7Z\"/><circle cx=\"12\" cy=\"12\" r=\"3\"/></svg>";
const ICON_REPO: &str = "<svg class=\"icon\" viewBox=\"0 0 24 24\" width=\"16\" height=\"16\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><circle cx=\"12\" cy=\"12\" r=\"9\"/><path d=\"M9 8v8M9 14a4 4 0 0 0 6-4\"/></svg>";

/// Metadata passed to the shared Trinity Foundry HTML5 page shell.
pub struct FoundryPage<'a> {
    pub brand: HubBrand,
    pub mode: SiteMode,
    pub title: &'a str,
    pub description: &'a str,
    pub canonical: &'a str,
    pub css_href: &'a str,
    pub body_html: &'a str,
    pub pill_label: &'a str,
    pub pill_ok: bool,
}

fn current_attr(active: bool) -> &'static str {
    if active { " aria-current=\"page\"" } else { "" }
}

/// Wraps body HTML in the full Trinity Foundry header, scroll progress bar, mode switch, CVD toggle, mobile drawer, and 4-column footer.
pub fn render_foundry_page(page: &FoundryPage<'_>) -> String {
    let p = palette(page.brand);
    let name = page.brand.display_name();
    let upper = name.to_ascii_uppercase();
    let mark = brand_mark_img("brand-mark", 30);
    let showcase_url = brand_showcase_url(page.brand);
    let pill_cls = if page.pill_ok {
        "status-pill status-pill--accent nav-pill-hide"
    } else {
        "status-pill nav-pill-hide"
    };
    let nav_links = format!(
        "<a href=\"{}\" rel=\"noopener noreferrer\">Website</a>\
<a href=\"{}\"{}>Hub</a>\
<a href=\"{}\"{}>Market</a>\
<a href=\"{}\"{}>App</a>\
<a href=\"{}\" rel=\"noopener noreferrer\">Investors</a>",
        page.brand.website_url(),
        page.brand.hub_url(),
        current_attr(page.mode == SiteMode::Hub),
        page.brand.market_url(),
        current_attr(page.mode == SiteMode::Market),
        page.brand.app_url(),
        current_attr(page.mode == SiteMode::App),
        page.brand.investors_url(),
    );
    let mut mobile_links = nav_links.clone();
    for other in HubBrand::ALL {
        if other != page.brand {
            mobile_links.push_str(&format!(
                "<a href=\"{}\" rel=\"noopener noreferrer\">{} Website</a>\
<a href=\"{}\" rel=\"noopener noreferrer\">{} Market</a>",
                other.website_url(),
                other.display_name(),
                other.market_url(),
                other.display_name(),
            ));
        }
    }
    mobile_links.push_str(&format!(
        "<a href=\"{}\" rel=\"noopener noreferrer\">GitHub Source</a>",
        page.brand.repo_url()
    ));

    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n\
<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n\
<meta name=\"color-scheme\" content=\"dark light\">\n\
<meta name=\"theme-color\" media=\"(prefers-color-scheme: dark)\" content=\"{}\">\n\
<meta name=\"theme-color\" media=\"(prefers-color-scheme: light)\" content=\"{}\">\n\
<title>{}</title>\n\
<meta name=\"description\" content=\"{}\">\n\
<link rel=\"canonical\" href=\"{}\">\n\
<meta property=\"og:site_name\" content=\"{name}\">\n\
<meta property=\"og:title\" content=\"{}\">\n\
<meta property=\"og:description\" content=\"{}\">\n\
<meta property=\"og:url\" content=\"{}\">\n\
<meta property=\"og:type\" content=\"website\">\n\
<meta property=\"og:image\" content=\"{}assets/brand/social-banner.jpg\">\n\
<meta property=\"og:image:width\" content=\"1200\">\n\
<meta property=\"og:image:height\" content=\"630\">\n\
<meta property=\"og:image:alt\" content=\"{}\">\n\
<meta name=\"twitter:card\" content=\"summary_large_image\">\n\
<meta name=\"twitter:image\" content=\"{}assets/brand/social-banner.jpg\">\n\
<link rel=\"icon\" type=\"image/svg+xml\" href=\"/mark.svg\">\n\
<link rel=\"alternate\" type=\"application/atom+xml\" title=\"{name} Signed Catalog Feed\" href=\"/feed.xml\">\n\
<link rel=\"stylesheet\" href=\"{}\">\n\
</head>\n<body class=\"surface-flagship\">\n\
<a class=\"skip-link\" href=\"#content\">Skip to content</a>\n\
<input class=\"theme-radio\" type=\"radio\" name=\"hub-theme\" id=\"theme-light\">\
<input class=\"theme-radio\" type=\"radio\" name=\"hub-theme\" id=\"theme-auto\" checked>\
<input class=\"theme-radio\" type=\"radio\" name=\"hub-theme\" id=\"theme-dark\">\
<input class=\"theme-radio\" type=\"checkbox\" id=\"cvd-safe\">\n\
<input class=\"morph-radio\" type=\"radio\" name=\"hub-morph\" id=\"morph-auto\" checked>\
<input class=\"morph-radio\" type=\"radio\" name=\"hub-morph\" id=\"morph-f0\">\
<input class=\"morph-radio\" type=\"radio\" name=\"hub-morph\" id=\"morph-f1\">\
<input class=\"morph-radio\" type=\"radio\" name=\"hub-morph\" id=\"morph-f2\">\
<input class=\"morph-radio\" type=\"radio\" name=\"hub-morph\" id=\"morph-f3\">\
<input class=\"morph-radio\" type=\"radio\" name=\"hub-morph\" id=\"morph-f4\">\n\
<div class=\"page-backdrop\" aria-hidden=\"true\"></div>\n\
<header class=\"site-header\"><div class=\"header-inner\">\n\
<a class=\"brand-link\" href=\"{}\">{mark}<span>{upper}</span><span class=\"{pill_cls}\">{}</span></a>\n\
<nav class=\"nav-primary\" aria-label=\"Primary\">{nav_links}</nav>\n\
<div class=\"nav-actions\">\n\
<button type=\"button\" class=\"morph-trigger\" popovertarget=\"morph-popover\" aria-label=\"Morph fidelity level\"><span class=\"morph-trigger-dot\" aria-hidden=\"true\"></span><span>FX</span><span class=\"morph-trigger-val\" aria-hidden=\"true\"></span></button>\n\
<div class=\"mode-switch\" role=\"group\" aria-label=\"Color mode\">\
<label class=\"mode-opt\" for=\"theme-light\" title=\"Light mode\">{ICON_SUN}<span class=\"sr-only\">Light</span></label>\
<label class=\"mode-opt\" for=\"theme-auto\" title=\"Follow OS color mode\">{ICON_AUTO}<span class=\"sr-only\">Auto</span></label>\
<label class=\"mode-opt\" for=\"theme-dark\" title=\"Dark mode\">{ICON_MOON}<span class=\"sr-only\">Dark</span></label>\
</div>\n\
<label class=\"cvd-toggle\" for=\"cvd-safe\" title=\"Colorblind-safe palette\">{ICON_EYE}<span>CVD</span></label>\n\
<a class=\"nav-icon-btn\" href=\"{}\" rel=\"noopener noreferrer\" aria-label=\"GitHub Repository\">{ICON_REPO}</a>\n\
<button type=\"button\" class=\"mobile-menu-btn\" popovertarget=\"mobile-nav\" aria-label=\"Open menu\">Menu</button>\n\
</div></div><div class=\"read-progress\" aria-hidden=\"true\"></div></header>\n\
<nav id=\"mobile-nav\" class=\"mobile-nav\" popover=\"auto\" aria-label=\"Mobile\">\n\
<div class=\"pop-head\"><strong>Navigation</strong><button type=\"button\" class=\"pop-close\" popovertarget=\"mobile-nav\" popovertargetaction=\"hide\">Close</button></div>\n\
<div class=\"mobile-nav-list\">{mobile_links}</div>\n\
<div class=\"mobile-mode-row\" role=\"group\" aria-label=\"Color mode\">\
<label class=\"mode-opt\" for=\"theme-light\">{ICON_SUN}<span>Light</span></label>\
<label class=\"mode-opt\" for=\"theme-auto\">{ICON_AUTO}<span>Auto</span></label>\
<label class=\"mode-opt\" for=\"theme-dark\">{ICON_MOON}<span>Dark</span></label>\
</div>\n\
<label class=\"cvd-toggle mobile-cvd-btn\" for=\"cvd-safe\">{ICON_EYE}<span>Colorblind-safe (CVD)</span></label>\n\
</nav>\n\
<div id=\"morph-popover\" class=\"morph-popover\" popover=\"auto\" aria-label=\"Morph fidelity level\">\n\
<div class=\"pop-head\"><strong>Morph Fidelity</strong><button type=\"button\" class=\"pop-close\" popovertarget=\"morph-popover\" popovertargetaction=\"hide\">Esc</button></div>\n\
<div class=\"morph-slider\" role=\"radiogroup\" aria-label=\"Morph fidelity level\">\
<span class=\"morph-thumb\" aria-hidden=\"true\"></span>\
<label class=\"morph-opt\" for=\"morph-auto\" title=\"Auto adaptive fidelity\">Auto</label>\
<label class=\"morph-opt\" for=\"morph-f0\" title=\"F0 Terminal\">F0</label>\
<label class=\"morph-opt\" for=\"morph-f1\" title=\"F1 Embedded\">F1</label>\
<label class=\"morph-opt\" for=\"morph-f2\" title=\"F2 Flat\">F2</label>\
<label class=\"morph-opt\" for=\"morph-f3\" title=\"F3 Balanced\">F3</label>\
<label class=\"morph-opt\" for=\"morph-f4\" title=\"F4 Full\">F4</label>\
</div>\n\
<p class=\"morph-caption\">\
<span class=\"morph-cap morph-cap--auto\">Auto follows system motion, contrast, and display capabilities.</span>\
<span class=\"morph-cap morph-cap--f0\">F0 Terminal switches to monospace wireframe with 0 px corners, dashed borders, and zero motion.</span>\
<span class=\"morph-cap morph-cap--f1\">F1 Embedded keeps static flat panels for low-power devices.</span>\
<span class=\"morph-cap morph-cap--f2\">F2 Flat disables shadows and glass blur for sharp contrast.</span>\
<span class=\"morph-cap morph-cap--f3\">F3 Balanced keeps subtle depth with static borders.</span>\
<span class=\"morph-cap morph-cap--f4\">F4 Full unlocks frosted glass cards, specular highlights, and radiant auras.</span>\
</p>\n\
<a class=\"morph-pop-link\" href=\"{showcase_url}\" rel=\"noopener noreferrer\">Open {name} Showcase &rarr;</a>\n\
</div>\n\
<main id=\"content\"><div class=\"container\">\n{}\n</div></main>\n\
<footer class=\"site-footer\"><div class=\"footer-cols\">\n\
<div class=\"footer-col\"><h2 class=\"footer-heading\">Sharbh</h2><ul>\
<li><a href=\"https://sharbh.dev/\" rel=\"noopener noreferrer\">sharbh.dev</a></li>\
<li><a href=\"https://sharbh.dev/investors/\" rel=\"noopener noreferrer\">Investors</a></li>\
<li><a href=\"https://hub.sharbh.dev/\" rel=\"noopener noreferrer\">hub.sharbh.dev</a></li>\
<li><a href=\"https://market.sharbh.dev/\" rel=\"noopener noreferrer\">market.sharbh.dev</a></li>\
<li><a href=\"https://app.sharbh.dev/\" rel=\"noopener noreferrer\">app.sharbh.dev</a></li>\
</ul></div>\n\
<div class=\"footer-col\"><h2 class=\"footer-heading\">Shulni</h2><ul>\
<li><a href=\"https://shulni.dev/\" rel=\"noopener noreferrer\">shulni.dev</a></li>\
<li><a href=\"https://shulni.dev/investors/\" rel=\"noopener noreferrer\">Investors</a></li>\
<li><a href=\"https://hub.shulni.dev/\" rel=\"noopener noreferrer\">hub.shulni.dev</a></li>\
<li><a href=\"https://market.shulni.dev/\" rel=\"noopener noreferrer\">market.shulni.dev</a></li>\
<li><a href=\"https://app.shulni.dev/\" rel=\"noopener noreferrer\">app.shulni.dev</a></li>\
</ul></div>\n\
<div class=\"footer-col\"><h2 class=\"footer-heading\">Prangri</h2><ul>\
<li><a href=\"https://prangri.dev/\" rel=\"noopener noreferrer\">prangri.dev</a></li>\
<li><a href=\"https://prangri.dev/investors/\" rel=\"noopener noreferrer\">Investors</a></li>\
<li><a href=\"https://hub.prangri.dev/\" rel=\"noopener noreferrer\">hub.prangri.dev</a></li>\
<li><a href=\"https://market.prangri.dev/\" rel=\"noopener noreferrer\">market.prangri.dev</a></li>\
<li><a href=\"https://app.prangri.dev/\" rel=\"noopener noreferrer\">app.prangri.dev</a></li>\
</ul></div>\n\
<div class=\"footer-col\"><h2 class=\"footer-heading\">Catalog &amp; Specs</h2><ul>\
<li><a href=\"/root.json\">root.json</a></li>\
<li><a href=\"/snapshot.json\">snapshot.json</a></li>\
<li><a href=\"/index.json\">index.json</a></li>\
<li><a href=\"/llms.txt\">llms.txt</a></li>\
<li><a href=\"/sitemap.xml\">sitemap.xml</a></li>\
<li><a href=\"/feed.xml\">feed.xml</a></li>\
<li><a href=\"/robots.txt\">robots.txt</a></li>\
<li><a href=\"{}\" rel=\"noopener noreferrer\">GitHub Source</a></li>\
</ul></div>\n\
</div><div class=\"footer-bottom\"><div class=\"footer-inner\">\
<span><strong>{upper}</strong> &middot; Apache-2.0 License &middot; DSSE v1 Ed25519</span>\
<span class=\"nowrap\">0 B JS &middot; 0 B WASM &middot; AirgapLocal Default</span>\
</div></div></footer>\n</body>\n</html>\n",
        p.d_canvas,
        p.l_canvas,
        escape_html(page.title),
        escape_html(page.description),
        sanitize_link_href(page.canonical),
        escape_html(page.title),
        escape_html(page.description),
        sanitize_link_href(page.canonical),
        page.brand.website_url(),
        escape_html(page.title),
        page.brand.website_url(),
        sanitize_link_href(page.css_href),
        page.brand.origin_url(page.mode),
        escape_html(page.pill_label),
        page.brand.repo_url(),
        page.body_html,
        page.brand.repo_url(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_svg_and_img_attributes_against_breakout() {
        let img = brand_mark_img("hero-mark\" onload=\"alert(1)", 64);
        assert!(img.contains("class=\"hero-mark onloadalert1\""));
        assert!(!img.contains("onload=\""));

        let svg = brand_mark_svg(
            HubBrand::Sharbh,
            "hdr\"><script>alert(1)</script>",
            "mark\" onclick=\"x",
            48,
        );
        assert!(!svg.contains("<script>"));
        assert!(!svg.contains("onclick=\""));
        assert!(svg.contains("id=\"hdrscriptalert1script-bg\""));

        let empty_prefix = brand_mark_svg(HubBrand::Shulni, "\"><!", "ok_cls", 32);
        assert!(empty_prefix.contains("id=\"mark-bg\""));
    }

    #[test]
    fn sanitizes_terminal_stage_classes_and_foundry_page_hrefs() {
        let term = render_terminal_stage(
            "demo <tag>",
            &[
                ("tc-ok\" onmouseover=\"alert(1)", "$ srx verify"),
                ("!!!", "plain"),
            ],
        );
        assert!(!term.contains("onmouseover=\""));
        assert!(term.contains("<span class=\"tc-line\">plain</span>"));

        let page = render_foundry_page(&FoundryPage {
            brand: HubBrand::Sharbh,
            mode: SiteMode::Hub,
            title: "Hub",
            description: "Desc",
            canonical: "javascript:alert(1)",
            css_href: "//evil.example/a.css",
            body_html: "<p>ok</p>",
            pill_label: "OK",
            pill_ok: true,
        });
        assert!(!page.contains("javascript:"));
        assert!(!page.contains("//evil.example"));

        let valid_page = render_foundry_page(&FoundryPage {
            brand: HubBrand::Prangri,
            mode: SiteMode::Market,
            title: "Market",
            description: "Desc",
            canonical: "https://market.prangri.dev/",
            css_href: "/style-abcdef012345.css",
            body_html: "<p>ok</p>",
            pill_label: "OK",
            pill_ok: true,
        });
        assert!(valid_page.contains("href=\"https://market.prangri.dev/\""));
        assert!(valid_page.contains("href=\"/style-abcdef012345.css\""));
    }

    #[test]
    fn sanitize_link_href_blocks_tags_backslashes_credentials_and_empty_authorities() {
        for bad in [
            "/\\evil.example/a.css",
            "\\evil.example/a.css",
            "https://",
            "https:///path",
            "https://user:pass@evil.example/",
            "https://evil.example\\@good.example/",
            "https://evil.example:0/",
            "https://market.prangri.dev/a\u{E0041}b",
            "https://market.prangri.dev/a\u{00AD}b",
            "https://market.prangri.dev/a\u{0085}b",
            "/style-\u{2060}abc.css",
        ] {
            assert_eq!(
                sanitize_link_href(bad),
                "",
                "sanitize_link_href must reject: {bad:?}"
            );
        }
        assert_eq!(
            sanitize_link_href("https://market.prangri.dev/p/demo/"),
            "https://market.prangri.dev/p/demo/"
        );
        assert_eq!(
            sanitize_link_href("http://localhost:8080/style.css"),
            "http://localhost:8080/style.css"
        );
        assert_eq!(
            sanitize_link_href("/style-abcdef012345.css"),
            "/style-abcdef012345.css"
        );
    }
}
