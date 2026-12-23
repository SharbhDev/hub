//! Shared Trinity Foundry design system (`0 B JS`, `0 B WASM`, zero external assets) for
//! `hub.*`, `market.*`, and `app.*` static origins (`ADR-0014`, `FF-173`).

use crate::marketplace::{HubBrand, SiteMode};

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
    d_recessed: &'static str,
    d_panel: &'static str,
    d_elevated: &'static str,
    d_ink: &'static str,
    d_prose: &'static str,
    d_muted: &'static str,
    d_border: &'static str,
    d_accent: &'static str,
    d_accent_hi: &'static str,
    d_accent_ink: &'static str,
    d_focus: &'static str,
    d_pass: &'static str,
    d_warn: &'static str,
    d_fail: &'static str,
    d_info: &'static str,
    d_glow: &'static str,
    l_canvas: &'static str,
    l_recessed: &'static str,
    l_panel: &'static str,
    l_elevated: &'static str,
    l_ink: &'static str,
    l_prose: &'static str,
    l_muted: &'static str,
    l_border: &'static str,
    l_accent: &'static str,
    l_accent_hi: &'static str,
    l_accent_ink: &'static str,
    l_focus: &'static str,
    l_pass: &'static str,
    l_warn: &'static str,
    l_fail: &'static str,
    l_info: &'static str,
    l_glow: &'static str,
}

const fn palette(brand: HubBrand) -> Palette {
    match brand {
        HubBrand::Sharbh => Palette {
            d_canvas: "#0D1117",
            d_recessed: "#070A0F",
            d_panel: "#161D29",
            d_elevated: "#1E293B",
            d_ink: "#F8FAFC",
            d_prose: "#CBD5E1",
            d_muted: "#94A3B8",
            d_border: "#64748B",
            d_accent: "#EA580C",
            d_accent_hi: "#F59E0B",
            d_accent_ink: "#0D1117",
            d_focus: "#FDE68A",
            d_pass: "#4ADE80",
            d_warn: "#F59E0B",
            d_fail: "#F87171",
            d_info: "#38BDF8",
            d_glow: "rgba(234,88,12,.14)",
            l_canvas: "#FFFFFF",
            l_recessed: "#F6F8FA",
            l_panel: "#EEF2F6",
            l_elevated: "#E2E8F0",
            l_ink: "#0F172A",
            l_prose: "#334155",
            l_muted: "#475569",
            l_border: "#64748B",
            l_accent: "#C2410C",
            l_accent_hi: "#9A3412",
            l_accent_ink: "#FFFFFF",
            l_focus: "#0369A1",
            l_pass: "#166534",
            l_warn: "#92400E",
            l_fail: "#B91C1C",
            l_info: "#0369A1",
            l_glow: "rgba(194,65,12,.09)",
        },
        HubBrand::Shulni => Palette {
            d_canvas: "#08241A",
            d_recessed: "#041811",
            d_panel: "#0F2F23",
            d_elevated: "#173D2F",
            d_ink: "#ECFDF5",
            d_prose: "#CBE3D9",
            d_muted: "#9AB5AA",
            d_border: "#648075",
            d_accent: "#10B981",
            d_accent_hi: "#34D399",
            d_accent_ink: "#04110C",
            d_focus: "#6EE7B7",
            d_pass: "#4ADE80",
            d_warn: "#FDE68A",
            d_fail: "#F87171",
            d_info: "#5EEAD4",
            d_glow: "rgba(16,185,129,.16)",
            l_canvas: "#ECFDF5",
            l_recessed: "#DDF7EB",
            l_panel: "#CEEFE0",
            l_elevated: "#BCE5D2",
            l_ink: "#062016",
            l_prose: "#1A382C",
            l_muted: "#3B594D",
            l_border: "#536E63",
            l_accent: "#065F46",
            l_accent_hi: "#047857",
            l_accent_ink: "#FFFFFF",
            l_focus: "#065F46",
            l_pass: "#14532D",
            l_warn: "#78350F",
            l_fail: "#991B1B",
            l_info: "#0D645E",
            l_glow: "rgba(6,95,70,.10)",
        },
        HubBrand::Prangri => Palette {
            d_canvas: "#051925",
            d_recessed: "#030F17",
            d_panel: "#0B2435",
            d_elevated: "#123247",
            d_ink: "#EBF3F9",
            d_prose: "#CBD6DE",
            d_muted: "#9EADB7",
            d_border: "#68777F",
            d_accent: "#ED9C0A",
            d_accent_hi: "#38BDF8",
            d_accent_ink: "#051925",
            d_focus: "#FDE68A",
            d_pass: "#4ADE80",
            d_warn: "#ED9C0A",
            d_fail: "#ED537C",
            d_info: "#38BDF8",
            d_glow: "rgba(56,189,248,.16)",
            l_canvas: "#E4F4FF",
            l_recessed: "#D5ECFC",
            l_panel: "#C9E3F5",
            l_elevated: "#B8D7ED",
            l_ink: "#0D171E",
            l_prose: "#252F37",
            l_muted: "#47555D",
            l_border: "#5F6B73",
            l_accent: "#7F5600",
            l_accent_hi: "#075985",
            l_accent_ink: "#FFFFFF",
            l_focus: "#075985",
            l_pass: "#14532D",
            l_warn: "#7F5600",
            l_fail: "#980447",
            l_info: "#075985",
            l_glow: "rgba(7,89,133,.10)",
        },
    }
}

fn dark_vars(p: &Palette) -> String {
    format!(
        "color-scheme:dark;--bg:{};--recess:{};--panel:{};--elev:{};--ink:{};--prose:{};--muted:{};--bd:{};--bd-hi:{};--ac:{};--ac-hi:{};--ac-ink:{};--focus:{};--ok:{};--warn:{};--bad:{};--info:{};--glow:{};--ac-soft:rgba(128,128,128,.16);--hdr:rgba(10,14,20,.78);--sh:0 10px 30px rgba(0,0,0,.35)",
        p.d_canvas,
        p.d_recessed,
        p.d_panel,
        p.d_elevated,
        p.d_ink,
        p.d_prose,
        p.d_muted,
        p.d_border,
        p.d_muted,
        p.d_accent,
        p.d_accent_hi,
        p.d_accent_ink,
        p.d_focus,
        p.d_pass,
        p.d_warn,
        p.d_fail,
        p.d_info,
        p.d_glow,
    )
}

fn light_vars(p: &Palette) -> String {
    format!(
        "color-scheme:light;--bg:{};--recess:{};--panel:{};--elev:{};--ink:{};--prose:{};--muted:{};--bd:{};--bd-hi:{};--ac:{};--ac-hi:{};--ac-ink:{};--focus:{};--ok:{};--warn:{};--bad:{};--info:{};--glow:{};--ac-soft:rgba(15,23,42,.08);--hdr:rgba(255,255,255,.84);--sh:0 8px 24px rgba(15,23,42,.10)",
        p.l_canvas,
        p.l_recessed,
        p.l_panel,
        p.l_elevated,
        p.l_ink,
        p.l_prose,
        p.l_muted,
        p.l_border,
        p.l_ink,
        p.l_accent,
        p.l_accent_hi,
        p.l_accent_ink,
        p.l_focus,
        p.l_pass,
        p.l_warn,
        p.l_fail,
        p.l_info,
        p.l_glow,
    )
}

/// Renders the full Foundry design-system CSS for the selected Trinity brand (`0` external URLs).
pub fn render_foundry_css(brand: HubBrand) -> String {
    let p = palette(brand);
    let dv = dark_vars(&p);
    let lv = light_vars(&p);
    let accent = brand.accent_hex();
    let hdr_dark = match brand {
        HubBrand::Sharbh => "rgba(13,17,23,.82)",
        HubBrand::Shulni => "rgba(8,36,26,.84)",
        HubBrand::Prangri => "rgba(5,25,37,.84)",
    };
    let hdr_light = match brand {
        HubBrand::Sharbh => "rgba(255,255,255,.86)",
        HubBrand::Shulni => "rgba(236,253,245,.88)",
        HubBrand::Prangri => "rgba(228,244,255,.88)",
    };
    format!(
        ":root{{{dv};--hdr:{hdr_dark};--r-sm:8px;--r-md:12px;--r-lg:16px;--pill:999px;--ease:cubic-bezier(.22,1,.36,1)}}\n\
:root:has(#theme-light:checked){{{lv};--hdr:{hdr_light}}}\n\
@media(prefers-color-scheme:light){{:root:has(#theme-auto:checked),:root:not(:has(.theme-radio)){{{lv};--hdr:{hdr_light}}}}}\n\
:root:has(#cvd-safe:checked){{--ok:#56B4E9;--warn:#E69F00;--bad:#CC79A7;--info:#009E73}}\n\
:root:has(#theme-light:checked):has(#cvd-safe:checked){{--ok:#0072B2;--warn:#B85D00;--bad:#9B1C5A;--info:#006B4E}}\n\
@media(prefers-color-scheme:light){{:root:has(#theme-auto:checked):has(#cvd-safe:checked){{--ok:#0072B2;--warn:#B85D00;--bad:#9B1C5A;--info:#006B4E}}}}\n\
*,*::before,*::after{{box-sizing:border-box}}\n\
html{{font-family:system-ui,-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;line-height:1.55;background:var(--bg);color:var(--ink);scroll-behavior:smooth}}\n\
body{{margin:0;min-height:100vh;display:flex;flex-direction:column;background:var(--bg);color:var(--ink)}}\n\
.page-backdrop{{position:fixed;inset:0;pointer-events:none;z-index:-1;background:radial-gradient(60rem 28rem at 50% -6rem,var(--glow),transparent 65%)}}\n\
.theme-radio{{position:fixed;top:-9999px;left:-9999px;opacity:0}}\n\
.skip-link{{position:absolute;left:-9999px;top:0;z-index:100;background:var(--ac);color:var(--ac-ink);padding:.6rem 1rem;border-radius:var(--r-sm);font-weight:700}}\n\
.skip-link:focus{{left:12px;top:12px}}\n\
.sr-only{{position:absolute;width:1px;height:1px;padding:0;margin:-1px;overflow:hidden;clip:rect(0,0,0,0);white-space:nowrap;border:0}}\n\
a{{color:var(--ac-hi);text-underline-offset:3px}}\n\
a:hover{{color:var(--ink)}}\n\
:focus-visible{{outline:2px solid var(--focus);outline-offset:2px}}\n\
code,pre{{font-family:ui-monospace,SFMono-Regular,Menlo,Monaco,Consolas,monospace;font-size:.88rem}}\n\
code{{background:var(--recess);border:1px solid color-mix(in srgb,var(--bd) 45%,transparent);border-radius:5px;padding:.1rem .35rem}}\n\
pre{{margin:.75rem 0;padding:.9rem 1rem;background:var(--recess);border:1px solid color-mix(in srgb,var(--bd) 55%,transparent);border-radius:var(--r-md);overflow-x:auto}}\n\
pre code{{background:none;border:0;padding:0}}\n\
.icon{{width:16px;height:16px;flex-shrink:0;display:block}}\n\
.brand-mark{{width:28px;height:28px;flex-shrink:0;border-radius:7px;display:block}}\n\
.site-header{{position:sticky;top:0;z-index:40;background:var(--hdr);backdrop-filter:blur(14px);border-bottom:1px solid color-mix(in srgb,var(--bd) 40%,transparent)}}\n\
.header-inner{{max-width:74rem;margin:0 auto;padding:0 1.15rem;height:62px;display:flex;align-items:center;justify-content:space-between;gap:.9rem}}\n\
.brand-link{{display:inline-flex;align-items:center;gap:.55rem;text-decoration:none;color:var(--ink);font-weight:800;letter-spacing:.08em;font-size:.9rem;white-space:nowrap}}\n\
.status-pill{{display:inline-flex;align-items:center;padding:.18rem .58rem;border-radius:var(--pill);font-size:.7rem;font-weight:700;letter-spacing:.03em;border:1px solid color-mix(in srgb,var(--info) 55%,transparent);color:var(--info);background:color-mix(in srgb,var(--info) 12%,transparent)}}\n\
.status-pill--ok{{border-color:color-mix(in srgb,var(--ok) 55%,transparent);color:var(--ok);background:color-mix(in srgb,var(--ok) 12%,transparent)}}\n\
.status-pill--warn{{border-color:color-mix(in srgb,var(--warn) 55%,transparent);color:var(--warn);background:color-mix(in srgb,var(--warn) 12%,transparent)}}\n\
.nav-primary{{display:inline-flex;align-items:center;gap:.25rem}}\n\
.nav-primary a{{padding:.42rem .72rem;border-radius:var(--r-sm);text-decoration:none;color:var(--prose);font-size:.87rem;font-weight:600;transition:background-color 140ms ease,color 140ms ease}}\n\
.nav-primary a:hover{{background:var(--panel);color:var(--ink)}}\n\
.nav-primary a[aria-current=\"page\"]{{background:var(--ac-soft);color:var(--ac-hi);font-weight:700}}\n\
.nav-actions{{display:inline-flex;align-items:center;gap:.45rem;flex-shrink:0}}\n\
.mode-switch{{display:inline-flex;align-items:center;gap:2px;height:36px;padding:3px;border-radius:var(--pill);border:1px solid color-mix(in srgb,var(--bd) 55%,transparent);background:var(--panel)}}\n\
.mode-opt{{display:inline-flex;align-items:center;justify-content:center;width:28px;height:28px;border-radius:var(--pill);color:var(--muted);cursor:pointer;border:1px solid transparent;transition:background-color 140ms ease,color 140ms ease}}\n\
.mode-opt:hover{{color:var(--ink);background:var(--elev)}}\n\
:root:has(#theme-light:checked) .mode-opt[for=\"theme-light\"],:root:has(#theme-auto:checked) .mode-opt[for=\"theme-auto\"],:root:has(#theme-dark:checked) .mode-opt[for=\"theme-dark\"]{{background:var(--ac);color:var(--ac-ink)}}\n\
:root:has(#theme-light:focus-visible) label[for=\"theme-light\"],:root:has(#theme-auto:focus-visible) label[for=\"theme-auto\"],:root:has(#theme-dark:focus-visible) label[for=\"theme-dark\"],:root:has(#cvd-safe:focus-visible) label[for=\"cvd-safe\"]{{outline:2px solid var(--focus);outline-offset:2px}}\n\
.cvd-toggle{{display:inline-flex;align-items:center;justify-content:center;gap:.3rem;height:36px;padding:0 .65rem;border-radius:var(--pill);border:1px solid color-mix(in srgb,var(--bd) 55%,transparent);background:var(--panel);color:var(--muted);font-size:.78rem;font-weight:650;cursor:pointer;white-space:nowrap}}\n\
.cvd-toggle:hover{{color:var(--ink);background:var(--elev)}}\n\
:root:has(#cvd-safe:checked) .cvd-toggle{{background:var(--ac-soft);border-color:var(--bd-hi);color:var(--ink)}}\n\
.nav-icon-btn{{display:inline-flex;align-items:center;justify-content:center;width:36px;height:36px;border-radius:var(--r-sm);border:1px solid color-mix(in srgb,var(--bd) 55%,transparent);background:var(--panel);color:var(--prose);text-decoration:none}}\n\
.nav-icon-btn:hover{{color:var(--ink);border-color:var(--bd-hi)}}\n\
.mobile-menu-btn{{display:none;align-items:center;justify-content:center;min-height:40px;padding:0 .75rem;border-radius:var(--r-sm);border:1px solid color-mix(in srgb,var(--bd) 55%,transparent);background:var(--panel);color:var(--ink);font:inherit;font-size:.84rem;font-weight:650;cursor:pointer}}\n\
.mobile-nav{{width:min(320px,calc(100vw - 24px));margin:70px 12px auto auto;padding:.95rem;border-radius:var(--r-md);border:1px solid var(--bd);background:var(--elev);box-shadow:var(--sh);color:var(--ink)}}\n\
.pop-head{{display:flex;align-items:center;justify-content:space-between;margin-bottom:.6rem}}\n\
.pop-close{{border:1px solid var(--bd);background:var(--panel);color:var(--ink);border-radius:var(--r-sm);padding:.25rem .6rem;font:inherit;font-size:.78rem;font-weight:600;cursor:pointer}}\n\
.mobile-nav-list{{display:flex;flex-direction:column;gap:.2rem}}\n\
.mobile-nav-list a{{display:flex;align-items:center;min-height:42px;padding:0 .75rem;border-radius:var(--r-sm);text-decoration:none;color:var(--ink);font-size:.92rem;font-weight:600}}\n\
.mobile-nav-list a:hover,.mobile-nav-list a[aria-current=\"page\"]{{background:var(--ac-soft);color:var(--ac-hi)}}\n\
.mobile-mode-row{{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:.35rem;margin-top:.75rem;padding-top:.75rem;border-top:1px solid color-mix(in srgb,var(--bd) 45%,transparent)}}\n\
.mobile-mode-row .mode-opt{{width:100%;height:40px;gap:.3rem;border:1px solid color-mix(in srgb,var(--bd) 50%,transparent);background:var(--panel);font-size:.8rem;font-weight:600}}\n\
.mobile-cvd-btn{{display:flex;width:100%;height:40px;margin-top:.5rem;border-radius:var(--r-sm)}}\n\
main{{flex:1}}\n\
.container{{max-width:74rem;margin:0 auto;padding:2rem 1.15rem 3.5rem}}\n\
.breadcrumb{{font-size:.84rem;color:var(--muted);margin:0 0 1rem}}\n\
.breadcrumb a{{color:var(--prose);text-decoration:none}}\n\
.breadcrumb a:hover{{color:var(--ink);text-decoration:underline}}\n\
.hero{{padding:2rem 2rem 1.75rem;border-radius:var(--r-lg);border:1px solid color-mix(in srgb,var(--bd) 45%,transparent);background:linear-gradient(180deg,var(--panel),color-mix(in srgb,var(--panel) 72%,var(--bg)));box-shadow:var(--sh);margin-bottom:1.75rem}}\n\
.eyebrow{{display:inline-flex;align-items:center;gap:.4rem;font-size:.73rem;font-weight:750;letter-spacing:.11em;text-transform:uppercase;color:var(--ac-hi);margin-bottom:.75rem}}\n\
h1{{margin:0 0 .65rem;font-size:clamp(1.75rem,3.4vw,2.55rem);line-height:1.12;letter-spacing:-.025em}}\n\
h2{{margin:2rem 0 .85rem;font-size:1.3rem;letter-spacing:-.015em}}\n\
h3{{margin:1.25rem 0 .5rem;font-size:1.02rem}}\n\
.lead{{margin:0 0 1.25rem;max-width:58ch;color:var(--prose);font-size:1.03rem}}\n\
.meta{{color:var(--muted);font-size:.9rem}}\n\
.btn-row{{display:flex;flex-wrap:wrap;gap:.6rem;margin:1rem 0 0}}\n\
.btn{{display:inline-flex;align-items:center;gap:.4rem;min-height:40px;padding:0 .95rem;border-radius:var(--r-sm);border:1px solid color-mix(in srgb,var(--bd) 65%,transparent);background:var(--elev);color:var(--ink);text-decoration:none;font-size:.88rem;font-weight:650;transition:transform 150ms var(--ease),border-color 140ms ease}}\n\
.btn:hover{{transform:translateY(-1px);border-color:var(--bd-hi)}}\n\
.btn-primary{{background:var(--ac);border-color:var(--ac);color:var(--ac-ink)}}\n\
.btn-primary:hover{{color:var(--ac-ink);filter:brightness(1.06)}}\n\
.kpi-strip{{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:.75rem;margin-top:1.4rem;padding-top:1.25rem;border-top:1px solid color-mix(in srgb,var(--bd) 35%,transparent)}}\n\
.kpi{{display:flex;flex-direction:column;gap:.1rem}}\n\
.kpi strong{{font-size:1.28rem;font-weight:800;letter-spacing:-.02em;color:var(--ink)}}\n\
.kpi span{{font-size:.76rem;text-transform:uppercase;letter-spacing:.07em;color:var(--muted);font-weight:650}}\n\
.grid-3{{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:.95rem;margin:1rem 0}}\n\
.facet-bar{{display:flex;flex-wrap:wrap;gap:.55rem;margin:.75rem 0 1.4rem}}\n\
.facet-chip{{display:inline-flex;align-items:center;gap:.45rem;min-height:38px;padding:0 .85rem;border-radius:var(--pill);border:1px solid color-mix(in srgb,var(--bd) 55%,transparent);background:var(--panel);color:var(--ink);text-decoration:none;font-size:.86rem;font-weight:650;transition:border-color 140ms ease,background-color 140ms ease}}\n\
.facet-chip:hover{{border-color:var(--bd-hi);background:var(--elev)}}\n\
.facet-count{{display:inline-flex;align-items:center;justify-content:center;min-width:1.45rem;height:1.35rem;padding:0 .4rem;border-radius:var(--pill);background:var(--ac-soft);color:var(--ac-hi);font-size:.74rem;font-weight:750}}\n\
.card-grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(290px,1fr));gap:.95rem;margin:1rem 0 1.75rem}}\n\
.pkg-card{{display:flex;flex-direction:column;gap:.65rem;padding:1.15rem 1.2rem;border-radius:var(--r-md);border:1px solid color-mix(in srgb,var(--bd) 46%,transparent);background:var(--panel);transition:border-color 140ms ease,transform 150ms var(--ease)}}\n\
.pkg-card:hover{{border-color:var(--bd-hi);transform:translateY(-1px)}}\n\
.card-top{{display:flex;flex-wrap:wrap;gap:.35rem;align-items:center}}\n\
.card-title{{display:flex;flex-wrap:wrap;align-items:baseline;justify-content:space-between;gap:.4rem}}\n\
.card-title a{{color:var(--ink);text-decoration:none;font-weight:750;font-size:.98rem;word-break:break-word}}\n\
.card-title a:hover{{color:var(--ac-hi);text-decoration:underline}}\n\
.card-ver{{font-family:var(--mono);font-size:.78rem;color:var(--muted)}}\n\
.card-desc{{margin:0;color:var(--prose);font-size:.89rem;line-height:1.5;flex:1}}\n\
.card-cmd{{margin:0;padding:.5rem .65rem;border-radius:var(--r-sm);border:1px solid color-mix(in srgb,var(--bd) 42%,transparent);background:var(--recess);font-size:.77rem;overflow-x:auto}}\n\
.card-foot{{display:flex;align-items:center;justify-content:space-between;gap:.6rem;padding-top:.6rem;border-top:1px solid color-mix(in srgb,var(--bd) 28%,transparent);font-size:.8rem;color:var(--muted)}}\n\
.card-foot a{{color:var(--ac-hi);text-decoration:none;font-weight:650;white-space:nowrap}}\n\
.card-foot a:hover{{text-decoration:underline}}\n\
.panel{{padding:1.15rem 1.25rem;border-radius:var(--r-md);border:1px solid color-mix(in srgb,var(--bd) 42%,transparent);background:var(--panel)}}\n\
.panel p{{margin:.4rem 0 0;color:var(--prose);font-size:.92rem}}\n\
.table-scroll{{overflow-x:auto;border-radius:var(--r-md);border:1px solid color-mix(in srgb,var(--bd) 45%,transparent);background:var(--panel);margin:1rem 0}}\n\
table{{border-collapse:collapse;width:100%;font-size:.9rem}}\n\
th,td{{padding:.7rem .85rem;text-align:left;vertical-align:top;border-bottom:1px solid color-mix(in srgb,var(--bd) 28%,transparent);word-break:break-word}}\n\
th{{background:var(--elev);color:var(--ink);font-size:.76rem;text-transform:uppercase;letter-spacing:.07em;font-weight:750}}\n\
tr:last-child td{{border-bottom:0}}\n\
.nav,.pager{{display:flex;gap:.75rem;align-items:center;flex-wrap:wrap;margin:1rem 0}}\n\
.badge{{display:inline-flex;align-items:center;border:1px solid color-mix(in srgb,var(--bd) 60%,transparent);border-radius:var(--pill);padding:.12rem .55rem;font-size:.74rem;font-weight:700;color:var(--prose);background:var(--recess)}}\n\
.badge-ok{{border-color:color-mix(in srgb,var(--ok) 65%,transparent);color:var(--ok);background:color-mix(in srgb,var(--ok) 11%,transparent)}}\n\
.badge-warn{{border-color:color-mix(in srgb,var(--warn) 65%,transparent);color:var(--warn);background:color-mix(in srgb,var(--warn) 11%,transparent)}}\n\
.badge-bad{{border-color:color-mix(in srgb,var(--bad) 65%,transparent);color:var(--bad);background:color-mix(in srgb,var(--bad) 11%,transparent)}}\n\
details.listing{{border:1px solid color-mix(in srgb,var(--bd) 48%,transparent);border-radius:var(--r-md);background:var(--panel);padding:.85rem 1.05rem;margin:.75rem 0}}\n\
details.listing:target{{border-color:{accent};outline:2px solid {accent}66}}\n\
details.listing summary{{cursor:pointer;list-style:none;display:flex;flex-wrap:wrap;gap:.45rem;align-items:center;font-weight:650}}\n\
details.listing summary .anchor{{text-decoration:none;color:var(--muted);margin-right:.15rem}}\n\
.meta-grid{{display:grid;grid-template-columns:max-content 1fr;gap:.35rem 1rem;margin:.75rem 0;padding:.75rem .9rem;background:var(--recess);border-radius:var(--r-sm);font-size:.87rem}}\n\
.meta-grid dt{{font-weight:700;color:var(--muted)}}\n\
.meta-grid dd{{margin:0;word-break:break-word;color:var(--prose)}}\n\
.site-footer{{border-top:1px solid color-mix(in srgb,var(--bd) 38%,transparent);background:var(--recess);margin-top:auto}}\n\
.footer-cols{{max-width:74rem;margin:0 auto;padding:2.1rem 1.15rem 1.5rem;display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:1.5rem}}\n\
.footer-col h4{{margin:0 0 .6rem;font-size:.76rem;text-transform:uppercase;letter-spacing:.09em;color:var(--ink)}}\n\
.footer-col ul{{list-style:none;margin:0;padding:0;display:flex;flex-direction:column;gap:.4rem}}\n\
.footer-col a{{color:var(--muted);text-decoration:none;font-size:.86rem}}\n\
.footer-col a:hover{{color:var(--ink);text-decoration:underline}}\n\
.footer-bottom{{border-top:1px solid color-mix(in srgb,var(--bd) 28%,transparent)}}\n\
.footer-inner{{max-width:74rem;margin:0 auto;padding:.95rem 1.15rem;display:flex;flex-wrap:wrap;justify-content:space-between;gap:.6rem;font-size:.8rem;color:var(--muted)}}\n\
.nowrap{{white-space:nowrap}}\n\
@media(max-width:820px){{.nav-primary,.nav-pill-hide{{display:none}}.mobile-menu-btn{{display:inline-flex}}}}\n\
@media(max-width:520px){{.mode-switch,.cvd-toggle:not(.mobile-cvd-btn){{display:none}}.hero{{padding:1.35rem 1.15rem}}.meta-grid{{grid-template-columns:1fr}}}}\n"
    )
}

/// Compact inline geometric SVG brand mark (zero external URLs, zero `style=` attributes).
pub fn brand_mark_svg(brand: HubBrand) -> &'static str {
    match brand {
        HubBrand::Sharbh => {
            "<svg class=\"brand-mark\" viewBox=\"0 0 32 32\" width=\"28\" height=\"28\" role=\"img\" aria-hidden=\"true\"><rect width=\"32\" height=\"32\" rx=\"7\" fill=\"#0D1117\" stroke=\"#64748B\" stroke-width=\"1.2\"/><path d=\"M16 5l3 9-3 3-3-3z\" fill=\"#F59E0B\"/><path d=\"M6 12l7 6-2 7-5-7zM26 12l-7 6 2 7 5-7z\" fill=\"#EA580C\"/><circle cx=\"16\" cy=\"21\" r=\"3\" fill=\"#FDE68A\"/></svg>"
        }
        HubBrand::Shulni => {
            "<svg class=\"brand-mark\" viewBox=\"0 0 32 32\" width=\"28\" height=\"28\" role=\"img\" aria-hidden=\"true\"><rect width=\"32\" height=\"32\" rx=\"7\" fill=\"#08241A\" stroke=\"#6EE7B7\" stroke-width=\"1.2\"/><path d=\"M7 11l8 5-4 10-4-8z\" fill=\"#10B981\"/><path d=\"M20 6h2.5v20H20zM16 11l5.2-3 5.2 3-1.8 4-3.4-1.8-3.4 1.8z\" fill=\"#6EE7B7\"/></svg>"
        }
        HubBrand::Prangri => {
            "<svg class=\"brand-mark\" viewBox=\"0 0 32 32\" width=\"28\" height=\"28\" role=\"img\" aria-hidden=\"true\"><rect width=\"32\" height=\"32\" rx=\"7\" fill=\"#051925\" stroke=\"#7DD3FC\" stroke-width=\"1.2\"/><path d=\"M9 6h2.8v20H9z\" fill=\"#ED9C0A\"/><path d=\"M25 11l-9 5 4 10 5-8z\" fill=\"#38BDF8\"/><circle cx=\"14.5\" cy=\"16\" r=\"2.6\" fill=\"#BAE6FD\"/></svg>"
        }
    }
}

const ICON_SUN: &str = "<svg class=\"icon\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><circle cx=\"12\" cy=\"12\" r=\"4\"/><path d=\"M12 3v2M12 19v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M3 12h2M19 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4\"/></svg>";
const ICON_AUTO: &str = "<svg class=\"icon\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><path d=\"M12 4v16M12 8a4 4 0 0 0 0 8M4 12h2M12 7a5 5 0 0 1 7 6\"/></svg>";
const ICON_MOON: &str = "<svg class=\"icon\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><path d=\"M19 14a7 7 0 1 1-9-9 5.5 5.5 0 0 0 9 9Z\"/></svg>";
const ICON_EYE: &str = "<svg class=\"icon\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><path d=\"M2 12s3.8-7 10-7 10 7 10 7-3.8 7-10 7-10-7-10-7Z\"/><circle cx=\"12\" cy=\"12\" r=\"3\"/></svg>";
const ICON_REPO: &str = "<svg class=\"icon\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"1.8\" stroke-linecap=\"round\" stroke-linejoin=\"round\" aria-hidden=\"true\"><circle cx=\"12\" cy=\"12\" r=\"9\"/><path d=\"M9 8v8M9 14a4 4 0 0 0 6-4\"/></svg>";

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

/// Wraps body HTML in the full Trinity Foundry header, mode switch, CVD toggle, mobile drawer, and 4-column footer.
pub fn render_foundry_page(page: &FoundryPage<'_>) -> String {
    let p = palette(page.brand);
    let name = page.brand.display_name();
    let upper = name.to_ascii_uppercase();
    let mark = brand_mark_svg(page.brand);
    let pill_cls = if page.pill_ok {
        "status-pill status-pill--ok nav-pill-hide"
    } else {
        "status-pill nav-pill-hide"
    };
    let nav_links = format!(
        "<a href=\"{}\" rel=\"noopener noreferrer\">Website</a>\
<a href=\"{}\"{}>Hub</a>\
<a href=\"{}\"{}>Market</a>\
<a href=\"{}\"{}>App</a>",
        page.brand.website_url(),
        page.brand.hub_url(),
        current_attr(page.mode == SiteMode::Hub),
        page.brand.market_url(),
        current_attr(page.mode == SiteMode::Market),
        page.brand.app_url(),
        current_attr(page.mode == SiteMode::App),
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
<meta name=\"theme-color\" media=\"(prefers-color-scheme: dark)\" content=\"{}\">\n\
<meta name=\"theme-color\" media=\"(prefers-color-scheme: light)\" content=\"{}\">\n\
<title>{}</title>\n\
<meta name=\"description\" content=\"{}\">\n\
<link rel=\"canonical\" href=\"{}\">\n\
<meta property=\"og:title\" content=\"{}\">\n\
<meta property=\"og:description\" content=\"{}\">\n\
<meta property=\"og:url\" content=\"{}\">\n\
<meta property=\"og:type\" content=\"website\">\n\
<link rel=\"stylesheet\" href=\"{}\">\n\
</head>\n<body>\n\
<a class=\"skip-link\" href=\"#content\">Skip to content</a>\n\
<input class=\"theme-radio\" type=\"radio\" name=\"hub-theme\" id=\"theme-light\">\
<input class=\"theme-radio\" type=\"radio\" name=\"hub-theme\" id=\"theme-auto\" checked>\
<input class=\"theme-radio\" type=\"radio\" name=\"hub-theme\" id=\"theme-dark\">\
<input class=\"theme-radio\" type=\"checkbox\" id=\"cvd-safe\">\n\
<div class=\"page-backdrop\" aria-hidden=\"true\"></div>\n\
<header class=\"site-header\"><div class=\"header-inner\">\n\
<a class=\"brand-link\" href=\"{}\">{mark}<span>{upper}</span><span class=\"{pill_cls}\">{}</span></a>\n\
<nav class=\"nav-primary\" aria-label=\"Primary\">{nav_links}</nav>\n\
<div class=\"nav-actions\">\n\
<div class=\"mode-switch\" role=\"group\" aria-label=\"Color mode\">\
<label class=\"mode-opt\" for=\"theme-light\" title=\"Light mode\">{ICON_SUN}<span class=\"sr-only\">Light</span></label>\
<label class=\"mode-opt\" for=\"theme-auto\" title=\"Follow OS color mode\">{ICON_AUTO}<span class=\"sr-only\">Auto</span></label>\
<label class=\"mode-opt\" for=\"theme-dark\" title=\"Dark mode\">{ICON_MOON}<span class=\"sr-only\">Dark</span></label>\
</div>\n\
<label class=\"cvd-toggle\" for=\"cvd-safe\" title=\"Colorblind-safe palette\">{ICON_EYE}<span>CVD</span></label>\n\
<a class=\"nav-icon-btn\" href=\"{}\" rel=\"noopener noreferrer\" aria-label=\"GitHub Repository\">{ICON_REPO}</a>\n\
<button type=\"button\" class=\"mobile-menu-btn\" popovertarget=\"mobile-nav\" aria-label=\"Open menu\">Menu</button>\n\
</div></div></header>\n\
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
<main id=\"content\"><div class=\"container\">\n{}\n</div></main>\n\
<footer class=\"site-footer\"><div class=\"footer-cols\">\n\
<div class=\"footer-col\"><h4>Sharbh</h4><ul>\
<li><a href=\"https://sharbh.dev/\" rel=\"noopener noreferrer\">sharbh.dev</a></li>\
<li><a href=\"https://hub.sharbh.dev/\" rel=\"noopener noreferrer\">hub.sharbh.dev</a></li>\
<li><a href=\"https://market.sharbh.dev/\" rel=\"noopener noreferrer\">market.sharbh.dev</a></li>\
<li><a href=\"https://app.sharbh.dev/\" rel=\"noopener noreferrer\">app.sharbh.dev</a></li>\
</ul></div>\n\
<div class=\"footer-col\"><h4>Shulni</h4><ul>\
<li><a href=\"https://shulni.dev/\" rel=\"noopener noreferrer\">shulni.dev</a></li>\
<li><a href=\"https://hub.shulni.dev/\" rel=\"noopener noreferrer\">hub.shulni.dev</a></li>\
<li><a href=\"https://market.shulni.dev/\" rel=\"noopener noreferrer\">market.shulni.dev</a></li>\
<li><a href=\"https://app.shulni.dev/\" rel=\"noopener noreferrer\">app.shulni.dev</a></li>\
</ul></div>\n\
<div class=\"footer-col\"><h4>Prangri</h4><ul>\
<li><a href=\"https://prangri.dev/\" rel=\"noopener noreferrer\">prangri.dev</a></li>\
<li><a href=\"https://hub.prangri.dev/\" rel=\"noopener noreferrer\">hub.prangri.dev</a></li>\
<li><a href=\"https://market.prangri.dev/\" rel=\"noopener noreferrer\">market.prangri.dev</a></li>\
<li><a href=\"https://app.prangri.dev/\" rel=\"noopener noreferrer\">app.prangri.dev</a></li>\
</ul></div>\n\
<div class=\"footer-col\"><h4>Catalog &amp; Specs</h4><ul>\
<li><a href=\"/root.json\">root.json</a></li>\
<li><a href=\"/snapshot.json\">snapshot.json</a></li>\
<li><a href=\"/index.json\">index.json</a></li>\
<li><a href=\"/llms.txt\">llms.txt</a></li>\
<li><a href=\"/sitemap.xml\">sitemap.xml</a></li>\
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
        escape_html(page.canonical),
        escape_html(page.title),
        escape_html(page.description),
        escape_html(page.canonical),
        escape_html(page.css_href),
        page.brand.origin_url(page.mode),
        escape_html(page.pill_label),
        page.brand.repo_url(),
        page.body_html,
        page.brand.repo_url(),
    )
}
