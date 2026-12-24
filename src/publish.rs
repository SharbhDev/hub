//! Static `< 2 MiB` Cloudflare Pages and Git sparse-index Hub snapshot publisher (`0 B JS`).

use crate::dsse::decode_base64_bounded;
use crate::marketplace::{GeneratedMarketplace, HubBrand, SiteMode, package_slug};
use crate::tuf::{
    HUB_MAX_SNAPSHOT_BYTES, HubError, HubManifest, StaticHubSnapshot, TufRootMetadata,
};
use crate::ui::{
    FoundryPage, ICON_ARROW_RIGHT, brand_favicon_svg, brand_mark_img,
    css_asset_filename_with_fonts, escape_html, render_foundry_css_with_fonts, render_foundry_page,
    render_terminal_stage,
};
use serde::Serialize;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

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

fn ensure_safe_dir_nofollow(dir: &Path) -> Result<(), HubError> {
    fs::create_dir_all(dir).map_err(|e| HubError::InvalidMetadata {
        detail: format!("mkdir {}: {e}", dir.display()),
    })?;
    let meta = fs::symlink_metadata(dir).map_err(|e| HubError::InvalidMetadata {
        detail: format!("stat {}: {e}", dir.display()),
    })?;
    if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
        return Err(HubError::InvalidMetadata {
            detail: format!("refusing to write under symlink dir {}", dir.display()),
        });
    }
    Ok(())
}

fn check_regular_target_or_missing(path: &Path, label: &str) -> Result<(), HubError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_file() {
                return Err(HubError::InvalidMetadata {
                    detail: format!("refusing to overwrite symlink or non-regular {label}"),
                });
            }
            Ok(())
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(HubError::InvalidMetadata {
            detail: format!("stat {label}: {err}"),
        }),
    }
}

fn write_atomic_nofollow(path: &Path, bytes: &[u8], label: &str) -> Result<(), HubError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        ensure_safe_dir_nofollow(parent)?;
    }
    check_regular_target_or_missing(path, label)?;
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let base = path.file_name().and_then(|s| s.to_str()).unwrap_or("site");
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
            opts.mode(0o644)
                .custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
        }
        match opts.open(&tmp) {
            Ok(file) => {
                opened = Some((tmp, file));
                break;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => {
                return Err(HubError::InvalidMetadata {
                    detail: format!("create temp for {label}: {err}"),
                });
            }
        }
    }
    let Some((tmp, mut file)) = opened else {
        return Err(HubError::InvalidMetadata {
            detail: format!("failed allocating unique temp file for {label}"),
        });
    };
    let write_res = (|| -> io::Result<()> {
        let meta = file.metadata()?;
        if !meta.file_type().is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "temp file is not regular",
            ));
        }
        file.write_all(bytes)?;
        file.sync_all()
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(HubError::InvalidMetadata {
            detail: format!("write {label}: {err}"),
        });
    }
    if let Err(err) = check_regular_target_or_missing(path, label) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(HubError::InvalidMetadata {
            detail: format!("commit {label}: {err}"),
        });
    }
    Ok(())
}

/// Strict Cloudflare Pages `_headers` enforcing `0 B JS`, `style-src 'self'`, `font-src 'self'`, `connect-src 'none'`, and caching.
pub const HUB_PAGES_HEADERS: &str = "/*\n  Content-Security-Policy: default-src 'none'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'none'; frame-ancestors 'none'; base-uri 'none'\n  X-Content-Type-Options: nosniff\n  X-Frame-Options: DENY\n  Referrer-Policy: no-referrer\n\n/index.html\n  Cache-Control: public, max-age=60, must-revalidate\n\n/marketplace/*\n  Cache-Control: public, max-age=60, must-revalidate\n\n/shards/*\n  Cache-Control: public, max-age=60, must-revalidate\n\n/style.css\n  Cache-Control: public, max-age=3600, must-revalidate\n\n/style-*.css\n  Cache-Control: public, max-age=31536000, immutable\n\n/fonts/*\n  Cache-Control: public, max-age=31536000, immutable\n  Content-Type: font/woff\n\n/mark.svg\n  Cache-Control: public, max-age=86400, must-revalidate\n\n/feed.xml\n  Cache-Control: public, max-age=300, must-revalidate\n\n/snapshot.json\n  Cache-Control: public, max-age=60, must-revalidate\n\n/root.json\n  Cache-Control: public, max-age=300, must-revalidate\n\n/objects/*\n  Cache-Control: public, max-age=31536000, immutable\n";

/// Compact accessible stylesheet with zero external fonts, images, or URLs.
pub const HUB_STATIC_CSS: &str = ":root{color-scheme:light dark;font-family:system-ui,-apple-system,sans-serif;line-height:1.5}body{margin:2rem auto;max-width:72rem;padding:0 1rem}h1,h2{line-height:1.2}code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:.9rem}table{border-collapse:collapse;width:100%;margin-top:1rem}th,td{border:1px solid #8886;padding:.5rem;text-align:left;vertical-align:top;word-break:break-word}th{background:#8882}.meta{opacity:.8;font-size:.95rem}.nav,.pager{display:flex;gap:.75rem;align-items:center;flex-wrap:wrap;margin:1rem 0}.badge{display:inline-block;border:1px solid #8886;border-radius:999px;padding:.1rem .5rem;font-size:.78rem;font-weight:600}.badge-ok{border-color:#2e9e5b;color:#2e9e5b}.badge-warn{border-color:#c98a1c;color:#c98a1c}.badge-bad{border-color:#cc3b3b;color:#cc3b3b}details.listing{border:1px solid #8886;border-radius:.5rem;padding:.65rem .9rem;margin:.75rem 0}details.listing:target{border-color:#c98a1c;outline:2px solid #c98a1c66}details.listing summary{cursor:pointer;list-style:none}details.listing summary .anchor{text-decoration:none;opacity:.6;margin-right:.35rem}.meta-grid{display:grid;grid-template-columns:max-content 1fr;gap:.25rem .9rem;margin:.6rem 0}.meta-grid dt{font-weight:600;opacity:.85}.meta-grid dd{margin:0;word-break:break-word}\n";

/// Renders the full Foundry design-system CSS for the selected Trinity brand (`0` external URLs).
pub fn render_static_css(brand: HubBrand) -> String {
    render_static_css_with_fonts(brand, "")
}

/// Renders the full Foundry design-system CSS with optional self-hosted `@font-face` rules.
pub fn render_static_css_with_fonts(brand: HubBrand, font_css: &str) -> String {
    render_foundry_css_with_fonts(brand, font_css)
}

#[derive(Debug, Serialize)]
struct HubIndexSummary {
    schema_version: u32,
    generated_utc_secs: i64,
    root_version: u64,
    manifest_ids: Vec<String>,
    snapshot_bytes: usize,
}

/// Renders a static zero-JS, zero-WASM HTML5 catalog page from verified snapshot metadata.
pub fn render_static_hub_html(
    root: &TufRootMetadata,
    snapshot: &StaticHubSnapshot,
) -> Result<String, HubError> {
    render_branded_hub_html(root, snapshot, HubBrand::Sharbh)
}

/// Renders a Trinity-branded Foundry HTML5 Hub catalog page (`0 B JS`, `0 B WASM`).
pub fn render_branded_hub_html(
    root: &TufRootMetadata,
    snapshot: &StaticHubSnapshot,
    brand: HubBrand,
) -> Result<String, HubError> {
    render_branded_hub_html_with_fonts(root, snapshot, brand, "")
}

fn render_branded_hub_html_with_fonts(
    root: &TufRootMetadata,
    snapshot: &StaticHubSnapshot,
    brand: HubBrand,
    font_css: &str,
) -> Result<String, HubError> {
    let mut rows = String::new();
    for env in snapshot.manifest_envelopes.values() {
        let payload =
            decode_base64_bounded(&env.payload, HUB_MAX_SNAPSHOT_BYTES).map_err(HubError::Dsse)?;
        let manifest: HubManifest =
            serde_json::from_slice(&payload).map_err(|e| HubError::InvalidMetadata {
                detail: format!("decode manifest payload: {e}"),
            })?;
        let pkg_slug = package_slug(&manifest.id);
        let market_pkg_url = format!("{}p/{pkg_slug}/", brand.market_url());
        rows.push_str(&format!(
            "<tr><td><a href=\"marketplace/p/{pkg_slug}/\"><code>{}</code></a></td><td>{}</td><td>{}</td><td>{}</td><td><code>{}</code></td><td><a href=\"{market_pkg_url}\">Inspect</a></td></tr>\n",
            escape_html(&manifest.id),
            escape_html(manifest.class.as_str()),
            escape_html(&manifest.version),
            escape_html(&manifest.license_spdx),
            escape_html(&manifest.sha256),
        ));
    }

    let name = brand.display_name();
    let css_href = format!("/{}", css_asset_filename_with_fonts(brand, font_css));
    let hero_mark = brand_mark_img("hero-mark", 64);
    let hub_nx = {
        use crate::nx::{
            NxBadge, NxBentoCard, NxCompare, NxCompareRow, NxFlow, NxFlowNode, NxGauge,
            NxIslandCta, NxTone, render_bento, render_compare, render_flow, render_gauges,
            render_island_cta,
        };
        let flow = render_flow(&NxFlow {
            id: "hub-tuf-flow",
            aria_label: "TUF and DSSE cryptographic verification chain",
            nodes: &[
                NxFlowNode {
                    id: "hub-f1",
                    eyebrow: "01 · Trust Anchor",
                    title: "Root v1",
                    sub: "Pinned Ed25519 keys",
                    tone: NxTone::Info,
                },
                NxFlowNode {
                    id: "hub-f2",
                    eyebrow: "02 · Freshness",
                    title: "Timestamp + CRL",
                    sub: "Anti-rollback epoch",
                    tone: NxTone::Ok,
                },
                NxFlowNode {
                    id: "hub-f3",
                    eyebrow: "03 · Integrity",
                    title: "Snapshot vN",
                    sub: "SHA-256 bindings",
                    tone: NxTone::Warn,
                },
                NxFlowNode {
                    id: "hub-f4",
                    eyebrow: "04 · Delegation",
                    title: "Per-Class Targets",
                    sub: "4 isolated roles",
                    tone: NxTone::Accent,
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
                aria_label: "0 bytes JS and WASM",
            },
            NxGauge {
                value: "v1",
                label: "DSSE Ed25519 Envelopes",
                status: "Verified",
                pct: 100,
                tone: NxTone::Ok,
                aria_label: "DSSE v1 Ed25519 verified envelopes",
            },
            NxGauge {
                value: "4/4",
                label: "Class Delegations",
                status: "Isolated",
                pct: 100,
                tone: NxTone::Info,
                aria_label: "Four isolated class key delegations",
            },
            NxGauge {
                value: "2 MB",
                label: "Max Snapshot Cap",
                status: "Bounded",
                pct: 100,
                tone: NxTone::Accent,
                aria_label: "Bounded 2 MiB maximum snapshot size",
            },
        ]);
        let compare = render_compare(&NxCompare {
            id: "hub-compare",
            baseline_name: "Legacy Registry",
            native_name: &format!("{name} Hub"),
            rows: &[
                NxCompareRow {
                    metric: "Client JavaScript shipped",
                    baseline_label: "Heavy SPA bundles",
                    baseline_pct: 90,
                    native_label: "0 B JS / 0 B WASM",
                    native_pct: 5,
                    delta: "-100%",
                    tone: NxTone::Ok,
                },
                NxCompareRow {
                    metric: "Offline cryptographic proof",
                    baseline_label: "TLS-only trust",
                    baseline_pct: 80,
                    native_label: "TUF + DSSE v1 Ed25519",
                    native_pct: 100,
                    delta: "Airgap",
                    tone: NxTone::Ok,
                },
                NxCompareRow {
                    metric: "Ambient auth / cookies",
                    baseline_label: "Trackers + tokens",
                    baseline_pct: 85,
                    native_label: "Zero cookies · none",
                    native_pct: 5,
                    delta: "Zero",
                    tone: NxTone::Info,
                },
                NxCompareRow {
                    metric: "Cross-class key blast radius",
                    baseline_label: "Single shared key",
                    baseline_pct: 95,
                    native_label: "4 isolated role keys",
                    native_pct: 25,
                    delta: "4× scoped",
                    tone: NxTone::Accent,
                },
            ],
            evidence_summary: Some("Methodology: Protocol properties vs. measured static output"),
            evidence_body: Some(
                "0 B JS, 0 B WASM, zero cookies, strict CSP, and 4 isolated Ed25519 target delegations are verified on every SharbhDev/hub CI build.",
            ),
        });
        let bento = render_bento(&[
            NxBentoCard {
                span: 4,
                eyebrow: "Trust Anchor",
                title: "root.json",
                body: "Public Ed25519 keys for root, timestamp, snapshot, revocation, and four isolated target classes.",
                foot: Some("GET /root.json"),
                href: Some("/root.json"),
                tone: Some(NxTone::Ok),
            },
            NxBentoCard {
                span: 4,
                eyebrow: "Signed Envelope",
                title: "snapshot.json",
                body: "Bounded (< 2 MiB) DSSE v1 Ed25519 catalog bundle verified offline by srx hub verify.",
                foot: Some("GET /snapshot.json"),
                href: Some("/snapshot.json"),
                tone: Some(NxTone::Info),
            },
            NxBentoCard {
                span: 4,
                eyebrow: "Syndication",
                title: "feed.xml",
                body: "RFC 4287 Atom 1.0 signed catalog feed with exact install coordinates and SHA-256 digests.",
                foot: Some("GET /feed.xml"),
                href: Some("/feed.xml"),
                tone: Some(NxTone::Accent),
            },
            NxBentoCard {
                span: 6,
                eyebrow: "Catalog UI",
                title: "Browse Marketplace",
                body: "Zero-JS instant facet filtering, theme swatches, verified source previews, and copyable install commands.",
                foot: Some("Open marketplace/"),
                href: Some("/marketplace/"),
                tone: Some(NxTone::Ok),
            },
            NxBentoCard {
                span: 6,
                eyebrow: "Machine Index",
                title: "llms.txt & index.json",
                body: "Structured discovery index for airgapped tools, mirrors, and automated verification pipelines.",
                foot: Some("GET /llms.txt"),
                href: Some("/llms.txt"),
                tone: Some(NxTone::Info),
            },
        ]);
        let cta = render_island_cta(&NxIslandCta {
            eyebrow: "Explore the Trinity",
            title: &format!("Continue to {name} Marketplace or App"),
            body: "Inspect verified packages visually in the zero-JS Marketplace or jump into the local companion workbench.",
            primary_href: brand.market_url(),
            primary_label: &format!("Open {name} Marketplace"),
            secondary_href: Some(brand.app_url()),
            secondary_label: Some(&format!("Open {name} App")),
            badges: &[
                NxBadge {
                    label: "SignedManifest",
                    tone: NxTone::Ok,
                },
                NxBadge {
                    label: "0 B JS",
                    tone: NxTone::Info,
                },
            ],
        });
        format!(
            "<div class=\"nx-section\"><div class=\"section-head\"><div><h2>Cryptographic Trust Chain</h2><p>Every artifact binds back to pinned Ed25519 keys with isolated class delegations.</p></div></div>{flow}</div>\n\
<div class=\"nx-section\"><div class=\"section-head\"><div><h2>Security Guarantees</h2><p>Verified invariants enforced on every Hub build and release.</p></div></div>{gauges}</div>\n\
<div class=\"nx-section\"><div class=\"section-head\"><div><h2>Registry Architecture Comparison</h2><p>Static signed verification compared against ambient dynamic registries.</p></div></div>{compare}</div>\n\
<div class=\"nx-section\"><div class=\"section-head\"><div><h2>Machine Endpoints</h2><p>Direct static artifacts for offline scripts, CI gates, and clients.</p></div></div>{bento}</div>\n\
<div class=\"nx-section\">{cta}</div>"
        )
    };
    let term_stage = render_terminal_stage(
        &format!("srx hub verify · {}", brand.display_name()),
        &[
            ("tc-dim", "$ srx hub verify --snapshot snapshot.json"),
            (
                "tc-ok",
                &format!(
                    "OK: verified DSSE v1 Ed25519 root=v{} manifests={} js=0 wasm=0",
                    root.version,
                    snapshot.manifest_envelopes.len()
                ),
            ),
            (
                "tc-info",
                &format!(
                    "    origin={}  policy=AirgapLocal  epoch={}",
                    brand.hub_url(),
                    snapshot.generated_utc_secs
                ),
            ),
        ],
    );
    let body = format!(
        "<section class=\"apple-hero\">\n\
{hero_mark}\
<div class=\"hero-badge hero-badge--ok\"><span class=\"beacon-dot\" aria-hidden=\"true\"></span> {} SIGNED ARTIFACT HUB &middot; DSSE v1 Ed25519</div>\n\
<h1 class=\"gradient-text\">{name} Hub Catalog</h1>\n\
<p class=\"lead\">Static, cryptographically signed artifact index verified offline against <code>root.json</code> and <code>snapshot.json</code>. Zero JavaScript, zero cookies, AirgapLocal by default.</p>\n\
<div class=\"btn-row\">\
<a class=\"btn btn-primary\" href=\"marketplace/\">Browse Marketplace {ICON_ARROW_RIGHT}</a>\
<a class=\"btn\" href=\"{}\">{name} Marketplace</a>\
<a class=\"btn\" href=\"{}\">{name} Website</a>\
<a class=\"btn\" href=\"{}\">{name} App</a>\
</div>\n\
{term_stage}\
</section>\n\
<section class=\"telemetry-rail\" aria-label=\"Snapshot metrics\"><div class=\"rail-grid\">\
<div class=\"rail-cell\"><span class=\"rail-num\">{}</span><span class=\"rail-lbl\">Signed Artifacts</span></div>\
<div class=\"rail-cell\"><span class=\"rail-num\">v{}</span><span class=\"rail-lbl\">Schema</span></div>\
<div class=\"rail-cell\"><span class=\"rail-num\">v{}</span><span class=\"rail-lbl\">TUF Root</span></div>\
<div class=\"rail-cell\"><span class=\"rail-num\">0 B</span><span class=\"rail-lbl\">JS / WASM</span></div>\
</div></section>\n\
<div class=\"section-head\"><div><h2>Signed Artifacts</h2><p>Cryptographically verified entries committed in <code>snapshot.json</code>.</p></div></div>\n\
<div class=\"table-scroll\"><table>\n<thead><tr><th>ID</th><th>Class</th><th>Version</th><th>License</th><th>SHA-256</th><th>Market</th></tr></thead>\n<tbody>\n{rows}</tbody>\n</table></div>\n\
{hub_nx}",
        name.to_ascii_uppercase(),
        brand.market_url(),
        brand.website_url(),
        brand.app_url(),
        snapshot.manifest_envelopes.len(),
        snapshot.schema_version,
        root.version,
    );
    let title = format!("{name} Hub Catalog");
    let desc = format!(
        "Signed DSSE v1 Ed25519 static catalog for {name} (Root v{}, {} artifacts, 0 B JS).",
        root.version,
        snapshot.manifest_envelopes.len()
    );
    Ok(render_foundry_page(&FoundryPage {
        brand,
        mode: SiteMode::Hub,
        title: &title,
        description: &desc,
        canonical: brand.hub_url(),
        css_href: &css_href,
        body_html: &body,
        pill_label: "Hub · 0 B JS",
        pill_ok: true,
    }))
}

/// Renders a Trinity-branded Foundry HTML5 App portal (`app.shulni.dev`, `app.prangri.dev`, `0 B JS`).
pub fn render_branded_app_html(
    root: &TufRootMetadata,
    snapshot: &StaticHubSnapshot,
    brand: HubBrand,
) -> String {
    render_branded_app_html_with_fonts(root, snapshot, brand, "")
}

fn render_branded_app_html_with_fonts(
    root: &TufRootMetadata,
    snapshot: &StaticHubSnapshot,
    brand: HubBrand,
    font_css: &str,
) -> String {
    let name = brand.display_name();
    let (eyebrow, headline, lead, drills_label, drills_url, quickstart) = match brand {
        HubBrand::Sharbh => (
            "SHARBH ZERO-TRUST WORKSPACE · V0.3.0 STAGED",
            "Sharbh App Workspace",
            "Origin-isolated web surface for Sharbh agents with blind E2EE relay, Cedar policy checks, and zero browser-stored secrets.",
            "Open Sharbh Drills",
            "https://sharbh.dev/learn/",
            "srx web --airgap-local",
        ),
        HubBrand::Shulni => (
            "SHULNI COMPILER WORKBENCH · .SN TO ISO C11 & WASI 0.3",
            "Shulni App Workbench",
            "Origin-isolated companion portal for the Shulni (.sn) compiler, effect-checked libraries, and deterministic ISO C11 / WASI 0.3 sandboxes.",
            "Open Shulni Labs",
            "https://shulni.dev/learn/",
            "cargo xtask check --strict && srx hub verify --snapshot snapshot.json",
        ),
        HubBrand::Prangri => (
            "PRANGRI UI WORKBENCH · STRANGLERSEAM & 0 HZ IDLE",
            "Prangri App Workbench",
            "Origin-isolated companion portal for the Prangri (pn) display-IR workbench, 44-state CVD proofs, and 6-screen native/web runtime.",
            "Open Prangri Arcade",
            "https://prangri.dev/play/",
            "cargo run --release -p pn-site -- check --repo .",
        ),
    };
    let css_href = format!("/{}", css_asset_filename_with_fonts(brand, font_css));
    let hero_mark = brand_mark_img("hero-mark", 64);
    let app_nx = {
        use crate::nx::{
            NxBadge, NxBentoCard, NxGauge, NxIslandCta, NxStep, NxStepper, NxTone, render_bento,
            render_gauges, render_island_cta, render_stepper,
        };
        let bento = match brand {
            HubBrand::Sharbh => render_bento(&[
                NxBentoCard {
                    span: 4,
                    eyebrow: "Isolation",
                    title: "Zero-Trust Tunnel",
                    body: "Authenticated sessions run on an isolated origin with strict CSP and zero cookies.",
                    foot: Some("COOP / COEP"),
                    href: None,
                    tone: Some(NxTone::Ok),
                },
                NxBentoCard {
                    span: 4,
                    eyebrow: "Catalog",
                    title: "Signed Catalog",
                    body: "Verify plugins and Cedar policies offline against hub.sharbh.dev.",
                    foot: Some("hub.sharbh.dev"),
                    href: Some(brand.hub_url()),
                    tone: Some(NxTone::Info),
                },
                NxBentoCard {
                    span: 4,
                    eyebrow: "Posture",
                    title: "AirgapLocal First",
                    body: "Fresh installs keep all state local with zero outbound telemetry.",
                    foot: Some("Default On"),
                    href: None,
                    tone: Some(NxTone::Accent),
                },
            ]),
            HubBrand::Shulni => render_bento(&[
                NxBentoCard {
                    span: 4,
                    eyebrow: "Static Safety",
                    title: "Explicit Effects",
                    body: "Every I/O, arena, and secret boundary is declared statically before C11 or WASI emission.",
                    foot: Some("ISO C11 · WASI 0.3"),
                    href: Some("https://shulni.dev/waves/"),
                    tone: Some(NxTone::Ok),
                },
                NxBentoCard {
                    span: 4,
                    eyebrow: "Supply Chain",
                    title: "Signed .sn Packages",
                    body: "Discover and audit packages offline via market.shulni.dev and hub.shulni.dev.",
                    foot: Some("Open Market"),
                    href: Some(brand.market_url()),
                    tone: Some(NxTone::Info),
                },
                NxBentoCard {
                    span: 4,
                    eyebrow: "Origin Isolation",
                    title: "Zero Stored Secrets",
                    body: "Static portal ships 0 B JS, 0 B WASM, zero cookies, and strict connect-src 'none'.",
                    foot: Some("0 B JS"),
                    href: None,
                    tone: Some(NxTone::Accent),
                },
            ]),
            HubBrand::Prangri => render_bento(&[
                NxBentoCard {
                    span: 4,
                    eyebrow: "Six Surfaces",
                    title: "One Shulni Core",
                    body: "Render desktop, web, mobile, tablet, TV, and 512 MiB ARM targets behind StranglerSeam.",
                    foot: Some("0 Hz Idle"),
                    href: Some("https://prangri.dev/crates/"),
                    tone: Some(NxTone::Ok),
                },
                NxBentoCard {
                    span: 4,
                    eyebrow: "Visual Tokens",
                    title: "Signed UI Kits",
                    body: "Browse verified themes and display-IR packs via market.prangri.dev and hub.prangri.dev.",
                    foot: Some("Open Market"),
                    href: Some(brand.market_url()),
                    tone: Some(NxTone::Info),
                },
                NxBentoCard {
                    span: 4,
                    eyebrow: "Color Proofs",
                    title: "44-State CVD Safe",
                    body: "Okabe-Ito contrast verification across dark, light, protan, deutan, and tritan palettes.",
                    foot: Some("Open Proofs"),
                    href: Some("https://prangri.dev/proofs/"),
                    tone: Some(NxTone::Accent),
                },
            ]),
        };
        let stepper = match brand {
            HubBrand::Shulni => render_stepper(&NxStepper {
                id: "app-lifecycle",
                aria_label: "Shulni compiler workbench lifecycle",
                steps: &[
                    NxStep {
                        label: "Source",
                        eyebrow: "Step 01 · .sn Module",
                        title: "Write explicit effects and lexical arenas",
                        body: "Declare I/O, clock, RNG, and secret bounds directly in .sn function signatures.",
                        code: Some(
                            "cargo run -p srx-sn -- check crates/srx-sn/probes/blood/main.sn",
                        ),
                        badges: &[NxBadge {
                            label: "Zero Ambient",
                            tone: NxTone::Ok,
                        }],
                    },
                    NxStep {
                        label: "Verify",
                        eyebrow: "Step 02 · Stdlib Gate",
                        title: "Check contracts and effect isolation",
                        body: "Validate standard library invariants and reject unsafe extensions before codegen.",
                        code: Some("cargo xtask verify stdlib --summary"),
                        badges: &[NxBadge {
                            label: "Fail-Closed",
                            tone: NxTone::Info,
                        }],
                    },
                    NxStep {
                        label: "Emit",
                        eyebrow: "Step 03 · Track B Output",
                        title: "Compile strict ISO C11 or WASI 0.3",
                        body: "Produce reproducible output under -std=c11 -pedantic-errors -Werror (ADR-0009).",
                        code: Some("cargo xtask check --strict"),
                        badges: &[NxBadge {
                            label: "ISO C11",
                            tone: NxTone::Warn,
                        }],
                    },
                    NxStep {
                        label: "Publish",
                        eyebrow: "Step 04 · Signed Hub",
                        title: "Sync and audit via Shulni Hub",
                        body: "Pull signed checklists and smoke suites offline using the pinned Trinity root.",
                        code: Some("srx hub sync --brand shulni --egress-tier internet_relay"),
                        badges: &[NxBadge {
                            label: "Ed25519",
                            tone: NxTone::Accent,
                        }],
                    },
                ],
            }),
            HubBrand::Prangri => render_stepper(&NxStepper {
                id: "app-lifecycle",
                aria_label: "Prangri UI workbench lifecycle",
                steps: &[
                    NxStep {
                        label: "Tokens",
                        eyebrow: "Step 01 · Theme TOML",
                        title: "Define dark and light polarity tokens",
                        body: "Author semantic fg/bg pairs in TOML with explicit CVD-safe accents.",
                        code: Some("srx hub search --brand prangri --query cvd"),
                        badges: &[NxBadge {
                            label: "TOML v2",
                            tone: NxTone::Ok,
                        }],
                    },
                    NxStep {
                        label: "Display-IR",
                        eyebrow: "Step 02 · StranglerSeam",
                        title: "Emit bounded 10-primitive display lists",
                        body: "Keep idle hosts strictly tickless (0 Hz) when no input or animation runs.",
                        code: Some("srx hub search --brand prangri --query strangler"),
                        badges: &[NxBadge {
                            label: "0 Hz Idle",
                            tone: NxTone::Info,
                        }],
                    },
                    NxStep {
                        label: "Prove",
                        eyebrow: "Step 03 · Site Gate",
                        title: "Verify 0 B JS, CSP, and CVD contrast",
                        body: "Run the pure-Rust site generator and gate across all routes and palettes.",
                        code: Some("cargo run --release -p pn-site -- check --repo ."),
                        badges: &[NxBadge {
                            label: "20/20 Gates",
                            tone: NxTone::Warn,
                        }],
                    },
                    NxStep {
                        label: "Publish",
                        eyebrow: "Step 04 · Signed Hub",
                        title: "Sync and verify via Prangri Hub",
                        body: "Distribute verified UI themes and Cedar policy packs with DSSE v1 signatures.",
                        code: Some("srx hub sync --brand prangri --egress-tier internet_relay"),
                        badges: &[NxBadge {
                            label: "Ed25519",
                            tone: NxTone::Accent,
                        }],
                    },
                ],
            }),
            HubBrand::Sharbh => render_stepper(&NxStepper {
                id: "app-lifecycle",
                aria_label: "Sharbh workspace lifecycle",
                steps: &[
                    NxStep {
                        label: "Sync",
                        eyebrow: "Step 01 · Signed Catalog",
                        title: "Sync live Trinity Hub snapshots",
                        body: "Populate per-tap cache using the compiled-in Ed25519 TUF root.",
                        code: Some("srx hub sync --brand sharbh --egress-tier internet_relay"),
                        badges: &[NxBadge {
                            label: "TUF v1",
                            tone: NxTone::Ok,
                        }],
                    },
                    NxStep {
                        label: "Search",
                        eyebrow: "Step 02 · Offline Query",
                        title: "Discover packages without flags",
                        body: "Search cached manifests locally with zero outbound requests.",
                        code: Some("srx hub search --query aranya"),
                        badges: &[NxBadge {
                            label: "AirgapLocal",
                            tone: NxTone::Info,
                        }],
                    },
                    NxStep {
                        label: "Run",
                        eyebrow: "Step 03 · Local Portal",
                        title: "Launch isolated loopback web workspace",
                        body: "Browse verified snapshots and PTY sessions with zero cookies.",
                        code: Some("srx web --airgap-local"),
                        badges: &[NxBadge {
                            label: "0 B JS",
                            tone: NxTone::Warn,
                        }],
                    },
                    NxStep {
                        label: "Audit",
                        eyebrow: "Step 04 · Workspace Gate",
                        title: "Verify CAS integrity and CRL freshness",
                        body: "Inspect BLAKE3 CAS digests and tap CRL epochs via srx doctor.",
                        code: Some("srx doctor --json"),
                        badges: &[NxBadge {
                            label: "Fresh CRL",
                            tone: NxTone::Accent,
                        }],
                    },
                ],
            }),
        };
        let gauges = render_gauges(&[
            NxGauge {
                value: "0 Hz",
                label: "Idle Loop Cadence",
                status: "Tickless",
                pct: 100,
                tone: NxTone::Ok,
                aria_label: "0 Hz idle loop cadence",
            },
            NxGauge {
                value: "0 B",
                label: "Client JS & WASM",
                status: "Measured",
                pct: 100,
                tone: NxTone::Ok,
                aria_label: "0 bytes JS and WASM",
            },
            NxGauge {
                value: "100%",
                label: "Ed25519 Signed Catalog",
                status: "Verified",
                pct: 100,
                tone: NxTone::Info,
                aria_label: "Ed25519 signed catalog",
            },
            NxGauge {
                value: "On",
                label: "AirgapLocal Default",
                status: "Fail-Closed",
                pct: 100,
                tone: NxTone::Accent,
                aria_label: "AirgapLocal default posture",
            },
        ]);
        let cta = render_island_cta(&NxIslandCta {
            eyebrow: &format!("{name} Companion Surface"),
            title: &format!("Continue exploring {name}"),
            body: "Launch interactive parent drills, browse verified catalog packages, or inspect signed DSSE envelopes.",
            primary_href: drills_url,
            primary_label: drills_label,
            secondary_href: Some(brand.market_url()),
            secondary_label: Some(&format!("Open {name} Marketplace")),
            badges: &[
                NxBadge {
                    label: "Zero Cookies",
                    tone: NxTone::Ok,
                },
                NxBadge {
                    label: "Strict CSP",
                    tone: NxTone::Info,
                },
            ],
        });
        format!(
            "<div class=\"nx-section\">{bento}</div>\n\
<div class=\"nx-section\"><div class=\"section-head\"><div><h2>Workbench Lifecycle</h2><p>Reproducible local workflows from source to verified Hub artifact.</p></div></div>{stepper}</div>\n\
<div class=\"nx-section\"><div class=\"section-head\"><div><h2>Runtime Posture</h2><p>Zero-JS, zero-cookie, tickless defaults aligned with {name}.</p></div></div>{gauges}</div>\n\
<div class=\"nx-section\">{cta}</div>"
        )
    };
    let term_stage = render_terminal_stage(
        &format!("{} local quickstart", brand.display_name()),
        &[
            ("tc-dim", &format!("$ {quickstart}")),
            (
                "tc-ok",
                &format!(
                    "OK: root=v{} signed_items={} default=AirgapLocal",
                    root.version,
                    snapshot.manifest_envelopes.len()
                ),
            ),
            (
                "tc-info",
                "    csp=connect-src 'none'  js=0B  wasm=0B  cookies=0",
            ),
        ],
    );
    let market_base = brand.market_url();
    let mut pkg_rows = String::new();
    for env in snapshot.manifest_envelopes.values() {
        let Ok(payload) = decode_base64_bounded(&env.payload, HUB_MAX_SNAPSHOT_BYTES) else {
            continue;
        };
        let Ok(manifest) = serde_json::from_slice::<HubManifest>(&payload) else {
            continue;
        };
        let class_slug = manifest.class.as_str();
        let pkg_slug = package_slug(&manifest.id);
        pkg_rows.push_str(&format!(
            "<tr><td><code>{}</code></td><td>{}</td><td>{}</td><td>{}</td><td><a href=\"{market_base}p/{pkg_slug}/\">Inspect package</a></td></tr>\n",
            escape_html(&manifest.id),
            escape_html(class_slug),
            escape_html(&manifest.version),
            escape_html(&manifest.license_spdx),
        ));
    }
    if pkg_rows.is_empty() {
        pkg_rows.push_str(
            "<tr><td colspan=\"5\" class=\"meta\">No signed packages committed yet.</td></tr>\n",
        );
    }
    let recipes: &[(&str, &str, &str)] = match brand {
        HubBrand::Sharbh => &[
            (
                "Verify live snapshot",
                "srx hub verify --snapshot snapshot.json",
                "Checks DSSE v1 Ed25519 signatures against compiled-in root-1.",
            ),
            (
                "Search signed catalog",
                "srx hub search --snapshot snapshot.json --query aranya",
                "Prints copyable srx plugin add coordinates offline.",
            ),
            (
                "Launch AirgapLocal web",
                "srx web --airgap-local",
                "Starts local workspace with zero outbound telemetry.",
            ),
            (
                "Run workspace gate",
                "cargo xtask validate",
                "Verifies docs, licenses, tracks, and ASD-STE100 checks.",
            ),
        ],
        HubBrand::Shulni => &[
            (
                "Audit effects and arenas",
                "srx hub search --brand shulni --query effect",
                "Finds the signed Shulni effect and linear arena checklist.",
            ),
            (
                "Emit strict ISO C11",
                "cargo xtask check --strict",
                "Checks Track B -std=c11 -pedantic-errors -Werror hygiene.",
            ),
            (
                "Verify WASI 0.3 sandbox",
                "srx hub search --brand shulni --query wasi",
                "Inspects fuel cap, memory limit, and zero-authority rules.",
            ),
            (
                "Verify Hub snapshot",
                "srx hub verify --snapshot snapshot.json",
                "Confirms signed Shulni manifests offline against root-1.",
            ),
        ],
        HubBrand::Prangri => &[
            (
                "Verify static site gate",
                "cargo run --release -p pn-site -- check --repo .",
                "Confirms 0 B JS, 0 B WASM, CSP, and zero broken links.",
            ),
            (
                "Audit 44-state CVD proofs",
                "srx hub search --brand prangri --query cvd",
                "Opens the Okabe-Ito contrast and RGB565 quantization checklist.",
            ),
            (
                "Check 0 Hz idle contract",
                "srx hub search --brand prangri --query strangler",
                "Checks StranglerSeam dormant idle and 10-primitive display list.",
            ),
            (
                "Verify Hub snapshot",
                "srx hub verify --snapshot snapshot.json",
                "Confirms signed Prangri manifests offline against root-1.",
            ),
        ],
    };
    let mut recipe_rows = String::new();
    for (label, cmd, note) in recipes {
        recipe_rows.push_str(&format!(
            "<tr><td><strong>{}</strong></td><td><pre class=\"card-cmd\"><code>{}</code></pre></td><td>{}</td></tr>\n",
            escape_html(label),
            escape_html(cmd),
            escape_html(note),
        ));
    }
    let body = format!(
        "<section class=\"apple-hero\">\n\
{hero_mark}\
<div class=\"hero-badge\">{eyebrow}</div>\n\
<h1 class=\"gradient-text\">{headline}</h1>\n\
<p class=\"lead\">{lead}</p>\n\
<div class=\"btn-row\">\
<a class=\"btn btn-primary\" href=\"{drills_url}\" rel=\"noopener noreferrer\">{drills_label} {ICON_ARROW_RIGHT}</a>\
<a class=\"btn\" href=\"{}\">{name} Marketplace</a>\
<a class=\"btn\" href=\"{}\">{name} Hub</a>\
<a class=\"btn\" href=\"{}\">{name} Website</a>\
</div>\n\
{term_stage}\
</section>\n\
<section class=\"telemetry-rail\" aria-label=\"App portal metrics\"><div class=\"rail-grid\">\
<div class=\"rail-cell\"><span class=\"rail-num\">0 B JS</span><span class=\"rail-lbl\">App Portal</span></div>\
<div class=\"rail-cell\"><span class=\"rail-num\">v{}</span><span class=\"rail-lbl\">TUF Root</span></div>\
<div class=\"rail-cell\"><span class=\"rail-num\">{}</span><span class=\"rail-lbl\">Signed Items</span></div>\
<div class=\"rail-cell\"><span class=\"rail-num\">Airgap</span><span class=\"rail-lbl\">Default Mode</span></div>\
</div></section>\n\
{app_nx}\n\
<div class=\"section-head\"><div><h2>Workbench Recipes</h2><p>Zero-cloud local CLI workflows for {name} developers.</p></div></div>\n\
<div class=\"table-scroll\"><table>\n<thead><tr><th>Workflow</th><th>Command</th><th>Purpose</th></tr></thead>\n<tbody>\n{recipe_rows}</tbody>\n</table></div>\n\
<div class=\"section-head\"><div><h2>Verified Brand Packages</h2><p>Live signed manifests linked directly to <code>{market_base}</code>.</p></div></div>\n\
<div class=\"table-scroll\"><table>\n<thead><tr><th>ID</th><th>Class</th><th>Version</th><th>License</th><th>Marketplace</th></tr></thead>\n<tbody>\n{pkg_rows}</tbody>\n</table></div>",
        brand.market_url(),
        brand.hub_url(),
        brand.website_url(),
        root.version,
        snapshot.manifest_envelopes.len(),
    );
    let title = format!("{name} App");
    let desc = format!(
        "Origin-isolated companion portal for {name} (0 B JS, zero cookies, linked to {name} Hub and Marketplace)."
    );
    render_foundry_page(&FoundryPage {
        brand,
        mode: SiteMode::App,
        title: &title,
        description: &desc,
        canonical: brand.app_url(),
        css_href: &css_href,
        body_html: &body,
        pill_label: "App · 0 B JS",
        pill_ok: false,
    })
}

fn render_404_html_with_fonts(brand: HubBrand, mode: SiteMode, font_css: &str) -> String {
    let origin = brand.origin_url(mode);
    let name = brand.display_name();
    let css_href = format!("/{}", css_asset_filename_with_fonts(brand, font_css));
    let hero_mark = brand_mark_img("hero-mark", 64);
    let body = format!(
        "<section class=\"apple-hero apple-hero--compact\">\n\
{hero_mark}\
<div class=\"hero-badge\">HTTP 404 &middot; NOT FOUND</div>\n\
<h1 class=\"gradient-text\">Page not found on {name}</h1>\n\
<p class=\"lead\">The requested path does not exist on this static origin. Use the links below to return to a verified surface.</p>\n\
<div class=\"btn-row\">\
<a class=\"btn btn-primary\" href=\"{origin}\">Return Home {ICON_ARROW_RIGHT}</a>\
<a class=\"btn\" href=\"{}\">{name} Hub</a>\
<a class=\"btn\" href=\"{}\">{name} Marketplace</a>\
<a class=\"btn\" href=\"{}\">{name} App</a>\
</div>\n\
</section>",
        brand.hub_url(),
        brand.market_url(),
        brand.app_url(),
    );
    render_foundry_page(&FoundryPage {
        brand,
        mode,
        title: &format!("404 Not Found — {name}"),
        description: &format!("Requested page was not found on {origin}."),
        canonical: origin,
        css_href: &css_href,
        body_html: &body,
        pill_label: "404 · 0 B JS",
        pill_ok: false,
    })
}

fn render_robots_txt(origin: &str) -> String {
    format!("User-agent: *\nAllow: /\nSitemap: {origin}sitemap.xml\n")
}

fn render_sitemap_xml(
    brand: HubBrand,
    mode: SiteMode,
    marketplace: Option<&GeneratedMarketplace>,
) -> String {
    let origin = brand.origin_url(mode);
    let mut urls = vec![origin.to_owned()];
    if let Some(mp) = marketplace {
        match mode {
            SiteMode::Hub => {
                urls.push(format!("{origin}marketplace/"));
                for shard in &mp.shards {
                    urls.push(format!("{origin}marketplace/{}/", shard.shard.shard_id));
                }
                for pkg in &mp.packages {
                    urls.push(format!("{origin}marketplace/p/{}/", pkg.slug));
                }
            }
            SiteMode::Market => {
                for shard in &mp.shards {
                    urls.push(format!("{origin}{}/", shard.shard.shard_id));
                }
                for pkg in &mp.packages {
                    urls.push(format!("{origin}p/{}/", pkg.slug));
                }
            }
            SiteMode::App => {}
        }
    }
    let mut xml = String::from(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n",
    );
    for u in urls {
        xml.push_str(&format!("  <url><loc>{}</loc></url>\n", escape_html(&u)));
    }
    xml.push_str("</urlset>\n");
    xml
}

fn format_rfc3339_utc(secs: i64) -> String {
    let clamped = secs.max(0);
    let days = clamped.div_euclid(86_400);
    let sod = clamped.rem_euclid(86_400);
    let hour = sod / 3_600;
    let minute = (sod % 3_600) / 60;
    let second = sod % 60;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn render_atom_feed_xml(
    brand: HubBrand,
    mode: SiteMode,
    root: &TufRootMetadata,
    snapshot: &StaticHubSnapshot,
) -> String {
    let name = brand.display_name();
    let origin = brand.origin_url(mode);
    let mode_label = match mode {
        SiteMode::Hub => "Hub Catalog",
        SiteMode::Market => "Marketplace",
        SiteMode::App => "App Portal",
    };
    let updated = format_rfc3339_utc(snapshot.generated_utc_secs);
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<feed xmlns=\"http://www.w3.org/2005/Atom\">\n\
  <id>{}</id>\n\
  <title>{} {mode_label}</title>\n\
  <subtitle>Signed DSSE v1 Ed25519 catalog feed (TUF root v{}, 0 B JS).</subtitle>\n\
  <updated>{updated}</updated>\n\
  <link href=\"{}feed.xml\" rel=\"self\" type=\"application/atom+xml\"/>\n\
  <link href=\"{}\" rel=\"alternate\" type=\"text/html\"/>\n",
        escape_html(origin),
        escape_html(name),
        root.version,
        escape_html(origin),
        escape_html(origin),
    );
    for env in snapshot.manifest_envelopes.values() {
        let Ok(payload) = decode_base64_bounded(&env.payload, HUB_MAX_SNAPSHOT_BYTES) else {
            continue;
        };
        let Ok(manifest) = serde_json::from_slice::<HubManifest>(&payload) else {
            continue;
        };
        let slug = package_slug(&manifest.id);
        let entry_url = match mode {
            SiteMode::Hub => format!("{}marketplace/p/{slug}/", brand.hub_url()),
            SiteMode::Market | SiteMode::App => format!("{}p/{slug}/", brand.market_url()),
        };
        let sha_prefix: String = manifest.sha256.chars().take(16).collect();
        let entry_id = format!(
            "urn:srx:{}:{}:{}:{sha_prefix}",
            brand.slug(),
            manifest.id,
            manifest.version
        );
        let summary = format!(
            "class={} license={} size={}B sha256={} install=srx plugin add {}/{}@{}",
            manifest.class.as_str(),
            manifest.license_spdx,
            manifest.byte_size,
            manifest.sha256,
            brand.default_tap_id(),
            manifest.id,
            manifest.version
        );
        xml.push_str(&format!(
            "  <entry>\n\
    <id>{}</id>\n\
    <title>{} v{}</title>\n\
    <updated>{updated}</updated>\n\
    <link href=\"{}\" rel=\"alternate\" type=\"text/html\"/>\n\
    <summary>{}</summary>\n\
  </entry>\n",
            escape_html(&entry_id),
            escape_html(&manifest.id),
            escape_html(&manifest.version),
            escape_html(&entry_url),
            escape_html(&summary),
        ));
    }
    xml.push_str("</feed>\n");
    xml
}

fn render_llms_txt(brand: HubBrand, mode: SiteMode, snapshot: &StaticHubSnapshot) -> String {
    let name = brand.display_name();
    let origin = brand.origin_url(mode);
    let mode_label = match mode {
        SiteMode::Hub => "Hub Catalog",
        SiteMode::Market => "Marketplace",
        SiteMode::App => "App Portal",
    };
    format!(
        "# {name} {mode_label}\n\n\
> Origin: {origin}\n\
> Runtime: 0 B JS, 0 B WASM, zero cookies, connect-src 'none', AirgapLocal default.\n\
> Signed manifests: {}\n\n\
## Machine Endpoints\n\
- [root.json]({origin}root.json)\n\
- [snapshot.json]({origin}snapshot.json)\n\
- [index.json]({origin}index.json)\n\
- [sitemap.xml]({origin}sitemap.xml)\n\
- [feed.xml]({origin}feed.xml)\n\
- [robots.txt]({origin}robots.txt)\n\n\
## Offline Verification\n\
- Verify (pinned Trinity root): `srx hub verify --snapshot snapshot.json`\n\
- Search (pinned Trinity root): `srx hub search --snapshot snapshot.json --query term`\n\
- Custom root: pass `--root root.json` on either command.\n\n\
## Sharbh Trinity Origins\n\
- [Sharbh Website](https://sharbh.dev/)\n\
- [Sharbh Hub](https://hub.sharbh.dev/)\n\
- [Sharbh Marketplace](https://market.sharbh.dev/)\n\
- [Sharbh App](https://app.sharbh.dev/)\n\
- [Shulni Website](https://shulni.dev/)\n\
- [Shulni Hub](https://hub.shulni.dev/)\n\
- [Shulni Marketplace](https://market.shulni.dev/)\n\
- [Shulni App](https://app.shulni.dev/)\n\
- [Prangri Website](https://prangri.dev/)\n\
- [Prangri Hub](https://hub.prangri.dev/)\n\
- [Prangri Marketplace](https://market.prangri.dev/)\n\
- [Prangri App](https://app.prangri.dev/)\n",
        snapshot.manifest_envelopes.len()
    )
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
    emit_static_site_dir_with_fonts(out_dir, root, snapshot, marketplace, brand, mode, "")
}

/// Emits static Hub, Marketplace, or App files with optional self-hosted `@font-face` CSS.
pub fn emit_static_site_dir_with_fonts(
    out_dir: &Path,
    root: &TufRootMetadata,
    snapshot: &StaticHubSnapshot,
    marketplace: Option<&GeneratedMarketplace>,
    brand: HubBrand,
    mode: SiteMode,
    font_css: &str,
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
        SiteMode::Hub => render_branded_hub_html_with_fonts(root, snapshot, brand, font_css)?,
        SiteMode::Market => marketplace.map(|mp| mp.index_html.clone()).ok_or_else(|| {
            HubError::InvalidMetadata {
                detail: "market mode requires generated marketplace output".to_owned(),
            }
        })?,
        SiteMode::App => render_branded_app_html_with_fonts(root, snapshot, brand, font_css),
    };
    let css = render_static_css_with_fonts(brand, font_css);
    let origin = brand.origin_url(mode);
    let not_found_html = render_404_html_with_fonts(brand, mode, font_css);
    let robots_txt = render_robots_txt(origin);
    let sitemap_xml = render_sitemap_xml(brand, mode, marketplace);
    let feed_xml = render_atom_feed_xml(brand, mode, root, snapshot);
    let favicon_svg = brand_favicon_svg(brand);
    let llms_txt = render_llms_txt(brand, mode, snapshot);

    ensure_safe_dir_nofollow(out_dir)?;
    write_atomic_nofollow(&out_dir.join("root.json"), &root_bytes, "root.json")?;
    write_atomic_nofollow(&out_dir.join("snapshot.json"), &snap_bytes, "snapshot.json")?;
    write_atomic_nofollow(&out_dir.join("index.json"), &index_bytes, "index.json")?;
    write_atomic_nofollow(&out_dir.join("index.html"), html.as_bytes(), "index.html")?;
    write_atomic_nofollow(
        &out_dir.join("404.html"),
        not_found_html.as_bytes(),
        "404.html",
    )?;
    write_atomic_nofollow(
        &out_dir.join("robots.txt"),
        robots_txt.as_bytes(),
        "robots.txt",
    )?;
    write_atomic_nofollow(
        &out_dir.join("sitemap.xml"),
        sitemap_xml.as_bytes(),
        "sitemap.xml",
    )?;
    write_atomic_nofollow(&out_dir.join("feed.xml"), feed_xml.as_bytes(), "feed.xml")?;
    write_atomic_nofollow(
        &out_dir.join("mark.svg"),
        favicon_svg.as_bytes(),
        "mark.svg",
    )?;
    write_atomic_nofollow(&out_dir.join("llms.txt"), llms_txt.as_bytes(), "llms.txt")?;
    write_atomic_nofollow(&out_dir.join("style.css"), css.as_bytes(), "style.css")?;
    let hashed_css_name = css_asset_filename_with_fonts(brand, font_css);
    write_atomic_nofollow(
        &out_dir.join(&hashed_css_name),
        css.as_bytes(),
        &hashed_css_name,
    )?;
    write_atomic_nofollow(
        &out_dir.join("_headers"),
        HUB_PAGES_HEADERS.as_bytes(),
        "_headers",
    )?;
    if let Some(mp) = marketplace {
        let shards_dir = out_dir.join("shards");
        ensure_safe_dir_nofollow(&shards_dir)?;
        match mode {
            SiteMode::Hub => {
                let market_dir = out_dir.join("marketplace");
                ensure_safe_dir_nofollow(&market_dir)?;
                write_atomic_nofollow(
                    &market_dir.join("index.html"),
                    mp.index_html.as_bytes(),
                    "marketplace/index.html",
                )?;
                for shard in &mp.shards {
                    let shard_json_path = shards_dir.join(format!("{}.json", shard.shard.shard_id));
                    let shard_label = shard_json_path.display().to_string();
                    write_atomic_nofollow(&shard_json_path, &shard.json_bytes, &shard_label)?;
                    let shard_html_dir = market_dir.join(&shard.shard.shard_id);
                    ensure_safe_dir_nofollow(&shard_html_dir)?;
                    let html_label = format!("marketplace/{}/index.html", shard.shard.shard_id);
                    write_atomic_nofollow(
                        &shard_html_dir.join("index.html"),
                        shard.html.as_bytes(),
                        &html_label,
                    )?;
                }
                for pkg in &mp.packages {
                    let pkg_dir = market_dir.join("p").join(&pkg.slug);
                    ensure_safe_dir_nofollow(&pkg_dir)?;
                    let pkg_label = format!("marketplace/p/{}/index.html", pkg.slug);
                    write_atomic_nofollow(
                        &pkg_dir.join("index.html"),
                        pkg.html.as_bytes(),
                        &pkg_label,
                    )?;
                }
            }
            SiteMode::Market => {
                for shard in &mp.shards {
                    let shard_json_path = shards_dir.join(format!("{}.json", shard.shard.shard_id));
                    let shard_label = shard_json_path.display().to_string();
                    write_atomic_nofollow(&shard_json_path, &shard.json_bytes, &shard_label)?;
                    let shard_html_dir = out_dir.join(&shard.shard.shard_id);
                    ensure_safe_dir_nofollow(&shard_html_dir)?;
                    let html_label = format!("{}/index.html", shard.shard.shard_id);
                    write_atomic_nofollow(
                        &shard_html_dir.join("index.html"),
                        shard.html.as_bytes(),
                        &html_label,
                    )?;
                }
                for pkg in &mp.packages {
                    let pkg_dir = out_dir.join("p").join(&pkg.slug);
                    ensure_safe_dir_nofollow(&pkg_dir)?;
                    let pkg_label = format!("p/{}/index.html", pkg.slug);
                    write_atomic_nofollow(
                        &pkg_dir.join("index.html"),
                        pkg.html.as_bytes(),
                        &pkg_label,
                    )?;
                }
            }
            SiteMode::App => {
                for shard in &mp.shards {
                    let shard_json_path = shards_dir.join(format!("{}.json", shard.shard.shard_id));
                    let shard_label = shard_json_path.display().to_string();
                    write_atomic_nofollow(&shard_json_path, &shard.json_bytes, &shard_label)?;
                }
            }
        }
    }
    Ok(snap_bytes.len())
}

#[cfg(test)]
mod tests {
    use super::{format_rfc3339_utc, write_atomic_nofollow};
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn format_rfc3339_utc_handles_epoch_leap_day_and_future_dates() {
        assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339_utc(-5), "1970-01-01T00:00:00Z");
        assert_eq!(format_rfc3339_utc(1_709_164_800), "2024-02-29T00:00:00Z");
        assert_eq!(format_rfc3339_utc(1_800_000_000), "2027-01-15T08:00:00Z");
    }

    #[test]
    fn write_atomic_nofollow_writes_file_and_rejects_symlinks() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let dir =
            std::env::temp_dir().join(format!("srx-hub-publish-{}-{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let out = dir.join("nested").join("index.html");
        if let Err(e) = write_atomic_nofollow(&out, b"<h1>ok</h1>", "index.html") {
            panic!("write failed: {e}");
        }
        assert_eq!(fs::read(&out).ok().as_deref(), Some(&b"<h1>ok</h1>"[..]));

        #[cfg(unix)]
        {
            let victim = dir.join("victim.txt");
            if let Err(e) = fs::write(&victim, "keep") {
                panic!("write victim: {e}");
            }
            let link = dir.join("link.html");
            if let Err(e) = std::os::unix::fs::symlink(&victim, &link) {
                panic!("symlink: {e}");
            }
            assert!(write_atomic_nofollow(&link, b"bad", "link.html").is_err());
            assert_eq!(fs::read_to_string(&victim).ok().as_deref(), Some("keep"));
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
