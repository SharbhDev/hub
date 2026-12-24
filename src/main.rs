#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! CLI entrypoint for `srx-hub` (`SharbhDev/hub`).

use ed25519_dalek::SigningKey;
use hub::dsse::TufRoleDelegation;
use hub::marketplace::{
    CatalogListingMeta, HubBrand, SiteMode, build_marketplace_shards_with_previews_and_fonts,
};
use hub::ops::{
    generate_signing_key_file, pack_signing_keys_json, presign_from_env,
    publish_catalog_from_files_with_fonts, verify_catalog_artifacts,
};
use hub::publish::emit_static_site_dir_with_fonts;
use hub::tuf::{
    HUB_DEFAULT_TAP_ID, HUB_MAX_DISPLAY_SHARD_GZIP_BYTES, HUB_MAX_SNAPSHOT_BYTES,
    HUB_SNAPSHOT_SCHEMA_VERSION, HubArtifactClass, HubDisplayShard, HubDisplayShardDigest,
    HubListingStatus, HubManifest, HubSnapshotSigningKeys, HubSnapshotVersions, HubVerifyOptions,
    MirrorLocator, TufClientState, TufRevocationMetadata, TufRootMetadata, WasiCapabilityProof,
    build_signed_hub_snapshot_with_shards, sha256_hex_lower, validate_display_shard,
    verify_static_hub_snapshot,
};
use hub::webseed::{BEP52_BLOCK_BYTES, hash_file_bep52};
use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const HUB_MAX_ROOT_METADATA_BYTES: usize = 512 * 1024;

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NOFOLLOW: i32 = 0x0100;
#[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
const UNIX_O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    not(any(target_arch = "aarch64", target_arch = "arm"))
))]
const UNIX_O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NOFOLLOW: i32 = 0;

#[cfg(any(
    target_os = "macos",
    target_os = "freebsd",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "dragonfly"
))]
const UNIX_O_NONBLOCK: i32 = 0x0004;
#[cfg(target_os = "linux")]
const UNIX_O_NONBLOCK: i32 = 0o4000;
#[cfg(all(
    unix,
    not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    ))
))]
const UNIX_O_NONBLOCK: i32 = 0;

fn read_regular_file_capped_nofollow(
    path: &Path,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>, String> {
    let pre =
        fs::symlink_metadata(path).map_err(|e| format!("stat {label} {}: {e}", path.display()))?;
    if pre.file_type().is_symlink() || !pre.file_type().is_file() {
        return Err(format!(
            "{label} {} must be a regular non-symlink file",
            path.display()
        ));
    }
    if pre.len() > max_bytes as u64 {
        return Err(format!(
            "{label} exceeds {max_bytes} bytes ({} bytes)",
            pre.len()
        ));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(UNIX_O_NOFOLLOW | UNIX_O_NONBLOCK);
    }
    let file = opts
        .open(path)
        .map_err(|e| format!("open {label} {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("fstat {label} {}: {e}", path.display()))?;
    if !meta.file_type().is_file() {
        return Err(format!(
            "{label} {} must be a regular non-symlink file",
            path.display()
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (meta.dev(), meta.ino()) != (pre.dev(), pre.ino()) {
            return Err(format!("{label} {} changed during open", path.display()));
        }
    }
    if meta.len() > max_bytes as u64 {
        return Err(format!(
            "{label} exceeds {max_bytes} bytes ({} bytes)",
            meta.len()
        ));
    }
    let mut buf = Vec::new();
    file.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| format!("read {label} {}: {e}", path.display()))?;
    if buf.len() > max_bytes {
        return Err(format!("{label} exceeds {max_bytes} bytes"));
    }
    Ok(buf)
}

fn key_hex(sk: &SigningKey) -> String {
    sk.verifying_key()
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn print_help() {
    println!("srx-hub {}", env!("CARGO_PKG_VERSION"));
    println!("Usage:");
    println!(
        "  srx-hub verify --snapshot <path> --root <path> [--shards-dir <dir>] [--allow-wasi-plugins] [--now-utc <secs>]"
    );
    println!(
        "  srx-hub publish --catalog <path> --keys-dir <dir> --out <dir> [--artifacts-dir <dir>] [--fonts-dir <dir>] [--brand <sharbh|shulni|prangri>] [--mode <hub|market|app>] [--now-utc <secs>]"
    );
    println!(
        "  srx-hub presign --host <host> --path </bucket/key> [--region auto] --amz-date <YYYYMMDDTHHMMSSZ> [--expires <secs>]"
    );
    println!("  srx-hub keygen --keys-dir <dir> --key-id <id> [--force]");
    println!("  srx-hub pack-keys --keys-dir <dir> --out <path> [--key-id <id>...] [--force]");
    println!("  srx-hub catalog-check --catalog <path> [--artifacts-dir <dir>]");
    println!("  srx-hub webseed-hash --file <path> [--piece-length <bytes>] [--url <https-url>]");
    println!(
        "  srx-hub demo-publish --out <dir> [--fonts-dir <dir>] [--brand <sharbh|shulni|prangri>] [--mode <hub|market|app>]"
    );
}

fn main() -> ExitCode {
    let mut args = std::env::args().skip(1);
    let Some(cmd) = args.next() else {
        print_help();
        return ExitCode::SUCCESS;
    };
    match cmd.as_str() {
        "--help" | "-h" => {
            print_help();
            ExitCode::SUCCESS
        }
        "verify" => {
            let mut snapshot: Option<PathBuf> = None;
            let mut root: Option<PathBuf> = None;
            let mut shards_dir: Option<PathBuf> = None;
            let mut allow_wasi_plugins = false;
            let mut now_utc: i64 = 1_800_000_000;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--snapshot" => snapshot = args.next().map(PathBuf::from),
                    "--root" => root = args.next().map(PathBuf::from),
                    "--shards-dir" => shards_dir = args.next().map(PathBuf::from),
                    "--allow-wasi-plugins" => allow_wasi_plugins = true,
                    "--now-utc" => {
                        if let Some(raw) = args.next()
                            && let Ok(parsed) = raw.parse::<i64>()
                        {
                            now_utc = parsed;
                        }
                    }
                    other => {
                        eprintln!("error: unknown flag '{other}'");
                        return ExitCode::FAILURE;
                    }
                }
            }
            let (Some(snap_path), Some(root_path)) = (snapshot, root) else {
                eprintln!("error: --snapshot and --root are required");
                return ExitCode::FAILURE;
            };
            let snap_bytes = match read_regular_file_capped_nofollow(
                &snap_path,
                HUB_MAX_SNAPSHOT_BYTES,
                "snapshot",
            ) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let root_bytes = match read_regular_file_capped_nofollow(
                &root_path,
                HUB_MAX_ROOT_METADATA_BYTES,
                "root",
            ) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let root_meta: TufRootMetadata = match serde_json::from_slice(&root_bytes) {
                Ok(r) => r,
                Err(e) => {
                    eprintln!("error: parse root JSON: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match verify_static_hub_snapshot(
                &snap_bytes,
                &root_meta,
                &TufClientState::default(),
                now_utc,
                HubVerifyOptions { allow_wasi_plugins },
            ) {
                Ok(v) => {
                    let mut verified_shards = 0usize;
                    if let Some(dir) = shards_dir.as_deref() {
                        match fs::symlink_metadata(dir) {
                            Ok(m) if !m.file_type().is_symlink() && m.file_type().is_dir() => {}
                            Ok(_) => {
                                eprintln!("error: --shards-dir must be a real directory");
                                return ExitCode::FAILURE;
                            }
                            Err(e) => {
                                eprintln!("error: stat shards dir: {e}");
                                return ExitCode::FAILURE;
                            }
                        }
                        for digest in &v.snapshot.display_shards {
                            if digest.shard_id.is_empty()
                                || digest.shard_id.starts_with('.')
                                || digest.shard_id.contains("..")
                                || digest.shard_id.contains(['/', '\\', '\0'])
                            {
                                eprintln!("error: unsafe shard_id '{}'", digest.shard_id);
                                return ExitCode::FAILURE;
                            }
                            let shard_path = dir.join(format!("{}.json", digest.shard_id));
                            let bytes = match read_regular_file_capped_nofollow(
                                &shard_path,
                                HUB_MAX_DISPLAY_SHARD_GZIP_BYTES,
                                "shard",
                            ) {
                                Ok(b) => b,
                                Err(e) => {
                                    eprintln!("error: {e}");
                                    return ExitCode::FAILURE;
                                }
                            };
                            let shard: HubDisplayShard = match serde_json::from_slice(&bytes) {
                                Ok(s) => s,
                                Err(e) => {
                                    eprintln!("error: parse shard {}: {e}", shard_path.display());
                                    return ExitCode::FAILURE;
                                }
                            };
                            if let Err(e) =
                                validate_display_shard(&shard, Some(digest), Some(&bytes))
                            {
                                eprintln!("error: verify shard '{}': {e}", digest.shard_id);
                                return ExitCode::FAILURE;
                            }
                            verified_shards += 1;
                        }
                    }
                    println!(
                        "hub snapshot verified: root=v{} snapshot=v{} manifests={} shards={verified_shards}",
                        v.root.version,
                        v.snapshot.version,
                        v.manifests.len()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "publish" => {
            let mut catalog: Option<PathBuf> = None;
            let mut keys_dir: Option<PathBuf> = None;
            let mut artifacts_dir: Option<PathBuf> = None;
            let mut fonts_dir: Option<PathBuf> = None;
            let mut out_dir: Option<PathBuf> = None;
            let mut brand = HubBrand::Sharbh;
            let mut mode = SiteMode::Hub;
            let mut now_utc: i64 = 1_800_000_000;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--catalog" => catalog = args.next().map(PathBuf::from),
                    "--keys-dir" => keys_dir = args.next().map(PathBuf::from),
                    "--artifacts-dir" => artifacts_dir = args.next().map(PathBuf::from),
                    "--fonts-dir" => fonts_dir = args.next().map(PathBuf::from),
                    "--out" => out_dir = args.next().map(PathBuf::from),
                    "--brand" => {
                        let Some(raw) = args.next() else {
                            eprintln!("error: --brand requires sharbh, shulni, or prangri");
                            return ExitCode::FAILURE;
                        };
                        match HubBrand::from_str_opt(&raw) {
                            Some(b) => brand = b,
                            None => {
                                eprintln!(
                                    "error: invalid --brand '{raw}' (expected sharbh, shulni, or prangri)"
                                );
                                return ExitCode::FAILURE;
                            }
                        }
                    }
                    "--mode" => {
                        let Some(raw) = args.next() else {
                            eprintln!("error: --mode requires hub, market, or app");
                            return ExitCode::FAILURE;
                        };
                        match SiteMode::from_str_opt(&raw) {
                            Some(m) => mode = m,
                            None => {
                                eprintln!(
                                    "error: invalid --mode '{raw}' (expected hub, market, or app)"
                                );
                                return ExitCode::FAILURE;
                            }
                        }
                    }
                    "--now-utc" => {
                        if let Some(raw) = args.next()
                            && let Ok(parsed) = raw.parse::<i64>()
                        {
                            now_utc = parsed;
                        }
                    }
                    other => {
                        eprintln!("error: unknown flag '{other}'");
                        return ExitCode::FAILURE;
                    }
                }
            }
            let (Some(cat_path), Some(kdir), Some(out)) = (catalog, keys_dir, out_dir) else {
                eprintln!("error: --catalog, --keys-dir, and --out are required");
                return ExitCode::FAILURE;
            };
            match publish_catalog_from_files_with_fonts(
                &cat_path,
                &kdir,
                artifacts_dir.as_deref(),
                fonts_dir.as_deref(),
                &out,
                now_utc,
                brand,
                mode,
            ) {
                Ok(bytes) => {
                    println!(
                        "published signed {} {:?} to {} ({bytes} bytes)",
                        brand.slug(),
                        mode,
                        out.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "presign" => {
            let mut host: Option<String> = None;
            let mut path: Option<String> = None;
            let mut region = "auto".to_owned();
            let mut amz_date: Option<String> = None;
            let mut expires_secs: u32 = 900;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--host" => host = args.next(),
                    "--path" => path = args.next(),
                    "--region" => {
                        if let Some(r) = args.next() {
                            region = r;
                        }
                    }
                    "--amz-date" => amz_date = args.next(),
                    "--expires" => {
                        if let Some(raw) = args.next() {
                            match raw.parse::<u32>() {
                                Ok(v) => expires_secs = v,
                                Err(_) => {
                                    eprintln!("error: invalid --expires value '{raw}'");
                                    return ExitCode::FAILURE;
                                }
                            }
                        }
                    }
                    other => {
                        eprintln!("error: unknown flag '{other}'");
                        return ExitCode::FAILURE;
                    }
                }
            }
            let (Some(h), Some(p), Some(d)) = (host, path, amz_date) else {
                eprintln!("error: --host, --path, and --amz-date are required");
                return ExitCode::FAILURE;
            };
            match presign_from_env(&h, &p, &region, &d, expires_secs, |k| std::env::var(k).ok()) {
                Ok(url) => {
                    println!("{url}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "keygen" => {
            let mut keys_dir: Option<PathBuf> = None;
            let mut key_id: Option<String> = None;
            let mut force = false;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--keys-dir" => keys_dir = args.next().map(PathBuf::from),
                    "--key-id" => key_id = args.next(),
                    "--force" => force = true,
                    other => {
                        eprintln!("error: unknown flag '{other}'");
                        return ExitCode::FAILURE;
                    }
                }
            }
            let (Some(kdir), Some(kid)) = (keys_dir, key_id) else {
                eprintln!("error: --keys-dir and --key-id are required");
                return ExitCode::FAILURE;
            };
            match generate_signing_key_file(&kdir, &kid, force) {
                Ok((path, pubkey)) => {
                    println!(
                        "generated hub signing key {kid} at {} pubkey={pubkey}",
                        path.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "pack-keys" => {
            let mut keys_dir: Option<PathBuf> = None;
            let mut out_path: Option<PathBuf> = None;
            let mut key_ids: Vec<String> = Vec::new();
            let mut force = false;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--keys-dir" => {
                        let Some(raw) = args.next() else {
                            eprintln!("error: --keys-dir requires a directory");
                            return ExitCode::FAILURE;
                        };
                        keys_dir = Some(PathBuf::from(raw));
                    }
                    "--out" => {
                        let Some(raw) = args.next() else {
                            eprintln!("error: --out requires a file path");
                            return ExitCode::FAILURE;
                        };
                        out_path = Some(PathBuf::from(raw));
                    }
                    "--key-id" => {
                        let Some(raw) = args.next() else {
                            eprintln!("error: --key-id requires a value");
                            return ExitCode::FAILURE;
                        };
                        key_ids.push(raw);
                    }
                    "--force" => force = true,
                    other => {
                        eprintln!("error: unknown flag '{other}'");
                        return ExitCode::FAILURE;
                    }
                }
            }
            let (Some(kdir), Some(out)) = (keys_dir, out_path) else {
                eprintln!("error: --keys-dir and --out are required");
                return ExitCode::FAILURE;
            };
            match pack_signing_keys_json(&kdir, &key_ids, &out, force) {
                Ok(pubkeys) => {
                    let summary = pubkeys
                        .iter()
                        .map(|(k, pk)| format!("{k}={pk}"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    println!(
                        "packed {} signing key(s) into {} (0600): {summary}",
                        pubkeys.len(),
                        out.display()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "catalog-check" => {
            let mut catalog: Option<PathBuf> = None;
            let mut artifacts_dir: Option<PathBuf> = None;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--catalog" => {
                        let Some(raw) = args.next() else {
                            eprintln!("error: --catalog requires a file path");
                            return ExitCode::FAILURE;
                        };
                        catalog = Some(PathBuf::from(raw));
                    }
                    "--artifacts-dir" => {
                        let Some(raw) = args.next() else {
                            eprintln!("error: --artifacts-dir requires a directory path");
                            return ExitCode::FAILURE;
                        };
                        artifacts_dir = Some(PathBuf::from(raw));
                    }
                    other => {
                        eprintln!("error: unknown flag '{other}'");
                        return ExitCode::FAILURE;
                    }
                }
            }
            let Some(cat_path) = catalog else {
                eprintln!("error: --catalog is required");
                return ExitCode::FAILURE;
            };
            let dir = artifacts_dir.unwrap_or_else(|| {
                cat_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("."))
            });
            match verify_catalog_artifacts(&cat_path, &dir) {
                Ok(report) => {
                    let classes = report.classes.into_iter().collect::<Vec<_>>().join(",");
                    println!(
                        "catalog verified: tap={} manifests={} listings={} classes={classes}",
                        report.tap_id, report.manifests_checked, report.listings_checked
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "webseed-hash" => {
            let mut file: Option<PathBuf> = None;
            let mut piece_length: u32 = BEP52_BLOCK_BYTES;
            let mut url: Option<String> = None;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--file" => {
                        let Some(raw) = args.next() else {
                            eprintln!("error: --file requires a path");
                            return ExitCode::FAILURE;
                        };
                        file = Some(PathBuf::from(raw));
                    }
                    "--piece-length" => {
                        let Some(raw) = args.next() else {
                            eprintln!("error: --piece-length requires an integer");
                            return ExitCode::FAILURE;
                        };
                        match raw.parse::<u32>() {
                            Ok(v) => piece_length = v,
                            Err(_) => {
                                eprintln!("error: invalid --piece-length value '{raw}'");
                                return ExitCode::FAILURE;
                            }
                        }
                    }
                    "--url" => {
                        let Some(raw) = args.next() else {
                            eprintln!("error: --url requires an https:// URL");
                            return ExitCode::FAILURE;
                        };
                        url = Some(raw);
                    }
                    other => {
                        eprintln!("error: unknown flag '{other}'");
                        return ExitCode::FAILURE;
                    }
                }
            }
            let Some(file_path) = file else {
                eprintln!("error: --file is required");
                return ExitCode::FAILURE;
            };
            match hash_file_bep52(&file_path, piece_length, url.as_deref()) {
                Ok(manifest) => match serde_json::to_string_pretty(&manifest) {
                    Ok(json) => {
                        println!("{json}");
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("error: serialize manifest JSON: {e}");
                        ExitCode::FAILURE
                    }
                },
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        "demo-publish" => {
            let mut out_dir: Option<PathBuf> = None;
            let mut fonts_dir: Option<PathBuf> = None;
            let mut brand = HubBrand::Sharbh;
            let mut mode = SiteMode::Hub;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--out" => out_dir = args.next().map(PathBuf::from),
                    "--fonts-dir" => fonts_dir = args.next().map(PathBuf::from),
                    "--brand" => {
                        let Some(raw) = args.next() else {
                            eprintln!("error: --brand requires sharbh, shulni, or prangri");
                            return ExitCode::FAILURE;
                        };
                        match HubBrand::from_str_opt(&raw) {
                            Some(b) => brand = b,
                            None => {
                                eprintln!(
                                    "error: invalid --brand '{raw}' (expected sharbh, shulni, or prangri)"
                                );
                                return ExitCode::FAILURE;
                            }
                        }
                    }
                    "--mode" => {
                        let Some(raw) = args.next() else {
                            eprintln!("error: --mode requires hub, market, or app");
                            return ExitCode::FAILURE;
                        };
                        match SiteMode::from_str_opt(&raw) {
                            Some(m) => mode = m,
                            None => {
                                eprintln!(
                                    "error: invalid --mode '{raw}' (expected hub, market, or app)"
                                );
                                return ExitCode::FAILURE;
                            }
                        }
                    }
                    other => {
                        eprintln!("error: unknown flag '{other}'");
                        return ExitCode::FAILURE;
                    }
                }
            }
            let Some(out) = out_dir else {
                eprintln!("error: --out is required");
                return ExitCode::FAILURE;
            };
            let sk = SigningKey::from_bytes(&[0x55u8; 32]);
            let mut keys = BTreeMap::new();
            keys.insert("demo-1".to_owned(), key_hex(&sk));
            let del = TufRoleDelegation {
                threshold: 1,
                key_ids: vec!["demo-1".to_owned()],
            };
            let mut targets = BTreeMap::new();
            targets.insert(HubArtifactClass::WasiPlugin, del.clone());
            let root = TufRootMetadata {
                schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
                version: 1,
                expires_utc_secs: 2_000_000_000,
                keys,
                root: del.clone(),
                timestamp: del.clone(),
                snapshot: del.clone(),
                revocation: del,
                targets,
            };
            let rev = TufRevocationMetadata {
                epoch: 1,
                expires_utc_secs: 2_000_000_000,
                revoked_key_ids: vec![],
                revoked_manifest_sha256s: vec![],
            };
            let (tap_id, manifest_id, summary) = match brand {
                HubBrand::Sharbh => (
                    HUB_DEFAULT_TAP_ID,
                    "plugins-wasi/echo",
                    "Demo WASI 0.3 echo plugin with bounded capabilities.",
                ),
                HubBrand::Shulni => (
                    brand.default_tap_id(),
                    "plugins-wasi/sn-echo",
                    "Demo Shulni (.sn) effect-checked echo package with bounded capabilities.",
                ),
                HubBrand::Prangri => (
                    brand.default_tap_id(),
                    "plugins-wasi/pn-echo",
                    "Demo Prangri (pn) display-IR echo widget with bounded capabilities.",
                ),
            };
            let manifest = HubManifest {
                schema_version: HUB_SNAPSHOT_SCHEMA_VERSION,
                id: manifest_id.to_owned(),
                class: HubArtifactClass::WasiPlugin,
                version: "0.1.0".to_owned(),
                license_spdx: "Apache-2.0".to_owned(),
                sha256: sha256_hex_lower(b"demo-wasm"),
                byte_size: 4096,
                chunk_size: 0,
                chunk_sha256s: vec![],
                mirrors: vec![MirrorLocator {
                    url: format!("{}objects/{manifest_id}.wasm", brand.hub_url()),
                    commit_oid: None,
                    provider: "r2".to_owned(),
                }],
                canonical_chat_template: None,
                is_blind_holdout: false,
                wasi_capability_proof: Some(WasiCapabilityProof {
                    wit_world: "sharbh:core/tool-host@1.0.0".to_owned(),
                    declared_capabilities: vec!["blob_read".to_owned(), "clock_read".to_owned()],
                    cedar_policy_sha256: sha256_hex_lower(b"permit(principal, action, resource);"),
                    max_fuel_budget: 100_000,
                    max_linear_memory_bytes: 16 * 1024 * 1024,
                    max_wall_timeout_ms: 5_000,
                    max_table_elements: 1_024,
                }),
            };
            let mut tv = BTreeMap::new();
            tv.insert(HubArtifactClass::WasiPlugin, 1);
            let mut tkeys = BTreeMap::new();
            tkeys.insert(HubArtifactClass::WasiPlugin, vec![("demo-1", &sk)]);
            let listings = vec![CatalogListingMeta {
                id: manifest.id.clone(),
                summary: summary.to_owned(),
                status: HubListingStatus::Active,
                facet: None,
                class: None,
                version: None,
                license_spdx: None,
                byte_size: None,
                sha256: None,
            }];
            let manifests = [manifest];
            let font_css = match fonts_dir.as_deref() {
                Some(dir) => {
                    if let Err(e) = fs::create_dir_all(&out) {
                        eprintln!("error: mkdir {}: {e}", out.display());
                        return ExitCode::FAILURE;
                    }
                    match hub::webfont::stage_webfonts(dir, &out) {
                        Ok((_emitted, css)) => css,
                        Err(e) => {
                            eprintln!("error: stage webfonts: {e}");
                            return ExitCode::FAILURE;
                        }
                    }
                }
                None => String::new(),
            };
            let empty_previews = BTreeMap::new();
            let marketplace = match build_marketplace_shards_with_previews_and_fonts(
                tap_id,
                &manifests,
                &listings,
                &rev.revoked_manifest_sha256s,
                root.version,
                1,
                rev.epoch,
                brand,
                mode,
                &empty_previews,
                &font_css,
            ) {
                Ok(mp) => mp,
                Err(e) => {
                    eprintln!("error: build marketplace shards: {e}");
                    return ExitCode::FAILURE;
                }
            };
            let shard_digests: Vec<HubDisplayShardDigest> = marketplace
                .shards
                .iter()
                .map(|s| s.digest.clone())
                .collect();
            let snap = match build_signed_hub_snapshot_with_shards(
                &root,
                &rev,
                &manifests,
                &shard_digests,
                &HubSnapshotVersions {
                    generated_utc_secs: 1_800_000_000,
                    expires_utc_secs: 2_000_000_000,
                    timestamp_version: 1,
                    snapshot_version: 1,
                    targets_versions: tv,
                },
                &HubSnapshotSigningKeys {
                    root: vec![("demo-1", &sk)],
                    timestamp: vec![("demo-1", &sk)],
                    snapshot: vec![("demo-1", &sk)],
                    revocation: vec![("demo-1", &sk)],
                    targets: tkeys,
                },
            ) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("error: build snapshot: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match emit_static_site_dir_with_fonts(
                &out,
                &root,
                &snap,
                Some(&marketplace),
                brand,
                mode,
                &font_css,
            ) {
                Ok(bytes) => {
                    println!(
                        "published demo {} {:?} to {} ({bytes} bytes, {} shard(s))",
                        brand.slug(),
                        mode,
                        out.display(),
                        marketplace.shards.len()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("error: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        other => {
            eprintln!("error: unknown command '{other}'");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_regular_file_capped_nofollow_enforces_cap_and_rejects_symlinks() {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("srx-hub-cli-{}-{stamp}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        if let Err(e) = fs::create_dir_all(&dir) {
            panic!("mkdir failed: {e}");
        }
        let f = dir.join("root.json");
        if let Err(e) = fs::write(&f, b"{}") {
            panic!("write failed: {e}");
        }
        assert_eq!(
            read_regular_file_capped_nofollow(&f, 16, "root").ok(),
            Some(b"{}".to_vec())
        );
        assert!(read_regular_file_capped_nofollow(&f, 1, "root").is_err());

        #[cfg(unix)]
        {
            let link = dir.join("link.json");
            if let Err(e) = std::os::unix::fs::symlink(&f, &link) {
                panic!("symlink failed: {e}");
            }
            assert!(read_regular_file_capped_nofollow(&link, 16, "root").is_err());
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
