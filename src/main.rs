#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! CLI entrypoint for `srx-hub` (`Tantrh/hub`).

use ed25519_dalek::SigningKey;
use hub::dsse::TufRoleDelegation;
use hub::marketplace::{
    CatalogListingMeta, HubBrand, SiteMode, build_marketplace_shards_with_previews_and_fonts,
};
use hub::ops::{
    generate_signing_key_file, pack_signing_keys_json, presign_from_env,
    publish_catalog_from_files_with_fonts, unpack_signing_keys_json, verify_catalog_artifacts,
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
    println!("  srx-hub unpack-keys --keys-dir <dir> [--env <VAR>] [--stdin] [--force]");
    println!("  srx-hub catalog-check --catalog <path> [--artifacts-dir <dir>]");
    println!("  srx-hub webseed-hash --file <path> [--piece-length <bytes>] [--url <https-url>]");
    println!(
        "  srx-hub demo-publish --out <dir> [--fonts-dir <dir>] [--brand <sharbh|shulni|prangri>] [--mode <hub|market|app>]"
    );
    println!("  srx-hub --version");
    println!("  srx-hub --help");
}

fn format_version() -> String {
    format!("srx-hub {}", env!("CARGO_PKG_VERSION"))
}

fn is_invisible_format_char(ch: char) -> bool {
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

fn validate_cli_value(flag: &str, raw: &str) -> Result<(), String> {
    if raw.trim().is_empty() {
        return Err(format!("{flag} value must not be empty"));
    }
    if raw
        .chars()
        .any(|c| c.is_control() || is_invisible_format_char(c))
    {
        return Err(format!(
            "{flag} value must not contain control or invisible format characters"
        ));
    }
    Ok(())
}

fn set_bool_flag_once(slot: &mut bool, flag: &str) -> Result<(), String> {
    if *slot {
        return Err(format!("duplicate {flag} flag"));
    }
    *slot = true;
    Ok(())
}

fn take_flag_value<I: Iterator<Item = String>>(args: &mut I, flag: &str) -> Result<String, String> {
    let Some(raw) = args.next() else {
        return Err(format!("{flag} requires a value"));
    };
    validate_cli_value(flag, &raw)?;
    Ok(raw)
}

fn set_flag_once<T>(slot: &mut Option<T>, flag: &str, value: T) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("duplicate {flag} flag"));
    }
    *slot = Some(value);
    Ok(())
}

fn is_safe_shard_id(shard_id: &str) -> bool {
    !shard_id.is_empty()
        && !shard_id.starts_with('.')
        && !shard_id.contains("..")
        && !shard_id.contains(['/', '\\', '\0'])
        && !shard_id
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
}

fn main() -> ExitCode {
    match run_cli(std::env::args().skip(1)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run_cli<I: IntoIterator<Item = String>>(iter: I) -> Result<(), String> {
    let mut args = iter.into_iter();
    let Some(cmd) = args.next() else {
        print_help();
        return Ok(());
    };
    match cmd.as_str() {
        "--help" | "-h" => {
            if let Some(extra) = args.next() {
                return Err(format!("unexpected argument '{extra}' after {cmd}"));
            }
            print_help();
            Ok(())
        }
        "--version" | "-V" => {
            if let Some(extra) = args.next() {
                return Err(format!("unexpected argument '{extra}' after {cmd}"));
            }
            println!("{}", format_version());
            Ok(())
        }
        "verify" => {
            let mut snapshot: Option<PathBuf> = None;
            let mut root: Option<PathBuf> = None;
            let mut shards_dir: Option<PathBuf> = None;
            let mut allow_wasi_plugins = false;
            let mut now_utc: Option<i64> = None;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--snapshot" => {
                        let raw = take_flag_value(&mut args, "--snapshot")?;
                        set_flag_once(&mut snapshot, "--snapshot", PathBuf::from(raw))?;
                    }
                    "--root" => {
                        let raw = take_flag_value(&mut args, "--root")?;
                        set_flag_once(&mut root, "--root", PathBuf::from(raw))?;
                    }
                    "--shards-dir" => {
                        let raw = take_flag_value(&mut args, "--shards-dir")?;
                        set_flag_once(&mut shards_dir, "--shards-dir", PathBuf::from(raw))?;
                    }
                    "--allow-wasi-plugins" => {
                        set_bool_flag_once(&mut allow_wasi_plugins, "--allow-wasi-plugins")?;
                    }
                    "--now-utc" => {
                        let raw = take_flag_value(&mut args, "--now-utc")?;
                        let parsed = raw
                            .parse::<i64>()
                            .map_err(|_| format!("invalid --now-utc value '{raw}'"))?;
                        set_flag_once(&mut now_utc, "--now-utc", parsed)?;
                    }
                    other => return Err(format!("unknown flag '{other}'")),
                }
            }
            let now_utc = now_utc.unwrap_or(1_800_000_000);
            let (Some(snap_path), Some(root_path)) = (snapshot, root) else {
                return Err("--snapshot and --root are required".to_owned());
            };
            let snap_bytes =
                read_regular_file_capped_nofollow(&snap_path, HUB_MAX_SNAPSHOT_BYTES, "snapshot")?;
            let root_bytes =
                read_regular_file_capped_nofollow(&root_path, HUB_MAX_ROOT_METADATA_BYTES, "root")?;
            let root_meta: TufRootMetadata =
                serde_json::from_slice(&root_bytes).map_err(|e| format!("parse root JSON: {e}"))?;
            let v = verify_static_hub_snapshot(
                &snap_bytes,
                &root_meta,
                &TufClientState::default(),
                now_utc,
                HubVerifyOptions { allow_wasi_plugins },
            )
            .map_err(|e| e.to_string())?;
            let mut verified_shards = 0usize;
            if let Some(dir) = shards_dir.as_deref() {
                match fs::symlink_metadata(dir) {
                    Ok(m) if !m.file_type().is_symlink() && m.file_type().is_dir() => {}
                    Ok(_) => return Err("--shards-dir must be a real directory".to_owned()),
                    Err(e) => return Err(format!("stat shards dir: {e}")),
                }
                for digest in &v.snapshot.display_shards {
                    if !is_safe_shard_id(&digest.shard_id) {
                        return Err(format!("unsafe shard_id '{}'", digest.shard_id));
                    }
                    let shard_path = dir.join(format!("{}.json", digest.shard_id));
                    let bytes = read_regular_file_capped_nofollow(
                        &shard_path,
                        HUB_MAX_DISPLAY_SHARD_GZIP_BYTES,
                        "shard",
                    )?;
                    let shard: HubDisplayShard = serde_json::from_slice(&bytes)
                        .map_err(|e| format!("parse shard {}: {e}", shard_path.display()))?;
                    validate_display_shard(&shard, Some(digest), Some(&bytes))
                        .map_err(|e| format!("verify shard '{}': {e}", digest.shard_id))?;
                    verified_shards += 1;
                }
            }
            println!(
                "hub snapshot verified: root=v{} snapshot=v{} manifests={} shards={verified_shards}",
                v.root.version,
                v.snapshot.version,
                v.manifests.len()
            );
            Ok(())
        }
        "publish" => {
            let mut catalog: Option<PathBuf> = None;
            let mut keys_dir: Option<PathBuf> = None;
            let mut artifacts_dir: Option<PathBuf> = None;
            let mut fonts_dir: Option<PathBuf> = None;
            let mut out_dir: Option<PathBuf> = None;
            let mut brand: Option<HubBrand> = None;
            let mut mode: Option<SiteMode> = None;
            let mut now_utc: Option<i64> = None;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--catalog" => {
                        let raw = take_flag_value(&mut args, "--catalog")?;
                        set_flag_once(&mut catalog, "--catalog", PathBuf::from(raw))?;
                    }
                    "--keys-dir" => {
                        let raw = take_flag_value(&mut args, "--keys-dir")?;
                        set_flag_once(&mut keys_dir, "--keys-dir", PathBuf::from(raw))?;
                    }
                    "--artifacts-dir" => {
                        let raw = take_flag_value(&mut args, "--artifacts-dir")?;
                        set_flag_once(&mut artifacts_dir, "--artifacts-dir", PathBuf::from(raw))?;
                    }
                    "--fonts-dir" => {
                        let raw = take_flag_value(&mut args, "--fonts-dir")?;
                        set_flag_once(&mut fonts_dir, "--fonts-dir", PathBuf::from(raw))?;
                    }
                    "--out" => {
                        let raw = take_flag_value(&mut args, "--out")?;
                        set_flag_once(&mut out_dir, "--out", PathBuf::from(raw))?;
                    }
                    "--brand" => {
                        let raw = take_flag_value(&mut args, "--brand")?;
                        let parsed = HubBrand::from_str_opt(&raw).ok_or_else(|| {
                            format!("invalid --brand '{raw}' (expected sharbh, shulni, or prangri)")
                        })?;
                        set_flag_once(&mut brand, "--brand", parsed)?;
                    }
                    "--mode" => {
                        let raw = take_flag_value(&mut args, "--mode")?;
                        let parsed = SiteMode::from_str_opt(&raw).ok_or_else(|| {
                            format!("invalid --mode '{raw}' (expected hub, market, or app)")
                        })?;
                        set_flag_once(&mut mode, "--mode", parsed)?;
                    }
                    "--now-utc" => {
                        let raw = take_flag_value(&mut args, "--now-utc")?;
                        let parsed = raw
                            .parse::<i64>()
                            .map_err(|_| format!("invalid --now-utc value '{raw}'"))?;
                        set_flag_once(&mut now_utc, "--now-utc", parsed)?;
                    }
                    other => return Err(format!("unknown flag '{other}'")),
                }
            }
            let brand = brand.unwrap_or(HubBrand::Sharbh);
            let mode = mode.unwrap_or(SiteMode::Hub);
            let now_utc = now_utc.unwrap_or(1_800_000_000);
            let (Some(cat_path), Some(kdir), Some(out)) = (catalog, keys_dir, out_dir) else {
                return Err("--catalog, --keys-dir, and --out are required".to_owned());
            };
            let bytes = publish_catalog_from_files_with_fonts(
                &cat_path,
                &kdir,
                artifacts_dir.as_deref(),
                fonts_dir.as_deref(),
                &out,
                now_utc,
                brand,
                mode,
            )
            .map_err(|e| e.to_string())?;
            println!(
                "published signed {} {:?} to {} ({bytes} bytes)",
                brand.slug(),
                mode,
                out.display()
            );
            Ok(())
        }
        "presign" => {
            let mut host: Option<String> = None;
            let mut path: Option<String> = None;
            let mut region: Option<String> = None;
            let mut amz_date: Option<String> = None;
            let mut expires_secs: Option<u32> = None;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--host" => {
                        let raw = take_flag_value(&mut args, "--host")?;
                        set_flag_once(&mut host, "--host", raw)?;
                    }
                    "--path" => {
                        let raw = take_flag_value(&mut args, "--path")?;
                        set_flag_once(&mut path, "--path", raw)?;
                    }
                    "--region" => {
                        let raw = take_flag_value(&mut args, "--region")?;
                        set_flag_once(&mut region, "--region", raw)?;
                    }
                    "--amz-date" => {
                        let raw = take_flag_value(&mut args, "--amz-date")?;
                        set_flag_once(&mut amz_date, "--amz-date", raw)?;
                    }
                    "--expires" => {
                        let raw = take_flag_value(&mut args, "--expires")?;
                        let parsed = raw
                            .parse::<u32>()
                            .ok()
                            .filter(|&v| v > 0)
                            .ok_or_else(|| format!("invalid --expires value '{raw}'"))?;
                        set_flag_once(&mut expires_secs, "--expires", parsed)?;
                    }
                    other => return Err(format!("unknown flag '{other}'")),
                }
            }
            let region = region.unwrap_or_else(|| "auto".to_owned());
            let expires_secs = expires_secs.unwrap_or(900);
            let (Some(h), Some(p), Some(d)) = (host, path, amz_date) else {
                return Err("--host, --path, and --amz-date are required".to_owned());
            };
            let url =
                presign_from_env(&h, &p, &region, &d, expires_secs, |k| std::env::var(k).ok())
                    .map_err(|e| e.to_string())?;
            println!("{url}");
            Ok(())
        }
        "keygen" => {
            let mut keys_dir: Option<PathBuf> = None;
            let mut key_id: Option<String> = None;
            let mut force = false;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--keys-dir" => {
                        let raw = take_flag_value(&mut args, "--keys-dir")?;
                        set_flag_once(&mut keys_dir, "--keys-dir", PathBuf::from(raw))?;
                    }
                    "--key-id" => {
                        let raw = take_flag_value(&mut args, "--key-id")?;
                        set_flag_once(&mut key_id, "--key-id", raw)?;
                    }
                    "--force" => set_bool_flag_once(&mut force, "--force")?,
                    other => return Err(format!("unknown flag '{other}'")),
                }
            }
            let (Some(kdir), Some(kid)) = (keys_dir, key_id) else {
                return Err("--keys-dir and --key-id are required".to_owned());
            };
            let (path, pubkey) =
                generate_signing_key_file(&kdir, &kid, force).map_err(|e| e.to_string())?;
            println!(
                "generated hub signing key {kid} at {} pubkey={pubkey}",
                path.display()
            );
            Ok(())
        }
        "pack-keys" => {
            let mut keys_dir: Option<PathBuf> = None;
            let mut out_path: Option<PathBuf> = None;
            let mut key_ids: Vec<String> = Vec::new();
            let mut force = false;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--keys-dir" => {
                        let raw = take_flag_value(&mut args, "--keys-dir")?;
                        set_flag_once(&mut keys_dir, "--keys-dir", PathBuf::from(raw))?;
                    }
                    "--out" => {
                        let raw = take_flag_value(&mut args, "--out")?;
                        set_flag_once(&mut out_path, "--out", PathBuf::from(raw))?;
                    }
                    "--key-id" => {
                        let raw = take_flag_value(&mut args, "--key-id")?;
                        if key_ids.contains(&raw) {
                            return Err(format!("duplicate --key-id '{raw}'"));
                        }
                        key_ids.push(raw);
                    }
                    "--force" => set_bool_flag_once(&mut force, "--force")?,
                    other => return Err(format!("unknown flag '{other}'")),
                }
            }
            let (Some(kdir), Some(out)) = (keys_dir, out_path) else {
                return Err("--keys-dir and --out are required".to_owned());
            };
            let pubkeys =
                pack_signing_keys_json(&kdir, &key_ids, &out, force).map_err(|e| e.to_string())?;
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
            Ok(())
        }
        "unpack-keys" => {
            let mut keys_dir: Option<PathBuf> = None;
            let mut env_name: Option<String> = None;
            let mut use_stdin = false;
            let mut force = false;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--keys-dir" => {
                        let raw = take_flag_value(&mut args, "--keys-dir")?;
                        set_flag_once(&mut keys_dir, "--keys-dir", PathBuf::from(raw))?;
                    }
                    "--env" => {
                        let raw = take_flag_value(&mut args, "--env")?;
                        set_flag_once(&mut env_name, "--env", raw)?;
                    }
                    "--stdin" => use_stdin = true,
                    "--force" => force = true,
                    other => return Err(format!("unknown flag '{other}'")),
                }
            }
            if use_stdin && env_name.is_some() {
                return Err("pass either --env or --stdin, not both".to_owned());
            }
            let Some(kdir) = keys_dir else {
                return Err("--keys-dir is required".to_owned());
            };
            let raw_json = if use_stdin {
                let mut buf = zeroize::Zeroizing::new(String::new());
                std::io::stdin()
                    .take(128 * 1024)
                    .read_to_string(&mut buf)
                    .map_err(|e| format!("read stdin: {e}"))?;
                buf
            } else {
                let var = env_name.as_deref().unwrap_or("SRX_HUB_KEYS_JSON");
                zeroize::Zeroizing::new(
                    std::env::var(var)
                        .map_err(|_| format!("missing environment variable '{var}'"))?,
                )
            };
            let unpacked =
                unpack_signing_keys_json(&raw_json, &kdir, force).map_err(|e| e.to_string())?;
            println!(
                "OK: unpacked {} key(s): {}",
                unpacked.len(),
                unpacked.join(", ")
            );
            Ok(())
        }
        "catalog-check" => {
            let mut catalog: Option<PathBuf> = None;
            let mut artifacts_dir: Option<PathBuf> = None;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--catalog" => {
                        let raw = take_flag_value(&mut args, "--catalog")?;
                        set_flag_once(&mut catalog, "--catalog", PathBuf::from(raw))?;
                    }
                    "--artifacts-dir" => {
                        let raw = take_flag_value(&mut args, "--artifacts-dir")?;
                        set_flag_once(&mut artifacts_dir, "--artifacts-dir", PathBuf::from(raw))?;
                    }
                    other => return Err(format!("unknown flag '{other}'")),
                }
            }
            let Some(cat_path) = catalog else {
                return Err("--catalog is required".to_owned());
            };
            let dir = artifacts_dir.unwrap_or_else(|| {
                cat_path
                    .parent()
                    .filter(|p| !p.as_os_str().is_empty())
                    .map(PathBuf::from)
                    .unwrap_or_else(|| PathBuf::from("."))
            });
            let report = verify_catalog_artifacts(&cat_path, &dir).map_err(|e| e.to_string())?;
            let classes = report.classes.into_iter().collect::<Vec<_>>().join(",");
            println!(
                "catalog verified: tap={} manifests={} listings={} classes={classes}",
                report.tap_id, report.manifests_checked, report.listings_checked
            );
            Ok(())
        }
        "webseed-hash" => {
            let mut file: Option<PathBuf> = None;
            let mut piece_length: Option<u32> = None;
            let mut url: Option<String> = None;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--file" => {
                        let raw = take_flag_value(&mut args, "--file")?;
                        set_flag_once(&mut file, "--file", PathBuf::from(raw))?;
                    }
                    "--piece-length" => {
                        let raw = take_flag_value(&mut args, "--piece-length")?;
                        let parsed = raw
                            .parse::<u32>()
                            .map_err(|_| format!("invalid --piece-length value '{raw}'"))?;
                        set_flag_once(&mut piece_length, "--piece-length", parsed)?;
                    }
                    "--url" => {
                        let raw = take_flag_value(&mut args, "--url")?;
                        set_flag_once(&mut url, "--url", raw)?;
                    }
                    other => return Err(format!("unknown flag '{other}'")),
                }
            }
            let piece_length = piece_length.unwrap_or(BEP52_BLOCK_BYTES);
            let Some(file_path) = file else {
                return Err("--file is required".to_owned());
            };
            let manifest = hash_file_bep52(&file_path, piece_length, url.as_deref())
                .map_err(|e| e.to_string())?;
            let json = serde_json::to_string_pretty(&manifest)
                .map_err(|e| format!("serialize manifest JSON: {e}"))?;
            println!("{json}");
            Ok(())
        }
        "demo-publish" => {
            let mut out_dir: Option<PathBuf> = None;
            let mut fonts_dir: Option<PathBuf> = None;
            let mut brand: Option<HubBrand> = None;
            let mut mode: Option<SiteMode> = None;
            while let Some(arg) = args.next() {
                match arg.as_str() {
                    "--out" => {
                        let raw = take_flag_value(&mut args, "--out")?;
                        set_flag_once(&mut out_dir, "--out", PathBuf::from(raw))?;
                    }
                    "--fonts-dir" => {
                        let raw = take_flag_value(&mut args, "--fonts-dir")?;
                        set_flag_once(&mut fonts_dir, "--fonts-dir", PathBuf::from(raw))?;
                    }
                    "--brand" => {
                        let raw = take_flag_value(&mut args, "--brand")?;
                        let parsed = HubBrand::from_str_opt(&raw).ok_or_else(|| {
                            format!("invalid --brand '{raw}' (expected sharbh, shulni, or prangri)")
                        })?;
                        set_flag_once(&mut brand, "--brand", parsed)?;
                    }
                    "--mode" => {
                        let raw = take_flag_value(&mut args, "--mode")?;
                        let parsed = SiteMode::from_str_opt(&raw).ok_or_else(|| {
                            format!("invalid --mode '{raw}' (expected hub, market, or app)")
                        })?;
                        set_flag_once(&mut mode, "--mode", parsed)?;
                    }
                    other => return Err(format!("unknown flag '{other}'")),
                }
            }
            let brand = brand.unwrap_or(HubBrand::Sharbh);
            let mode = mode.unwrap_or(SiteMode::Hub);
            let Some(out) = out_dir else {
                return Err("--out is required".to_owned());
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
                    let (_emitted, css) = hub::webfont::stage_webfonts(dir, &out)
                        .map_err(|e| format!("stage webfonts: {e}"))?;
                    css
                }
                None => String::new(),
            };
            let empty_previews = BTreeMap::new();
            let marketplace = build_marketplace_shards_with_previews_and_fonts(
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
            )
            .map_err(|e| format!("build marketplace shards: {e}"))?;
            let shard_digests: Vec<HubDisplayShardDigest> = marketplace
                .shards
                .iter()
                .map(|s| s.digest.clone())
                .collect();
            let snap = build_signed_hub_snapshot_with_shards(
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
            )
            .map_err(|e| format!("build snapshot: {e}"))?;
            let bytes = emit_static_site_dir_with_fonts(
                &out,
                &root,
                &snap,
                Some(&marketplace),
                brand,
                mode,
                &font_css,
            )
            .map_err(|e| e.to_string())?;
            println!(
                "published demo {} {:?} to {} ({bytes} bytes, {} shard(s))",
                brand.slug(),
                mode,
                out.display(),
                marketplace.shards.len()
            );
            Ok(())
        }
        other => Err(format!("unknown command '{other}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_strs(args: &[&str]) -> Result<(), String> {
        run_cli(args.iter().map(|s| (*s).to_owned()))
    }

    #[test]
    fn cli_rejects_missing_invalid_or_duplicate_flags_and_help_trailing_args() {
        assert!(run_strs(&["--help"]).is_ok());
        assert!(run_strs(&["--help", "--extra"]).is_err());
        assert!(run_strs(&["-h", "extra"]).is_err());

        for bad in [
            &["verify", "--snapshot", "a", "--root", "b", "--now-utc"][..],
            &[
                "verify",
                "--snapshot",
                "a",
                "--root",
                "b",
                "--now-utc",
                "abc",
            ][..],
            &["verify", "--snapshot", "a", "--root", "b", "--shards-dir"][..],
            &[
                "verify",
                "--snapshot",
                "a",
                "--snapshot",
                "b",
                "--root",
                "r",
            ][..],
            &["verify", "--snapshot", "", "--root", "r"][..],
            &[
                "publish",
                "--catalog",
                "c",
                "--keys-dir",
                "k",
                "--out",
                "o",
                "--now-utc",
                "bad",
            ][..],
            &[
                "publish",
                "--catalog",
                "c",
                "--keys-dir",
                "k",
                "--out",
                "o",
                "--fonts-dir",
            ][..],
            &[
                "publish",
                "--catalog",
                "c",
                "--keys-dir",
                "k",
                "--out",
                "o",
                "--brand",
                "sharbh",
                "--brand",
                "shulni",
            ][..],
            &[
                "presign",
                "--host",
                "h",
                "--path",
                "/b/k",
                "--amz-date",
                "20260101T000000Z",
                "--expires",
            ][..],
            &[
                "presign",
                "--host",
                "h",
                "--path",
                "/b/k",
                "--amz-date",
                "20260101T000000Z",
                "--expires",
                "0",
            ][..],
            &[
                "presign",
                "--host",
                "h",
                "--path",
                "/b/k",
                "--amz-date",
                "20260101T000000Z",
                "--region",
            ][..],
            &[
                "keygen",
                "--keys-dir",
                "k",
                "--key-id",
                "a",
                "--key-id",
                "b",
            ][..],
            &[
                "pack-keys",
                "--keys-dir",
                "k",
                "--out",
                "o",
                "--key-id",
                "a",
                "--key-id",
                "a",
            ][..],
            &["catalog-check", "--catalog", "c", "--catalog", "d"][..],
            &[
                "webseed-hash",
                "--file",
                "f",
                "--piece-length",
                "16384",
                "--piece-length",
                "32768",
            ][..],
            &["demo-publish", "--out", "o", "--fonts-dir"][..],
            &["demo-publish", "--out", "o\n"][..],
            &["demo-publish", "--out", "   "][..],
            &["demo-publish", "--out", "o\u{202E}x"][..],
            &["demo-publish", "--out", "o\u{3164}x"][..],
            &[
                "verify",
                "--snapshot",
                "a",
                "--root",
                "b",
                "--allow-wasi-plugins",
                "--allow-wasi-plugins",
            ][..],
            &[
                "keygen",
                "--keys-dir",
                "k",
                "--key-id",
                "a",
                "--force",
                "--force",
            ][..],
            &[
                "pack-keys",
                "--keys-dir",
                "k",
                "--out",
                "o",
                "--force",
                "--force",
            ][..],
        ] {
            assert!(
                run_strs(bad).is_err(),
                "expected CLI parser to reject {bad:?}"
            );
        }
    }

    #[test]
    fn safe_shard_id_rejects_traversal_whitespace_and_controls() {
        assert!(is_safe_shard_id("skills-0001"));
        for bad in [
            "", ".hidden", "../evil", "a/b", "a\\b", "a b", "a\nb", "a\0b",
        ] {
            assert!(!is_safe_shard_id(bad), "expected reject for {bad:?}");
        }
    }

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

    #[test]
    fn version_flags_accept_clean_invocation_and_reject_extra_args() {
        assert_eq!(
            format_version(),
            format!("srx-hub {}", env!("CARGO_PKG_VERSION"))
        );
        assert!(run_strs(&["--version"]).is_ok());
        assert!(run_strs(&["-V"]).is_ok());
        assert!(run_strs(&["--version", "extra"]).is_err());
    }
}
