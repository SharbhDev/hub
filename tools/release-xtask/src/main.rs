#![forbid(unsafe_code)]
#![deny(rust_2018_idioms)]

//! Zero-dependency pure-Rust release orchestrator for `Tantrh/hub`.

mod sha256;

use sha256::sha256_file;
use std::collections::BTreeMap;
use std::env;
use std::ffi::OsStr;
use std::fs::{self, DirEntry, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

const REPO_URL: &str = "https://github.com/Tantrh/hub";
const ARCHIVE_PREFIX: &str = "hub";
const PKG_NAME: &str = "hub";
const BIN_NAME: &str = "srx-hub";
const FORMULA_NAME: &str = "srx-hub";
const FORMULA_CLASS: &str = "SrxHub";
const DESCRIPTION: &str = "Static TUF and DSSE signed catalog tool for Sharbh Hub";
const HOMEPAGE: &str = "https://hub.sharbh.dev";
const PENDING: &str = "<SHA256_PENDING>";
const MAX_DIR_ENTRIES: usize = 512;
const MAX_RELEASE_META_BYTES: u64 = 1024 * 1024;

static NEXT_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDirGuard {
    path: PathBuf,
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn make_temp_dir(prefix: &str) -> Result<TempDirGuard, String> {
    let seq = NEXT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let path = env::temp_dir().join(format!("{prefix}-{}-{nanos}-{seq}", std::process::id()));
    fs::create_dir_all(&path).map_err(|e| format!("Cannot create '{}': {e}", path.display()))?;
    Ok(TempDirGuard { path })
}

fn write_atomic_nofollow(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Cannot create '{}': {e}", parent.display()))?;
    }
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(format!(
            "Refusing to overwrite non-regular or symlink '{}'.",
            path.display()
        ));
    }
    let seq = NEXT_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = path.with_extension(format!("tmp-{}-{seq}", std::process::id()));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|e| format!("Cannot create temp '{}': {e}", tmp.display()))?;
    if let Err(e) = f.write_all(bytes).and_then(|()| f.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("Cannot write '{}': {e}", tmp.display()));
    }
    drop(f);
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!(
            "Cannot rename '{}' -> '{}': {e}",
            tmp.display(),
            path.display()
        )
    })
}

fn read_version(repo_root: &Path) -> Result<String, String> {
    let raw = fs::read_to_string(repo_root.join("VERSION"))
        .map_err(|e| format!("Cannot read VERSION: {e}"))?;
    let v = raw.trim();
    if v.is_empty()
        || !v
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
    {
        return Err(format!("Invalid VERSION value '{v}'."));
    }
    Ok(v.to_owned())
}

fn next_val<'a>(args: &'a [String], idx: &mut usize, flag: &str) -> Result<&'a str, String> {
    *idx += 1;
    args.get(*idx)
        .map(String::as_str)
        .ok_or_else(|| format!("Missing value for {flag}."))
}

fn run_checked(cmd: &mut Command, label: &str) -> Result<String, String> {
    let out = cmd
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("{label} failed to spawn: {e}"))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(format!(
            "{label} exited with {}: {}{}",
            out.status,
            stdout.trim(),
            stderr.trim()
        ));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

fn resolve_tag(version: &str, explicit: Option<&str>) -> String {
    explicit
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map_or_else(|| format!("v{version}"), str::to_owned)
}

fn is_checkpoint_tag(tag: &str) -> bool {
    if let Some((_, suffix)) = tag.rsplit_once("-r") {
        !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit())
    } else {
        false
    }
}

fn channel_for_release(version: &str, tag: &str) -> &'static str {
    if version.contains("-alpha.") {
        "alpha"
    } else if version.contains("-beta.") {
        "beta"
    } else if version.contains("-rc.") {
        "rc"
    } else if is_checkpoint_tag(tag) {
        "alpha"
    } else {
        "stable"
    }
}

fn copy_regular(src: &Path, dst: &Path) -> Result<(), String> {
    let meta =
        fs::symlink_metadata(src).map_err(|e| format!("Cannot stat '{}': {e}", src.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(format!(
            "Source '{}' must be a regular file.",
            src.display()
        ));
    }
    fs::copy(src, dst).map_err(|e| {
        format!(
            "Cannot copy '{}' to '{}': {e}",
            src.display(),
            dst.display()
        )
    })?;
    Ok(())
}

fn windows_bsdtar_path_from(system_root: Option<&OsStr>) -> PathBuf {
    system_root
        .map(PathBuf::from)
        .map(|sr| sr.join("System32").join("tar.exe"))
        .filter(|p| p.is_file())
        .unwrap_or_else(|| PathBuf::from("tar"))
}

fn windows_bsdtar_path() -> PathBuf {
    windows_bsdtar_path_from(env::var_os("SystemRoot").as_deref())
}

fn windows_powershell_bin() -> &'static str {
    let probe = Command::new("pwsh")
        .args(["-NoProfile", "-Command", "$PSVersionTable.PSVersion.Major"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if probe.is_ok_and(|s| s.success()) {
        "pwsh"
    } else {
        "powershell"
    }
}

fn ps_single_quote(raw: &str) -> String {
    raw.replace('\'', "''")
}

fn archive_stage(stage_dir: &Path, archive_path: &Path, is_windows: bool) -> Result<(), String> {
    if is_windows {
        if cfg!(windows) {
            let _ = fs::remove_file(archive_path);
            let tar_bin = windows_bsdtar_path();
            let mut tar_cmd = Command::new(&tar_bin);
            tar_cmd
                .args(["-a", "-cf"])
                .arg(archive_path)
                .arg("-C")
                .arg(stage_dir)
                .arg(".");
            if run_checked(&mut tar_cmd, "tar.exe -a -cf").is_ok() {
                return Ok(());
            }
            let _ = fs::remove_file(archive_path);
            let shell = windows_powershell_bin();
            let stage_glob = ps_single_quote(&stage_dir.join("*").to_string_lossy());
            let out_escaped = ps_single_quote(&archive_path.to_string_lossy());
            let script = format!(
                "$ErrorActionPreference = 'Stop'; Compress-Archive -Path '{stage_glob}' -DestinationPath '{out_escaped}' -Force"
            );
            let mut cmd = Command::new(shell);
            cmd.args(["-NoProfile", "-Command", &script]);
            run_checked(&mut cmd, &format!("{shell} Compress-Archive"))?;
        } else {
            let mut cmd = Command::new("zip");
            cmd.current_dir(stage_dir)
                .args(["-qr"])
                .arg(archive_path)
                .arg(".");
            run_checked(&mut cmd, "zip")?;
        }
    } else {
        let mut cmd = Command::new("tar");
        cmd.args(["-czf"])
            .arg(archive_path)
            .arg("-C")
            .arg(stage_dir)
            .arg(".");
        run_checked(&mut cmd, "tar -czf")?;
    }
    Ok(())
}

fn extract_archive(archive: &Path, dst: &Path) -> Result<(), String> {
    let name = archive
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| "Invalid archive filename.".to_owned())?;
    if name.ends_with(".zip") {
        if cfg!(windows) {
            let tar_bin = windows_bsdtar_path();
            let mut tar_cmd = Command::new(&tar_bin);
            tar_cmd.args(["-xf"]).arg(archive).args(["-C"]).arg(dst);
            if run_checked(&mut tar_cmd, "tar.exe -xf").is_ok() {
                return Ok(());
            }
            let shell = windows_powershell_bin();
            let src_escaped = ps_single_quote(&archive.to_string_lossy());
            let dst_escaped = ps_single_quote(&dst.to_string_lossy());
            let script = format!(
                "$ErrorActionPreference = 'Stop'; Expand-Archive -LiteralPath '{src_escaped}' -DestinationPath '{dst_escaped}' -Force"
            );
            let mut cmd = Command::new(shell);
            cmd.args(["-NoProfile", "-Command", &script]);
            run_checked(&mut cmd, &format!("{shell} Expand-Archive"))?;
        } else {
            let mut cmd = Command::new("unzip");
            cmd.args(["-q"]).arg(archive).args(["-d"]).arg(dst);
            run_checked(&mut cmd, "unzip")?;
        }
    } else if name.ends_with(".tar.gz") {
        let mut cmd = Command::new("tar");
        cmd.args(["-xzf"]).arg(archive).args(["-C"]).arg(dst);
        run_checked(&mut cmd, "tar -xzf")?;
    } else {
        return Err(format!("Unsupported archive format '{name}'."));
    }
    Ok(())
}

fn write_sha256sums_for_dir(out_dir: &Path) -> Result<BTreeMap<String, String>, String> {
    let mut entries: Vec<DirEntry> = fs::read_dir(out_dir)
        .map_err(|e| format!("Cannot read '{}': {e}", out_dir.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("Cannot list '{}': {e}", out_dir.display()))?;
    if entries.len() > MAX_DIR_ENTRIES {
        return Err("Too many files in output directory.".to_owned());
    }
    entries.sort_by_key(DirEntry::file_name);

    let mut sums = BTreeMap::new();
    let mut body = String::new();
    for entry in entries {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name == "SHA256SUMS"
            || name == "SHA256SUMS.sig"
            || name.starts_with('.')
            || !(name.ends_with(".tar.gz") || name.ends_with(".zip"))
        {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| format!("Cannot stat '{}': {e}", path.display()))?;
        if meta.file_type().is_symlink() || !meta.file_type().is_file() {
            continue;
        }
        let digest = sha256_file(&path)?;
        body.push_str(&format!("{digest}  {name}\n"));
        sums.insert(name, digest);
    }
    write_atomic_nofollow(&out_dir.join("SHA256SUMS"), body.as_bytes())?;
    Ok(sums)
}

fn cmd_dist(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let version = read_version(repo_root)?;
    let mut triples: Vec<String> = Vec::new();
    let mut profile = "dist".to_owned();
    let mut out_dir = repo_root.join("dist").join(format!("v{version}"));

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--triple" => triples.push(next_val(args, &mut i, "--triple")?.to_owned()),
            "--profile" => {
                let raw = next_val(args, &mut i, "--profile")?;
                if !matches!(raw, "dist" | "release") {
                    return Err(format!("Unsupported profile '{raw}'. Use dist or release."));
                }
                profile = raw.to_owned();
            }
            "--out" => {
                let p = PathBuf::from(next_val(args, &mut i, "--out")?);
                out_dir = if p.is_absolute() {
                    p
                } else {
                    repo_root.join(p)
                };
            }
            other => return Err(format!("Unknown dist argument '{other}'.")),
        }
        i += 1;
    }
    if triples.is_empty() {
        return Err("Pass at least one --triple <target>.".to_owned());
    }
    fs::create_dir_all(&out_dir)
        .map_err(|e| format!("Cannot create '{}': {e}", out_dir.display()))?;

    for triple in &triples {
        if !triple
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(format!("Invalid target triple '{triple}'."));
        }
        let is_windows = triple.contains("-windows-");
        println!("==> [dist] Building {PKG_NAME} {triple} (profile={profile})");
        let mut build = Command::new("cargo");
        build.current_dir(repo_root).args([
            "build",
            "--locked",
            "--profile",
            &profile,
            "--target",
            triple,
            "-p",
            PKG_NAME,
            "--bin",
            BIN_NAME,
        ]);
        run_checked(&mut build, &format!("cargo build ({triple})"))?;

        let stage = make_temp_dir("srx-hub-dist-stage")?;
        let bin_dir = stage.path.join("bin");
        fs::create_dir_all(&bin_dir)
            .map_err(|e| format!("Cannot create '{}': {e}", bin_dir.display()))?;
        let filename = if is_windows {
            format!("{BIN_NAME}.exe")
        } else {
            BIN_NAME.to_owned()
        };
        let src_bin = repo_root
            .join("target")
            .join(triple)
            .join(&profile)
            .join(&filename);
        copy_regular(&src_bin, &bin_dir.join(&filename))?;
        for doc in ["LICENSE", "NOTICE", "README.md"] {
            copy_regular(&repo_root.join(doc), &stage.path.join(doc))?;
        }
        let ext = if is_windows { "zip" } else { "tar.gz" };
        let archive_path = out_dir.join(format!("{ARCHIVE_PREFIX}-v{version}-{triple}.{ext}"));
        archive_stage(&stage.path, &archive_path, is_windows)?;
        println!("OK: wrote {}", archive_path.display());
    }
    write_sha256sums_for_dir(&out_dir)?;
    Ok(())
}

fn cmd_smoke(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let version = read_version(repo_root)?;
    let mut archive: Option<PathBuf> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--archive" => {
                let p = PathBuf::from(next_val(args, &mut i, "--archive")?);
                archive = Some(if p.is_absolute() {
                    p
                } else {
                    repo_root.join(p)
                });
            }
            other => return Err(format!("Unknown smoke argument '{other}'.")),
        }
        i += 1;
    }
    let archive = archive.ok_or_else(|| "Missing required --archive <path>.".to_owned())?;
    let meta = fs::symlink_metadata(&archive)
        .map_err(|e| format!("Cannot stat '{}': {e}", archive.display()))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err("Archive must be a regular non-symlink file.".to_owned());
    }

    let tmp = make_temp_dir("srx-hub-smoke")?;
    extract_archive(&archive, &tmp.path)?;
    for doc in ["LICENSE", "NOTICE", "README.md"] {
        if !tmp.path.join(doc).is_file() {
            return Err(format!("Archive missing required file '{doc}'."));
        }
    }
    let is_windows = archive
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.ends_with(".zip"));
    let bin_file = if is_windows {
        format!("{BIN_NAME}.exe")
    } else {
        BIN_NAME.to_owned()
    };
    let bin_path = tmp.path.join("bin").join(&bin_file);
    if !bin_path.is_file() {
        return Err(format!("Archive missing 'bin/{bin_file}'."));
    }
    let ver_out = run_checked(
        Command::new(&bin_path).arg("--version"),
        &format!("{BIN_NAME} --version"),
    )?;
    let expected = format!("{BIN_NAME} {version}");
    if !ver_out.trim().contains(&expected) {
        return Err(format!(
            "Unexpected --version output: '{}' (expected '{expected}').",
            ver_out.trim()
        ));
    }
    let _ = run_checked(
        Command::new(&bin_path).arg("--help"),
        &format!("{BIN_NAME} --help"),
    )?;
    println!("OK: smoke-tested {} ({expected})", archive.display());
    Ok(())
}

fn hash_or_pending(sums: &BTreeMap<String, String>, filename: &str) -> String {
    sums.get(filename)
        .cloned()
        .unwrap_or_else(|| PENDING.to_owned())
}

fn render_homebrew_formula(
    class_name: &str,
    version: &str,
    tag: &str,
    sums: &BTreeMap<String, String>,
) -> String {
    let base = format!("{REPO_URL}/releases/download/{tag}");
    let mac_arm = format!("{ARCHIVE_PREFIX}-v{version}-aarch64-apple-darwin.tar.gz");
    let mac_x64 = format!("{ARCHIVE_PREFIX}-v{version}-x86_64-apple-darwin.tar.gz");
    let lin_arm = format!("{ARCHIVE_PREFIX}-v{version}-aarch64-unknown-linux-gnu.tar.gz");
    let lin_x64 = format!("{ARCHIVE_PREFIX}-v{version}-x86_64-unknown-linux-gnu.tar.gz");

    format!(
        r##"class {class_name} < Formula
  desc "{DESCRIPTION}"
  homepage "{HOMEPAGE}"
  version "{version}"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "{base}/{mac_arm}"
      sha256 "{mac_arm_sha}"
    end
    on_intel do
      url "{base}/{mac_x64}"
      sha256 "{mac_x64_sha}"
    end
  end

  on_linux do
    on_arm do
      url "{base}/{lin_arm}"
      sha256 "{lin_arm_sha}"
    end
    on_intel do
      url "{base}/{lin_x64}"
      sha256 "{lin_x64_sha}"
    end
  end

  def install
    bin.install "bin/{BIN_NAME}"
    doc.install "LICENSE", "NOTICE", "README.md"
  end

  test do
    assert_match version.to_s, shell_output("#{{bin}}/{BIN_NAME} --version")
    system bin/"{BIN_NAME}", "--help"
  end
end
"##,
        mac_arm_sha = hash_or_pending(sums, &mac_arm),
        mac_x64_sha = hash_or_pending(sums, &mac_x64),
        lin_arm_sha = hash_or_pending(sums, &lin_arm),
        lin_x64_sha = hash_or_pending(sums, &lin_x64),
    )
}

fn render_scoop_manifest(version: &str, tag: &str, sums: &BTreeMap<String, String>) -> String {
    let base = format!("{REPO_URL}/releases/download/{tag}");
    let x64_zip = format!("{ARCHIVE_PREFIX}-v{version}-x86_64-pc-windows-msvc.zip");
    let arm64_zip = format!("{ARCHIVE_PREFIX}-v{version}-aarch64-pc-windows-msvc.zip");

    format!(
        r#"{{
  "version": "{version}",
  "description": "{DESCRIPTION}",
  "homepage": "{HOMEPAGE}",
  "license": "Apache-2.0",
  "architecture": {{
    "64bit": {{
      "url": "{base}/{x64_zip}",
      "hash": "{x64_sha}"
    }},
    "arm64": {{
      "url": "{base}/{arm64_zip}",
      "hash": "{arm64_sha}"
    }}
  }},
  "bin": [
    "bin/{BIN_NAME}.exe"
  ],
  "autoupdate": {{
    "architecture": {{
      "64bit": {{
        "url": "{REPO_URL}/releases/download/v$version/{ARCHIVE_PREFIX}-v$version-x86_64-pc-windows-msvc.zip"
      }},
      "arm64": {{
        "url": "{REPO_URL}/releases/download/v$version/{ARCHIVE_PREFIX}-v$version-aarch64-pc-windows-msvc.zip"
      }}
    }}
  }}
}}
"#,
        x64_sha = hash_or_pending(sums, &x64_zip),
        arm64_sha = hash_or_pending(sums, &arm64_zip),
    )
}

fn render_release_json(
    version: &str,
    tag: &str,
    channel: &str,
    sums: &BTreeMap<String, String>,
) -> String {
    let items: Vec<String> = sums
        .iter()
        .map(|(name, digest)| {
            format!(
                "    {{\n      \"name\": \"{name}\",\n      \"sha256\": \"{digest}\",\n      \"url\": \"{REPO_URL}/releases/download/{tag}/{name}\"\n    }}"
            )
        })
        .collect();
    format!(
        "{{\n  \"name\": \"{PKG_NAME}\",\n  \"version\": \"{version}\",\n  \"tag\": \"{tag}\",\n  \"channel\": \"{channel}\",\n  \"artifacts\": [\n{}\n  ]\n}}\n",
        items.join(",\n")
    )
}

fn cmd_assemble(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let version = read_version(repo_root)?;
    let mut out_dir = repo_root.join("dist").join(format!("v{version}"));
    let mut explicit_tag: Option<String> = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                let p = PathBuf::from(next_val(args, &mut i, "--out")?);
                out_dir = if p.is_absolute() {
                    p
                } else {
                    repo_root.join(p)
                };
            }
            "--tag" => explicit_tag = Some(next_val(args, &mut i, "--tag")?.to_owned()),
            other => return Err(format!("Unknown assemble argument '{other}'.")),
        }
        i += 1;
    }
    let tag = resolve_tag(&version, explicit_tag.as_deref());
    let channel = channel_for_release(&version, &tag);
    let sums = write_sha256sums_for_dir(&out_dir)?;
    if sums.is_empty() {
        return Err(format!(
            "No release archives found in '{}'.",
            out_dir.display()
        ));
    }
    let rel_json = render_release_json(&version, &tag, channel, &sums);
    write_atomic_nofollow(
        &out_dir.join(format!("release-v{version}.json")),
        rel_json.as_bytes(),
    )?;
    write_atomic_nofollow(
        &out_dir.join(format!("channel-{channel}.json")),
        rel_json.as_bytes(),
    )?;
    let hb = render_homebrew_formula(FORMULA_CLASS, &version, &tag, &sums);
    let scoop = render_scoop_manifest(&version, &tag, &sums);
    let hb_dir = out_dir.join("manifests").join("homebrew");
    let scoop_dir = out_dir.join("manifests").join("scoop");
    write_atomic_nofollow(&hb_dir.join(format!("{FORMULA_NAME}.rb")), hb.as_bytes())?;
    write_atomic_nofollow(
        &scoop_dir.join(format!("{FORMULA_NAME}.json")),
        scoop.as_bytes(),
    )?;
    write_atomic_nofollow(&out_dir.join(format!("{FORMULA_NAME}.rb")), hb.as_bytes())?;
    write_atomic_nofollow(
        &out_dir.join(format!("{FORMULA_NAME}.json")),
        scoop.as_bytes(),
    )?;
    if channel != "stable" {
        let suffix = match channel {
            "alpha" => "Alpha",
            "beta" => "Beta",
            "rc" => "Rc",
            _ => "",
        };
        let hb_ch =
            render_homebrew_formula(&format!("{FORMULA_CLASS}{suffix}"), &version, &tag, &sums);
        write_atomic_nofollow(
            &hb_dir.join(format!("{FORMULA_NAME}-{channel}.rb")),
            hb_ch.as_bytes(),
        )?;
        write_atomic_nofollow(
            &scoop_dir.join(format!("{FORMULA_NAME}-{channel}.json")),
            scoop.as_bytes(),
        )?;
    }
    println!(
        "OK: assembled {} artifacts for {PKG_NAME} {tag} (channel={channel})",
        sums.len()
    );
    Ok(())
}

fn check_no_pending(dir: &Path) -> Result<(), String> {
    if !dir.is_dir() {
        return Ok(());
    }
    let entries = fs::read_dir(dir).map_err(|e| format!("Cannot read '{}': {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("Cannot read entry: {e}"))?;
        let path = entry.path();
        if path.is_dir() {
            check_no_pending(&path)?;
        } else if path.is_file() {
            let meta = fs::symlink_metadata(&path)
                .map_err(|e| format!("Cannot stat '{}': {e}", path.display()))?;
            if meta.len() > MAX_RELEASE_META_BYTES {
                continue;
            }
            let text = fs::read_to_string(&path)
                .map_err(|e| format!("Cannot read '{}': {e}", path.display()))?;
            if text.contains(PENDING) {
                return Err(format!("Manifest '{}' contains {PENDING}.", path.display()));
            }
        }
    }
    Ok(())
}

fn cmd_verify(repo_root: &Path, args: &[String]) -> Result<(), String> {
    let version = read_version(repo_root)?;
    let mut out_dir = repo_root.join("dist").join(format!("v{version}"));
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--out" => {
                let p = PathBuf::from(next_val(args, &mut i, "--out")?);
                out_dir = if p.is_absolute() {
                    p
                } else {
                    repo_root.join(p)
                };
            }
            other => return Err(format!("Unknown verify argument '{other}'.")),
        }
        i += 1;
    }
    let sums_path = out_dir.join("SHA256SUMS");
    let sums_text = fs::read_to_string(&sums_path)
        .map_err(|e| format!("Cannot read '{}': {e}", sums_path.display()))?;
    let mut count = 0usize;
    for line in sums_text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let Some((expected, name)) = trimmed.split_once("  ") else {
            return Err(format!("Malformed SHA256SUMS line: '{trimmed}'."));
        };
        if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(format!("Invalid digest for '{name}'."));
        }
        if name.contains('/') || name.contains('\\') || name.contains("..") {
            return Err(format!("Unsafe filename '{name}'."));
        }
        let actual = sha256_file(&out_dir.join(name))?;
        if actual != expected.to_ascii_lowercase() {
            return Err(format!("SHA-256 mismatch for '{name}'."));
        }
        count += 1;
    }
    if count == 0 {
        return Err("SHA256SUMS has no entries.".to_owned());
    }
    check_no_pending(&out_dir.join("manifests"))?;
    println!(
        "OK: verified {count} artifact checksums in {}",
        out_dir.display()
    );
    Ok(())
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    let repo_root = env::current_dir().map_err(|e| format!("Cannot read cwd: {e}"))?;
    let Some(cmd) = args.first().map(String::as_str) else {
        return Err("Usage: release-xtask <dist|smoke|assemble|verify> [options]".to_owned());
    };
    let rest = &args[1..];
    match cmd {
        "dist" => cmd_dist(&repo_root, rest),
        "smoke" => cmd_smoke(&repo_root, rest),
        "assemble" => cmd_assemble(&repo_root, rest),
        "verify" => cmd_verify(&repo_root, rest),
        other => Err(format!("Unknown subcommand '{other}'.")),
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("ERR: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_hex(c: char) -> String {
        std::iter::repeat_n(c, 64).collect()
    }

    #[test]
    fn resolve_tag_and_channel_work() {
        assert_eq!(resolve_tag("0.0.1", None), "v0.0.1");
        assert_eq!(resolve_tag("0.0.1", Some("v0.0.1-r2")), "v0.0.1-r2");
        assert_eq!(channel_for_release("0.0.1", "v0.0.1"), "stable");
        assert_eq!(channel_for_release("0.0.1", "v0.0.1-r2"), "alpha");
        assert_eq!(channel_for_release("0.1.0-rc.1", "v0.1.0-rc.1"), "rc");
    }

    #[test]
    fn manifests_contain_exact_hashes_and_no_pending() {
        let mut sums = BTreeMap::new();
        for name in [
            "hub-v0.0.1-aarch64-apple-darwin.tar.gz",
            "hub-v0.0.1-x86_64-apple-darwin.tar.gz",
            "hub-v0.0.1-aarch64-unknown-linux-gnu.tar.gz",
            "hub-v0.0.1-x86_64-unknown-linux-gnu.tar.gz",
            "hub-v0.0.1-x86_64-pc-windows-msvc.zip",
            "hub-v0.0.1-aarch64-pc-windows-msvc.zip",
        ] {
            sums.insert(name.to_owned(), fake_hex('b'));
        }
        let hb = render_homebrew_formula(FORMULA_CLASS, "0.0.1", "v0.0.1", &sums);
        let sc = render_scoop_manifest("0.0.1", "v0.0.1", &sums);
        assert!(!hb.contains(PENDING));
        assert!(!sc.contains(PENDING));
        assert!(hb.contains("bin.install \"bin/srx-hub\""));
        assert!(hb.contains("https://github.com/Tantrh/hub/releases/download/v0.0.1/"));
        assert!(sc.contains("\"bin/srx-hub.exe\""));
    }

    #[test]
    fn windows_bsdtar_path_prefers_existing_system32_tar() {
        let Ok(tmp) = make_temp_dir("srx-hub-bsdtar-test") else {
            panic!("failed creating temp dir");
        };
        assert_eq!(
            windows_bsdtar_path_from(Some(tmp.path.as_os_str())),
            PathBuf::from("tar")
        );
        let sys32 = tmp.path.join("System32");
        assert!(fs::create_dir_all(&sys32).is_ok());
        let tar_exe = sys32.join("tar.exe");
        assert!(fs::write(&tar_exe, b"").is_ok());
        assert_eq!(
            windows_bsdtar_path_from(Some(tmp.path.as_os_str())),
            tar_exe
        );
        assert_eq!(ps_single_quote("C:\\it's\\dir"), "C:\\it''s\\dir");
    }

    #[test]
    fn verify_checks_real_sha256sums() {
        let Ok(tmp) = make_temp_dir("srx-hub-verify-test") else {
            panic!("failed creating temp dir");
        };
        assert!(fs::write(tmp.path.join("VERSION"), "0.0.1\n").is_ok());
        assert!(fs::write(tmp.path.join("hub-v0.0.1-test.tar.gz"), b"abc").is_ok());
        assert!(write_sha256sums_for_dir(&tmp.path).is_ok());
        let out = tmp.path.to_string_lossy().into_owned();
        assert!(cmd_verify(&tmp.path, &["--out".to_owned(), out]).is_ok());
    }
}
