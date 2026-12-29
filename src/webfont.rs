//! Deterministic pure-Rust WOFF 1.0 encoder and webfont staging for `srx-hub`.
//!
//! Uses `flate2` (`rust_backend` / `miniz_oxide`, RFC 1950 zlib) and `crate::tuf::sha256_hex_lower`.

use crate::tuf::{HubError, sha256_hex_lower};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use std::collections::BTreeSet;
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};

/// Hard budget ceiling for all emitted WOFF 1.0 files under `fonts/` (`1.5 MiB`).
pub const MAX_WEBFONT_TOTAL_BYTES: u64 = 1_572_864;

const MAX_MANIFEST_BYTES: u64 = 1_048_576;
const MAX_TTF_BYTES: u64 = 8 * 1024 * 1024;
const WOFF_SIGNATURE: u32 = 0x774F_4646; // "wOFF"
const WOFF_HEADER_LEN: usize = 44;
const WOFF_DIR_ENTRY_LEN: usize = 20;

/// Metadata describing one staged, content-hashed WOFF 1.0 webfont slice.
#[derive(Debug, Clone)]
pub struct EmittedWebfont {
    pub rel_path: String,
    pub family: String,
    pub weight: u16,
    pub style: String,
    pub unicode_range: String,
    pub woff_bytes: usize,
}

#[derive(Debug, Clone)]
struct ManifestSubsetEntry {
    filename: String,
    family: String,
    weight: u16,
    style: String,
    unicode_range: String,
    sha256: String,
}

struct SfntTableEntry<'a> {
    tag: [u8; 4],
    checksum: u32,
    raw: &'a [u8],
}

fn invalid(detail: impl Into<String>) -> HubError {
    HubError::InvalidMetadata {
        detail: detail.into(),
    }
}

fn read_u16_be(data: &[u8], off: usize) -> Result<u16, HubError> {
    let slice = data
        .get(off..off + 2)
        .ok_or_else(|| invalid("SFNT data truncated reading u16."))?;
    Ok(u16::from_be_bytes([slice[0], slice[1]]))
}

fn read_u32_be(data: &[u8], off: usize) -> Result<u32, HubError> {
    let slice = data
        .get(off..off + 4)
        .ok_or_else(|| invalid("SFNT data truncated reading u32."))?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn checked_align4(n: usize) -> Result<usize, HubError> {
    n.checked_add(3)
        .map(|v| v & !3)
        .ok_or_else(|| invalid("WOFF alignment length overflow."))
}

static ATOMIC_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[cfg(unix)]
const fn unix_o_nofollow() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "ios"
    ))]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0o100000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0x2_0000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "ios",
        target_os = "linux"
    )))]
    {
        0
    }
}

#[cfg(unix)]
const fn unix_o_nonblock() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "ios"
    ))]
    {
        0x0004
    }
    #[cfg(target_os = "linux")]
    {
        0x0800
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "ios",
        target_os = "linux"
    )))]
    {
        0
    }
}

fn is_system_root_symlink(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        matches!(path.to_str(), Some("/var" | "/tmp" | "/etc"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

fn ensure_safe_dir_nofollow(dir: &Path) -> Result<(), HubError> {
    for ancestor in dir.ancestors() {
        if ancestor.as_os_str().is_empty() || is_system_root_symlink(ancestor) {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(ancestor)
            && (meta.file_type().is_symlink() || !meta.file_type().is_dir())
        {
            return Err(invalid(format!(
                "webfont directory ancestor '{}' must be a regular non-symlink directory",
                ancestor.display()
            )));
        }
    }
    match fs::symlink_metadata(dir) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
                return Err(invalid(format!(
                    "webfont directory '{}' must be a regular non-symlink directory",
                    dir.display()
                )));
            }
            Ok(())
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir).map_err(|e| invalid(format!("mkdir '{}': {e}", dir.display())))
        }
        Err(err) => Err(invalid(format!("stat '{}': {err}", dir.display()))),
    }
}

fn write_atomic_nofollow(path: &Path, bytes: &[u8]) -> Result<(), HubError> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        return Err(invalid(format!(
            "refusing to overwrite non-regular or symlink webfont target '{}'",
            path.display()
        )));
    }
    let parent = path
        .parent()
        .ok_or_else(|| invalid(format!("webfont path '{}' has no parent", path.display())))?;
    let file_name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        invalid(format!(
            "webfont path '{}' has invalid filename",
            path.display()
        ))
    })?;
    let seq = ATOMIC_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp-{}-{seq}", std::process::id()));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
        opts.mode(0o644);
    }
    let mut file = opts
        .open(&tmp_path)
        .map_err(|e| invalid(format!("create temp '{}': {e}", tmp_path.display())))?;
    if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(invalid(format!("write '{}': {err}", path.display())));
    }
    drop(file);
    if let Ok(meta) = fs::symlink_metadata(path)
        && (meta.file_type().is_symlink() || !meta.file_type().is_file())
    {
        let _ = fs::remove_file(&tmp_path);
        return Err(invalid(format!(
            "refusing to overwrite non-regular or symlink webfont target '{}'",
            path.display()
        )));
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(invalid(format!("rename '{}': {err}", path.display())));
    }
    Ok(())
}

fn read_regular_bytes_capped(path: &Path, cap: u64) -> Result<Vec<u8>, HubError> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| invalid(format!("stat '{}': {e}", path.display())))?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(invalid(format!(
            "webfont input '{}' must be a regular non-symlink file",
            path.display()
        )));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        opts.custom_flags(unix_o_nofollow() | unix_o_nonblock());
    }
    let file = opts
        .open(path)
        .map_err(|e| invalid(format!("open '{}': {e}", path.display())))?;
    let file_meta = file
        .metadata()
        .map_err(|e| invalid(format!("fstat '{}': {e}", path.display())))?;
    if !file_meta.file_type().is_file() {
        return Err(invalid(format!(
            "webfont input '{}' changed to non-regular file during open",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (file_meta.dev(), file_meta.ino()) != (meta.dev(), meta.ino()) {
            return Err(invalid(format!(
                "webfont input '{}' changed identity during open",
                path.display()
            )));
        }
    }
    let mut buf = Vec::new();
    file.take(cap.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(|e| invalid(format!("read '{}': {e}", path.display())))?;
    if buf.len() as u64 > cap {
        return Err(invalid(format!(
            "webfont input '{}' exceeds {cap} byte cap",
            path.display()
        )));
    }
    Ok(buf)
}

fn read_regular_utf8_capped(path: &Path, cap: u64) -> Result<String, HubError> {
    let bytes = read_regular_bytes_capped(path, cap)?;
    String::from_utf8(bytes).map_err(|e| {
        invalid(format!(
            "webfont manifest '{}' is not valid UTF-8: {e}",
            path.display()
        ))
    })
}

/// Encodes a valid SFNT/TTF binary deterministically into W3C WOFF 1.0 (`font/woff`).
///
/// Each table is compressed independently using RFC 1950 zlib (`flate2::Compression::best()`).
/// If compression does not reduce size, the table is stored uncompressed per WOFF 1.0 spec.
pub fn encode_ttf_to_woff1(ttf: &[u8]) -> Result<Vec<u8>, HubError> {
    if ttf.len() < 12 {
        return Err(invalid("SFNT input shorter than 12-byte offset table."));
    }
    let flavor = read_u32_be(ttf, 0)?;
    if flavor != 0x0001_0000 && flavor != 0x4F54_544F && flavor != 0x7472_7565 {
        return Err(invalid(format!("Unsupported SFNT flavor 0x{flavor:08X}.")));
    }
    let num_tables = usize::from(read_u16_be(ttf, 4)?);
    if num_tables == 0 || num_tables > 64 {
        return Err(invalid(format!("Invalid SFNT numTables {num_tables}.")));
    }
    let dir_end = 12usize
        .checked_add(num_tables * 16)
        .ok_or_else(|| invalid("SFNT table directory overflow."))?;
    if dir_end > ttf.len() {
        return Err(invalid("SFNT table directory extends beyond EOF."));
    }

    let mut tables: Vec<SfntTableEntry<'_>> = Vec::with_capacity(num_tables);
    for i in 0..num_tables {
        let base = 12 + i * 16;
        let tag = [ttf[base], ttf[base + 1], ttf[base + 2], ttf[base + 3]];
        let checksum = read_u32_be(ttf, base + 4)?;
        let offset = read_u32_be(ttf, base + 8)? as usize;
        let length = read_u32_be(ttf, base + 12)? as usize;
        if offset < dir_end {
            return Err(invalid(format!(
                "SFNT table `{}` overlaps offset table or directory.",
                String::from_utf8_lossy(&tag)
            )));
        }
        let end = offset
            .checked_add(length)
            .ok_or_else(|| invalid("SFNT table range overflow."))?;
        if end > ttf.len() {
            return Err(invalid(format!(
                "SFNT table `{}` extends beyond EOF.",
                String::from_utf8_lossy(&tag)
            )));
        }
        tables.push(SfntTableEntry {
            tag,
            checksum,
            raw: &ttf[offset..end],
        });
    }
    tables.sort_by_key(|t| t.tag);
    if tables.windows(2).any(|w| w[0].tag == w[1].tag) {
        return Err(invalid("SFNT table directory contains duplicate tags."));
    }

    let mut total_sfnt_size = dir_end;
    let mut payloads: Vec<(&SfntTableEntry<'_>, Vec<u8>)> = Vec::with_capacity(num_tables);
    for entry in &tables {
        let orig_len = entry.raw.len();
        let aligned_orig = checked_align4(orig_len)?;
        total_sfnt_size = total_sfnt_size
            .checked_add(aligned_orig)
            .ok_or_else(|| invalid("WOFF totalSfntSize overflow."))?;
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::best());
        enc.write_all(entry.raw)
            .map_err(|e| invalid(format!("WOFF zlib write failed: {e}")))?;
        let compressed = enc
            .finish()
            .map_err(|e| invalid(format!("WOFF zlib finish failed: {e}")))?;
        let stored = if compressed.len() < orig_len {
            compressed
        } else {
            entry.raw.to_vec()
        };
        payloads.push((entry, stored));
    }

    let data_start = WOFF_HEADER_LEN + num_tables * WOFF_DIR_ENTRY_LEN;
    let mut cur_offset = data_start;
    let mut dir_bytes = Vec::with_capacity(num_tables * WOFF_DIR_ENTRY_LEN);
    let mut data_bytes = Vec::new();
    for (entry, stored) in &payloads {
        let comp_len = stored.len();
        let orig_len = entry.raw.len();
        let off_u32 = u32::try_from(cur_offset).map_err(|_| invalid("WOFF offset overflow."))?;
        let comp_u32 =
            u32::try_from(comp_len).map_err(|_| invalid("WOFF compressed length overflow."))?;
        let orig_u32 =
            u32::try_from(orig_len).map_err(|_| invalid("WOFF original length overflow."))?;
        dir_bytes.extend_from_slice(&entry.tag);
        dir_bytes.extend_from_slice(&off_u32.to_be_bytes());
        dir_bytes.extend_from_slice(&comp_u32.to_be_bytes());
        dir_bytes.extend_from_slice(&orig_u32.to_be_bytes());
        dir_bytes.extend_from_slice(&entry.checksum.to_be_bytes());
        data_bytes.extend_from_slice(stored);
        let pad = checked_align4(comp_len)? - comp_len;
        if pad > 0 {
            data_bytes.resize(data_bytes.len() + pad, 0);
        }
        cur_offset = cur_offset
            .checked_add(comp_len + pad)
            .ok_or_else(|| invalid("WOFF payload offset overflow."))?;
    }

    let total_len = data_start + data_bytes.len();
    let total_len_u32 =
        u32::try_from(total_len).map_err(|_| invalid("WOFF total length overflow."))?;
    let num_tables_u16 =
        u16::try_from(num_tables).map_err(|_| invalid("WOFF numTables overflow."))?;
    let total_sfnt_u32 =
        u32::try_from(total_sfnt_size).map_err(|_| invalid("WOFF totalSfntSize overflow."))?;

    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(&WOFF_SIGNATURE.to_be_bytes());
    out.extend_from_slice(&flavor.to_be_bytes());
    out.extend_from_slice(&total_len_u32.to_be_bytes());
    out.extend_from_slice(&num_tables_u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&total_sfnt_u32.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&0u16.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&0u32.to_be_bytes());
    out.extend_from_slice(&dir_bytes);
    out.extend_from_slice(&data_bytes);
    Ok(out)
}

fn validate_single_subset_filename(name: &str) -> Result<(), HubError> {
    let stem = name.strip_suffix(".ttf").unwrap_or("");
    if name.is_empty()
        || name.len() > 128
        || stem.is_empty()
        || name.starts_with('.')
        || name.contains("..")
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        return Err(invalid(format!("Unsafe webfont subset filename '{name}'.")));
    }
    Ok(())
}

fn validate_css_font_family(family: &str) -> Result<(), HubError> {
    if family.is_empty()
        || family.len() > 128
        || family.trim() != family
        || !family
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b' ' | b'-' | b'_'))
    {
        return Err(invalid(format!("Unsafe CSS font-family '{family}'.")));
    }
    Ok(())
}

fn parse_unicode_hex_point(hex: &str) -> Option<u32> {
    if hex.is_empty() || hex.len() > 6 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let val = u32::from_str_radix(hex, 16).ok()?;
    (val <= 0x10_FFFF).then_some(val)
}

fn validate_css_unicode_range(range: &str) -> Result<(), HubError> {
    if range.is_empty() || range.len() > 1_024 || range.trim() != range {
        return Err(invalid(format!("Invalid CSS unicode-range '{range}'.")));
    }
    for raw_tok in range.split(',') {
        let tok = raw_tok.trim();
        let body = tok
            .strip_prefix("U+")
            .or_else(|| tok.strip_prefix("u+"))
            .ok_or_else(|| invalid(format!("Invalid CSS unicode-range token '{tok}'.")))?;
        if body.is_empty() || body.len() > 13 {
            return Err(invalid(format!("Invalid CSS unicode-range token '{tok}'.")));
        }
        if let Some((start_hex, end_hex)) = body.split_once('-') {
            let Some(start) = parse_unicode_hex_point(start_hex) else {
                return Err(invalid(format!("Invalid CSS unicode-range start '{tok}'.")));
            };
            let Some(end) = parse_unicode_hex_point(end_hex) else {
                return Err(invalid(format!("Invalid CSS unicode-range end '{tok}'.")));
            };
            if start > end {
                return Err(invalid(format!(
                    "Inverted CSS unicode-range bounds '{tok}'."
                )));
            }
        } else if body.contains('?') {
            if body.len() > 6 {
                return Err(invalid(format!(
                    "Invalid CSS unicode-range wildcard '{tok}'."
                )));
            }
            let prefix = body.trim_end_matches('?');
            if prefix.contains('?') || !prefix.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(invalid(format!(
                    "Invalid CSS unicode-range wildcard '{tok}'."
                )));
            }
        } else if parse_unicode_hex_point(body).is_none() {
            return Err(invalid(format!(
                "Invalid CSS unicode-range codepoint '{tok}'."
            )));
        }
    }
    Ok(())
}

fn parse_web_manifest(text: &str) -> Result<Vec<ManifestSubsetEntry>, HubError> {
    let upper = text.to_ascii_uppercase();
    if upper.contains("OFL") || upper.contains("OPEN FONT LICENSE") {
        return Err(invalid(
            "web-manifest.toml references forbidden OFL license.",
        ));
    }
    let mut entries = Vec::new();
    let mut in_subset = false;
    let mut cur_filename: Option<String> = None;
    let mut cur_family: Option<String> = None;
    let mut cur_weight: Option<u16> = None;
    let mut cur_style: Option<String> = None;
    let mut cur_range: Option<String> = None;
    let mut cur_sha: Option<String> = None;

    let flush = |active: bool,
                 filename: &mut Option<String>,
                 family: &mut Option<String>,
                 weight: &mut Option<u16>,
                 style: &mut Option<String>,
                 range: &mut Option<String>,
                 sha: &mut Option<String>,
                 out: &mut Vec<ManifestSubsetEntry>|
     -> Result<(), HubError> {
        if !active {
            return Ok(());
        }
        let fname = filename
            .take()
            .ok_or_else(|| invalid("[[subset]] block missing filename."))?;
        validate_single_subset_filename(&fname)?;
        let fam = family
            .take()
            .ok_or_else(|| invalid(format!("'{fname}' missing family.")))?;
        validate_css_font_family(&fam)?;
        let wt = weight
            .take()
            .ok_or_else(|| invalid(format!("'{fname}' missing weight.")))?;
        if !(1..=1000).contains(&wt) {
            return Err(invalid(format!(
                "'{fname}' has out-of-range CSS font-weight {wt}."
            )));
        }
        let st = style
            .take()
            .ok_or_else(|| invalid(format!("'{fname}' missing style.")))?;
        if st != "normal" && st != "italic" {
            return Err(invalid(format!(
                "'{fname}' has invalid CSS font-style '{st}'."
            )));
        }
        let ur = range
            .take()
            .ok_or_else(|| invalid(format!("'{fname}' missing unicode_range.")))?;
        validate_css_unicode_range(&ur)?;
        let sh = sha
            .take()
            .ok_or_else(|| invalid(format!("'{fname}' missing sha256.")))?;
        if sh.len() != 64
            || !sh.bytes().all(|b| b.is_ascii_hexdigit())
            || sh.bytes().all(|b| b == b'0')
        {
            return Err(invalid(format!("'{fname}' has invalid sha256 digest.")));
        }
        out.push(ManifestSubsetEntry {
            filename: fname,
            family: fam,
            weight: wt,
            style: st,
            unicode_range: ur,
            sha256: sh.to_ascii_lowercase(),
        });
        Ok(())
    };

    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line == "[[subset]]" {
            flush(
                in_subset,
                &mut cur_filename,
                &mut cur_family,
                &mut cur_weight,
                &mut cur_style,
                &mut cur_range,
                &mut cur_sha,
                &mut entries,
            )?;
            in_subset = true;
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"');
            if matches!(
                key,
                "filename" | "family" | "weight" | "style" | "unicode_range" | "sha256"
            ) && !in_subset
            {
                return Err(invalid(format!(
                    "web-manifest.toml key '{key}' outside [[subset]] block."
                )));
            }
            match key {
                "filename" => {
                    if cur_filename.is_some() {
                        return Err(invalid(
                            "web-manifest.toml duplicate key 'filename' in [[subset]] block.",
                        ));
                    }
                    cur_filename = Some(val.to_owned());
                }
                "family" => {
                    if cur_family.is_some() {
                        return Err(invalid(
                            "web-manifest.toml duplicate key 'family' in [[subset]] block.",
                        ));
                    }
                    cur_family = Some(val.to_owned());
                }
                "weight" => {
                    if cur_weight.is_some() {
                        return Err(invalid(
                            "web-manifest.toml duplicate key 'weight' in [[subset]] block.",
                        ));
                    }
                    let parsed = val
                        .parse::<u16>()
                        .map_err(|_| invalid(format!("Invalid font weight '{val}'.")))?;
                    cur_weight = Some(parsed);
                }
                "style" => {
                    if cur_style.is_some() {
                        return Err(invalid(
                            "web-manifest.toml duplicate key 'style' in [[subset]] block.",
                        ));
                    }
                    cur_style = Some(val.to_owned());
                }
                "unicode_range" => {
                    if cur_range.is_some() {
                        return Err(invalid(
                            "web-manifest.toml duplicate key 'unicode_range' in [[subset]] block.",
                        ));
                    }
                    cur_range = Some(val.to_owned());
                }
                "sha256" => {
                    if cur_sha.is_some() {
                        return Err(invalid(
                            "web-manifest.toml duplicate key 'sha256' in [[subset]] block.",
                        ));
                    }
                    cur_sha = Some(val.to_owned());
                }
                _ => {}
            }
        }
    }
    flush(
        in_subset,
        &mut cur_filename,
        &mut cur_family,
        &mut cur_weight,
        &mut cur_style,
        &mut cur_range,
        &mut cur_sha,
        &mut entries,
    )?;
    if entries.is_empty() {
        return Err(invalid(
            "web-manifest.toml contains zero [[subset]] entries.",
        ));
    }
    let mut seen_filenames = BTreeSet::new();
    for entry in &entries {
        if !seen_filenames.insert(entry.filename.as_str()) {
            return Err(invalid(format!(
                "web-manifest.toml contains duplicate subset filename '{}'.",
                entry.filename
            )));
        }
    }
    Ok(entries)
}

/// Validates subset TTFs against `web-manifest.toml`, encodes each to content-hashed WOFF 1.0
/// under `out_dir/fonts/`, and returns `(emitted_list, @font-face CSS)` using root-relative `/fonts/` URLs.
pub fn stage_webfonts(
    fonts_dir: &Path,
    out_dir: &Path,
) -> Result<(Vec<EmittedWebfont>, String), HubError> {
    let dir_meta = fs::symlink_metadata(fonts_dir)
        .map_err(|e| invalid(format!("stat fonts_dir '{}': {e}", fonts_dir.display())))?;
    if dir_meta.file_type().is_symlink() || !dir_meta.file_type().is_dir() {
        return Err(invalid(format!(
            "fonts_dir '{}' must be a regular non-symlink directory",
            fonts_dir.display()
        )));
    }
    let manifest_path = fonts_dir.join("web-manifest.toml");
    let manifest_text = read_regular_utf8_capped(&manifest_path, MAX_MANIFEST_BYTES)?;
    let entries = parse_web_manifest(&manifest_text)?;

    ensure_safe_dir_nofollow(out_dir)?;
    let out_fonts_dir = out_dir.join("fonts");
    ensure_safe_dir_nofollow(&out_fonts_dir)?;

    let mut emitted = Vec::with_capacity(entries.len());
    let mut css = String::from("/* --- Self-hosted Apache-2.0 WOFF 1.0 webfonts --- */\n");
    let mut total_woff_bytes = 0u64;

    for e in entries {
        let src_path = fonts_dir.join(&e.filename);
        let ttf = read_regular_bytes_capped(&src_path, MAX_TTF_BYTES)?;
        let actual_sha = sha256_hex_lower(&ttf);
        if actual_sha != e.sha256 {
            return Err(invalid(format!(
                "Webfont subset '{}' SHA-256 mismatch (manifest={}, actual={actual_sha}).",
                e.filename, e.sha256
            )));
        }
        let woff = encode_ttf_to_woff1(&ttf)?;
        total_woff_bytes = total_woff_bytes
            .checked_add(woff.len() as u64)
            .ok_or_else(|| invalid("Emitted fonts/ total size overflow."))?;
        if total_woff_bytes > MAX_WEBFONT_TOTAL_BYTES {
            return Err(invalid(format!(
                "Emitted fonts/ size {total_woff_bytes} B exceeds {MAX_WEBFONT_TOTAL_BYTES} B cap."
            )));
        }
        let hash8 = &sha256_hex_lower(&woff)[..8];
        let stem = e.filename.trim_end_matches(".ttf");
        let out_name = format!("{stem}-{hash8}.woff");
        let out_path = out_fonts_dir.join(&out_name);
        write_atomic_nofollow(&out_path, &woff)?;

        let _ = writeln!(
            css,
            "@font-face {{ font-family: \"{}\"; font-weight: {}; font-style: {}; font-display: swap; src: url('/fonts/{out_name}') format('woff'); unicode-range: {}; }}",
            e.family, e.weight, e.style, e.unicode_range
        );
        emitted.push(EmittedWebfont {
            rel_path: format!("fonts/{out_name}"),
            family: e.family,
            weight: e.weight,
            style: e.style,
            unicode_range: e.unicode_range,
            woff_bytes: woff.len(),
        });
    }
    Ok((emitted, css))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::read::ZlibDecoder;

    fn minimal_sfnt() -> Vec<u8> {
        let mut head = vec![0u8; 54];
        head[0..4].copy_from_slice(&0x0001_0000u32.to_be_bytes());
        let mut name = b"Apache-2.0 clean-room test table padding data repeated ".repeat(8);
        while !name.len().is_multiple_of(4) {
            name.push(0);
        }
        let head_off = 12 + 2 * 16;
        let name_off = head_off + 56;
        let mut out = Vec::new();
        out.extend_from_slice(&0x0001_0000u32.to_be_bytes());
        out.extend_from_slice(&2u16.to_be_bytes());
        out.extend_from_slice(&32u16.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(b"head");
        out.extend_from_slice(&0x1234_5678u32.to_be_bytes());
        out.extend_from_slice(&(head_off as u32).to_be_bytes());
        out.extend_from_slice(&(head.len() as u32).to_be_bytes());
        out.extend_from_slice(b"name");
        out.extend_from_slice(&0x8765_4321u32.to_be_bytes());
        out.extend_from_slice(&(name_off as u32).to_be_bytes());
        out.extend_from_slice(&(name.len() as u32).to_be_bytes());
        out.extend_from_slice(&head);
        out.extend_from_slice(&[0u8; 2]);
        out.extend_from_slice(&name);
        out
    }

    #[test]
    fn woff1_round_trips_tables_and_rejects_malformed_sfnt() {
        let sfnt = minimal_sfnt();
        let woff = encode_ttf_to_woff1(&sfnt).unwrap_or_else(|e| panic!("encode failed: {e}"));
        assert_eq!(&woff[0..4], b"wOFF");
        assert_eq!(
            read_u32_be(&woff, 8).unwrap_or(0) as usize,
            woff.len(),
            "WOFF length header mismatch"
        );
        assert_eq!(read_u16_be(&woff, 12).unwrap_or(0), 2);
        let entry = WOFF_HEADER_LEN + WOFF_DIR_ENTRY_LEN;
        assert_eq!(&woff[entry..entry + 4], b"name");
        let off = read_u32_be(&woff, entry + 4).unwrap_or(0) as usize;
        let comp_len = read_u32_be(&woff, entry + 8).unwrap_or(0) as usize;
        let orig_len = read_u32_be(&woff, entry + 12).unwrap_or(0) as usize;
        assert!(comp_len < orig_len, "expected zlib compression on name");
        let mut dec = ZlibDecoder::new(&woff[off..off + comp_len]);
        let mut inflated = Vec::new();
        dec.read_to_end(&mut inflated)
            .unwrap_or_else(|e| panic!("zlib inflate failed: {e}"));
        assert_eq!(inflated.len(), orig_len);
        assert!(inflated.starts_with(b"Apache-2.0 clean-room test table"));

        assert!(encode_ttf_to_woff1(&[0u8; 4]).is_err());
        assert!(encode_ttf_to_woff1(&[0xFFu8; 32]).is_err());
    }

    #[test]
    fn parse_manifest_rejects_ofl_and_unsafe_paths() {
        let sha = "a".repeat(64);
        let ofl = format!(
            "license = \"SIL Open Font License 1.1\"\n[[subset]]\nfilename = \"a.ttf\"\nfamily = \"Test\"\nweight = 400\nstyle = \"normal\"\nunicode_range = \"U+0020-007E\"\nsha256 = \"{sha}\"\n"
        );
        assert!(parse_web_manifest(&ofl).is_err());

        let traversal = format!(
            "[[subset]]\nfilename = \"../evil.ttf\"\nfamily = \"Test\"\nweight = 400\nstyle = \"normal\"\nunicode_range = \"U+0020-007E\"\nsha256 = \"{sha}\"\n"
        );
        assert!(parse_web_manifest(&traversal).is_err());
    }

    #[test]
    fn stage_webfonts_verifies_sha256_and_emits_root_relative_woff() {
        let dir = std::env::temp_dir().join(format!("srx_hub_webfont_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let fonts_dir = dir.join("fonts-in");
        let out_dir = dir.join("dist");
        fs::create_dir_all(&fonts_dir).unwrap_or_else(|e| panic!("mkdir fonts-in: {e}"));

        let sfnt = minimal_sfnt();
        let sha = sha256_hex_lower(&sfnt);
        fs::write(
            fonts_dir.join("SharbhMonoNerdFont-Regular-latin.ttf"),
            &sfnt,
        )
        .unwrap_or_else(|e| panic!("write ttf: {e}"));

        let bad_manifest = format!(
            "[[subset]]\nfilename = \"SharbhMonoNerdFont-Regular-latin.ttf\"\nfamily = \"Sharbh Mono Nerd Font\"\nweight = 400\nstyle = \"normal\"\nunicode_range = \"U+0020-007E\"\nsha256 = \"{}\"\n",
            "0".repeat(64)
        );
        fs::write(fonts_dir.join("web-manifest.toml"), bad_manifest)
            .unwrap_or_else(|e| panic!("write bad manifest: {e}"));
        assert!(stage_webfonts(&fonts_dir, &out_dir).is_err());

        let good_manifest = format!(
            "[[subset]]\nfilename = \"SharbhMonoNerdFont-Regular-latin.ttf\"\nfamily = \"Sharbh Mono Nerd Font\"\nweight = 400\nstyle = \"normal\"\nunicode_range = \"U+0020-007E\"\nsha256 = \"{sha}\"\n"
        );
        fs::write(fonts_dir.join("web-manifest.toml"), good_manifest)
            .unwrap_or_else(|e| panic!("write good manifest: {e}"));

        let (emitted, css) = stage_webfonts(&fonts_dir, &out_dir)
            .unwrap_or_else(|e| panic!("stage_webfonts failed: {e}"));
        assert_eq!(emitted.len(), 1);
        assert!(
            emitted[0]
                .rel_path
                .starts_with("fonts/SharbhMonoNerdFont-Regular-latin-")
        );
        assert!(emitted[0].rel_path.ends_with(".woff"));
        let woff = fs::read(out_dir.join(&emitted[0].rel_path))
            .unwrap_or_else(|e| panic!("read emitted woff: {e}"));
        assert_eq!(&woff[0..4], b"wOFF");
        assert!(css.contains("@font-face"));
        assert!(css.contains("font-family: \"Sharbh Mono Nerd Font\""));
        assert!(css.contains("src: url('/fonts/SharbhMonoNerdFont-Regular-latin-"));
        assert!(css.contains("format('woff')"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_manifest_rejects_css_injection_bad_weight_and_duplicate_filenames() {
        let sha = "a".repeat(64);
        let bad_family = format!(
            "[[subset]]\nfilename = \"a.ttf\"\nfamily = \"Foo\\\"; }} body {{ color: red; }} /*\"\nweight = 400\nstyle = \"normal\"\nunicode_range = \"U+0020-007E\"\nsha256 = \"{sha}\"\n"
        );
        assert!(parse_web_manifest(&bad_family).is_err());

        let bad_range = format!(
            "[[subset]]\nfilename = \"a.ttf\"\nfamily = \"Test\"\nweight = 400\nstyle = \"normal\"\nunicode_range = \"U+0020; }} @import url(https://evil.example);\"\nsha256 = \"{sha}\"\n"
        );
        assert!(parse_web_manifest(&bad_range).is_err());

        let inverted_range = format!(
            "[[subset]]\nfilename = \"a.ttf\"\nfamily = \"Test\"\nweight = 400\nstyle = \"normal\"\nunicode_range = \"U+007E-0020\"\nsha256 = \"{sha}\"\n"
        );
        assert!(parse_web_manifest(&inverted_range).is_err());

        let css_breakout_filename = format!(
            "[[subset]]\nfilename = \"a')b.ttf\"\nfamily = \"Test\"\nweight = 400\nstyle = \"normal\"\nunicode_range = \"U+0020-007E\"\nsha256 = \"{sha}\"\n"
        );
        assert!(parse_web_manifest(&css_breakout_filename).is_err());

        let zero_weight = format!(
            "[[subset]]\nfilename = \"a.ttf\"\nfamily = \"Test\"\nweight = 0\nstyle = \"normal\"\nunicode_range = \"U+0020-007E\"\nsha256 = \"{sha}\"\n"
        );
        assert!(parse_web_manifest(&zero_weight).is_err());

        let dup_filename = format!(
            "[[subset]]\nfilename = \"a.ttf\"\nfamily = \"Test\"\nweight = 400\nstyle = \"normal\"\nunicode_range = \"U+0020-007E\"\nsha256 = \"{sha}\"\n[[subset]]\nfilename = \"a.ttf\"\nfamily = \"Test\"\nweight = 700\nstyle = \"normal\"\nunicode_range = \"U+0020-007E\"\nsha256 = \"{sha}\"\n"
        );
        assert!(parse_web_manifest(&dup_filename).is_err());

        let wildcard_and_multi = format!(
            "[[subset]]\nfilename = \"a.ttf\"\nfamily = \"Sharbh Mono Nerd Font\"\nweight = 400\nstyle = \"normal\"\nunicode_range = \"U+0020-007E, U+00??, U+2500\"\nsha256 = \"{sha}\"\n"
        );
        assert!(parse_web_manifest(&wildcard_and_multi).is_ok());

        let dup_key = format!(
            "[[subset]]\nfilename = \"a.ttf\"\nfamily = \"Test\"\nweight = 400\nstyle = \"normal\"\nunicode_range = \"U+0020-007E\"\nsha256 = \"{sha}\"\nsha256 = \"{}\"\n",
            "b".repeat(64)
        );
        assert!(parse_web_manifest(&dup_key).is_err());

        let missing_filename = format!(
            "[[subset]]\nfamily = \"Test\"\nweight = 400\nstyle = \"normal\"\nunicode_range = \"U+0020-007E\"\nsha256 = \"{sha}\"\n"
        );
        assert!(parse_web_manifest(&missing_filename).is_err());

        let stray_key = format!(
            "filename = \"a.ttf\"\n[[subset]]\nfilename = \"b.ttf\"\nfamily = \"Test\"\nweight = 400\nstyle = \"normal\"\nunicode_range = \"U+0020-007E\"\nsha256 = \"{sha}\"\n"
        );
        assert!(parse_web_manifest(&stray_key).is_err());

        let zero_sha = format!(
            "[[subset]]\nfilename = \"a.ttf\"\nfamily = \"Test\"\nweight = 400\nstyle = \"normal\"\nunicode_range = \"U+0020-007E\"\nsha256 = \"{}\"\n",
            "0".repeat(64)
        );
        assert!(parse_web_manifest(&zero_sha).is_err());
    }

    #[test]
    fn encode_ttf_rejects_duplicate_tags_and_directory_overlap() {
        let mut dup_sfnt = minimal_sfnt();
        // Overwrite second table tag `name` (at offset 12 + 16 = 28) with `head`.
        dup_sfnt[28..32].copy_from_slice(b"head");
        assert!(encode_ttf_to_woff1(&dup_sfnt).is_err());

        let mut overlap_sfnt = minimal_sfnt();
        // Set first table offset (at 12 + 8 = 20) to 4 (inside offset table).
        overlap_sfnt[20..24].copy_from_slice(&4u32.to_be_bytes());
        assert!(encode_ttf_to_woff1(&overlap_sfnt).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn stage_webfonts_rejects_symlink_output_dir() {
        use std::os::unix::fs::symlink;

        let dir = std::env::temp_dir().join(format!(
            "srx_hub_webfont_symlink_test_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        let fonts_dir = dir.join("fonts-in");
        let out_dir = dir.join("dist");
        let target_dir = dir.join("outside");
        fs::create_dir_all(&fonts_dir).unwrap_or_else(|e| panic!("mkdir fonts-in: {e}"));
        fs::create_dir_all(&out_dir).unwrap_or_else(|e| panic!("mkdir dist: {e}"));
        fs::create_dir_all(&target_dir).unwrap_or_else(|e| panic!("mkdir outside: {e}"));

        let sfnt = minimal_sfnt();
        let sha = sha256_hex_lower(&sfnt);
        fs::write(fonts_dir.join("test.ttf"), &sfnt).unwrap_or_else(|e| panic!("write ttf: {e}"));
        let manifest = format!(
            "[[subset]]\nfilename = \"test.ttf\"\nfamily = \"Sharbh Mono Nerd Font\"\nweight = 400\nstyle = \"normal\"\nunicode_range = \"U+0020-007E\"\nsha256 = \"{sha}\"\n"
        );
        fs::write(fonts_dir.join("web-manifest.toml"), manifest)
            .unwrap_or_else(|e| panic!("write manifest: {e}"));
        symlink(&target_dir, out_dir.join("fonts"))
            .unwrap_or_else(|e| panic!("symlink out/fonts: {e}"));

        assert!(stage_webfonts(&fonts_dir, &out_dir).is_err());

        let sym_out = dir.join("sym-dist");
        symlink(&target_dir, &sym_out).unwrap_or_else(|e| panic!("symlink sym-dist: {e}"));
        assert!(stage_webfonts(&fonts_dir, &sym_out.join("nested")).is_err());
        assert!(!target_dir.join("nested").exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
