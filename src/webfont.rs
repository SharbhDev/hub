//! Deterministic pure-Rust WOFF 1.0 encoder and webfont staging for `srx-hub`.
//!
//! Uses `flate2` (`rust_backend` / `miniz_oxide`, RFC 1950 zlib) and `crate::tuf::sha256_hex_lower`.

use crate::tuf::{HubError, sha256_hex_lower};
use flate2::Compression;
use flate2::write::ZlibEncoder;
use std::fmt::Write as _;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;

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

fn align4(n: usize) -> usize {
    (n + 3) & !3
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
    let file =
        fs::File::open(path).map_err(|e| invalid(format!("open '{}': {e}", path.display())))?;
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

    let mut total_sfnt_size = dir_end;
    let mut payloads: Vec<(&SfntTableEntry<'_>, Vec<u8>)> = Vec::with_capacity(num_tables);
    for entry in &tables {
        let orig_len = entry.raw.len();
        total_sfnt_size = total_sfnt_size
            .checked_add(align4(orig_len))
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
        let pad = align4(comp_len) - comp_len;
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
    if name.is_empty()
        || name.len() > 128
        || !name.ends_with(".ttf")
        || name.contains('/')
        || name.contains('\\')
        || name.contains("..")
        || name.contains('\0')
        || name.chars().any(char::is_control)
    {
        return Err(invalid(format!("Unsafe webfont subset filename '{name}'.")));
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
    let mut cur_filename: Option<String> = None;
    let mut cur_family: Option<String> = None;
    let mut cur_weight: Option<u16> = None;
    let mut cur_style: Option<String> = None;
    let mut cur_range: Option<String> = None;
    let mut cur_sha: Option<String> = None;

    let flush = |filename: &mut Option<String>,
                 family: &mut Option<String>,
                 weight: &mut Option<u16>,
                 style: &mut Option<String>,
                 range: &mut Option<String>,
                 sha: &mut Option<String>,
                 out: &mut Vec<ManifestSubsetEntry>|
     -> Result<(), HubError> {
        let Some(fname) = filename.take() else {
            return Ok(());
        };
        validate_single_subset_filename(&fname)?;
        let fam = family
            .take()
            .ok_or_else(|| invalid(format!("'{fname}' missing family.")))?;
        let wt = weight
            .take()
            .ok_or_else(|| invalid(format!("'{fname}' missing weight.")))?;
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
        let sh = sha
            .take()
            .ok_or_else(|| invalid(format!("'{fname}' missing sha256.")))?;
        if sh.len() != 64 || !sh.bytes().all(|b| b.is_ascii_hexdigit()) {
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
                &mut cur_filename,
                &mut cur_family,
                &mut cur_weight,
                &mut cur_style,
                &mut cur_range,
                &mut cur_sha,
                &mut entries,
            )?;
            continue;
        }
        if let Some((k, v)) = line.split_once('=') {
            let key = k.trim();
            let val = v.trim().trim_matches('"');
            match key {
                "filename" => cur_filename = Some(val.to_owned()),
                "family" => cur_family = Some(val.to_owned()),
                "weight" => {
                    let parsed = val
                        .parse::<u16>()
                        .map_err(|_| invalid(format!("Invalid font weight '{val}'.")))?;
                    cur_weight = Some(parsed);
                }
                "style" => cur_style = Some(val.to_owned()),
                "unicode_range" => cur_range = Some(val.to_owned()),
                "sha256" => cur_sha = Some(val.to_owned()),
                _ => {}
            }
        }
    }
    flush(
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

    let out_fonts_dir = out_dir.join("fonts");
    fs::create_dir_all(&out_fonts_dir)
        .map_err(|e| invalid(format!("mkdir '{}': {e}", out_fonts_dir.display())))?;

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
        let hash8 = &sha256_hex_lower(&woff)[..8];
        let stem = e.filename.trim_end_matches(".ttf");
        let out_name = format!("{stem}-{hash8}.woff");
        let out_path = out_fonts_dir.join(&out_name);
        fs::write(&out_path, &woff)
            .map_err(|err| invalid(format!("write '{}': {err}", out_path.display())))?;

        total_woff_bytes = total_woff_bytes.saturating_add(woff.len() as u64);
        if total_woff_bytes > MAX_WEBFONT_TOTAL_BYTES {
            return Err(invalid(format!(
                "Emitted fonts/ size {total_woff_bytes} B exceeds {MAX_WEBFONT_TOTAL_BYTES} B cap."
            )));
        }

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
}
