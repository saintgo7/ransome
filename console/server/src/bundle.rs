use std::collections::{HashMap, HashSet};
use std::io::{Cursor, Read};

use ed25519_dalek::{Signature, VerifyingKey};
use serde::Serialize;
use sha2::{Digest, Sha256};
use zip::ZipArchive;

pub const MAX_ZIP_BYTES: usize = 64 * 1024 * 1024;
const MAX_ENTRIES: usize = 4096;
const MAX_TOTAL_UNCOMPRESSED: u64 = 512 * 1024 * 1024;
const MAX_MANIFEST: u64 = 1024 * 1024;
const MAX_SIG: u64 = 4096;
const MAX_FILE: u64 = 128 * 1024 * 1024;

pub const DEV_PUBKEY: [u8; 32] = [
    0x3f, 0x25, 0x7f, 0x78, 0x83, 0x66, 0x76, 0x30, 0xe8, 0xf3, 0xc7, 0x85, 0xf1, 0x4a, 0xc3, 0x46,
    0x64, 0xc1, 0x64, 0xfc, 0x2d, 0x06, 0xc5, 0x7a, 0x10, 0x1c, 0x90, 0x49, 0x93, 0x92, 0xb1, 0x51,
];
pub const REL_PUBKEY: [u8; 32] = [
    0x1d, 0xa7, 0x5f, 0xca, 0x36, 0x6b, 0xef, 0x91, 0x3a, 0xe6, 0x44, 0x5c, 0x60, 0x49, 0x0d, 0x4c,
    0x32, 0x4b, 0xe3, 0x7a, 0x7a, 0x90, 0x18, 0x3c, 0x9a, 0xa8, 0x75, 0x8e, 0x8c, 0xfa, 0x0f, 0xfb,
];

#[derive(Clone)]
pub struct BundleKeys {
    pub dev: [u8; 32],
    pub rel: [u8; 32],
}

impl Default for BundleKeys {
    fn default() -> Self {
        Self {
            dev: DEV_PUBKEY,
            rel: REL_PUBKEY,
        }
    }
}

impl BundleKeys {
    fn get(&self, kind: &str) -> Option<[u8; 32]> {
        match kind {
            "DEV" => Some(self.dev),
            "REL" if self.rel != [0u8; 32] => Some(self.rel),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Problem {
    pub path: String,
    pub kind: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct VerifyResult {
    pub ok: bool,
    pub version: u64,
    pub key: String,
    pub problems: Vec<Problem>,
}

#[derive(Clone, Debug)]
struct EntryInfo {
    index: usize,
    name: String,
    is_dir: bool,
    size: u64,
}

#[derive(Clone, Debug)]
struct ManifestEntry {
    path: String,
    size: u64,
    hash: [u8; 32],
    valid: bool,
}

fn problem(problems: &mut Vec<Problem>, path: &str, kind: &str) {
    problems.push(Problem {
        path: path.to_string(),
        kind: kind.to_string(),
    });
}

#[cfg(test)]
fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX.get((b >> 4) as usize).copied().unwrap_or(b'0') as char);
        out.push(HEX.get((b & 15) as usize).copied().unwrap_or(b'0') as char);
    }
    out
}

fn hex_32(s: &str) -> Option<[u8; 32]> {
    if s.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    let bytes = s.as_bytes();
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = (*bytes.get(i * 2)? as char).to_digit(16)?;
        let lo = (*bytes.get(i * 2 + 1)? as char).to_digit(16)?;
        *slot = (hi * 16 + lo) as u8;
    }
    Some(out)
}

fn valid_manifest_path(path: &str) -> bool {
    if path.is_empty() || !path.is_ascii() || path.starts_with('/') {
        return false;
    }
    if path.contains('\\') || path.contains(':') {
        return false;
    }
    if path.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return false;
    }
    path.split('/')
        .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
}

fn parse_header(line: &str) -> Option<(u64, String)> {
    let parts: Vec<&str> = line.split(' ').collect();
    if parts.len() != 5
        || parts.first() != Some(&"RGB1")
        || parts.get(1) != Some(&"version")
        || parts.get(3) != Some(&"key")
    {
        return None;
    }
    let version = parts.get(2)?.parse::<u64>().ok()?;
    let key = (*parts.get(4)?).to_string();
    if key != "DEV" && key != "REL" {
        return None;
    }
    Some((version, key))
}

fn parse_manifest(
    text: &str,
    problems: &mut Vec<Problem>,
) -> (Option<(u64, String)>, Vec<ManifestEntry>) {
    let mut lines: Vec<&str> = text.split('\n').collect();
    let header = lines.first().copied().unwrap_or("");
    let parsed_header = parse_header(header);
    if parsed_header.is_none() {
        problem(problems, "MANIFEST.txt", "key");
    }
    if lines.last() == Some(&"") {
        lines.pop();
    }
    let mut entries = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut prev: Option<String> = None;
    for line in lines.into_iter().skip(1) {
        if line.is_empty() {
            problem(problems, "MANIFEST.txt", "traversal");
            continue;
        }
        let mut parts = line.splitn(3, ' ');
        let hash_s = parts.next().unwrap_or("");
        let size_s = parts.next().unwrap_or("");
        let path = parts.next().unwrap_or("");
        let hash = hex_32(hash_s);
        if hash.is_none() {
            problem(problems, path, "hash");
        }
        let size = size_s.parse::<u64>().ok();
        if size.is_none() {
            problem(problems, path, "size");
        }
        if !valid_manifest_path(path) {
            problem(problems, path, "traversal");
            continue;
        }
        if path.to_ascii_lowercase().starts_with("manifest.") {
            problem(problems, path, "extra");
        }
        if path == "autorun.inf" || path.starts_with("autorun.inf/") {
            problem(problems, path, "autorun");
        } else if let Some(kind) = special_kind(path) {
            problem(problems, path, kind);
        }
        if !seen.insert(path.to_ascii_lowercase()) {
            problem(problems, path, "duplicate");
        }
        if let Some(prev_path) = prev.as_ref() {
            if path.as_bytes() < prev_path.as_bytes() {
                problem(problems, path, "traversal");
            }
        }
        prev = Some(path.to_string());
        entries.push(ManifestEntry {
            path: path.to_string(),
            size: size.unwrap_or(0),
            hash: hash.unwrap_or([0u8; 32]),
            valid: hash.is_some() && size.is_some(),
        });
    }
    (parsed_header, entries)
}

fn read_entry(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    index: usize,
    limit: u64,
) -> Result<Vec<u8>, String> {
    let file = archive.by_index(index).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let mut limited = file.take(limit.saturating_add(1));
    limited.read_to_end(&mut out).map_err(|e| e.to_string())?;
    if out.len() as u64 > limit {
        return Err("too large".into());
    }
    Ok(out)
}

fn hash_entry(
    archive: &mut ZipArchive<Cursor<&[u8]>>,
    index: usize,
    limit: u64,
) -> Result<(u64, [u8; 32]), String> {
    let file = archive.by_index(index).map_err(|e| e.to_string())?;
    let mut limited = file.take(limit.saturating_add(1));
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    let mut total = 0u64;
    loop {
        let n = limited.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > limit {
            return Err("too large".into());
        }
        if let Some(slice) = buf.get(..n) {
            hasher.update(slice);
        }
    }
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok((total, out))
}

fn special_kind(path: &str) -> Option<&'static str> {
    let base = path.rsplit('/').next().unwrap_or(path);
    if base.eq_ignore_ascii_case("autorun.inf") {
        return Some("autorun");
    }
    if base.to_ascii_lowercase().ends_with(".lnk") {
        return Some("shortcut");
    }
    if base.eq_ignore_ascii_case("desktop.ini") || base.eq_ignore_ascii_case("thumbs.db") {
        return Some("hidden");
    }
    if path
        .split('/')
        .any(|seg| seg.starts_with('.') && seg != "." && seg != "..")
    {
        return Some("hidden");
    }
    None
}

fn zip_entry_count_hint(bytes: &[u8]) -> Option<usize> {
    let start = bytes.len().saturating_sub(22 + 65_535);
    let tail = bytes.get(start..)?;
    if tail.len() < 22 {
        return None;
    }
    for i in (0..=tail.len() - 22).rev() {
        if tail.get(i..i + 4) == Some(b"PK\x05\x06") {
            let lo = *tail.get(i + 10)?;
            let hi = *tail.get(i + 11)?;
            return Some(u16::from_le_bytes([lo, hi]) as usize);
        }
    }
    None
}

fn bad_zip_path(name: &str) -> bool {
    if name.starts_with('/') || name.contains('\\') || name.contains(':') {
        return true;
    }
    if name.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return true;
    }
    let trimmed = name.strip_suffix('/').unwrap_or(name);
    if trimmed.split('/').any(|seg| seg.is_empty()) {
        return true;
    }
    name.split('/').any(|seg| seg == ".." || seg == ".")
}

pub fn verify_bundle(bytes: &[u8], keys: &BundleKeys, installed: u64) -> VerifyResult {
    let mut problems: Vec<Problem> = Vec::new();
    if bytes.len() > MAX_ZIP_BYTES {
        return VerifyResult {
            ok: false,
            version: 0,
            key: "UNKNOWN".into(),
            problems: vec![Problem {
                path: String::new(),
                kind: "size".into(),
            }],
        };
    }
    if zip_entry_count_hint(bytes).is_some_and(|count| count > MAX_ENTRIES) {
        problem(&mut problems, "", "size");
        return VerifyResult {
            ok: false,
            version: 0,
            key: "UNKNOWN".into(),
            problems,
        };
    }
    let mut archive = match ZipArchive::new(Cursor::new(bytes)) {
        Ok(a) => a,
        Err(_) => {
            return VerifyResult {
                ok: false,
                version: 0,
                key: "UNKNOWN".into(),
                problems: vec![Problem {
                    path: String::new(),
                    kind: "signature".into(),
                }],
            }
        }
    };
    if archive.len() > MAX_ENTRIES {
        problem(&mut problems, "", "size");
        return VerifyResult {
            ok: false,
            version: 0,
            key: "UNKNOWN".into(),
            problems,
        };
    }

    let mut entries: Vec<EntryInfo> = Vec::new();
    let mut total_uncompressed = 0u64;
    let mut exact_names: HashSet<String> = HashSet::new();
    for i in 0..archive.len() {
        let (name, is_dir, is_symlink, size, name_ok) = match archive.by_index(i) {
            Ok(file) => {
                let raw = file.name_raw();
                let name_ok = std::str::from_utf8(raw).is_ok();
                let name = String::from_utf8_lossy(raw).to_string();
                let is_dir = file.is_dir() || name.ends_with('/');
                (name, is_dir, file.is_symlink(), file.size(), name_ok)
            }
            Err(_) => {
                problem(&mut problems, "", "hash");
                continue;
            }
        };
        if !name_ok {
            problem(&mut problems, &name, "traversal");
        }
        if bad_zip_path(&name) {
            problem(&mut problems, &name, "traversal");
        }
        if is_symlink {
            problem(&mut problems, &name, "traversal");
        }
        if !is_dir && !exact_names.insert(name.clone()) {
            problem(&mut problems, &name, "duplicate");
        }
        total_uncompressed = total_uncompressed.saturating_add(size);
        entries.push(EntryInfo {
            index: i,
            name,
            is_dir,
            size,
        });
    }
    if total_uncompressed > MAX_TOTAL_UNCOMPRESSED {
        problem(&mut problems, "", "size");
        return VerifyResult {
            ok: false,
            version: 0,
            key: "UNKNOWN".into(),
            problems,
        };
    }

    let prefix = if entries
        .iter()
        .any(|e| !e.is_dir && e.name.starts_with("RANSOME/"))
    {
        "RANSOME/"
    } else {
        ""
    };
    let manifest_name = format!("{prefix}MANIFEST.txt");
    let sig_name = format!("{prefix}MANIFEST.sig");
    let manifest_entry = entries
        .iter()
        .find(|e| !e.is_dir && e.name == manifest_name);
    let sig_entry = entries.iter().find(|e| !e.is_dir && e.name == sig_name);

    let manifest_bytes = match manifest_entry {
        Some(entry) => match read_entry(&mut archive, entry.index, MAX_MANIFEST) {
            Ok(data) => Some(data),
            Err(_) => {
                problem(&mut problems, &manifest_name, "size");
                None
            }
        },
        None => {
            problem(&mut problems, &manifest_name, "missing");
            None
        }
    };
    let sig_bytes = match sig_entry {
        Some(entry) => match read_entry(&mut archive, entry.index, MAX_SIG) {
            Ok(data) => Some(data),
            Err(_) => {
                problem(&mut problems, &sig_name, "signature");
                None
            }
        },
        None => {
            problem(&mut problems, &sig_name, "signature");
            None
        }
    };

    let mut version = 0u64;
    let mut key_name = "UNKNOWN".to_string();
    let mut header_ok = false;
    let mut manifest_entries: Vec<ManifestEntry> = Vec::new();
    if let Some(data) = manifest_bytes.as_ref() {
        match std::str::from_utf8(data) {
            Ok(text) => {
                let (header, parsed) = parse_manifest(text, &mut problems);
                manifest_entries = parsed;
                if let Some((v, k)) = header {
                    version = v;
                    header_ok = true;
                    if let Some(public) = keys.get(&k) {
                        key_name = k.clone();
                        if let Some(sig_data) = sig_bytes.as_ref() {
                            let verified = if sig_data.len() == 64 {
                                sig_data
                                    .get(..64)
                                    .and_then(|s| Signature::from_slice(s).ok())
                                    .and_then(|sig| {
                                        VerifyingKey::from_bytes(&public)
                                            .ok()
                                            .map(|vk| vk.verify_strict(data, &sig).is_ok())
                                    })
                                    .unwrap_or(false)
                            } else {
                                false
                            };
                            if !verified {
                                problem(&mut problems, &sig_name, "signature");
                            }
                        }
                    } else {
                        problem(&mut problems, &manifest_name, "key");
                    }
                } else if sig_bytes.is_none() {
                    problem(&mut problems, &sig_name, "signature");
                }
            }
            Err(_) => {
                problem(&mut problems, &manifest_name, "key");
            }
        }
    }

    let mut by_name: HashMap<String, usize> = HashMap::new();
    for (idx, entry) in entries.iter().enumerate() {
        if !entry.is_dir {
            by_name.insert(entry.name.clone(), idx);
        }
    }
    let mut matched: HashSet<usize> = HashSet::new();
    let mut actual_total = 0u64;
    for item in &manifest_entries {
        let full = format!("{prefix}{}", item.path);
        let Some(idx) = by_name.get(&full).copied() else {
            problem(&mut problems, &item.path, "missing");
            continue;
        };
        matched.insert(idx);
        if !item.valid {
            continue;
        }
        let Some(entry) = entries.get(idx) else {
            continue;
        };
        if entry.size != item.size {
            problem(&mut problems, &item.path, "size");
            continue;
        }
        match hash_entry(&mut archive, entry.index, MAX_FILE) {
            Ok((actual, digest)) => {
                actual_total = actual_total.saturating_add(actual);
                if actual != item.size {
                    problem(&mut problems, &item.path, "size");
                } else if digest != item.hash {
                    problem(&mut problems, &item.path, "hash");
                }
            }
            Err(_) => problem(&mut problems, &item.path, "hash"),
        }
        if actual_total > MAX_TOTAL_UNCOMPRESSED {
            problem(&mut problems, "", "size");
            break;
        }
    }

    for entry in &entries {
        let rel = if !prefix.is_empty() && entry.name.starts_with(prefix) {
            entry.name.get(prefix.len()..).unwrap_or("")
        } else {
            entry.name.as_str()
        };
        if entry.is_dir {
            if entry
                .name
                .split('/')
                .any(|seg| seg.starts_with('.') && seg != "." && seg != "..")
            {
                problem(&mut problems, &entry.name, "hidden");
            }
            continue;
        }
        if entry.name.starts_with("autorun.inf/") {
            continue;
        }
        if rel.starts_with("autorun.inf/") {
            problem(&mut problems, &entry.name, "autorun");
            continue;
        }
        if let Some(kind) = special_kind(rel) {
            problem(&mut problems, &entry.name, kind);
        }
    }

    for (idx, entry) in entries.iter().enumerate() {
        if entry.is_dir {
            if entry.name.ends_with("autorun.inf/")
                && !entry.name.starts_with("autorun.inf/")
                && (prefix.is_empty() || entry.name.starts_with(prefix))
            {
                problem(&mut problems, &entry.name, "autorun");
            }
            continue;
        }
        if matched.contains(&idx) {
            continue;
        }
        let rel = if !prefix.is_empty() && entry.name.starts_with(prefix) {
            entry.name.get(prefix.len()..).unwrap_or("")
        } else {
            entry.name.as_str()
        };
        if entry.name == manifest_name || entry.name == sig_name {
            continue;
        }
        if rel == "autorun.inf" {
            problem(&mut problems, &entry.name, "autorun");
            continue;
        }
        if entry.name.starts_with("autorun.inf/") {
            continue;
        }
        if rel.starts_with("autorun.inf/") {
            problem(&mut problems, &entry.name, "autorun");
            continue;
        }
        if let Some(kind) = special_kind(rel) {
            problem(&mut problems, &entry.name, kind);
        } else {
            problem(&mut problems, &entry.name, "extra");
        }
    }

    if header_ok && version < installed {
        problem(&mut problems, "MANIFEST.txt", "rollback");
    }
    problems.sort_by(|a, b| a.path.cmp(&b.path).then_with(|| a.kind.cmp(&b.kind)));
    problems.dedup();
    VerifyResult {
        ok: problems.is_empty(),
        version,
        key: key_name,
        problems,
    }
}

pub fn verify_with_default_keys(bytes: &[u8], installed: u64) -> VerifyResult {
    verify_bundle(bytes, &BundleKeys::default(), installed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use std::io::Write;
    use zip::write::SimpleFileOptions;
    use zip::{CompressionMethod, ZipWriter};

    fn signing() -> SigningKey {
        SigningKey::from_bytes(&[9u8; 32])
    }

    fn keys() -> BundleKeys {
        BundleKeys {
            dev: signing().verifying_key().to_bytes(),
            rel: [0u8; 32],
        }
    }

    fn manifest(version: u64, key: &str, files: &[(&str, &[u8])]) -> Vec<u8> {
        let mut sorted: Vec<(&str, &[u8])> = files.to_vec();
        sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
        let mut text = format!("RGB1 version {version} key {key}\n");
        for (path, data) in sorted {
            let digest = Sha256::digest(data);
            text.push_str(&format!(
                "{} {} {}\n",
                hex_encode(&digest),
                data.len(),
                path
            ));
        }
        text.into_bytes()
    }

    fn make_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut cursor = Cursor::new(Vec::new());
        {
            let mut zip = ZipWriter::new(&mut cursor);
            let options =
                SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
            for (name, data) in entries {
                zip.start_file(*name, options).expect("start");
                zip.write_all(data).expect("write");
            }
            zip.finish().expect("finish");
        }
        cursor.into_inner()
    }

    fn bundle(version: u64, files: &[(&str, &[u8])], extra: &[(&str, &[u8])]) -> Vec<u8> {
        let man = manifest(version, "DEV", files);
        let sig = signing().sign(&man).to_bytes();
        let mut entries: Vec<(String, Vec<u8>)> = vec![
            ("RANSOME/MANIFEST.txt".into(), man),
            ("RANSOME/MANIFEST.sig".into(), sig.to_vec()),
        ];
        for (path, data) in files {
            entries.push((format!("RANSOME/{path}"), data.to_vec()));
        }
        for (path, data) in extra {
            entries.push(((*path).to_string(), data.to_vec()));
        }
        let refs: Vec<(&str, &[u8])> = entries
            .iter()
            .map(|(n, d)| (n.as_str(), d.as_slice()))
            .collect();
        make_zip(&refs)
    }

    fn kinds(result: &VerifyResult) -> Vec<&str> {
        result.problems.iter().map(|p| p.kind.as_str()).collect()
    }

    #[test]
    fn valid_bundle_passes() {
        let files = [
            ("rgagent.exe", b"MZexe".as_slice()),
            ("guide/guide.html", b"<html></html>".as_slice()),
        ];
        let zip = bundle(7, &files, &[("autorun.inf/KEEP.TXT", b"".as_slice())]);
        let result = verify_bundle(&zip, &keys(), 0);
        assert!(result.ok, "{:?}", result.problems);
        assert_eq!(result.version, 7);
        assert_eq!(result.key, "DEV");
    }

    #[test]
    fn altered_files_are_rejected() {
        let files = [("rgagent.exe", b"MZexe".as_slice())];
        let zip = bundle(7, &files, &[]);
        let mut altered = zip.clone();
        if let Some(pos) = altered.windows(5).position(|w| w == b"MZexe") {
            if let Some(b) = altered.get_mut(pos) {
                *b ^= 1;
            }
        }
        let result = verify_bundle(&altered, &keys(), 0);
        assert!(kinds(&result).contains(&"hash"), "{:?}", result.problems);

        let empty = bundle(7, &[], &[]);
        let result = verify_bundle(&empty, &keys(), 0);
        assert!(result.ok, "{:?}", result.problems);
        let files = [("rgagent.exe", b"MZexe".as_slice())];
        let man = manifest(7, "DEV", &files);
        let sig = signing().sign(&man).to_bytes();
        let missing = make_zip(&[
            ("RANSOME/MANIFEST.txt", man.as_slice()),
            ("RANSOME/MANIFEST.sig", sig.as_slice()),
        ]);
        let result = verify_bundle(&missing, &keys(), 0);
        assert!(kinds(&result).contains(&"missing"), "{:?}", result.problems);
    }

    #[test]
    fn extra_and_special_files_are_rejected() {
        let files = [("rgagent.exe", b"MZexe".as_slice())];
        for (extra, kind) in [
            ("x.txt", "extra"),
            ("x.lnk", "shortcut"),
            (".hidden", "hidden"),
            ("autorun.inf", "autorun"),
        ] {
            let zip = bundle(7, &files, &[(extra, b"x".as_slice())]);
            let result = verify_bundle(&zip, &keys(), 0);
            assert!(
                kinds(&result).contains(&kind),
                "{extra}: {:?}",
                result.problems
            );
        }
    }

    #[test]
    fn traversal_duplicate_and_signature_are_rejected() {
        let man = b"RGB1 version 7 key DEV\n0000000000000000000000000000000000000000000000000000000000000000 1 ../evil\n";
        let sig = signing().sign(man).to_bytes();
        let zip = make_zip(&[
            ("RANSOME/MANIFEST.txt", man.as_slice()),
            ("RANSOME/MANIFEST.sig", sig.as_slice()),
            ("RANSOME/../evil", b"x".as_slice()),
        ]);
        let result = verify_bundle(&zip, &keys(), 0);
        assert!(
            kinds(&result).contains(&"traversal"),
            "{:?}",
            result.problems
        );

        let man = b"RGB1 version 7 key DEV\n0000000000000000000000000000000000000000000000000000000000000000 1 a.txt\n0000000000000000000000000000000000000000000000000000000000000000 1 A.TXT\n";
        let sig = signing().sign(man).to_bytes();
        let zip = make_zip(&[
            ("RANSOME/MANIFEST.txt", man.as_slice()),
            ("RANSOME/MANIFEST.sig", sig.as_slice()),
            ("RANSOME/a.txt", b"x".as_slice()),
            ("RANSOME/A.TXT", b"x".as_slice()),
        ]);
        let result = verify_bundle(&zip, &keys(), 0);
        assert!(
            kinds(&result).contains(&"duplicate"),
            "{:?}",
            result.problems
        );

        let files = [("rgagent.exe", b"MZexe".as_slice())];
        let zip = bundle(7, &files, &[]);
        let result = verify_bundle(&zip, &keys(), 0);
        assert!(result.ok);
        let man = manifest(7, "DEV", &files);
        let mut sig = signing().sign(&man).to_bytes();
        if let Some(b) = sig.get_mut(0) {
            *b ^= 1;
        }
        let zip = make_zip(&[
            ("RANSOME/MANIFEST.txt", man.as_slice()),
            ("RANSOME/MANIFEST.sig", sig.as_slice()),
            ("RANSOME/rgagent.exe", b"MZexe".as_slice()),
        ]);
        let result = verify_bundle(&zip, &keys(), 0);
        assert!(
            kinds(&result).contains(&"signature"),
            "{:?}",
            result.problems
        );
    }

    #[test]
    fn rollback_and_unknown_key_are_rejected() {
        let files = [("rgagent.exe", b"MZexe".as_slice())];
        let zip = bundle(2, &files, &[]);
        let result = verify_bundle(&zip, &keys(), 3);
        assert!(
            kinds(&result).contains(&"rollback"),
            "{:?}",
            result.problems
        );
        let man = manifest(2, "REL", &files);
        let sig = signing().sign(&man).to_bytes();
        let zip = make_zip(&[
            ("RANSOME/MANIFEST.txt", man.as_slice()),
            ("RANSOME/MANIFEST.sig", sig.as_slice()),
            ("RANSOME/rgagent.exe", b"MZexe".as_slice()),
        ]);
        let result = verify_bundle(&zip, &keys(), 0);
        assert!(kinds(&result).contains(&"key"), "{:?}", result.problems);
    }
}
