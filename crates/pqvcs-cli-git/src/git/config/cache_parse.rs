//! Field-level parsers for the persisted Git configuration cache.

use std::path::PathBuf;

use super::{
    is_filter_command_key, path_from_bytes, AutoCrlf, CandidateFile, Eol, FileKey, ObjectFormat,
    RefStorage,
};

/// Parses a strict cache Boolean.
pub(super) fn parse_cache_bool(value: &str) -> Option<bool> {
    match value {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    }
}

/// Parses a cached autocrlf value.
pub(super) fn parse_cache_autocrlf(value: &str) -> Option<AutoCrlf> {
    match value {
        "false" => Some(AutoCrlf::False),
        "true" => Some(AutoCrlf::True),
        "input" => Some(AutoCrlf::Input),
        _ => None,
    }
}

/// Parses a cached EOL value.
pub(super) fn parse_cache_eol(value: &str) -> Option<Eol> {
    match value {
        "native" => Some(Eol::Native),
        "lf" => Some(Eol::Lf),
        "crlf" => Some(Eol::Crlf),
        _ => None,
    }
}

/// Parses a cached object format.
pub(super) fn parse_cache_object_format(value: &str) -> Option<ObjectFormat> {
    match value {
        "sha1" => Some(ObjectFormat::Sha1),
        "sha256" => Some(ObjectFormat::Sha256),
        _ => None,
    }
}

/// Parses a cached ref storage value.
pub(super) fn parse_cache_ref_storage(value: &str) -> Option<RefStorage> {
    match value {
        "files" => Some(RefStorage::Files),
        "reftable" => Some(RefStorage::Reftable),
        _ => None,
    }
}

/// Parses optional escaped bytes.
pub(super) fn parse_option_bytes(value: &str) -> Option<Option<Vec<u8>>> {
    if value == "none" {
        return Some(None);
    }
    let escaped = value.strip_prefix("some ")?;
    unescape(escaped.as_bytes()).map(Some)
}

/// Parses an optional escaped path.
pub(super) fn parse_option_path(value: &str) -> Option<Option<PathBuf>> {
    match parse_option_bytes(value)? {
        Some(bytes) => path_from_bytes(&bytes).ok().map(Some),
        None => Some(None),
    }
}

/// Parses `<size> <mtime ns> <escaped path>`.
pub(super) fn parse_file_key(value: &str) -> Option<FileKey> {
    let (size, rest) = value.split_once(' ')?;
    let (mtime_ns, escaped_path) = rest.split_once(' ')?;
    let bytes = unescape(escaped_path.as_bytes())?;
    Some(FileKey {
        path: path_from_bytes(&bytes).ok()?,
        size: size.parse().ok()?,
        mtime_ns: mtime_ns.parse().ok()?,
    })
}

/// Parses `present <size> <mtime ns> <escaped path>` or `absent <escaped path>`.
pub(super) fn parse_candidate(value: &str) -> Option<CandidateFile> {
    if let Some(rest) = value.strip_prefix("present ") {
        let key = parse_file_key(rest)?;
        return Some(CandidateFile {
            path: key.path.clone(),
            key: Some(key),
        });
    }
    let escaped = value.strip_prefix("absent ")?;
    let bytes = unescape(escaped.as_bytes())?;
    Some(CandidateFile {
        path: path_from_bytes(&bytes).ok()?,
        key: None,
    })
}

/// Parses `<escaped filter key>=<escaped filter command>`.
pub(super) fn parse_filter_entry(value: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let (raw_key, raw_cmd) = value.split_once('=')?;
    let key = unescape(raw_key.as_bytes())?;
    let cmd = unescape(raw_cmd.as_bytes())?;
    if !is_filter_command_key(&key) || cmd.is_empty() {
        return None;
    }
    Some((key, cmd))
}

/// Decodes the exact escaping produced by `display::escape_ascii`.
fn unescape(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut input = bytes.iter().copied();
    while let Some(byte) = input.next() {
        if byte != b'\\' {
            out.push(byte);
            continue;
        }
        match input.next()? {
            b'\\' => out.push(b'\\'),
            b'x' => {
                let high = input.next()?;
                let low = input.next()?;
                out.push(hex_pair(high, low)?);
            }
            _ => return None,
        }
    }
    Some(out)
}

/// Parses two hexadecimal digits as one byte.
fn hex_pair(high: u8, low: u8) -> Option<u8> {
    let pair = [high, low];
    let text = std::str::from_utf8(&pair).ok()?;
    u8::from_str_radix(text, 16).ok()
}
