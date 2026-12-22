//! Managed Git refs and compare-and-swap transactions.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use pqvcs_kernel::git::{GitId, HeadState, ObjectFormat};
use pqvcs_kernel::regular_file::{open_read_only, read_bounded, BoundedFile};

use super::binary::Git;
use super::config::{GitConfig, RefStorage};
use super::mapping::Mapping;
use crate::repo::flush_dir;
use crate::CliError;

/// Git 2.46 added `symref-update` and `symref-verify` to `update-ref --stdin`.
const SYMREF_TXN_VERSION: (u32, u32, u32) = (2, 46, 0);
/// Git 2.52 checks dangling symrefs under its own ref lock during `update-ref --stdin`.
const DANGLING_SYMREF_CHECK_VERSION: (u32, u32, u32) = (2, 52, 0);

#[cfg(test)]
pub(crate) mod file_sync_log {
    use std::cell::RefCell;
    use std::path::{Path, PathBuf};

    thread_local! {
        static LOG: RefCell<Vec<PathBuf>> = const { RefCell::new(Vec::new()) };
    }

    pub(crate) fn record(path: &Path) {
        LOG.with(|log| log.borrow_mut().push(path.to_path_buf()));
    }

    pub(crate) fn take() -> Vec<PathBuf> {
        LOG.with(|log| std::mem::take(&mut *log.borrow_mut()))
    }
}

/// The Git state observed by the bridge.
#[derive(Debug, Clone)]
pub struct GitState {
    /// Git's attached, detached or unborn HEAD.
    pub head: HeadState,
    /// Managed ref names and the commits they point to (annotated tags are peeled).
    pub refs: BTreeMap<Vec<u8>, GitId>,
    /// Raw tag object IDs for peeled annotated tags, keyed by full ref name.
    /// Used as the expected `old` value in compare-and-swap ref updates.
    pub raw_tag_oids: BTreeMap<Vec<u8>, GitId>,
}

impl GitState {
    /// The raw object ID currently stored at `name` in Git: the tag object ID
    /// for a peeled annotated tag, or the commit ID otherwise.
    pub fn raw_ref_oid(&self, name: &[u8]) -> Option<&GitId> {
        self.raw_tag_oids.get(name).or_else(|| self.refs.get(name))
    }
}

/// One ref update with an expected old value.
#[derive(Debug)]
pub struct RefUpdate {
    /// The full Git ref name.
    pub name: Vec<u8>,
    /// The new value, or `None` to delete the ref.
    pub new: Option<GitId>,
    /// The expected old value, or `None` if the ref must not exist.
    pub old: Option<GitId>,
}

/// A requested `HEAD` move with the `HEAD` observed when it was planned.
#[derive(Debug)]
pub struct HeadUpdate {
    /// The `HEAD` to write.
    pub new: HeadState,
    /// The `HEAD` that `read_state` returned; anything else is `RefError::Moved`.
    pub old: HeadState,
}

/// A Git ref transaction failure.
#[derive(Debug)]
pub enum RefError {
    /// A ref no longer has the expected value.
    Moved,
    /// Another command or repository error.
    Cli(CliError),
}

#[derive(Debug)]
enum FastRead {
    State(GitState),
    Fallback,
}

#[derive(Debug, PartialEq, Eq)]
enum HeadLink {
    Symbolic(Vec<u8>),
    Detached(GitId),
}

fn io_err(path: &Path, source: io::Error) -> CliError {
    CliError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn byte_lines(data: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut parts = data.split(|&b| b == b'\n').peekable();
    while let Some(line) = parts.next() {
        if line.is_empty() && parts.peek().is_none() {
            break;
        }
        out.push(line);
    }
    out
}

fn hex_len(format: ObjectFormat) -> usize {
    format.digest_len().saturating_mul(2)
}

fn is_valid_hex_id(format: ObjectFormat, text: &[u8]) -> bool {
    text.len() == hex_len(format) && text.iter().all(u8::is_ascii_hexdigit)
}

fn parse_git_id(format: ObjectFormat, text: &[u8]) -> Option<GitId> {
    if text.len() != hex_len(format) {
        return None;
    }
    let bytes = hex::decode(text).ok()?;
    GitId::new(format, &bytes).ok()
}

fn parse_git_id_any(text: &[u8]) -> Option<GitId> {
    if text.len() == hex_len(ObjectFormat::Sha1) {
        parse_git_id(ObjectFormat::Sha1, text)
    } else if text.len() == hex_len(ObjectFormat::Sha256) {
        parse_git_id(ObjectFormat::Sha256, text)
    } else {
        None
    }
}

pub(crate) fn valid_ref_name(name: &[u8]) -> bool {
    if name.is_empty()
        || name == b"@"
        || !name.contains(&b'/')
        || name.first() == Some(&b'-')
        || name.first() == Some(&b'/')
        || name.last() == Some(&b'/')
        || name.last() == Some(&b'.')
        || name.windows(2).any(|w| w == b".." || w == b"@{")
    {
        return false;
    }
    for &b in name {
        if b < 0x20
            || b == 0x7f
            || matches!(b, b' ' | b'~' | b'^' | b':' | b'?' | b'*' | b'[' | b'\\')
        {
            return false;
        }
    }
    for component in name.split(|&b| b == b'/') {
        if component.is_empty() || component.first() == Some(&b'.') || component.ends_with(b".lock")
        {
            return false;
        }
    }
    true
}

fn valid_head_ref_name(name: &[u8]) -> bool {
    name.starts_with(b"refs/") && valid_ref_name(name)
}

fn is_parked_ref_name(name: &[u8]) -> bool {
    let Some(parked) = name.strip_prefix(b"refs/sor/parked/") else {
        return false;
    };
    match parked.iter().rposition(|&b| b == b'/') {
        Some(pos) => {
            let (branch, slash_n) = parked.split_at(pos);
            let n = slash_n.get(1..).unwrap_or_default();
            !branch.is_empty() && !n.is_empty() && n.iter().all(u8::is_ascii_digit)
        }
        None => false,
    }
}

fn is_managed_ref_name(name: &[u8]) -> bool {
    name.strip_prefix(b"refs/heads/")
        .is_some_and(|branch| !branch.is_empty())
        || name
            .strip_prefix(b"refs/tags/")
            .is_some_and(|tag| !tag.is_empty())
        || is_parked_ref_name(name)
}

type RefMaps = (BTreeMap<Vec<u8>, GitId>, BTreeMap<Vec<u8>, GitId>);

fn packed_refs(data: &[u8], format: ObjectFormat) -> Result<RefMaps, ()> {
    let mut refs = BTreeMap::new();
    let mut raw_tag_oids = BTreeMap::new();
    let mut has_peeled_header = false;
    let mut last_ref: Option<(Vec<u8>, GitId)> = None;
    for line in byte_lines(data) {
        if let Some(comment) = line.strip_prefix(b"#") {
            if let Some(rest) = comment.strip_prefix(b" pack-refs with:") {
                if rest
                    .split(|&b| b == b' ')
                    .any(|tok| tok == b"peeled" || tok == b"fully-peeled")
                {
                    has_peeled_header = true;
                }
            }
            continue;
        }
        if let Some(peeled_hex) = line.strip_prefix(b"^") {
            if let Some((last_name, raw_id)) = last_ref.take() {
                let peeled_id = parse_git_id(format, peeled_hex).ok_or(())?;
                if last_name.starts_with(b"refs/tags/") {
                    refs.insert(last_name.clone(), peeled_id);
                    raw_tag_oids.insert(last_name, raw_id);
                }
            } else if !is_valid_hex_id(format, peeled_hex) {
                return Err(());
            }
            continue;
        }
        last_ref = None;
        if line.is_empty() {
            return Err(());
        }
        let mut fields = line.splitn(2, |&b| b == b' ');
        let hex = fields.next().ok_or(())?;
        let name = fields.next().ok_or(())?;
        if hex.is_empty() || name.is_empty() || !valid_ref_name(name) {
            return Err(());
        }
        if is_managed_ref_name(name) {
            if name.starts_with(b"refs/tags/") && !has_peeled_header {
                return Err(());
            }
            let id = parse_git_id(format, hex).ok_or(())?;
            if refs.insert(name.to_vec(), id.clone()).is_some() {
                return Err(());
            }
            last_ref = Some((name.to_vec(), id));
        } else if !is_valid_hex_id(format, hex) {
            return Err(());
        }
    }
    Ok((refs, raw_tag_oids))
}

#[cfg(unix)]
fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    use std::os::unix::ffi::OsStrExt;
    Some(s.as_bytes().to_vec())
}

#[cfg(not(unix))]
fn os_bytes(s: &OsStr) -> Option<Vec<u8>> {
    s.to_str().map(|s| s.as_bytes().to_vec())
}

#[cfg(unix)]
fn os_name(c: &[u8]) -> Option<&OsStr> {
    use std::os::unix::ffi::OsStrExt;
    Some(OsStr::from_bytes(c))
}

#[cfg(not(unix))]
fn os_name(c: &[u8]) -> Option<&OsStr> {
    std::str::from_utf8(c).ok().map(OsStr::new)
}

const MAX_REF_FILE_BYTES: u64 = 8 << 10;
const MAX_PACKED_REFS_BYTES: u64 = 32 << 20;
const MAX_LOOSE_REF_DEPTH: usize = 64;
const MAX_LOOSE_REF_ENTRIES: usize = 100_000;

#[derive(Debug)]
struct LooseRefBudget {
    max_depth: usize,
    remaining_entries: usize,
}

impl Default for LooseRefBudget {
    fn default() -> Self {
        Self {
            max_depth: MAX_LOOSE_REF_DEPTH,
            remaining_entries: MAX_LOOSE_REF_ENTRIES,
        }
    }
}

impl LooseRefBudget {
    fn take_entry(&mut self) -> bool {
        let Some(remaining) = self.remaining_entries.checked_sub(1) else {
            return false;
        };
        self.remaining_entries = remaining;
        true
    }

    fn allows_depth(&self, depth: usize) -> bool {
        depth <= self.max_depth
    }
}

fn scan_loose_dir(
    dir: &Path,
    prefix: &[u8],
    format: ObjectFormat,
    refs: &mut BTreeMap<Vec<u8>, GitId>,
    budget: &mut LooseRefBudget,
) -> Result<bool, CliError> {
    match fs::symlink_metadata(dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err(CliError::GitData("Git loose ref is not a regular file"));
        }
        Ok(_) => return Ok(false),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(false);
        }
        Err(e) => return Err(io_err(dir, e)),
    }

    let mut stack = vec![(dir.to_path_buf(), prefix.to_vec(), 0usize)];
    while let Some((current_dir, current_prefix, depth)) = stack.pop() {
        let entries = match fs::read_dir(&current_dir) {
            Ok(entries) => entries,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                continue;
            }
            Err(e) => return Err(io_err(&current_dir, e)),
        };
        for entry in entries {
            if !budget.take_entry() {
                return Ok(true);
            }
            let entry = entry.map_err(|e| io_err(&current_dir, e))?;
            let path = entry.path();
            let file_type = entry.file_type().map_err(|e| io_err(&path, e))?;
            let os = entry.file_name();
            let Some(name) = os_bytes(&os) else {
                return Ok(true);
            };
            let mut ref_name = current_prefix.clone();
            ref_name.push(b'/');
            ref_name.extend_from_slice(&name);
            if file_type.is_dir() {
                let next_depth = depth.saturating_add(1);
                if !budget.allows_depth(next_depth) {
                    return Ok(true);
                }
                stack.push((path, ref_name, next_depth));
            } else if file_type.is_file() {
                if !is_managed_ref_name(&ref_name) {
                    continue;
                }
                if !valid_ref_name(&ref_name) {
                    return Ok(true);
                }
                let data = match read_bounded(&path, MAX_REF_FILE_BYTES) {
                    Ok(BoundedFile::Bytes(data)) => data,
                    Ok(BoundedFile::NotFound) => return Ok(true),
                    Ok(BoundedFile::NotRegular) => {
                        return Err(CliError::GitData("Git loose ref is not a regular file"));
                    }
                    Ok(BoundedFile::TooLarge) => {
                        return Err(CliError::GitData("Git loose ref exceeds size limit"));
                    }
                    Err(e) => return Err(io_err(&path, e)),
                };
                if data.starts_with(b"ref:") {
                    return Ok(true);
                }
                let lines = byte_lines(&data);
                let Some(line) = lines.first() else {
                    return Ok(true);
                };
                if lines.len() != 1 {
                    return Ok(true);
                }
                let Some(id) = parse_git_id(format, line) else {
                    return Ok(true);
                };
                refs.insert(ref_name, id);
            } else {
                return Err(CliError::GitData("Git loose ref is not a regular file"));
            }
        }
    }
    Ok(false)
}

const MAX_LOOSE_OBJECT_HEADER_READ: u64 = 1024;
const LOOSE_OBJECT_HEADER_OUT_CAP: usize = 32;

struct BitReader<'a> {
    data: &'a [u8],
    byte_pos: usize,
    bit_pos: u8,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            byte_pos: 0,
            bit_pos: 0,
        }
    }

    fn read_bit(&mut self) -> Option<u32> {
        let byte = *self.data.get(self.byte_pos)?;
        let bit = u32::from((byte >> self.bit_pos) & 1);
        self.bit_pos = self.bit_pos.saturating_add(1);
        if self.bit_pos == 8 {
            self.bit_pos = 0;
            self.byte_pos = self.byte_pos.saturating_add(1);
        }
        Some(bit)
    }

    fn read_bits(&mut self, count: u32) -> Option<u32> {
        let mut value = 0u32;
        for shift in 0..count {
            value |= self.read_bit()? << shift;
        }
        Some(value)
    }

    fn align_byte(&mut self) {
        if self.bit_pos != 0 {
            self.bit_pos = 0;
            self.byte_pos = self.byte_pos.saturating_add(1);
        }
    }

    fn read_u16_le(&mut self) -> Option<u16> {
        let lo = *self.data.get(self.byte_pos)?;
        let hi = *self.data.get(self.byte_pos.checked_add(1)?)?;
        self.byte_pos = self.byte_pos.checked_add(2)?;
        Some(u16::from_le_bytes([lo, hi]))
    }

    fn read_slice(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.byte_pos.checked_add(len)?;
        let slice = self.data.get(self.byte_pos..end)?;
        self.byte_pos = end;
        Some(slice)
    }
}

struct HuffmanTable {
    counts: [u16; 16],
    symbols: Vec<u16>,
}

impl HuffmanTable {
    fn from_lengths(lengths: &[u8]) -> Option<Self> {
        let mut counts = [0u16; 16];
        for &len in lengths {
            let bits = usize::from(len);
            let slot = counts.get_mut(bits)?;
            *slot = slot.checked_add(1)?;
        }
        if counts.get(1..)?.iter().all(|&c| c == 0) {
            return None;
        }
        let mut left: i32 = 1;
        for &count in counts.get(1..)? {
            left = left.checked_mul(2)?.checked_sub(i32::from(count))?;
            if left < 0 {
                return None;
            }
        }
        let mut offsets = [0u16; 16];
        let mut total = 0u16;
        for bits in 1..counts.len() {
            *offsets.get_mut(bits)? = total;
            total = total.checked_add(*counts.get(bits)?)?;
        }
        let mut symbols = vec![0u16; usize::from(total)];
        for (sym, &len) in lengths.iter().enumerate() {
            if len == 0 {
                continue;
            }
            let bits = usize::from(len);
            let offset = offsets.get_mut(bits)?;
            let idx = usize::from(*offset);
            *symbols.get_mut(idx)? = u16::try_from(sym).ok()?;
            *offset = offset.checked_add(1)?;
        }
        Some(Self { counts, symbols })
    }

    fn decode(&self, reader: &mut BitReader<'_>) -> Option<u16> {
        let mut code = 0i32;
        let mut first = 0i32;
        let mut index = 0i32;
        for &count in self.counts.get(1..)? {
            code |= i32::try_from(reader.read_bit()?).ok()?;
            let count_i32 = i32::from(count);
            if code.checked_sub(count_i32)? < first {
                let delta = code.checked_sub(first)?;
                let pos = usize::try_from(index.checked_add(delta)?).ok()?;
                return self.symbols.get(pos).copied();
            }
            index = index.checked_add(count_i32)?;
            first = first.checked_add(count_i32)?.checked_mul(2)?;
            code = code.checked_mul(2)?;
        }
        None
    }
}

fn inflate_huffman_block(
    reader: &mut BitReader<'_>,
    litlen: &HuffmanTable,
    dist: Option<&HuffmanTable>,
    out: &mut Vec<u8>,
) -> Option<()> {
    const LEN_BASE: [usize; 29] = [
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115,
        131, 163, 195, 227, 258,
    ];
    const LEN_EXTRA: [u32; 29] = [
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
    ];
    const DIST_BASE: [usize; 30] = [
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
        2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
    ];
    const DIST_EXTRA: [u32; 30] = [
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12,
        13, 13,
    ];

    while out.len() < LOOSE_OBJECT_HEADER_OUT_CAP {
        let sym = litlen.decode(reader)?;
        match sym {
            0..=255 => out.push(u8::try_from(sym).ok()?),
            256 => return Some(()),
            257..=285 => {
                let idx = usize::from(sym.checked_sub(257)?);
                let extra = *LEN_EXTRA.get(idx)?;
                let length = LEN_BASE
                    .get(idx)?
                    .checked_add(usize::try_from(reader.read_bits(extra)?).ok()?)?;
                let dist_sym = usize::from(dist?.decode(reader)?);
                let dist_extra = *DIST_EXTRA.get(dist_sym)?;
                let distance = DIST_BASE
                    .get(dist_sym)?
                    .checked_add(usize::try_from(reader.read_bits(dist_extra)?).ok()?)?;
                if distance == 0 || distance > out.len() {
                    return None;
                }
                let copy_len = length.min(LOOSE_OBJECT_HEADER_OUT_CAP.saturating_sub(out.len()));
                for _ in 0..copy_len {
                    let src = out.len().checked_sub(distance)?;
                    let b = *out.get(src)?;
                    out.push(b);
                }
            }
            _ => return None,
        }
    }
    Some(())
}

fn inflate_zlib_prefix(compressed: &[u8]) -> Option<Vec<u8>> {
    let cmf = *compressed.first()?;
    let flg = *compressed.get(1)?;
    if (cmf & 0x0f) != 8 || (cmf >> 4) > 7 {
        return None;
    }
    if ((u16::from(cmf) << 8) | u16::from(flg)).checked_rem(31)? != 0 {
        return None;
    }
    // Preset dictionaries (FDICT) are never used by Git loose objects.
    if (flg & 0x20) != 0 {
        return None;
    }

    let mut reader = BitReader::new(compressed.get(2..)?);
    let mut out = Vec::with_capacity(LOOSE_OBJECT_HEADER_OUT_CAP);
    while out.len() < LOOSE_OBJECT_HEADER_OUT_CAP {
        let bfinal = reader.read_bit()?;
        let btype = reader.read_bits(2)?;
        match btype {
            0 => {
                reader.align_byte();
                let len = reader.read_u16_le()?;
                let nlen = reader.read_u16_le()?;
                if len != !nlen {
                    return None;
                }
                let block_len = usize::from(len);
                let needed = block_len.min(LOOSE_OBJECT_HEADER_OUT_CAP.saturating_sub(out.len()));
                out.extend_from_slice(reader.read_slice(needed)?);
                if out.len() < LOOSE_OBJECT_HEADER_OUT_CAP {
                    let remaining = block_len.checked_sub(needed)?;
                    reader.read_slice(remaining)?;
                }
            }
            1 => {
                let mut lit_lengths = [0u8; 288];
                lit_lengths.get_mut(..144)?.fill(8);
                lit_lengths.get_mut(144..256)?.fill(9);
                lit_lengths.get_mut(256..280)?.fill(7);
                lit_lengths.get_mut(280..288)?.fill(8);
                let dist_lengths = [5u8; 32];
                let lit_table = HuffmanTable::from_lengths(&lit_lengths)?;
                let dist_table = HuffmanTable::from_lengths(&dist_lengths)?;
                inflate_huffman_block(&mut reader, &lit_table, Some(&dist_table), &mut out)?;
            }
            2 => {
                const CL_ORDER: [usize; 19] = [
                    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
                ];
                let hlit = usize::try_from(reader.read_bits(5)?)
                    .ok()?
                    .checked_add(257)?;
                let hdist = usize::try_from(reader.read_bits(5)?).ok()?.checked_add(1)?;
                let hclen = usize::try_from(reader.read_bits(4)?).ok()?.checked_add(4)?;
                if hlit > 286 || hdist > 32 || hclen > 19 {
                    return None;
                }
                let mut cl_lengths = [0u8; 19];
                for &slot in CL_ORDER.get(..hclen)? {
                    *cl_lengths.get_mut(slot)? = u8::try_from(reader.read_bits(3)?).ok()?;
                }
                let cl_table = HuffmanTable::from_lengths(&cl_lengths)?;
                let total = hlit.checked_add(hdist)?;
                let mut lengths = Vec::with_capacity(total);
                while lengths.len() < total {
                    let sym = cl_table.decode(&mut reader)?;
                    match sym {
                        0..=15 => lengths.push(u8::try_from(sym).ok()?),
                        16 => {
                            let prev = *lengths.last()?;
                            let repeat =
                                usize::try_from(reader.read_bits(2)?).ok()?.checked_add(3)?;
                            let new_len = lengths.len().checked_add(repeat)?;
                            if new_len > total {
                                return None;
                            }
                            lengths.resize(new_len, prev);
                        }
                        17 => {
                            let repeat =
                                usize::try_from(reader.read_bits(3)?).ok()?.checked_add(3)?;
                            let new_len = lengths.len().checked_add(repeat)?;
                            if new_len > total {
                                return None;
                            }
                            lengths.resize(new_len, 0);
                        }
                        18 => {
                            let repeat = usize::try_from(reader.read_bits(7)?)
                                .ok()?
                                .checked_add(11)?;
                            let new_len = lengths.len().checked_add(repeat)?;
                            if new_len > total {
                                return None;
                            }
                            lengths.resize(new_len, 0);
                        }
                        _ => return None,
                    }
                }
                let lit_table = HuffmanTable::from_lengths(lengths.get(..hlit)?)?;
                let dist_table = HuffmanTable::from_lengths(lengths.get(hlit..)?);
                inflate_huffman_block(&mut reader, &lit_table, dist_table.as_ref(), &mut out)?;
            }
            _ => return None,
        }
        if bfinal == 1 {
            break;
        }
    }
    Some(out)
}

fn is_commit_object_header(header: &[u8]) -> bool {
    let Some(rest) = header.strip_prefix(b"commit ") else {
        return false;
    };
    let Some(nul) = rest.iter().position(|&b| b == 0) else {
        return false;
    };
    nul > 0
        && rest
            .get(..nul)
            .is_some_and(|digits| digits.iter().all(u8::is_ascii_digit))
}

fn loose_object_is_commit(git_dir: &Path, id: &GitId) -> bool {
    let hex = hex::encode(id.bytes());
    let Some((shard, rest)) = hex.split_at_checked(2) else {
        return false;
    };
    let path = git_dir.join("objects").join(shard).join(rest);
    let Ok(file) = open_read_only(&path) else {
        return false;
    };
    let mut prefix = Vec::with_capacity(usize::try_from(MAX_LOOSE_OBJECT_HEADER_READ).unwrap_or(0));
    if file
        .take(MAX_LOOSE_OBJECT_HEADER_READ)
        .read_to_end(&mut prefix)
        .is_err()
    {
        return false;
    }
    inflate_zlib_prefix(&prefix).is_some_and(|header| is_commit_object_header(&header))
}

fn scan_loose_tags(
    git_dir: &Path,
    format: ObjectFormat,
    refs: &mut BTreeMap<Vec<u8>, GitId>,
    raw_tag_oids: &mut BTreeMap<Vec<u8>, GitId>,
    mapping: Option<&Mapping>,
    budget: &mut LooseRefBudget,
) -> Result<bool, CliError> {
    let dir = git_dir.join("refs").join("tags");
    match fs::symlink_metadata(&dir) {
        Ok(meta) if meta.is_dir() => {}
        Ok(meta) if meta.is_file() => return Ok(false),
        Ok(_) => {
            return Err(CliError::GitData("Git loose ref is not a regular file"));
        }
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(false);
        }
        Err(e) => return Err(io_err(&dir, e)),
    }

    let mut known_commits: HashSet<GitId> = refs
        .iter()
        .filter(|(name, _)| {
            !name.starts_with(b"refs/tags/") || raw_tag_oids.contains_key(name.as_slice())
        })
        .map(|(_, id)| id.clone())
        .collect();

    let mut stack = vec![(dir, b"refs/tags".to_vec(), 0usize)];
    while let Some((current_dir, current_prefix, depth)) = stack.pop() {
        let entries = match fs::read_dir(&current_dir) {
            Ok(entries) => entries,
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                continue;
            }
            Err(e) => return Err(io_err(&current_dir, e)),
        };
        for entry in entries {
            if !budget.take_entry() {
                return Ok(true);
            }
            let entry = entry.map_err(|e| io_err(&current_dir, e))?;
            let path = entry.path();
            let file_type = entry.file_type().map_err(|e| io_err(&path, e))?;
            let os = entry.file_name();
            let Some(name) = os_bytes(&os) else {
                return Ok(true);
            };
            let mut ref_name = current_prefix.clone();
            ref_name.push(b'/');
            ref_name.extend_from_slice(&name);
            if file_type.is_dir() {
                let next_depth = depth.saturating_add(1);
                if !budget.allows_depth(next_depth) {
                    return Ok(true);
                }
                stack.push((path, ref_name, next_depth));
            } else if file_type.is_file() {
                if !is_managed_ref_name(&ref_name) {
                    continue;
                }
                if !valid_ref_name(&ref_name) {
                    return Ok(true);
                }
                let data = match read_bounded(&path, MAX_REF_FILE_BYTES) {
                    Ok(BoundedFile::Bytes(data)) => data,
                    Ok(BoundedFile::NotFound) => return Ok(true),
                    Ok(BoundedFile::NotRegular) => {
                        return Err(CliError::GitData("Git loose ref is not a regular file"));
                    }
                    Ok(BoundedFile::TooLarge) => {
                        return Err(CliError::GitData("Git loose ref exceeds size limit"));
                    }
                    Err(e) => return Err(io_err(&path, e)),
                };
                if data.starts_with(b"ref:") {
                    return Ok(true);
                }
                let lines = byte_lines(&data);
                let Some(line) = lines.first() else {
                    return Ok(true);
                };
                if lines.len() != 1 {
                    return Ok(true);
                }
                let Some(id) = parse_git_id(format, line) else {
                    return Ok(true);
                };
                let is_commit = known_commits.contains(&id)
                    || mapping.is_some_and(|m| m.revision_for_git(&id).is_some())
                    || loose_object_is_commit(git_dir, &id);
                if !is_commit {
                    return Ok(true);
                }
                known_commits.insert(id.clone());
                raw_tag_oids.remove(&ref_name);
                refs.insert(ref_name, id);
            } else {
                return Err(CliError::GitData("Git loose ref is not a regular file"));
            }
        }
    }
    Ok(false)
}

fn scan_loose_refs(
    git_dir: &Path,
    format: ObjectFormat,
    refs: &mut BTreeMap<Vec<u8>, GitId>,
    raw_tag_oids: &mut BTreeMap<Vec<u8>, GitId>,
    mapping: Option<&Mapping>,
    budget: &mut LooseRefBudget,
) -> Result<bool, CliError> {
    let heads = git_dir.join("refs").join("heads");
    if scan_loose_dir(&heads, b"refs/heads", format, refs, budget)? {
        return Ok(true);
    }
    let parked = git_dir.join("refs").join("sor").join("parked");
    if scan_loose_dir(&parked, b"refs/sor/parked", format, refs, budget)? {
        return Ok(true);
    }
    scan_loose_tags(git_dir, format, refs, raw_tag_oids, mapping, budget)
}

fn parse_files_head(
    data: &[u8],
    format: ObjectFormat,
    refs: &BTreeMap<Vec<u8>, GitId>,
) -> Option<HeadState> {
    let lines = byte_lines(data);
    if lines.len() != 1 {
        return None;
    }
    let line = lines.first()?;
    if let Some(target) = line.strip_prefix(b"ref: ") {
        if !valid_ref_name(target) || !is_managed_ref_name(target) {
            return None;
        }
        if refs.contains_key(target) {
            Some(HeadState::Attached(target.to_vec()))
        } else {
            Some(HeadState::Unborn(target.to_vec()))
        }
    } else {
        parse_git_id(format, line).map(HeadState::Detached)
    }
}

#[cfg(test)]
std::thread_local! {
    static FILES_STATE_SCANS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn reset_files_state_scan_count() {
    FILES_STATE_SCANS.with(|count| count.set(0));
}

#[cfg(test)]
pub(crate) fn files_state_scan_count() -> usize {
    FILES_STATE_SCANS.with(std::cell::Cell::get)
}

#[cfg(test)]
fn read_files_state(git_dir: &Path, format: ObjectFormat) -> Result<FastRead, CliError> {
    read_files_state_with_mapping(git_dir, format, None)
}

fn read_files_state_with_mapping(
    git_dir: &Path,
    format: ObjectFormat,
    mapping: Option<&Mapping>,
) -> Result<FastRead, CliError> {
    read_files_state_with_limits(
        git_dir,
        format,
        MAX_PACKED_REFS_BYTES,
        mapping,
        &mut LooseRefBudget::default(),
    )
}

fn read_files_state_with_limits(
    git_dir: &Path,
    format: ObjectFormat,
    max_packed_refs_bytes: u64,
    mapping: Option<&Mapping>,
    budget: &mut LooseRefBudget,
) -> Result<FastRead, CliError> {
    #[cfg(test)]
    FILES_STATE_SCANS.with(|count| count.set(count.get().saturating_add(1)));

    let packed_path = git_dir.join("packed-refs");
    let (mut refs, mut raw_tag_oids) = match read_bounded(&packed_path, max_packed_refs_bytes) {
        Ok(BoundedFile::Bytes(data)) => match packed_refs(&data, format) {
            Ok(maps) => maps,
            Err(()) => return Ok(FastRead::Fallback),
        },
        Ok(BoundedFile::NotFound) => (BTreeMap::new(), BTreeMap::new()),
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::GitData("Git packed-refs is not a regular file"));
        }
        Ok(BoundedFile::TooLarge) => return Ok(FastRead::Fallback),
        Err(e) => return Err(io_err(&packed_path, e)),
    };
    if scan_loose_refs(
        git_dir,
        format,
        &mut refs,
        &mut raw_tag_oids,
        mapping,
        budget,
    )? {
        return Ok(FastRead::Fallback);
    }
    let head_path = git_dir.join("HEAD");
    let head_data = match read_bounded(&head_path, MAX_REF_FILE_BYTES) {
        Ok(BoundedFile::Bytes(data)) => data,
        Ok(BoundedFile::NotFound) => {
            return Err(CliError::GitData("missing Git HEAD"));
        }
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::GitData("Git HEAD is not a regular file"));
        }
        Ok(BoundedFile::TooLarge) => {
            return Err(CliError::GitData("Git HEAD exceeds size limit"));
        }
        Err(e) => return Err(io_err(&head_path, e)),
    };
    let Some(head) = parse_files_head(&head_data, format, &refs) else {
        return Ok(FastRead::Fallback);
    };
    Ok(FastRead::State(GitState {
        head,
        refs,
        raw_tag_oids,
    }))
}

fn parse_for_each_ref(data: &[u8], format: ObjectFormat) -> Result<RefMaps, CliError> {
    let mut refs = BTreeMap::new();
    let mut raw_tag_oids = BTreeMap::new();
    for line in byte_lines(data) {
        if line.is_empty() {
            return Err(CliError::GitData("malformed Git ref output"));
        }
        let mut fields = line.split(|&b| b == b' ');
        let name = fields
            .next()
            .ok_or(CliError::GitData("malformed Git ref output"))?;
        let hex = fields
            .next()
            .ok_or(CliError::GitData("malformed Git ref output"))?;
        let obj_type = fields.next();
        let peeled_hex = fields.next();
        let peeled_type = fields.next();
        if fields.next().is_some() {
            return Err(CliError::GitData("malformed Git ref output"));
        }
        if name.is_empty() || hex.is_empty() || !valid_ref_name(name) {
            return Err(CliError::GitData("invalid Git ref name"));
        }
        let id = parse_git_id(format, hex).ok_or(CliError::GitData("invalid Git object id"))?;
        if !is_managed_ref_name(name) {
            continue;
        }
        let is_tag_ref = name.starts_with(b"refs/tags/");
        if is_tag_ref {
            match obj_type {
                Some(b"tag") => {
                    let Some(p_hex) = peeled_hex.filter(|s| !s.is_empty()) else {
                        continue;
                    };
                    if peeled_type != Some(b"commit") {
                        // Annotated tag pointing to a non-commit (e.g. blob/tree): skip.
                        continue;
                    }
                    let peeled_id = parse_git_id(format, p_hex)
                        .ok_or(CliError::GitData("invalid Git object id"))?;
                    if refs.insert(name.to_vec(), peeled_id).is_some() {
                        return Err(CliError::GitData("repeated Git ref output"));
                    }
                    raw_tag_oids.insert(name.to_vec(), id);
                }
                Some(b"commit") | None => {
                    if refs.insert(name.to_vec(), id).is_some() {
                        return Err(CliError::GitData("repeated Git ref output"));
                    }
                }
                Some(_) => {
                    // Lightweight tag pointing to a non-commit (e.g. blob/tree): skip.
                }
            }
        } else if refs.insert(name.to_vec(), id).is_some() {
            return Err(CliError::GitData("repeated Git ref output"));
        }
    }
    Ok((refs, raw_tag_oids))
}

fn parse_symbolic_ref(data: &[u8]) -> Result<Vec<u8>, CliError> {
    let lines = byte_lines(data);
    if lines.len() != 1 {
        return Err(CliError::GitData("malformed Git symbolic-ref output"));
    }
    let name = lines
        .first()
        .ok_or(CliError::GitData("malformed Git symbolic-ref output"))?;
    if !valid_head_ref_name(name) {
        return Err(CliError::GitData("invalid Git HEAD ref name"));
    }
    Ok(name.to_vec())
}

fn cli_git_status(error: &CliError) -> Option<i32> {
    if let CliError::Git { status, .. } = error {
        *status
    } else {
        None
    }
}

fn head_ref_exists(git: &Git, name: &[u8]) -> Result<bool, CliError> {
    let Some(name_os) = os_name(name) else {
        return Err(CliError::GitData("Git ref name is not representable"));
    };
    let command = OsStr::new("for-each-ref");
    let format = OsStr::new("--format=%(refname)");
    let end_of_options = OsStr::new("--");
    let out = git.run(&[command, format, end_of_options, name_os], &[])?;
    Ok(byte_lines(&out).into_iter().any(|line| line == name))
}

fn read_single_ref(
    git: &Git,
    format: ObjectFormat,
    name: &[u8],
) -> Result<Option<GitId>, CliError> {
    let Some(name_os) = os_name(name) else {
        return Err(CliError::GitData("Git ref name is not representable"));
    };
    let command = OsStr::new("for-each-ref");
    let fmt = OsStr::new("--format=%(refname) %(objectname)");
    let end_of_options = OsStr::new("--");
    let out = git.run(&[command, fmt, end_of_options, name_os], &[])?;
    for line in byte_lines(&out) {
        let mut fields = line.splitn(2, |&b| b == b' ');
        let ref_name = fields
            .next()
            .ok_or(CliError::GitData("malformed Git ref output"))?;
        let hex = fields
            .next()
            .ok_or(CliError::GitData("malformed Git ref output"))?;
        if ref_name == name {
            let id = parse_git_id(format, hex).ok_or(CliError::GitData("invalid Git object id"))?;
            return Ok(Some(id));
        }
    }
    Ok(None)
}

fn read_files_managed_ref(
    git_dir: &Path,
    cfg: &GitConfig,
    git: &Git,
    name: &[u8],
) -> Result<Option<GitId>, CliError> {
    let path = loose_ref_path(git_dir, name)?;
    match read_bounded(&path, MAX_REF_FILE_BYTES) {
        Ok(BoundedFile::Bytes(data)) => {
            if !data.starts_with(b"ref:") {
                let lines = byte_lines(&data);
                if let [line] = lines.as_slice() {
                    if let Some(id) = parse_git_id(cfg.object_format, line) {
                        return Ok(Some(id));
                    }
                }
            }
            read_single_ref(git, cfg.object_format, name)
        }
        Ok(BoundedFile::NotFound) => {
            if !git_dir.join("packed-refs").exists() {
                return Ok(None);
            }
            read_single_ref(git, cfg.object_format, name)
        }
        Ok(BoundedFile::NotRegular) => {
            Err(CliError::GitData("Git loose ref is not a regular file"))
        }
        Ok(BoundedFile::TooLarge) => Err(CliError::GitData("Git loose ref exceeds size limit")),
        Err(e) => Err(io_err(&path, e)),
    }
}

/// Reads `HEAD` and its resolved managed commit without scanning unrelated refs.
///
/// Mirrors `head_commit(&state.head, &state.refs)` from [`read_state`]: an
/// unmanaged symbolic `HEAD` target yields `commit == None` even if the
/// unmanaged ref exists.
pub(crate) fn read_head_and_commit(
    git_dir: &Path,
    cfg: &GitConfig,
    git: &Git,
) -> Result<(HeadState, Option<GitId>), CliError> {
    match cfg.ref_storage {
        RefStorage::Files => match read_files_head_link(git_dir)? {
            HeadLink::Detached(id) => Ok((HeadState::Detached(id.clone()), Some(id))),
            HeadLink::Symbolic(target) => {
                if is_managed_ref_name(&target) {
                    match read_files_managed_ref(git_dir, cfg, git, &target)? {
                        Some(id) => Ok((HeadState::Attached(target), Some(id))),
                        None => Ok((HeadState::Unborn(target), None)),
                    }
                } else if head_ref_exists(git, &target)? {
                    Ok((HeadState::Attached(target), None))
                } else {
                    Ok((HeadState::Unborn(target), None))
                }
            }
        },
        RefStorage::Reftable => {
            let args = [
                OsStr::new("rev-parse"),
                OsStr::new("HEAD"),
                OsStr::new("--symbolic-full-name"),
                OsStr::new("HEAD"),
                OsStr::new("--"),
            ];
            match git.run(&args, &[]) {
                Ok(out) => {
                    let lines = byte_lines(&out);
                    let [oid_line, sym, ..] = lines.as_slice() else {
                        return Err(CliError::GitData("malformed Git HEAD rev-parse output"));
                    };
                    let oid = parse_git_id(cfg.object_format, oid_line)
                        .ok_or(CliError::GitData("invalid Git HEAD object id"))?;
                    if *sym == b"HEAD" {
                        Ok((HeadState::Detached(oid.clone()), Some(oid)))
                    } else if valid_head_ref_name(sym) {
                        let target = sym.to_vec();
                        let commit = if is_managed_ref_name(&target) {
                            Some(oid)
                        } else {
                            None
                        };
                        Ok((HeadState::Attached(target), commit))
                    } else {
                        Err(CliError::GitData("invalid Git HEAD ref name"))
                    }
                }
                Err(error) if cli_git_status(&error) == Some(128) => {
                    match read_head_link(git_dir, cfg, git)? {
                        HeadLink::Symbolic(target) => Ok((HeadState::Unborn(target), None)),
                        HeadLink::Detached(id) => Ok((HeadState::Detached(id.clone()), Some(id))),
                    }
                }
                Err(error) => Err(error),
            }
        }
    }
}

fn rev_parse_head(git: &Git) -> Result<GitId, CliError> {
    let rev_parse = OsStr::new("rev-parse");
    let verify = OsStr::new("--verify");
    let head = OsStr::new("HEAD");
    let out = git.run(&[rev_parse, verify, head], &[])?;
    let lines = byte_lines(&out);
    if lines.len() != 1 {
        return Err(CliError::GitData("malformed Git HEAD object id"));
    }
    let line = lines
        .first()
        .ok_or(CliError::GitData("malformed Git HEAD object id"))?;
    parse_git_id_any(line).ok_or(CliError::GitData("invalid Git HEAD object id"))
}

fn trim_ascii_whitespace(mut data: &[u8]) -> &[u8] {
    while let Some((first, rest)) = data.split_first() {
        if !first.is_ascii_whitespace() {
            break;
        }
        data = rest;
    }
    while let Some((last, rest)) = data.split_last() {
        if !last.is_ascii_whitespace() {
            break;
        }
        data = rest;
    }
    data
}

fn parse_head_file(data: &[u8]) -> Result<HeadLink, CliError> {
    let data = trim_ascii_whitespace(data);
    if let Some(target) = data.strip_prefix(b"ref:") {
        let target = trim_ascii_whitespace(target);
        if !valid_head_ref_name(target) {
            return Err(CliError::GitData("invalid Git HEAD ref name"));
        }
        return Ok(HeadLink::Symbolic(target.to_vec()));
    }
    parse_git_id_any(data)
        .map(HeadLink::Detached)
        .ok_or(CliError::GitData("malformed Git HEAD"))
}

fn read_files_head_link(git_dir: &Path) -> Result<HeadLink, CliError> {
    let path = git_dir.join("HEAD");
    let data = match read_bounded(&path, MAX_REF_FILE_BYTES) {
        Ok(BoundedFile::Bytes(data)) => data,
        Ok(BoundedFile::NotFound) => {
            return Err(CliError::GitData("missing Git HEAD"));
        }
        Ok(BoundedFile::NotRegular) => {
            return Err(CliError::GitData("Git HEAD is not a regular file"));
        }
        Ok(BoundedFile::TooLarge) => {
            return Err(CliError::GitData("Git HEAD exceeds size limit"));
        }
        Err(e) => return Err(io_err(&path, e)),
    };
    parse_head_file(&data)
}

/// Reads what `HEAD` names, one level deep, without following a symbolic branch.
fn read_head_link(git_dir: &Path, cfg: &GitConfig, git: &Git) -> Result<HeadLink, CliError> {
    match &cfg.ref_storage {
        RefStorage::Files => read_files_head_link(git_dir),
        // Reftable needs Git 2.45 or later, so `--no-recurse` (Git 2.39) is always there.
        RefStorage::Reftable => {
            let command = OsStr::new("symbolic-ref");
            let no_recurse = OsStr::new("--no-recurse");
            let quiet = OsStr::new("-q");
            let end_of_options = OsStr::new("--");
            let head = OsStr::new("HEAD");
            match git.run(&[command, no_recurse, quiet, end_of_options, head], &[]) {
                Ok(out) => Ok(HeadLink::Symbolic(parse_symbolic_ref(&out)?)),
                Err(error) if cli_git_status(&error) == Some(1) => {
                    rev_parse_head(git).map(HeadLink::Detached)
                }
                Err(error) => Err(error),
            }
        }
    }
}

fn read_head_fallback(
    git_dir: &Path,
    cfg: &GitConfig,
    git: &Git,
    refs: &BTreeMap<Vec<u8>, GitId>,
) -> Result<HeadState, CliError> {
    match read_head_link(git_dir, cfg, git)? {
        HeadLink::Symbolic(target) => {
            let exists = if is_managed_ref_name(&target) {
                refs.contains_key(target.as_slice())
            } else {
                head_ref_exists(git, &target)?
            };
            if exists {
                Ok(HeadState::Attached(target))
            } else {
                Ok(HeadState::Unborn(target))
            }
        }
        HeadLink::Detached(id) => Ok(HeadState::Detached(id)),
    }
}

pub(crate) fn read_state_fallback(
    git_dir: &Path,
    cfg: &GitConfig,
    git: &Git,
) -> Result<GitState, CliError> {
    let command = OsStr::new("for-each-ref");
    let format =
        OsStr::new("--format=%(refname) %(objectname) %(objecttype) %(*objectname) %(*objecttype)");
    let end_of_options = OsStr::new("--");
    let heads = OsStr::new("refs/heads");
    let parked = OsStr::new("refs/sor/parked");
    let tags = OsStr::new("refs/tags");
    let out = git.run(&[command, format, end_of_options, heads, parked, tags], &[])?;
    let (refs, raw_tag_oids) = parse_for_each_ref(&out, cfg.object_format)?;
    let head = read_head_fallback(git_dir, cfg, git, &refs)?;
    Ok(GitState {
        head,
        refs,
        raw_tag_oids,
    })
}

/// Reads HEAD and the managed refs of a files-backend repository without starting Git.
/// None means the files backend cannot represent the state unambiguously.
pub(crate) fn read_files_state_fast(
    git_dir: &Path,
    format: ObjectFormat,
    mapping: Option<&Mapping>,
) -> Result<Option<GitState>, CliError> {
    Ok(
        match read_files_state_with_mapping(git_dir, format, mapping)? {
            FastRead::State(state) => Some(state),
            FastRead::Fallback => None,
        },
    )
}

/// Reads HEAD and the managed Git refs.
pub fn read_state(git_dir: &Path, cfg: &GitConfig, git: &Git) -> Result<GitState, CliError> {
    read_state_with_mapping(git_dir, cfg, git, None)
}

/// Reads HEAD and the managed Git refs, using `mapping` as known commit OIDs
/// when verifying loose lightweight tags on the files backend.
pub(crate) fn read_state_with_mapping(
    git_dir: &Path,
    cfg: &GitConfig,
    git: &Git,
    mapping: Option<&Mapping>,
) -> Result<GitState, CliError> {
    match &cfg.ref_storage {
        RefStorage::Reftable => read_state_fallback(git_dir, cfg, git),
        RefStorage::Files => {
            match read_files_state_with_mapping(git_dir, cfg.object_format, mapping)? {
                FastRead::State(state) => Ok(state),
                FastRead::Fallback => read_state_fallback(git_dir, cfg, git),
            }
        }
    }
}

fn valid_update_name(name: &[u8]) -> bool {
    is_managed_ref_name(name) && valid_ref_name(name)
}

fn loose_ref_path(git_dir: &Path, name: &[u8]) -> Result<PathBuf, CliError> {
    let mut path = git_dir.to_path_buf();
    for component in name.split(|&b| b == b'/') {
        let Some(component) = os_name(component) else {
            return Err(CliError::GitData("Git ref name is not representable"));
        };
        path.push(component);
    }
    Ok(path)
}

// A symbolic ref whose target is missing still has its loose file, though
// `for-each-ref` leaves it out.
fn files_ref_present(git_dir: &Path, name: &[u8]) -> Result<bool, CliError> {
    let path = loose_ref_path(git_dir, name)?;
    match fs::symlink_metadata(&path) {
        Ok(meta) => Ok(!meta.is_dir()),
        Err(e)
            if matches!(
                e.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(false)
        }
        Err(e) => Err(io_err(&path, e)),
    }
}

// Reftable needs Git 2.45 or later, so `--no-recurse` (Git 2.39) is always
// there. A direct ref is left to `update-ref`'s own existence check.
fn reftable_symbolic_ref_present(git: &Git, name: &[u8]) -> Result<bool, CliError> {
    let Some(name_os) = os_name(name) else {
        return Err(CliError::GitData("Git ref name is not representable"));
    };
    let command = OsStr::new("symbolic-ref");
    let no_recurse = OsStr::new("--no-recurse");
    let quiet = OsStr::new("-q");
    let end_of_options = OsStr::new("--");
    match git.run(&[command, no_recurse, quiet, end_of_options, name_os], &[]) {
        Ok(_) => Ok(true),
        Err(error) if cli_git_status(&error) == Some(1) => Ok(false),
        Err(error) => Err(error),
    }
}

fn raw_ref_present(cfg: &GitConfig, git: &Git, name: &[u8]) -> Result<bool, CliError> {
    match &cfg.ref_storage {
        RefStorage::Files => files_ref_present(git.git_dir(), name),
        RefStorage::Reftable => reftable_symbolic_ref_present(git, name),
    }
}

// Before Git 2.52, a no-deref `create` or zero-old `verify` passes over a
// symbolic ref whose target is missing, and `create` replaces it. So each ref
// expected to be absent is checked without following it before the batch is
// sent. Git 2.52 also checks under its ref lock; older Git leaves the window
// between this check and `prepare`.
fn expected_absence_holds(
    updates: &[RefUpdate],
    mut present: impl FnMut(&[u8]) -> Result<bool, CliError>,
) -> Result<bool, CliError> {
    for update in updates.iter().filter(|update| update.old.is_none()) {
        if present(&update.name)? {
            return Ok(false);
        }
    }
    Ok(true)
}

enum HeadTxnOp<'a> {
    SymrefUpdateFromRef { new: &'a [u8], old: &'a [u8] },
    SymrefUpdateFromOid { new: &'a [u8], old: &'a GitId },
    SymrefVerify { old: &'a [u8] },
    AlreadySymbolicVerifyPre,
    DetachedUpdate { new: &'a GitId, old: &'a GitId },
    DetachedVerify { old: &'a GitId },
}

fn plan_unified_head<'a>(updates: &[RefUpdate], head: &'a HeadUpdate) -> Option<HeadTxnOp<'a>> {
    match (&head.old, &head.new) {
        (
            HeadState::Attached(old_name) | HeadState::Unborn(old_name),
            HeadState::Attached(new_name) | HeadState::Unborn(new_name),
        ) => {
            let touches_old = updates.iter().any(|u| u.name == *old_name);
            if old_name == new_name {
                if touches_old {
                    Some(HeadTxnOp::AlreadySymbolicVerifyPre)
                } else {
                    Some(HeadTxnOp::SymrefVerify { old: old_name })
                }
            } else if touches_old {
                None
            } else {
                Some(HeadTxnOp::SymrefUpdateFromRef {
                    new: new_name,
                    old: old_name,
                })
            }
        }
        (
            HeadState::Detached(old_id),
            HeadState::Attached(new_name) | HeadState::Unborn(new_name),
        ) => Some(HeadTxnOp::SymrefUpdateFromOid {
            new: new_name,
            old: old_id,
        }),
        (HeadState::Detached(old_id), HeadState::Detached(new_id)) => {
            if old_id == new_id {
                Some(HeadTxnOp::DetachedVerify { old: old_id })
            } else {
                Some(HeadTxnOp::DetachedUpdate {
                    new: new_id,
                    old: old_id,
                })
            }
        }
        (HeadState::Attached(_) | HeadState::Unborn(_), HeadState::Detached(_)) => None,
    }
}

/// Returns `true` when `updates` and `head` can be applied atomically in a
/// single `git update-ref --stdin -z` transaction on this Git version.
pub(crate) fn can_unify_transaction(
    git: &Git,
    updates: &[RefUpdate],
    head: Option<&HeadUpdate>,
) -> bool {
    if git.version() < SYMREF_TXN_VERSION {
        return false;
    }
    match head {
        Some(head) => plan_unified_head(updates, head).is_some(),
        None => true,
    }
}

// Every command is `no-deref`: a symbolic Managed_Ref is written or deleted by
// its own name and never redirects the write to its target.
fn transaction_input(updates: &[RefUpdate]) -> Vec<u8> {
    transaction_input_with_head(updates, None)
}

fn transaction_input_with_head(updates: &[RefUpdate], head_op: Option<&HeadTxnOp<'_>>) -> Vec<u8> {
    let mut input = Vec::new();
    input.extend_from_slice(b"start\0");
    for update in updates {
        input.extend_from_slice(b"option no-deref\0");
        match (&update.new, &update.old) {
            (Some(new), Some(old)) => {
                input.extend_from_slice(b"update ");
                input.extend_from_slice(&update.name);
                input.push(0);
                input.extend_from_slice(hex::encode(new.bytes()).as_bytes());
                input.push(0);
                input.extend_from_slice(hex::encode(old.bytes()).as_bytes());
                input.push(0);
            }
            (Some(new), None) => {
                input.extend_from_slice(b"create ");
                input.extend_from_slice(&update.name);
                input.push(0);
                input.extend_from_slice(hex::encode(new.bytes()).as_bytes());
                input.push(0);
            }
            (None, Some(old)) => {
                input.extend_from_slice(b"delete ");
                input.extend_from_slice(&update.name);
                input.push(0);
                input.extend_from_slice(hex::encode(old.bytes()).as_bytes());
                input.push(0);
            }
            (None, None) => {
                input.extend_from_slice(b"verify ");
                input.extend_from_slice(&update.name);
                input.push(0);
                input.push(0);
            }
        }
    }
    if let Some(op) = head_op {
        match op {
            HeadTxnOp::SymrefUpdateFromRef { new, old } => {
                input.extend_from_slice(b"option no-deref\0symref-update HEAD\0");
                input.extend_from_slice(new);
                input.extend_from_slice(b"\0ref\0");
                input.extend_from_slice(old);
                input.push(0);
            }
            HeadTxnOp::SymrefUpdateFromOid { new, old } => {
                input.extend_from_slice(b"option no-deref\0symref-update HEAD\0");
                input.extend_from_slice(new);
                input.extend_from_slice(b"\0oid\0");
                input.extend_from_slice(hex::encode(old.bytes()).as_bytes());
                input.push(0);
            }
            HeadTxnOp::SymrefVerify { old } => {
                input.extend_from_slice(b"option no-deref\0symref-verify HEAD\0");
                input.extend_from_slice(old);
                input.push(0);
            }
            HeadTxnOp::AlreadySymbolicVerifyPre => {}
            HeadTxnOp::DetachedUpdate { new, old } => {
                input.extend_from_slice(b"option no-deref\0update HEAD\0");
                input.extend_from_slice(hex::encode(new.bytes()).as_bytes());
                input.push(0);
                input.extend_from_slice(hex::encode(old.bytes()).as_bytes());
                input.push(0);
            }
            HeadTxnOp::DetachedVerify { old } => {
                input.extend_from_slice(b"option no-deref\0verify HEAD\0");
                input.extend_from_slice(hex::encode(old.bytes()).as_bytes());
                input.push(0);
            }
        }
    }
    input.extend_from_slice(b"prepare\0commit\0");
    input
}

fn moved_error(error: &CliError) -> bool {
    let CliError::Git { stderr, .. } = error else {
        return false;
    };
    (stderr.contains("cannot lock ref")
        && (stderr.contains("but expected")
            || stderr.contains("reference already exists")
            || stderr.contains("unable to resolve reference")
            || stderr.contains("dangling symref already exists")
            || stderr.contains("but is a regular ref")
            || stderr.contains("expected symref with target")))
        || (stderr.contains("verifying symref target") && stderr.contains("but expected"))
}

fn ref_error(error: CliError) -> RefError {
    if moved_error(&error) {
        RefError::Moved
    } else {
        RefError::Cli(error)
    }
}

// Attached and unborn compare only the branch name: whether that branch
// exists is a ref value, checked by the branch transaction.
fn head_link_matches(link: &HeadLink, state: &HeadState) -> bool {
    match (link, state) {
        (HeadLink::Symbolic(now), HeadState::Attached(name) | HeadState::Unborn(name)) => {
            now == name
        }
        (HeadLink::Detached(now), HeadState::Detached(id)) => now == id,
        _ => false,
    }
}

fn update_head(
    cfg: &GitConfig,
    git: &Git,
    update: &HeadUpdate,
    message: &str,
) -> Result<(), RefError> {
    let link = read_head_link(git.git_dir(), cfg, git).map_err(RefError::Cli)?;
    if !head_link_matches(&link, &update.old) {
        return Err(RefError::Moved);
    }
    let target = &update.new;
    if head_link_matches(&link, target) {
        return Ok(());
    }
    let reason = OsString::from(message);
    let end_of_options = OsStr::new("--");
    let head = OsStr::new("HEAD");
    match target {
        HeadState::Attached(name) | HeadState::Unborn(name) => {
            if !valid_head_ref_name(name) {
                return Err(RefError::Cli(CliError::GitData(
                    "invalid Git HEAD ref name",
                )));
            }
            let Some(name_os) = os_name(name) else {
                return Err(RefError::Cli(CliError::GitData(
                    "Git HEAD ref name is not representable",
                )));
            };
            let symbolic_ref = OsStr::new("symbolic-ref");
            let message_arg = OsStr::new("-m");
            let result = git.run(
                &[
                    symbolic_ref,
                    message_arg,
                    reason.as_os_str(),
                    end_of_options,
                    head,
                    name_os,
                ],
                &[],
            );
            result.map_err(ref_error)?;
        }
        HeadState::Detached(id) => {
            let old_commit = match &link {
                HeadLink::Detached(old_id) => Some(old_id.clone()),
                HeadLink::Symbolic(_) => match rev_parse_head(git) {
                    Ok(commit) => Some(commit),
                    Err(error) if cli_git_status(&error) == Some(128) => None,
                    Err(error) => return Err(RefError::Cli(error)),
                },
            };
            let update_ref = OsStr::new("update-ref");
            let message_arg = OsStr::new("-m");
            let no_deref = OsStr::new("--no-deref");
            let new_hex = hex::encode(id.bytes());
            let new_os = OsStr::new(&new_hex);
            if let Some(old) = &old_commit {
                let old_hex = hex::encode(old.bytes());
                let old_os = OsStr::new(&old_hex);
                let result = git.run(
                    &[
                        update_ref,
                        message_arg,
                        reason.as_os_str(),
                        no_deref,
                        end_of_options,
                        head,
                        new_os,
                        old_os,
                    ],
                    &[],
                );
                result.map_err(ref_error)?;
            } else {
                let result = git.run(
                    &[
                        update_ref,
                        message_arg,
                        reason.as_os_str(),
                        no_deref,
                        end_of_options,
                        head,
                        new_os,
                    ],
                    &[],
                );
                result.map_err(ref_error)?;
            }
        }
    }
    let after = read_head_link(git.git_dir(), cfg, git).map_err(RefError::Cli)?;
    if head_link_matches(&after, target) {
        Ok(())
    } else {
        Err(RefError::Moved)
    }
}

/// Adds `dir` and every ancestor through `git_dir` to `dirs`. `dir` itself
/// must already be inside `git_dir`; malformed or nonrepresentable ref names
/// were rejected before the transaction.
fn add_dir_chain(dirs: &mut BTreeSet<PathBuf>, git_dir: &Path, mut dir: PathBuf) {
    if !dir.starts_with(git_dir) {
        return;
    }
    loop {
        let at_root = dir == git_dir;
        dirs.insert(dir.clone());
        if at_root || !dir.pop() {
            break;
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: SystemTime,
    #[cfg(unix)]
    ino: u64,
    #[cfg(unix)]
    ctime_sec: i64,
    #[cfg(unix)]
    ctime_nsec: i64,
}

fn file_stamp(path: &Path) -> Option<FileStamp> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let modified = meta.modified().ok()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Some(FileStamp {
            len: meta.len(),
            modified,
            ino: meta.ino(),
            ctime_sec: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
        })
    }
    #[cfg(not(unix))]
    {
        Some(FileStamp {
            len: meta.len(),
            modified,
        })
    }
}

enum BarrierSnapshot {
    Files {
        has_deletions: bool,
        packed_refs: Option<FileStamp>,
    },
    Reftable {
        tables: BTreeMap<OsString, FileStamp>,
    },
}

impl BarrierSnapshot {
    fn capture(cfg: &GitConfig, git_dir: &Path, updates: &[RefUpdate]) -> Self {
        match cfg.ref_storage {
            RefStorage::Files => Self::Files {
                has_deletions: updates.iter().any(|u| u.new.is_none()),
                packed_refs: file_stamp(&git_dir.join("packed-refs")),
            },
            RefStorage::Reftable => {
                let mut tables = BTreeMap::new();
                let dir = git_dir.join("reftable");
                if let Ok(entries) = fs::read_dir(&dir) {
                    for entry in entries.flatten() {
                        if let Some(stamp) = file_stamp(&entry.path()) {
                            tables.insert(entry.file_name(), stamp);
                        }
                    }
                }
                Self::Reftable { tables }
            }
        }
    }
}

/// Syncs `path` when it is a regular file. Missing paths are deletions whose
/// durability is the parent directory's barrier, and other file types are not
/// ref data Git wrote.
fn sync_file_if_present(path: &Path) -> Result<(), CliError> {
    match fs::metadata(path) {
        // Windows' FlushFileBuffers needs a write handle; opening for write
        // does not itself modify the already committed ref file.
        Ok(metadata) if metadata.is_file() => OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .and_then(|file| {
                #[cfg(test)]
                file_sync_log::record(path);
                file.sync_all()
            })
            .map_err(|error| io_err(path, error)),
        Ok(_) => Ok(()),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) =>
        {
            Ok(())
        }
        Err(error) => Err(io_err(path, error)),
    }
}

/// Syncs the files and directories that make the named ref and/or `HEAD`
/// changes durable. Git versions before its `core.fsync=reference` support do
/// not necessarily flush the committed lockfile data themselves, so the bridge
/// syncs the final loose ref, HEAD, packed-refs or reftable files before
/// flushing each containing directory. Missing leaf directories are skipped
/// because deleting the last ref in a namespace may remove them. Reflog
/// durability is deliberately Git's own concern: recovery never depends on
/// reflog entries.
pub fn flush_barriers<I, N>(
    cfg: &GitConfig,
    git: &Git,
    ref_names: I,
    flush_head: bool,
) -> Result<(), CliError>
where
    I: IntoIterator<Item = N>,
    N: AsRef<[u8]>,
{
    flush_barriers_with_snapshot(cfg, git, ref_names, flush_head, None)
}

fn flush_barriers_with_snapshot<I, N>(
    cfg: &GitConfig,
    git: &Git,
    ref_names: I,
    flush_head: bool,
    snapshot: Option<&BarrierSnapshot>,
) -> Result<(), CliError>
where
    I: IntoIterator<Item = N>,
    N: AsRef<[u8]>,
{
    let names: Vec<Vec<u8>> = ref_names
        .into_iter()
        .map(|name| name.as_ref().to_vec())
        .collect();
    if names.is_empty() && !flush_head {
        return Ok(());
    }
    if names.iter().any(|name| !valid_update_name(name)) {
        return Err(CliError::GitData("ref update is not a Managed_Ref"));
    }
    let git_dir = git.git_dir();
    let mut dirs = BTreeSet::new();
    match cfg.ref_storage {
        RefStorage::Files => {
            if !names.is_empty() {
                let packed_path = git_dir.join("packed-refs");
                let sync_packed = match snapshot {
                    Some(BarrierSnapshot::Files {
                        has_deletions,
                        packed_refs,
                    }) => *has_deletions || file_stamp(&packed_path) != *packed_refs,
                    _ => true,
                };
                if sync_packed {
                    sync_file_if_present(&packed_path)?;
                }
                for name in &names {
                    let path = loose_ref_path(git_dir, name)?;
                    sync_file_if_present(&path)?;
                    if let Some(parent) = path.parent() {
                        add_dir_chain(&mut dirs, git_dir, parent.to_path_buf());
                    }
                }
            }
            if flush_head {
                sync_file_if_present(&git_dir.join("HEAD"))?;
                dirs.insert(git_dir.to_path_buf());
            }
        }
        RefStorage::Reftable => {
            if !names.is_empty() || flush_head {
                let tables = git_dir.join("reftable");
                let tables_list = tables.join("tables.list");
                sync_file_if_present(&tables_list)?;
                let before_tables = match snapshot {
                    Some(BarrierSnapshot::Reftable { tables }) => Some(tables),
                    _ => None,
                };
                match fs::read_dir(&tables) {
                    Ok(entries) => {
                        for entry in entries {
                            let entry = entry.map_err(|error| io_err(&tables, error))?;
                            let file_name = entry.file_name();
                            if file_name == OsStr::new("tables.list") {
                                continue;
                            }
                            let path = entry.path();
                            if entry
                                .file_type()
                                .map_err(|error| io_err(&path, error))?
                                .is_file()
                            {
                                let should_sync = match before_tables {
                                    None => true,
                                    Some(before) => match before.get(&file_name) {
                                        None => true,
                                        Some(old_stamp) => {
                                            file_stamp(&path).as_ref() != Some(old_stamp)
                                        }
                                    },
                                };
                                if should_sync {
                                    sync_file_if_present(&path)?;
                                }
                            }
                        }
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                        ) => {}
                    Err(error) => return Err(io_err(&tables, error)),
                }
                dirs.insert(tables);
            }
            if flush_head {
                sync_file_if_present(&git_dir.join("HEAD"))?;
                dirs.insert(git_dir.to_path_buf());
            }
        }
    }
    for dir in dirs {
        match fs::symlink_metadata(&dir) {
            Ok(metadata) if metadata.is_dir() => flush_dir(&dir)?,
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) => {}
            Err(error) => return Err(io_err(&dir, error)),
        }
    }
    Ok(())
}

fn flush_transaction_dirs_scoped(
    cfg: &GitConfig,
    git: &Git,
    updates: &[RefUpdate],
    head: Option<&HeadUpdate>,
    snapshot: Option<&BarrierSnapshot>,
) -> Result<(), CliError> {
    flush_barriers_with_snapshot(
        cfg,
        git,
        updates.iter().map(|update| update.name.as_slice()),
        head.is_some(),
        snapshot,
    )
}

fn skip_absence_precheck(cfg: &GitConfig, git: &Git) -> bool {
    matches!(cfg.ref_storage, RefStorage::Reftable)
        && git.version() >= DANGLING_SYMREF_CHECK_VERSION
}

/// Applies ref updates atomically, then applies a requested HEAD update.
///
/// On Git 2.46 or newer, compatible ref and `HEAD` updates are merged into a
/// single `git update-ref --stdin -z` transaction using `symref-update` and
/// `symref-verify`. On older Git releases or incompatible transitions, `HEAD`
/// is compared with `head.old` before the ref updates and again just before it
/// is written, so a checkout since `read_state` returns `RefError::Moved`.
pub fn transaction(
    cfg: &GitConfig,
    git: &Git,
    updates: &[RefUpdate],
    head: Option<&HeadUpdate>,
    message: &str,
) -> Result<(), RefError> {
    if updates
        .iter()
        .any(|update| !valid_update_name(&update.name))
    {
        return Err(RefError::Cli(CliError::GitData(
            "ref update is not a Managed_Ref",
        )));
    }
    if updates.is_empty() && head.is_none() {
        return Ok(());
    }
    let snapshot = BarrierSnapshot::capture(cfg, git.git_dir(), updates);
    let reason = format!("ord: {message}");

    if can_unify_transaction(git, updates, head) {
        let head_op = head.and_then(|h| plan_unified_head(updates, h));
        if let Some(update) = head {
            if let HeadState::Attached(name) | HeadState::Unborn(name) = &update.new {
                if !valid_head_ref_name(name) {
                    return Err(RefError::Cli(CliError::GitData(
                        "invalid Git HEAD ref name",
                    )));
                }
            }
            if matches!(
                head_op,
                Some(
                    HeadTxnOp::SymrefUpdateFromOid { .. }
                        | HeadTxnOp::AlreadySymbolicVerifyPre
                        | HeadTxnOp::DetachedUpdate { .. }
                        | HeadTxnOp::DetachedVerify { .. }
                )
            ) {
                let link = read_head_link(git.git_dir(), cfg, git).map_err(RefError::Cli)?;
                if !head_link_matches(&link, &update.old) {
                    return Err(RefError::Moved);
                }
            }
        }
        if !skip_absence_precheck(cfg, git) {
            let absent = expected_absence_holds(updates, |name| raw_ref_present(cfg, git, name));
            if !absent.map_err(RefError::Cli)? {
                return Err(RefError::Moved);
            }
        }
        let emits_head_cmd =
            head_op.is_some() && !matches!(head_op, Some(HeadTxnOp::AlreadySymbolicVerifyPre));
        if !updates.is_empty() || emits_head_cmd {
            let input = transaction_input_with_head(updates, head_op.as_ref());
            let update_ref = OsStr::new("update-ref");
            let stdin = OsStr::new("--stdin");
            let nul = OsStr::new("-z");
            let message_arg = OsStr::new("-m");
            let reason_os = OsString::from(reason);
            let result = git.run(
                &[update_ref, stdin, nul, message_arg, reason_os.as_os_str()],
                &input,
            );
            result.map_err(ref_error)?;
        }
        if !updates.is_empty() {
            super::sync::fault::hit(super::sync::fault::Point::BeforeRefsBarrier)
                .map_err(RefError::Cli)?;
        }
        if head.is_some() {
            super::sync::fault::hit(super::sync::fault::Point::BeforeHeadBarrier)
                .map_err(RefError::Cli)?;
        }
        flush_transaction_dirs_scoped(cfg, git, updates, head, Some(&snapshot))
            .map_err(RefError::Cli)?;
        return Ok(());
    }

    if let Some(update) = head {
        let link = read_head_link(git.git_dir(), cfg, git).map_err(RefError::Cli)?;
        if !head_link_matches(&link, &update.old) {
            return Err(RefError::Moved);
        }
    }
    if !skip_absence_precheck(cfg, git) {
        let absent = expected_absence_holds(updates, |name| raw_ref_present(cfg, git, name));
        if !absent.map_err(RefError::Cli)? {
            return Err(RefError::Moved);
        }
    }
    if !updates.is_empty() {
        let input = transaction_input(updates);
        let update_ref = OsStr::new("update-ref");
        let stdin = OsStr::new("--stdin");
        let nul = OsStr::new("-z");
        let message_arg = OsStr::new("-m");
        let reason_os = OsString::from(reason.clone());
        let result = git.run(
            &[update_ref, stdin, nul, message_arg, reason_os.as_os_str()],
            &input,
        );
        result.map_err(ref_error)?;
        super::sync::fault::hit(super::sync::fault::Point::BeforeRefsBarrier)
            .map_err(RefError::Cli)?;
    }
    if let Some(update) = head {
        update_head(cfg, git, update, &reason)?;
        super::sync::fault::hit(super::sync::fault::Point::BeforeHeadBarrier)
            .map_err(RefError::Cli)?;
    }
    flush_transaction_dirs_scoped(cfg, git, updates, head, Some(&snapshot))
        .map_err(RefError::Cli)?;
    Ok(())
}

#[cfg(test)]
mod tests;
