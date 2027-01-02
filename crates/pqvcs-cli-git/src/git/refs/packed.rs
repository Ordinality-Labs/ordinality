//! Shared header parsing, zero-allocation line iteration, and O(log P) sorted
//! binary search helpers for Git `.git/packed-refs` files.

use std::cmp::Ordering;

use pqvcs_kernel::git::{GitId, ObjectFormat};

use super::{is_valid_hex_id, parse_git_id, valid_ref_name};

pub(super) struct PackedHeader {
    pub(super) has_peeled: bool,
    pub(super) is_sorted: bool,
    pub(super) body_start: usize,
}

pub(super) fn parse_packed_header(data: &[u8]) -> PackedHeader {
    let mut has_peeled = false;
    let mut is_sorted = false;
    let mut offset = 0usize;
    while let Some(rest) = data.get(offset..) {
        if !rest.starts_with(b"#") {
            break;
        }
        let line_len = rest.iter().position(|&b| b == b'\n').unwrap_or(rest.len());
        let line = rest.get(..line_len).unwrap_or_default();
        if let Some(traits) = line.strip_prefix(b"# pack-refs with:") {
            for tok in traits.split(|&b| b == b' ') {
                if tok == b"peeled" || tok == b"fully-peeled" {
                    has_peeled = true;
                } else if tok == b"sorted" {
                    is_sorted = true;
                }
            }
        }
        offset = offset.saturating_add(line_len);
        if data.get(offset) == Some(&b'\n') {
            offset = offset.saturating_add(1);
        }
    }
    PackedHeader {
        has_peeled,
        is_sorted,
        body_start: offset,
    }
}

/// Zero-allocation iterator over `\n`-terminated lines in raw bytes, yielding
/// `(line_without_lf, raw_line_with_optional_lf)`.
pub(super) struct RawLines<'a> {
    rest: &'a [u8],
}

impl<'a> RawLines<'a> {
    pub(super) fn new(data: &'a [u8]) -> Self {
        Self { rest: data }
    }
}

impl<'a> Iterator for RawLines<'a> {
    type Item = (&'a [u8], &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.rest.is_empty() {
            return None;
        }
        match self.rest.iter().position(|&b| b == b'\n') {
            Some(pos) => {
                let line = self.rest.get(..pos).unwrap_or_default();
                let next_offset = pos.saturating_add(1);
                let raw = self.rest.get(..next_offset).unwrap_or_default();
                self.rest = self.rest.get(next_offset..).unwrap_or_default();
                Some((line, raw))
            }
            None => {
                let line = self.rest;
                self.rest = &[];
                Some((line, line))
            }
        }
    }
}

fn line_start_at_or_before(body: &[u8], pos: usize, floor: usize) -> usize {
    let Some(slice) = body.get(floor..pos) else {
        return floor;
    };
    match slice.iter().rposition(|&b| b == b'\n') {
        Some(rel) => floor.saturating_add(rel).saturating_add(1),
        None => floor,
    }
}

fn line_bounds_from(body: &[u8], start: usize) -> (&[u8], usize) {
    let rest = body.get(start..).unwrap_or_default();
    match rest.iter().position(|&b| b == b'\n') {
        Some(len) => (
            rest.get(..len).unwrap_or_default(),
            start.saturating_add(len).saturating_add(1),
        ),
        None => (rest, body.len()),
    }
}

struct ParsedRecord<'a> {
    hex: &'a [u8],
    name: &'a [u8],
    peeled_hex: Option<&'a [u8]>,
    rec_start: usize,
    rec_end: usize,
}

enum RecordAt<'a> {
    Record(ParsedRecord<'a>),
    FallbackLinear,
}

fn parse_record_at<'a>(
    body: &'a [u8],
    pos: usize,
    floor: usize,
    format: ObjectFormat,
) -> Result<RecordAt<'a>, ()> {
    let mut rec_start = line_start_at_or_before(body, pos, floor);
    if body.get(rec_start) == Some(&b'^') {
        if rec_start == floor {
            return Ok(RecordAt::FallbackLinear);
        }
        rec_start = line_start_at_or_before(body, rec_start.saturating_sub(1), floor);
        if body.get(rec_start) == Some(&b'^') {
            return Ok(RecordAt::FallbackLinear);
        }
    }
    if body.get(rec_start) == Some(&b'#') {
        return Ok(RecordAt::FallbackLinear);
    }
    let (line, next_line_start) = line_bounds_from(body, rec_start);
    if line.is_empty() {
        return Err(());
    }
    let (peeled_hex, rec_end) = if body.get(next_line_start) == Some(&b'^') {
        let (pline, after_peeled) = line_bounds_from(body, next_line_start);
        (pline.strip_prefix(b"^"), after_peeled)
    } else {
        (None, next_line_start)
    };
    let mut fields = line.splitn(2, |&b| b == b' ');
    let hex = fields.next().ok_or(())?;
    let name = fields.next().ok_or(())?;
    if hex.is_empty() || name.is_empty() || !valid_ref_name(name) || !is_valid_hex_id(format, hex) {
        return Err(());
    }
    if let Some(phex) = peeled_hex
        && !is_valid_hex_id(format, phex)
    {
        return Err(());
    }
    Ok(RecordAt::Record(ParsedRecord {
        hex,
        name,
        peeled_hex,
        rec_start,
        rec_end,
    }))
}

pub(super) struct PackedRefEntry {
    pub(super) name: Vec<u8>,
    pub(super) oid: GitId,
    pub(super) peeled_oid: Option<GitId>,
}

pub(super) enum PackedSearch {
    Found(PackedRefEntry),
    NotFound,
    FallbackLinear,
}

#[allow(clippy::result_unit_err)]
pub(super) fn binary_search_packed_ref(
    body: &[u8],
    format: ObjectFormat,
    target: &[u8],
) -> Result<PackedSearch, ()> {
    let mut lo = 0usize;
    let mut hi = body.len();
    while lo < hi {
        let mid = lo.saturating_add(hi.saturating_sub(lo) / 2);
        let rec = match parse_record_at(body, mid, lo, format)? {
            RecordAt::Record(rec) => rec,
            RecordAt::FallbackLinear => return Ok(PackedSearch::FallbackLinear),
        };
        match rec.name.cmp(target) {
            Ordering::Equal => {
                // Reject adjacent duplicate entries for the matched ref.
                if rec.rec_start > 0 {
                    match parse_record_at(body, rec.rec_start.saturating_sub(1), 0, format)? {
                        RecordAt::Record(prev) if prev.name == target => return Err(()),
                        RecordAt::Record(_) => {}
                        RecordAt::FallbackLinear => return Ok(PackedSearch::FallbackLinear),
                    }
                }
                if rec.rec_end < body.len() {
                    match parse_record_at(body, rec.rec_end, rec.rec_end, format)? {
                        RecordAt::Record(next) if next.name == target => return Err(()),
                        RecordAt::Record(_) => {}
                        RecordAt::FallbackLinear => return Ok(PackedSearch::FallbackLinear),
                    }
                }
                let oid = parse_git_id(format, rec.hex).ok_or(())?;
                let peeled_oid = match rec.peeled_hex {
                    Some(phex) => Some(parse_git_id(format, phex).ok_or(())?),
                    None => None,
                };
                return Ok(PackedSearch::Found(PackedRefEntry {
                    name: rec.name.to_vec(),
                    oid,
                    peeled_oid,
                }));
            }
            Ordering::Less => {
                lo = rec.rec_end.min(hi);
            }
            Ordering::Greater => {
                hi = rec.rec_start;
            }
        }
    }
    Ok(PackedSearch::NotFound)
}

enum LowerBound<'a> {
    Found(&'a [u8]),
    None,
    FallbackLinear,
}

fn lower_bound_packed_ref<'a>(
    body: &'a [u8],
    format: ObjectFormat,
    target: &[u8],
) -> Result<LowerBound<'a>, ()> {
    let mut lo = 0usize;
    let mut hi = body.len();
    let mut candidate: Option<&'a [u8]> = None;
    while lo < hi {
        let mid = lo.saturating_add(hi.saturating_sub(lo) / 2);
        let rec = match parse_record_at(body, mid, lo, format)? {
            RecordAt::Record(rec) => rec,
            RecordAt::FallbackLinear => return Ok(LowerBound::FallbackLinear),
        };
        match rec.name.cmp(target) {
            Ordering::Less => {
                lo = rec.rec_end.min(hi);
            }
            Ordering::Equal | Ordering::Greater => {
                candidate = Some(rec.name);
                hi = rec.rec_start;
            }
        }
    }
    Ok(match candidate {
        Some(name) => LowerBound::Found(name),
        None => LowerBound::None,
    })
}

pub(super) enum SortedPackedDf {
    Conflict,
    NoConflict,
    FallbackLinear,
}

/// Checks whether creating `name` would cause a directory/file conflict against
/// any ref in a sorted `packed-refs` `body`, using one O(log P) lower-bound
/// probe for `name + "/"` and O(depth * log P) exact probes for `/`-separated
/// ancestor prefixes of `name`.
#[allow(clippy::result_unit_err)]
pub(super) fn has_sorted_packed_df_conflict(
    body: &[u8],
    format: ObjectFormat,
    name: &[u8],
) -> Result<SortedPackedDf, ()> {
    let mut prefix = Vec::with_capacity(name.len().saturating_add(1));
    prefix.extend_from_slice(name);
    prefix.push(b'/');
    match lower_bound_packed_ref(body, format, &prefix)? {
        LowerBound::Found(candidate) if candidate.starts_with(&prefix) => {
            return Ok(SortedPackedDf::Conflict);
        }
        LowerBound::Found(_) | LowerBound::None => {}
        LowerBound::FallbackLinear => return Ok(SortedPackedDf::FallbackLinear),
    }

    for (idx, &byte) in name.iter().enumerate() {
        if byte == b'/'
            && let Some(ancestor) = name.get(..idx)
        {
            match binary_search_packed_ref(body, format, ancestor)? {
                PackedSearch::Found(_) => return Ok(SortedPackedDf::Conflict),
                PackedSearch::NotFound => {}
                PackedSearch::FallbackLinear => return Ok(SortedPackedDf::FallbackLinear),
            }
        }
    }

    Ok(SortedPackedDf::NoConflict)
}
