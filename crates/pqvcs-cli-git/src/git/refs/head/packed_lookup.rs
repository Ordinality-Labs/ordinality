use std::cmp::Ordering;

use pqvcs_cli_core::wc::portable::NameFolding;
use pqvcs_kernel::git::{GitId, ObjectFormat};

use super::super::{
    byte_lines, fold_ref_key, is_managed_ref_name, is_valid_hex_id, parse_git_id, valid_ref_name,
};

struct PackedHeader {
    has_peeled: bool,
    is_sorted: bool,
    body_start: usize,
}

fn parse_packed_header(data: &[u8]) -> PackedHeader {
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

enum PackedSearch {
    Found(Vec<u8>, GitId),
    NotFound,
    FallbackLinear,
}

fn binary_search_packed_ref(
    body: &[u8],
    format: ObjectFormat,
    target: &[u8],
) -> Result<PackedSearch, ()> {
    let mut lo = 0usize;
    let mut hi = body.len();
    while lo < hi {
        let mid = lo.saturating_add(hi.saturating_sub(lo) / 2);
        let mut rec_start = line_start_at_or_before(body, mid, lo);
        if body.get(rec_start) == Some(&b'^') {
            if rec_start == lo {
                return Ok(PackedSearch::FallbackLinear);
            }
            rec_start = line_start_at_or_before(body, rec_start.saturating_sub(1), lo);
            if body.get(rec_start) == Some(&b'^') {
                return Ok(PackedSearch::FallbackLinear);
            }
        }
        if body.get(rec_start) == Some(&b'#') {
            return Ok(PackedSearch::FallbackLinear);
        }
        let (line, next_line_start) = line_bounds_from(body, rec_start);
        if line.is_empty() {
            return Err(());
        }
        let (peeled_line, rec_end) = if body.get(next_line_start) == Some(&b'^') {
            let (pline, after_peeled) = line_bounds_from(body, next_line_start);
            (pline.strip_prefix(b"^"), after_peeled)
        } else {
            (None, next_line_start)
        };
        let mut fields = line.splitn(2, |&b| b == b' ');
        let hex = fields.next().ok_or(())?;
        let name = fields.next().ok_or(())?;
        if hex.is_empty()
            || name.is_empty()
            || !valid_ref_name(name)
            || !is_valid_hex_id(format, hex)
        {
            return Err(());
        }
        match name.cmp(target) {
            Ordering::Equal => {
                let id = parse_git_id(format, hex).ok_or(())?;
                if let Some(peeled_hex) = peeled_line {
                    let peeled_id = parse_git_id(format, peeled_hex).ok_or(())?;
                    if name.starts_with(b"refs/tags/") {
                        return Ok(PackedSearch::Found(name.to_vec(), peeled_id));
                    }
                }
                return Ok(PackedSearch::Found(name.to_vec(), id));
            }
            Ordering::Less => {
                lo = rec_end.min(hi);
            }
            Ordering::Greater => {
                hi = rec_start;
            }
        }
    }
    Ok(PackedSearch::NotFound)
}

enum LastScanRef {
    Exact { is_tag: bool },
    Folded { is_tag: bool },
    Other,
}

fn scan_packed_ref(
    data: &[u8],
    format: ObjectFormat,
    target: &[u8],
    folding: NameFolding,
) -> Result<Option<(Vec<u8>, GitId)>, ()> {
    let wanted_folded = folding.any().then(|| fold_ref_key(folding, target));
    let mut has_peeled_header = false;
    let mut exact_match: Option<(Vec<u8>, GitId)> = None;
    let mut folded_match: Option<(Vec<u8>, GitId)> = None;
    let mut last_ref: Option<LastScanRef> = None;

    for line in byte_lines(data) {
        if let Some(comment) = line.strip_prefix(b"#") {
            if let Some(rest) = comment.strip_prefix(b" pack-refs with:")
                && rest
                    .split(|&b| b == b' ')
                    .any(|tok| tok == b"peeled" || tok == b"fully-peeled")
            {
                has_peeled_header = true;
            }
            continue;
        }
        if let Some(peeled_hex) = line.strip_prefix(b"^") {
            match last_ref.take() {
                Some(LastScanRef::Exact { is_tag }) => {
                    let peeled_id = parse_git_id(format, peeled_hex).ok_or(())?;
                    if is_tag && let Some((_, id)) = exact_match.as_mut() {
                        *id = peeled_id;
                    }
                }
                Some(LastScanRef::Folded { is_tag }) => {
                    let peeled_id = parse_git_id(format, peeled_hex).ok_or(())?;
                    if is_tag && let Some((_, id)) = folded_match.as_mut() {
                        *id = peeled_id;
                    }
                }
                Some(LastScanRef::Other) | None => {
                    if !is_valid_hex_id(format, peeled_hex) {
                        return Err(());
                    }
                }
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
            let is_tag = name.starts_with(b"refs/tags/");
            if is_tag && !has_peeled_header {
                return Err(());
            }
            if !is_valid_hex_id(format, hex) {
                return Err(());
            }
            if name == target {
                if exact_match.is_some() {
                    return Err(());
                }
                let id = parse_git_id(format, hex).ok_or(())?;
                exact_match = Some((name.to_vec(), id));
                last_ref = Some(LastScanRef::Exact { is_tag });
            } else if let Some(wanted) = wanted_folded.as_deref()
                && fold_ref_key(folding, name) == wanted
            {
                if folded_match
                    .as_ref()
                    .is_some_and(|(best, _)| best.as_slice() == name)
                {
                    return Err(());
                }
                if folded_match
                    .as_ref()
                    .is_none_or(|(best, _)| name < best.as_slice())
                {
                    let id = parse_git_id(format, hex).ok_or(())?;
                    folded_match = Some((name.to_vec(), id));
                    last_ref = Some(LastScanRef::Folded { is_tag });
                } else {
                    last_ref = Some(LastScanRef::Other);
                }
            } else {
                last_ref = Some(LastScanRef::Other);
            }
        } else if !is_valid_hex_id(format, hex) {
            return Err(());
        }
    }

    Ok(exact_match.or(folded_match))
}

pub(super) fn lookup_packed_ref(
    data: &[u8],
    format: ObjectFormat,
    target: &[u8],
    folding: NameFolding,
) -> Result<Option<(Vec<u8>, GitId)>, ()> {
    let header = parse_packed_header(data);
    if header.is_sorted && header.has_peeled {
        let body = data.get(header.body_start..).unwrap_or_default();
        match binary_search_packed_ref(body, format, target)? {
            PackedSearch::Found(name, id) => return Ok(Some((name, id))),
            PackedSearch::NotFound if !folding.any() => return Ok(None),
            PackedSearch::NotFound | PackedSearch::FallbackLinear => {}
        }
    }
    scan_packed_ref(data, format, target, folding)
}
