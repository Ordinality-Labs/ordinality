use pqvcs_cli_core::wc::portable::NameFolding;
use pqvcs_kernel::git::{GitId, ObjectFormat};

use super::super::packed::{binary_search_packed_ref, parse_packed_header, PackedSearch};
use super::super::{
    byte_lines, fold_ref_key, is_managed_ref_name, is_valid_hex_id, parse_git_id, valid_ref_name,
};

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
            PackedSearch::Found(entry) => {
                let id = if entry.name.starts_with(b"refs/tags/") {
                    entry.peeled_oid.unwrap_or(entry.oid)
                } else {
                    entry.oid
                };
                return Ok(Some((entry.name, id)));
            }
            PackedSearch::NotFound if !folding.any() => return Ok(None),
            PackedSearch::NotFound | PackedSearch::FallbackLinear => {}
        }
    }
    scan_packed_ref(data, format, target, folding)
}
