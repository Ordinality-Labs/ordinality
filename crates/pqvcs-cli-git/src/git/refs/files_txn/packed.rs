use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{self, Write};
use std::ops::Bound;
use std::path::Path;

use pqvcs_cli_core::wc::portable::NameFolding;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::{GitId, ObjectFormat};
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::super::packed::{
    binary_search_packed_ref, has_sorted_packed_df_conflict, parse_packed_header, PackedSearch,
    RawLines, SortedPackedDf,
};
use super::super::{
    fold_ref_key, fold_ref_key_into, is_valid_hex_id, packed_refs, valid_ref_name, RefUpdate,
    MAX_PACKED_REFS_BYTES,
};

pub(super) type PackedRefsMap = BTreeMap<Vec<u8>, GitId>;
#[cfg(test)]
pub(super) type FoldedPackedIndex = BTreeMap<Vec<u8>, Vec<Vec<u8>>>;

const ASCII_FAST_SCAN_MAX_UPDATES: usize = 16;

pub(super) fn has_btree_df_conflict<V>(map: &BTreeMap<Vec<u8>, V>, key: &[u8]) -> bool {
    let mut prefix = Vec::with_capacity(key.len().saturating_add(1));
    prefix.extend_from_slice(key);
    prefix.push(b'/');
    if let Some((candidate, _)) = map
        .range::<[u8], _>((Bound::Included(prefix.as_slice()), Bound::Unbounded))
        .next()
        && candidate.starts_with(&prefix)
    {
        return true;
    }
    for (idx, &byte) in key.iter().enumerate() {
        if byte == b'/'
            && key
                .get(..idx)
                .is_some_and(|ancestor| map.contains_key(ancestor))
        {
            return true;
        }
    }
    false
}

fn has_btree_df_conflict_in_place<V>(map: &BTreeMap<Vec<u8>, V>, key_buf: &mut Vec<u8>) -> bool {
    key_buf.push(b'/');
    let has_descendant = map
        .range::<[u8], _>((Bound::Included(key_buf.as_slice()), Bound::Unbounded))
        .next()
        .is_some_and(|(candidate, _)| candidate.starts_with(key_buf.as_slice()));
    key_buf.pop();
    if has_descendant {
        return true;
    }
    for (idx, &byte) in key_buf.iter().enumerate() {
        if byte == b'/'
            && key_buf
                .get(..idx)
                .is_some_and(|ancestor| map.contains_key(ancestor))
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
pub(super) fn has_packed_df_conflict(packed: &PackedRefsMap, name: &[u8]) -> bool {
    has_btree_df_conflict(packed, name)
}

#[cfg(test)]
pub(super) fn has_folded_packed_df_conflict(
    folded_packed: &FoldedPackedIndex,
    folded_name: &[u8],
) -> bool {
    has_btree_df_conflict(folded_packed, folded_name)
}

fn build_folded_updates<'a>(
    updates: &[&'a RefUpdate],
    folding: NameFolding,
) -> BTreeMap<Vec<u8>, &'a RefUpdate> {
    let mut folded_updates = BTreeMap::new();
    for &update in updates {
        folded_updates.insert(fold_ref_key(folding, &update.name), update);
    }
    folded_updates
}

fn scan_raw_packed_refs_folding(
    data: &[u8],
    format: ObjectFormat,
    updates: &[&RefUpdate],
    folding: NameFolding,
) -> bool {
    let mut folded_creates: BTreeMap<Vec<u8>, ()> = BTreeMap::new();
    for &update in updates {
        if update.old.is_none() {
            folded_creates.insert(fold_ref_key(folding, &update.name), ());
        }
    }
    let use_ascii_fast_path = folded_creates.is_empty()
        && updates.len() <= ASCII_FAST_SCAN_MAX_UPDATES
        && updates.iter().all(|u| u.name.is_ascii());
    let mut folded_updates: Option<BTreeMap<Vec<u8>, &RefUpdate>> =
        (!use_ascii_fast_path).then(|| build_folded_updates(updates, folding));

    let mut has_peeled_header = false;
    let mut scratch = Vec::new();
    for (line, _) in RawLines::new(data) {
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
            if !is_valid_hex_id(format, peeled_hex) {
                return true;
            }
            continue;
        }
        if line.is_empty() {
            return true;
        }
        let mut fields = line.splitn(2, |&b| b == b' ');
        let Some(hex) = fields.next() else {
            return true;
        };
        let Some(name) = fields.next() else {
            return true;
        };
        if !is_valid_hex_id(format, hex)
            || name.is_empty()
            || !valid_ref_name(name)
            || (name.starts_with(b"refs/tags/") && !has_peeled_header)
        {
            return true;
        }
        if use_ascii_fast_path && name.is_ascii() {
            if folding.case
                && updates.iter().any(|u| {
                    u.name.len() == name.len()
                        && u.name.as_slice() != name
                        && u.name.eq_ignore_ascii_case(name)
                })
            {
                return true;
            }
            continue;
        }
        fold_ref_key_into(folding, name, &mut scratch);
        let map = folded_updates.get_or_insert_with(|| build_folded_updates(updates, folding));
        if let Some(&update) = map.get(scratch.as_slice())
            && update.name.as_slice() != name
        {
            return true;
        }
        if !folded_creates.is_empty()
            && has_btree_df_conflict_in_place(&folded_creates, &mut scratch)
        {
            return true;
        }
    }
    false
}

pub(super) enum PackedLookup {
    Found(GitId),
    NotFound,
    Fallback,
}

pub(super) enum RewriteOutcome {
    Rewritten,
    Fallback,
}

fn rewrite_packed_refs_omitting(
    data: &[u8],
    format: ObjectFormat,
    to_delete: &BTreeSet<&[u8]>,
    out: &mut impl Write,
) -> io::Result<RewriteOutcome> {
    let mut has_peeled_header = false;
    let mut is_sorted_header = false;
    let mut seen_non_comment = false;
    let mut last_ref_was_deleted = false;
    let mut can_have_peeled = false;
    let mut prev_name: Option<&[u8]> = None;
    let mut seen_unsorted: Option<HashSet<&[u8]>> = None;
    let mut deleted_count = 0usize;

    for (line, raw) in RawLines::new(data) {
        if line.starts_with(b"#") {
            if seen_non_comment {
                return Ok(RewriteOutcome::Fallback);
            }
            if let Some(traits) = line.strip_prefix(b"# pack-refs with:") {
                for tok in traits.split(|&b| b == b' ') {
                    if tok == b"peeled" || tok == b"fully-peeled" {
                        has_peeled_header = true;
                    } else if tok == b"sorted" {
                        is_sorted_header = true;
                    }
                }
            }
            can_have_peeled = false;
            last_ref_was_deleted = false;
            out.write_all(raw)?;
            continue;
        }
        if let Some(peeled_hex) = line.strip_prefix(b"^") {
            if !can_have_peeled || !is_valid_hex_id(format, peeled_hex) {
                return Ok(RewriteOutcome::Fallback);
            }
            can_have_peeled = false;
            if !last_ref_was_deleted {
                out.write_all(raw)?;
            }
            last_ref_was_deleted = false;
            continue;
        }
        seen_non_comment = true;
        last_ref_was_deleted = false;
        if line.is_empty() {
            return Ok(RewriteOutcome::Fallback);
        }
        let mut fields = line.splitn(2, |&b| b == b' ');
        let (Some(hex), Some(name)) = (fields.next(), fields.next()) else {
            return Ok(RewriteOutcome::Fallback);
        };
        if !is_valid_hex_id(format, hex)
            || name.is_empty()
            || !valid_ref_name(name)
            || (name.starts_with(b"refs/tags/") && !has_peeled_header)
        {
            return Ok(RewriteOutcome::Fallback);
        }
        if is_sorted_header {
            if let Some(prev) = prev_name
                && name <= prev
            {
                return Ok(RewriteOutcome::Fallback);
            }
            prev_name = Some(name);
        } else {
            let set = seen_unsorted.get_or_insert_with(HashSet::new);
            if !set.insert(name) {
                return Ok(RewriteOutcome::Fallback);
            }
        }
        can_have_peeled = true;
        if to_delete.contains(name) {
            last_ref_was_deleted = true;
            deleted_count = deleted_count.saturating_add(1);
        } else {
            out.write_all(raw)?;
        }
    }

    if deleted_count != to_delete.len() {
        return Ok(RewriteOutcome::Fallback);
    }
    Ok(RewriteOutcome::Rewritten)
}

pub(super) struct PackedRefsLoader<'a> {
    common_dir: &'a Path,
    format: ObjectFormat,
    folding: NameFolding,
    raw: Option<Option<Vec<u8>>>,
    parsed: Option<PackedRefsMap>,
    fallback: bool,
    #[cfg(test)]
    pub(super) raw_reads: usize,
    #[cfg(test)]
    pub(super) parse_calls: usize,
}

impl<'a> PackedRefsLoader<'a> {
    pub(super) fn new(common_dir: &'a Path, format: ObjectFormat, folding: NameFolding) -> Self {
        Self {
            common_dir,
            format,
            folding,
            raw: None,
            parsed: None,
            fallback: false,
            #[cfg(test)]
            raw_reads: 0,
            #[cfg(test)]
            parse_calls: 0,
        }
    }

    fn ensure_raw(&mut self) -> Result<(), CliError> {
        if self.raw.is_some() || self.fallback {
            return Ok(());
        }
        #[cfg(test)]
        {
            self.raw_reads = self.raw_reads.saturating_add(1);
        }
        let packed_path = self.common_dir.join("packed-refs");
        match read_bounded(&packed_path, MAX_PACKED_REFS_BYTES) {
            Ok(BoundedFile::Bytes(data)) => self.raw = Some(Some(data)),
            Ok(BoundedFile::NotFound) => self.raw = Some(None),
            Ok(BoundedFile::NotRegular | BoundedFile::TooLarge) => self.fallback = true,
            Err(e) => return Err(CliError::io(&packed_path, e)),
        }
        Ok(())
    }

    /// Scans raw `.git/packed-refs` ref names against `updates` for folded
    /// collisions and folded D/F conflicts on creates without parsing OIDs or
    /// allocating a `PackedRefsMap`.
    pub(super) fn has_folding_packed_conflict(
        &mut self,
        updates: &[&RefUpdate],
    ) -> Result<bool, CliError> {
        self.ensure_raw()?;
        if self.fallback {
            return Ok(true);
        }
        match self.raw.as_ref() {
            Some(None) => Ok(false),
            Some(Some(data)) => Ok(scan_raw_packed_refs_folding(
                data,
                self.format,
                updates,
                self.folding,
            )),
            None => Ok(true),
        }
    }

    /// Looks up the raw OID for `name` in `.git/packed-refs`, using O(log P)
    /// binary search on sorted files and falling back to a full parse only on
    /// unsorted or non-standard files.
    pub(super) fn lookup_oid(&mut self, name: &[u8]) -> Result<PackedLookup, CliError> {
        self.ensure_raw()?;
        if self.fallback {
            return Ok(PackedLookup::Fallback);
        }
        if let Some(packed) = self.parsed.as_ref() {
            return Ok(match packed.get(name) {
                Some(id) => PackedLookup::Found(id.clone()),
                None => PackedLookup::NotFound,
            });
        }
        match self.raw.as_ref() {
            Some(None) => return Ok(PackedLookup::NotFound),
            Some(Some(data)) => {
                let header = parse_packed_header(data);
                if header.is_sorted && header.has_peeled {
                    let body = data.get(header.body_start..).unwrap_or_default();
                    match binary_search_packed_ref(body, self.format, name) {
                        Ok(PackedSearch::Found(entry)) => {
                            return Ok(PackedLookup::Found(entry.oid))
                        }
                        Ok(PackedSearch::NotFound) => return Ok(PackedLookup::NotFound),
                        Ok(PackedSearch::FallbackLinear) => {}
                        Err(()) => {
                            self.fallback = true;
                            return Ok(PackedLookup::Fallback);
                        }
                    }
                }
            }
            None => return Ok(PackedLookup::Fallback),
        }
        Ok(match self.packed()? {
            Some(packed) => match packed.get(name) {
                Some(id) => PackedLookup::Found(id.clone()),
                None => PackedLookup::NotFound,
            },
            None => PackedLookup::Fallback,
        })
    }

    /// Checks whether creating `name` would cause a directory/file conflict
    /// against `.git/packed-refs`, using O(depth * log P) binary search on
    /// sorted files. Returns `Ok(None)` when malformed or unreadable input
    /// requires falling back to Git.
    pub(super) fn has_df_conflict(&mut self, name: &[u8]) -> Result<Option<bool>, CliError> {
        self.ensure_raw()?;
        if self.fallback {
            return Ok(None);
        }
        if let Some(packed) = self.parsed.as_ref() {
            return Ok(Some(has_btree_df_conflict(packed, name)));
        }
        match self.raw.as_ref() {
            Some(None) => return Ok(Some(false)),
            Some(Some(data)) => {
                let header = parse_packed_header(data);
                if header.is_sorted && header.has_peeled {
                    let body = data.get(header.body_start..).unwrap_or_default();
                    match has_sorted_packed_df_conflict(body, self.format, name) {
                        Ok(SortedPackedDf::Conflict) => return Ok(Some(true)),
                        Ok(SortedPackedDf::NoConflict) => return Ok(Some(false)),
                        Ok(SortedPackedDf::FallbackLinear) => {}
                        Err(()) => {
                            self.fallback = true;
                            return Ok(None);
                        }
                    }
                }
            }
            None => return Ok(None),
        }
        Ok(self
            .packed()?
            .map(|packed| has_btree_df_conflict(packed, name)))
    }

    /// Streams cached raw `.git/packed-refs` into `out`, omitting only ref
    /// lines in `to_delete` and their immediately following `^<peeled>` lines.
    pub(super) fn rewrite_omitting(
        &mut self,
        to_delete: &BTreeSet<&[u8]>,
        out: &mut impl Write,
    ) -> Result<io::Result<RewriteOutcome>, CliError> {
        self.ensure_raw()?;
        if self.fallback {
            return Ok(Ok(RewriteOutcome::Fallback));
        }
        let Some(Some(data)) = self.raw.as_ref() else {
            return Ok(Ok(RewriteOutcome::Fallback));
        };
        Ok(rewrite_packed_refs_omitting(
            data,
            self.format,
            to_delete,
            out,
        ))
    }

    pub(super) fn packed(&mut self) -> Result<Option<&PackedRefsMap>, CliError> {
        self.ensure_raw()?;
        if self.fallback {
            return Ok(None);
        }
        if self.parsed.is_none() {
            match self.raw.as_ref() {
                Some(None) => self.parsed = Some(BTreeMap::new()),
                Some(Some(data)) => {
                    #[cfg(test)]
                    {
                        self.parse_calls = self.parse_calls.saturating_add(1);
                    }
                    match packed_refs(data, self.format) {
                        Ok((mut refs, raw_tag_oids)) => {
                            // Keep raw tag object OIDs so CAS verification matches `git update-ref`.
                            refs.extend(raw_tag_oids);
                            self.parsed = Some(refs);
                        }
                        Err(()) => self.fallback = true,
                    }
                }
                None => self.fallback = true,
            }
        }
        Ok(self.parsed.as_ref())
    }
}
