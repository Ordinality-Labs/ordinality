use std::collections::BTreeMap;
use std::ops::Bound;
use std::path::Path;

use pqvcs_cli_core::wc::portable::NameFolding;
use pqvcs_cli_core::CliError;
use pqvcs_kernel::git::{GitId, ObjectFormat};
use pqvcs_kernel::regular_file::{read_bounded, BoundedFile};

use super::super::{
    byte_lines, fold_ref_key, is_valid_hex_id, packed_refs, valid_ref_name, RefUpdate,
    MAX_PACKED_REFS_BYTES,
};

pub(super) type PackedRefsMap = BTreeMap<Vec<u8>, GitId>;
#[cfg(test)]
pub(super) type FoldedPackedIndex = BTreeMap<Vec<u8>, Vec<Vec<u8>>>;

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

fn scan_raw_packed_refs_folding(
    data: &[u8],
    format: ObjectFormat,
    updates: &[&RefUpdate],
    folding: NameFolding,
) -> bool {
    let mut folded_updates: BTreeMap<Vec<u8>, &RefUpdate> = BTreeMap::new();
    let mut folded_creates: BTreeMap<Vec<u8>, ()> = BTreeMap::new();
    for &update in updates {
        let folded = fold_ref_key(folding, &update.name);
        if update.old.is_none() {
            folded_creates.insert(folded.clone(), ());
        }
        folded_updates.insert(folded, update);
    }

    let mut has_peeled_header = false;
    let mut scratch = Vec::new();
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
        scratch.clear();
        scratch.extend_from_slice(&fold_ref_key(folding, name));
        if let Some(&update) = folded_updates.get(scratch.as_slice())
            && ((update.new.is_none() && update.old.is_some()) || update.name.as_slice() != name)
        {
            return true;
        }
        if !folded_creates.is_empty() && has_btree_df_conflict(&folded_creates, scratch.as_slice())
        {
            return true;
        }
    }
    false
}

enum PackedRefsState {
    Unloaded,
    Raw(Option<Vec<u8>>),
    Parsed(PackedRefsMap),
    Fallback,
}

pub(super) struct PackedRefsLoader<'a> {
    common_dir: &'a Path,
    format: ObjectFormat,
    folding: NameFolding,
    state: PackedRefsState,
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
            state: PackedRefsState::Unloaded,
            #[cfg(test)]
            raw_reads: 0,
            #[cfg(test)]
            parse_calls: 0,
        }
    }

    fn ensure_raw(&mut self) -> Result<(), CliError> {
        if !matches!(self.state, PackedRefsState::Unloaded) {
            return Ok(());
        }
        #[cfg(test)]
        {
            self.raw_reads = self.raw_reads.saturating_add(1);
        }
        let packed_path = self.common_dir.join("packed-refs");
        self.state = match read_bounded(&packed_path, MAX_PACKED_REFS_BYTES) {
            Ok(BoundedFile::Bytes(data)) => PackedRefsState::Raw(Some(data)),
            Ok(BoundedFile::NotFound) => PackedRefsState::Raw(None),
            Ok(BoundedFile::NotRegular | BoundedFile::TooLarge) => PackedRefsState::Fallback,
            Err(e) => return Err(CliError::io(&packed_path, e)),
        };
        Ok(())
    }

    /// Scans raw `.git/packed-refs` ref names against `updates` for folded
    /// collisions, folded D/F conflicts on creates, or deletions of packed refs
    /// without parsing OIDs or allocating a `PackedRefsMap`.
    pub(super) fn has_folding_packed_conflict(
        &mut self,
        updates: &[&RefUpdate],
    ) -> Result<bool, CliError> {
        self.ensure_raw()?;
        match &self.state {
            PackedRefsState::Raw(None) => Ok(false),
            PackedRefsState::Raw(Some(data)) => Ok(scan_raw_packed_refs_folding(
                data,
                self.format,
                updates,
                self.folding,
            )),
            PackedRefsState::Fallback | PackedRefsState::Unloaded | PackedRefsState::Parsed(_) => {
                Ok(true)
            }
        }
    }

    pub(super) fn packed(&mut self) -> Result<Option<&PackedRefsMap>, CliError> {
        self.ensure_raw()?;
        if matches!(self.state, PackedRefsState::Raw(_)) {
            let state = std::mem::replace(&mut self.state, PackedRefsState::Fallback);
            if let PackedRefsState::Raw(raw) = state {
                self.state = match raw {
                    None => PackedRefsState::Parsed(BTreeMap::new()),
                    Some(data) => {
                        #[cfg(test)]
                        {
                            self.parse_calls = self.parse_calls.saturating_add(1);
                        }
                        match packed_refs(&data, self.format) {
                            Ok((refs, _)) => PackedRefsState::Parsed(refs),
                            Err(()) => PackedRefsState::Fallback,
                        }
                    }
                };
            }
        }
        match &self.state {
            PackedRefsState::Parsed(packed) => Ok(Some(packed)),
            PackedRefsState::Fallback | PackedRefsState::Unloaded | PackedRefsState::Raw(_) => {
                Ok(None)
            }
        }
    }
}
