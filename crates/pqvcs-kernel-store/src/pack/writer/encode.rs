//! Single-entry base and delta-window encoding helpers with CRC32C precomputation.

use std::io;
use std::sync::Arc;

#[cfg(test)]
use super::super::window::SelectedDelta;
use super::super::window::{
    extract_domain_tag, size_bucket, DeltaWindow, PayloadBytes, WindowKey, MAX_DELTA_OBJECT_LEN,
};
#[cfg(test)]
use super::super::COMP_OFS_DELTA_RAW;
use super::super::{
    invalid_data, PackVersion, COMP_OFS_DELTA_LZ4, COMP_OFS_DELTA_ZSTD, COMP_RAW, ENTRY_HEADER_LEN,
    OFS_DELTA_HEADER_LEN, OFS_DELTA_LZ4_HEADER_LEN,
};
use super::BudgetPermit;
use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::store::MAX_OBJECT_LEN;

pub(crate) struct PreparedEntry {
    pub(super) id: ObjectId,
    pub(super) raw: PayloadBytes,
    pub(super) uncompressed_len: u32,
    pub(super) compressed: Option<Vec<u8>>,
    pub(super) window_key: Option<WindowKey>,
    pub(super) _permit: Option<BudgetPermit>,
}

impl PreparedEntry {
    pub(crate) fn id(&self) -> &ObjectId {
        &self.id
    }

    pub(crate) fn into_raw(self) -> PayloadBytes {
        self.raw
    }
}

pub(super) enum EncodedPayload {
    Base {
        comp: u8,
        payload: PayloadBytes,
        entry_crc: Option<u32>,
    },
    Delta {
        base_seq: usize,
        comp: u8,
        raw_delta_len: usize,
        body: Vec<u8>,
        body_crc: Option<u32>,
    },
}

pub(crate) struct EncodedEntry {
    pub(super) seq: usize,
    pub(super) id: ObjectId,
    pub(super) uncompressed_len: u32,
    pub(super) payload: EncodedPayload,
    pub(super) _permit: Option<BudgetPermit>,
}

pub(super) fn compute_base_entry_crc(
    comp: u8,
    uncompressed_len: u32,
    payload: &[u8],
) -> Option<u32> {
    let stored_len = u32::try_from(payload.len()).ok()?;
    let mut entry_hdr = [0u8; ENTRY_HEADER_LEN];
    if let Some(slot) = entry_hdr.get_mut(0) {
        *slot = comp;
    }
    if let Some(slot) = entry_hdr.get_mut(1..5) {
        slot.copy_from_slice(&uncompressed_len.to_be_bytes());
    }
    if let Some(slot) = entry_hdr.get_mut(5..9) {
        slot.copy_from_slice(&stored_len.to_be_bytes());
    }
    let crc = pqvcs_kernel::crc32c(&entry_hdr);
    Some(pqvcs_kernel::crc32c_append(crc, payload))
}

#[cfg(test)]
pub(super) fn encode_delta_payload(
    selected: &SelectedDelta,
    rel_offset: u64,
) -> Result<(u8, Vec<u8>), KernelError> {
    let raw_delta_len = u32::try_from(selected.raw_delta_len)
        .map_err(|_| invalid_data("delta length exceeds u32"))?;
    match selected.comp {
        COMP_OFS_DELTA_LZ4 | COMP_OFS_DELTA_ZSTD => {
            let comp_total = OFS_DELTA_LZ4_HEADER_LEN.saturating_add(selected.body.len());
            let mut buf = Vec::with_capacity(comp_total);
            buf.extend_from_slice(&rel_offset.to_be_bytes());
            buf.extend_from_slice(&raw_delta_len.to_be_bytes());
            buf.extend_from_slice(&selected.body);
            Ok((selected.comp, buf))
        }
        COMP_OFS_DELTA_RAW => {
            let raw_total = OFS_DELTA_HEADER_LEN.saturating_add(selected.body.len());
            let mut buf = Vec::with_capacity(raw_total);
            buf.extend_from_slice(&rel_offset.to_be_bytes());
            buf.extend_from_slice(&selected.body);
            Ok((COMP_OFS_DELTA_RAW, buf))
        }
        _ => Err(invalid_data("invalid selected delta compression mode").into()),
    }
}

pub(super) fn validate_raw_object(raw: &[u8]) -> Result<u32, KernelError> {
    if u64::try_from(raw.len()).map_or(true, |n| n > MAX_OBJECT_LEN) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "object exceeds 256 MiB").into());
    }
    u32::try_from(raw.len())
        .map_err(|_| invalid_data("object length exceeds u32"))
        .map_err(KernelError::from)
}

pub(super) fn build_window_key(raw: &[u8], format: PackVersion) -> Option<WindowKey> {
    if format.delta_codec().is_some() && raw.len() <= MAX_DELTA_OBJECT_LEN {
        Some(WindowKey {
            tag: extract_domain_tag(raw).to_vec(),
            size_bucket: size_bucket(raw.len()),
        })
    } else {
        None
    }
}

pub(super) fn encode_base_only(
    seq: usize,
    entry: PreparedEntry,
    format: PackVersion,
    reclaim: Option<&mut Vec<Vec<u8>>>,
) -> EncodedEntry {
    let PreparedEntry {
        id,
        raw,
        uncompressed_len,
        compressed,
        _permit: permit,
        ..
    } = entry;
    let payload = match compressed {
        Some(c) if c.len() < raw.len() => {
            raw.reclaim_if_requested(reclaim);
            let comp = format.base_codec();
            let entry_crc = compute_base_entry_crc(comp, uncompressed_len, &c);
            EncodedPayload::Base {
                comp,
                payload: PayloadBytes::Owned(c),
                entry_crc,
            }
        }
        _ => {
            let entry_crc = compute_base_entry_crc(COMP_RAW, uncompressed_len, &raw);
            EncodedPayload::Base {
                comp: COMP_RAW,
                payload: raw,
                entry_crc,
            }
        }
    };
    EncodedEntry {
        seq,
        id,
        uncompressed_len,
        payload,
        _permit: permit,
    }
}

pub(super) fn encode_with_window(
    window: &mut DeltaWindow,
    entry: PreparedEntry,
    seq: usize,
    format: PackVersion,
    mut reclaim: Option<&mut Vec<Vec<u8>>>,
) -> EncodedEntry {
    let PreparedEntry {
        id,
        raw,
        uncompressed_len,
        compressed,
        window_key,
        _permit,
        ..
    } = entry;

    let (use_compressed, base_len) = match compressed.as_deref() {
        Some(c) if c.len() < raw.len() => (true, c.len()),
        _ => (false, raw.len()),
    };

    let target_ref = u64::try_from(seq).unwrap_or(u64::MAX);
    let delta_choice = match (window_key.as_ref(), format.delta_codec()) {
        (Some(key), Some(delta_codec)) => window.find_best_delta(
            key,
            &raw,
            target_ref,
            base_len,
            delta_codec,
            reclaim.as_deref_mut(),
        ),
        _ => None,
    };

    if let Some(selected) = delta_choice {
        let header_len = match selected.comp {
            COMP_OFS_DELTA_LZ4 | COMP_OFS_DELTA_ZSTD => OFS_DELTA_LZ4_HEADER_LEN,
            _ => OFS_DELTA_HEADER_LEN,
        };
        let delta_stored_len = header_len.saturating_add(selected.body.len());
        if delta_stored_len < base_len {
            let base_seq = usize::try_from(selected.base_ref).unwrap_or(usize::MAX);
            if let Some(key) = window_key {
                window.insert(key, target_ref, selected.depth, raw, reclaim);
            } else {
                raw.reclaim_if_requested(reclaim);
            }
            let body_crc = Some(pqvcs_kernel::crc32c(&selected.body));
            return EncodedEntry {
                seq,
                id,
                uncompressed_len,
                payload: EncodedPayload::Delta {
                    base_seq,
                    comp: selected.comp,
                    raw_delta_len: selected.raw_delta_len,
                    body: selected.body,
                    body_crc,
                },
                _permit,
            };
        }
    }

    let payload = if use_compressed {
        if let Some(key) = window_key {
            window.insert(key, target_ref, 0, raw, reclaim);
        } else {
            raw.reclaim_if_requested(reclaim);
        }
        let comp = format.base_codec();
        let compressed_buf = compressed.unwrap_or_default();
        let entry_crc = compute_base_entry_crc(comp, uncompressed_len, &compressed_buf);
        EncodedPayload::Base {
            comp,
            payload: PayloadBytes::Owned(compressed_buf),
            entry_crc,
        }
    } else if let Some(key) = window_key {
        let shared = raw.into_shared();
        let entry_crc = compute_base_entry_crc(COMP_RAW, uncompressed_len, &shared);
        window.insert(
            key,
            target_ref,
            0,
            PayloadBytes::Shared(Arc::clone(&shared)),
            reclaim,
        );
        EncodedPayload::Base {
            comp: COMP_RAW,
            payload: PayloadBytes::Shared(shared),
            entry_crc,
        }
    } else {
        let entry_crc = compute_base_entry_crc(COMP_RAW, uncompressed_len, &raw);
        EncodedPayload::Base {
            comp: COMP_RAW,
            payload: raw,
            entry_crc,
        }
    };

    EncodedEntry {
        seq,
        id,
        uncompressed_len,
        payload,
        _permit,
    }
}
