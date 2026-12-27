//! Group boundary codec (task 1.65): the immutable group descriptor and the
//! durable high-water mark (`hwm.bin`) for both storage roles.
//!
//! Layouts (design "Server header and HWM" and "Sealed groups"):
//!
//! ```text
//! descriptor = "GRP1" || U(oldCount) || U(oldEnd) || B(oldRoot)
//!              || U(newCount) || U(newEnd) || B(newRoot)
//!              || U(denyGeneration) || N(CRC32C(all preceding bytes))
//! hwm.bin    = "HWM\x01" || U(count) || U(end) || rawRoot[H] || N(CRC32C(all preceding))
//! ```
//!
//! `H` is the native hash width (48 or 64; an HWM is 72 or 88 bytes). An empty
//! log has `count 0`, `end = Hdr` and an all-zero root, where `Hdr` is 16 for
//! the native-A header and 17 for the native-B reversal contingency
//! ([`StorageRole`]). Every frame is at least 8 bytes (`N(len) || event ||
//! N(CRC)`), so `end >= Hdr + 8 * count`.
//!
//! A boundary is authoritative only when an installed HWM names it and the
//! unique descriptor ending at that tuple, with the same deny generation, is
//! present: [`accept_boundary`] returns no tuple otherwise, so two complete
//! frames with no matching descriptor and HWM are never accepted. Whether the
//! frames and roots match the files is the verifier's job; this module checks
//! shape, CRC and the cross-tuple rules. It reads no file and holds no state.
//!
//! The CRC is CRC-32C (Castagnoli), delegated to the workspace `crc32c` crate.

use crate::envelope_v2::NativeHash;
use pqvcs_server_foundation::wire::{Reader, WireError, WireErrorKind};

/// Descriptor magic.
pub const DESCRIPTOR_MAGIC: &[u8] = b"GRP1";
/// HWM magic: `HWM` and version 1.
pub const HWM_MAGIC: &[u8] = b"HWM\x01";
/// The smallest possible frame: `N(len)` and `N(CRC)` around an empty event.
pub const MIN_FRAME_BYTES: u64 = 8;
/// Largest accepted descriptor.
pub const MAX_DESCRIPTOR_BYTES: usize = 512;

/// Which native header the log uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StorageRole {
    /// Native-A, header length 16 (selected by Ballot 1A).
    A,
    /// Native-B, header length 17 (reversal contingency).
    B,
}

impl StorageRole {
    /// Header length: the end offset of an empty log.
    pub const fn header_len(self) -> u64 {
        match self {
            Self::A => 16,
            Self::B => 17,
        }
    }
}

/// CRC-32C (Castagnoli): reflected polynomial 0x82F63B78, initial value and
/// final XOR 0xFFFFFFFF, delegated to the workspace `crc32c` crate.
pub fn crc32c(data: &[u8]) -> u32 {
    ::crc32c::crc32c(data)
}

/// A durable prefix: frame count, exclusive end offset and the raw native
/// journal prefix root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tuple {
    /// Frames in the prefix.
    pub count: u64,
    /// Exclusive end offset in the journal file.
    pub end: u64,
    /// Raw native root, `H` bytes; all zero when `count` is 0.
    pub root: Vec<u8>,
}

/// An immutable group descriptor: the step from one tuple to the next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Descriptor {
    /// Tuple before the group.
    pub old: Tuple,
    /// Tuple after the group.
    pub new: Tuple,
    /// Deny generation at install.
    pub deny_generation: u64,
}

/// The installed high-water mark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hwm {
    /// The tuple the HWM names.
    pub tuple: Tuple,
}

fn at(kind: WireErrorKind, field: &'static str, offset: usize) -> WireError {
    Reader::err_at(kind, field, offset)
}

fn width(hash: NativeHash) -> usize {
    hash.width()
}

/// `end >= hdr + 8 * count`, with no overflow.
fn end_fits(count: u64, end: u64, hdr: u64) -> bool {
    count
        .checked_mul(MIN_FRAME_BYTES)
        .and_then(|frames| frames.checked_add(hdr))
        .is_some_and(|least| end >= least)
}

/// Checks the shape rules of one tuple's parts against its role and hash width.
fn tuple_parts_error(
    count: u64,
    end: u64,
    root: &[u8],
    role: StorageRole,
    hash: NativeHash,
) -> Option<&'static str> {
    if root.len() != width(hash) {
        return Some("root");
    }
    if count == 0 {
        if end != role.header_len() {
            return Some("end");
        }
        if root.iter().any(|b| *b != 0) {
            return Some("root");
        }
    } else {
        if !end_fits(count, end, role.header_len()) {
            return Some("end");
        }
        if root.iter().all(|b| *b == 0) {
            return Some("root");
        }
    }
    None
}

/// Checks the shape rules of one tuple against its role and hash width.
fn tuple_error(t: &Tuple, role: StorageRole, hash: NativeHash) -> Option<&'static str> {
    tuple_parts_error(t.count, t.end, &t.root, role, hash)
}

impl Tuple {
    /// Validates the shape rules of this tuple against its storage role and
    /// native hash width without allocating or encoding an HWM.
    pub fn validate_shape(&self, role: StorageRole, hash: NativeHash) -> Result<(), WireError> {
        Self::validate_shape_parts(self.count, self.end, &self.root, role, hash)
    }

    /// Validates the shape rules of tuple components against a storage role and
    /// native hash width without allocating or encoding an HWM.
    pub fn validate_shape_parts(
        count: u64,
        end: u64,
        root: &[u8],
        role: StorageRole,
        hash: NativeHash,
    ) -> Result<(), WireError> {
        if let Some(field) = tuple_parts_error(count, end, root, role, hash) {
            return Err(at(WireErrorKind::InvalidValue, field, 0));
        }
        Ok(())
    }
}

fn put_u(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_b(out: &mut Vec<u8>, bytes: &[u8]) -> Result<(), WireError> {
    let len = u32::try_from(bytes.len()).map_err(|_| at(WireErrorKind::Malformed, "root", 0))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn seal_crc(out: &mut Vec<u8>) {
    let crc = crc32c(out);
    out.extend_from_slice(&crc.to_be_bytes());
}

impl Hwm {
    /// The canonical `hwm.bin` bytes. Refuses a tuple that breaks the shape
    /// rules, so an encoder bug cannot write a mark the decoder would refuse.
    pub fn encode(&self, role: StorageRole, hash: NativeHash) -> Result<Vec<u8>, WireError> {
        self.tuple.validate_shape(role, hash)?;
        let mut out = HWM_MAGIC.to_vec();
        put_u(&mut out, self.tuple.count);
        put_u(&mut out, self.tuple.end);
        out.extend_from_slice(&self.tuple.root);
        seal_crc(&mut out);
        Ok(out)
    }

    /// Decodes exactly one `hwm.bin` for a log of the given role and hash.
    pub fn decode(bytes: &[u8], role: StorageRole, hash: NativeHash) -> Result<Self, WireError> {
        let mut r = Reader::new(bytes);
        r.tag(HWM_MAGIC)?;
        let count = r.u("frameCount")?;
        let end = r.u("endOffset")?;
        let end_at = r.last_content();
        let root = r.fixed_raw(width(hash), "root")?.to_vec();
        let covered = r.slice_from(0);
        let expected = crc32c(covered);
        let stored = r.n("crc")?;
        let crc_error = r.bad(WireErrorKind::InvalidValue, "crc");
        r.finish()?;
        let tuple = Tuple { count, end, root };
        match tuple_error(&tuple, role, hash) {
            Some("root") => {
                return Err(at(
                    WireErrorKind::InvalidValue,
                    "root",
                    end_at.saturating_add(1),
                ))
            }
            Some(field) => return Err(at(WireErrorKind::InvalidValue, field, end_at)),
            None => {}
        }
        if stored != expected {
            return Err(crc_error);
        }
        Ok(Self { tuple })
    }
}

impl Descriptor {
    /// The canonical descriptor bytes. Refuses a descriptor the decoder would.
    pub fn encode(&self, role: StorageRole, hash: NativeHash) -> Result<Vec<u8>, WireError> {
        self.check_shape(role, hash)
            .map_err(|field| at(WireErrorKind::InvalidValue, field, 0))?;
        let mut out = DESCRIPTOR_MAGIC.to_vec();
        put_u(&mut out, self.old.count);
        put_u(&mut out, self.old.end);
        put_b(&mut out, &self.old.root)?;
        put_u(&mut out, self.new.count);
        put_u(&mut out, self.new.end);
        put_b(&mut out, &self.new.root)?;
        put_u(&mut out, self.deny_generation);
        seal_crc(&mut out);
        Ok(out)
    }

    fn check_shape(&self, role: StorageRole, hash: NativeHash) -> Result<(), &'static str> {
        if let Some(field) = tuple_error(&self.old, role, hash) {
            return Err(field);
        }
        if let Some(field) = tuple_error(&self.new, role, hash) {
            return Err(field);
        }
        if self.new.count <= self.old.count || self.new.end <= self.old.end {
            return Err("new");
        }
        let frames = self.new.count.saturating_sub(self.old.count);
        let room = self.new.end.saturating_sub(self.old.end);
        if frames
            .checked_mul(MIN_FRAME_BYTES)
            .is_none_or(|least| room < least)
        {
            return Err("newEnd");
        }
        Ok(())
    }

    /// Decodes exactly one descriptor for a log of the given role and hash.
    ///
    /// Errors: bad magic is `UnknownRecord` at 0; a root of the wrong width,
    /// an `end` below `Hdr + 8 * count`, a non-zero empty root or a zero
    /// non-empty root is `InvalidValue`; a group that does not advance count
    /// and end is `MonotonicityViolation` at the new field; a CRC mismatch is
    /// `InvalidValue` at the CRC.
    pub fn decode(bytes: &[u8], role: StorageRole, hash: NativeHash) -> Result<Self, WireError> {
        if bytes.len() > MAX_DESCRIPTOR_BYTES {
            return Err(at(WireErrorKind::Malformed, "descriptor", 0));
        }
        let mut r = Reader::new(bytes);
        r.tag(DESCRIPTOR_MAGIC)?;
        let old = read_tuple(&mut r, role, hash)?;
        let new_count = r.u("newCount")?;
        if new_count <= old.count {
            return Err(r.bad(WireErrorKind::MonotonicityViolation, "newCount"));
        }
        let new_end = r.u("newEnd")?;
        if new_end <= old.end {
            return Err(r.bad(WireErrorKind::MonotonicityViolation, "newEnd"));
        }
        let new_root = read_root(&mut r, hash, "newRoot")?;
        let new = Tuple {
            count: new_count,
            end: new_end,
            root: new_root,
        };
        let deny_generation = r.u("denyGeneration")?;
        let covered = r.slice_from(0);
        let expected = crc32c(covered);
        let stored = r.n("crc")?;
        let crc_error = r.bad(WireErrorKind::InvalidValue, "crc");
        r.finish()?;
        let descriptor = Self {
            old,
            new,
            deny_generation,
        };
        if let Err(field) = descriptor.check_shape(role, hash) {
            return Err(at(WireErrorKind::InvalidValue, field, 0));
        }
        if stored != expected {
            return Err(crc_error);
        }
        Ok(descriptor)
    }
}

fn read_root(
    r: &mut Reader<'_>,
    hash: NativeHash,
    field: &'static str,
) -> Result<Vec<u8>, WireError> {
    let root = r.b(field)?;
    if root.len() == width(hash) {
        Ok(root.to_vec())
    } else {
        Err(r.bad(WireErrorKind::InvalidValue, field))
    }
}

fn read_tuple(r: &mut Reader<'_>, role: StorageRole, hash: NativeHash) -> Result<Tuple, WireError> {
    let count = r.u("oldCount")?;
    let end = r.u("oldEnd")?;
    let end_at = r.last_content();
    let root = read_root(r, hash, "oldRoot")?;
    let root_at = r.last_content();
    let tuple = Tuple { count, end, root };
    match tuple_error(&tuple, role, hash) {
        Some("root") => Err(at(WireErrorKind::InvalidValue, "oldRoot", root_at)),
        Some(_) => Err(at(WireErrorKind::InvalidValue, "oldEnd", end_at)),
        None => Ok(tuple),
    }
}

/// Checks that `next` continues the chain after `prev`: its old tuple is
/// `prev`'s new tuple (`ScopeMismatch`) and the deny generation never goes
/// down (`MonotonicityViolation`). Offsets are 0.
pub fn check_chain(prev: &Descriptor, next: &Descriptor) -> Result<(), WireError> {
    if next.old != prev.new {
        return Err(at(WireErrorKind::ScopeMismatch, "old", 0));
    }
    if next.deny_generation < prev.deny_generation {
        return Err(at(
            WireErrorKind::MonotonicityViolation,
            "denyGeneration",
            0,
        ));
    }
    Ok(())
}

/// Returns the authoritative tuple only when an installed HWM and a matching
/// descriptor both exist: the descriptor must end at the HWM's tuple and carry
/// the installed deny generation. Anything else is `ScopeMismatch` and gives
/// no acceptance, however many complete frames follow the last boundary.
pub fn accept_boundary<'a>(
    hwm: Option<&'a Hwm>,
    descriptor: Option<&Descriptor>,
    installed_deny_generation: u64,
) -> Result<&'a Tuple, WireError> {
    let Some(hwm) = hwm else {
        return Err(at(WireErrorKind::ScopeMismatch, "hwm", 0));
    };
    let Some(descriptor) = descriptor else {
        return Err(at(WireErrorKind::ScopeMismatch, "descriptor", 0));
    };
    if descriptor.new != hwm.tuple {
        return Err(at(WireErrorKind::ScopeMismatch, "newRoot", 0));
    }
    if descriptor.deny_generation != installed_deny_generation {
        return Err(at(WireErrorKind::ScopeMismatch, "denyGeneration", 0));
    }
    Ok(&hwm.tuple)
}
