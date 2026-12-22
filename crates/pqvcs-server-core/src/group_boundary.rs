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
use crate::wire::{Reader, WireError, WireErrorKind};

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

#[cfg(test)]
mod tests {
    // Feature: m4-server-core, Property AT-C01/AT-09: group descriptor and HWM codec
    use super::*;
    use crate::wire::testenc as e;

    const SHA384: NativeHash = NativeHash::Sha384;
    const SHA512: NativeHash = NativeHash::Sha512;
    const INV: WireErrorKind = WireErrorKind::InvalidValue;

    fn empty(role: StorageRole, hash: NativeHash) -> Hwm {
        Hwm {
            tuple: Tuple {
                count: 0,
                end: role.header_len(),
                root: vec![0; hash.width()],
            },
        }
    }

    fn tuple(count: u64, end: u64, fill: u8) -> Tuple {
        Tuple {
            count,
            end,
            root: vec![fill; 48],
        }
    }

    fn descriptor() -> Descriptor {
        Descriptor {
            old: tuple(1, 120, 0x01),
            new: tuple(3, 260, 0x02),
            deny_generation: 4,
        }
    }

    fn descriptor_bytes() -> Vec<u8> {
        // Independent encoder from the table: fields in order, then the CRC.
        let mut v = b"GRP1".to_vec();
        v.extend(e::u(1));
        v.extend(e::u(120));
        v.extend(e::b(&[0x01; 48]));
        v.extend(e::u(3));
        v.extend(e::u(260));
        v.extend(e::b(&[0x02; 48]));
        v.extend(e::u(4));
        let crc = crc32c(&v);
        v.extend(crc.to_be_bytes());
        v
    }

    #[test]
    fn crc32c_known_answer() {
        assert_eq!(crc32c(b"123456789"), 0xE306_9283);
        assert_eq!(crc32c(b""), 0);
    }

    #[test]
    fn crc32c_helpers_match_reference_and_known_vectors() {
        fn reference_crc32c(data: &[u8]) -> u32 {
            let mut crc = 0xFFFF_FFFFu32;
            for byte in data {
                crc ^= u32::from(*byte);
                for _ in 0..8 {
                    let mask = 0u32.wrapping_sub(crc & 1);
                    crc = (crc >> 1) ^ (0x82F6_3B78 & mask);
                }
            }
            !crc
        }

        let assert_both = |payload: &[u8], expected: u32| {
            assert_eq!(crc32c(payload), expected);
            assert_eq!(crate::legacy_fence::crc32c(payload), expected);
            assert_eq!(crate::crc32c(payload), expected);
        };

        assert_both(b"123456789", 0xE306_9283);
        assert_both(b"", 0);
        assert_both(&crate::log_bootstrap::NATIVE_A_HEADER[..12], 0xcb02_7352);
        assert_both(&crate::log_bootstrap::NATIVE_B_HEADER[..13], 0x09eb_ef87);

        let buf: Vec<u8> = (0..4096usize)
            .map(|i| ((i.wrapping_mul(131)).wrapping_add(i >> 3) & 0xFF) as u8)
            .collect();
        for len in (0..=129).chain([255, 256, 257, 511, 512, 1023, 1024, 4096]) {
            let slice = &buf[..len];
            assert_both(slice, reference_crc32c(slice));
        }
        // Unaligned offsets and non-word lengths.
        for offset in 1..=7 {
            for len in [0, 1, 3, 7, 8, 9, 15, 16, 31, 63, 64, 65, 257, 1025] {
                let slice = &buf[offset..offset + len];
                assert_both(slice, reference_crc32c(slice));
            }
        }
    }

    #[test]
    fn empty_hwm_goldens_for_both_roles_and_widths() {
        // Design "Server header and HWM": golden CRCs for the empty tuple.
        let cases = [
            (StorageRole::A, SHA384, 0xb48d_b298u32, 72usize),
            (StorageRole::A, SHA512, 0xca55_980f, 88),
            (StorageRole::B, SHA384, 0x730b_0c9a, 72),
            (StorageRole::B, SHA512, 0x2b1a_e617, 88),
        ];
        for (role, hash, crc, len) in cases {
            let bytes = empty(role, hash).encode(role, hash).expect("encodes");
            assert_eq!(bytes.len(), len);
            assert_eq!(&bytes[..4], HWM_MAGIC);
            assert_eq!(bytes[len - 4..].to_vec(), crc.to_be_bytes().to_vec());
            assert_eq!(Hwm::decode(&bytes, role, hash), Ok(empty(role, hash)));
        }
        // A role mismatch is a wrong end offset, not a silent downgrade.
        let a = empty(StorageRole::A, SHA384)
            .encode(StorageRole::A, SHA384)
            .expect("encodes");
        let err = Hwm::decode(&a, StorageRole::B, SHA384).expect_err("wrong role");
        assert_eq!((err.kind, err.offset), (INV, 19));
    }

    #[test]
    fn real_hwm_round_trips_and_mutants_report_positions() {
        let hwm = Hwm {
            tuple: tuple(1, 100, 0x33),
        };
        let bytes = hwm.encode(StorageRole::A, SHA384).expect("encodes");
        assert_eq!(Hwm::decode(&bytes, StorageRole::A, SHA384), Ok(hwm.clone()));
        let refuse = |b: &[u8]| {
            let e = Hwm::decode(b, StorageRole::A, SHA384).expect_err("refused");
            (e.kind, e.offset)
        };
        // Flip a root byte: only the CRC catches it, at the CRC's first byte.
        let mut m = bytes.clone();
        m[25] ^= 1;
        assert_eq!(refuse(&m), (INV, 68));
        // Bad magic and an older version byte.
        let mut m = bytes.clone();
        m[3] = 2;
        assert_eq!(refuse(&m), (WireErrorKind::UnknownRecord, 0));
        // Mark below the last complete frame: end < Hdr + 8 * count.
        let low = Hwm {
            tuple: tuple(3, 30, 0x33),
        };
        assert!(low.encode(StorageRole::A, SHA384).is_err());
        let mut m = bytes.clone();
        m[12..20].copy_from_slice(&15u64.to_be_bytes());
        let crc = crc32c(&m[..68]);
        m[68..].copy_from_slice(&crc.to_be_bytes());
        assert_eq!(refuse(&m), (INV, 19));
        // Non-empty mark with a zero root.
        let mut m = bytes.clone();
        m[20..68].fill(0);
        let crc = crc32c(&m[..68]);
        m[68..].copy_from_slice(&crc.to_be_bytes());
        assert_eq!(refuse(&m), (INV, 20));
        // Every truncation and a trailing byte.
        for len in 0..bytes.len() {
            let e = Hwm::decode(&bytes[..len], StorageRole::A, SHA384).expect_err("short");
            assert!(
                matches!(
                    e.kind,
                    WireErrorKind::Truncated | WireErrorKind::UnknownRecord
                ),
                "len {len}: {e}"
            );
        }
        let mut m = bytes.clone();
        m.push(0);
        assert_eq!(refuse(&m), (WireErrorKind::TrailingBytes, 72));
        // A SHA-512 mark is 88 bytes and does not fit a SHA-384 log.
        let wide = Hwm {
            tuple: Tuple {
                count: 1,
                end: 100,
                root: vec![9; 64],
            },
        };
        let wide_bytes = wide.encode(StorageRole::A, SHA512).expect("encodes");
        assert_eq!(wide_bytes.len(), 88);
        assert_eq!(refuse(&wide_bytes).0, WireErrorKind::TrailingBytes);
    }

    #[test]
    fn descriptor_round_trips_against_an_independent_encoder() {
        let bytes = descriptor_bytes();
        assert_eq!(
            descriptor().encode(StorageRole::A, SHA384),
            Ok(bytes.clone())
        );
        assert_eq!(
            Descriptor::decode(&bytes, StorageRole::A, SHA384),
            Ok(descriptor())
        );
        // First group from empty: oldRoot is H zero bytes.
        let first = Descriptor {
            old: Tuple {
                count: 0,
                end: 16,
                root: vec![0; 48],
            },
            new: tuple(1, 100, 0x05),
            deny_generation: 0,
        };
        let b = first.encode(StorageRole::A, SHA384).expect("encodes");
        assert_eq!(Descriptor::decode(&b, StorageRole::A, SHA384), Ok(first));
    }

    #[test]
    fn descriptor_mutants_report_exact_positions() {
        let refuse = |b: &[u8]| {
            let e = Descriptor::decode(b, StorageRole::A, SHA384).expect_err("refused");
            (e.kind, e.offset)
        };
        let good = descriptor_bytes();
        // Offsets: magic 0..4, oldCount 4..12, oldEnd 12..20, oldRoot B 20..72,
        // newCount 72..80, newEnd 80..88, newRoot B 88..140, deny 140..148, CRC.
        let with = |at: usize, value: u64| {
            let mut m = good.clone();
            m[at..at + 8].copy_from_slice(&value.to_be_bytes());
            let n = m.len() - 4;
            let crc = crc32c(&m[..n]);
            m[n..].copy_from_slice(&crc.to_be_bytes());
            m
        };
        assert_eq!(
            refuse(&with(72, 1)),
            (WireErrorKind::MonotonicityViolation, 79)
        );
        assert_eq!(
            refuse(&with(80, 120)),
            (WireErrorKind::MonotonicityViolation, 87)
        );
        // Too little room for two new frames.
        assert_eq!(refuse(&with(80, 130)).0, INV);
        // Old end below Hdr + 8 * oldCount.
        assert_eq!(refuse(&with(12, 20)), (INV, 19));
        // CRC mismatch.
        let mut m = good.clone();
        m[151] ^= 1;
        assert_eq!(refuse(&m), (INV, 148));
        // A root of the wrong width.
        let mut m = good.clone();
        m[20..24].copy_from_slice(&47u32.to_be_bytes());
        assert_eq!(refuse(&m), (INV, 24));
        // Magic, trailing byte, truncation.
        let mut m = good.clone();
        m[0] = b'X';
        assert_eq!(refuse(&m), (WireErrorKind::UnknownRecord, 0));
        let mut m = good.clone();
        m.push(0);
        assert_eq!(refuse(&m), (WireErrorKind::TrailingBytes, good.len()));
        for len in 0..good.len() {
            assert!(Descriptor::decode(&good[..len], StorageRole::A, SHA384).is_err());
        }
        // A native-B log refuses an A-shaped empty start.
        let first = Descriptor {
            old: Tuple {
                count: 0,
                end: 16,
                root: vec![0; 48],
            },
            new: tuple(1, 100, 0x05),
            deny_generation: 0,
        };
        let b = first.encode(StorageRole::A, SHA384).expect("encodes");
        assert!(Descriptor::decode(&b, StorageRole::B, SHA384).is_err());
        assert!(first.encode(StorageRole::B, SHA384).is_err());
    }

    #[test]
    fn chain_requires_matching_triples_and_monotone_deny_generation() {
        let a = descriptor();
        let b = Descriptor {
            old: a.new.clone(),
            new: tuple(5, 400, 0x03),
            deny_generation: 4,
        };
        assert_eq!(check_chain(&a, &b), Ok(()));
        let mut gap = b.clone();
        gap.old.end += 1;
        assert_eq!(
            check_chain(&a, &gap).expect_err("gap").kind,
            WireErrorKind::ScopeMismatch
        );
        let mut back = b.clone();
        back.deny_generation = 3;
        assert_eq!(
            check_chain(&a, &back).expect_err("back").kind,
            WireErrorKind::MonotonicityViolation
        );
    }

    #[test]
    fn frames_without_an_installed_matching_hwm_and_descriptor_are_not_accepted() {
        let d = descriptor();
        let hwm = Hwm {
            tuple: d.new.clone(),
        };
        assert_eq!(accept_boundary(Some(&hwm), Some(&d), 4), Ok(&hwm.tuple));
        let kind = |r: Result<&Tuple, WireError>| r.expect_err("refused").kind;
        let s = WireErrorKind::ScopeMismatch;
        // Two complete frames after the mark, but no HWM or no descriptor.
        assert_eq!(kind(accept_boundary(None, Some(&d), 4)), s);
        assert_eq!(kind(accept_boundary(Some(&hwm), None, 4)), s);
        // An HWM that names a different tuple, or another deny generation.
        let other = Hwm {
            tuple: tuple(3, 261, 0x02),
        };
        assert_eq!(kind(accept_boundary(Some(&other), Some(&d), 4)), s);
        assert_eq!(kind(accept_boundary(Some(&hwm), Some(&d), 5)), s);
    }

    #[test]
    fn tuple_validate_shape_matches_hwm_encode_across_roles_and_hashes() {
        for role in [StorageRole::A, StorageRole::B] {
            let hdr = role.header_len();
            let other_hdr = match role {
                StorageRole::A => StorageRole::B.header_len(),
                StorageRole::B => StorageRole::A.header_len(),
            };
            for hash in [SHA384, SHA512] {
                let w = hash.width();
                let zero_root = vec![0u8; w];
                let nonzero_root = vec![0x42u8; w];
                let cases = [
                    // Valid empty tuple.
                    (
                        "valid empty",
                        Tuple {
                            count: 0,
                            end: hdr,
                            root: zero_root.clone(),
                        },
                        true,
                    ),
                    // Valid non-empty tuple at exact minimum end and above.
                    (
                        "valid non-empty min",
                        Tuple {
                            count: 1,
                            end: hdr + MIN_FRAME_BYTES,
                            root: nonzero_root.clone(),
                        },
                        true,
                    ),
                    (
                        "valid non-empty larger",
                        Tuple {
                            count: 5,
                            end: hdr + 5 * MIN_FRAME_BYTES + 128,
                            root: nonzero_root.clone(),
                        },
                        true,
                    ),
                    // Wrong-width root (short, long, empty).
                    (
                        "short root",
                        Tuple {
                            count: 1,
                            end: hdr + MIN_FRAME_BYTES,
                            root: vec![0x42; w - 1],
                        },
                        false,
                    ),
                    (
                        "long root",
                        Tuple {
                            count: 1,
                            end: hdr + MIN_FRAME_BYTES,
                            root: vec![0x42; w + 1],
                        },
                        false,
                    ),
                    (
                        "empty root bytes",
                        Tuple {
                            count: 0,
                            end: hdr,
                            root: Vec::new(),
                        },
                        false,
                    ),
                    // Zero non-empty root.
                    (
                        "zero non-empty root",
                        Tuple {
                            count: 1,
                            end: hdr + MIN_FRAME_BYTES,
                            root: zero_root.clone(),
                        },
                        false,
                    ),
                    // Non-zero empty root.
                    (
                        "non-zero empty root",
                        Tuple {
                            count: 0,
                            end: hdr,
                            root: nonzero_root.clone(),
                        },
                        false,
                    ),
                    // Wrong header offset (empty and non-empty).
                    (
                        "empty wrong role header",
                        Tuple {
                            count: 0,
                            end: other_hdr,
                            root: zero_root.clone(),
                        },
                        false,
                    ),
                    (
                        "empty end zero",
                        Tuple {
                            count: 0,
                            end: 0,
                            root: zero_root.clone(),
                        },
                        false,
                    ),
                    (
                        "non-empty end below minimum",
                        Tuple {
                            count: 2,
                            end: hdr + 2 * MIN_FRAME_BYTES - 1,
                            root: nonzero_root.clone(),
                        },
                        false,
                    ),
                    // Overflowing end computation: count * 8 overflows or count * 8 + hdr overflows.
                    (
                        "overflow mul",
                        Tuple {
                            count: u64::MAX,
                            end: u64::MAX,
                            root: nonzero_root.clone(),
                        },
                        false,
                    ),
                    (
                        "overflow add",
                        Tuple {
                            count: u64::MAX / MIN_FRAME_BYTES,
                            end: u64::MAX,
                            root: nonzero_root.clone(),
                        },
                        false,
                    ),
                ];

                for (label, t, expected_ok) in cases {
                    let via_shape = t.validate_shape(role, hash);
                    let via_parts =
                        Tuple::validate_shape_parts(t.count, t.end, &t.root, role, hash);
                    let via_hwm = Hwm { tuple: t }.encode(role, hash);
                    assert_eq!(
                        via_shape.is_ok(),
                        expected_ok,
                        "{label} ({role:?}, {hash:?})"
                    );
                    assert_eq!(via_parts, via_shape, "{label} ({role:?}, {hash:?})");
                    assert_eq!(
                        via_shape.is_ok(),
                        via_hwm.is_ok(),
                        "{label} ({role:?}, {hash:?})"
                    );
                    assert_eq!(
                        via_shape.err(),
                        via_hwm.err(),
                        "{label} error parity ({role:?}, {hash:?})"
                    );
                }
            }
        }
    }
}
