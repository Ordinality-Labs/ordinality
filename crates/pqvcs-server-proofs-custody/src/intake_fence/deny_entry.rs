//! Immutable recovery-fence deny entries and detached signature packages.

use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_n, put_u64, Reader, RecordError, MAX_RECORD_BYTES,
};
use pqvcs_server_identity::sign::MAX_SIGNATURE_BYTES;

use super::{
    add, content_after_prefix, end_u, hash_width_ok, invalid, malformed, validate_hash_b, write_d,
    write_k, MAX_DENY_PACKAGES, MAX_DIGEST_WIDTH, MAX_STOP_PAYLOAD_BYTES, MIN_DENY_PACKAGE_BYTES,
};

fn len_u32(value: usize) -> u32 {
    // Callers validate total_len <= MAX_RECORD_BYTES (< u32::MAX) before appending.
    #[allow(clippy::cast_possible_truncation)]
    let n = value as u32;
    n
}

#[inline(always)]
fn write_d_into(dst: &mut [u8; 20], value: &[u8; 16]) {
    let [l0, l1, l2, l3, bytes @ ..] = dst;
    *l0 = 0;
    *l1 = 0;
    *l2 = 0;
    *l3 = 16;
    *bytes = *value;
}

#[inline(always)]
fn write_2u64_u32_into(dst: &mut [u8; 20], a: u64, b: u64, c: u32) {
    let [a0, a1, a2, a3, a4, a5, a6, a7] = a.to_be_bytes();
    let [b0, b1, b2, b3, b4, b5, b6, b7] = b.to_be_bytes();
    let [c0, c1, c2, c3] = c.to_be_bytes();
    *dst = [
        a0, a1, a2, a3, a4, a5, a6, a7, b0, b1, b2, b3, b4, b5, b6, b7, c0, c1, c2, c3,
    ];
}

#[inline(always)]
fn chunk_at<const N: usize>(buf: &mut [u8], pos: usize) -> Result<&mut [u8; N], RecordError> {
    let Some(tail) = buf.get_mut(pos..) else {
        return Err(malformed(0));
    };
    let Some(head) = tail.first_chunk_mut::<N>() else {
        return Err(malformed(0));
    };
    Ok(head)
}

#[inline(always)]
fn write_at(buf: &mut [u8], pos: usize, bytes: &[u8]) -> Result<usize, RecordError> {
    if bytes.is_empty() {
        return Ok(pos);
    }
    let end = add(pos, bytes.len());
    let Some(dst) = buf.get_mut(pos..end) else {
        return Err(malformed(0));
    };
    dst.copy_from_slice(bytes);
    Ok(end)
}

/// A canonical unsigned stop payload package in a deny entry.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct DenyPackage {
    /// Signature role: 1..=9 or 11.
    pub role: u64,
    /// Signer Key_ID.
    pub signer: [u8; 48],
    /// Signature algorithm.
    pub algorithm: Vec<u8>,
    /// Opaque signature bytes.
    pub signature: Vec<u8>,
}

impl DenyPackage {
    fn read(r: &mut Reader<'_>) -> Result<Self, RecordError> {
        let role_at = r.pos();
        let role = r.u64()?;
        if !((1..=9).contains(&role) || role == 11) {
            return Err(invalid(end_u(role_at)));
        }
        let signer = r.k()?;
        let algorithm_span = r.b()?;
        if algorithm_span.bytes.is_empty() {
            return Err(invalid(algorithm_span.start));
        }
        let signature_span = r.b_max(MAX_SIGNATURE_BYTES)?;
        if signature_span.bytes.is_empty() {
            return Err(invalid(signature_span.start));
        }
        Ok(Self {
            role,
            signer,
            algorithm: algorithm_span.bytes.to_vec(),
            signature: signature_span.bytes.to_vec(),
        })
    }

    fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        put_u64(out, self.role);
        write_k(out, &self.signer)?;
        put_b(out, &self.algorithm)?;
        put_b(out, &self.signature)
    }

    fn encoded_len(&self) -> usize {
        add(
            MIN_DENY_PACKAGE_BYTES,
            add(self.algorithm.len(), self.signature.len()),
        )
    }

    fn validate_at(&self, role_at: usize) -> Result<usize, RecordError> {
        if !((1..=9).contains(&self.role) || self.role == 11) {
            return Err(invalid(end_u(role_at)));
        }
        // U(role) (8) + K(signer) (52) = 60 bytes before B(algorithm).
        let algorithm_start = content_after_prefix(add(role_at, 60));
        if self.algorithm.is_empty() {
            return Err(invalid(algorithm_start));
        }
        let signature_prefix = add(algorithm_start, self.algorithm.len());
        let signature_start = content_after_prefix(signature_prefix);
        if self.signature.len() > MAX_SIGNATURE_BYTES {
            return Err(malformed(signature_prefix));
        }
        if self.signature.is_empty() {
            return Err(invalid(signature_start));
        }
        Ok(add(signature_start, self.signature.len()))
    }

    fn write_into(&self, buf: &mut [u8], pos: usize) -> Result<usize, RecordError> {
        let head = chunk_at::<64>(buf, pos)?;
        let [r0, r1, r2, r3, r4, r5, r6, r7, k0, k1, k2, k3, signer @ .., n0, n1, n2, n3] = head;
        let [br0, br1, br2, br3, br4, br5, br6, br7] = self.role.to_be_bytes();
        *r0 = br0;
        *r1 = br1;
        *r2 = br2;
        *r3 = br3;
        *r4 = br4;
        *r5 = br5;
        *r6 = br6;
        *r7 = br7;
        *k0 = 0;
        *k1 = 0;
        *k2 = 0;
        *k3 = 48;
        *signer = self.signer;
        let [bn0, bn1, bn2, bn3] = len_u32(self.algorithm.len()).to_be_bytes();
        *n0 = bn0;
        *n1 = bn1;
        *n2 = bn2;
        *n3 = bn3;

        let pos = write_at(buf, add(pos, 64), &self.algorithm)?;
        *chunk_at::<4>(buf, pos)? = len_u32(self.signature.len()).to_be_bytes();
        write_at(buf, add(pos, 4), &self.signature)
    }
}

/// An immutable recovery-fence deny entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenyEntry {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Monotone fence generation.
    pub fence: u64,
    /// Empty for fence zero, otherwise the native digest of the previous entry.
    pub prev_hash: Vec<u8>,
    /// Old HWM count.
    pub old_count: u64,
    /// Old HWM end position.
    pub old_end: u64,
    /// Old HWM root, 48 or 64 bytes.
    pub old_root: Vec<u8>,
    /// Account owning the stopped lineage.
    pub account: [u8; 16],
    /// Issuer lineage whose validated authority installed this stop.
    pub issuer: [u8; 16],
    /// Stopped lineage.
    pub target: [u8; 16],
    /// Expected stop generation.
    pub expected: u64,
    /// Installed stop generation; exactly `expected + 1`.
    pub installed: u64,
    /// Exact unsigned stop payload.
    pub stop_payload: Vec<u8>,
    /// Detached original signatures sorted by `(role, signer)`.
    pub packages: Vec<DenyPackage>,
}

impl DenyEntry {
    /// Decodes exactly one immutable deny entry.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        let domain = r.d()?;
        let fence = r.u64()?;
        let prev_span = r.b_max(MAX_DIGEST_WIDTH)?;
        if fence == 0 {
            if !prev_span.bytes.is_empty() {
                return Err(invalid(prev_span.start));
            }
        } else if !hash_width_ok(prev_span.bytes) {
            return Err(invalid(prev_span.start));
        }
        let old_count = r.u64()?;
        let old_end = r.u64()?;
        let old_root = validate_hash_b(r.b_max(MAX_DIGEST_WIDTH)?)?;
        let account = r.d()?;
        let issuer = r.d()?;
        let target = r.d()?;
        let expected = r.u64()?;
        let installed_at = r.pos();
        let installed = r.u64()?;
        if expected.checked_add(1) != Some(installed) {
            return Err(invalid(end_u(installed_at)));
        }
        let stop_span = r.b_max(MAX_STOP_PAYLOAD_BYTES)?;
        if stop_span.bytes.is_empty() {
            return Err(invalid(stop_span.start));
        }
        let count_at = r.pos();
        let count = r.count(MIN_DENY_PACKAGE_BYTES)?;
        if count == 0 {
            return Err(invalid(count_at));
        }
        if count > MAX_DENY_PACKAGES {
            return Err(malformed(count_at));
        }
        let mut packages = Vec::new();
        for _ in 0..count {
            let at = r.pos();
            let package = DenyPackage::read(&mut r)?;
            if packages
                .last()
                .is_some_and(|prev: &DenyPackage| prev >= &package)
            {
                return Err(invalid(at));
            }
            packages.push(package);
        }
        r.finish()?;
        Ok(Self {
            domain,
            fence,
            prev_hash: prev_span.bytes.to_vec(),
            old_count,
            old_end,
            old_root,
            account,
            issuer,
            target,
            expected,
            installed,
            stop_payload: stop_span.bytes.to_vec(),
            packages,
        })
    }

    #[doc(hidden)]
    pub fn build(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        write_d(&mut out, &self.domain)?;
        put_u64(&mut out, self.fence);
        put_b(&mut out, &self.prev_hash)?;
        put_u64(&mut out, self.old_count);
        put_u64(&mut out, self.old_end);
        put_b(&mut out, &self.old_root)?;
        write_d(&mut out, &self.account)?;
        write_d(&mut out, &self.issuer)?;
        write_d(&mut out, &self.target)?;
        put_u64(&mut out, self.expected);
        put_u64(&mut out, self.installed);
        put_b(&mut out, &self.stop_payload)?;
        put_n(&mut out, self.packages.len())?;
        for package in &self.packages {
            package.encode_into(&mut out)?;
        }
        Ok(out)
    }

    fn encoded_len(&self) -> usize {
        // 4 * D (80) + 5 * U (40) + 3 * B-prefix (12) + N(packages) (4) = 136
        let mut total = add(
            136,
            add(
                self.prev_hash.len(),
                add(self.old_root.len(), self.stop_payload.len()),
            ),
        );
        for package in &self.packages {
            total = add(total, package.encoded_len());
        }
        total
    }

    fn encode_into_inner(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        let total_len = self.encoded_len();
        if total_len > MAX_RECORD_BYTES {
            return Err(malformed(0));
        }

        // D(domain) (20) + U(fence) (8) = 28 bytes before B(prev_hash).
        let prev_prefix = 28;
        let prev_start = content_after_prefix(prev_prefix);
        if self.prev_hash.len() > MAX_DIGEST_WIDTH {
            return Err(malformed(prev_prefix));
        }
        if self.fence == 0 {
            if !self.prev_hash.is_empty() {
                return Err(invalid(prev_start));
            }
        } else if !hash_width_ok(&self.prev_hash) {
            return Err(invalid(prev_start));
        }
        let pos = add(prev_start, self.prev_hash.len());

        // U(old_count) (8) + U(old_end) (8) = 16 bytes before B(old_root).
        let root_prefix = add(pos, 16);
        let root_start = content_after_prefix(root_prefix);
        if self.old_root.len() > MAX_DIGEST_WIDTH {
            return Err(malformed(root_prefix));
        }
        if !hash_width_ok(&self.old_root) {
            return Err(invalid(root_start));
        }
        let pos = add(root_start, self.old_root.len());

        // 3 * D (60) + U(expected) (8) = 68 bytes before U(installed).
        let installed_at = add(pos, 68);
        if self.expected.checked_add(1) != Some(self.installed) {
            return Err(invalid(end_u(installed_at)));
        }

        let stop_prefix = add(installed_at, 8);
        let stop_start = content_after_prefix(stop_prefix);
        if self.stop_payload.len() > MAX_STOP_PAYLOAD_BYTES {
            return Err(malformed(stop_prefix));
        }
        if self.stop_payload.is_empty() {
            return Err(invalid(stop_start));
        }

        let count_at = add(stop_start, self.stop_payload.len());
        if self.packages.is_empty() {
            return Err(invalid(count_at));
        }
        if self.packages.len() > MAX_DENY_PACKAGES {
            return Err(malformed(count_at));
        }

        let mut pkg_pos = content_after_prefix(count_at);
        let mut previous: Option<&DenyPackage> = None;
        for package in &self.packages {
            let role_at = pkg_pos;
            pkg_pos = package.validate_at(role_at)?;
            if previous.is_some_and(|prev| prev >= package) {
                return Err(invalid(role_at));
            }
            previous = Some(package);
        }

        out.resize(total_len, 0);
        let buf = out.as_mut_slice();

        let head = chunk_at::<32>(buf, 0)?;
        let [d0, d1, d2, d3, domain @ .., f0, f1, f2, f3, f4, f5, f6, f7, p0, p1, p2, p3] = head;
        *d0 = 0;
        *d1 = 0;
        *d2 = 0;
        *d3 = 16;
        *domain = self.domain;
        let [bf0, bf1, bf2, bf3, bf4, bf5, bf6, bf7] = self.fence.to_be_bytes();
        *f0 = bf0;
        *f1 = bf1;
        *f2 = bf2;
        *f3 = bf3;
        *f4 = bf4;
        *f5 = bf5;
        *f6 = bf6;
        *f7 = bf7;
        let [bp0, bp1, bp2, bp3] = len_u32(self.prev_hash.len()).to_be_bytes();
        *p0 = bp0;
        *p1 = bp1;
        *p2 = bp2;
        *p3 = bp3;
        let pos = write_at(buf, 32, &self.prev_hash)?;

        write_2u64_u32_into(
            chunk_at::<20>(buf, pos)?,
            self.old_count,
            self.old_end,
            len_u32(self.old_root.len()),
        );
        let pos = write_at(buf, add(pos, 20), &self.old_root)?;

        write_d_into(chunk_at::<20>(buf, pos)?, &self.account);
        write_d_into(chunk_at::<20>(buf, add(pos, 20))?, &self.issuer);
        write_d_into(chunk_at::<20>(buf, add(pos, 40))?, &self.target);
        write_2u64_u32_into(
            chunk_at::<20>(buf, add(pos, 60))?,
            self.expected,
            self.installed,
            len_u32(self.stop_payload.len()),
        );
        let pos = write_at(buf, add(pos, 80), &self.stop_payload)?;

        *chunk_at::<4>(buf, pos)? = len_u32(self.packages.len()).to_be_bytes();
        let mut pos = add(pos, 4);
        for package in &self.packages {
            pos = package.write_into(buf, pos)?;
        }
        if pos == total_len {
            Ok(())
        } else {
            Err(malformed(0))
        }
    }

    /// Encodes the canonical immutable entry bytes into `out`, replacing any
    /// prior contents and refusing a value the decoder would reject.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        if let Err(err) = self.encode_into_inner(out) {
            out.clear();
            return Err(err);
        }
        Ok(())
    }

    /// Encodes the canonical immutable entry bytes, refusing a value the decoder would reject.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        self.encode_into(&mut out)?;
        Ok(out)
    }
}
