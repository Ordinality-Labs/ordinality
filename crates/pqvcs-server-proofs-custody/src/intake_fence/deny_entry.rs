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

const SMALL_ENCODE_STACK_BYTES: usize = 512;

#[inline(always)]
fn write_entry_head_chunk(dst: &mut [u8; 32], domain: &[u8; 16], fence: u64, prev_hash_len: u32) {
    let [d0, d1, d2, d3, dom @ .., f0, f1, f2, f3, f4, f5, f6, f7, p0, p1, p2, p3] = dst;
    *d0 = 0;
    *d1 = 0;
    *d2 = 0;
    *d3 = 16;
    *dom = *domain;
    let [bf0, bf1, bf2, bf3, bf4, bf5, bf6, bf7] = fence.to_be_bytes();
    *f0 = bf0;
    *f1 = bf1;
    *f2 = bf2;
    *f3 = bf3;
    *f4 = bf4;
    *f5 = bf5;
    *f6 = bf6;
    *f7 = bf7;
    let [bp0, bp1, bp2, bp3] = prev_hash_len.to_be_bytes();
    *p0 = bp0;
    *p1 = bp1;
    *p2 = bp2;
    *p3 = bp3;
}

#[inline(always)]
fn d_bytes(value: &[u8; 16]) -> [u8; 20] {
    let [b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15] = *value;
    [
        0, 0, 0, 16, b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15,
    ]
}

#[inline(always)]
fn u64_u64_u32_bytes(a: u64, b: u64, c: u32) -> [u8; 20] {
    let [a0, a1, a2, a3, a4, a5, a6, a7] = a.to_be_bytes();
    let [b0, b1, b2, b3, b4, b5, b6, b7] = b.to_be_bytes();
    let [c0, c1, c2, c3] = c.to_be_bytes();
    [
        a0, a1, a2, a3, a4, a5, a6, a7, b0, b1, b2, b3, b4, b5, b6, b7, c0, c1, c2, c3,
    ]
}

#[inline(always)]
fn entry_head_bytes(domain: &[u8; 16], fence: u64, prev_hash_len: u32) -> [u8; 32] {
    let mut head = [0u8; 32];
    write_entry_head_chunk(&mut head, domain, fence, prev_hash_len);
    head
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

    #[inline(always)]
    fn encoded_len(&self) -> usize {
        MIN_DENY_PACKAGE_BYTES
            .saturating_add(self.algorithm.len())
            .saturating_add(self.signature.len())
    }

    #[inline(always)]
    fn role_valid(role: u64) -> bool {
        (1..=9).contains(&role) || role == 11
    }

    #[inline(always)]
    fn is_valid(&self) -> bool {
        Self::role_valid(self.role)
            && !self.algorithm.is_empty()
            && !self.signature.is_empty()
            && self.signature.len() <= MAX_SIGNATURE_BYTES
    }

    #[cold]
    fn validation_error(&self, role_at: usize) -> RecordError {
        if !Self::role_valid(self.role) {
            return invalid(end_u(role_at));
        }
        // U(role) (8) + K(signer) (52) = 60 bytes before B(algorithm).
        let algorithm_start = content_after_prefix(add(role_at, 60));
        if self.algorithm.is_empty() {
            return invalid(algorithm_start);
        }
        let signature_prefix = add(algorithm_start, self.algorithm.len());
        if self.signature.len() > MAX_SIGNATURE_BYTES {
            return malformed(signature_prefix);
        }
        invalid(content_after_prefix(signature_prefix))
    }

    #[inline(always)]
    fn write_head_chunk(&self, head: &mut [u8; 64]) {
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
    }

    #[inline(always)]
    fn append_to(&self, out: &mut Vec<u8>) {
        let mut head = [0u8; 64];
        self.write_head_chunk(&mut head);
        out.extend_from_slice(&head);
        out.extend_from_slice(&self.algorithm);
        out.extend_from_slice(&len_u32(self.signature.len()).to_be_bytes());
        out.extend_from_slice(&self.signature);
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

    #[inline(always)]
    fn encoded_len(&self) -> usize {
        // 4 * D (80) + 5 * U (40) + 3 * B-prefix (12) + N(packages) (4) = 136
        let mut total = 136usize
            .saturating_add(self.prev_hash.len())
            .saturating_add(self.old_root.len())
            .saturating_add(self.stop_payload.len());
        for package in &self.packages {
            total = total.saturating_add(package.encoded_len());
        }
        total
    }

    #[cold]
    fn packages_count_offset(&self) -> usize {
        add(
            add(add(132, self.prev_hash.len()), self.old_root.len()),
            self.stop_payload.len(),
        )
    }

    #[cold]
    fn package_offset(&self, index: usize) -> usize {
        let mut pos = content_after_prefix(self.packages_count_offset());
        for package in self.packages.iter().take(index) {
            pos = add(pos, package.encoded_len());
        }
        pos
    }

    #[inline(always)]
    fn write_into_slice(&self, buf: &mut [u8]) -> bool {
        let Some(head) = buf.first_chunk_mut::<32>() else {
            return false;
        };
        write_entry_head_chunk(
            head,
            &self.domain,
            self.fence,
            len_u32(self.prev_hash.len()),
        );
        let mut pos = 32usize;

        if !self.prev_hash.is_empty() {
            let end = pos.saturating_add(self.prev_hash.len());
            let Some(dst) = buf.get_mut(pos..end) else {
                return false;
            };
            dst.copy_from_slice(&self.prev_hash);
            pos = end;
        }

        let hwm = u64_u64_u32_bytes(self.old_count, self.old_end, len_u32(self.old_root.len()));
        let end = pos.saturating_add(20);
        let Some(dst) = buf.get_mut(pos..end) else {
            return false;
        };
        dst.copy_from_slice(&hwm);
        pos = end;

        let end = pos.saturating_add(self.old_root.len());
        let Some(dst) = buf.get_mut(pos..end) else {
            return false;
        };
        dst.copy_from_slice(&self.old_root);
        pos = end;

        let mid = [
            d_bytes(&self.account),
            d_bytes(&self.issuer),
            d_bytes(&self.target),
            u64_u64_u32_bytes(
                self.expected,
                self.installed,
                len_u32(self.stop_payload.len()),
            ),
        ];
        let end = pos.saturating_add(80);
        let Some(dst) = buf.get_mut(pos..end) else {
            return false;
        };
        dst.copy_from_slice(mid.as_flattened());
        pos = end;

        let end = pos.saturating_add(self.stop_payload.len());
        let Some(dst) = buf.get_mut(pos..end) else {
            return false;
        };
        dst.copy_from_slice(&self.stop_payload);
        pos = end;

        let end = pos.saturating_add(4);
        let Some(dst) = buf.get_mut(pos..end) else {
            return false;
        };
        dst.copy_from_slice(&len_u32(self.packages.len()).to_be_bytes());
        pos = end;

        for package in &self.packages {
            let mut pkg_head = [0u8; 64];
            package.write_head_chunk(&mut pkg_head);
            let end = pos.saturating_add(64);
            let Some(dst) = buf.get_mut(pos..end) else {
                return false;
            };
            dst.copy_from_slice(&pkg_head);
            pos = end;

            let end = pos.saturating_add(package.algorithm.len());
            let Some(dst) = buf.get_mut(pos..end) else {
                return false;
            };
            dst.copy_from_slice(&package.algorithm);
            pos = end;

            let end = pos.saturating_add(4);
            let Some(dst) = buf.get_mut(pos..end) else {
                return false;
            };
            dst.copy_from_slice(&len_u32(package.signature.len()).to_be_bytes());
            pos = end;

            let end = pos.saturating_add(package.signature.len());
            let Some(dst) = buf.get_mut(pos..end) else {
                return false;
            };
            dst.copy_from_slice(&package.signature);
            pos = end;
        }
        pos == buf.len()
    }

    fn encode_into_inner(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        let total_len = self.encoded_len();
        if total_len > MAX_RECORD_BYTES {
            return Err(malformed(0));
        }

        // D(domain) (20) + U(fence) (8) = 28 bytes before B(prev_hash).
        if self.prev_hash.len() > MAX_DIGEST_WIDTH {
            return Err(malformed(28));
        }
        if self.fence == 0 {
            if !self.prev_hash.is_empty() {
                return Err(invalid(32));
            }
        } else if !hash_width_ok(&self.prev_hash) {
            return Err(invalid(32));
        }

        // 32 + prev_hash.len() + U(old_count) (8) + U(old_end) (8) = 48 + prev_hash.len() before B(old_root).
        if self.old_root.len() > MAX_DIGEST_WIDTH {
            return Err(malformed(add(48, self.prev_hash.len())));
        }
        if !hash_width_ok(&self.old_root) {
            return Err(invalid(add(52, self.prev_hash.len())));
        }

        // 52 + prev_hash.len() + old_root.len() + 3 * D (60) + U(expected) (8) = 120 + prev + root before U(installed).
        if self.expected.checked_add(1) != Some(self.installed) {
            let installed_at = add(add(120, self.prev_hash.len()), self.old_root.len());
            return Err(invalid(end_u(installed_at)));
        }

        if self.stop_payload.len() > MAX_STOP_PAYLOAD_BYTES {
            let stop_prefix = add(add(128, self.prev_hash.len()), self.old_root.len());
            return Err(malformed(stop_prefix));
        }
        if self.stop_payload.is_empty() {
            let stop_start = add(add(132, self.prev_hash.len()), self.old_root.len());
            return Err(invalid(stop_start));
        }

        if self.packages.is_empty() {
            return Err(invalid(self.packages_count_offset()));
        }
        if self.packages.len() > MAX_DENY_PACKAGES {
            return Err(malformed(self.packages_count_offset()));
        }

        let mut previous: Option<&DenyPackage> = None;
        for (idx, package) in self.packages.iter().enumerate() {
            if !package.is_valid() {
                return Err(package.validation_error(self.package_offset(idx)));
            }
            if previous.is_some_and(|prev| prev >= package) {
                return Err(invalid(self.package_offset(idx)));
            }
            previous = Some(package);
        }

        out.clear();
        if out.capacity() < total_len {
            out.reserve(total_len);
        }

        if total_len <= SMALL_ENCODE_STACK_BYTES {
            let mut stack = [0u8; SMALL_ENCODE_STACK_BYTES];
            if let Some(buf) = stack.get_mut(..total_len)
                && self.write_into_slice(buf)
            {
                out.extend_from_slice(buf);
                return Ok(());
            }
        }

        out.extend_from_slice(&entry_head_bytes(
            &self.domain,
            self.fence,
            len_u32(self.prev_hash.len()),
        ));
        if !self.prev_hash.is_empty() {
            out.extend_from_slice(&self.prev_hash);
        }

        out.extend_from_slice(&u64_u64_u32_bytes(
            self.old_count,
            self.old_end,
            len_u32(self.old_root.len()),
        ));
        out.extend_from_slice(&self.old_root);

        let mid = [
            d_bytes(&self.account),
            d_bytes(&self.issuer),
            d_bytes(&self.target),
            u64_u64_u32_bytes(
                self.expected,
                self.installed,
                len_u32(self.stop_payload.len()),
            ),
        ];
        out.extend_from_slice(mid.as_flattened());
        out.extend_from_slice(&self.stop_payload);

        out.extend_from_slice(&len_u32(self.packages.len()).to_be_bytes());
        for package in &self.packages {
            package.append_to(out);
        }
        Ok(())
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
