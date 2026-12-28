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

fn append_u32(out: &mut Vec<u8>, value: u32) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn append_n(out: &mut Vec<u8>, value: usize) {
    append_u32(out, len_u32(value));
}

fn append_b(out: &mut Vec<u8>, bytes: &[u8]) {
    append_n(out, bytes.len());
    if !bytes.is_empty() {
        out.extend_from_slice(bytes);
    }
}

fn encode_u64_k_u32(a: u64, k: &[u8; 48], n: u32) -> [u8; 64] {
    let [a0, a1, a2, a3, a4, a5, a6, a7] = a.to_be_bytes();
    let [k0, k1, k2, k3, k4, k5, k6, k7, k8, k9, k10, k11, k12, k13, k14, k15, k16, k17, k18, k19, k20, k21, k22, k23, k24, k25, k26, k27, k28, k29, k30, k31, k32, k33, k34, k35, k36, k37, k38, k39, k40, k41, k42, k43, k44, k45, k46, k47] =
        *k;
    let [n0, n1, n2, n3] = n.to_be_bytes();
    [
        a0, a1, a2, a3, a4, a5, a6, a7, 0, 0, 0, 48, k0, k1, k2, k3, k4, k5, k6, k7, k8, k9, k10,
        k11, k12, k13, k14, k15, k16, k17, k18, k19, k20, k21, k22, k23, k24, k25, k26, k27, k28,
        k29, k30, k31, k32, k33, k34, k35, k36, k37, k38, k39, k40, k41, k42, k43, k44, k45, k46,
        k47, n0, n1, n2, n3,
    ]
}

fn encode_u64_u64_u32(a: u64, b: u64, c: u32) -> [u8; 20] {
    let [a0, a1, a2, a3, a4, a5, a6, a7] = a.to_be_bytes();
    let [b0, b1, b2, b3, b4, b5, b6, b7] = b.to_be_bytes();
    let [c0, c1, c2, c3] = c.to_be_bytes();
    [
        a0, a1, a2, a3, a4, a5, a6, a7, b0, b1, b2, b3, b4, b5, b6, b7, c0, c1, c2, c3,
    ]
}

fn encode_d_u64_u32(d: &[u8; 16], u: u64, n: u32) -> [u8; 32] {
    let [d0, d1, d2, d3, d4, d5, d6, d7, d8, d9, d10, d11, d12, d13, d14, d15] = *d;
    let [u0, u1, u2, u3, u4, u5, u6, u7] = u.to_be_bytes();
    let [n0, n1, n2, n3] = n.to_be_bytes();
    [
        0, 0, 0, 16, d0, d1, d2, d3, d4, d5, d6, d7, d8, d9, d10, d11, d12, d13, d14, d15, u0, u1,
        u2, u3, u4, u5, u6, u7, n0, n1, n2, n3,
    ]
}

fn encode_3d_2u64_u32(
    a: &[u8; 16],
    b: &[u8; 16],
    c: &[u8; 16],
    u1: u64,
    u2: u64,
    n: u32,
) -> [u8; 80] {
    let [a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15] = *a;
    let [b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15] = *b;
    let [c0, c1, c2, c3, c4, c5, c6, c7, c8, c9, c10, c11, c12, c13, c14, c15] = *c;
    let [u1_0, u1_1, u1_2, u1_3, u1_4, u1_5, u1_6, u1_7] = u1.to_be_bytes();
    let [u2_0, u2_1, u2_2, u2_3, u2_4, u2_5, u2_6, u2_7] = u2.to_be_bytes();
    let [n0, n1, n2, n3] = n.to_be_bytes();
    [
        0, 0, 0, 16, a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, 0, 0, 0,
        16, b0, b1, b2, b3, b4, b5, b6, b7, b8, b9, b10, b11, b12, b13, b14, b15, 0, 0, 0, 16, c0,
        c1, c2, c3, c4, c5, c6, c7, c8, c9, c10, c11, c12, c13, c14, c15, u1_0, u1_1, u1_2, u1_3,
        u1_4, u1_5, u1_6, u1_7, u2_0, u2_1, u2_2, u2_3, u2_4, u2_5, u2_6, u2_7, n0, n1, n2, n3,
    ]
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

    fn encode_validated_into(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        let role_at = out.len();
        if !((1..=9).contains(&self.role) || self.role == 11) {
            return Err(invalid(end_u(role_at)));
        }
        // U(role) (8) + K(signer) (52) = 60 bytes before B(algorithm).
        let algorithm_start = content_after_prefix(add(role_at, 60));
        if self.algorithm.is_empty() {
            return Err(invalid(algorithm_start));
        }
        out.extend_from_slice(&encode_u64_k_u32(
            self.role,
            &self.signer,
            len_u32(self.algorithm.len()),
        ));
        out.extend_from_slice(&self.algorithm);
        let signature_prefix = out.len();
        let signature_start = content_after_prefix(signature_prefix);
        if self.signature.len() > MAX_SIGNATURE_BYTES {
            return Err(malformed(signature_prefix));
        }
        if self.signature.is_empty() {
            return Err(invalid(signature_start));
        }
        append_b(out, &self.signature);
        Ok(())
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
        out.reserve(total_len);

        // D(domain) (20) + U(fence) (8) = 28 bytes before B(prev_hash).
        let prev_prefix = add(out.len(), 28);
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
        out.extend_from_slice(&encode_d_u64_u32(
            &self.domain,
            self.fence,
            len_u32(self.prev_hash.len()),
        ));
        if !self.prev_hash.is_empty() {
            out.extend_from_slice(&self.prev_hash);
        }

        // U(old_count) (8) + U(old_end) (8) = 16 bytes before B(old_root).
        let root_prefix = add(out.len(), 16);
        let root_start = content_after_prefix(root_prefix);
        if self.old_root.len() > MAX_DIGEST_WIDTH {
            return Err(malformed(root_prefix));
        }
        if !hash_width_ok(&self.old_root) {
            return Err(invalid(root_start));
        }
        out.extend_from_slice(&encode_u64_u64_u32(
            self.old_count,
            self.old_end,
            len_u32(self.old_root.len()),
        ));
        out.extend_from_slice(&self.old_root);

        // 3 * D (60) + U(expected) (8) = 68 bytes before U(installed).
        let installed_at = add(out.len(), 68);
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
        out.extend_from_slice(&encode_3d_2u64_u32(
            &self.account,
            &self.issuer,
            &self.target,
            self.expected,
            self.installed,
            len_u32(self.stop_payload.len()),
        ));
        out.extend_from_slice(&self.stop_payload);

        let count_at = out.len();
        if self.packages.is_empty() {
            return Err(invalid(count_at));
        }
        if self.packages.len() > MAX_DENY_PACKAGES {
            return Err(malformed(count_at));
        }
        append_n(out, self.packages.len());

        let mut previous: Option<&DenyPackage> = None;
        for package in &self.packages {
            let at = out.len();
            package.encode_validated_into(out)?;
            if previous.is_some_and(|prev| prev >= package) {
                return Err(invalid(at));
            }
            previous = Some(package);
        }
        assert_eq!(out.len(), total_len);
        Ok(())
    }

    /// Encodes the canonical immutable entry bytes into `out`, clearing any
    /// prior contents and refusing a value the decoder would reject.
    pub fn encode_into(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        out.clear();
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
