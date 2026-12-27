//! Immutable recovery-fence deny entries and detached signature packages.

use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_n, put_u64, Reader, RecordError, MAX_RECORD_BYTES,
};
use pqvcs_server_identity::sign::MAX_SIGNATURE_BYTES;

use super::{
    add, content_after_prefix, end_u, hash_width_ok, invalid, malformed, validate_hash_b, write_d,
    write_k, MAX_DENY_PACKAGES, MAX_DIGEST_WIDTH, MAX_STOP_PAYLOAD_BYTES, MIN_DENY_PACKAGE_BYTES,
};

struct SliceWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> SliceWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn pos(&self) -> usize {
        self.pos
    }

    fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), RecordError> {
        let end = add(self.pos, bytes.len());
        let dest = self
            .buf
            .get_mut(self.pos..end)
            .ok_or_else(|| malformed(0))?;
        dest.copy_from_slice(bytes);
        self.pos = end;
        Ok(())
    }

    fn put_u64(&mut self, v: u64) -> Result<(), RecordError> {
        self.write_bytes(&v.to_be_bytes())
    }

    fn put_n(&mut self, v: usize) -> Result<(), RecordError> {
        let n = u32::try_from(v).map_err(|_| malformed(0))?;
        self.write_bytes(&n.to_be_bytes())
    }

    fn put_b(&mut self, bytes: &[u8]) -> Result<(), RecordError> {
        self.put_n(bytes.len())?;
        self.write_bytes(bytes)
    }

    fn write_d(&mut self, value: &[u8; 16]) -> Result<(), RecordError> {
        self.put_b(value)
    }

    fn write_k(&mut self, value: &[u8; 48]) -> Result<(), RecordError> {
        self.put_b(value)
    }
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

    fn encode_validated_into(&self, writer: &mut SliceWriter<'_>) -> Result<(), RecordError> {
        let role_at = writer.pos();
        if !((1..=9).contains(&self.role) || self.role == 11) {
            return Err(invalid(end_u(role_at)));
        }
        writer.put_u64(self.role)?;
        writer.write_k(&self.signer)?;
        let algorithm_start = content_after_prefix(writer.pos());
        if self.algorithm.is_empty() {
            return Err(invalid(algorithm_start));
        }
        writer.put_b(&self.algorithm)?;
        let signature_prefix = writer.pos();
        let signature_start = content_after_prefix(signature_prefix);
        if self.signature.len() > MAX_SIGNATURE_BYTES {
            return Err(malformed(signature_prefix));
        }
        if self.signature.is_empty() {
            return Err(invalid(signature_start));
        }
        writer.put_b(&self.signature)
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
        out.resize(total_len, 0);
        let mut writer = SliceWriter::new(out.as_mut_slice());
        writer.write_d(&self.domain)?;
        writer.put_u64(self.fence)?;

        let prev_prefix = writer.pos();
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
        writer.put_b(&self.prev_hash)?;

        writer.put_u64(self.old_count)?;
        writer.put_u64(self.old_end)?;

        let root_prefix = writer.pos();
        let root_start = content_after_prefix(root_prefix);
        if self.old_root.len() > MAX_DIGEST_WIDTH {
            return Err(malformed(root_prefix));
        }
        if !hash_width_ok(&self.old_root) {
            return Err(invalid(root_start));
        }
        writer.put_b(&self.old_root)?;

        writer.write_d(&self.account)?;
        writer.write_d(&self.issuer)?;
        writer.write_d(&self.target)?;
        writer.put_u64(self.expected)?;

        let installed_at = writer.pos();
        if self.expected.checked_add(1) != Some(self.installed) {
            return Err(invalid(end_u(installed_at)));
        }
        writer.put_u64(self.installed)?;

        let stop_prefix = writer.pos();
        let stop_start = content_after_prefix(stop_prefix);
        if self.stop_payload.len() > MAX_STOP_PAYLOAD_BYTES {
            return Err(malformed(stop_prefix));
        }
        if self.stop_payload.is_empty() {
            return Err(invalid(stop_start));
        }
        writer.put_b(&self.stop_payload)?;

        let count_at = writer.pos();
        if self.packages.is_empty() {
            return Err(invalid(count_at));
        }
        if self.packages.len() > MAX_DENY_PACKAGES {
            return Err(malformed(count_at));
        }
        writer.put_n(self.packages.len())?;

        let mut previous: Option<&DenyPackage> = None;
        for package in &self.packages {
            let at = writer.pos();
            package.encode_validated_into(&mut writer)?;
            if previous.is_some_and(|prev| prev >= package) {
                return Err(invalid(at));
            }
            previous = Some(package);
        }
        assert_eq!(writer.pos(), total_len);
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
