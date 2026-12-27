//! `rulemanifest/v1` (task 1.35): the manifest of a scan engine and the exact
//! rule digests that engine may apply.
//!
//! ```text
//! tag(rulemanifest/v1) + B(engineID) + K(engineDigest) + U(overlapBytes)
//!   + L(B(ruleID) || U(tier) || K(ruleDigest))
//! ```
//!
//! `engineID` and every `ruleID` are nonempty printable ASCII bytes in
//! `0x21..=0x7E`, at most 255 bytes. `engineDigest` is the SHA-384 of the exact
//! executable, `overlapBytes` is at most 4,096, and every `ruleDigest` is the
//! SHA-384 over the exact approved rule bytes. Rules are sorted by `ruleID`
//! bytes, strictly ascending and unique. Tier 1 is quarantine and tier 2 is
//! advisory.
//!
//! The manifest is a carrier object whose exact hash must be authorized by a
//! signed policy rule (k=5). The core computes no hash: the caller passes the
//! SHA-384 of the exact record bytes to [`RuleManifest::check_authorized`]. A
//! missing authorization is incomplete evidence and a different digest is a
//! scope mismatch. An empty rule list is decodable, but it is never a vacuous
//! clean result: admission still refuses it.
//!
//! Status `companion-gated` (wire table row 1.35, decision DW-04, requirements
//! 10.4 and 10.6): the codec encodes and decodes, and [`RuleManifest::admit`]
//! always refuses until a signed capability manifest enables the format.
//! Assumption: an empty engine or rule ID is `InvalidValue` at the first
//! content position (immediately after its `N` prefix), since there is no
//! offending content byte.

use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_n, put_u64, Reader, RecordError, RecordErrorKind, Span,
};

/// The exact tag, including the terminal NUL (22 bytes).
pub const TAG: &[u8] = b"pqvcs/rulemanifest/v1\0";
/// Largest engine or rule ID in bytes.
pub const MAX_ID_BYTES: usize = 255;
/// Largest permitted overlap window in bytes.
pub const MAX_OVERLAP_BYTES: u64 = 4_096;

/// Minimum encoded bytes of one rule item: a one-byte ID, its four-byte `N`
/// prefix, the tier `U`, and a `K` (4 + 1 + 8 + 52).
const MIN_RULE_ITEM_BYTES: usize = 65;

/// What a rule does when it matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RuleTier {
    /// Tier 1: quarantine.
    Quarantine = 1,
    /// Tier 2: advisory.
    Advisory = 2,
}

/// One rule entry in the manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleEntry {
    /// Rule identifier, nonempty printable ASCII of at most 255 bytes.
    pub rule_id: Vec<u8>,
    /// Rule tier.
    pub tier: RuleTier,
    /// SHA-384 over the exact approved rule bytes.
    pub rule_digest: [u8; 48],
}

impl RuleEntry {
    fn write(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        put_b(out, &self.rule_id)?;
        put_u64(out, self.tier as u64);
        put_b(out, &self.rule_digest)
    }
}

/// A decoded `rulemanifest/v1` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleManifest {
    /// Engine identifier, nonempty printable ASCII of at most 255 bytes.
    pub engine_id: Vec<u8>,
    /// SHA-384 of the exact engine executable.
    pub engine_digest: [u8; 48],
    /// Overlap window in bytes, at most 4,096.
    pub overlap_bytes: u64,
    /// Rules sorted by rule ID bytes, strictly ascending and unique.
    pub rules: Vec<RuleEntry>,
}

fn printable_id(span: Span<'_>) -> Result<(), RecordError> {
    if span.bytes.is_empty() {
        return Err(RecordError::new(RecordErrorKind::InvalidValue, span.start));
    }
    if let Some(bad) = span
        .bytes
        .iter()
        .position(|b| !(0x21u8..=0x7eu8).contains(b))
    {
        return Err(RecordError::new(
            RecordErrorKind::InvalidValue,
            span.start.saturating_add(bad),
        ));
    }
    Ok(())
}

impl RuleManifest {
    /// Decodes exactly one payload.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        r.tag(TAG)?;
        let engine_id = r.b_max(MAX_ID_BYTES)?;
        printable_id(engine_id)?;
        let engine_digest = r.k()?;
        let overlap_bytes = r.u64_range(0, MAX_OVERLAP_BYTES)?;
        let count = r.count(MIN_RULE_ITEM_BYTES)?;
        let mut rules: Vec<RuleEntry> = Vec::new();
        for _ in 0..count {
            let rule_id = r.b_max(MAX_ID_BYTES)?;
            printable_id(rule_id)?;
            let tier = match r.u64_in(&[1, 2])? {
                1 => RuleTier::Quarantine,
                _ => RuleTier::Advisory,
            };
            let rule_digest = r.k()?;
            if rules
                .last()
                .is_some_and(|prev| prev.rule_id.as_slice() >= rule_id.bytes)
            {
                return Err(RecordError::new(
                    RecordErrorKind::InvalidValue,
                    rule_id.start,
                ));
            }
            rules.push(RuleEntry {
                rule_id: rule_id.bytes.to_vec(),
                tier,
                rule_digest,
            });
        }
        r.finish()?;
        Ok(Self {
            engine_id: engine_id.bytes.to_vec(),
            engine_digest,
            overlap_bytes,
            rules,
        })
    }

    /// Canonical bytes; `encode(decode(b)) == b` for every accepted input.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::from(TAG);
        put_b(&mut out, &self.engine_id)?;
        put_b(&mut out, &self.engine_digest)?;
        put_u64(&mut out, self.overlap_bytes);
        put_n(&mut out, self.rules.len())?;
        for rule in &self.rules {
            rule.write(&mut out)?;
        }
        Ok(out)
    }

    /// Admission while this format is companion-gated. The refusal is
    /// unconditional, including for an empty rule list: a missing enabled
    /// implementation or qualified manifest is never vacuous clean.
    pub fn admit(&self) -> Result<(), RecordError> {
        Err(RecordError::companion_gated())
    }

    /// Checks the caller-computed SHA-384 of the exact record bytes against
    /// the manifest digest authorized by a signed policy rule (k=5). `None`
    /// means no policy rule authorizes a manifest and is `Incomplete` at 0; a
    /// different digest is `ScopeMismatch` at 0.
    pub fn check_authorized(
        manifest_digest: &[u8; 48],
        authorized: Option<&[u8; 48]>,
    ) -> Result<(), RecordError> {
        match authorized {
            None => Err(RecordError::new(RecordErrorKind::Incomplete, 0)),
            Some(pin) if pin == manifest_digest => Ok(()),
            Some(_) => Err(RecordError::new(RecordErrorKind::ScopeMismatch, 0)),
        }
    }
}
