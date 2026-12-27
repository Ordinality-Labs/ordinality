//! `scanevidence/v1` (task 1.36): deterministic scanner output bound by a policy receipt.
//!
//! ```text
//! tag(scanevidence/v1) + CTX + ID(candidate) + ID(ruleManifest)
//!   + U(verdict) + U(scannedBytes) + U(skippedBytes)
//!   + L(B(ruleID) || U(tier) || B(path) || U(startOffset) || U(endOffset))
//! ```
//!
//! Verdict 1 is clean, 2 is a tier-1 hit, 3 is tier-2 hits only, and 4 is
//! unknown. Verdict 1 is canonical only when `skippedBytes` is zero and the
//! findings list is empty. A timeout or unsupported data is verdict 4, never
//! clean. Findings are sorted by their exact encoded item bytes, strictly
//! ascending and unique. A finding path follows bound W3: at most 4,096 bytes,
//! with nonempty `/`-separated segments of at most 255 bytes from
//! `[A-Za-z0-9._-]`; `.` and `..` segments are refused.
//!
//! The record carries no raw secret bytes and has no field for matched content:
//! a finding is only a rule ID, path and offsets. There is no signed header or signature.
//!
//! Status `companion-gated` (wire table row 1.36, decision DW-04, requirements
//! 10.4 and 10.6): the codec encodes and decodes, and [`ScanEvidence::admit`]
//! always refuses until a signed capability manifest enables the format.
//! Assumptions: an empty rule ID is `InvalidValue` at the first content position after
//! its `N` prefix; an empty path is one empty segment and is invalid under W3.

use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_id, put_n, put_u64, Ctx, Reader, RecordError, RecordErrorKind,
    Span, TypedId,
};

/// The exact tag, including the terminal NUL (22 bytes).
pub const TAG: &[u8] = b"pqvcs/scanevidence/v1\0";
/// Largest rule ID in bytes.
pub const MAX_RULE_ID_BYTES: usize = 255;
/// Largest finding path in bytes (bound W3).
pub const MAX_PATH_BYTES: usize = 4_096;

/// Largest path segment in bytes (bound W3).
#[doc(hidden)]
pub const MAX_PATH_SEGMENT_BYTES: usize = 255;
/// Minimum encoded bytes of one finding item: a one-byte rule ID, its `N`
/// prefix, the tier `U`, a one-byte path, its `N` prefix, and two offset `U`s.
const MIN_FINDING_ITEM_BYTES: usize = 34;

/// Scanner result for the whole candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verdict {
    /// 1: no finding and no skipped bytes.
    Clean = 1,
    /// 2: at least one tier-1 finding.
    HitTier1 = 2,
    /// 3: at least one finding and no tier-1 finding.
    HitTier2Only = 3,
    /// 4: scan outcome unknown, including timeout or unsupported data.
    Unknown = 4,
}

/// The tier of one finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FindingTier {
    /// Tier 1.
    Tier1 = 1,
    /// Tier 2.
    Tier2 = 2,
}

/// One scanner finding. It deliberately contains no matched bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Rule identifier, nonempty printable ASCII of at most 255 bytes.
    pub rule_id: Vec<u8>,
    /// Finding tier, 1 or 2.
    pub tier: FindingTier,
    /// Path where the rule matched, in the W3 bounded segment form.
    pub path: Vec<u8>,
    /// First byte offset of the match range.
    pub start_offset: u64,
    /// End byte offset of the match range, at least `start_offset`.
    pub end_offset: u64,
}

impl Finding {
    fn write(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        put_b(out, &self.rule_id)?;
        put_u64(out, self.tier as u64);
        put_b(out, &self.path)?;
        put_u64(out, self.start_offset);
        put_u64(out, self.end_offset);
        Ok(())
    }
}

/// A decoded `scanevidence/v1` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanEvidence {
    /// Scope.
    pub ctx: Ctx,
    /// Candidate that was scanned.
    pub candidate: TypedId,
    /// Rule manifest the scanner applied.
    pub rule_manifest: TypedId,
    /// Whole-scan verdict.
    pub verdict: Verdict,
    /// Bytes the scanner read.
    pub scanned_bytes: u64,
    /// Bytes the scanner skipped.
    pub skipped_bytes: u64,
    /// Findings sorted by exact encoded item bytes, strictly ascending and unique.
    pub findings: Vec<Finding>,
}

fn printable_rule_id(span: Span<'_>) -> Result<(), RecordError> {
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

fn path_segment_ok(segment: &[u8]) -> bool {
    (1..=MAX_PATH_SEGMENT_BYTES).contains(&segment.len())
        && segment != b"."
        && segment != b".."
        && segment
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn validate_path(span: Span<'_>) -> Result<(), RecordError> {
    if span.bytes.split(|b| *b == b'/').all(path_segment_ok) {
        Ok(())
    } else {
        Err(RecordError::new(RecordErrorKind::InvalidValue, span.start))
    }
}

fn read_finding(r: &mut Reader<'_>) -> Result<Finding, RecordError> {
    let rule_id = r.b_max(MAX_RULE_ID_BYTES)?;
    printable_rule_id(rule_id)?;
    let tier = match r.u64_in(&[1, 2])? {
        1 => FindingTier::Tier1,
        _ => FindingTier::Tier2,
    };
    let path = r.b_max(MAX_PATH_BYTES)?;
    validate_path(path)?;
    let start_offset = r.u64()?;
    let end_at = r.pos();
    let end_offset = r.u64()?;
    if start_offset > end_offset {
        return Err(RecordError::new(
            RecordErrorKind::InvalidValue,
            end_at.saturating_add(7),
        ));
    }
    Ok(Finding {
        rule_id: rule_id.bytes.to_vec(),
        tier,
        path: path.bytes.to_vec(),
        start_offset,
        end_offset,
    })
}

fn read_findings(r: &mut Reader<'_>) -> Result<Vec<Finding>, RecordError> {
    let count = r.count(MIN_FINDING_ITEM_BYTES)?;
    let mut findings: Vec<Finding> = Vec::new();
    let mut previous: Option<Vec<u8>> = None;
    for _ in 0..count {
        let item_at = r.pos();
        let finding = read_finding(r)?;
        let mut encoded = Vec::new();
        finding.write(&mut encoded)?;
        if previous
            .as_ref()
            .is_some_and(|prev| prev.as_slice() >= encoded.as_slice())
        {
            return Err(RecordError::new(RecordErrorKind::InvalidValue, item_at));
        }
        previous = Some(encoded);
        findings.push(finding);
    }
    Ok(findings)
}

fn verdict_consistent(verdict: Verdict, skipped_bytes: u64, findings: &[Finding]) -> bool {
    let has_tier1 = findings.iter().any(|f| f.tier == FindingTier::Tier1);
    match verdict {
        Verdict::Clean => skipped_bytes == 0 && findings.is_empty(),
        Verdict::HitTier1 => has_tier1,
        Verdict::HitTier2Only => !findings.is_empty() && !has_tier1,
        Verdict::Unknown => true,
    }
}

impl ScanEvidence {
    /// Decodes exactly one payload.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        r.tag(TAG)?;
        let ctx = r.ctx()?;
        let candidate = r.id()?;
        let rule_manifest = r.id()?;
        let verdict_at = r.pos();
        let verdict = match r.u64_range(1, 4)? {
            1 => Verdict::Clean,
            2 => Verdict::HitTier1,
            3 => Verdict::HitTier2Only,
            _ => Verdict::Unknown,
        };
        let scanned_bytes = r.u64()?;
        let skipped_bytes = r.u64()?;
        let findings = read_findings(&mut r)?;
        if !verdict_consistent(verdict, skipped_bytes, &findings) {
            return Err(RecordError::new(
                RecordErrorKind::InvalidValue,
                verdict_at.saturating_add(7),
            ));
        }
        r.finish()?;
        Ok(Self {
            ctx,
            candidate,
            rule_manifest,
            verdict,
            scanned_bytes,
            skipped_bytes,
            findings,
        })
    }

    /// Canonical bytes; `encode(decode(b)) == b` for every accepted input.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::from(TAG);
        self.ctx.encode(&mut out)?;
        put_id(&mut out, &self.candidate)?;
        put_id(&mut out, &self.rule_manifest)?;
        put_u64(&mut out, self.verdict as u64);
        put_u64(&mut out, self.scanned_bytes);
        put_u64(&mut out, self.skipped_bytes);
        put_n(&mut out, self.findings.len())?;
        for finding in &self.findings {
            finding.write(&mut out)?;
        }
        Ok(out)
    }

    /// Admission while this format is companion-gated. The refusal is
    /// unconditional, including for a clean record: scanner output is never
    /// vacuously admitted as clean.
    pub fn admit(&self) -> Result<(), RecordError> {
        Err(RecordError::companion_gated())
    }

    /// Whether the verdict is clean. Verdict 4 is unknown and is never clean,
    /// even when it carries no findings and no skipped bytes.
    pub fn is_clean(&self) -> bool {
        self.verdict == Verdict::Clean
    }
}
