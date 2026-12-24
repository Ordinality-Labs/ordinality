//! Detector engine matcher (task 5.9).
//!
//! This module is the sans-I/O engine boundary only. It consumes an
//! [`AuthorizedRuleSet`] already pinned by signed policy and a [`LogicalInput`]
//! already reconstructed by the scanner-input layer. It does not load policy,
//! resolve files, invoke a provider process, emit `scanevidence/v1`, or decide
//! whether a candidate is admitted.
//!
//! Rule bytes are UTF-8 regular expressions in a deliberately small
//! byte-oriented subset: concatenation, grouping and alternation; byte classes;
//! `.`; escaped `\\d`, `\\w` and `\\s` classes; ASCII word boundaries `\\b` and
//! `\\B`; `?`; and finite `{m,n}` repetition. A leading `(?i)` enables ASCII
//! case folding. Anchors, look-around, backreferences, lazy/possessive forms
//! and unbounded `*`, `+` or `{m,}` repetition are unsupported. Every rule
//! must consume at least one byte on every alternative and have a maximum span
//! no longer than the authorized manifest overlap. Unsupported or malformed
//! rules make the scan [`EngineStatus::Unknown`] for that input; they never
//! become clean by omission.
//!
//! Matching scans the bounded overlapping windows planned by task 5.8 and
//! deduplicates matches found in overlapping regions. Word-boundary predicates
//! are evaluated against the complete logical input, not against a truncated
//! window. Output positions are logical-input byte offsets. Neither matches nor
//! errors contain input bytes or rule-pattern bytes, so raw secrets cannot
//! appear in output (requirements 10.4 and 10.6).
//!
//! The core has no wall clock. Timeout therefore means deterministic exhaustion
//! of the configured work budget; adapters that also impose a wall-clock or
//! provider timeout must preserve the same outcome: [`EngineStatus::Unknown`],
//! never clean.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::signed_rule_loader::AuthorizedRuleSet;
use pqvcs_server_error::error::{DomainError, RefusalReason};
use pqvcs_server_ops::rule_manifest::RuleTier;
use pqvcs_server_ops::scan_input::{plan_windows, LogicalInput, Window};

/// Default scanning window width in bytes.
pub const DEFAULT_WINDOW_BYTES: usize = 64 * 1024;
/// Default maximum bytes in one rule pattern.
pub const DEFAULT_MAX_RULE_BYTES: usize = 16 * 1024;
/// Default maximum compiled matcher states in one rule.
pub const DEFAULT_MAX_STATES: usize = 4_096;
/// Default deterministic work budget for one scan.
pub const DEFAULT_MAX_WORK_UNITS: usize = 1_000_000_000;
/// Default maximum number of distinct matches returned by one scan.
pub const DEFAULT_MAX_MATCHES: usize = 4_096;

const MAX_REGEX_DEPTH: usize = 64;
const MAX_REPEAT: usize = 4_096;

/// Bounds applied to one detector-engine scan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetectorLimits {
    window_bytes: usize,
    max_rule_bytes: usize,
    max_states: usize,
    max_work_units: usize,
    max_matches: usize,
}

impl DetectorLimits {
    /// Constructs nonzero limits.
    ///
    /// `window_bytes` is the scan window width passed to the task-5.8 planner;
    /// it must be larger than the manifest overlap for a scan to be complete.
    /// `max_work_units` is a conservative deterministic timeout budget charged
    /// for matcher closure, transition, candidate and verification work.
    pub fn new(
        window_bytes: usize,
        max_rule_bytes: usize,
        max_states: usize,
        max_work_units: usize,
        max_matches: usize,
    ) -> Result<Self, DomainError> {
        if window_bytes == 0
            || max_rule_bytes == 0
            || max_states == 0
            || max_work_units == 0
            || max_matches == 0
        {
            Err(DomainError::refused(RefusalReason::BoundExceeded))
        } else {
            Ok(Self {
                window_bytes,
                max_rule_bytes,
                max_states,
                max_work_units,
                max_matches,
            })
        }
    }

    /// Conservative interface defaults.
    pub fn interface_default() -> Self {
        Self {
            window_bytes: DEFAULT_WINDOW_BYTES,
            max_rule_bytes: DEFAULT_MAX_RULE_BYTES,
            max_states: DEFAULT_MAX_STATES,
            max_work_units: DEFAULT_MAX_WORK_UNITS,
            max_matches: DEFAULT_MAX_MATCHES,
        }
    }

    /// Scanning window width in bytes.
    pub const fn window_bytes(self) -> usize {
        self.window_bytes
    }

    /// Maximum bytes in one rule pattern.
    pub const fn max_rule_bytes(self) -> usize {
        self.max_rule_bytes
    }

    /// Maximum compiled matcher states in one rule.
    pub const fn max_states(self) -> usize {
        self.max_states
    }

    /// Deterministic timeout budget for one scan.
    pub const fn max_work_units(self) -> usize {
        self.max_work_units
    }

    /// Maximum distinct matches returned by one scan.
    pub const fn max_matches(self) -> usize {
        self.max_matches
    }
}

impl Default for DetectorLimits {
    fn default() -> Self {
        Self::interface_default()
    }
}

/// Whole-input detector outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EngineStatus {
    /// Every supported rule completed and no match was found.
    Clean,
    /// Every supported rule completed and at least one match was found.
    Matched,
    /// At least one rule or scan dimension did not complete. This is never a
    /// clean result, including when no findings were produced before the
    /// unknown condition.
    Unknown,
}

/// One redacted match in logical-input byte coordinates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineMatch {
    /// Index of the rule in canonical manifest order.
    pub rule_index: usize,
    /// Rule identifier copied from the manifest; no matched bytes are present.
    pub rule_id: Vec<u8>,
    /// Rule tier carried by the manifest.
    pub tier: RuleTier,
    /// First byte offset of the match, inclusive.
    pub start: usize,
    /// End byte offset of the match, exclusive.
    pub end: usize,
}

/// Why part of a scan is unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EngineUnknownKind {
    /// Rule bytes were not UTF-8 or were malformed in the supported grammar.
    InvalidRule,
    /// The rule used a construct outside the bounded engine subset.
    UnsupportedRule,
    /// The supported rule compiled beyond the configured state bound.
    RuleTooComplex,
    /// The rule's maximum span exceeds the authorized overlap.
    SpanExceedsOverlap,
    /// The deterministic work budget was exhausted.
    Timeout,
    /// Window planning refused the scan parameters.
    WindowPlan,
    /// The match-output bound was exceeded.
    OutputLimit,
    /// An internal matcher invariant failed.
    Internal,
}

impl EngineUnknownKind {
    /// Stable machine-readable code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidRule => "ERR_DETECTOR_RULE_INVALID",
            Self::UnsupportedRule => "ERR_DETECTOR_RULE_UNSUPPORTED",
            Self::RuleTooComplex => "ERR_DETECTOR_RULE_TOO_COMPLEX",
            Self::SpanExceedsOverlap => "ERR_DETECTOR_RULE_SPAN_EXCEEDS_OVERLAP",
            Self::Timeout => "ERR_DETECTOR_TIMEOUT",
            Self::WindowPlan => "ERR_DETECTOR_WINDOW_PLAN",
            Self::OutputLimit => "ERR_DETECTOR_OUTPUT_LIMIT",
            Self::Internal => "ERR_DETECTOR_INTERNAL",
        }
    }
}

/// One redacted reason the scan is unknown.
///
/// `position` is a regex byte offset for rule parsing failures, a scan-input
/// position for window planning failures, and zero otherwise. It never carries
/// input or rule bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineUnknown {
    /// What did not complete.
    pub kind: EngineUnknownKind,
    /// Canonical manifest rule index when the condition belongs to one rule.
    pub rule_index: Option<usize>,
    /// Redacted numeric position whose meaning is documented on this type.
    pub position: usize,
}

/// Redacted detector-engine result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineReport {
    /// Whole-input status. Unknown dominates both clean and matched.
    pub status: EngineStatus,
    /// Distinct matches sorted by start, end and canonical rule index.
    pub matches: Vec<EngineMatch>,
    /// Every unknown condition collected before scanning completed or halted.
    pub unknowns: Vec<EngineUnknown>,
    /// Logical input length in bytes.
    pub logical_bytes: usize,
    /// Number of windows planned for the scan.
    pub windows_planned: usize,
    /// Deterministic work units consumed.
    pub work_units: usize,
}

impl EngineReport {
    /// Whether this is a complete no-match result. Unknown is never clean.
    pub const fn is_clean(&self) -> bool {
        matches!(self.status, EngineStatus::Clean)
    }

    /// Whether any scan dimension is unknown.
    pub const fn is_unknown(&self) -> bool {
        matches!(self.status, EngineStatus::Unknown)
    }
}

struct CompiledRule {
    rule_index: usize,
    rule_id: Vec<u8>,
    tier: RuleTier,
    nfa: Nfa,
}

/// Precompiled, owned ruleset bound to one policy-authorized manifest and
/// engine digest.
///
/// [`fmt::Debug`] is redacted and emits only counts, limits, and digests,
/// never NFA states or rule-pattern bytes (requirements 10.4 and 10.6).
pub struct CompiledRuleSet {
    manifest_digest: [u8; 48],
    engine_digest: [u8; 48],
    overlap_bytes: u64,
    max_rule_bytes: usize,
    max_states: usize,
    rules: Vec<CompiledRule>,
    compile_unknowns: Vec<EngineUnknown>,
}

impl CompiledRuleSet {
    /// SHA-384 digest of the canonical manifest this ruleset was compiled from.
    pub const fn manifest_digest(&self) -> [u8; 48] {
        self.manifest_digest
    }

    /// SHA-384 digest of the engine executable pinned by the manifest.
    pub const fn engine_digest(&self) -> [u8; 48] {
        self.engine_digest
    }

    /// Authorized scan window overlap in bytes.
    pub const fn overlap_bytes(&self) -> u64 {
        self.overlap_bytes
    }

    /// Maximum rule-pattern byte length enforced when compiling this ruleset.
    pub const fn max_rule_bytes(&self) -> usize {
        self.max_rule_bytes
    }

    /// Maximum compiled NFA state count enforced when compiling this ruleset.
    pub const fn max_states(&self) -> usize {
        self.max_states
    }

    /// Number of rules that compiled cleanly within the overlap and state bounds.
    pub fn compiled_rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Compile-time unknown conditions recorded in canonical manifest rule order.
    pub fn compile_unknowns(&self) -> &[EngineUnknown] {
        &self.compile_unknowns
    }
}

impl fmt::Debug for CompiledRuleSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompiledRuleSet")
            .field("manifest_digest", &self.manifest_digest)
            .field("engine_digest", &self.engine_digest)
            .field("overlap_bytes", &self.overlap_bytes)
            .field("max_rule_bytes", &self.max_rule_bytes)
            .field("max_states", &self.max_states)
            .field("compiled_rules", &self.rules.len())
            .field("compile_unknowns", &self.compile_unknowns.len())
            .finish()
    }
}

/// Detector engine bound to deterministic limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DetectorEngine {
    limits: DetectorLimits,
}

impl DetectorEngine {
    /// Creates an engine with explicit limits.
    pub const fn new(limits: DetectorLimits) -> Self {
        Self { limits }
    }

    /// Limits used by this engine.
    pub const fn limits(&self) -> DetectorLimits {
        self.limits
    }

    /// Compiles every rule in the authorized ruleset once into an owned
    /// [`CompiledRuleSet`].
    ///
    /// Rules that exceed `max_rule_bytes`, fail UTF-8 or regex parsing, exceed
    /// `max_states`, or have a maximum match span exceeding `overlap_bytes` are
    /// recorded in canonical manifest rule order as compile-time unknowns while
    /// valid rules remain compiled for scanning.
    pub fn compile_rules(&self, rules: &AuthorizedRuleSet<'_>) -> CompiledRuleSet {
        let overlap = rules.manifest().overlap_bytes;
        let overlap_usize = usize::try_from(overlap).unwrap_or(usize::MAX);
        let version = rules.version();
        let mut compiled = Vec::new();
        let mut compile_unknowns = Vec::new();
        for (rule_index, rule) in rules.rules().iter().enumerate() {
            if rule.bytes().len() > self.limits.max_rule_bytes {
                compile_unknowns.push(EngineUnknown {
                    kind: EngineUnknownKind::UnsupportedRule,
                    rule_index: Some(rule_index),
                    position: rule.bytes().len(),
                });
                continue;
            }
            match compile_rule(rule.bytes(), self.limits.max_states) {
                Ok(rule_nfa) => {
                    if rule_nfa.max_span > overlap_usize {
                        compile_unknowns.push(EngineUnknown {
                            kind: EngineUnknownKind::SpanExceedsOverlap,
                            rule_index: Some(rule_index),
                            position: rule_nfa.max_span,
                        });
                    } else {
                        compiled.push(CompiledRule {
                            rule_index,
                            rule_id: rule.rule_id().to_vec(),
                            tier: rule.tier(),
                            nfa: rule_nfa,
                        });
                    }
                }
                Err(error) => compile_unknowns.push(EngineUnknown {
                    kind: error.kind.engine_kind(),
                    rule_index: Some(rule_index),
                    position: error.position,
                }),
            }
        }
        CompiledRuleSet {
            manifest_digest: version.manifest_digest,
            engine_digest: version.engine_digest,
            overlap_bytes: overlap,
            max_rule_bytes: self.limits.max_rule_bytes,
            max_states: self.limits.max_states,
            rules: compiled,
            compile_unknowns,
        }
    }

    /// Scans one logical input with a precompiled [`CompiledRuleSet`].
    ///
    /// Preserves the exact same `EngineReport` and `unknowns` ordering as
    /// [`DetectorEngine::scan`]: [`EngineUnknownKind::WindowPlan`] first when
    /// window planning fails, followed by compile-time unknowns in canonical
    /// `rule_index` order, followed by scan-time unknowns (`Internal`,
    /// `OutputLimit`, `Timeout`).
    pub fn scan_compiled(&self, compiled: &CompiledRuleSet, input: &LogicalInput) -> EngineReport {
        let logical = input.bytes();
        let mut unknowns = Vec::new();
        let windows = match plan_windows(
            logical.len(),
            self.limits.window_bytes,
            compiled.overlap_bytes,
        ) {
            Ok(windows) => windows,
            Err(error) => {
                unknowns.push(EngineUnknown {
                    kind: EngineUnknownKind::WindowPlan,
                    rule_index: None,
                    position: usize::try_from(error.position).unwrap_or(usize::MAX),
                });
                Vec::new()
            }
        };

        unknowns.extend_from_slice(&compiled.compile_unknowns);

        let mut meter = WorkMeter::new(self.limits.max_work_units);
        let mut found: BTreeMap<(usize, usize, usize), EngineMatch> = BTreeMap::new();
        if !windows.is_empty() || logical.is_empty() {
            'rules: for rule in &compiled.rules {
                for window in &windows {
                    match scan_compiled_window(&rule.nfa, logical, *window, &mut meter) {
                        Ok(spans) => {
                            for (start, end) in spans {
                                let key = (start, end, rule.rule_index);
                                if !found.contains_key(&key)
                                    && found.len() >= self.limits.max_matches
                                {
                                    unknowns.push(EngineUnknown {
                                        kind: EngineUnknownKind::OutputLimit,
                                        rule_index: Some(rule.rule_index),
                                        position: self.limits.max_matches,
                                    });
                                    break 'rules;
                                }
                                found.insert(
                                    key,
                                    EngineMatch {
                                        rule_index: rule.rule_index,
                                        rule_id: rule.rule_id.clone(),
                                        tier: rule.tier,
                                        start,
                                        end,
                                    },
                                );
                            }
                        }
                        Err(ScanFailure::Timeout) => {
                            unknowns.push(EngineUnknown {
                                kind: EngineUnknownKind::Timeout,
                                rule_index: Some(rule.rule_index),
                                position: 0,
                            });
                            break 'rules;
                        }
                        Err(ScanFailure::Internal) => {
                            unknowns.push(EngineUnknown {
                                kind: EngineUnknownKind::Internal,
                                rule_index: Some(rule.rule_index),
                                position: 0,
                            });
                            break 'rules;
                        }
                    }
                }
            }
        }

        let matches: Vec<_> = found.into_values().collect();
        let status = if unknowns.is_empty() {
            if matches.is_empty() {
                EngineStatus::Clean
            } else {
                EngineStatus::Matched
            }
        } else {
            EngineStatus::Unknown
        };
        EngineReport {
            status,
            matches,
            unknowns,
            logical_bytes: logical.len(),
            windows_planned: windows.len(),
            work_units: meter.used(),
        }
    }

    /// Scans one logical input with the exact pinned prevalidated rules.
    ///
    /// The function is total: malformed or unsupported rules, planning
    /// refusals, output bounds and deterministic timeout are represented in
    /// the report instead of being thrown or converted to clean. Valid rules
    /// are still scanned when another rule is individually unsupported, so the
    /// adapter can preserve positive findings alongside the unknown status.
    pub fn scan(&self, rules: &AuthorizedRuleSet<'_>, input: &LogicalInput) -> EngineReport {
        let compiled = self.compile_rules(rules);
        self.scan_compiled(&compiled, input)
    }
}

impl Default for DetectorEngine {
    fn default() -> Self {
        Self::new(DetectorLimits::interface_default())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CompileErrorKind {
    InvalidUtf8,
    InvalidPattern,
    UnsupportedPattern,
    EmptyMatch,
    TooComplex,
}

impl CompileErrorKind {
    const fn engine_kind(self) -> EngineUnknownKind {
        match self {
            Self::InvalidUtf8 | Self::InvalidPattern => EngineUnknownKind::InvalidRule,
            Self::UnsupportedPattern | Self::EmptyMatch => EngineUnknownKind::UnsupportedRule,
            Self::TooComplex => EngineUnknownKind::RuleTooComplex,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CompileError {
    kind: CompileErrorKind,
    position: usize,
}

impl CompileError {
    const fn new(kind: CompileErrorKind, position: usize) -> Self {
        Self { kind, position }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ByteClass {
    bytes: BTreeSet<u8>,
}

impl ByteClass {
    fn one(byte: u8) -> Self {
        let mut bytes = BTreeSet::new();
        bytes.insert(byte);
        Self { bytes }
    }

    fn set(bytes: BTreeSet<u8>) -> Self {
        Self { bytes }
    }

    fn contains(&self, byte: u8) -> bool {
        self.bytes.contains(&byte)
    }
}

fn ascii_word_class() -> ByteClass {
    let mut bytes = BTreeSet::new();
    for byte in b'0'..=b'9' {
        bytes.insert(byte);
    }
    for byte in b'a'..=b'z' {
        bytes.insert(byte);
    }
    for byte in b'A'..=b'Z' {
        bytes.insert(byte);
    }
    bytes.insert(b'_');
    ByteClass::set(bytes)
}

fn ascii_digit_class() -> ByteClass {
    ByteClass::set((b'0'..=b'9').collect())
}

fn ascii_space_class() -> ByteClass {
    ByteClass::set(
        [b' ', b'\t', b'\n', b'\r', 0x0b, 0x0c]
            .into_iter()
            .collect(),
    )
}

fn dot_class() -> ByteClass {
    ByteClass::set((u8::MIN..=u8::MAX).filter(|byte| *byte != b'\n').collect())
}

fn expand_ascii_case(bytes: &mut BTreeSet<u8>) {
    let original: Vec<_> = bytes.iter().copied().collect();
    for byte in original {
        if byte.is_ascii_lowercase() {
            bytes.insert(byte.to_ascii_uppercase());
        } else if byte.is_ascii_uppercase() {
            bytes.insert(byte.to_ascii_lowercase());
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Expr {
    Class(ByteClass),
    Boundary(bool),
    Seq(Vec<Expr>),
    Alt(Vec<Expr>),
    Repeat(Box<Expr>, usize, usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParseErrorKind {
    TrailingBackslash,
    UnclosedGroup,
    UnmatchedGroup,
    UnclosedClass,
    UnclosedRepeat,
    InvalidRepeat,
    UnsupportedConstruct,
    EmptyPattern,
    TooDeep,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ParseError {
    kind: ParseErrorKind,
    position: usize,
}

impl ParseError {
    const fn new(kind: ParseErrorKind, position: usize) -> Self {
        Self { kind, position }
    }
}

struct Parser<'a> {
    pattern: &'a str,
    pos: usize,
    ignore_case: bool,
}

impl<'a> Parser<'a> {
    fn is_eof(&self) -> bool {
        self.pos >= self.pattern.len()
    }

    fn rest(&self) -> Option<&'a str> {
        self.pattern.get(self.pos..)
    }

    fn peek_byte(&self) -> Option<u8> {
        self.pattern.as_bytes().get(self.pos).copied()
    }

    fn peek_second_byte(&self) -> Option<u8> {
        self.pattern
            .as_bytes()
            .get(self.pos.saturating_add(1))
            .copied()
    }

    fn peek_char(&self) -> Option<char> {
        self.rest()?.chars().next()
    }

    fn consume_byte(&mut self) {
        self.pos = self.pos.saturating_add(1);
    }

    fn bump_char(&mut self) -> Option<char> {
        let ch = self.peek_char()?;
        self.pos = self.pos.saturating_add(ch.len_utf8());
        Some(ch)
    }

    fn eat_byte(&mut self, byte: u8) -> bool {
        if self.peek_byte() == Some(byte) {
            self.consume_byte();
            true
        } else {
            false
        }
    }

    fn parse_alt(&mut self, depth: usize) -> Result<Expr, ParseError> {
        let first = self.parse_seq(depth)?;
        let mut branches = vec![first];
        while self.eat_byte(b'|') {
            branches.push(self.parse_seq(depth)?);
        }
        if branches.len() == 1 {
            branches
                .pop()
                .ok_or_else(|| ParseError::new(ParseErrorKind::EmptyPattern, self.pos))
        } else {
            Ok(Expr::Alt(branches))
        }
    }

    fn parse_seq(&mut self, depth: usize) -> Result<Expr, ParseError> {
        let mut items = Vec::new();
        loop {
            if self.is_eof() || matches!(self.peek_byte(), Some(b'|' | b')')) {
                break;
            }
            items.push(self.parse_atom(depth)?);
        }
        Ok(Expr::Seq(items))
    }

    fn parse_atom(&mut self, depth: usize) -> Result<Expr, ParseError> {
        let start = self.pos;
        let base = match self.peek_byte() {
            Some(b'(') => {
                self.consume_byte();
                if depth >= MAX_REGEX_DEPTH {
                    return Err(ParseError::new(ParseErrorKind::TooDeep, start));
                }
                if self.eat_byte(b'?') {
                    if self.eat_byte(b':') {
                        // Non-capturing group; all groups are non-capturing here.
                    } else {
                        return Err(ParseError::new(ParseErrorKind::UnsupportedConstruct, start));
                    }
                }
                let inner = self.parse_alt(depth.saturating_add(1))?;
                if !self.eat_byte(b')') {
                    return Err(ParseError::new(ParseErrorKind::UnclosedGroup, start));
                }
                inner
            }
            Some(b'[') => self.parse_class(start)?,
            Some(b'.') => {
                self.consume_byte();
                Expr::Class(dot_class())
            }
            Some(b'\\') => {
                self.consume_byte();
                self.parse_escape(start)?
            }
            Some(b'^' | b'$' | b'*' | b'+' | b'{') => {
                return Err(ParseError::new(ParseErrorKind::UnsupportedConstruct, start));
            }
            Some(_) => {
                let Some(ch) = self.bump_char() else {
                    return Err(ParseError::new(ParseErrorKind::EmptyPattern, start));
                };
                self.literal_char(ch, start)?
            }
            None => return Err(ParseError::new(ParseErrorKind::EmptyPattern, start)),
        };
        self.parse_quantifier(base, start)
    }

    fn parse_quantifier(&mut self, base: Expr, start: usize) -> Result<Expr, ParseError> {
        if self.eat_byte(b'?') {
            if matches!(self.peek_byte(), Some(b'?' | b'+')) {
                return Err(ParseError::new(ParseErrorKind::UnsupportedConstruct, start));
            }
            return Ok(Expr::Repeat(Box::new(base), 0, 1));
        }
        if matches!(self.peek_byte(), Some(b'*' | b'+')) {
            return Err(ParseError::new(ParseErrorKind::UnsupportedConstruct, start));
        }
        if self.peek_byte() != Some(b'{') {
            return Ok(base);
        }
        let repeat_at = self.pos;
        self.consume_byte();
        let min = self.parse_digits(repeat_at)?;
        let max = if self.eat_byte(b',') {
            if self.peek_byte() == Some(b'}') {
                return Err(ParseError::new(
                    ParseErrorKind::UnsupportedConstruct,
                    repeat_at,
                ));
            }
            self.parse_digits(repeat_at)?
        } else {
            min
        };
        if !self.eat_byte(b'}') {
            return Err(ParseError::new(ParseErrorKind::UnclosedRepeat, repeat_at));
        }
        if max > MAX_REPEAT || max < min {
            return Err(ParseError::new(ParseErrorKind::InvalidRepeat, repeat_at));
        }
        if matches!(self.peek_byte(), Some(b'?' | b'+')) {
            return Err(ParseError::new(
                ParseErrorKind::UnsupportedConstruct,
                repeat_at,
            ));
        }
        Ok(Expr::Repeat(Box::new(base), min, max))
    }

    fn parse_digits(&mut self, error_position: usize) -> Result<usize, ParseError> {
        let mut value = 0usize;
        let mut read = 0usize;
        while let Some(byte) = self.peek_byte() {
            let Some(digit) = digit_value(byte) else {
                break;
            };
            value = value.saturating_mul(10).saturating_add(digit);
            read = read.saturating_add(1);
            self.consume_byte();
        }
        if read == 0 {
            Err(ParseError::new(
                ParseErrorKind::InvalidRepeat,
                error_position,
            ))
        } else {
            Ok(value)
        }
    }

    fn literal_char(&self, ch: char, position: usize) -> Result<Expr, ParseError> {
        if self.ignore_case && ch.is_ascii_alphabetic() {
            let mut bytes = BTreeSet::new();
            bytes.insert(ch.to_ascii_lowercase() as u8);
            bytes.insert(ch.to_ascii_uppercase() as u8);
            return Ok(Expr::Class(ByteClass::set(bytes)));
        }
        if self.ignore_case && !ch.is_ascii() {
            return Err(ParseError::new(
                ParseErrorKind::UnsupportedConstruct,
                position,
            ));
        }
        let mut encoded = [0u8; 4];
        let text = ch.encode_utf8(&mut encoded);
        let mut items = Vec::new();
        for byte in text.as_bytes().iter().copied() {
            items.push(Expr::Class(ByteClass::one(byte)));
        }
        Ok(Expr::Seq(items))
    }

    fn literal_byte(&self, byte: u8) -> Expr {
        if self.ignore_case && byte.is_ascii_alphabetic() {
            let mut bytes = BTreeSet::new();
            bytes.insert(byte.to_ascii_lowercase());
            bytes.insert(byte.to_ascii_uppercase());
            Expr::Class(ByteClass::set(bytes))
        } else {
            Expr::Class(ByteClass::one(byte))
        }
    }

    fn parse_escape(&mut self, start: usize) -> Result<Expr, ParseError> {
        let escape_at = self.pos;
        let Some(byte) = self.peek_byte() else {
            return Err(ParseError::new(ParseErrorKind::TrailingBackslash, start));
        };
        self.consume_byte();
        let expr = match byte {
            b'b' => Expr::Boundary(true),
            b'B' => Expr::Boundary(false),
            b'd' => Expr::Class(ascii_digit_class()),
            b'w' => Expr::Class(ascii_word_class()),
            b's' => Expr::Class(ascii_space_class()),
            b'n' => self.literal_byte(b'\n'),
            b'r' => self.literal_byte(b'\r'),
            b't' => self.literal_byte(b'\t'),
            b'f' => self.literal_byte(0x0c),
            b'v' => self.literal_byte(0x0b),
            b'x' => {
                let value = self.parse_hex_byte(escape_at)?;
                self.literal_byte(value)
            }
            b'\\' | b'.' | b'^' | b'$' | b'|' | b'?' | b'*' | b'+' | b'(' | b')' | b'[' | b']'
            | b'{' | b'}' | b'-' | b'/' => self.literal_byte(byte),
            b'0'..=b'9' => {
                return Err(ParseError::new(
                    ParseErrorKind::UnsupportedConstruct,
                    escape_at,
                ));
            }
            _ => {
                return Err(ParseError::new(
                    ParseErrorKind::UnsupportedConstruct,
                    escape_at,
                ));
            }
        };
        Ok(expr)
    }

    fn parse_hex_byte(&mut self, error_position: usize) -> Result<u8, ParseError> {
        let mut value = 0u8;
        for _ in 0..2 {
            let Some(byte) = self.peek_byte() else {
                return Err(ParseError::new(
                    ParseErrorKind::UnsupportedConstruct,
                    error_position,
                ));
            };
            let Some(digit) = hex_value(byte) else {
                return Err(ParseError::new(
                    ParseErrorKind::UnsupportedConstruct,
                    error_position,
                ));
            };
            value = value
                .checked_mul(16)
                .and_then(|v| v.checked_add(digit))
                .ok_or_else(|| {
                    ParseError::new(ParseErrorKind::UnsupportedConstruct, error_position)
                })?;
            self.consume_byte();
        }
        Ok(value)
    }

    fn parse_class(&mut self, start: usize) -> Result<Expr, ParseError> {
        self.consume_byte();
        let negated = self.eat_byte(b'^');
        let mut bytes = BTreeSet::new();
        let mut first = true;
        let mut saw_item = false;
        loop {
            if self.is_eof() {
                return Err(ParseError::new(ParseErrorKind::UnclosedClass, start));
            }
            if self.peek_byte() == Some(b']') && !first {
                self.consume_byte();
                break;
            }
            let item = self.parse_class_item(start)?;
            saw_item = true;
            let mut pending_dash = false;
            if let ClassItem::One(low) = item {
                if self.peek_byte() == Some(b'-') && self.peek_second_byte() != Some(b']') {
                    self.consume_byte();
                    let high_item = self.parse_class_item(start)?;
                    let ClassItem::One(high) = high_item else {
                        return Err(ParseError::new(ParseErrorKind::UnsupportedConstruct, start));
                    };
                    if low > high {
                        return Err(ParseError::new(ParseErrorKind::UnsupportedConstruct, start));
                    }
                    for byte in low..=high {
                        bytes.insert(byte);
                    }
                } else {
                    bytes.insert(low);
                    if self.peek_byte() == Some(b'-') && self.peek_second_byte() == Some(b']') {
                        self.consume_byte();
                        pending_dash = true;
                    }
                }
            } else if let ClassItem::Set(extra) = item {
                for byte in extra {
                    bytes.insert(byte);
                }
            }
            if pending_dash {
                bytes.insert(b'-');
            }
            first = false;
        }
        if !saw_item {
            return Err(ParseError::new(ParseErrorKind::UnclosedClass, start));
        }
        if self.ignore_case {
            expand_ascii_case(&mut bytes);
        }
        if negated {
            bytes = (u8::MIN..=u8::MAX)
                .filter(|byte| !bytes.contains(byte))
                .collect();
        }
        Ok(Expr::Class(ByteClass::set(bytes)))
    }

    fn parse_class_item(&mut self, class_start: usize) -> Result<ClassItem, ParseError> {
        let item_at = self.pos;
        if self.eat_byte(b'\\') {
            let Some(byte) = self.peek_byte() else {
                return Err(ParseError::new(ParseErrorKind::TrailingBackslash, item_at));
            };
            self.consume_byte();
            return match byte {
                b'd' => Ok(ClassItem::Set(ascii_digit_class().bytes)),
                b'w' => Ok(ClassItem::Set(ascii_word_class().bytes)),
                b's' => Ok(ClassItem::Set(ascii_space_class().bytes)),
                b'n' => Ok(ClassItem::One(b'\n')),
                b'r' => Ok(ClassItem::One(b'\r')),
                b't' => Ok(ClassItem::One(b'\t')),
                b'f' => Ok(ClassItem::One(0x0c)),
                b'v' => Ok(ClassItem::One(0x0b)),
                b'x' => Ok(ClassItem::One(self.parse_hex_byte(item_at)?)),
                b'\\' | b']' | b'[' | b'^' | b'-' | b'/' => Ok(ClassItem::One(byte)),
                _ => Err(ParseError::new(
                    ParseErrorKind::UnsupportedConstruct,
                    item_at,
                )),
            };
        }
        let Some(ch) = self.bump_char() else {
            return Err(ParseError::new(ParseErrorKind::UnclosedClass, class_start));
        };
        if ch.is_ascii() {
            Ok(ClassItem::One(ch as u8))
        } else {
            Err(ParseError::new(
                ParseErrorKind::UnsupportedConstruct,
                item_at,
            ))
        }
    }
}

#[derive(Debug)]
enum ClassItem {
    One(u8),
    Set(BTreeSet<u8>),
}

fn digit_value(byte: u8) -> Option<usize> {
    match byte {
        b'0' => Some(0),
        b'1' => Some(1),
        b'2' => Some(2),
        b'3' => Some(3),
        b'4' => Some(4),
        b'5' => Some(5),
        b'6' => Some(6),
        b'7' => Some(7),
        b'8' => Some(8),
        b'9' => Some(9),
        _ => None,
    }
}

fn hex_value(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => digit_value(byte).and_then(|v| u8::try_from(v).ok()),
        b'a'..=b'f' => byte.checked_sub(b'a')?.checked_add(10),
        b'A'..=b'F' => byte.checked_sub(b'A')?.checked_add(10),
        _ => None,
    }
}

fn parse_pattern(pattern: &str) -> Result<Expr, CompileError> {
    let ignore_case = pattern.starts_with("(?i)");
    let mut parser = Parser {
        pattern,
        pos: if ignore_case { 4 } else { 0 },
        ignore_case,
    };
    if parser.is_eof() {
        return Err(CompileError::new(CompileErrorKind::EmptyMatch, 0));
    }
    let expr = parser.parse_alt(0).map_err(compile_from_parse)?;
    if !parser.is_eof() {
        let kind = if parser.peek_byte() == Some(b')') {
            ParseErrorKind::UnmatchedGroup
        } else {
            ParseErrorKind::UnsupportedConstruct
        };
        return Err(compile_from_parse(ParseError::new(kind, parser.pos)));
    }
    Ok(expr)
}

fn compile_from_parse(error: ParseError) -> CompileError {
    let kind = match error.kind {
        ParseErrorKind::TrailingBackslash
        | ParseErrorKind::UnclosedGroup
        | ParseErrorKind::UnmatchedGroup
        | ParseErrorKind::UnclosedClass
        | ParseErrorKind::UnclosedRepeat
        | ParseErrorKind::InvalidRepeat => CompileErrorKind::InvalidPattern,
        ParseErrorKind::UnsupportedConstruct | ParseErrorKind::TooDeep => {
            CompileErrorKind::UnsupportedPattern
        }
        ParseErrorKind::EmptyPattern => CompileErrorKind::EmptyMatch,
    };
    CompileError::new(kind, error.position)
}

fn expr_spans(expr: &Expr) -> (usize, usize) {
    match expr {
        Expr::Class(_) => (1, 1),
        Expr::Boundary(_) => (0, 0),
        Expr::Seq(items) => items.iter().fold((0usize, 0usize), |(min, max), item| {
            let (item_min, item_max) = expr_spans(item);
            (min.saturating_add(item_min), max.saturating_add(item_max))
        }),
        Expr::Alt(branches) => branches
            .iter()
            .fold((usize::MAX, 0usize), |(min, max), item| {
                let (item_min, item_max) = expr_spans(item);
                (min.min(item_min), max.max(item_max))
            }),
        Expr::Repeat(item, min, max) => {
            let (item_min, item_max) = expr_spans(item);
            (item_min.saturating_mul(*min), item_max.saturating_mul(*max))
        }
    }
}

#[derive(Debug)]
struct State {
    epsilon: Vec<usize>,
    byte_edges: Vec<(ByteClass, usize)>,
    boundary_edges: Vec<(bool, usize)>,
}

impl State {
    const fn new() -> Self {
        Self {
            epsilon: Vec::new(),
            byte_edges: Vec::new(),
            boundary_edges: Vec::new(),
        }
    }
}

#[derive(Debug)]
struct Nfa {
    states: Vec<State>,
    start: usize,
    accept: usize,
    min_span: usize,
    max_span: usize,
}

struct Compiler {
    states: Vec<State>,
    max_states: usize,
}

impl Compiler {
    const fn new(max_states: usize) -> Self {
        Self {
            states: Vec::new(),
            max_states,
        }
    }

    fn new_state(&mut self) -> Result<usize, CompileError> {
        if self.states.len() >= self.max_states {
            return Err(CompileError::new(CompileErrorKind::TooComplex, 0));
        }
        self.states.push(State::new());
        Ok(self.states.len().saturating_sub(1))
    }

    fn connect(&mut self, from: usize, to: usize) {
        if let Some(state) = self.states.get_mut(from) {
            state.epsilon.push(to);
        }
    }

    fn compile_expr(&mut self, expr: &Expr, depth: usize) -> Result<(usize, usize), CompileError> {
        if depth > MAX_REGEX_DEPTH {
            return Err(CompileError::new(CompileErrorKind::TooComplex, 0));
        }
        match expr {
            Expr::Class(class) => {
                let start = self.new_state()?;
                let end = self.new_state()?;
                if let Some(state) = self.states.get_mut(start) {
                    state.byte_edges.push((class.clone(), end));
                }
                Ok((start, end))
            }
            Expr::Boundary(boundary) => {
                let start = self.new_state()?;
                let end = self.new_state()?;
                if let Some(state) = self.states.get_mut(start) {
                    state.boundary_edges.push((*boundary, end));
                }
                Ok((start, end))
            }
            Expr::Seq(items) => {
                let start = self.new_state()?;
                let end = self.new_state()?;
                let mut cursor = start;
                for item in items {
                    let (item_start, item_end) =
                        self.compile_expr(item, depth.saturating_add(1))?;
                    self.connect(cursor, item_start);
                    cursor = item_end;
                }
                self.connect(cursor, end);
                Ok((start, end))
            }
            Expr::Alt(branches) => {
                let start = self.new_state()?;
                let end = self.new_state()?;
                for branch in branches {
                    let (branch_start, branch_end) =
                        self.compile_expr(branch, depth.saturating_add(1))?;
                    self.connect(start, branch_start);
                    self.connect(branch_end, end);
                }
                Ok((start, end))
            }
            Expr::Repeat(item, min, max) => {
                let start = self.new_state()?;
                let end = self.new_state()?;
                let mut cursor = start;
                for index in 0..*max {
                    if index >= *min {
                        self.connect(cursor, end);
                    }
                    let (item_start, item_end) =
                        self.compile_expr(item, depth.saturating_add(1))?;
                    self.connect(cursor, item_start);
                    cursor = item_end;
                }
                self.connect(cursor, end);
                Ok((start, end))
            }
        }
    }
}

fn compile_rule(bytes: &[u8], max_states: usize) -> Result<Nfa, CompileError> {
    let pattern = std::str::from_utf8(bytes)
        .map_err(|error| CompileError::new(CompileErrorKind::InvalidUtf8, error.valid_up_to()))?;
    let expr = parse_pattern(pattern)?;
    let (min_span, max_span) = expr_spans(&expr);
    if min_span == 0 || max_span == 0 {
        return Err(CompileError::new(CompileErrorKind::EmptyMatch, 0));
    }
    let mut compiler = Compiler::new(max_states);
    let (start, accept) = compiler.compile_expr(&expr, 0)?;
    Ok(Nfa {
        states: compiler.states,
        start,
        accept,
        min_span,
        max_span,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanFailure {
    Timeout,
    Internal,
}

struct WorkMeter {
    used: usize,
    maximum: usize,
}

impl WorkMeter {
    const fn new(maximum: usize) -> Self {
        Self { used: 0, maximum }
    }

    fn charge(&mut self, units: usize) -> Result<(), ScanFailure> {
        let next = self.used.saturating_add(units);
        if next > self.maximum {
            Err(ScanFailure::Timeout)
        } else {
            self.used = next;
            Ok(())
        }
    }

    const fn used(&self) -> usize {
        self.used
    }
}

fn is_word_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

fn is_word_boundary(logical: &[u8], position: usize) -> bool {
    let previous = position
        .checked_sub(1)
        .and_then(|index| logical.get(index))
        .is_some_and(|byte| is_word_byte(*byte));
    let next = logical
        .get(position)
        .is_some_and(|byte| is_word_byte(*byte));
    previous != next
}

fn add_closure(
    nfa: &Nfa,
    logical: &[u8],
    position: usize,
    state: usize,
    active: &mut [bool],
    stack: &mut Vec<usize>,
    meter: &mut WorkMeter,
) -> Result<(), ScanFailure> {
    stack.push(state);
    while let Some(current) = stack.pop() {
        let Some(slot) = active.get_mut(current) else {
            return Err(ScanFailure::Internal);
        };
        if *slot {
            continue;
        }
        *slot = true;
        meter.charge(1)?;
        let Some(definition) = nfa.states.get(current) else {
            return Err(ScanFailure::Internal);
        };
        for target in &definition.epsilon {
            stack.push(*target);
        }
        for (required, target) in &definition.boundary_edges {
            meter.charge(1)?;
            if is_word_boundary(logical, position) == *required {
                stack.push(*target);
            }
        }
    }
    Ok(())
}

fn step_active(
    nfa: &Nfa,
    logical: &[u8],
    consumed: (usize, u8),
    active: &[bool],
    next: &mut [bool],
    stack: &mut Vec<usize>,
    meter: &mut WorkMeter,
) -> Result<(), ScanFailure> {
    let (byte_position, byte) = consumed;
    let next_position = byte_position.saturating_add(1);
    for (state_index, present) in active.iter().enumerate() {
        if !present {
            continue;
        }
        let Some(state) = nfa.states.get(state_index) else {
            return Err(ScanFailure::Internal);
        };
        for (class, target) in &state.byte_edges {
            meter.charge(1)?;
            if class.contains(byte) {
                add_closure(nfa, logical, next_position, *target, next, stack, meter)?;
            }
        }
    }
    Ok(())
}

fn detect_end_positions(
    nfa: &Nfa,
    logical: &[u8],
    window: Window,
    meter: &mut WorkMeter,
) -> Result<BTreeSet<usize>, ScanFailure> {
    let mut ends = BTreeSet::new();
    let mut active = vec![false; nfa.states.len()];
    let mut next = vec![false; nfa.states.len()];
    let mut stack = Vec::new();
    for position in window.start..=window.end {
        add_closure(
            nfa,
            logical,
            position,
            nfa.start,
            &mut active,
            &mut stack,
            meter,
        )?;
        if position != window.start && active.get(nfa.accept) == Some(&true) {
            ends.insert(position);
        }
        if position == window.end {
            break;
        }
        let Some(byte) = logical.get(position).copied() else {
            return Err(ScanFailure::Internal);
        };
        next.fill(false);
        step_active(
            nfa,
            logical,
            (position, byte),
            &active,
            &mut next,
            &mut stack,
            meter,
        )?;
        std::mem::swap(&mut active, &mut next);
    }
    Ok(ends)
}

fn longest_anchored_end(
    nfa: &Nfa,
    logical: &[u8],
    window: Window,
    start: usize,
    meter: &mut WorkMeter,
) -> Result<Option<usize>, ScanFailure> {
    let mut active = vec![false; nfa.states.len()];
    let mut next = vec![false; nfa.states.len()];
    let mut stack = Vec::new();
    add_closure(
        nfa,
        logical,
        start,
        nfa.start,
        &mut active,
        &mut stack,
        meter,
    )?;
    let limit = window.end.min(start.saturating_add(nfa.max_span));
    let mut longest = None;
    for position in start..=limit {
        if position != start && active.get(nfa.accept) == Some(&true) {
            longest = Some(position);
        }
        if position == limit {
            break;
        }
        let Some(byte) = logical.get(position).copied() else {
            return Err(ScanFailure::Internal);
        };
        next.fill(false);
        step_active(
            nfa,
            logical,
            (position, byte),
            &active,
            &mut next,
            &mut stack,
            meter,
        )?;
        std::mem::swap(&mut active, &mut next);
    }
    Ok(longest)
}

fn scan_compiled_window(
    nfa: &Nfa,
    logical: &[u8],
    window: Window,
    meter: &mut WorkMeter,
) -> Result<BTreeSet<(usize, usize)>, ScanFailure> {
    let end_positions = detect_end_positions(nfa, logical, window, meter)?;
    let mut candidates = BTreeSet::new();
    for end in end_positions {
        let earliest = end.saturating_sub(nfa.max_span).max(window.start);
        let latest = end.saturating_sub(nfa.min_span);
        if earliest > latest {
            continue;
        }
        for start in earliest..=latest {
            meter.charge(1)?;
            candidates.insert(start);
        }
    }
    let mut spans = BTreeSet::new();
    for start in candidates {
        if let Some(end) = longest_anchored_end(nfa, logical, window, start, meter)? {
            if end > start {
                spans.insert((start, end));
            }
        }
    }
    Ok(spans)
}

#[cfg(test)]
mod tests;
