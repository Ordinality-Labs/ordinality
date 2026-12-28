//! Zero-panic pattern matching and binary detection for `ord file search`.
//!
//! Supports fixed-string search (`-F`) and a linear-time Thompson NFA regex
//! engine with no backtracking (immune to ReDoS), compiled with strict
//! state-count bounds.

use std::ops::Range;

use crate::error::CliError;

mod nfa;

pub use nfa::Nfa;

/// Number of leading bytes inspected for NUL bytes when classifying binary files.
pub const BINARY_SNIFF_LEN: usize = 8_192;

/// Returns `true` if `bytes` looks like binary data (contains a NUL byte in the
/// leading [`BINARY_SNIFF_LEN`] bytes, matching Git's buffer heuristic).
pub fn is_binary_content(bytes: &[u8]) -> bool {
    let prefix = bytes
        .get(..bytes.len().min(BINARY_SNIFF_LEN))
        .unwrap_or(bytes);
    prefix.contains(&0)
}

/// Reusable scratch buffers for [`PatternMatcher`] execution.
///
/// Allocates Thompson NFA scratch state only for regex patterns; fixed-string
/// matchers leave the inner NFA buffer unallocated.
#[derive(Debug, Default)]
pub struct PatternScratch {
    nfa: Option<nfa::NfaScratch>,
}

#[cfg(test)]
impl PatternScratch {
    fn set_nfa_generation_for_test(&mut self, generation: u64) {
        if let Some(nfa_scratch) = self.nfa.as_mut() {
            nfa_scratch.set_generation_for_test(generation);
        }
    }
}

/// A compiled search pattern for `ord file search`.
#[derive(Debug)]
pub enum PatternMatcher {
    /// Fixed substring search.
    Fixed {
        /// Literal byte needle to match.
        needle: Vec<u8>,
        /// Whether ASCII case is ignored during matching.
        ignore_case: bool,
    },
    /// Compiled Thompson NFA regex.
    Regex(Nfa),
}

impl PatternMatcher {
    /// Compiles `pattern` according to `fixed_strings` and `ignore_case`.
    pub fn compile(
        pattern: &str,
        fixed_strings: bool,
        ignore_case: bool,
    ) -> Result<Self, CliError> {
        if fixed_strings {
            let needle = if ignore_case {
                pattern.to_lowercase().into_bytes()
            } else {
                pattern.as_bytes().to_vec()
            };
            return Ok(Self::Fixed {
                needle,
                ignore_case,
            });
        }
        let nfa = Nfa::compile(pattern, ignore_case)?;
        Ok(Self::Regex(nfa))
    }

    /// Allocates reusable scratch buffers sized for this matcher.
    pub fn new_scratch(&self) -> PatternScratch {
        match self {
            Self::Fixed { .. } => PatternScratch { nfa: None },
            Self::Regex(nfa) => PatternScratch {
                nfa: Some(nfa.new_scratch()),
            },
        }
    }

    /// Returns `true` if `line` (without its trailing newline) matches.
    pub fn is_match(&self, line: &[u8]) -> bool {
        match self {
            Self::Fixed {
                needle,
                ignore_case,
            } => {
                if needle.is_empty() {
                    return true;
                }
                if *ignore_case {
                    let folded = String::from_utf8_lossy(line).to_lowercase();
                    contains_subslice(folded.as_bytes(), needle)
                } else {
                    contains_subslice(line, needle)
                }
            }
            Self::Regex(nfa) => nfa.is_match(line),
        }
    }

    /// Returns `true` if `line` (without its trailing newline) matches, reusing
    /// `scratch` buffers across calls.
    pub fn is_match_with_scratch(&self, line: &[u8], scratch: &mut PatternScratch) -> bool {
        match self {
            Self::Fixed { .. } => self.is_match(line),
            Self::Regex(nfa) => {
                let nfa_scratch = scratch.nfa.get_or_insert_with(|| nfa.new_scratch());
                nfa.is_match_with_scratch(line, nfa_scratch)
            }
        }
    }

    /// Returns non-overlapping byte spans in `line` (without its trailing
    /// newline) that match this pattern.
    ///
    /// Every returned span lies on UTF-8 chunk boundaries of `line` (never
    /// splitting a valid multi-byte UTF-8 sequence) and is strictly non-empty
    /// (`start < end`), so zero-length matches such as `^` or `a*` never loop
    /// or produce empty highlight wrappers.
    pub fn find_matches(&self, line: &[u8]) -> Vec<Range<usize>> {
        match self {
            Self::Fixed {
                needle,
                ignore_case,
            } => {
                let mut spans = Vec::new();
                if !needle.is_empty() {
                    if *ignore_case {
                        find_fixed_ignore_case_into(line, needle, &mut spans);
                    } else {
                        find_non_overlapping_into(line, needle, &mut spans);
                    }
                }
                spans
            }
            Self::Regex(nfa) => nfa.find_matches(line),
        }
    }

    /// Matches `line` (without its trailing newline) in a single pass, writing
    /// non-overlapping non-empty byte spans into `spans` and returning `true`
    /// if any match occurred (including zero-length matches such as `^` or
    /// `a*`, or an empty fixed-string needle).
    pub fn match_and_find_spans(
        &self,
        line: &[u8],
        scratch: &mut PatternScratch,
        spans: &mut Vec<Range<usize>>,
    ) -> bool {
        spans.clear();
        match self {
            Self::Fixed {
                needle,
                ignore_case,
            } => {
                if needle.is_empty() {
                    return true;
                }
                if *ignore_case {
                    find_fixed_ignore_case_into(line, needle, spans);
                } else {
                    find_non_overlapping_into(line, needle, spans);
                }
                !spans.is_empty()
            }
            Self::Regex(nfa) => {
                let nfa_scratch = scratch.nfa.get_or_insert_with(|| nfa.new_scratch());
                nfa.find_matches_with_scratch(line, nfa_scratch, spans)
            }
        }
    }

    /// Counts non-overlapping occurrences of a fixed-string pattern in
    /// `haystack`. Returns `0` for empty needles or regex patterns.
    pub fn count_literal_occurrences(&self, haystack: &[u8]) -> usize {
        match self {
            Self::Fixed {
                needle,
                ignore_case,
            } => {
                if needle.is_empty() {
                    return 0;
                }
                if *ignore_case {
                    let folded = String::from_utf8_lossy(haystack).to_lowercase();
                    count_non_overlapping(folded.as_bytes(), needle)
                } else {
                    count_non_overlapping(haystack, needle)
                }
            }
            Self::Regex(_) => 0,
        }
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn count_non_overlapping(haystack: &[u8], needle: &[u8]) -> usize {
    let nlen = needle.len();
    if nlen == 0 || nlen > haystack.len() {
        return 0;
    }
    let mut count = 0usize;
    let mut pos = 0usize;
    while let Some(remaining) = haystack.get(pos..) {
        if remaining.len() < nlen {
            break;
        }
        let Some(offset) = remaining.windows(nlen).position(|w| w == needle) else {
            break;
        };
        count = count.saturating_add(1);
        pos = pos.saturating_add(offset).saturating_add(nlen);
    }
    count
}

fn find_non_overlapping_into(haystack: &[u8], needle: &[u8], spans: &mut Vec<Range<usize>>) {
    let nlen = needle.len();
    if nlen == 0 || nlen > haystack.len() {
        return;
    }
    let mut pos = 0usize;
    while let Some(remaining) = haystack.get(pos..) {
        if remaining.len() < nlen {
            break;
        }
        let Some(offset) = remaining.windows(nlen).position(|w| w == needle) else {
            break;
        };
        let start = pos.saturating_add(offset);
        let end = start.saturating_add(nlen);
        spans.push(start..end);
        pos = end;
    }
}

fn find_fixed_ignore_case_into(line: &[u8], needle: &[u8], spans: &mut Vec<Range<usize>>) {
    let nlen = needle.len();
    if nlen == 0 || line.is_empty() {
        return;
    }
    let mut folded = Vec::with_capacity(line.len());
    let mut orig_starts = Vec::with_capacity(line.len());
    let mut orig_ends = Vec::with_capacity(line.len());
    let mut utf8_buf = [0u8; 4];
    let mut byte_pos = 0usize;

    for chunk in line.utf8_chunks() {
        for ch in chunk.valid().chars() {
            let start = byte_pos;
            let end = start.saturating_add(ch.len_utf8());
            for lc in ch.to_lowercase() {
                let encoded = lc.encode_utf8(&mut utf8_buf).as_bytes();
                for &b in encoded {
                    folded.push(b);
                    orig_starts.push(start);
                    orig_ends.push(end);
                }
            }
            byte_pos = end;
        }
        let replacement = '\u{FFFD}'.encode_utf8(&mut utf8_buf).as_bytes();
        for _ in chunk.invalid() {
            let start = byte_pos;
            let end = start.saturating_add(1);
            for &b in replacement {
                folded.push(b);
                orig_starts.push(start);
                orig_ends.push(end);
            }
            byte_pos = end;
        }
    }

    if nlen > folded.len() {
        return;
    }
    let mut pos = 0usize;
    let mut last_orig_end = 0usize;
    while let Some(remaining) = folded.get(pos..) {
        if remaining.len() < nlen {
            break;
        }
        let Some(offset) = remaining.windows(nlen).position(|w| w == needle) else {
            break;
        };
        let f_start = pos.saturating_add(offset);
        let f_end = f_start.saturating_add(nlen);
        let Some(f_last) = f_end.checked_sub(1) else {
            break;
        };
        if let (Some(&o_start), Some(&o_end)) = (orig_starts.get(f_start), orig_ends.get(f_last))
            && o_start >= last_orig_end
            && o_start < o_end
        {
            spans.push(o_start..o_end);
            last_orig_end = o_end;
        }
        pos = f_end;
    }
}

#[cfg(test)]
mod tests;
