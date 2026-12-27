#![allow(missing_docs)]
//! Shared crate-internal validation and checkpoint-qualification helpers for `pqvcs-server-core`.

use std::collections::BTreeMap;
use std::fmt;

pub fn lowercase_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

pub fn valid_sha256(value: &str) -> bool {
    lowercase_hex(value, 64)
}

pub fn valid_object_id(value: &str) -> bool {
    lowercase_hex(value, 40)
}

pub fn valid_bounded_text(value: &str, max_len: usize) -> bool {
    !value.is_empty() && value.len() <= max_len && !value.contains('\0')
}

pub fn valid_selector(value: &str, max_len: usize) -> bool {
    valid_bounded_text(value, max_len) && value.bytes().all(|byte| (33..=126).contains(&byte))
}

pub fn push_sha(errors: &mut Vec<String>, field: impl fmt::Display, value: &str) {
    if !valid_sha256(value) {
        errors.push(format!("{field}: invalid lowercase sha256 digest"));
    }
}

pub trait CheckpointCase: Copy + Ord {
    fn id(self) -> &'static str;
}

pub trait IncompleteCheckpoint {
    fn wrong_schema_version(&self) -> bool;
    fn missing_cases(&self) -> &[&'static str];
    fn duplicate_cases(&self) -> &[&'static str];
    fn mismatched_observations(&self) -> &[&'static str];
    fn invalid_facts(&self) -> &[String];

    fn missing_cases_mut(&mut self) -> &mut Vec<&'static str>;
    fn duplicate_cases_mut(&mut self) -> &mut Vec<&'static str>;
}

pub fn incomplete_any<T: IncompleteCheckpoint>(incomplete: &T) -> bool {
    incomplete.wrong_schema_version()
        || !incomplete.missing_cases().is_empty()
        || !incomplete.duplicate_cases().is_empty()
        || !incomplete.mismatched_observations().is_empty()
        || !incomplete.invalid_facts().is_empty()
}

pub fn fmt_incomplete<T: IncompleteCheckpoint>(
    f: &mut fmt::Formatter<'_>,
    code: &'static str,
    incomplete: &T,
) -> fmt::Result {
    write!(
        f,
        "{} missing={} duplicates={} mismatched={} invalid={} wrong_schema={}",
        code,
        incomplete.missing_cases().len(),
        incomplete.duplicate_cases().len(),
        incomplete.mismatched_observations().len(),
        incomplete.invalid_facts().len(),
        incomplete.wrong_schema_version(),
    )
}

pub fn push_invalid_fact<C: CheckpointCase>(
    invalid_facts: &mut Vec<String>,
    case: C,
    field: &'static str,
) {
    invalid_facts.push(format!("{}:{field}", case.id()));
}

pub fn collect_cases<C, F, R, I, V>(
    facts: &[F],
    all_cases: I,
    incomplete: &mut R,
    case_of: impl Fn(&F) -> C,
    mut validate: V,
) -> usize
where
    C: CheckpointCase,
    R: IncompleteCheckpoint,
    I: IntoIterator<Item = C>,
    V: FnMut(&F, &mut R),
{
    let mut seen = BTreeMap::new();
    for fact in facts {
        let case = case_of(fact);
        if seen.insert(case, ()).is_some() {
            incomplete.duplicate_cases_mut().push(case.id());
        }
        validate(fact, incomplete);
    }
    for case in all_cases {
        if !seen.contains_key(&case) {
            incomplete.missing_cases_mut().push(case.id());
        }
    }
    seen.len()
}
