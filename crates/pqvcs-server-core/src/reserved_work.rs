//! Reserved `workspace/v1` and `workattempt/v1` capability tags.
//!
//! M4 reserves these names without authoritative emission, admission or
//! execution. The only operations here recognise the exact spelling and refuse
//! everything else. Neither refusal touches durable state: the functions take
//! no state and return only a [`RefusalReason`].
//!
//! Before activation, separate full byte tables, reference vectors and review
//! are required (task 1.46, AT-13/AT-C11).

use crate::error::RefusalReason;

/// A reserved hash-transition capability family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReservedWorkFamily {
    /// `workspace/v1`.
    WorkspaceV1,
    /// `workattempt/v1`.
    WorkAttemptV1,
}

impl ReservedWorkFamily {
    /// Every reserved family, in registry order.
    pub const ALL: [Self; 2] = [Self::WorkspaceV1, Self::WorkAttemptV1];

    /// The exact registered spelling.
    pub const fn tag(self) -> &'static str {
        match self {
            Self::WorkspaceV1 => "workspace/v1",
            Self::WorkAttemptV1 => "workattempt/v1",
        }
    }

    /// Recognise an exact reserved spelling. Case, whitespace, version and
    /// prefix variants are all rejected with [`RefusalReason::MalformedInput`].
    pub fn parse(text: &str) -> Result<Self, RefusalReason> {
        Self::ALL
            .into_iter()
            .find(|family| family.tag() == text)
            .ok_or(RefusalReason::MalformedInput)
    }

    /// Emission is never available from the core.
    pub fn emit(self) -> Result<Vec<u8>, RefusalReason> {
        Err(RefusalReason::CapabilityUnavailable)
    }

    /// Authoritative admission is never available in M4. The payload is not
    /// inspected, so no byte pattern can be admitted.
    pub fn admit(self, _payload: &[u8]) -> Result<(), RefusalReason> {
        Err(RefusalReason::CapabilityUnavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Feature: m4-server-core, Property AT-13/AT-C11: reserved work families refuse exactly

    #[test]
    fn exact_spellings_parse_to_their_family() {
        assert_eq!(
            ReservedWorkFamily::parse("workspace/v1"),
            Ok(ReservedWorkFamily::WorkspaceV1)
        );
        assert_eq!(
            ReservedWorkFamily::parse("workattempt/v1"),
            Ok(ReservedWorkFamily::WorkAttemptV1)
        );
    }

    #[test]
    fn every_single_edit_of_a_valid_spelling_is_malformed() {
        for family in ReservedWorkFamily::ALL {
            let good = family.tag();
            let mut mutants = vec![
                String::new(),
                good.to_uppercase(),
                format!(" {good}"),
                format!("{good} "),
                format!("{good}\n"),
                format!("{good}\0"),
                format!("{good}x"),
                good.replace("/v", "/x"),
                good.replace("/v", "/V"),
                good.replace("/v", "v"),
                good.replace('/', "-"),
                good.split('/').next().unwrap_or_default().to_string(),
                good.chars().take(good.len().saturating_sub(1)).collect(),
            ];
            mutants.push(good.replacen('o', "0", 1));
            for bad in mutants {
                assert_eq!(
                    ReservedWorkFamily::parse(&bad),
                    Err(RefusalReason::MalformedInput),
                    "mutant {bad:?} of {good}"
                );
            }
        }
    }

    #[test]
    fn neighbouring_reserved_tags_are_not_these_families() {
        for other in [
            "tag/v1",
            "coauthorattestation/v1",
            "deppointer/v1",
            "logfreeze/v1",
            "segmentgenesis/v1",
            "workcheckpoint/v1",
            "localop/v2",
            "capsule/v1",
            "workcheckpoint/v1",
            "localop/v2",
            "hashtranslation/v1",
            "hashmigration/v1",
        ] {
            assert_eq!(
                ReservedWorkFamily::parse(other),
                Err(RefusalReason::MalformedInput),
                "{other}"
            );
        }
    }

    #[test]
    fn emission_and_admission_always_refuse() {
        for family in ReservedWorkFamily::ALL {
            assert_eq!(family.emit(), Err(RefusalReason::CapabilityUnavailable));
            for payload in [&b""[..], b"\x00", family.tag().as_bytes()] {
                assert_eq!(
                    family.admit(payload),
                    Err(RefusalReason::CapabilityUnavailable)
                );
            }
        }
    }

    #[test]
    fn tags_are_unique() {
        assert_ne!(
            ReservedWorkFamily::WorkspaceV1.tag(),
            ReservedWorkFamily::WorkAttemptV1.tag()
        );
    }
}
