//! Crate-private shared types and validation helpers for release checkpoints.

use std::collections::BTreeSet;

use pqvcs_server_governance::evidence_operations_checkpoint::EvidenceCoordinateKind;
use pqvcs_server_ops::checkpoint_validation::{push_sha, valid_bounded_text, valid_selector};

/// Immutable archive coordinate and exact hash binding for one checkpoint row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointArchiveBinding<'a> {
    /// SHA-256 of the complete immutable evidence artifact.
    pub artifact_sha256: &'a str,
    /// SHA-256 of the exact validated upstream report or checker output.
    pub report_sha256: &'a str,
    /// Evidence-coordinate provenance kind. Checkpoints accept only
    /// immutable-object or immutable repository commit/path coordinates.
    pub coordinate_kind: EvidenceCoordinateKind,
    /// Externally verified immutable-archive fact.
    pub immutable_coordinate_verified: bool,
    /// Whether provenance was inferred from content equality. This must be false.
    pub provenance_inferred_from_content: bool,
}

impl CheckpointArchiveBinding<'_> {
    pub(crate) fn validate(&self, prefix: &str, domain: &str, errors: &mut Vec<String>) {
        push_sha(errors, format!("{prefix}.artifact"), self.artifact_sha256);
        push_sha(errors, format!("{prefix}.report"), self.report_sha256);
        if !matches!(
            self.coordinate_kind,
            EvidenceCoordinateKind::ImmutableObject | EvidenceCoordinateKind::RepositoryCommitPath
        ) {
            errors.push(format!(
                "{prefix}.coordinate-kind: expected immutable-object or repository-commit-path"
            ));
        }
        if !self.immutable_coordinate_verified {
            errors.push(format!(
                "{prefix}.immutable-coordinate: archive coordinate was not externally verified"
            ));
        }
        if self.provenance_inferred_from_content {
            errors.push(format!(
                "{prefix}.provenance: content equality must not establish {domain} provenance"
            ));
        }
    }
}

/// Archived intended-mutant outcome for one canonical checkpoint case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckpointMutantEvidence<'a> {
    /// Canonical mutant case identifier.
    pub mutant_id: &'a str,
    /// Nonempty exact mutant selector.
    pub selector: &'a str,
    /// Whether the mutant was detected.
    pub detected: bool,
    /// Expected exact error text.
    pub expected_error: &'a str,
    /// Actual exact error text.
    pub actual_error: &'a str,
    /// Expected logical error position.
    pub expected_position: u64,
    /// Actual logical error position.
    pub actual_position: u64,
    /// Durable state digest before refusal.
    pub durable_state_before_sha256: &'a str,
    /// Durable state digest after refusal.
    pub durable_state_after_sha256: &'a str,
    /// SHA-256 of the immutable mutant transcript.
    pub artifact_sha256: &'a str,
}

#[derive(Debug)]
pub(crate) struct MutantErrorSink<'a> {
    pub(crate) unknown_mutant_cases: &'a mut Vec<String>,
    pub(crate) duplicate_mutant_cases: &'a mut Vec<String>,
    pub(crate) invalid_text_fields: &'a mut Vec<String>,
    pub(crate) undetected_mutants: &'a mut Vec<String>,
    pub(crate) inexact_error_mutants: &'a mut Vec<String>,
    pub(crate) inexact_position_mutants: &'a mut Vec<String>,
    pub(crate) changed_refusal_state_mutants: &'a mut Vec<String>,
    pub(crate) invalid_archive_digests: &'a mut Vec<String>,
    pub(crate) missing_mutant_cases: &'a mut Vec<String>,
}

pub(crate) fn validate_mutants(
    sink: &mut MutantErrorSink<'_>,
    index: usize,
    expected_mutant_cases: &[&'static str],
    mutants: &[CheckpointMutantEvidence<'_>],
    max_text_len: usize,
) {
    let prefix = format!("cases[{index}]");
    let mut seen = BTreeSet::new();
    for (mutant_index, mutant) in mutants.iter().enumerate() {
        let field = format!("{prefix}.mutants[{mutant_index}]");
        if !expected_mutant_cases.contains(&mutant.mutant_id) {
            sink.unknown_mutant_cases.push(format!(
                "{field}.mutant-id: unknown mutant {}",
                mutant.mutant_id
            ));
        }
        if !seen.insert(mutant.mutant_id) {
            sink.duplicate_mutant_cases.push(format!(
                "{field}.mutant-id: duplicate mutant {}",
                mutant.mutant_id
            ));
        }
        if !valid_selector(mutant.selector, max_text_len)
            || !valid_bounded_text(mutant.expected_error, max_text_len)
            || !valid_bounded_text(mutant.actual_error, max_text_len)
        {
            sink.invalid_text_fields
                .push(format!("{field}: invalid selector or bounded error text"));
        }
        if !mutant.detected {
            sink.undetected_mutants.push(field.clone());
        }
        if mutant.actual_error != mutant.expected_error {
            sink.inexact_error_mutants.push(format!(
                "{field}: expected exact error {}, got {}",
                mutant.expected_error, mutant.actual_error
            ));
        }
        if mutant.actual_position != mutant.expected_position {
            sink.inexact_position_mutants.push(format!(
                "{field}: expected position {}, got {}",
                mutant.expected_position, mutant.actual_position
            ));
        }
        if mutant.durable_state_before_sha256 != mutant.durable_state_after_sha256 {
            sink.changed_refusal_state_mutants.push(field.clone());
        }
        for (name, value) in [
            ("state-before", mutant.durable_state_before_sha256),
            ("state-after", mutant.durable_state_after_sha256),
            ("artifact", mutant.artifact_sha256),
        ] {
            push_sha(
                sink.invalid_archive_digests,
                format!("{field}.{name}"),
                value,
            );
        }
    }
    for required in expected_mutant_cases {
        if !seen.contains(required) {
            sink.missing_mutant_cases
                .push(format!("{prefix}.mutants[{required}]: missing"));
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct PlatformPairDigests<'a> {
    pub(crate) artifact_sha256: &'a str,
    pub(crate) report_sha256: &'a str,
    pub(crate) extra_digest: Option<&'a str>,
}

impl<'a> PlatformPairDigests<'a> {
    pub(crate) const fn new(
        archive: &CheckpointArchiveBinding<'a>,
        extra_digest: Option<&'a str>,
    ) -> Self {
        Self {
            artifact_sha256: archive.artifact_sha256,
            report_sha256: archive.report_sha256,
            extra_digest,
        }
    }
}

pub(crate) fn validate_platform_pair<'a, T>(
    errors: &mut Vec<String>,
    cases: &'a [T],
    left_id: &'static str,
    right_id: &'static str,
    case_id: impl Fn(&T) -> &str,
    digests: impl Fn(&'a T) -> PlatformPairDigests<'a>,
) {
    let Some(left) = cases.iter().find(|case| case_id(case) == left_id) else {
        return;
    };
    let Some(right) = cases.iter().find(|case| case_id(case) == right_id) else {
        return;
    };
    let left_digests = digests(left);
    let right_digests = digests(right);
    let extra_matches = matches!(
        (left_digests.extra_digest, right_digests.extra_digest),
        (Some(left_extra), Some(right_extra)) if left_extra == right_extra
    );
    if left_digests.artifact_sha256 == right_digests.artifact_sha256
        || left_digests.report_sha256 == right_digests.report_sha256
        || extra_matches
    {
        errors.push(format!(
            "{left_id}/{right_id}: paired platform artifacts must be independently produced"
        ));
    }
}

pub(crate) fn find_prerequisite<'a, T>(
    prerequisites: &'a [T],
    task: &str,
    row_task: impl Fn(&T) -> &str,
) -> Option<&'a T> {
    prerequisites.iter().find(|row| row_task(row) == task)
}

pub(crate) fn normalize_error_lists<const N: usize>(lists: [&mut Vec<String>; N]) {
    for values in lists {
        values.sort();
        values.dedup();
    }
}
