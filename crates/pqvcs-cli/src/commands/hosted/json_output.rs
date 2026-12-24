//! JSON payload builders for `ord hosted`.

use pqvcs_wire::hosted_enrollment::{EnrollmentPreview, HostedPolicyPin, LocalEnrollmentPin};

use super::transfer_names;
use crate::json::Json;

pub(super) fn policy_import_json(
    policy: HostedPolicyPin,
    activated: bool,
    dry_run: bool,
    rule_preview: &str,
) -> Json {
    Json::Object(vec![
        ("schema", Json::text("ordinality.hosted-policy-import.v1")),
        ("activated", Json::Bool(activated)),
        ("dry_run", Json::Bool(dry_run)),
        ("policy_id", Json::text(hex::encode(policy.policy_id))),
        ("epoch", Json::Number(policy.epoch)),
        ("digest", Json::text(hex::encode(policy.digest))),
        ("rule_preview", Json::text(rule_preview)),
    ])
}

pub(super) fn preview_json(preview: &EnrollmentPreview, digest: [u8; 48]) -> Json {
    Json::Object(vec![
        (
            "schema",
            Json::text("ordinality.hosted-enrollment-preview.v1"),
        ),
        ("preview_digest", Json::text(hex::encode(digest))),
        ("team", Json::text(hex::encode(preview.scope.team_id))),
        (
            "repository",
            Json::text(hex::encode(preview.scope.repository.repository_id)),
        ),
        (
            "repository_format",
            Json::Number(preview.scope.repository.format),
        ),
        (
            "hash_algorithm",
            Json::text(String::from_utf8_lossy(
                &preview.scope.repository.hash_algorithm,
            )),
        ),
        (
            "signature_profile",
            Json::text(String::from_utf8_lossy(
                &preview.scope.repository.signature_profile,
            )),
        ),
        (
            "authority_journal",
            Json::text(hex::encode(preview.scope.authority_journal_id)),
        ),
        (
            "target_log",
            Json::text(hex::encode(preview.scope.target_log_id)),
        ),
        (
            "target",
            Json::text(String::from_utf8_lossy(&preview.scope.target)),
        ),
        (
            "trusted_policy_publisher",
            Json::text(hex::encode(preview.trusted_policy_publisher)),
        ),
        (
            "requested_grants",
            Json::Array(
                preview
                    .requested_grants
                    .iter()
                    .map(|grant| Json::text(grant.name()))
                    .collect(),
            ),
        ),
        (
            "transfer_choices",
            Json::Array(
                transfer_names(preview)
                    .into_iter()
                    .map(Json::text)
                    .collect(),
            ),
        ),
        (
            "evidence_classes",
            Json::Array(
                preview
                    .selected_evidence
                    .iter()
                    .map(|class| Json::text(class.name()))
                    .collect(),
            ),
        ),
        (
            "retention",
            Json::Object(vec![
                (
                    "retention_ms",
                    Json::Number(preview.retention_terms.retention_ms),
                ),
                (
                    "cancellation_export_ms",
                    Json::Number(preview.retention_terms.cancellation_export_ms),
                ),
            ]),
        ),
        (
            "witness_roster_digest",
            Json::text(hex::encode(preview.witness_roster_digest)),
        ),
    ])
}

pub(super) fn status_json(pin: &LocalEnrollmentPin) -> Json {
    Json::Object(vec![
        ("enrolled", Json::Bool(true)),
        (
            "preview_digest",
            Json::text(hex::encode(pin.preview_digest)),
        ),
        ("team", Json::text(hex::encode(pin.preview.scope.team_id))),
        (
            "repository",
            Json::text(hex::encode(pin.preview.scope.repository.repository_id)),
        ),
        ("sync_enabled", Json::Bool(pin.sync_enabled)),
        (
            "active_policy",
            pin.active_policy.map_or(Json::Null, |policy| {
                Json::Object(vec![
                    ("policy_id", Json::text(hex::encode(policy.policy_id))),
                    ("epoch", Json::Number(policy.epoch)),
                    ("digest", Json::text(hex::encode(policy.digest))),
                ])
            }),
        ),
        ("last_sync", Json::text(pin.last_sync.name())),
    ])
}

pub(super) fn status_unenrolled_json() -> Json {
    Json::Object(vec![
        ("enrolled", Json::Bool(false)),
        (
            "next_step",
            Json::text(
                "run `ord hosted preview --out <file> ...` to inspect enrollment terms before enrolling",
            ),
        ),
    ])
}
