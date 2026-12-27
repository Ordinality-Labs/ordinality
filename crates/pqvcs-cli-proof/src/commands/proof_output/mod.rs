//! Shared proof output dispatcher for `ord proof create` and `ord proof verify`.
//!
//! Formats accepted results, refusals, parse failures, and incomplete proofs as
//! stable JSON schemas when `--json` is set, and as readable plain human text
//! when `--json` is absent.

use std::collections::BTreeSet;
use std::fmt::Write as _;

use pqvcs_wire_proofs::change_proof::{
    IncompleteProof, MissingDependency, PccRefusal, ProofDigests, ProofVersion, RefusalCode,
};
use pqvcs_wire_proofs::proof_composition::ProofDependency;

use crate::display::escape;
use crate::error::CliError;
use crate::json::{self, Json, JsonArray, JsonObject, JsonSink, JsonWriter};
use crate::term::Style;

/// Verified witness-quorum status for an accepted proof.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum WitnessQuorumState {
    /// Policy did not require witness-quorum evidence.
    NotRequired,
    /// Required witness-quorum evidence was verified.
    Verified,
}

impl WitnessQuorumState {
    /// Stable snake_case projection used in verifier JSON output.
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::NotRequired => "not_required",
            Self::Verified => "verified",
        }
    }
}

pub(crate) const CREATE_SCHEMA: &str = "pqvcs/proof-create-result/v1";
const VERIFY_CONTRACT: &str = "pqvcs/read-only-verifier-contract/v1";
const VERIFY_RESULT_SCHEMA: &str = "pqvcs/proof-verify-result/v1";
const REFUSAL_SCHEMA: &str = "pqvcs/proof-refusal/v1";
const INCOMPLETE_SCHEMA: &str = "pqvcs/proof-incomplete/v1";

/// Returns whether the compatibility switch `ORD_LEGACY_PROOF_JSON=1` is active.
///
/// When enabled, `ord proof create` and `ord proof verify` emit the legacy
/// `pqvcs/proof-*-v1` JSON objects directly to stdout instead of wrapping them
/// in `ordinality.cli.v1`.
pub(crate) fn legacy_proof_json() -> bool {
    crate::env::var_os("ORD_LEGACY_PROOF_JSON")
        .and_then(|v| v.into_string().ok())
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
}

fn write_budget<S: JsonSink>(w: &mut JsonObject<'_, S>) {
    w.field_u64("max_bytes", 268_435_456);
    w.field_u64("max_framed_items", 65_536);
    w.field_u64("max_paths", 4_096);
    w.field_u64("max_objects", 4_096);
    w.field_u64("max_path_bytes", 4_096);
    w.field_u64("max_path_segment_bytes", 255);
    w.field_u64("max_nesting", 32);
    w.field_u64("max_proof_path_nodes", 64);
    w.field_u64("max_proof_work", 65_536);
}

fn write_input<S: JsonSink>(w: &mut JsonObject<'_, S>, version: ProofVersion) {
    let (format, digest_basis) = match version {
        ProofVersion::V1 => (
            "pqvcs/change-proof/v1",
            "pqvcs/change-proof/envelope-transport-digest/v1",
        ),
        ProofVersion::V2 => (
            "pqvcs/change-proof/v2",
            "pqvcs/change-proof/envelope-digest/v2",
        ),
    };
    w.field_str("format", format);
    w.field_bool("canonical", true);
    w.field_str("digest_basis", digest_basis);
}

fn write_evidence_map<S: JsonSink>(w: &mut JsonObject<'_, S>, statuses: [&str; 8]) {
    let [repository, proposal, policy, warrant, authorization, integration, durability, publication] =
        statuses;
    for (name, status) in [
        ("repository", repository),
        ("proposal", proposal),
        ("policy", policy),
        ("warrant", warrant),
        ("authorization", authorization),
        ("integration", integration),
        ("durability", durability),
        ("publication", publication),
    ] {
        w.field_object(name, |obj| obj.field_str("status", status));
    }
}

fn refusal_evidence_statuses(field: &str) -> [&'static str; 8] {
    if field.starts_with("header.") || field.starts_with("envelope.") {
        return ["not_checked"; 8];
    }
    if field.starts_with("capsule.") || field.starts_with("result.") {
        return ["verified"; 8];
    }
    let mut statuses = ["not_checked"; 8];
    let category = if field.starts_with("repository.") {
        0
    } else if field.starts_with("proposal.") {
        1
    } else if field.starts_with("policy.") {
        2
    } else if field.starts_with("warrant.") {
        3
    } else if field.starts_with("authorization.") {
        4
    } else if field.starts_with("integration.") {
        5
    } else if field.starts_with("durability.") {
        6
    } else if field.starts_with("publication.") {
        7
    } else {
        return statuses;
    };
    for status in statuses.iter_mut().take(category) {
        *status = "verified";
    }
    if let Some(status) = statuses.get_mut(category) {
        *status = "refused";
    }
    statuses
}

fn write_sorted_scope<S: JsonSink>(arr: &mut JsonArray<'_, S>, expected_scope: &[Vec<u8>]) {
    let mut ordered: Vec<&[u8]> = expected_scope.iter().map(Vec::as_slice).collect();
    ordered.sort_unstable();
    for path in ordered {
        arr.str(&String::from_utf8_lossy(path));
    }
}

fn format_digest(bytes: &[u8; 48]) -> String {
    format!("sha384:{}", hex::encode(bytes))
}

fn missing_dependency_field(item: &MissingDependency) -> &'static str {
    match item {
        MissingDependency::Object { field, .. } => field,
        MissingDependency::CapsuleSection(_) => "capsule.sections",
        MissingDependency::PolicyEvidence => "policy.policyBytes",
        MissingDependency::AuthorizationEvidence => "authorization.actionBytes",
        MissingDependency::DurabilityEvidence => "durability.operationReceipt",
        MissingDependency::PublicationEvidence => "publication.publicationReceipt",
        MissingDependency::IntegrationEvidence => "integration.evidence",
        MissingDependency::WarrantEvidence => "warrant.present",
        MissingDependency::WitnessEvidence => "publication.witness",
        MissingDependency::ProofComposition(
            ProofDependency::WitnessQuorum | ProofDependency::StrictWitness,
        ) => "publication.witness",
        MissingDependency::ProofComposition(_) => "capsule.composition",
    }
}

fn incomplete_primary(missing: &BTreeSet<MissingDependency>) -> (RefusalCode, &'static str) {
    match missing.iter().next() {
        Some(MissingDependency::Object { field, .. }) => (RefusalCode::PccMissingObject, field),
        Some(MissingDependency::CapsuleSection(_)) => {
            (RefusalCode::PccCapsuleIncomplete, "capsule.sections")
        }
        Some(MissingDependency::PolicyEvidence) => {
            (RefusalCode::PccPolicyMissing, "policy.policyBytes")
        }
        Some(MissingDependency::AuthorizationEvidence) => (
            RefusalCode::PccAuthorizationIncomplete,
            "authorization.actionBytes",
        ),
        Some(MissingDependency::DurabilityEvidence) => (
            RefusalCode::PccDurabilityIncomplete,
            "durability.operationReceipt",
        ),
        Some(MissingDependency::PublicationEvidence) => (
            RefusalCode::PccPublicationMissing,
            "publication.publicationReceipt",
        ),
        Some(MissingDependency::IntegrationEvidence) => {
            (RefusalCode::PccMissingObject, "integration.evidence")
        }
        Some(MissingDependency::WarrantEvidence) => (RefusalCode::AcwRequired, "warrant.present"),
        Some(MissingDependency::WitnessEvidence) => {
            (RefusalCode::PccWitnessRequired, "publication.witness")
        }
        Some(MissingDependency::ProofComposition(
            ProofDependency::WitnessQuorum | ProofDependency::StrictWitness,
        )) => (RefusalCode::PccWitnessRequired, "publication.witness"),
        Some(MissingDependency::ProofComposition(_)) => {
            (RefusalCode::PccCapsuleIncomplete, "capsule.composition")
        }
        None => (RefusalCode::PccMissingObject, "proof.evidence"),
    }
}

fn write_missing<S: JsonSink>(arr: &mut JsonArray<'_, S>, missing: &BTreeSet<MissingDependency>) {
    for item in missing {
        arr.object(|obj| match item {
            MissingDependency::Object { field, object_id } => {
                obj.field_str("category", "object");
                obj.field_str("field", field);
                obj.field_str("object_id", &hex::encode(object_id));
            }
            MissingDependency::CapsuleSection(section) => {
                obj.field_str("category", "capsule-section");
                obj.field_u64("section", *section);
            }
            other => {
                obj.field_str("category", other.category());
                obj.field_str("field", missing_dependency_field(other));
            }
        });
    }
}

const ACW_REQUIRED_HUMAN_NEXT_ACTION: &str = "ord proof warrant --run <run_id> --output <path>";

fn human_refusal_next_action(refusal: &PccRefusal) -> &str {
    match refusal.code {
        RefusalCode::AcwRequired => ACW_REQUIRED_HUMAN_NEXT_ACTION,
        _ => refusal.next_action(),
    }
}

fn create_refusal_next_action(refusal: &PccRefusal, path_text: Option<&str>, json: bool) -> String {
    path_text.map_or_else(
        || {
            if json {
                refusal.next_action().to_owned()
            } else {
                human_refusal_next_action(refusal).to_owned()
            }
        },
        |path| {
            format!(
                "reissue the agent change warrant with {path} in its canonical path list, or remove that path from the proposal"
            )
        },
    )
}

/// Formats an `ord proof create` refusal in either JSON or plain human text.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn format_create_refusal(
    refusal: &PccRefusal,
    expected_scope: &[Vec<u8>],
    json: bool,
) -> String {
    format_create_refusal_styled(refusal, expected_scope, json, Style::plain())
}

/// Formats an `ord proof create` refusal in either JSON or human text styled with [`Style`].
pub(crate) fn format_create_refusal_styled(
    refusal: &PccRefusal,
    expected_scope: &[Vec<u8>],
    json: bool,
    style: Style,
) -> String {
    if json {
        let path_text = refusal
            .path
            .as_ref()
            .map(|path| String::from_utf8_lossy(path));
        let next_action = create_refusal_next_action(refusal, path_text.as_deref(), true);
        let write_fields = |obj: &mut JsonObject<'_, String>| {
            obj.field_str("contract", VERIFY_CONTRACT);
            obj.field_bool("accepted", false);
            obj.field_str("status", "refused");
            obj.field_str("code", refusal.code_str());
            obj.field_str("field", refusal.field);
            obj.field_opt_str("path", path_text.as_deref());
            if refusal.code == RefusalCode::AcwScope {
                obj.field_str("rule", "canonical-path-coverage");
                obj.field_array("expected_scope", |arr| {
                    write_sorted_scope(arr, expected_scope);
                });
            }
            obj.field_str("next_action", &next_action);
            obj.field_object("evidence", |ev| {
                write_evidence_map(ev, refusal_evidence_statuses(refusal.field));
            });
            obj.field_array("missing_dependencies", |_| {});
            obj.field_object("resource_budget", write_budget);
            obj.field_null("evaluation_time");
            obj.field_object("input", |inp| write_input(inp, ProofVersion::V1));
            obj.field_opt_u64("offset", refusal.offset.map(|offset| offset as u64));
            obj.field_null("cause");
        };
        if legacy_proof_json() {
            let mut w = JsonWriter::with_capacity(1024);
            w.object(|obj| {
                obj.field_str("schema", REFUSAL_SCHEMA);
                write_fields(obj);
            });
            w.newline();
            return w.into_string();
        }
        let mut message = format!("proof refused: {} at {}", refusal.code_str(), refusal.field);
        if let Some(path) = &path_text {
            let _ = write!(message, " (path: {path})");
        }
        return pqvcs_kernel::json::error_envelope_stream(
            json::SCHEMA,
            "proof create",
            "proof_refused",
            &message,
            1024,
            write_fields,
        );
    }

    let escaped_path = refusal.path.as_deref().map(escape);
    let next_action = create_refusal_next_action(refusal, escaped_path.as_deref(), false);
    let mut out = String::new();
    let _ = write!(
        out,
        "{} {} at {}",
        style.conflict("proof refused:"),
        style.conflict(refusal.code_str()),
        style.header(refusal.field),
    );
    if let Some(path) = &escaped_path {
        let _ = write!(out, " (path: {})", style.path(path));
    }
    out.push('\n');
    if !expected_scope.is_empty() {
        let scope_list: Vec<String> = expected_scope
            .iter()
            .map(|path| style.path(&escape(path)))
            .collect();
        let _ = writeln!(
            out,
            "{} {}",
            style.header("expected scope:"),
            scope_list.join(", ")
        );
    }
    let _ = writeln!(out, "{} {next_action}", style.header("next action:"));
    out
}

/// Wraps a formatted `ord proof create` refusal in [`CliError::ProofCreate`].
pub(crate) fn create_refused(output: String, json: bool) -> CliError {
    CliError::ProofCreate {
        output,
        exit_code: 1,
        to_stderr: json && !legacy_proof_json(),
    }
}

/// Inputs for formatting an accepted `ord proof create` JSON result.
pub(crate) struct CreateAcceptedSummary<'a> {
    pub(crate) human: bool,
    pub(crate) warrant_id: &'a [u8],
    pub(crate) warrant_digest: Option<&'a [u8]>,
    pub(crate) reported_proof_path: &'a str,
    pub(crate) proof_digest: &'a [u8],
    pub(crate) capsule_digest: &'a [u8],
    pub(crate) operation_digest: &'a [u8],
    pub(crate) save_position: u64,
    pub(crate) repository: &'a crate::proof::RepositorySnapshot,
    pub(crate) policy: &'a crate::proof::PolicySnapshot,
}

fn format_digest_slice(bytes: &[u8]) -> String {
    format!("sha384:{}", hex::encode(bytes))
}

/// Formats an `ord proof warrant --json` result.
pub(crate) fn format_warrant_created(
    warrant_id: &[u8],
    warrant_path: &str,
    warnings: &[String],
) -> String {
    json::success_stream("proof warrant", 256, |w| {
        w.object(|obj| {
            obj.field_str("warrant_id", &hex::encode(warrant_id));
            obj.field_str("warrant_path", warrant_path);
            crate::commands::RunContext::write_json_warnings_slice(obj, warnings);
        });
    })
}

/// Formats an accepted `ord proof create --json` result.
pub(crate) fn format_create_accepted(
    summary: &CreateAcceptedSummary<'_>,
    warnings: &[String],
) -> String {
    let write_fields = |obj: &mut JsonObject<'_, String>| {
        obj.field_bool("accepted", true);
        obj.field_str("code", "OK");
        if summary.human {
            obj.field_null("warrant_id");
        } else {
            obj.field_str("warrant_id", &hex::encode(summary.warrant_id));
        }
        match summary.warrant_digest {
            Some(digest) => obj.field_str(
                "warrant_path",
                &format!(".ord/proofs/warrants/{}.acw", hex::encode(digest)),
            ),
            None => obj.field_null("warrant_path"),
        }
        obj.field_str("proof_path", summary.reported_proof_path);
        obj.field_str("proof_digest", &format_digest_slice(summary.proof_digest));
        obj.field_str(
            "capsule_digest",
            &format_digest_slice(summary.capsule_digest),
        );
        obj.field_object("durable_receipt", |dr| {
            dr.field_str("operation_id", &hex::encode(summary.operation_digest));
            dr.field_u64("position", summary.save_position);
        });
        obj.field_object("git_mapping", |gm| {
            gm.field_bool("present", summary.repository.git.present);
            gm.field_str(
                "branch",
                &String::from_utf8_lossy(&summary.repository.git.branch),
            );
        });
        obj.field_object("evidence", |ev| {
            ev.field_object("repository", |repo_ev| {
                repo_ev.field_str("status", "verified");
                repo_ev.field_str(
                    "repository_id",
                    &hex::encode(summary.repository.repository_id),
                );
                repo_ev.field_str(
                    "authoritative_revision",
                    &format_digest_slice(&summary.repository.previous_revision),
                );
                repo_ev.field_str(
                    "authoritative_tree",
                    &format_digest_slice(&summary.repository.previous_tree),
                );
            });
            ev.field_object("proposal", |p| p.field_str("status", "verified"));
            ev.field_object("policy", |pol| {
                pol.field_str("status", "verified");
                pol.field_str("policy_id", &hex::encode(&summary.policy.fields.policy_id));
                pol.field_u64("policy_epoch", summary.policy.fields.epoch);
                pol.field_str(
                    "policy_digest",
                    &format_digest_slice(&summary.policy.fields.policy_digest),
                );
            });
            ev.field_object("warrant", |w_ev| {
                w_ev.field_str("status", "verified");
                if summary.human {
                    w_ev.field_bool("present", false);
                    w_ev.field_str("absence", "explicit_human_device");
                }
            });
            ev.field_object("authorization", |p| p.field_str("status", "verified"));
            ev.field_object("integration", |p| p.field_str("status", "verified"));
            ev.field_object("durability", |p| p.field_str("status", "verified"));
            ev.field_object("publication", |p| p.field_str("status", "verified"));
        });
    };
    if legacy_proof_json() {
        let mut w = JsonWriter::with_capacity(1024);
        w.object(|obj| {
            obj.field_str("schema", CREATE_SCHEMA);
            write_fields(obj);
        });
        w.newline();
        return w.into_string();
    }
    json::success_stream("proof create", 1024, |w| {
        w.object(|obj| {
            write_fields(obj);
            crate::commands::RunContext::write_json_warnings_slice(obj, warnings);
        });
    })
}

/// Formats an accepted `ord proof verify` result in either JSON or plain human text.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn format_verify_accepted(
    digests: &ProofDigests,
    witness_quorum: WitnessQuorumState,
    evaluation_time: Option<u64>,
    version: ProofVersion,
    json: bool,
) -> String {
    format_verify_accepted_styled(
        digests,
        witness_quorum,
        evaluation_time,
        version,
        json,
        Style::plain(),
    )
}

/// Formats an accepted `ord proof verify` result in either JSON or human text styled with [`Style`].
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn format_verify_accepted_styled(
    digests: &ProofDigests,
    witness_quorum: WitnessQuorumState,
    evaluation_time: Option<u64>,
    version: ProofVersion,
    json: bool,
    style: Style,
) -> String {
    format_verify_accepted_with_warnings(
        digests,
        witness_quorum,
        evaluation_time,
        version,
        json,
        style,
        &[],
    )
}

/// Formats an accepted `ord proof verify` result with optional buffered warnings.
pub(crate) fn format_verify_accepted_with_warnings(
    digests: &ProofDigests,
    witness_quorum: WitnessQuorumState,
    evaluation_time: Option<u64>,
    version: ProofVersion,
    json: bool,
    style: Style,
    warnings: &[String],
) -> String {
    if !json {
        return format!("{}\n", style.ok("proof accepted"));
    }
    let write_fields = |obj: &mut JsonObject<'_, String>| {
        obj.field_str("contract", VERIFY_CONTRACT);
        obj.field_bool("accepted", true);
        obj.field_str("status", "accepted");
        obj.field_str("code", "OK");
        obj.field_str(
            "proof_digest",
            &format_digest(&digests.change_proof_envelope),
        );
        obj.field_str("capsule_digest", &format_digest(&digests.capsule));
        obj.field_object("evidence", |ev| write_evidence_map(ev, ["verified"; 8]));
        obj.field_object("verifier_status", |vs| {
            vs.field_str("integrity", "verified");
            vs.field_str("authorization", "verified");
            vs.field_str("witness_quorum", witness_quorum.as_str());
        });
        obj.field_array("missing_dependencies", |_| {});
        obj.field_object("resource_budget", write_budget);
        obj.field_opt_u64("evaluation_time", evaluation_time);
        obj.field_object("input", |inp| write_input(inp, version));
    };
    if legacy_proof_json() {
        let mut w = JsonWriter::with_capacity(1024);
        w.object(|obj| {
            obj.field_str("schema", VERIFY_RESULT_SCHEMA);
            write_fields(obj);
        });
        w.newline();
        return w.into_string();
    }
    json::success_stream("proof verify", 1024, |w| {
        w.object(|obj| {
            write_fields(obj);
            crate::commands::RunContext::write_json_warnings_slice(obj, warnings);
        });
    })
}

/// Formats an `ord proof verify` refusal (including parse failures) in either JSON or plain human text.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn format_verify_refusal(
    refusal: &PccRefusal,
    expected_scope: Option<&[Vec<u8>]>,
    cause: Option<Json>,
    evaluation_time: Option<u64>,
    version: ProofVersion,
    json: bool,
) -> String {
    format_verify_refusal_styled(
        refusal,
        expected_scope,
        cause,
        evaluation_time,
        version,
        json,
        Style::plain(),
    )
}

/// Formats an `ord proof verify` refusal (including parse failures) in either JSON or human text styled with [`Style`].
pub(crate) fn format_verify_refusal_styled(
    refusal: &PccRefusal,
    expected_scope: Option<&[Vec<u8>]>,
    cause: Option<Json>,
    evaluation_time: Option<u64>,
    version: ProofVersion,
    json: bool,
    style: Style,
) -> String {
    format_verify_refusal_with_next_action_styled(
        refusal,
        expected_scope,
        cause,
        evaluation_time,
        version,
        json,
        style,
        None,
    )
}

/// Formats an `ord proof verify` refusal with an optional actionable `next_action` override
/// (for example when signer trust anchors are missing or empty).
#[allow(clippy::too_many_arguments)]
pub(crate) fn format_verify_refusal_with_next_action_styled(
    refusal: &PccRefusal,
    expected_scope: Option<&[Vec<u8>]>,
    cause: Option<Json>,
    evaluation_time: Option<u64>,
    version: ProofVersion,
    json: bool,
    style: Style,
    next_action_override: Option<&str>,
) -> String {
    if json {
        let path_text = refusal.path.as_deref().map(String::from_utf8_lossy);
        let json_next_action = next_action_override.unwrap_or_else(|| refusal.next_action());
        let write_fields = |obj: &mut JsonObject<'_, String>| {
            obj.field_str("contract", VERIFY_CONTRACT);
            obj.field_bool("accepted", false);
            obj.field_str("status", "refused");
            obj.field_str("code", refusal.code_str());
            obj.field_str("field", refusal.field);
            obj.field_opt_str("path", path_text.as_deref());
            if refusal.code == RefusalCode::AcwScope {
                obj.field_str("rule", "canonical-path-coverage");
                obj.field_array("expected_scope", |arr| {
                    write_sorted_scope(arr, expected_scope.unwrap_or(&[]));
                });
            }
            obj.field_str("next_action", json_next_action);
            obj.field_object("evidence", |ev| {
                write_evidence_map(ev, refusal_evidence_statuses(refusal.field));
            });
            obj.field_array("missing_dependencies", |_| {});
            obj.field_object("resource_budget", write_budget);
            obj.field_opt_u64("evaluation_time", evaluation_time);
            obj.field_object("input", |inp| write_input(inp, version));
            obj.field_opt_u64("offset", refusal.offset.map(|offset| offset as u64));
            match cause.as_ref() {
                Some(cause) => obj.field_value("cause", cause),
                None => obj.field_null("cause"),
            }
        };
        if legacy_proof_json() {
            let mut w = JsonWriter::with_capacity(1024);
            w.object(|obj| {
                obj.field_str("schema", REFUSAL_SCHEMA);
                write_fields(obj);
            });
            w.newline();
            return w.into_string();
        }
        let mut message = format!("proof refused: {} at {}", refusal.code_str(), refusal.field);
        if let Some(path) = &path_text {
            let _ = write!(message, " (path: {path})");
        }
        if let Some(hint) = next_action_override {
            let _ = write!(message, " ({hint})");
        }
        return pqvcs_kernel::json::error_envelope_stream(
            json::SCHEMA,
            "proof verify",
            "proof_refused",
            &message,
            1024,
            write_fields,
        );
    }

    let mut out = String::new();
    let _ = write!(
        out,
        "{} {} at {}",
        style.conflict("proof refused:"),
        style.conflict(refusal.code_str()),
        style.header(refusal.field),
    );
    if let Some(path) = &refusal.path {
        let _ = write!(out, " (path: {})", style.path(&escape(path)));
    }
    out.push('\n');
    let _ = writeln!(
        out,
        "{} {}",
        style.header("next action:"),
        next_action_override.unwrap_or_else(|| human_refusal_next_action(refusal)),
    );
    out
}

/// Formats an `ord proof verify` incomplete verdict in either JSON or plain human text.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn format_verify_incomplete(
    incomplete: &IncompleteProof,
    evaluation_time: Option<u64>,
    version: ProofVersion,
    json: bool,
) -> String {
    format_verify_incomplete_styled(incomplete, evaluation_time, version, json, Style::plain())
}

/// Formats an `ord proof verify` incomplete verdict in either JSON or human text styled with [`Style`].
pub(crate) fn format_verify_incomplete_styled(
    incomplete: &IncompleteProof,
    evaluation_time: Option<u64>,
    version: ProofVersion,
    json: bool,
    style: Style,
) -> String {
    if json {
        let (code, field) = incomplete_primary(&incomplete.missing);
        let write_fields = |obj: &mut JsonObject<'_, String>| {
            obj.field_str("contract", VERIFY_CONTRACT);
            obj.field_bool("accepted", false);
            obj.field_str("status", "incomplete");
            obj.field_str("code", code.as_str());
            obj.field_str("field", field);
            obj.field_null("path");
            obj.field_str("next_action", code.next_action());
            obj.field_object("evidence", |ev| write_evidence_map(ev, ["not_checked"; 8]));
            obj.field_array("missing_dependencies", |arr| {
                write_missing(arr, &incomplete.missing);
            });
            obj.field_object("resource_budget", write_budget);
            obj.field_opt_u64("evaluation_time", evaluation_time);
            obj.field_object("input", |inp| write_input(inp, version));
            obj.field_null("offset");
            obj.field_null("cause");
        };
        if legacy_proof_json() {
            let mut w = JsonWriter::with_capacity(1024);
            w.object(|obj| {
                obj.field_str("schema", INCOMPLETE_SCHEMA);
                write_fields(obj);
            });
            w.newline();
            return w.into_string();
        }
        return pqvcs_kernel::json::error_envelope_stream(
            json::SCHEMA,
            "proof verify",
            "proof_incomplete",
            "proof incomplete: supply the missing evidence",
            1024,
            write_fields,
        );
    }

    let mut out = format!(
        "{} supply the missing evidence\n",
        style.warning("proof incomplete:")
    );
    for item in &incomplete.missing {
        match item {
            MissingDependency::Object { field, object_id } => {
                let _ = writeln!(
                    out,
                    "{} {field} ({})",
                    style.warning("missing object:"),
                    style.revision_id_unique(&hex::encode(object_id)),
                );
            }
            MissingDependency::CapsuleSection(section) => {
                let _ = writeln!(
                    out,
                    "{} {section}",
                    style.warning("missing capsule section:"),
                );
            }
            other => {
                let _ = writeln!(
                    out,
                    "{} {}",
                    style.warning("missing dependency:"),
                    other.category(),
                );
            }
        }
    }
    let _ = writeln!(
        out,
        "{} supply the missing evidence via --repo or --object-root",
        style.header("next action:"),
    );
    out
}

/// Wraps a formatted verifier failure in [`CliError::ProofVerify`].
pub(crate) fn verify_error(output: String, exit_code: u8, json: bool) -> CliError {
    CliError::ProofVerify {
        output,
        exit_code,
        to_stderr: json && !legacy_proof_json(),
    }
}

#[cfg(test)]
mod tests;
