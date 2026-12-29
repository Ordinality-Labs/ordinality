//! JSON rendering for `ord provenance` under the `ordinality.cli.v1` schema.

use std::collections::BTreeSet;

use super::log::{hex_prefix, HEX_PREFIX, RUN_PREFIX};
use super::provenance::{ProvenanceReport, RevisionInfo, ADVISORY_NOTE};
use crate::display::escape_cow;
use crate::json::{JsonArray, JsonObject, JsonSink};

fn write_revisions_json<S: JsonSink>(arr: &mut JsonArray<'_, S>, revisions: &[RevisionInfo]) {
    for rev in revisions {
        arr.object(|obj| {
            obj.field_str("change_id_prefix", &rev.change_id_prefix);
            obj.field_str("revision_prefix", &rev.revision_prefix);
            obj.field_str("revision_id", &rev.revision_id);
            obj.field_str("description", &escape_cow(&rev.description));
        });
    }
}

fn write_paths_json<S: JsonSink>(arr: &mut JsonArray<'_, S>, paths: &BTreeSet<Vec<u8>>) {
    for path in paths {
        arr.str(&escape_cow(path));
    }
}

fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap_or(u64::MAX)
}

/// Writes a [`ProvenanceReport`] into a JSON object under the `ordinality.cli.v1` schema.
pub fn write_report_json<S: JsonSink>(w: &mut JsonObject<'_, S>, report: &ProvenanceReport) {
    w.field_str("revset", &escape_cow(report.revset.as_bytes()));
    w.field_object("verification", |obj| {
        obj.field_str("status", "verified");
        obj.field_u64("operations", report.verification.operations);
        obj.field_u64("signers", to_u64(report.verification.signers.len()));
        obj.field_u64("objects", report.verification.objects);
        obj.field_u64("unknown_kind_objects", report.verification.not_decoded);
        obj.field_u64(
            "unrecovered_tail_bytes",
            report.verification.report.unrecovered_tail_bytes,
        );
    });
    w.field_array("warnings", |arr| {
        for warning in &report.warnings {
            arr.str(warning);
        }
    });
    w.field_str("advisory_note", ADVISORY_NOTE);
    w.field_object("summary", |obj| {
        obj.field_u64("total_revisions", to_u64(report.total_revisions()));
        obj.field_u64("human_revisions", to_u64(report.human_revision_count()));
        obj.field_u64("agent_revisions", to_u64(report.agent_revision_count()));
        obj.field_u64("human_signers", to_u64(report.human_signers.len()));
        obj.field_u64("agent_runs", to_u64(report.agent_runs.len()));
    });
    w.field_array("human_signers", |arr| {
        for group in &report.human_signers {
            arr.object(|obj| {
                obj.field_str("key_id", &hex::encode(group.key_id.as_bytes()));
                obj.field_str(
                    "key_id_prefix",
                    &hex_prefix(group.key_id.as_bytes(), HEX_PREFIX),
                );
                obj.field_bool("is_local_device", group.is_you);
                obj.field_opt_str("label", group.label.as_deref());
                obj.field_bool("trusted", group.trusted);
                obj.field_bool("revoked", group.revoked);
                obj.field_opt_str("revocation_reason", group.revocation_reason.as_deref());
                obj.field_str("trust_status", group.trust_status());
                obj.field_u64("revision_count", to_u64(group.revisions.len()));
                obj.field_array("changed_files", |files| {
                    write_paths_json(files, &group.changed_files);
                });
                obj.field_array("revisions", |revs| {
                    write_revisions_json(revs, &group.revisions);
                });
            });
        }
    });
    w.field_array("agent_runs", |arr| {
        for group in &report.agent_runs {
            arr.object(|obj| {
                obj.field_str("run_id", &hex::encode(&group.run_id));
                obj.field_str("run_id_prefix", &hex_prefix(&group.run_id, RUN_PREFIX));
                obj.field_str("key_id", &hex::encode(group.key_id.as_bytes()));
                obj.field_str(
                    "key_id_prefix",
                    &hex_prefix(group.key_id.as_bytes(), HEX_PREFIX),
                );
                match group.workload.as_deref() {
                    Some(workload) => obj.field_str("workload", &escape_cow(workload)),
                    None => obj.field_null("workload"),
                }
                obj.field_object("delegator", |del| {
                    if let Some(dk) = &group.delegator.key_id {
                        del.field_str("key_id", &hex::encode(dk.as_bytes()));
                        del.field_str("key_id_prefix", &hex_prefix(dk.as_bytes(), HEX_PREFIX));
                    } else {
                        del.field_null("key_id");
                        del.field_null("key_id_prefix");
                    }
                    del.field_opt_str("label", group.delegator.label.as_deref());
                    del.field_bool("trusted", group.delegator.trusted);
                    del.field_bool("revoked", group.delegator.revoked);
                    del.field_opt_str(
                        "revocation_reason",
                        group.delegator.revocation_reason.as_deref(),
                    );
                    del.field_str("trust_status", group.delegator.trust_status());
                });
                obj.field_u64("revision_count", to_u64(group.revisions.len()));
                obj.field_array("changed_files", |files| {
                    write_paths_json(files, &group.changed_files);
                });
                obj.field_array("revisions", |revs| {
                    write_revisions_json(revs, &group.revisions);
                });
            });
        }
    });
}
