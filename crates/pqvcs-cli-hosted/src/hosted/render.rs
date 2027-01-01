//! Text and JSON rendering helpers for `ord hosted` preview and status outputs.

use std::fmt::Write as _;

use pqvcs_cli_core::hosted_state::{format_utc_ms, HostedCredentialsSummary};
use pqvcs_wire::hosted_enrollment::{EnrollmentPreview, LocalEnrollmentPin, TransferKind};

use crate::display::escape;
use crate::error::CliError;
use crate::json::{self, JsonObject, JsonSink};
use crate::term::Style;
use crate::RunContext;
use pqvcs_cli_runtime::term::format_duration_ms;

pub(super) fn names<T: Copy>(
    items: impl IntoIterator<Item = T>,
    name: impl Fn(T) -> &'static str,
) -> String {
    items.into_iter().map(name).collect::<Vec<_>>().join(",")
}

pub(super) fn write_preview_json<S: JsonSink>(
    w: &mut JsonObject<'_, S>,
    preview: &EnrollmentPreview,
    digest: [u8; 48],
) {
    w.field_str("schema", "ordinality.hosted-enrollment-preview.v1");
    w.field_str("preview_digest", &hex::encode(digest));
    w.field_str("team", &hex::encode(preview.scope.team_id));
    w.field_str(
        "repository",
        &hex::encode(preview.scope.repository.repository_id),
    );
    w.field_u64("repository_format", preview.scope.repository.format);
    w.field_str(
        "hash_algorithm",
        &String::from_utf8_lossy(&preview.scope.repository.hash_algorithm),
    );
    w.field_str(
        "signature_profile",
        &String::from_utf8_lossy(&preview.scope.repository.signature_profile),
    );
    w.field_str(
        "authority_journal",
        &hex::encode(preview.scope.authority_journal_id),
    );
    w.field_str("target_log", &hex::encode(preview.scope.target_log_id));
    w.field_str("target", &String::from_utf8_lossy(&preview.scope.target));
    w.field_str(
        "trusted_policy_publisher",
        &hex::encode(preview.trusted_policy_publisher),
    );
    w.field_array("requested_grants", |arr| {
        for grant in &preview.requested_grants {
            arr.str(grant.name());
        }
    });
    w.field_array("transfer_choices", |arr| {
        for name in transfer_names(preview) {
            arr.str(name);
        }
    });
    w.field_array("evidence_classes", |arr| {
        for class in &preview.selected_evidence {
            arr.str(class.name());
        }
    });
    w.field_object("retention", |obj| {
        obj.field_u64("retention_ms", preview.retention_terms.retention_ms);
        obj.field_u64(
            "cancellation_export_ms",
            preview.retention_terms.cancellation_export_ms,
        );
    });
    w.field_str(
        "witness_roster_digest",
        &hex::encode(preview.witness_roster_digest),
    );
}

pub(super) fn preview_text(preview: &EnrollmentPreview, digest: [u8; 48], style: Style) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{}", style.header("hosted enrollment preview"));
    let _ = writeln!(
        out,
        "{} = {}",
        style.header("preview_digest"),
        style.revision_id_unique(&hex::encode(digest)),
    );
    let _ = writeln!(
        out,
        "{} = {}",
        style.header("team"),
        hex::encode(preview.scope.team_id),
    );
    let _ = writeln!(
        out,
        "{} = {}",
        style.header("repository"),
        hex::encode(preview.scope.repository.repository_id),
    );
    let _ = writeln!(
        out,
        "{} = {}",
        style.header("repository_format"),
        preview.scope.repository.format,
    );
    let _ = writeln!(
        out,
        "{} = {}",
        style.header("hash_algorithm"),
        escape(&preview.scope.repository.hash_algorithm),
    );
    let _ = writeln!(
        out,
        "{} = {}",
        style.header("signature_profile"),
        escape(&preview.scope.repository.signature_profile),
    );
    let _ = writeln!(
        out,
        "{} = {}",
        style.header("authority_journal"),
        hex::encode(preview.scope.authority_journal_id),
    );
    let _ = writeln!(
        out,
        "{} = {}",
        style.header("target_log"),
        hex::encode(preview.scope.target_log_id),
    );
    let _ = writeln!(
        out,
        "{} = {}",
        style.header("target"),
        style.branch_badge(&escape(&preview.scope.target)),
    );
    let _ = writeln!(
        out,
        "{} = {}",
        style.header("trusted_policy_publisher"),
        hex::encode(preview.trusted_policy_publisher),
    );
    let _ = writeln!(
        out,
        "{} = {}",
        style.header("requested_grants"),
        names(&preview.requested_grants, |grant| grant.name()),
    );
    let _ = writeln!(
        out,
        "{} = {}",
        style.header("transfer_choices"),
        transfer_names(preview).join(","),
    );
    let _ = writeln!(
        out,
        "{} = {}",
        style.header("evidence_classes"),
        names(&preview.selected_evidence, |class| class.name()),
    );
    let retention_ms = preview.retention_terms.retention_ms;
    let _ = writeln!(
        out,
        "{} = {} {}",
        style.header("retention_ms"),
        format_duration_ms(retention_ms),
        style.dim(&format!("({retention_ms} ms)")),
    );
    let cancel_ms = preview.retention_terms.cancellation_export_ms;
    let _ = writeln!(
        out,
        "{} = {} {}",
        style.header("cancellation_export_ms"),
        format_duration_ms(cancel_ms),
        style.dim(&format!("({cancel_ms} ms)")),
    );
    let _ = writeln!(
        out,
        "{} = {}",
        style.header("witness_roster_digest"),
        hex::encode(preview.witness_roster_digest),
    );
    out
}

pub(super) fn write_status_json<S: JsonSink>(w: &mut JsonObject<'_, S>, pin: &LocalEnrollmentPin) {
    w.field_bool("enrolled", true);
    w.field_str("preview_digest", &hex::encode(pin.preview_digest));
    w.field_str("team", &hex::encode(pin.preview.scope.team_id));
    w.field_str(
        "repository",
        &hex::encode(pin.preview.scope.repository.repository_id),
    );
    w.field_bool("sync_enabled", pin.sync_enabled);
    if let Some(policy) = pin.active_policy {
        w.field_object("active_policy", |obj| {
            obj.field_str("policy_id", &hex::encode(policy.policy_id));
            obj.field_u64("epoch", policy.epoch);
            obj.field_str("digest", &hex::encode(policy.digest));
        });
    } else {
        w.field_null("active_policy");
    }
    w.field_str("last_sync", pin.last_sync.name());
}

pub(super) fn write_status_with_credentials_json<S: JsonSink>(
    w: &mut JsonObject<'_, S>,
    pin: &LocalEnrollmentPin,
    creds: &HostedCredentialsSummary,
) {
    write_status_json(w, pin);
    write_credentials_json_fields(w, creds);
}

fn write_credentials_json_fields<S: JsonSink>(
    w: &mut JsonObject<'_, S>,
    creds: &HostedCredentialsSummary,
) {
    w.field_bool("credentials_present", creds.present);
    w.field_opt_str("identity", creds.identity.as_deref());
    match creds.expires_at_ms {
        Some(ms) => {
            w.field_u64("expires_at_ms", ms);
            w.field_str("expires_at", &format_utc_ms(ms));
        }
        None => {
            w.field_null("expires_at_ms");
            w.field_null("expires_at");
        }
    }
    match creds.expired {
        Some(val) => w.field_bool("expired", val),
        None => w.field_null("expired"),
    }
    w.field_opt_str("credentials_error", creds.error.as_deref());
}

pub(super) fn write_enroll_json<S: JsonSink>(
    w: &mut JsonObject<'_, S>,
    pin: &LocalEnrollmentPin,
    outcome: &str,
) {
    write_status_json(w, pin);
    w.field_str("outcome", outcome);
}

pub(super) fn write_unenroll_json<S: JsonSink>(
    w: &mut JsonObject<'_, S>,
    pin: &LocalEnrollmentPin,
    removed_credentials: bool,
    removed_transport_profile: bool,
) {
    w.field_bool("enrolled", false);
    w.field_str("preview_digest", &hex::encode(pin.preview_digest));
    w.field_str("team", &hex::encode(pin.preview.scope.team_id));
    w.field_str(
        "repository",
        &hex::encode(pin.preview.scope.repository.repository_id),
    );
    w.field_bool("sync_enabled", false);
    w.field_bool("removed_credentials", removed_credentials);
    w.field_bool("removed_transport_profile", removed_transport_profile);
}

pub(super) fn write_trust_publisher_json<S: JsonSink>(w: &mut JsonObject<'_, S>, key_id: &str) {
    w.field_str("key_id", key_id);
    w.field_bool("installed", true);
}

pub(super) fn emit_enroll(
    ctx: &RunContext,
    pin: &LocalEnrollmentPin,
    outcome: &str,
    human_status: &str,
) -> Result<(), CliError> {
    if ctx.is_json() {
        json::print_success_stream(ctx, "hosted enroll", |w| {
            w.object(|obj| write_enroll_json(obj, pin, outcome));
        })
    } else {
        ctx.print_human(human_status)
    }
}

pub(super) fn emit_unenroll(
    ctx: &RunContext,
    pin: &LocalEnrollmentPin,
    removed_credentials: bool,
    removed_transport_profile: bool,
) -> Result<(), CliError> {
    if ctx.is_json() {
        json::print_success_stream(ctx, "hosted unenroll", |w| {
            w.object(|obj| {
                write_unenroll_json(obj, pin, removed_credentials, removed_transport_profile);
            });
        })
    } else if removed_credentials || removed_transport_profile {
        ctx.print_human(
            "hosted enrollment and local hosted credentials removed; local policy and proofs unchanged\n",
        )
    } else {
        ctx.print_human("hosted enrollment removed; local policy and proofs unchanged\n")
    }
}

pub(super) fn emit_logout(
    ctx: &RunContext,
    removed_credentials: bool,
    cleared_transport_credentials_path: bool,
) -> Result<(), CliError> {
    if ctx.is_json() {
        json::print_success_stream(ctx, "hosted logout", |w| {
            w.object(|obj| {
                obj.field_bool("logged_out", true);
                obj.field_bool("removed_credentials", removed_credentials);
                obj.field_bool(
                    "cleared_transport_credentials_path",
                    cleared_transport_credentials_path,
                );
            });
        })
    } else if removed_credentials || cleared_transport_credentials_path {
        ctx.print_human("hosted credentials removed\n")
    } else {
        ctx.print_human("already logged out (no local hosted credentials found)\n")
    }
}

pub(super) fn emit_trust_publisher(ctx: &RunContext, key_id_hex: &str) -> Result<(), CliError> {
    if ctx.is_json() {
        json::print_success_stream(ctx, "hosted trust-publisher", |w| {
            w.object(|obj| write_trust_publisher_json(obj, key_id_hex));
        })
    } else {
        ctx.print_human(&format!("trusted publisher key installed: {key_id_hex}\n"))
    }
}

pub(super) fn emit_sync(
    ctx: &RunContext,
    pin: &LocalEnrollmentPin,
    enabled: bool,
) -> Result<(), CliError> {
    if ctx.is_json() {
        let command = if enabled {
            "hosted enable-sync"
        } else {
            "hosted disable-sync"
        };
        json::print_success_stream(ctx, command, |w| {
            w.object(|obj| write_status_json(obj, pin));
        })
    } else if enabled {
        ctx.print_human("hosted sync enabled\n")
    } else {
        ctx.print_human("hosted sync disabled; local policy and proofs unchanged\n")
    }
}

#[cfg(test)]
pub(super) fn status_text(pin: &LocalEnrollmentPin, style: Style) -> String {
    status_text_with_credentials(pin, &HostedCredentialsSummary::absent(), style)
}

pub(super) fn status_text_with_credentials(
    pin: &LocalEnrollmentPin,
    creds: &HostedCredentialsSummary,
    style: Style,
) -> String {
    let policy = pin.active_policy.map_or_else(
        || style.dim("none"),
        |policy| {
            format!(
                "policy_id {} epoch {} digest {}",
                style.revision_id_unique(&hex::encode(policy.policy_id)),
                policy.epoch,
                style.dim(&hex::encode(policy.digest)),
            )
        },
    );
    let sync_enabled = if pin.sync_enabled {
        style.ok("true")
    } else {
        style.warning("false")
    };
    let last_sync_name = pin.last_sync.name();
    let last_sync = match last_sync_name {
        "synced" => style.ok(last_sync_name),
        "never-synced" => style.dim(last_sync_name),
        _ => style.warning(last_sync_name),
    };
    let mut out = String::new();
    let _ = writeln!(out, "{}", style.header("hosted enrollment"));
    let _ = writeln!(out, "{} = {}", style.header("enrolled"), style.ok("true"));
    let _ = writeln!(
        out,
        "{} = {}",
        style.header("preview_digest"),
        style.revision_id_unique(&hex::encode(pin.preview_digest)),
    );
    let _ = writeln!(
        out,
        "{} = {}",
        style.header("team"),
        hex::encode(pin.preview.scope.team_id),
    );
    let _ = writeln!(
        out,
        "{} = {}",
        style.header("repository"),
        hex::encode(pin.preview.scope.repository.repository_id),
    );
    let _ = writeln!(out, "{} = {sync_enabled}", style.header("sync_enabled"));
    let _ = writeln!(out, "{} = {policy}", style.header("active_policy"));
    let _ = writeln!(out, "{} = {last_sync}", style.header("last_sync"));
    append_credentials_text(&mut out, creds, style);
    out
}

pub(super) fn write_status_unenrolled_json<S: JsonSink>(w: &mut JsonObject<'_, S>) {
    write_status_unenrolled_with_credentials_json(w, &HostedCredentialsSummary::absent());
}

pub(super) fn write_status_unenrolled_with_credentials_json<S: JsonSink>(
    w: &mut JsonObject<'_, S>,
    creds: &HostedCredentialsSummary,
) {
    w.field_bool("enrolled", false);
    w.field_str(
        "next_step",
        "run `ord hosted preview --help` to see preview options before enrolling",
    );
    write_credentials_json_fields(w, creds);
}

pub(super) fn status_unenrolled_text(style: Style) -> String {
    status_unenrolled_text_with_credentials(&HostedCredentialsSummary::absent(), style)
}

pub(super) fn status_unenrolled_text_with_credentials(
    creds: &HostedCredentialsSummary,
    style: Style,
) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{}", style.header("hosted enrollment"));
    let _ = writeln!(out, "{} = {}", style.header("enrolled"), style.dim("false"));
    let _ = writeln!(
        out,
        "{} = run `ord hosted preview --help` to see preview options, then `ord hosted enroll --from-preview <file> --approve-digest <digest>`",
        style.header("next_step"),
    );
    if creds.present {
        append_credentials_text(&mut out, creds, style);
    }
    out
}

fn append_credentials_text(out: &mut String, creds: &HostedCredentialsSummary, style: Style) {
    let present_val = if creds.present {
        style.ok("present")
    } else {
        style.dim("absent")
    };
    let _ = writeln!(out, "{} = {present_val}", style.header("credentials"));
    if let Some(identity) = &creds.identity {
        let _ = writeln!(
            out,
            "{} = {}",
            style.header("identity"),
            escape(identity.as_bytes()),
        );
    }
    if let Some(expires_ms) = creds.expires_at_ms {
        let _ = writeln!(
            out,
            "{} = {} {}",
            style.header("credentials_expires_at"),
            format_utc_ms(expires_ms),
            style.dim(&format!("({expires_ms} ms)")),
        );
    }
    if let Some(expired) = creds.expired {
        let expired_val = if expired {
            style.warning("true")
        } else {
            style.ok("false")
        };
        let _ = writeln!(
            out,
            "{} = {expired_val}",
            style.header("credentials_expired")
        );
    }
    if let Some(err) = &creds.error {
        let _ = writeln!(
            out,
            "{} = {}",
            style.header("credentials_error"),
            style.warning(&escape(err.as_bytes())),
        );
    }
}

pub(super) fn transfer_names(preview: &EnrollmentPreview) -> Vec<&'static str> {
    let mut out = Vec::new();
    for (enabled, name) in [
        (
            preview.transfer_choices.policy_distribution,
            TransferKind::PolicyDistribution.name(),
        ),
        (
            preview.transfer_choices.witness_operations,
            TransferKind::WitnessOperations.name(),
        ),
        (
            preview.transfer_choices.evidence_retention,
            TransferKind::EvidenceRetention.name(),
        ),
        (
            preview.transfer_choices.review_sharing,
            TransferKind::ReviewSharing.name(),
        ),
    ] {
        if enabled {
            out.push(name);
        }
    }
    out
}

#[cfg(test)]
mod tests;
