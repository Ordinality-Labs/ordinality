//! Text and JSON rendering helpers for `ord hosted` preview and status outputs.

use pqvcs_wire::hosted_enrollment::{EnrollmentPreview, LocalEnrollmentPin, TransferKind};

use crate::json::{JsonObject, JsonSink};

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

pub(super) fn preview_text(preview: &EnrollmentPreview, digest: [u8; 48]) -> String {
    format!(
        "hosted enrollment preview\npreview_digest = {}\nteam = {}\nrepository = {}\nrepository_format = {}\nhash_algorithm = {}\nsignature_profile = {}\nauthority_journal = {}\ntarget_log = {}\ntarget = {}\ntrusted_policy_publisher = {}\nrequested_grants = {}\ntransfer_choices = {}\nevidence_classes = {}\nretention_ms = {}\ncancellation_export_ms = {}\nwitness_roster_digest = {}\n",
        hex::encode(digest),
        hex::encode(preview.scope.team_id),
        hex::encode(preview.scope.repository.repository_id),
        preview.scope.repository.format,
        String::from_utf8_lossy(&preview.scope.repository.hash_algorithm),
        String::from_utf8_lossy(&preview.scope.repository.signature_profile),
        hex::encode(preview.scope.authority_journal_id),
        hex::encode(preview.scope.target_log_id),
        String::from_utf8_lossy(&preview.scope.target),
        hex::encode(preview.trusted_policy_publisher),
        names(&preview.requested_grants, |grant| grant.name()),
        transfer_names(preview).join(","),
        names(&preview.selected_evidence, |class| class.name()),
        preview.retention_terms.retention_ms,
        preview.retention_terms.cancellation_export_ms,
        hex::encode(preview.witness_roster_digest),
    )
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

pub(super) fn status_text(pin: &LocalEnrollmentPin) -> String {
    let policy = pin.active_policy.map_or("none".to_owned(), |policy| {
        format!(
            "policy_id {} epoch {} digest {}",
            hex::encode(policy.policy_id),
            policy.epoch,
            hex::encode(policy.digest)
        )
    });
    format!(
        "hosted enrollment\nenrolled = true\npreview_digest = {}\nteam = {}\nrepository = {}\nsync_enabled = {}\nactive_policy = {}\nlast_sync = {}\n",
        hex::encode(pin.preview_digest),
        hex::encode(pin.preview.scope.team_id),
        hex::encode(pin.preview.scope.repository.repository_id),
        pin.sync_enabled,
        policy,
        pin.last_sync.name(),
    )
}

pub(super) fn write_status_unenrolled_json<S: JsonSink>(w: &mut JsonObject<'_, S>) {
    w.field_bool("enrolled", false);
    w.field_str(
        "next_step",
        "run `ord hosted preview --out <file> ...` to inspect enrollment terms before enrolling",
    );
}

pub(super) fn status_unenrolled_text() -> String {
    "hosted enrollment\nenrolled = false\nnext_step = run `ord hosted preview --out <file> ...` to inspect enrollment terms, then `ord hosted enroll --from-preview <file> --approve-digest <digest>`\n"
        .to_owned()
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
