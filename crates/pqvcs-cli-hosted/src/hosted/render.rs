//! Human-readable styled renderers for `ord hosted preview` and `ord hosted status`.

use std::fmt::Write as _;

use pqvcs_wire::hosted_enrollment::{EnrollmentPreview, LocalEnrollmentPin};

use super::{names, transfer_names};
use crate::display::escape;
use crate::term::Style;
use pqvcs_cli_runtime::term::format_duration_ms;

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

pub(super) fn status_text(pin: &LocalEnrollmentPin, style: Style) -> String {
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
    out
}

pub(super) fn status_unenrolled_text(style: Style) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{}", style.header("hosted enrollment"));
    let _ = writeln!(out, "{} = {}", style.header("enrolled"), style.dim("false"));
    let _ = writeln!(
        out,
        "{} = run `ord hosted preview --out <file> ...` to inspect enrollment terms, then `ord hosted enroll --from-preview <file> --approve-digest <digest>`",
        style.header("next_step"),
    );
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use pqvcs_wire::hosted_enrollment::{
        EvidenceClass, HostedGrant, HostedPolicyPin, HostedRepositoryIdentity, HostedScope,
        RetentionTerms, SyncHealth, TransferChoices, TransferKind,
    };

    use super::*;

    fn strip_ansi(s: &str) -> String {
        let mut out = String::with_capacity(s.len());
        let mut bytes = s.bytes().peekable();
        while let Some(b) = bytes.next() {
            if b == 0x1b && bytes.peek() == Some(&b'[') {
                bytes.next();
                for c in bytes.by_ref() {
                    if (0x40..=0x7e).contains(&c) {
                        break;
                    }
                }
            } else {
                out.push(b as char);
            }
        }
        out
    }

    fn sample_preview(target: Vec<u8>) -> EnrollmentPreview {
        let identity = HostedRepositoryIdentity::new(
            [9; 16],
            1,
            b"sha384".to_vec(),
            b"pqvcs-profile-default-v1".to_vec(),
        )
        .unwrap();
        let scope = HostedScope::new([1; 16], identity, [2; 16], [3; 16], target).unwrap();
        EnrollmentPreview::new(
            scope,
            [4; 48],
            BTreeSet::from([HostedGrant::EnrolledReader]),
            TransferChoices::none().with(TransferKind::PolicyDistribution),
            BTreeSet::from([EvidenceClass::PolicyReleases]),
            RetentionTerms {
                retention_ms: 30_000,
                cancellation_export_ms: 5_000,
            },
            [5; 48],
        )
        .unwrap()
    }

    #[test]
    fn preview_text_formats_durations_preserves_full_digest_escapes_utf8_and_matches_strip_ansi() {
        let preview = sample_preview(b"refs/heads/\x1b[31mmain".to_vec());
        let digest = preview.digest().unwrap();
        let plain = preview_text(&preview, digest, Style::plain());
        let colored = preview_text(&preview, digest, Style::colored());
        assert!(!plain.contains('\x1b'));
        assert!(colored.contains('\x1b'));
        assert_eq!(strip_ansi(&colored), plain);
        assert!(plain.contains(&format!("preview_digest = {}\n", hex::encode(digest))));
        assert!(plain.contains("target = refs/heads/\\x1b[31mmain\n"));
        assert!(plain.contains("retention_ms = 30s (30000 ms)\n"));
        assert!(plain.contains("cancellation_export_ms = 5s (5000 ms)\n"));
    }

    #[test]
    fn status_and_unenrolled_text_preserve_strip_ansi_parity() {
        let preview = sample_preview(b"refs/heads/main".to_vec());
        let digest = preview.digest().unwrap();
        let mut pin = LocalEnrollmentPin::approve(preview, digest).unwrap();
        pin.activate_policy(HostedPolicyPin {
            policy_id: [8; 48],
            epoch: 3,
            digest: [42; 48],
        })
        .unwrap();
        pin.record_sync_health(SyncHealth::Synced);
        let plain = status_text(&pin, Style::plain());
        let colored = status_text(&pin, Style::colored());
        assert!(!plain.contains('\x1b'));
        assert!(colored.contains('\x1b'));
        assert_eq!(strip_ansi(&colored), plain);

        let unenrolled_plain = status_unenrolled_text(Style::plain());
        let unenrolled_colored = status_unenrolled_text(Style::colored());
        assert!(!unenrolled_plain.contains('\x1b'));
        assert!(unenrolled_colored.contains('\x1b'));
        assert_eq!(strip_ansi(&unenrolled_colored), unenrolled_plain);
    }
}
