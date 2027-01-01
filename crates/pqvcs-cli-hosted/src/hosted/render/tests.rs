use std::collections::BTreeSet;

use pqvcs_wire::hosted_enrollment::{
    EvidenceClass, HostedGrant, HostedPolicyPin, HostedRepositoryIdentity, HostedScope,
    RetentionTerms, SyncHealth, TransferChoices, TransferKind,
};

use super::{
    preview_text, status_text, status_unenrolled_text, EnrollmentPreview, LocalEnrollmentPin, Style,
};
use crate::term::strip_ansi;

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
