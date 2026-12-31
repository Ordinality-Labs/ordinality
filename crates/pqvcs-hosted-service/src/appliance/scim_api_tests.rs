use std::time::Instant;

use super::iam_types::{
    ApplianceIamState, IssuedUserCredential, ScimUserIdentityIndex, ScimUserRecord,
    DEFAULT_AUDIT_JSONL_REL, IAM_STATE_SCHEMA,
};
use super::scim_api::collect_scim_users_from_state;

fn empty_iam_state() -> ApplianceIamState {
    ApplianceIamState {
        schema: IAM_STATE_SCHEMA.to_owned(),
        team_id_hex: "00".repeat(16),
        service_endpoint: "127.0.0.1:8443".to_owned(),
        service_identity: "appliance.ordinality.local".to_owned(),
        witness_roster_digest_hex: "11".repeat(48),
        next_cert_serial: 1,
        audit_jsonl_file: DEFAULT_AUDIT_JSONL_REL.to_owned(),
        repositories: Vec::new(),
        oidc: None,
        issued_credentials: Vec::new(),
        scim_users: Vec::new(),
        scim_groups: Vec::new(),
        saml: None,
    }
}

fn scim_user(
    id: &str,
    external_id: Option<&str>,
    user_name: &str,
    email: Option<&str>,
) -> ScimUserRecord {
    ScimUserRecord {
        id: id.to_owned(),
        external_id: external_id.map(ToOwned::to_owned),
        user_name: user_name.to_owned(),
        display_name: Some(format!("Display {id}")),
        email: email.map(ToOwned::to_owned),
        active: true,
        created_at_ms: 1_000,
        updated_at_ms: 1_000,
    }
}

fn issued_cred(
    subject: &str,
    email: Option<&str>,
    expires_at_ms: u64,
    revoked: bool,
) -> IssuedUserCredential {
    IssuedUserCredential {
        subject: subject.to_owned(),
        email: email.map(ToOwned::to_owned),
        peer_identity: format!("peer-{subject}"),
        leaf_digest_hex: "aa".repeat(48),
        secret_file: format!("secrets/{subject}.key"),
        grants: vec!["enrolled-reader".to_owned()],
        repository_ids: Vec::new(),
        issued_at_ms: 1_000,
        expires_at_ms,
        revoked,
        revoked_at_ms: revoked.then_some(1_500),
    }
}

#[test]
fn scim_user_identity_index_matches_record_rules_exactly() {
    let users = vec![
        scim_user(
            "usr-CaseId-1",
            Some("Ext-Id-1"),
            "Alice.User@Example.COM",
            Some("Alice.Primary@Example.COM"),
        ),
        scim_user("usr-2", None, "bob.handle", None),
    ];
    let index = ScimUserIdentityIndex::from_records(&users);

    let probe_cases: &[(&str, Option<&str>, bool)] = &[
        // Exact id & external_id matches.
        ("usr-CaseId-1", None, true),
        ("Ext-Id-1", None, true),
        // id & external_id must remain case-sensitive.
        ("usr-caseid-1", None, false),
        ("ext-id-1", None, false),
        // email argument is only checked against user_name and email, never id/external_id.
        ("unmatched-sub", Some("usr-CaseId-1"), false),
        ("unmatched-sub", Some("Ext-Id-1"), false),
        // ASCII case-insensitive user_name & email via subject or email.
        ("alice.user@example.com", None, true),
        ("ALICE.PRIMARY@EXAMPLE.COM", None, true),
        ("unmatched-sub", Some("alice.user@example.com"), true),
        ("unmatched-sub", Some("alice.primary@example.com"), true),
        ("BOB.HANDLE", None, true),
        ("unmatched-sub", Some("BOB.HANDLE"), true),
        // Completely unmatched legacy credential.
        ("legacy-sub-1", Some("legacy@example.com"), false),
    ];

    for &(subject, email, expected) in probe_cases {
        let linear = users.iter().any(|u| u.matches_identity(subject, email));
        let indexed = index.matches_identity(subject, email);
        assert_eq!(
            linear, expected,
            "unexpected linear result for ({subject}, {email:?})"
        );
        assert_eq!(
            indexed, linear,
            "indexed lookup diverged from matches_identity for ({subject}, {email:?})"
        );
    }

    let mut state = empty_iam_state();
    state.scim_users = users;
    state.issued_credentials = vec![
        // Deduped against SCIM users via exact id, exact external_id, and case-insensitive user_name/email.
        issued_cred("usr-CaseId-1", None, 10_000, false),
        issued_cred("Ext-Id-1", None, 10_000, false),
        issued_cred("alice.user@example.com", None, 10_000, false),
        issued_cred(
            "other-sub",
            Some("ALICE.PRIMARY@EXAMPLE.COM"),
            10_000,
            false,
        ),
        // Case-mismatched external_id must NOT match SCIM user -> becomes legacy user.
        issued_cred("ext-id-1", None, 10_000, false),
        // Legacy user with two credentials: first expired without email, second active with email.
        issued_cred("legacy-user", None, 1_500, false),
        issued_cred("legacy-user", Some("legacy@example.com"), 10_000, false),
        // Legacy user with only revoked credential -> active=false.
        issued_cred("legacy-revoked", Some("revoked@example.com"), 10_000, true),
    ];

    let views = collect_scim_users_from_state(&state, 2_000);
    let ids: Vec<&str> = views.iter().map(|v| v.id.as_str()).collect();
    assert_eq!(
        ids,
        vec![
            "ext-id-1",
            "legacy-revoked",
            "legacy-user",
            "usr-2",
            "usr-CaseId-1"
        ]
    );

    let legacy = views
        .iter()
        .find(|v| v.id == "legacy-user")
        .expect("legacy-user view");
    assert!(legacy.active);
    assert_eq!(legacy.email.as_deref(), Some("legacy@example.com"));
    assert_eq!(legacy.user_name, "legacy@example.com");

    let revoked = views
        .iter()
        .find(|v| v.id == "legacy-revoked")
        .expect("legacy-revoked view");
    assert!(!revoked.active);
}

#[test]
fn collect_scim_users_from_state_scales_linearly_on_large_directory() {
    let mut state = empty_iam_state();
    let user_count = 2_000usize;
    let legacy_count = 200usize;

    for i in 0..user_count {
        state.scim_users.push(scim_user(
            &format!("usr-{i:05}"),
            Some(&format!("ext-{i:05}")),
            &format!("User.{i:05}@Example.COM"),
            Some(&format!("Mail.{i:05}@Example.COM")),
        ));
        // Alternate matching by exact id, exact external_id, uppercase userName, uppercase email.
        let cred = match i % 4 {
            0 => issued_cred(&format!("usr-{i:05}"), None, 10_000, false),
            1 => issued_cred(&format!("ext-{i:05}"), None, 10_000, false),
            2 => issued_cred(&format!("USER.{i:05}@EXAMPLE.COM"), None, 10_000, false),
            _ => issued_cred(
                &format!("oidc-sub-{i:05}"),
                Some(&format!("MAIL.{i:05}@EXAMPLE.COM")),
                10_000,
                false,
            ),
        };
        state.issued_credentials.push(cred);
    }
    for i in 0..legacy_count {
        state.issued_credentials.push(issued_cred(
            &format!("legacy-{i:05}"),
            Some(&format!("legacy.{i:05}@example.com")),
            10_000,
            false,
        ));
    }

    let start = Instant::now();
    let views = collect_scim_users_from_state(&state, 2_000);
    let elapsed = start.elapsed();

    assert_eq!(views.len(), user_count + legacy_count);
    assert!(
        views.windows(2).all(|w| w[0].id < w[1].id),
        "views must remain deterministically sorted by id"
    );
    assert!(
        elapsed.as_secs() < 5,
        "indexed collection of {user_count} users + {} credentials took too long: {elapsed:?}",
        state.issued_credentials.len()
    );
}
