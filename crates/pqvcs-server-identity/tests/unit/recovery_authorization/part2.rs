use super::*;

#[test]
fn redemption_reuses_exact_prior_lineage_key_and_stop_generation() {
    let rows = vec![recovery_row(0x22, 0x44, 3, 1)];
    let mut fixture = PersonalFixture::positive_with_rows(&rows);
    fixture.lineages.insert(
        [0x22; 16],
        pqvcs_server_identity::recovery_claim::LineageInfo {
            current_key: [0x44; 48],
            stop_gen: 3,
            expired: false,
            removed: false,
            activated: true,
        },
    );
    fixture.used_lineages.insert([0x22; 16]);
    let tx = decode_tx(&fixture.bytes);
    let evidence_scope = scope();
    let signatures = fixture.good_signatures(&evidence_scope);
    let admins = [];
    let factors = [];
    let accounts = [];
    let keys = [];
    let typed_keys = [];
    let out = authorize_recovery(
        personal_input(
            &fixture,
            &tx,
            fixture.prestate(4, &factors, &admins),
            &signatures,
            no_exclusions(&accounts, &keys, &typed_keys),
        ),
        &derive_key,
    )
    .expect("exact prior row state authorizes");
    assert_eq!(out.redemption_plan.revoked_lineages, vec![[0x22; 16]]);
    assert_eq!(out.redemption_plan.new_counter, 5);

    let mut stale_fixture = PersonalFixture::positive_with_rows(&rows);
    stale_fixture.lineages.insert(
        [0x22; 16],
        pqvcs_server_identity::recovery_claim::LineageInfo {
            current_key: [0x44; 48],
            stop_gen: 4,
            expired: false,
            removed: false,
            activated: true,
        },
    );
    stale_fixture.used_lineages.insert([0x22; 16]);
    assert_kind(
        authorize_recovery(
            personal_input(
                &stale_fixture,
                &tx,
                stale_fixture.prestate(4, &factors, &admins),
                &signatures,
                no_exclusions(&accounts, &keys, &typed_keys),
            ),
            &derive_key,
        ),
        RecoveryAuthorizationErrorKind::Redemption(
            pqvcs_server_identity::recovery_claim::ClaimError::StaleStopGeneration,
        ),
    );
}

#[test]
fn counter_consumption_never_wraps() {
    let fixture = PersonalFixture::new(7, u64::MAX, strict_typed(0x31));
    let tx = decode_tx(&fixture.bytes);
    let evidence_scope = scope();
    let signatures = fixture.good_signatures(&evidence_scope);
    let admins = [];
    let factors = [];
    let accounts = [];
    let keys = [];
    let typed_keys = [];
    let input = personal_input(
        &fixture,
        &tx,
        fixture.prestate(u64::MAX, &factors, &admins),
        &signatures,
        no_exclusions(&accounts, &keys, &typed_keys),
    );
    assert_kind(
        authorize_recovery(input, &derive_key),
        RecoveryAuthorizationErrorKind::Redemption(
            pqvcs_server_identity::recovery_claim::ClaimError::CounterOverflow,
        ),
    );
}
