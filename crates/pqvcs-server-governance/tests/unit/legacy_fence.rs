use pqvcs_server_error::error::{DomainError, RefusalReason};
use pqvcs_server_identity::authority_event::LegacyCut;

use pqvcs_server_foundation::time::TimeIntervalMs;
use pqvcs_server_governance::legacy_fence::{
    classify_legacy_v1_format, crc32c, decode_action, decode_delegation, decode_identity,
    decode_stored_entry, delegation_covers, hash_width, is_legacy_local_workload, legacy_key_state,
    legacy_key_state_at, legacy_pattern_matches, scan_frames, successful_legacy_status,
    validate_migration, validate_shared_workload_id, verify_historical_chain, LegacyFailureKind,
    LegacyFence, LegacyFenceError, LegacyKeyState, LegacyLogKind, LegacyStoredEntry, LegacyTail,
    LegacyV1Format, MigrationFacts, ACTION_V1_TAG, DELEGATION_V1_TAG, ENVELOPE_V1_TAG,
    IDENTITY_V1_TAG, LOCAL_OP_V1_TAG, STORED_ENTRY_V1_TAG,
};
use pqvcs_server_identity::verify::{AuthorizationStatus, LegacyUnbound, TimeTier, VerifierFlag};
use pqvcs_wire_test_support::rec_codec as e;

// Feature: m4-server-core, Property AT-04/AT-15: legacy v1 verification is historical-only

fn xor_digest(algorithm: &[u8], bytes: &[u8]) -> Option<Vec<u8>> {
    let width = hash_width(algorithm)?;
    let mut out = vec![0u8; width];
    for (i, byte) in bytes.iter().enumerate() {
        let slot = i % width;
        out[slot] ^= byte.wrapping_add(i as u8);
    }
    out[width - 1] ^= bytes.len() as u8;
    Some(out)
}

fn object_list(items: &[Vec<u8>]) -> Vec<u8> {
    e::list(items)
}

fn action_payload(workload: &[u8], run: &[u8], delegation: &[u8], paths: &[&[u8]]) -> Vec<u8> {
    let path_items: Vec<Vec<u8>> = paths.iter().map(|p| e::b(p)).collect();
    let input = e::id384(0x33);
    [
        ACTION_V1_TAG.to_vec(),
        e::sh_strict(),
        e::u(1),
        e::k(0xaa),
        e::b(workload),
        e::b(delegation),
        e::b(run),
        e::b(b"repo-a"),
        object_list(&path_items),
        e::u(0),
        e::b(&[]),
        object_list(&[input]),
        object_list(&[]),
        e::b(&[]),
        e::u(777),
    ]
    .concat()
}

fn strict_key(fill: u8) -> Vec<u8> {
    vec![fill; 2_592]
}

fn scope(repository: &[u8], patterns: &[&[u8]], actions: &[u64]) -> Vec<u8> {
    let pattern_items: Vec<Vec<u8>> = patterns.iter().map(|p| e::b(p)).collect();
    let action_items: Vec<Vec<u8>> = actions.iter().map(|a| e::u(*a)).collect();
    [
        e::b(repository),
        object_list(&pattern_items),
        object_list(&action_items),
    ]
    .concat()
}

fn delegation_payload(workload: &[u8], run: &[u8], not_before: u64, expiry: u64) -> Vec<u8> {
    let scope = scope(b"repo-a", &[b"src/**"], &[1]);
    [
        DELEGATION_V1_TAG.to_vec(),
        e::sh_strict(),
        e::k(0xbb),
        e::b(b"ML-DSA-87"),
        e::b(&strict_key(0xcc)),
        e::b(workload),
        e::b(run),
        object_list(&[scope]),
        e::u(not_before),
        e::u(expiry),
    ]
    .concat()
}

fn identity_payload(kind: u64) -> Vec<u8> {
    let (algorithm, key, retired, compromise_flag, compromise_time) = if kind <= 3 {
        (
            e::b(b"ML-DSA-87"),
            e::b(&strict_key(0xdd)),
            e::b(&[]),
            e::u(0),
            e::u(0),
        )
    } else if kind == 4 {
        (e::b(&[]), e::b(&[]), e::b(&[]), e::u(0), e::u(0))
    } else {
        (e::b(&[]), e::b(&[]), e::b(&[]), e::u(1), e::u(900))
    };
    [
        IDENTITY_V1_TAG.to_vec(),
        e::sh_strict(),
        e::u(kind),
        e::b(b"account-a"),
        e::k(0xdd),
        algorithm,
        key,
        retired,
        compromise_flag,
        compromise_time,
        e::u(777),
    ]
    .concat()
}

fn envelope_bytes(
    index: u64,
    previous: &[u8],
    payload: &[u8],
    signature: &[u8],
    identity_position: u64,
) -> Vec<u8> {
    let entry_id = xor_digest(b"sha384", payload).unwrap();
    let sig_hash = xor_digest(b"sha384", signature).unwrap();
    [
        ENVELOPE_V1_TAG.to_vec(),
        e::u(index),
        e::b(previous),
        e::b(&entry_id),
        e::b(&sig_hash),
        e::u(1_700_000_000_000 + index),
        e::u(identity_position),
        e::b(&[]),
    ]
    .concat()
}

fn stored_parts(
    index: u64,
    previous: &[u8],
    payload: &[u8],
    signature: &[u8],
) -> (LegacyStoredEntry, Vec<u8>, Vec<u8>) {
    let envelope = envelope_bytes(index, previous, payload, signature, index);
    let canonical = [
        STORED_ENTRY_V1_TAG.to_vec(),
        e::b(&envelope),
        e::b(payload),
        e::b(b"ML-DSA-87"),
        e::b(signature),
    ]
    .concat();
    let next = xor_digest(b"sha384", &envelope).unwrap();
    (
        LegacyStoredEntry {
            envelope,
            payload: payload.to_vec(),
            signature_algorithm: b"ML-DSA-87".to_vec(),
            signature: signature.to_vec(),
        },
        canonical,
        next,
    )
}

fn chain(payloads: &[Vec<u8>]) -> (Vec<LegacyStoredEntry>, Vec<Vec<u8>>) {
    let mut previous = vec![0u8; 48];
    let mut entries = Vec::new();
    let mut canonical = Vec::new();
    for (i, payload) in payloads.iter().enumerate() {
        let signature = vec![0x40 + i as u8; 8];
        let (entry, bytes, next) = stored_parts(i as u64, &previous, payload, &signature);
        entries.push(entry);
        canonical.push(bytes);
        previous = next;
    }
    (entries, canonical)
}

fn frame(body: &[u8]) -> Vec<u8> {
    [
        (body.len() as u32).to_be_bytes().to_vec(),
        body.to_vec(),
        crc32c(body).to_be_bytes().to_vec(),
    ]
    .concat()
}

fn cut(size: u64) -> LegacyCut {
    LegacyCut {
        kind: 1,
        log: [0x42; 16],
        size,
        root: (b"sha384".to_vec(), vec![0x33; 48]),
        policy_digest: [0x44; 48],
        checkpoint_digest: [0x55; 48],
        cert_payload_id: [0x66; 48],
    }
}

fn exact_refusal(error: &LegacyFenceError, reason: RefusalReason) {
    assert_eq!(error.domain, DomainError::refused(reason));
}

#[test]
fn positive_historical_v1_frames_chain_key_and_inclusive_grant_verify() {
    assert_eq!(crc32c(b"123456789"), 0xe306_9283);
    let delegation_bytes = delegation_payload(b"local:test", b"run-1", 100, 200);
    let action_bytes = action_payload(b"local:test", b"run-1", b"delegation-entry", &[b"src/a.rs"]);
    let payloads = vec![delegation_bytes.clone(), action_bytes.clone()];
    let (entries, canonical) = chain(&payloads);
    let report =
        verify_historical_chain(&entries, LegacyLogKind::Repository, b"sha384", &xor_digest)
            .unwrap();
    assert_eq!(report.entries_checked, 2);
    assert_eq!(report.root.len(), 48);

    let stream: Vec<u8> = canonical
        .iter()
        .map(|body| frame(body))
        .collect::<Vec<_>>()
        .concat();
    let scan = scan_frames(&stream);
    assert_eq!(scan.tail, LegacyTail::Clean);
    assert_eq!(scan.frames.len(), 2);
    assert_eq!(scan.frames[0].body, canonical[0].as_slice());
    assert_eq!(
        decode_stored_entry(scan.frames[1].body, 1).unwrap(),
        entries[1]
    );

    let delegation = decode_delegation(&delegation_bytes, 0).unwrap();
    let action = decode_action(&action_bytes, 1).unwrap();
    assert!(delegation.is_local());
    assert_eq!(delegation.agent_key.public.len(), 2_592);
    assert_eq!(action.actor, [0xaa; 48]);
    assert!(delegation.window_valid_for_time(100));
    assert!(delegation.window_valid_for_time(200));
    assert!(!delegation.window_valid_for_time(201));
    assert_eq!(delegation_covers(&delegation, &action, 200), Ok(()));
    assert!(matches!(
        delegation_covers(&delegation, &action, 201),
        Err(LegacyFenceError {
            kind: LegacyFailureKind::DelegationNotCovered,
            ..
        })
    ));

    let identity = decode_identity(&identity_payload(1), 0).unwrap();
    assert!(identity.introduces_undated_key());
    assert_eq!(identity.subject, [0xdd; 48]);
    assert_eq!(identity.public_key.as_ref().unwrap().public.len(), 2_592);
    assert_eq!(
        legacy_key_state(Some(2), None, 2),
        LegacyKeyState::NotYetAdded
    );
    assert_eq!(legacy_key_state(Some(2), None, 3), LegacyKeyState::Valid);
    assert_eq!(
        legacy_key_state(Some(2), Some((5, false)), 5),
        LegacyKeyState::Valid
    );
    assert_eq!(
        legacy_key_state(Some(2), Some((5, false)), 6),
        LegacyKeyState::Expired
    );

    let unbound = successful_legacy_status(false, AuthorizationStatus::Authorized);
    assert_eq!(unbound.time_tier, TimeTier::LegacyClaimedTime);
    assert_eq!(unbound.legacy_unbound, LegacyUnbound::Unbound);
    assert!(unbound.flags.contains(&VerifierFlag::LegacyClaimedTime));
    assert!(unbound.flags.contains(&VerifierFlag::LegacyUnbound));
    let bound = successful_legacy_status(true, AuthorizationStatus::Authorized);
    assert_eq!(bound.legacy_unbound, LegacyUnbound::Bound);
    assert!(!bound.flags.contains(&VerifierFlag::LegacyUnbound));
}

#[test]
fn negative_replayed_duplicate_and_tampered_historical_chains_fail() {
    let payload = action_payload(b"device", b"", b"", &[b"src/a.rs"]);
    let (entries, _) = chain(&[payload.clone(), payload]);
    let error =
        verify_historical_chain(&entries, LegacyLogKind::Repository, b"sha384", &xor_digest)
            .unwrap_err();
    assert_eq!(error.kind, LegacyFailureKind::ScopeMismatch);
    assert_eq!(error.position, 1);

    // A correctly chained envelope over bytes that merely start with a v1
    // tag still is not verification: the payload itself must decode.
    let malformed_payload = ACTION_V1_TAG.to_vec();
    let (malformed_entries, _) = chain(&[malformed_payload]);
    let malformed = verify_historical_chain(
        &malformed_entries,
        LegacyLogKind::Repository,
        b"sha384",
        &xor_digest,
    )
    .unwrap_err();
    assert!(matches!(
        malformed.kind,
        LegacyFailureKind::Truncated
            | LegacyFailureKind::Malformed
            | LegacyFailureKind::InvalidValue
    ));
    assert_eq!(malformed.position, 0);

    let payload = action_payload(b"device", b"", b"", &[b"src/a.rs"]);
    let (mut entries, _) = chain(&[payload]);
    entries[0].envelope[20] ^= 1;
    let error =
        verify_historical_chain(&entries, LegacyLogKind::Repository, b"sha384", &xor_digest)
            .unwrap_err();
    assert!(matches!(
        error.kind,
        LegacyFailureKind::Malformed
            | LegacyFailureKind::InvalidValue
            | LegacyFailureKind::UnknownRecord
            | LegacyFailureKind::Truncated
            | LegacyFailureKind::ScopeMismatch
    ));
}

#[test]
fn negative_cutover_replay_inside_cut_and_grace_write_outside_cut_are_exact() {
    let fence = LegacyFence::new(2, vec![cut(2)]).unwrap();
    let payload = action_payload(b"device", b"", b"", &[b"src/a.rs"]);
    let log = [0x42; 16];

    assert_eq!(fence.check_historical(1, &log, 1), Ok(()));
    let replay = fence.refuse_legacy_write(1, &log, 1, &payload).unwrap_err();
    assert_eq!(replay.kind, LegacyFailureKind::LegacyWriteAfterCutover);
    exact_refusal(&replay, RefusalReason::LegacyAuthorityWrite);
    assert_eq!(replay.domain.code(), "ERR_LEGACY_AUTHORITY_WRITE");

    for use_position in [2, 9] {
        let grace = fence
            .refuse_legacy_write(1, &log, use_position, &payload)
            .unwrap_err();
        assert_eq!(grace.kind, LegacyFailureKind::LegacyGracePeriodWrite);
        exact_refusal(&grace, RefusalReason::LegacyGracePeriodWrite);
        assert_eq!(grace.domain.code(), "ERR_LEGACY_GRACE_PERIOD_WRITE");
        let historical = fence.check_historical(1, &log, use_position).unwrap_err();
        assert_eq!(historical.kind, LegacyFailureKind::LegacyGracePeriodWrite);
    }

    let wrong_log = [0x99; 16];
    let no_cut = fence
        .refuse_legacy_write(1, &wrong_log, 0, &payload)
        .unwrap_err();
    assert_eq!(no_cut.kind, LegacyFailureKind::LegacyGracePeriodWrite);
}

fn migration_facts() -> MigrationFacts {
    MigrationFacts {
        fresh_pop_verified: true,
        migration_approved: true,
        v2_grant_present: true,
        undated_legacy_key: false,
        workload_id: b"attempt:00000000000000000000000000000001".to_vec(),
        grant_not_before_ms: 900,
        grant_not_after_ms: 2_000,
        policy_lifetime_cap_ms: 1_000,
    }
}

#[test]
fn positive_v2_migration_requires_pop_grant_and_half_open_covering_window() {
    let acceptance = TimeIntervalMs::new(1_000, 1_010).unwrap();
    assert_eq!(validate_migration(&migration_facts(), acceptance), Ok(()));
}

#[test]
fn negative_migration_missing_evidence_local_label_undated_key_and_edge_window_fail() {
    let acceptance = TimeIntervalMs::new(1_000, 1_010).unwrap();
    for (change, kind, reason) in [
        (
            0,
            LegacyFailureKind::MissingV2ProofOfPossession,
            RefusalReason::MissingV2ProofOfPossession,
        ),
        (
            1,
            LegacyFailureKind::MissingMigrationApproval,
            RefusalReason::MissingMigrationApproval,
        ),
        (
            2,
            LegacyFailureKind::MissingV2Grant,
            RefusalReason::MissingV2Grant,
        ),
        (
            3,
            LegacyFailureKind::UndatedLegacyKey,
            RefusalReason::UndatedLegacyKey,
        ),
    ] {
        let mut facts = migration_facts();
        match change {
            0 => facts.fresh_pop_verified = false,
            1 => facts.migration_approved = false,
            2 => facts.v2_grant_present = false,
            3 => facts.undated_legacy_key = true,
            _ => unreachable!(),
        }
        let error = validate_migration(&facts, acceptance).unwrap_err();
        assert_eq!(error.kind, kind);
        exact_refusal(&error, reason);
    }

    let mut facts = migration_facts();
    facts.workload_id = b"local:test".to_vec();
    let local = validate_migration(&facts, acceptance).unwrap_err();
    assert_eq!(local.kind, LegacyFailureKind::LegacyLocalGrant);
    exact_refusal(&local, RefusalReason::LegacyLocalGrant);
    assert_eq!(
        validate_shared_workload_id(b"attempt:00000000000000000000000000000001", 0),
        Ok(())
    );
    assert_eq!(
        validate_shared_workload_id(b"attempt:00000000000000000000000000000000", 0),
        Ok(())
    );
    assert!(validate_shared_workload_id(b"attempt:ABCDEF0123456789ABCDEF0123456789", 0).is_err());

    // v2 is half-open: an interval ending exactly at notAfter is not covered.
    let mut facts = migration_facts();
    facts.grant_not_before_ms = 900;
    facts.grant_not_after_ms = 1_010;
    let edge = validate_migration(&facts, acceptance).unwrap_err();
    assert_eq!(edge.kind, LegacyFailureKind::InvalidMigrationWindow);

    // notAfter is derived exactly from the acceptance lower bound plus cap.
    let mut facts = migration_facts();
    facts.grant_not_after_ms = 1_999;
    assert_eq!(
        validate_migration(&facts, acceptance).unwrap_err().kind,
        LegacyFailureKind::InvalidMigrationWindow
    );
    let mut facts = migration_facts();
    facts.grant_not_after_ms = 2_001;
    assert_eq!(
        validate_migration(&facts, acceptance).unwrap_err().kind,
        LegacyFailureKind::InvalidMigrationWindow
    );

    // The prospective derivation uses checked arithmetic.
    let far = TimeIntervalMs::new(u64::MAX - 5, u64::MAX - 1).unwrap();
    let mut facts = migration_facts();
    facts.grant_not_before_ms = 0;
    facts.grant_not_after_ms = u64::MAX;
    assert_eq!(
        validate_migration(&facts, far).unwrap_err().kind,
        LegacyFailureKind::InvalidMigrationWindow
    );
}

#[test]
fn legacy_path_matching_and_frame_tail_rules_are_original() {
    assert!(legacy_pattern_matches(b"src/**", b"src/a/b.rs"));
    assert!(legacy_pattern_matches(b"src/**", b"src"));
    assert!(legacy_pattern_matches(b"src/*.rs", b"src/a.rs"));
    assert!(!legacy_pattern_matches(b"src/*.rs", b"src/a/b.rs"));
    assert!(legacy_pattern_matches(b"**/README.md", b"a/b/README.md"));
    assert!(!legacy_pattern_matches(b"**/*.md", b"a/README.rst"));
    assert!(is_legacy_local_workload(b"local:ci"));
    assert_eq!(
        classify_legacy_v1_format(LOCAL_OP_V1_TAG),
        Some(LegacyV1Format::LocalOperation)
    );
    assert_eq!(
        classify_legacy_v1_format(b"pqvcs/repo-binding/v1\0rest"),
        None
    );
    assert_eq!(
        legacy_key_state_at(Some(2), Some(4), Some(5), 6),
        LegacyKeyState::Revoked
    );

    let payload = action_payload(b"device", b"", b"", &[b"src/a.rs"]);
    let (_, canonical) = chain(&[payload]);
    let mut incomplete = frame(&canonical[0]);
    incomplete.extend_from_slice(&[0, 0, 0]);
    assert!(matches!(
        scan_frames(&incomplete).tail,
        LegacyTail::Unacknowledged { .. }
    ));

    let mut corrupt = frame(&canonical[0]);
    corrupt.extend_from_slice(&frame(b"good"));
    let corrupt_at = corrupt.len() - 1;
    corrupt[corrupt_at] ^= 1;
    corrupt.extend_from_slice(b"nonzero trailing bytes");
    assert!(matches!(
        scan_frames(&corrupt).tail,
        LegacyTail::Corrupt { index: 1, .. }
    ));
}
