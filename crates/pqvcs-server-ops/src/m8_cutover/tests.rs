use super::*;
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::{put_b, Ctx, SignedHeader, TypedId};
use pqvcs_wire::roster_transition::RosterTransition;
use pqvcs_wire::signer_roster::Operator;
use pqvcs_wire_test_support::rec_codec as e;

const DOMAIN: [u8; 16] = [1; 16];
const JOURNAL: [u8; 16] = [2; 16];
const REPO: [u8; 16] = [3; 16];
const TEAM: [u8; 16] = [9; 16];
const LOG: [u8; 16] = [7; 16];
const TARGET: &[u8] = b"target-alpha";
const ORIGIN: &[u8] = b"log.example/roster";
const SIGNER: [u8; 48] = [77; 48];
const POLICY_ID: [u8; 48] = [31; 48];

fn strict_pk(fill: u8) -> Vec<u8> {
    [e::b(b"ML-DSA-87"), e::b(&vec![fill; 2592])].concat()
}

fn composite_pk(pq: u8, traditional: u8) -> Vec<u8> {
    let public = [vec![pq; 2592], vec![traditional; 97]].concat();
    [e::b(b"id-MLDSA87-ECDSA-P384-SHA512"), e::b(&public)].concat()
}

fn operator(id: u8, strict_fill: u8, monitor: Vec<u8>) -> Operator {
    Operator {
        id: [id; 16],
        note_keys: vec![vec![id, 0xaa]],
        strict_pk: Some(strict_pk(strict_fill)),
        monitor_pk: monitor,
    }
}

fn roster(epoch: u64) -> Roster {
    let rotating = u8::try_from(epoch % 200).unwrap() + 20;
    Roster {
        log: LOG,
        origin: ORIGIN.to_vec(),
        epoch,
        f: 1,
        q: 3,
        operators: vec![
            operator(1, 1, composite_pk(11, 12)),
            operator(2, 2, composite_pk(13, 14)),
            operator(3, 3, strict_pk(15)),
            operator(4, rotating, composite_pk(16, 17)),
        ],
    }
}

fn scope() -> RosterEpochScope {
    RosterEpochScope {
        authority_domain: DOMAIN,
        journal: JOURNAL,
        repository: REPO,
        team: TEAM,
        target: TARGET.to_vec(),
        publication_log: LOG,
        origin: ORIGIN.to_vec(),
    }
}

fn policy(epoch: u64) -> RosterPolicyPin {
    let fill = u8::try_from(epoch % 200).unwrap() + 40;
    RosterPolicyPin {
        policy_id: POLICY_ID,
        digest: [fill; 48],
        epoch,
    }
}

fn strict_profile() -> ProfilePin {
    ProfilePin::new(Profile::Strict, ALG_STRICT.to_vec(), vec![SIGNER]).unwrap()
}

fn default_profile() -> ProfilePin {
    ProfilePin::new(
        Profile::Default,
        ALG_COMPOSITE_RFC.to_vec(),
        vec![[0xf5; 48], [0xae; 48]],
    )
    .unwrap()
}

fn genesis_path() -> TransitionPathState {
    let roster_bytes = roster(0).encode().unwrap();
    TransitionPathState::genesis_from_roster(&roster_bytes, scope(), policy(7), strict_profile())
        .unwrap()
}

fn header() -> SignedHeader {
    SignedHeader {
        profile: Profile::Strict,
        algorithm: ALG_STRICT.to_vec(),
        key_ids: vec![SIGNER],
        profile_offset: 0,
    }
}

fn root(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    }
}

fn build_transition(path: &TransitionPathState) -> RosterTransition {
    let from_epoch = path.current_roster_epoch();
    let to_epoch = from_epoch + 1;
    let next_roster_bytes = roster(to_epoch).encode().unwrap();
    let cut_size = from_epoch + 11;
    RosterTransition {
        header: header(),
        ctx: Ctx {
            domain: DOMAIN,
            journal: JOURNAL,
            repo: Some(REPO),
            target_log: LOG,
            policy_epoch: 7 + to_epoch,
        },
        team: TEAM,
        target: TARGET.to_vec(),
        publication_log: LOG,
        origin: ORIGIN.to_vec(),
        prior_policy_digest: path.current_policy().digest,
        from_epoch,
        from_roster: path.current_roster_digest(),
        previous_transition: path.current_transition_id(),
        to_epoch,
        to_roster: sha384(&next_roster_bytes),
        next_roster_bytes,
        last_old_size: cut_size,
        last_old_root: root(90 + u8::try_from(from_epoch % 20).unwrap()),
        last_old_receipt: [80 + u8::try_from(from_epoch % 20).unwrap(); 48],
    }
}

fn frame_package(transition: &RosterTransition, evidence_len: usize) -> Vec<u8> {
    let payload = transition.encode().unwrap();
    let mut out = Vec::new();
    put_b(&mut out, &payload).unwrap();
    put_b(&mut out, ALG_STRICT).unwrap();
    put_b(&mut out, b"valid signature").unwrap();
    put_b(&mut out, &vec![0x42; evidence_len]).unwrap();
    put_b(&mut out, b"policy").unwrap();
    out
}

fn next_link(path: &TransitionPathState) -> TransitionLink {
    let transition = build_transition(path);
    let package = frame_package(&transition, 9);
    TransitionLink::from_canonical_package(
        &package,
        policy(7 + transition.to_epoch),
        strict_profile(),
    )
    .unwrap()
}

fn append_link(path: &mut TransitionPathState) {
    let link = next_link(path);
    path.record_verified_transition(link).unwrap();
}

fn unit(profile: ProfilePin) -> CompatibilityUnitPin {
    let entries = CompatibilityCapability::ALL
        .iter()
        .enumerate()
        .map(|(index, capability)| (*capability, [10 + index as u8; 48]))
        .collect::<Vec<_>>();
    CompatibilityUnitPin::new(profile, &entries).unwrap()
}

fn inventory() -> RolloutInventory {
    RolloutInventory::new(vec![
        InventoryEntry {
            instance: [1; 16],
            role: PeerRole::Reader,
        },
        InventoryEntry {
            instance: [2; 16],
            role: PeerRole::Writer,
        },
        InventoryEntry {
            instance: [3; 16],
            role: PeerRole::Worker,
        },
        InventoryEntry {
            instance: [4; 16],
            role: PeerRole::RecoveryImage,
        },
        InventoryEntry {
            instance: [5; 16],
            role: PeerRole::Operator,
        },
    ])
    .unwrap()
}

fn all_capabilities() -> BTreeSet<CompatibilityCapability> {
    CompatibilityCapability::ALL.iter().copied().collect()
}

fn capability_digests() -> BTreeMap<CompatibilityCapability, [u8; 48]> {
    CompatibilityCapability::ALL
        .iter()
        .enumerate()
        .map(|(index, capability)| (*capability, [10 + index as u8; 48]))
        .collect()
}

fn capability_digests_without(
    missing: CompatibilityCapability,
) -> BTreeMap<CompatibilityCapability, [u8; 48]> {
    let mut digests = capability_digests();
    digests.remove(&missing);
    digests
}

fn report(instance: u8, role: PeerRole, profile: ProfilePin) -> PeerCapabilityReport {
    let sequence = match role {
        PeerRole::Reader => 10,
        PeerRole::Writer => 20,
        PeerRole::Worker => 30,
        PeerRole::RecoveryImage => 40,
        PeerRole::Operator => 50,
    };
    PeerCapabilityReport::new(
        [instance; 16],
        all_capabilities(),
        capability_digests(),
        profile,
        sequence,
        false,
    )
    .unwrap()
}

fn full_readiness(profile: ProfilePin) -> ShadowReadiness {
    ShadowReadiness::new(
        vec![
            report(1, PeerRole::Reader, profile.clone()),
            report(2, PeerRole::Writer, profile.clone()),
            report(3, PeerRole::Worker, profile.clone()),
            report(4, PeerRole::RecoveryImage, profile.clone()),
            report(5, PeerRole::Operator, profile),
        ],
        true,
        Some(ShadowControlComparison::new(ShadowControlOutcome::Matching, [99; 48]).unwrap()),
    )
    .unwrap()
}

fn cutover_plan(review_fill: u8) -> CutoverPlan {
    CutoverPlan::new(
        unit(strict_profile()),
        ShadowWindow::new(1_000, 1_000 + M8_SHADOW_WINDOW_MAX_MS).unwrap(),
        inventory(),
        PROTECTED_WRITER_VERSION,
        [review_fill; 48],
    )
    .unwrap()
}

fn history_floor(strict_native_heads: bool) -> HistoryRetentionFloor {
    HistoryRetentionFloor {
        oldest_policy_epoch: 0,
        oldest_roster_epoch: 0,
        oldest_receipt_sequence: 0,
        strict_native_heads_required: strict_native_heads,
        dependency_kinds: HistoryRetentionFloor::required_dependency_kinds(strict_native_heads),
        export_closure_digest: [77; 48],
        requires_private_key: false,
    }
}

fn prepared_state() -> (CutoverDurableState, ShadowReadiness, TransitionPathState) {
    let mut state = CutoverDurableState::new();
    let readiness = full_readiness(strict_profile());
    let plan = cutover_plan(88);
    state.open_shadow(plan, &readiness, 1_000).unwrap();
    state
        .fence_target_for_activation(&readiness, 1_500)
        .unwrap();
    let mut path = genesis_path();
    append_link(&mut path);
    append_link(&mut path);
    (state, readiness, path)
}

fn overlap_for(path: &TransitionPathState) -> CheckpointOverlapProof {
    CheckpointOverlapProof {
        prior_anchor_outcome_digest: path.current_outcome_digest(),
        checkpoint_outcome_digest: path.current_outcome_digest(),
        prior_anchor_export_digest: [201; 48],
        checkpoint_export_digest: [202; 48],
        retained_history_digest: path.retained_history_digest(),
    }
}

#[test]
fn m8_cutover_transition_path_bound_checkpoint_overlap_and_reanchor() {
    let mut path = genesis_path();
    for _ in 0..MAX_TRANSITIONS_PER_PATH {
        append_link(&mut path);
    }
    assert_eq!(path.verification_path_len(), 64);
    assert_eq!(path.current_roster_epoch(), 64);

    let refused = next_link(&path);
    let before = path.clone();
    let error = path.record_verified_transition(refused).unwrap_err();
    assert_eq!(error, CutoverError::TransitionChainBound { index: 64 });
    assert_eq!(error.code(), "ERR_TRANSITION_CHAIN_BOUND");
    assert_eq!(path, before);

    let checkpoint = path.checkpoint_pin().unwrap();
    let overlap = overlap_for(&path);
    let verifier = |pin: &TransitionCheckpoint, evidence: &[u8]| {
        evidence == b"checkpoint authority" && nonzero48(&pin.last_transition)
    };
    let installed = path
        .install_checkpoint(&checkpoint, b"checkpoint authority", &verifier, &overlap)
        .unwrap();
    let receipt = path.reanchor(&installed).unwrap();
    assert!(!receipt.inert);
    assert_eq!(receipt.retained_prefixes, 1);
    assert_eq!(path.verification_path_len(), 0);
    assert_eq!(path.retained_prefix_count(), 1);
    assert!(path.history_is_complete_from_genesis());

    let retry = path.reanchor(&installed).unwrap();
    assert!(retry.inert);
    assert_eq!(path.retained_prefix_count(), 1);

    append_link(&mut path);
    assert_eq!(path.verification_path_len(), 1);
    assert_eq!(path.current_roster_epoch(), 65);
    assert!(path.history_is_complete_from_genesis());

    let second_checkpoint = path.checkpoint_pin().unwrap();
    let second_overlap = overlap_for(&path);
    let second_installed = path
        .install_checkpoint(
            &second_checkpoint,
            b"checkpoint authority",
            &verifier,
            &second_overlap,
        )
        .unwrap();
    let second_receipt = path.reanchor(&second_installed).unwrap();
    assert!(!second_receipt.inert);
    assert_eq!(second_receipt.retained_prefixes, 2);
    append_link(&mut path);
    assert_eq!(path.current_roster_epoch(), 66);
    assert_eq!(path.verification_path_len(), 1);
    assert_eq!(path.retained_prefix_count(), 2);
    assert!(path.history_is_complete_from_genesis());
}

#[test]
fn m8_cutover_checkpoint_requires_authority_overlap_and_history() {
    let mut path = genesis_path();
    append_link(&mut path);
    append_link(&mut path);
    let checkpoint = path.checkpoint_pin().unwrap();
    let overlap = overlap_for(&path);
    let accept = |_pin: &TransitionCheckpoint, evidence: &[u8]| evidence == b"authority";
    let reject = |_pin: &TransitionCheckpoint, _evidence: &[u8]| false;

    assert_eq!(
        path.install_checkpoint(&checkpoint, b"authority", &reject, &overlap)
            .unwrap_err(),
        CutoverError::CheckpointAuthorityInvalid
    );
    assert_eq!(
        path.install_checkpoint(&checkpoint, b"", &accept, &overlap)
            .unwrap_err(),
        CutoverError::CheckpointAuthorityInvalid
    );

    let mut bad_overlap = overlap.clone();
    bad_overlap.checkpoint_outcome_digest = [1; 48];
    assert_eq!(
        path.install_checkpoint(&checkpoint, b"authority", &accept, &bad_overlap)
            .unwrap_err(),
        CutoverError::CheckpointOverlapMismatch("outcome-digest")
    );

    let mut truncated_overlap = overlap.clone();
    truncated_overlap.retained_history_digest = [2; 48];
    assert_eq!(
        path.install_checkpoint(&checkpoint, b"authority", &accept, &truncated_overlap)
            .unwrap_err(),
        CutoverError::CheckpointOverlapMismatch("retained-history")
    );

    let mut wrong_checkpoint = checkpoint.clone();
    wrong_checkpoint.roster_digest = [3; 48];
    assert_eq!(
        path.install_checkpoint(&wrong_checkpoint, b"authority", &accept, &overlap)
            .unwrap_err(),
        CutoverError::CheckpointOverlapMismatch("roster-digest")
    );
}

#[test]
fn m8_cutover_candidate_transition_package_ceiling_boundaries() {
    let path = genesis_path();
    let transition = build_transition(&path);
    let base = frame_package(&transition, 9);
    assert!(base.len() < M8_UNIT_TRANSITION_PACKAGE_BYTES);
    let exact_evidence_len = 9 + (M8_UNIT_TRANSITION_PACKAGE_BYTES - base.len());
    let exact = frame_package(&transition, exact_evidence_len);
    assert_eq!(exact.len(), M8_UNIT_TRANSITION_PACKAGE_BYTES);
    let pin = validate_unit_transition_package(&exact).unwrap();
    assert_eq!(pin.bytes(), M8_UNIT_TRANSITION_PACKAGE_BYTES);

    for bytes in [M8_UNIT_TRANSITION_PACKAGE_BYTES + 1, 1_048_576, 1_048_577] {
        let input = vec![0; bytes];
        assert_eq!(
            validate_unit_transition_package(&input).unwrap_err(),
            CutoverError::TransitionPackageTooLarge {
                bytes,
                limit: M8_UNIT_TRANSITION_PACKAGE_BYTES,
            }
        );
    }
}

#[test]
fn m8_cutover_unit_is_all_or_none_and_profiles_are_exact() {
    let strict_unit = unit(strict_profile());
    assert_eq!(
        CompatibilityCapability::from_wire_id(b"change-proof/v1").unwrap_err(),
        CutoverError::UnknownCapability
    );
    assert!(strict_unit
        .format_digest(CompatibilityCapability::ChangeProofV2)
        .is_some());

    let mut partial_caps = all_capabilities();
    partial_caps.remove(&CompatibilityCapability::ChangeProofV2);
    let partial = PeerCapabilityReport::new(
        [1; 16],
        partial_caps,
        capability_digests_without(CompatibilityCapability::ChangeProofV2),
        strict_profile(),
        10,
        false,
    )
    .unwrap();
    let reports = vec![
        partial,
        report(2, PeerRole::Writer, strict_profile()),
        report(3, PeerRole::Worker, strict_profile()),
        report(4, PeerRole::RecoveryImage, strict_profile()),
        report(5, PeerRole::Operator, strict_profile()),
    ];
    let readiness = ShadowReadiness::new(
        reports,
        true,
        Some(ShadowControlComparison::new(ShadowControlOutcome::Matching, [99; 48]).unwrap()),
    )
    .unwrap();
    assert_eq!(
        readiness
            .validate_activation(&inventory(), &strict_unit)
            .unwrap_err(),
        CutoverError::MissingCapability(CompatibilityCapability::ChangeProofV2)
    );

    let mut wrong_digests = capability_digests();
    wrong_digests.insert(CompatibilityCapability::ChangeProofV2, [99; 48]);
    let wrong_format = PeerCapabilityReport::new(
        [1; 16],
        all_capabilities(),
        wrong_digests,
        strict_profile(),
        10,
        false,
    )
    .unwrap();
    let wrong_format_readiness = ShadowReadiness::new(
        vec![
            wrong_format,
            report(2, PeerRole::Writer, strict_profile()),
            report(3, PeerRole::Worker, strict_profile()),
            report(4, PeerRole::RecoveryImage, strict_profile()),
            report(5, PeerRole::Operator, strict_profile()),
        ],
        true,
        Some(ShadowControlComparison::new(ShadowControlOutcome::Matching, [99; 48]).unwrap()),
    )
    .unwrap();
    assert_eq!(
        wrong_format_readiness
            .validate_activation(&inventory(), &strict_unit)
            .unwrap_err(),
        CutoverError::CapabilityFormatMismatch(CompatibilityCapability::ChangeProofV2)
    );

    let downgrade = PeerCapabilityReport::new(
        [1; 16],
        all_capabilities(),
        capability_digests(),
        strict_profile(),
        10,
        true,
    )
    .unwrap();
    let readiness = ShadowReadiness::new(
        vec![downgrade],
        true,
        Some(ShadowControlComparison::new(ShadowControlOutcome::Matching, [99; 48]).unwrap()),
    )
    .unwrap();
    assert_eq!(
        readiness
            .validate_activation(&inventory(), &strict_unit)
            .unwrap_err(),
        CutoverError::CapabilityDowngradeNegotiation
    );

    assert!(ProfilePin::new(Profile::Strict, ALG_COMPOSITE_RFC.to_vec(), vec![SIGNER],).is_err());
    assert!(ProfilePin::new(
        Profile::Default,
        ALG_COMPOSITE_RFC.to_vec(),
        vec![[0xf5; 48]],
    )
    .is_err());

    let default_unit = unit(default_profile());
    let reversed_profile = ProfilePin::new(
        Profile::Default,
        ALG_COMPOSITE_RFC.to_vec(),
        vec![[0xae; 48], [0xf5; 48]],
    )
    .unwrap();
    let reversed_reader = PeerCapabilityReport::new(
        [1; 16],
        all_capabilities(),
        capability_digests(),
        reversed_profile,
        10,
        false,
    )
    .unwrap();
    let reversed_readiness = ShadowReadiness::new(
        vec![
            reversed_reader,
            report(2, PeerRole::Writer, default_profile()),
            report(3, PeerRole::Worker, default_profile()),
            report(4, PeerRole::RecoveryImage, default_profile()),
            report(5, PeerRole::Operator, default_profile()),
        ],
        true,
        Some(ShadowControlComparison::new(ShadowControlOutcome::Matching, [99; 48]).unwrap()),
    )
    .unwrap();
    assert_eq!(
        reversed_readiness
            .validate_activation(&inventory(), &default_unit)
            .unwrap_err(),
        CutoverError::ProfileMismatch("peer-profile-pin")
    );
    assert_ne!(strict_profile(), default_profile());
}

#[test]
fn m8_cutover_transition_chain_refuses_link_policy_and_cut_mismatch() {
    let mut path = genesis_path();
    append_link(&mut path);
    let base = next_link(&path);

    let mut wrong_previous = base.clone();
    wrong_previous.previous_transition = [1; 48];
    let before = path.clone();
    assert_eq!(
        path.record_verified_transition(wrong_previous).unwrap_err(),
        CutoverError::TransitionChainMismatch("previous-transition")
    );
    assert_eq!(path, before);

    let mut wrong_policy = base.clone();
    wrong_policy.policy.epoch = path.current_policy().epoch;
    assert_eq!(
        path.record_verified_transition(wrong_policy).unwrap_err(),
        CutoverError::TransitionChainMismatch("policy-epoch")
    );
    assert_eq!(path, before);

    let mut regressed_cut = base.clone();
    regressed_cut.cut.last_old_size = 1;
    regressed_cut.continuity_floor = 1;
    assert_eq!(
        path.record_verified_transition(regressed_cut).unwrap_err(),
        CutoverError::TransitionChainMismatch("continuity-floor-regression")
    );
    assert_eq!(path, before);

    let mut wrong_roster = base.clone();
    wrong_roster.from_roster = [2; 48];
    assert_eq!(
        path.record_verified_transition(wrong_roster).unwrap_err(),
        CutoverError::TransitionChainMismatch("from-roster")
    );
    assert_eq!(path, before);

    let mut oversized = base;
    oversized.package_len = M8_UNIT_TRANSITION_PACKAGE_BYTES + 1;
    assert_eq!(
        path.record_verified_transition(oversized).unwrap_err(),
        CutoverError::TransitionPackageTooLarge {
            bytes: M8_UNIT_TRANSITION_PACKAGE_BYTES + 1,
            limit: M8_UNIT_TRANSITION_PACKAGE_BYTES,
        }
    );
    assert_eq!(path, before);
}

#[test]
fn m8_cutover_cross_profile_rotation_is_refused() {
    let mut path = genesis_path();
    let transition = build_transition(&path);
    let package = frame_package(&transition, 9);
    let wrong_profile_link =
        TransitionLink::from_canonical_package(&package, policy(8), default_profile()).unwrap();
    assert_eq!(
        path.record_verified_transition(wrong_profile_link)
            .unwrap_err(),
        CutoverError::ProfileMismatch("cross-profile-rotation")
    );
    assert_eq!(path.verification_path_len(), 0);
}

#[test]
fn m8_cutover_readers_first_laggard_deadline_and_reviewed_retry() {
    let plan = cutover_plan(55);
    let mut reports = vec![
        PeerCapabilityReport::new(
            [1; 16],
            all_capabilities(),
            capability_digests(),
            strict_profile(),
            20,
            false,
        )
        .unwrap(),
        PeerCapabilityReport::new(
            [2; 16],
            all_capabilities(),
            capability_digests(),
            strict_profile(),
            10,
            false,
        )
        .unwrap(),
    ];
    reports.extend([
        report(3, PeerRole::Worker, strict_profile()),
        report(4, PeerRole::RecoveryImage, strict_profile()),
        report(5, PeerRole::Operator, strict_profile()),
    ]);
    let writer_first = ShadowReadiness::new(
        reports,
        true,
        Some(ShadowControlComparison::new(ShadowControlOutcome::Matching, [99; 48]).unwrap()),
    )
    .unwrap();
    let mut state = CutoverDurableState::new();
    assert_eq!(
        state
            .open_shadow(plan.clone(), &writer_first, 1_000)
            .unwrap_err(),
        CutoverError::ReadersNotFirst
    );

    assert!(ShadowWindow::new(0, M8_SHADOW_WINDOW_MAX_MS).is_ok());
    assert_eq!(
        ShadowWindow::new(0, M8_SHADOW_WINDOW_MAX_MS + 1).unwrap_err(),
        CutoverError::ShadowWindowInvalid("window-too-long")
    );

    let readers_only = ShadowReadiness::new(
        vec![report(1, PeerRole::Reader, strict_profile())],
        true,
        Some(ShadowControlComparison::new(ShadowControlOutcome::Matching, [99; 48]).unwrap()),
    )
    .unwrap();
    state
        .open_shadow(plan.clone(), &readers_only, 1_000)
        .unwrap();
    assert_eq!(
        state
            .validate_activation_readiness(&readers_only, 1_500)
            .unwrap_err(),
        CutoverError::InventoryIncomplete("activation-peer")
    );
    assert!(state
        .validate_activation_readiness(
            &full_readiness(strict_profile()),
            plan.window().deadline_ms() - 1,
        )
        .is_ok());
    assert_eq!(
        state
            .validate_activation_readiness(
                &full_readiness(strict_profile()),
                plan.window().deadline_ms(),
            )
            .unwrap_err(),
        CutoverError::ShadowWindowExpired
    );
    assert_eq!(
        state
            .fence_target_for_activation(&readers_only, plan.window().deadline_ms())
            .unwrap_err(),
        CutoverError::ShadowWindowExpired
    );
    state
        .abort_shadow(AbortReason::DeadlineExceeded, plan.window().deadline_ms())
        .unwrap();
    assert_eq!(state.phase(), CutoverPhase::Aborted);
    assert_eq!(state.writer_floor(), LEGACY_WRITER_VERSION);

    let extended_same_review = CutoverPlan::new(
        unit(strict_profile()),
        ShadowWindow::new(1_001, 1_001 + M8_SHADOW_WINDOW_MAX_MS).unwrap(),
        inventory(),
        PROTECTED_WRITER_VERSION,
        [55; 48],
    )
    .unwrap();
    assert_eq!(
        state
            .open_shadow(extended_same_review, &readers_only, 1_000)
            .unwrap_err(),
        CutoverError::ShadowAttemptFinalized
    );

    let new_review = cutover_plan(56);
    state.open_shadow(new_review, &readers_only, 1_000).unwrap();
    assert_eq!(state.phase(), CutoverPhase::Shadow);
}

#[test]
fn m8_cutover_shadow_admits_mixed_readers_but_blocks_nonreader_leapfrog() {
    let control =
        Some(ShadowControlComparison::new(ShadowControlOutcome::Matching, [99; 48]).unwrap());
    let no_ready_readers = ShadowReadiness::new(Vec::new(), true, control).unwrap();
    let mut mixed = CutoverDurableState::new();
    mixed
        .open_shadow(cutover_plan(57), &no_ready_readers, 1_000)
        .unwrap();
    assert_eq!(mixed.phase(), CutoverPhase::Shadow);
    assert_eq!(
        mixed
            .validate_activation_readiness(&no_ready_readers, 1_500)
            .unwrap_err(),
        CutoverError::InventoryIncomplete("activation-peer")
    );

    let writer_without_reader = ShadowReadiness::new(
        vec![report(2, PeerRole::Writer, strict_profile())],
        true,
        control,
    )
    .unwrap();
    let mut leapfrog = CutoverDurableState::new();
    assert_eq!(
        leapfrog
            .open_shadow(cutover_plan(58), &writer_without_reader, 1_000)
            .unwrap_err(),
        CutoverError::ReadersNotFirst
    );
}

#[test]
fn m8_cutover_finalized_review_digest_cannot_be_reused_after_later_attempt() {
    let control =
        Some(ShadowControlComparison::new(ShadowControlOutcome::Matching, [99; 48]).unwrap());
    let readiness = ShadowReadiness::new(Vec::new(), true, control).unwrap();
    let mut state = CutoverDurableState::new();
    state
        .open_shadow(cutover_plan(60), &readiness, 1_000)
        .unwrap();
    state.abort_shadow(AbortReason::ManualAbort, 1_100).unwrap();
    state
        .open_shadow(cutover_plan(61), &readiness, 1_000)
        .unwrap();
    state.abort_shadow(AbortReason::ManualAbort, 1_100).unwrap();
    assert_eq!(
        state
            .open_shadow(cutover_plan(60), &readiness, 1_000)
            .unwrap_err(),
        CutoverError::ShadowAttemptFinalized
    );
}

#[test]
fn m8_cutover_shadow_reads_are_readers_first_and_writes_stay_pre_cut() {
    let plan = cutover_plan(66);
    let readiness = full_readiness(strict_profile());
    let mut state = CutoverDurableState::new();
    assert_eq!(
        state
            .admit_write(
                &WriteRequest::New {
                    class: WriteClass::LegacyV1,
                    writer_version: LEGACY_WRITER_VERSION,
                    source_generation: state.generation(),
                },
                None
            )
            .unwrap(),
        WriteAdmission::LegacyPreCut
    );
    assert_eq!(
        state
            .admit_write(
                &WriteRequest::New {
                    class: WriteClass::ProtectedV2,
                    writer_version: PROTECTED_WRITER_VERSION,
                    source_generation: state.generation(),
                },
                None
            )
            .unwrap_err(),
        CutoverError::ActivationNotReady("compatibility-unit-inactive")
    );

    state.open_shadow(plan, &readiness, 1_000).unwrap();
    assert_eq!(
        state
            .admit_write(
                &WriteRequest::New {
                    class: WriteClass::LegacyV1,
                    writer_version: LEGACY_WRITER_VERSION,
                    source_generation: state.generation(),
                },
                None
            )
            .unwrap(),
        WriteAdmission::LegacyPreCut
    );
    assert_eq!(
        state
            .admit_write(
                &WriteRequest::New {
                    class: WriteClass::ProtectedV2,
                    writer_version: PROTECTED_WRITER_VERSION,
                    source_generation: state.generation(),
                },
                None
            )
            .unwrap_err(),
        CutoverError::ShadowWriteDenied
    );
    assert_eq!(
        state
            .admit_read(ReadClass::HistoricalV1, None, 1_200)
            .unwrap(),
        ReadAdmission::HistoricalV1
    );

    let mut caps = all_capabilities();
    caps.remove(&CompatibilityCapability::WitnessEvidenceV1);
    let partial_reader = PeerCapabilityReport::new(
        [1; 16],
        caps,
        capability_digests_without(CompatibilityCapability::WitnessEvidenceV1),
        strict_profile(),
        10,
        false,
    )
    .unwrap();
    assert_eq!(
        state
            .admit_read(ReadClass::HistoricalV1, Some(&partial_reader), 1_200)
            .unwrap(),
        ReadAdmission::HistoricalV1
    );
    assert_eq!(
        state
            .admit_read(ReadClass::ProtectedV2, Some(&partial_reader), 1_200)
            .unwrap_err(),
        CutoverError::MissingCapability(CompatibilityCapability::WitnessEvidenceV1)
    );
    let full_reader = report(1, PeerRole::Reader, strict_profile());
    assert_eq!(
        state
            .admit_read(ReadClass::ProtectedV2, Some(&full_reader), 1_200)
            .unwrap(),
        ReadAdmission::ShadowV2
    );
}

#[test]
fn m8_cutover_failed_partial_peer_and_conflicting_cas_leave_state_unchanged() {
    let (mut state, readiness, path) = prepared_state();
    let before = state.clone();

    let mut caps = all_capabilities();
    caps.remove(&CompatibilityCapability::HostedPolicyReleaseV2);
    let partial_reader = PeerCapabilityReport::new(
        [1; 16],
        caps,
        capability_digests_without(CompatibilityCapability::HostedPolicyReleaseV2),
        strict_profile(),
        10,
        false,
    )
    .unwrap();
    let bad_readiness = ShadowReadiness::new(
        vec![
            partial_reader,
            report(2, PeerRole::Writer, strict_profile()),
            report(3, PeerRole::Worker, strict_profile()),
            report(4, PeerRole::RecoveryImage, strict_profile()),
            report(5, PeerRole::Operator, strict_profile()),
        ],
        true,
        Some(ShadowControlComparison::new(ShadowControlOutcome::Matching, [99; 48]).unwrap()),
    )
    .unwrap();
    assert!(state
        .commit_activation(
            &bad_readiness,
            &path,
            &history_floor(true),
            &[PendingIntent::resolved([44; 48])],
            1_600,
            state.generation(),
        )
        .is_err());
    assert_eq!(state, before);

    assert_eq!(
        state
            .commit_activation(
                &readiness,
                &path,
                &history_floor(true),
                &[],
                1_600,
                state.generation() + 10,
            )
            .unwrap_err(),
        CutoverError::ActivationCasConflict {
            expected: before.generation() + 10,
            actual: before.generation(),
        }
    );
    assert_eq!(state, before);

    assert_eq!(
        state
            .commit_activation(
                &readiness,
                &path,
                &history_floor(true),
                &[PendingIntent::unresolved([45; 48])],
                1_600,
                state.generation(),
            )
            .unwrap_err(),
        CutoverError::PendingIntentUnresolved
    );
    assert_eq!(state, before);
}

#[test]
fn m8_cutover_exact_drain_fence_retry_is_inert_even_after_deadline() {
    let mut state = CutoverDurableState::new();
    let readiness = full_readiness(strict_profile());
    let plan = cutover_plan(67);
    let deadline = plan.window().deadline_ms();
    state.open_shadow(plan, &readiness, 1_000).unwrap();
    let first = state
        .fence_target_for_activation(&readiness, 1_500)
        .unwrap();
    assert!(!first.inert);
    let retry = state
        .fence_target_for_activation(&readiness, deadline)
        .unwrap();
    assert!(retry.inert);
    assert_eq!(retry.generation, first.generation);
    assert_eq!(state.phase(), CutoverPhase::Draining);
}

#[test]
fn m8_cutover_divergent_shadow_control_cannot_activate() {
    let (mut state, _readiness, path) = prepared_state();
    let divergent = ShadowReadiness::new(
        vec![
            report(1, PeerRole::Reader, strict_profile()),
            report(2, PeerRole::Writer, strict_profile()),
            report(3, PeerRole::Worker, strict_profile()),
            report(4, PeerRole::RecoveryImage, strict_profile()),
            report(5, PeerRole::Operator, strict_profile()),
        ],
        true,
        Some(ShadowControlComparison::new(ShadowControlOutcome::Divergent, [98; 48]).unwrap()),
    )
    .unwrap();
    let before = state.clone();
    assert_eq!(
        state
            .commit_activation(
                &divergent,
                &path,
                &history_floor(true),
                &[],
                1_600,
                state.generation(),
            )
            .unwrap_err(),
        CutoverError::ActivationNotReady("shadow-control-divergence")
    );
    assert_eq!(state, before);
}

#[test]
fn m8_cutover_activation_commit_is_atomic_irreversible_and_fences_writers() {
    let (mut state, readiness, path) = prepared_state();
    assert_eq!(state.phase(), CutoverPhase::Draining);
    assert_eq!(
        state
            .admit_write(
                &WriteRequest::New {
                    class: WriteClass::LegacyV1,
                    writer_version: LEGACY_WRITER_VERSION,
                    source_generation: state.generation(),
                },
                None
            )
            .unwrap_err(),
        CutoverError::TargetDrainFence
    );

    let expected_generation = state.generation();
    let record = state
        .commit_activation(
            &readiness,
            &path,
            &history_floor(true),
            &[PendingIntent::resolved([44; 48])],
            1_600,
            expected_generation,
        )
        .unwrap();
    assert_eq!(record.activation_generation, expected_generation + 1);
    assert_eq!(record.minimum_writer_version, PROTECTED_WRITER_VERSION);
    assert_eq!(record.policy, path.current_policy());
    assert_eq!(record.roster_epoch, path.current_roster_epoch());
    assert_eq!(record.roster_digest, path.current_roster_digest());
    assert_eq!(record.transition_id, path.current_transition_id());
    assert_eq!(record.cut, path.current_cut().cloned());
    assert_eq!(state.phase(), CutoverPhase::Activated);
    assert_eq!(state.writer_floor(), PROTECTED_WRITER_VERSION);
    assert_eq!(state.activation(), Some(&record));

    assert_eq!(
        state
            .admit_write(
                &WriteRequest::New {
                    class: WriteClass::LegacyV1,
                    writer_version: LEGACY_WRITER_VERSION,
                    source_generation: state.generation(),
                },
                None
            )
            .unwrap_err(),
        CutoverError::WriterFloorViolation {
            floor: PROTECTED_WRITER_VERSION,
            writer: LEGACY_WRITER_VERSION,
        }
    );
    assert_eq!(
        state
            .admit_write(
                &WriteRequest::New {
                    class: WriteClass::ProtectedV2,
                    writer_version: LEGACY_WRITER_VERSION,
                    source_generation: state.generation(),
                },
                None
            )
            .unwrap_err(),
        CutoverError::WriterFloorViolation {
            floor: PROTECTED_WRITER_VERSION,
            writer: LEGACY_WRITER_VERSION,
        }
    );
    assert_eq!(
        state
            .admit_write(
                &WriteRequest::New {
                    class: WriteClass::ProtectedV2,
                    writer_version: PROTECTED_WRITER_VERSION,
                    source_generation: record.activation_generation - 1,
                },
                None
            )
            .unwrap_err(),
        CutoverError::StaleWriterGeneration {
            floor_generation: record.activation_generation,
            offered_generation: record.activation_generation - 1,
        }
    );
    let mut writer_caps = all_capabilities();
    writer_caps.remove(&CompatibilityCapability::ChangeProofV2);
    let partial_writer = PeerCapabilityReport::new(
        [2; 16],
        writer_caps,
        capability_digests_without(CompatibilityCapability::ChangeProofV2),
        strict_profile(),
        20,
        false,
    )
    .unwrap();
    assert_eq!(
        state
            .admit_write(
                &WriteRequest::New {
                    class: WriteClass::ProtectedV2,
                    writer_version: PROTECTED_WRITER_VERSION,
                    source_generation: state.generation(),
                },
                Some(&partial_writer)
            )
            .unwrap_err(),
        CutoverError::MissingCapability(CompatibilityCapability::ChangeProofV2)
    );
    let full_writer = report(2, PeerRole::Writer, strict_profile());
    assert_eq!(
        state
            .admit_write(
                &WriteRequest::New {
                    class: WriteClass::ProtectedV2,
                    writer_version: PROTECTED_WRITER_VERSION,
                    source_generation: state.generation(),
                },
                Some(&full_writer)
            )
            .unwrap(),
        WriteAdmission::ProtectedActivated
    );
    assert_eq!(
        state
            .admit_read(ReadClass::HistoricalV1, None, 1_700)
            .unwrap(),
        ReadAdmission::HistoricalV1
    );
    assert_eq!(
        state
            .admit_write(&WriteRequest::ExactCompletedRetry, None)
            .unwrap(),
        WriteAdmission::ExactRetryReadOnly
    );
    assert!(matches!(
        state.rollback_decision(),
        RollbackDecision::ForwardOnlyRequired {
            activation_generation
        } if activation_generation == record.activation_generation
    ));

    let restarted = state.clone();
    assert_eq!(
        restarted
            .admit_write(
                &WriteRequest::New {
                    class: WriteClass::LegacyV1,
                    writer_version: LEGACY_WRITER_VERSION,
                    source_generation: state.generation(),
                },
                None
            )
            .unwrap_err(),
        CutoverError::WriterFloorViolation {
            floor: PROTECTED_WRITER_VERSION,
            writer: LEGACY_WRITER_VERSION,
        }
    );
}

#[test]
fn m8_cutover_history_floor_requires_public_genesis_closure() {
    let (mut state, readiness, path) = prepared_state();
    let mut truncated = history_floor(true);
    truncated.oldest_receipt_sequence = 3;
    let before = state.clone();
    assert_eq!(
        state
            .commit_activation(
                &readiness,
                &path,
                &truncated,
                &[],
                1_600,
                state.generation(),
            )
            .unwrap_err(),
        CutoverError::HistoryTruncated("genesis-floor")
    );
    assert_eq!(state, before);

    let mut private = history_floor(true);
    private.requires_private_key = true;
    assert_eq!(
        state
            .commit_activation(&readiness, &path, &private, &[], 1_600, state.generation(),)
            .unwrap_err(),
        CutoverError::PrivateKeyRetentionRequired
    );
    assert_eq!(state, before);

    let mut missing_strict = history_floor(true);
    missing_strict
        .dependency_kinds
        .remove(&EvidenceKind::StrictItem);
    assert_eq!(
        state
            .commit_activation(
                &readiness,
                &path,
                &missing_strict,
                &[],
                1_600,
                state.generation(),
            )
            .unwrap_err(),
        CutoverError::HistoryTruncated("dependency-kinds")
    );
}

#[test]
fn m8_cutover_restore_and_uncertain_commit_are_forward_only() {
    let (mut state, readiness, path) = prepared_state();
    let pre_commit = state.clone();
    state
        .commit_activation(
            &readiness,
            &path,
            &history_floor(true),
            &[],
            1_600,
            state.generation(),
        )
        .unwrap();

    assert_eq!(
        resolve_uncertain_commit(None).unwrap_err(),
        CutoverError::MissingAuthoritativeReread
    );
    assert!(matches!(
        resolve_uncertain_commit(Some(&state)).unwrap(),
        UncertainCommitResolution::ActivatedForwardOnly(_)
    ));
    assert!(matches!(
        resolve_uncertain_commit(Some(&pre_commit)).unwrap(),
        UncertainCommitResolution::NotCommittedBeforeCut
    ));

    assert_eq!(
        evaluate_restore(None, &state),
        RestoreDisposition::Quarantined(RestoreQuarantine::MissingAuthoritativeReread)
    );
    assert_eq!(
        evaluate_restore(Some(&state), &pre_commit),
        RestoreDisposition::Quarantined(RestoreQuarantine::StaleWriterFloor)
    );
    let mut missing_activation = state.clone();
    missing_activation.activation = None;
    assert_eq!(
        evaluate_restore(Some(&state), &missing_activation),
        RestoreDisposition::Quarantined(RestoreQuarantine::StaleWriterFloor)
    );
    assert_eq!(
        evaluate_restore(Some(&pre_commit), &state),
        RestoreDisposition::Quarantined(RestoreQuarantine::UnexpectedActivationRollback)
    );
    assert_eq!(
        evaluate_restore(Some(&state), &state),
        RestoreDisposition::ForwardRecovered(Box::new(state.clone()))
    );
}
