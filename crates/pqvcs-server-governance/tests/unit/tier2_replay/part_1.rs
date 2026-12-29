use super::*;

#[test]
fn at08_positive_tier2_replay_recomputes_heads_bases_and_result() {
    let mut fixture = clean_fixture(false);
    let before = fixture.lookup.clone();
    let success = replay(&mut fixture.lookup, &fixture.record, &fixture.policy, &[]).unwrap();
    assert_eq!(success.recomputed_bases, vec![fixture.base]);
    assert_eq!(success.result_tree.get(PATH).unwrap().bytes, b"main\n");
    assert_eq!(success.result_tree_id, fixture.record.result_tree);
    assert_eq!(success.applied_resolutions, 0);
    assert_eq!(
        fixture.lookup, before,
        "replay mutates no durable input state"
    );
}

#[test]
fn at08_positive_canonical_wire_record_can_be_decoded_before_independent_replay() {
    let mut fixture = clean_fixture(false);
    let bytes = fixture.record.encode().unwrap();
    let decoded = MergeRecord::decode_canonical(&bytes).unwrap();
    assert_eq!(decoded, fixture.record);
    let success = replay(&mut fixture.lookup, &decoded, &fixture.policy, &[]).unwrap();
    assert_eq!(success.result_tree_id, fixture.record.result_tree);
}

#[test]
fn atc16_mutant_wrong_base_fails_at_first_base_position_even_when_result_tree_matches() {
    let mut fixture = clean_fixture(true);
    let before = fixture.lookup.clone();
    fixture.record.bases = vec![id(0xee)];
    let wire = fixture.record.encode().unwrap();
    let decoded = MergeRecord::decode_canonical(&wire).unwrap();
    let error = expect_error(
        replay(&mut fixture.lookup, &decoded, &fixture.policy, &[]),
        ReplayErrorKind::BaseMismatch,
        ReplayPosition::Base(0),
    );
    assert_eq!(error.path(), None);
    assert_eq!(
        fixture.lookup, before,
        "failed replay mutates no durable input state"
    );
}

#[test]
fn at08_mutant_missing_actual_or_source_tree_fails_at_exact_head_position() {
    let mut fixture = clean_fixture(false);
    fixture.lookup.tree_map.remove(&fixture.main);
    expect_error(
        replay(&mut fixture.lookup, &fixture.record, &fixture.policy, &[]),
        ReplayErrorKind::Incomplete,
        ReplayPosition::ActualHead,
    );

    let mut fixture = clean_fixture(false);
    fixture.lookup.tree_map.remove(&fixture.source);
    expect_error(
        replay(&mut fixture.lookup, &fixture.record, &fixture.policy, &[]),
        ReplayErrorKind::Incomplete,
        ReplayPosition::Source,
    );
}

#[test]
fn at08_mutant_result_tree_digest_fails_at_result_position() {
    let mut fixture = clean_fixture(false);
    fixture.record.result_tree.digest[0] ^= 1;
    expect_error(
        replay(&mut fixture.lookup, &fixture.record, &fixture.policy, &[]),
        ReplayErrorKind::ResultTreeMismatch,
        ReplayPosition::ResultTree,
    );
}

#[test]
fn atc16_missing_dag_preimage_is_incomplete_not_empty_base() {
    let mut fixture = clean_fixture(false);
    fixture.lookup.parent_map.remove(&fixture.main);
    let error = expect_error(
        replay(&mut fixture.lookup, &fixture.record, &fixture.policy, &[]),
        ReplayErrorKind::DagBaseRefusal,
        ReplayPosition::BaseSet,
    );
    assert_eq!(error.dag_kind(), Some(DagBaseErrorKind::Incomplete));
}

#[test]
fn atc16_positive_authorized_resolution_is_bound_and_applied_before_result_hash() {
    let mut fixture = conflict_fixture(true);
    let evidence = [ResolutionEvidence {
        resolution: &fixture.resolution,
        authorized: &fixture.authorized,
    }];
    let success = replay(
        &mut fixture.lookup,
        &fixture.record,
        &fixture.policy,
        &evidence,
    )
    .unwrap();
    assert_eq!(success.applied_resolutions, 1);
    assert_eq!(success.result_tree.get(PATH).unwrap().bytes, b"resolved\n");
}

#[test]
fn atc16_mutant_resolution_input_fails_at_exact_resolution_position() {
    let mut fixture = conflict_fixture(true);
    let mut wrong = fixture.authorized.clone();
    wrong.object_digest = vec![0x77; 48];
    let evidence = [ResolutionEvidence {
        resolution: &fixture.resolution,
        authorized: &wrong,
    }];
    expect_error(
        replay(
            &mut fixture.lookup,
            &fixture.record,
            &fixture.policy,
            &evidence,
        ),
        ReplayErrorKind::ResolutionBindingMismatch,
        ReplayPosition::Resolution(0),
    );

    let wrong_resolution = MergeResolution {
        object_digest: vec![0x77; 48],
        ..fixture.resolution.clone()
    };
    let wrong_authorized = AuthorizedResolution {
        object_digest: vec![0x77; 48],
        ..fixture.authorized.clone()
    };
    let evidence = [ResolutionEvidence {
        resolution: &wrong_resolution,
        authorized: &wrong_authorized,
    }];
    expect_error(
        replay(
            &mut fixture.lookup,
            &fixture.record,
            &fixture.policy,
            &evidence,
        ),
        ReplayErrorKind::ResolutionEvidenceMismatch,
        ReplayPosition::Resolution(0),
    );
}

#[test]
fn atc16_conflicted_merge_without_resolution_fails_at_conflicted_path() {
    let mut fixture = conflict_fixture(false);
    let error = expect_error(
        replay(&mut fixture.lookup, &fixture.record, &fixture.policy, &[]),
        ReplayErrorKind::MissingResolution,
        ReplayPosition::ConflictPath,
    );
    assert_eq!(error.path(), Some(PATH));
}

#[test]
fn at08_resolution_evidence_cannot_be_unused_in_a_clean_merge() {
    let mut clean = clean_fixture(false);
    let conflict = conflict_fixture(true);
    let evidence = [ResolutionEvidence {
        resolution: &conflict.resolution,
        authorized: &conflict.authorized,
    }];
    clean.record.resolutions = conflict.record.resolutions.clone();
    expect_error(
        replay(&mut clean.lookup, &clean.record, &clean.policy, &evidence),
        ReplayErrorKind::UnusedResolution,
        ReplayPosition::Resolution(0),
    );
}

#[test]
fn trusted_land_pins_reject_a_complete_alternate_head_and_hash_algorithm() {
    let fixture = clean_fixture(true);
    let mut trusted = TrustedReplayContext {
        repo: REPO,
        actual_head: fixture.main.clone(),
        source: fixture.source.clone(),
        policy_id: fixture.record.policy_id.clone(),
        hash_algorithm: HashAlgorithm::Sha384,
        conflict_context: pqvcs_server_foundation::rec_codec::Ctx {
            domain: [9; 16],
            journal: [4; 16],
            repo: Some(REPO),
            target_log: [5; 16],
            policy_epoch: 1,
        },
    };
    let mut alternate_record = fixture.record.clone();
    alternate_record.actual_head = fixture.source.clone();
    assert!(fixture
        .lookup
        .tree_map
        .contains_key(&alternate_record.actual_head));
    expect_error(
        replay_with_pins(
            &mut fixture.lookup.clone(),
            &alternate_record,
            &fixture.policy,
            &[],
            trusted.clone(),
            MergeLimits::interface_default(),
        ),
        ReplayErrorKind::MalformedRecord,
        ReplayPosition::Record,
    );
    trusted.actual_head = fixture.main.clone();
    trusted.hash_algorithm = HashAlgorithm::Sha512;
    expect_error(
        replay_with_pins(
            &mut fixture.lookup.clone(),
            &fixture.record,
            &fixture.policy,
            &[],
            trusted,
            MergeLimits::interface_default(),
        ),
        ReplayErrorKind::EngineMismatch,
        ReplayPosition::Record,
    );
}

#[test]
fn complete_disconnected_histories_fail_closed() {
    let mut fixture = clean_fixture(true);
    fixture
        .lookup
        .parent_map
        .insert(fixture.main.clone(), Vec::new());
    fixture
        .lookup
        .parent_map
        .insert(fixture.source.clone(), Vec::new());
    fixture.record.bases.clear();
    expect_error(
        replay(&mut fixture.lookup, &fixture.record, &fixture.policy, &[]),
        ReplayErrorKind::DisconnectedHistory,
        ReplayPosition::BaseSet,
    );
}

#[test]
fn base_count_limit_is_checked_before_loading_base_trees() {
    let mut fixture = clean_fixture(true);
    let second_base = id(0xb1);
    fixture
        .lookup
        .parent_map
        .insert(second_base.clone(), Vec::new());
    fixture.lookup.parent_map.insert(
        fixture.main.clone(),
        vec![fixture.base.clone(), second_base.clone()],
    );
    fixture.lookup.parent_map.insert(
        fixture.source.clone(),
        vec![fixture.base.clone(), second_base.clone()],
    );
    fixture.record.bases.push(second_base);
    fixture.lookup.tree_map.remove(&fixture.base);
    let limits = MergeLimits {
        max_bases: 1,
        ..MergeLimits::interface_default()
    };
    let trusted = TrustedReplayContext {
        repo: REPO,
        actual_head: fixture.main.clone(),
        source: fixture.source.clone(),
        policy_id: fixture.record.policy_id.clone(),
        hash_algorithm: HashAlgorithm::Sha384,
        conflict_context: pqvcs_server_foundation::rec_codec::Ctx {
            domain: [9; 16],
            journal: [4; 16],
            repo: Some(REPO),
            target_log: [5; 16],
            policy_epoch: 1,
        },
    };
    expect_error(
        replay_with_pins(
            &mut fixture.lookup,
            &fixture.record,
            &fixture.policy,
            &[],
            trusted,
            limits,
        ),
        ReplayErrorKind::MergeRefusal,
        ReplayPosition::BaseSet,
    );
}

#[test]
fn missing_authenticated_preimage_maps_to_incomplete_evidence() {
    let mut fixture = clean_fixture(false);
    fixture.lookup.tree_map.remove(&fixture.main);
    let error = replay(&mut fixture.lookup, &fixture.record, &fixture.policy, &[]).unwrap_err();
    assert_eq!(
        DomainError::from(error),
        DomainError::refused(RefusalReason::IncompleteEvidence)
    );
    let mut fixture = clean_fixture(false);
    fixture.lookup.parent_map.remove(&fixture.main);
    let error = replay(&mut fixture.lookup, &fixture.record, &fixture.policy, &[]).unwrap_err();
    assert_eq!(
        DomainError::from(error),
        DomainError::refused(RefusalReason::IncompleteEvidence)
    );
    assert_eq!(
        DomainError::from(ReplayError::new(
            ReplayErrorKind::MalformedRecord,
            ReplayPosition::Record
        )),
        DomainError::refused(RefusalReason::MalformedInput)
    );
}

#[test]
fn stale_resolution_fingerprint_is_rejected_even_when_both_evidence_objects_agree() {
    let mut fixture = conflict_fixture(true);
    let stale = vec![0x66; 48];
    fixture.resolution.conflict.digest = stale.clone();
    fixture.authorized.conflict_fingerprint.digest = stale;
    fixture.record.resolutions = vec![RecordObjectId {
        algorithm: HashAlgorithm::Sha384,
        digest: digest_bytes(HashAlgorithm::Sha384, &fixture.resolution.encode().unwrap()),
    }];
    let evidence = [ResolutionEvidence {
        resolution: &fixture.resolution,
        authorized: &fixture.authorized,
    }];
    expect_error(
        replay(
            &mut fixture.lookup,
            &fixture.record,
            &fixture.policy,
            &evidence,
        ),
        ReplayErrorKind::ResolutionBindingMismatch,
        ReplayPosition::Resolution(0),
    );
}

#[test]
fn resolution_closure_is_bounded_by_replay_limits() {
    let mut fixture = conflict_fixture(true);
    let limits = MergeLimits {
        // Every automatic input fits; only the valid selected blob is too large.
        max_file_bytes: 8,
        ..MergeLimits::interface_default()
    };
    let trusted = TrustedReplayContext {
        repo: REPO,
        actual_head: fixture.record.actual_head.clone(),
        source: fixture.record.source.clone(),
        policy_id: fixture.record.policy_id.clone(),
        hash_algorithm: HashAlgorithm::Sha384,
        conflict_context: pqvcs_server_foundation::rec_codec::Ctx {
            domain: [9; 16],
            journal: [4; 16],
            repo: Some(REPO),
            target_log: [5; 16],
            policy_epoch: 1,
        },
    };
    let evidence = [ResolutionEvidence {
        resolution: &fixture.resolution,
        authorized: &fixture.authorized,
    }];
    expect_error(
        replay_with_pins(
            &mut fixture.lookup,
            &fixture.record,
            &fixture.policy,
            &evidence,
            trusted,
            limits,
        ),
        ReplayErrorKind::ReplayBudgetExceeded,
        ReplayPosition::Resolution(0),
    );
}

#[test]
fn nested_resolutions_preserve_the_exact_selected_ancestor_closure() {
    for compatible in [true, false] {
        let (mut fixture, resolutions, authorizations) = nested_fixture(compatible);
        let evidence: Vec<_> = resolutions
            .iter()
            .zip(&authorizations)
            .map(|(resolution, authorized)| ResolutionEvidence {
                resolution,
                authorized,
            })
            .collect();
        let outcome = replay(
            &mut fixture.lookup,
            &fixture.record,
            &fixture.policy,
            &evidence,
        );
        if compatible {
            assert_eq!(
                outcome.unwrap().result_tree.get(b"a/x").unwrap().bytes,
                b"chosen"
            );
        } else {
            let child_id = digest_bytes(HashAlgorithm::Sha384, &resolutions[1].encode().unwrap());
            let index = fixture
                .record
                .resolutions
                .iter()
                .position(|id| id.digest == child_id)
                .unwrap();
            expect_error(
                outcome,
                ReplayErrorKind::ResolutionBindingMismatch,
                ReplayPosition::Resolution(index),
            );
        }
    }
}

#[test]
fn reordered_evidence_reports_the_canonical_resolution_position() {
    let (fixture, resolutions, authorizations) = nested_fixture(true);
    let missing = resolutions
        .iter()
        .find(|resolution| {
            digest_bytes(HashAlgorithm::Sha384, &resolution.encode().unwrap())
                == fixture.record.resolutions[1].digest
        })
        .unwrap();
    for reverse in [false, true] {
        let mut lookup = fixture.lookup.clone();
        lookup.object_map.remove(&missing.object_digest);
        let mut evidence: Vec<_> = resolutions
            .iter()
            .zip(&authorizations)
            .map(|(resolution, authorized)| ResolutionEvidence {
                resolution,
                authorized,
            })
            .collect();
        if reverse {
            evidence.reverse();
        }
        expect_error(
            replay(&mut lookup, &fixture.record, &fixture.policy, &evidence),
            ReplayErrorKind::Incomplete,
            ReplayPosition::Resolution(1),
        );
    }
}

#[test]
fn cumulative_resolution_entries_are_bounded_before_loading_another_closure() {
    let (mut fixture, resolutions, authorizations) = nested_fixture(true);
    let trusted = TrustedReplayContext {
        repo: REPO,
        actual_head: fixture.record.actual_head.clone(),
        source: fixture.record.source.clone(),
        policy_id: fixture.record.policy_id.clone(),
        hash_algorithm: HashAlgorithm::Sha384,
        conflict_context: pqvcs_server_foundation::rec_codec::Ctx {
            domain: [9; 16],
            journal: [4; 16],
            repo: Some(REPO),
            target_log: [5; 16],
            policy_epoch: 1,
        },
    };
    let evidence: Vec<_> = resolutions
        .iter()
        .zip(&authorizations)
        .map(|(resolution, authorized)| ResolutionEvidence {
            resolution,
            authorized,
        })
        .collect();
    let child_id = digest_bytes(HashAlgorithm::Sha384, &resolutions[1].encode().unwrap());
    let child_index = fixture
        .record
        .resolutions
        .iter()
        .position(|id| id.digest == child_id)
        .unwrap();
    let error = expect_error(
        replay_with_pins(
            &mut fixture.lookup,
            &fixture.record,
            &fixture.policy,
            &evidence,
            trusted,
            MergeLimits {
                max_paths_per_snapshot: 2,
                ..MergeLimits::interface_default()
            },
        ),
        ReplayErrorKind::ReplayBudgetExceeded,
        ReplayPosition::Resolution(child_index),
    );
    assert_eq!(
        DomainError::from(error),
        DomainError::refused(RefusalReason::BoundExceeded)
    );
}

#[test]
fn closure_budget_checks_payload_and_path_bytes_without_materializing() {
    let object = ResolutionObject {
        root: entry(TreeObjectMode::Directory, 90, b""),
        descendants: vec![(b"x".to_vec(), entry(TreeObjectMode::Blob, 91, b"chosen"))],
    };
    let budget = ResolutionObjectBudget {
        max_entries: 2,
        max_bytes: 7,
        max_file_bytes: 6,
    };
    assert!(budget.check(&object).is_ok());
    assert!(ResolutionObjectBudget {
        max_bytes: 6,
        ..budget
    }
    .check(&object)
    .is_err());
    assert!(ResolutionObjectBudget {
        max_file_bytes: 5,
        ..budget
    }
    .check(&object)
    .is_err());
    assert!(ResolutionObjectBudget {
        max_entries: 1,
        ..budget
    }
    .check(&object)
    .is_err());
}

#[test]
fn replay_merge_accepts_v1_and_v2_and_refuses_v3() {
    use pqvcs_wire::merge::{MERGE_ENGINE_VERSION_V1, MERGE_ENGINE_VERSION_V2};

    for version in [MERGE_ENGINE_VERSION_V1, MERGE_ENGINE_VERSION_V2] {
        let mut fixture = clean_fixture(false);
        fixture.record.engine_version = version;
        let success = replay(&mut fixture.lookup, &fixture.record, &fixture.policy, &[]).unwrap();
        assert_eq!(success.result_tree_id, fixture.record.result_tree);
    }

    let mut v3_fixture = clean_fixture(false);
    v3_fixture.record.engine_version = 3;
    expect_error(
        replay(
            &mut v3_fixture.lookup,
            &v3_fixture.record,
            &v3_fixture.policy,
            &[],
        ),
        ReplayErrorKind::EngineMismatch,
        ReplayPosition::Record,
    );
}
