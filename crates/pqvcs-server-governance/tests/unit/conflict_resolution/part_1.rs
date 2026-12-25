use super::*;

#[test]
fn retention_preserves_exact_remote_bytes_and_recomputed_fingerprint() {
    let object = conflict();
    let canonical = object.encode().unwrap();
    let remote = retain_conflict(object.clone(), HashAlg::Sha384, &NativeHash).unwrap();
    assert_eq!(remote.conflict(), &object);
    assert_eq!(remote.encoding(), canonical.as_slice());
    assert_eq!(remote.fingerprint().alg, HashAlg::Sha384);
    assert_eq!(remote.fingerprint().digest.len(), 48);

    let mut changed = object;
    changed.path = b"other.txt".to_vec();
    let other = retain_conflict(changed, HashAlg::Sha384, &NativeHash).unwrap();
    assert_ne!(remote.fingerprint(), other.fingerprint());
    assert_ne!(remote.encoding(), other.encoding());
}

#[test]
fn retained_result_list_is_canonical_and_duplicates_are_refused() {
    let mut first_path = conflict();
    first_path.path = b"z.txt".to_vec();
    let mut second_path = conflict();
    second_path.path = b"a.txt".to_vec();
    let list =
        retain_conflicts(vec![first_path, second_path], HashAlg::Sha384, &NativeHash).unwrap();
    assert_eq!(list.len(), 2);
    assert!(list[0].encoding() < list[1].encoding());

    let duplicate = conflict();
    let error = retain_conflicts(
        vec![duplicate.clone(), duplicate],
        HashAlg::Sha384,
        &NativeHash,
    )
    .unwrap_err();
    assert_eq!(error.kind(), ConflictResolutionErrorKind::DuplicateConflict);
}

#[test]
fn remote_conflict_shape_preserves_every_merge_term() {
    let object = |fill: u8, bytes: &[u8]| {
        pqvcs_server_ops::merge::TreeEntry::new(
            pqvcs_server_ops::merge::TreeObjectMode::Blob,
            vec![fill; 48],
            bytes.to_vec(),
        )
        .unwrap()
    };
    let snapshot = |fill: u8, bytes: &[u8]| {
        let directory = pqvcs_server_ops::merge::TreeEntry::new(
            pqvcs_server_ops::merge::TreeObjectMode::Directory,
            vec![0xdd; 48],
            Vec::new(),
        )
        .unwrap();
        pqvcs_server_ops::merge::TreeSnapshot::new(vec![
            (b"src".to_vec(), directory),
            (PATH.to_vec(), object(fill, bytes)),
        ])
        .unwrap()
    };
    let base = snapshot(0x41, b"one\ntwo\n");
    let main = snapshot(0x42, b"one\nmain\n");
    let source = snapshot(0x43, b"one\nsource\n");
    let outcome = pqvcs_server_ops::merge::merge3(
        &base,
        &main,
        &source,
        &authorizing_policy(),
        pqvcs_server_ops::merge::MergeLimits::interface_default(),
    )
    .unwrap();
    let pqvcs_server_ops::merge::MergeOutcome::Conflict(conflicts) = outcome else {
        panic!("overlapping text edits must conflict");
    };
    let shape = RemoteConflictShape {
        ctx: ctx(),
        main: id(0x20),
        source: id(0x21),
        bases: vec![id(0x30)],
        policy: id(0x77),
    };
    let records = remote_conflicts_from_merge(&conflicts, &shape);
    assert_eq!(records.len(), 1);
    let record = records.first().unwrap();
    assert_eq!(record.path, PATH);
    assert_eq!(record.bases, shape.bases);
    assert_eq!(record.terms.len(), 3);
    assert_eq!(record.terms, conflicts.conflicts().first().unwrap().terms);
    let retained =
        retain_merge_conflicts(&conflicts, &shape, HashAlg::Sha384, &NativeHash).unwrap();
    assert_eq!(retained.len(), 1);
    assert_eq!(
        retained[0].encoding(),
        retained[0].conflict().encode().unwrap()
    );
}

#[test]
fn single_base_single_path_remains_remote_sidecar_without_merge_origin() {
    let remote = retained();
    let presentation =
        classify_conflict_list(std::slice::from_ref(&remote), HashAlg::Sha384).unwrap();
    let sidecar = presentation;
    assert_eq!(sidecar.reason, SidecarReason::MergeOriginNotRepresentable);
    assert_eq!(sidecar.remote_conflicts, vec![remote]);
}

#[test]
fn deletion_gitlink_and_directory_terms_remain_remote_sidecar() {
    let mut object = conflict();
    object.terms = vec![
        term(ConflictSide::Base, 1, ConflictMode::AbsentOrEmpty, 0),
        term(ConflictSide::Main, 0, ConflictMode::GitLink, 0x42),
        term(ConflictSide::Source, 0, ConflictMode::Directory, 0x43),
    ];
    let remote = retain_conflict(object, HashAlg::Sha384, &NativeHash).unwrap();
    let presentation =
        classify_conflict_list(std::slice::from_ref(&remote), HashAlg::Sha384).unwrap();
    assert_eq!(
        presentation,
        RemoteConflictSidecar {
            remote_conflicts: vec![remote],
            reason: SidecarReason::MergeOriginNotRepresentable,
        }
    );
}

#[test]
fn multiple_bases_remain_structured_remote_sidecar() {
    let mut object = conflict();
    object.bases = vec![id(0x30), id(0x31)];
    object
        .terms
        .insert(1, term(ConflictSide::Base, 2, ConflictMode::Blob, 0x44));
    let remote = retain_conflict(object, HashAlg::Sha384, &NativeHash).unwrap();
    let presentation =
        classify_conflict_list(std::slice::from_ref(&remote), HashAlg::Sha384).unwrap();
    assert_eq!(
        presentation,
        RemoteConflictSidecar {
            remote_conflicts: vec![remote],
            reason: SidecarReason::NotExactlyOneBase,
        }
    );
}

#[test]
fn multiple_paths_are_never_collapsed_into_one_m2_conflict() {
    let mut second_object = conflict();
    second_object.path = b"docs/other.txt".to_vec();
    let list = retain_conflicts(
        vec![conflict(), second_object],
        HashAlg::Sha384,
        &NativeHash,
    )
    .unwrap();
    let presentation = classify_conflict_list(&list, HashAlg::Sha384).unwrap();
    let sidecar = presentation;
    assert_eq!(sidecar.reason, SidecarReason::NotExactlyOnePath);
    assert_eq!(sidecar.remote_conflicts, list);
}

#[test]
fn ambiguous_empty_object_and_foreign_digest_width_are_not_lossy_projected() {
    let mut ambiguous = conflict();
    let base = ambiguous.terms.first_mut().unwrap();
    base.mode = ConflictMode::AbsentOrEmpty;
    base.object_digest = vec![0x41; 48];
    let remote = retain_conflict(ambiguous, HashAlg::Sha384, &NativeHash).unwrap();
    let presentation = classify_conflict_list(&[remote], HashAlg::Sha384).unwrap();
    assert!(matches!(
        presentation,
        RemoteConflictSidecar {
            reason: SidecarReason::AmbiguousAbsentOrEmpty,
            ..
        }
    ));

    let mut foreign = conflict();
    foreign.terms.first_mut().unwrap().object_digest = vec![0x41; 47];
    let foreign_remote = retain_conflict(foreign, HashAlg::Sha384, &NativeHash).unwrap();
    assert!(matches!(
        classify_conflict_list(&[foreign_remote], HashAlg::Sha384).unwrap(),
        RemoteConflictSidecar {
            reason: SidecarReason::DigestWidthMismatch,
            ..
        }
    ));
}

#[test]
fn zero_base_conflict_remains_remote_structured_sidecar() {
    let mut object = conflict();
    object.bases = Vec::new();
    object.terms.retain(|term| term.side != ConflictSide::Base);
    let remote = retain_conflict(object, HashAlg::Sha384, &NativeHash).unwrap();
    let presentation =
        classify_conflict_list(std::slice::from_ref(&remote), HashAlg::Sha384).unwrap();
    assert!(matches!(
        presentation,
        RemoteConflictSidecar {
            reason: SidecarReason::NotExactlyOneBase,
            ..
        }
    ));
}

#[test]
fn composite_signer_is_one_logical_key_with_exact_component_order() {
    let remote = retained();
    let mut resolution = resolution(PATH);
    resolution.signed_header.profile = Profile::Default;
    resolution.signed_header.algorithm = SignatureAlgorithm::CompositeMlDsa87EcdsaP384;
    resolution.signed_header.key_ids = vec![KEY, [0x45; 48]];
    let expected = expected();
    let mut resolver = resolver();
    human_facts_mut(&mut resolver).signed_header_key_ids = vec![KEY, [0x45; 48]];
    let policy = authorizing_policy();
    let profiles = ProfileSet::all();
    assert!(authorize_resolution(input(
        &remote,
        &resolution,
        &expected,
        &resolver,
        &policy,
        &profiles,
    ))
    .is_ok());

    human_facts_mut(&mut resolver)
        .signed_header_key_ids
        .reverse();
    let error = authorize_resolution(input(
        &remote,
        &resolution,
        &expected,
        &resolver,
        &policy,
        &profiles,
    ))
    .unwrap_err();
    assert_eq!(error.kind(), ConflictResolutionErrorKind::SignerMismatch);
}

#[test]
fn positive_exact_scoped_resolution_is_authorized() {
    let remote = retained();
    let resolution = resolution(PATH);
    let expected = expected();
    let resolver = resolver();
    let policy = authorizing_policy();
    let profiles = ProfileSet::all();
    let output = authorize_resolution(input(
        &remote,
        &resolution,
        &expected,
        &resolver,
        &policy,
        &profiles,
    ))
    .unwrap();
    assert_eq!(output.conflict_fingerprint, *remote.fingerprint());
    assert_eq!(output.path, PATH);
    assert_eq!(output.mode, MergeMode::Blob);
    assert_eq!(output.object_digest, vec![0x55; 48]);
    assert_eq!(output.resolver_account, ACCOUNT);
}

#[test]
fn scoped_agent_inside_exact_land_delegation_is_authorized() {
    let remote = retained();
    let resolution = resolution(PATH);
    let expected = expected();
    let resolver = scoped_agent();
    let policy = authorizing_policy();
    let profiles = ProfileSet::all();
    let output = authorize_resolution(input(
        &remote,
        &resolution,
        &expected,
        &resolver,
        &policy,
        &profiles,
    ))
    .unwrap();
    assert_eq!(output.resolver_account, ACCOUNT);
}

#[test]
fn wrong_fingerprint_is_stale_even_when_shape_matches() {
    let remote = retained();
    let mut resolution = resolution(PATH);
    resolution.conflict.digest.reverse();
    let expected = expected();
    let resolver = resolver();
    let policy = authorizing_policy();
    let profiles = ProfileSet::all();
    let error = authorize_resolution(input(
        &remote,
        &resolution,
        &expected,
        &resolver,
        &policy,
        &profiles,
    ))
    .unwrap_err();
    assert_eq!(error.kind(), ConflictResolutionErrorKind::StaleConflict);
}

#[test]
fn changed_base_set_is_rejected_as_stale_base() {
    let remote = retained();
    let resolution = resolution(PATH);
    let mut expected = expected();
    expected.bases = vec![id(0x31)];
    let resolver = resolver();
    let policy = authorizing_policy();
    let profiles = ProfileSet::all();
    let error = authorize_resolution(input(
        &remote,
        &resolution,
        &expected,
        &resolver,
        &policy,
        &profiles,
    ))
    .unwrap_err();
    assert_eq!(error.kind(), ConflictResolutionErrorKind::StaleBase);
}

#[test]
fn moved_main_or_policy_epoch_is_stale_prestate() {
    let remote = retained();
    let first_resolution = resolution(PATH);
    let resolver = resolver();
    let policy = authorizing_policy();
    let profiles = ProfileSet::all();
    for mutate in [0u8, 1] {
        let mut expected = expected();
        if mutate == 0 {
            expected.main = id(0x22);
        } else {
            expected.policy = id(0x78);
        }
        let error = authorize_resolution(input(
            &remote,
            &first_resolution,
            &expected,
            &resolver,
            &policy,
            &profiles,
        ))
        .unwrap_err();
        assert_eq!(error.kind(), ConflictResolutionErrorKind::StalePrestate);
    }

    let mut wrong_epoch_resolution = resolution(b"src/conflicted.txt");
    wrong_epoch_resolution.ctx.policy_epoch = 8;
    let expected = expected();
    let error = authorize_resolution(input(
        &remote,
        &wrong_epoch_resolution,
        &expected,
        &resolver,
        &policy,
        &profiles,
    ))
    .unwrap_err();
    assert_eq!(error.kind(), ConflictResolutionErrorKind::StalePrestate);
}

#[test]
fn changed_source_or_terms_are_stale_prestate() {
    let remote = retained();
    let resolution = resolution(PATH);
    let resolver = resolver();
    let policy = authorizing_policy();
    let profiles = ProfileSet::all();
    for mutate in [0u8, 1] {
        let mut expected = expected();
        if mutate == 0 {
            expected.source = id(0x22);
        } else {
            expected.terms.first_mut().unwrap().object_digest = vec![0x99; 48];
        }
        let error = authorize_resolution(input(
            &remote,
            &resolution,
            &expected,
            &resolver,
            &policy,
            &profiles,
        ))
        .unwrap_err();
        assert_eq!(error.kind(), ConflictResolutionErrorKind::StalePrestate);
    }
}

#[test]
fn identical_terms_cannot_bind_another_conflicted_path_result() {
    let remote = retained();
    let mut other_conflict = conflict();
    other_conflict.path = b"src/other.txt".to_vec();
    let other_remote = retain_conflict(other_conflict, HashAlg::Sha384, &NativeHash).unwrap();
    assert_eq!(remote.conflict().terms, other_remote.conflict().terms);
    let mut resolution = resolution(PATH);
    let mut expected = expected();
    expected.path = other_remote.conflict().path.clone();
    expected.chosen_object_digest = vec![0x66; 48];
    // The candidate names the first path, but borrows the second path's
    // result. Matching terms and a matching chosen digest cannot bind it.
    resolution.object_digest = expected.chosen_object_digest.clone();
    let error = authorize_resolution(input(
        &remote,
        &resolution,
        &expected,
        &resolver(),
        &authorizing_policy(),
        &ProfileSet::all(),
    ))
    .unwrap_err();
    assert_eq!(error.kind(), ConflictResolutionErrorKind::StalePrestate);

    resolution.path = expected.path.clone();
    resolution.conflict = resolution_id(other_remote.fingerprint());
    let policy_for_both_paths = policy(vec![
        grant(1, b"**"),
        pqvcs_wire::policy::Rule::Merge {
            pattern: b"**".to_vec(),
            mode: 2,
        },
    ]);
    assert!(authorize_resolution(input(
        &other_remote,
        &resolution,
        &expected,
        &resolver(),
        &policy_for_both_paths,
        &ProfileSet::all(),
    ))
    .is_ok());
}

#[test]
fn stale_resolution_errors_keep_the_conflict_domain_class() {
    for kind in [
        ConflictResolutionErrorKind::StaleConflict,
        ConflictResolutionErrorKind::StalePrestate,
        ConflictResolutionErrorKind::StaleBase,
    ] {
        let domain = DomainError::from(ConflictResolutionError::new(kind, 0));
        assert_eq!(
            domain.class(),
            pqvcs_server_error::error::ErrorClass::Conflict
        );
        assert_eq!(domain.code(), "ERR_CONFLICT_STALE_RESOLUTION");
    }
    let malformed = DomainError::from(ConflictResolutionError::new(
        ConflictResolutionErrorKind::MalformedInput,
        0,
    ));
    assert_eq!(
        malformed.class(),
        pqvcs_server_error::error::ErrorClass::InvalidInput
    );
}

#[test]
fn cross_path_resolution_is_rejected_before_grant_evaluation() {
    let remote = retained();
    let resolution = resolution(b"src/other.txt");
    let expected = expected();
    let mut facts = resolver();
    human_facts_mut(&mut facts).key.account = [0xee; 16];
    let policy = policy(vec![grant(1, b"**")]);
    let profiles = ProfileSet::all();
    let error = authorize_resolution(input(
        &remote,
        &resolution,
        &expected,
        &facts,
        &policy,
        &profiles,
    ))
    .unwrap_err();
    assert_eq!(
        error.kind(),
        ConflictResolutionErrorKind::CrossPathResolution
    );
}

#[test]
fn wrong_chosen_mode_or_digest_is_rejected() {
    let remote = retained();
    let resolver = resolver();
    let policy = authorizing_policy();
    let profiles = ProfileSet::all();
    let mut wrong_mode = resolution(PATH);
    wrong_mode.mode = MergeMode::Executable;
    let expected = expected();
    let error = authorize_resolution(input(
        &remote,
        &wrong_mode,
        &expected,
        &resolver,
        &policy,
        &profiles,
    ))
    .unwrap_err();
    assert_eq!(
        error.kind(),
        ConflictResolutionErrorKind::ChosenResultMismatch
    );

    let mut wrong_digest = resolution(PATH);
    wrong_digest.object_digest = vec![0x56; 48];
    let error = authorize_resolution(input(
        &remote,
        &wrong_digest,
        &expected,
        &resolver,
        &policy,
        &profiles,
    ))
    .unwrap_err();
    assert_eq!(
        error.kind(),
        ConflictResolutionErrorKind::ChosenResultMismatch
    );
}

#[test]
fn resolver_components_must_match_replayed_prestate_exactly() {
    let remote = retained();
    let resolution = resolution(PATH);
    let expected = expected();
    let mut facts = resolver();
    human_facts_mut(&mut facts).signed_header_key_ids = vec![[0x45; 48]];
    let policy = authorizing_policy();
    let profiles = ProfileSet::all();
    let error = authorize_resolution(input(
        &remote,
        &resolution,
        &expected,
        &facts,
        &policy,
        &profiles,
    ))
    .unwrap_err();
    assert_eq!(error.kind(), ConflictResolutionErrorKind::SignerMismatch);
}

#[test]
fn inactive_expired_or_wrong_purpose_resolver_is_rejected() {
    let remote = retained();
    let resolution = resolution(PATH);
    let expected = expected();
    let policy = authorizing_policy();
    let profiles = ProfileSet::all();
    for mutate in [0u8, 1, 2] {
        let mut facts = resolver();
        match mutate {
            0 => human_facts_mut(&mut facts).key.active_at_prestate = false,
            1 => human_facts_mut(&mut facts).key.not_after_ms = 20,
            _ => human_facts_mut(&mut facts).key.purposes = 0,
        }
        let error = authorize_resolution(input(
            &remote,
            &resolution,
            &expected,
            &facts,
            &policy,
            &profiles,
        ))
        .unwrap_err();
        let expected_kind = if mutate == 2 {
            ConflictResolutionErrorKind::ResolverPurposeMissing
        } else {
            ConflictResolutionErrorKind::ResolverKeyNotValid
        };
        assert_eq!(error.kind(), expected_kind);
    }
}

#[test]
fn non_human_resolver_principal_is_rejected() {
    let remote = retained();
    let resolution = resolution(PATH);
    let expected = expected();
    let policy = authorizing_policy();
    let profiles = ProfileSet::all();
    for principal_kind in [
        pqvcs_server_identity::identity_v2::PRINCIPAL_SERVICE,
        pqvcs_server_identity::identity_v2::PRINCIPAL_ARTIFACT_SIGNER,
    ] {
        let mut facts = resolver();
        human_facts_mut(&mut facts).key.principal_kind = principal_kind;
        let error = authorize_resolution(input(
            &remote,
            &resolution,
            &expected,
            &facts,
            &policy,
            &profiles,
        ))
        .unwrap_err();
        assert_eq!(
            error.kind(),
            ConflictResolutionErrorKind::ResolverPrincipalIneligible
        );
    }
}

#[test]
fn scoped_agent_must_have_active_exact_land_delegation_for_the_path() {
    let remote = retained();
    let resolution = resolution(PATH);
    let expected = expected();
    let policy = authorizing_policy();
    let profiles = ProfileSet::all();
    for (mutate, expected_kind) in [
        (0u8, ConflictResolutionErrorKind::ResolverDelegationInvalid),
        (1u8, ConflictResolutionErrorKind::ResolverDelegationInvalid),
        (2u8, ConflictResolutionErrorKind::ResolverDelegationInvalid),
        (3u8, ConflictResolutionErrorKind::ResolverDelegationInvalid),
        (4u8, ConflictResolutionErrorKind::ResolverDelegationScope),
    ] {
        let mut facts = scoped_agent();
        {
            let scoped = scoped_facts_mut(&mut facts);
            match mutate {
                0 => scoped.delegation.active_at_prestate = false,
                1 => scoped.delegation.action_types = vec![DelegationActionType::Review],
                2 => scoped.delegation.ctx.policy_epoch = 8,
                3 => scoped.delegation.expiry_ms = 20,
                _ => scoped.delegation.path_patterns = vec![b"docs/**".to_vec()],
            }
        }
        let error = authorize_resolution(input(
            &remote,
            &resolution,
            &expected,
            &facts,
            &policy,
            &profiles,
        ))
        .unwrap_err();
        assert_eq!(error.kind(), expected_kind);
    }
}

#[test]
fn inactive_resolution_profile_is_never_authorized() {
    let remote = retained();
    let resolution = resolution(PATH);
    let expected = expected();
    let resolver = resolver();
    let policy = authorizing_policy();
    let profiles = ProfileSet::singleton(Profile::Default);
    let error = authorize_resolution(input(
        &remote,
        &resolution,
        &expected,
        &resolver,
        &policy,
        &profiles,
    ))
    .unwrap_err();
    assert_eq!(error.kind(), ConflictResolutionErrorKind::InactiveProfile);
}

#[test]
fn policy_scope_must_be_the_exact_repo_and_epoch() {
    let remote = retained();
    let resolution = resolution(PATH);
    let expected = expected();
    let resolver = resolver();
    let profiles = ProfileSet::all();
    for mutate in [0u8, 1, 2] {
        let mut policy = authorizing_policy();
        match mutate {
            0 => policy.domain = [0xd1; 16],
            1 => policy.repo = Some([0x21; 16]),
            _ => policy.epoch = 8,
        }
        let error = authorize_resolution(input(
            &remote,
            &resolution,
            &expected,
            &resolver,
            &policy,
            &profiles,
        ))
        .unwrap_err();
        assert_eq!(
            error.kind(),
            ConflictResolutionErrorKind::PolicyScopeMismatch
        );
    }
}

#[test]
fn scoped_exact_subtree_and_catchall_grants_allow_only_their_path_scope() {
    let remote = retained();
    let resolution = resolution(PATH);
    let expected = expected();
    let resolver = resolver();
    let profiles = ProfileSet::all();
    for pattern in [PATH.to_vec(), b"src/**".to_vec(), b"**".to_vec()] {
        let policy = policy(vec![grant(1, &pattern)]);
        assert!(authorize_resolution(input(
            &remote,
            &resolution,
            &expected,
            &resolver,
            &policy,
            &profiles,
        ))
        .is_ok());
    }
    let policy = policy(vec![grant(1, b"docs/**")]);
    let error = authorize_resolution(input(
        &remote,
        &resolution,
        &expected,
        &resolver,
        &policy,
        &profiles,
    ))
    .unwrap_err();
    assert_eq!(error.kind(), ConflictResolutionErrorKind::PolicyDefaultDeny);
}

#[test]
fn hard_deny_wins_over_overlapping_allow() {
    let remote = retained();
    let resolution = resolution(PATH);
    let expected = expected();
    let resolver = resolver();
    let policy = policy(vec![grant(1, b"**"), grant(2, b"src/**")]);
    let profiles = ProfileSet::all();
    let error = authorize_resolution(input(
        &remote,
        &resolution,
        &expected,
        &resolver,
        &policy,
        &profiles,
    ))
    .unwrap_err();
    assert_eq!(error.kind(), ConflictResolutionErrorKind::PolicyHardDeny);
}

#[test]
fn multi_base_remote_conflict_can_still_be_resolved_exactly() {
    let mut object = conflict();
    object.bases = vec![id(0x30), id(0x31)];
    object.terms.insert(
        1,
        term(ConflictSide::Base, 2, ConflictMode::AbsentOrEmpty, 0),
    );
    let remote = retain_conflict(object, HashAlg::Sha384, &NativeHash).unwrap();
    assert!(matches!(
        classify_conflict_list(std::slice::from_ref(&remote), HashAlg::Sha384).unwrap(),
        RemoteConflictSidecar { .. }
    ));

    let mut resolution = resolution(PATH);
    resolution.conflict = resolution_id(remote.fingerprint());
    let mut expected = expected();
    expected.bases = vec![id(0x30), id(0x31)];
    expected.terms = remote.conflict().terms.clone();
    let resolver = resolver();
    let policy = authorizing_policy();
    let profiles = ProfileSet::all();
    assert!(authorize_resolution(input(
        &remote,
        &resolution,
        &expected,
        &resolver,
        &policy,
        &profiles,
    ))
    .is_ok());
}
#[test]
fn non_w3_merge_paths_cannot_be_retained_as_v1_evidence() {
    for path in [b"my file.txt".as_slice(), &[0xff, b'a'][..]] {
        let object = |fill: u8, bytes: &[u8]| {
            pqvcs_server_ops::merge::TreeEntry::new(
                pqvcs_server_ops::merge::TreeObjectMode::Blob,
                vec![fill; 48],
                bytes.to_vec(),
            )
            .unwrap()
        };
        let snapshot = |fill: u8, bytes: &[u8]| {
            pqvcs_server_ops::merge::TreeSnapshot::new(vec![(path.to_vec(), object(fill, bytes))])
                .unwrap()
        };
        let outcome = pqvcs_server_ops::merge::merge3(
            &snapshot(0x41, b"base\n"),
            &snapshot(0x42, b"main\n"),
            &snapshot(0x43, b"source\n"),
            &authorizing_policy(),
            pqvcs_server_ops::merge::MergeLimits::interface_default(),
        )
        .unwrap();
        let pqvcs_server_ops::merge::MergeOutcome::Conflict(conflicts) = outcome else {
            panic!("overlapping opaque edits must conflict");
        };
        assert_eq!(conflicts.conflicts()[0].path, path);
        let shape = RemoteConflictShape {
            ctx: ctx(),
            main: id(0x20),
            source: id(0x21),
            bases: vec![id(0x30)],
            policy: id(0x77),
        };
        let error =
            retain_merge_conflicts(&conflicts, &shape, HashAlg::Sha384, &NativeHash).unwrap_err();
        assert_eq!(error.kind(), ConflictResolutionErrorKind::UnsupportedPath);
        assert!(resolution(path).encode().is_err());
    }
}

#[test]
fn subtree_grants_cover_descendants_but_not_the_directory_entry() {
    let allow = policy(vec![grant(1, b"src/**")]);
    assert!(check_scoped_grant(&allow, ACCOUNT, b"src/file.rs").is_ok());
    assert_eq!(
        check_scoped_grant(&allow, ACCOUNT, b"src")
            .unwrap_err()
            .kind(),
        ConflictResolutionErrorKind::PolicyDefaultDeny
    );

    let deny = policy(vec![grant(1, b"src"), grant(2, b"src/**")]);
    assert!(check_scoped_grant(&deny, ACCOUNT, b"src").is_ok());
    assert_eq!(
        check_scoped_grant(&deny, ACCOUNT, b"src/file.rs")
            .unwrap_err()
            .kind(),
        ConflictResolutionErrorKind::PolicyHardDeny
    );
}

#[test]
fn frozen_resolver_account_is_rejected() {
    let remote = retained();
    let resolution = resolution(PATH);
    let expected = expected();
    let mut facts = resolver();
    human_facts_mut(&mut facts).key.account_frozen_at_prestate = true;
    let policy = authorizing_policy();
    let profiles = ProfileSet::all();
    let error = authorize_resolution(input(
        &remote,
        &resolution,
        &expected,
        &facts,
        &policy,
        &profiles,
    ))
    .unwrap_err();
    assert_eq!(
        error.kind(),
        ConflictResolutionErrorKind::ResolverKeyNotValid
    );
}
