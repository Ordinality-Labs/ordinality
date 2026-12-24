use pqvcs_server_error::error::{DomainError, RefusalReason};
use pqvcs_server_foundation::id::{AuthorityDomainId, Digest48, LogId, RepoLogId};

// Feature: m4-server-core, AT-04/AT-14: scope/endorsement codec.
use pqvcs_server_identity::endorsement::{
    check_scope, decode_packages, encode_packages, AuthScope, Ctx, EndorsementError,
    EndorsementErrorKind, EventType, KeyClass, Package, Role, AUTH_INPUT_PREFIX,
};

const TAG: &[u8] = b"policy/v2\0";

fn d48(byte: u8) -> Digest48 {
    Digest48::from_array([byte; 48])
}

fn ctx(log: u8) -> Ctx {
    Ctx {
        domain: AuthorityDomainId::from_array([1; 16]),
        journal: LogId::from_array([2; 16]),
        repo: Some(RepoLogId::from_array([3; 16])),
        target_log: LogId::from_array([log; 16]),
        policy_epoch: 7,
    }
}

fn scope(log: u8) -> AuthScope {
    AuthScope {
        ctx: ctx(log),
        event_type: EventType::from_code(4).unwrap(),
        tag: TAG.to_vec(),
        role: Role::AdminApprove,
        parent: Some(d48(0x50)),
        prior_policy: Some(d48(0x60)),
    }
}

fn package(role: Role, signer: u8) -> Package {
    Package {
        role,
        signer: d48(signer),
        sig_alg: b"mldsa87".to_vec(),
        sig: vec![0xee; 8],
    }
}

fn genesis() -> AuthScope {
    AuthScope {
        ctx: Ctx {
            repo: None,
            policy_epoch: 0,
            ..ctx(4)
        },
        event_type: EventType::GENESIS,
        tag: b"genesis/v1\0".to_vec(),
        role: Role::OriginalSubject,
        parent: None,
        prior_policy: None,
    }
}

fn kind(result: Result<impl std::fmt::Debug, EndorsementError>) -> (EndorsementErrorKind, usize) {
    let err = result.unwrap_err();
    (err.kind, err.offset)
}

#[test]
fn ctx_layout_and_roundtrip() {
    let bytes = ctx(4).encode();
    assert_eq!(bytes.len(), 16 + 16 + 4 + 16 + 16 + 8);
    assert_eq!(&bytes[32..36], &16u32.to_be_bytes());
    assert_eq!(Ctx::decode(&bytes).unwrap(), ctx(4));
    let domain_op = Ctx {
        repo: None,
        ..ctx(4)
    };
    let bytes = domain_op.encode();
    assert_eq!(&bytes[32..36], &0u32.to_be_bytes());
    assert_eq!(bytes.len(), 16 + 16 + 4 + 16 + 8);
    assert_eq!(Ctx::decode(&bytes).unwrap(), domain_op);
}

#[test]
fn ctx_mutants_refuse_at_exact_offset() {
    let good = ctx(4).encode();
    // Repo length 15 is neither empty nor a full RepoLogId.
    let mut short_repo = good[..32].to_vec();
    short_repo.extend_from_slice(&15u32.to_be_bytes());
    short_repo.extend_from_slice(&[3; 15]);
    short_repo.extend_from_slice(&good[52..]);
    assert_eq!(
        kind(Ctx::decode(&short_repo)),
        (EndorsementErrorKind::BadRepoLength, 32)
    );
    let mut long = good.clone();
    long[32..36].copy_from_slice(&17u32.to_be_bytes());
    assert_eq!(
        kind(Ctx::decode(&long)),
        (EndorsementErrorKind::LengthOverflow, 32)
    );
    assert_eq!(
        kind(Ctx::decode(&good[..good.len() - 1])),
        (EndorsementErrorKind::Truncated, 68)
    );
    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(
        kind(Ctx::decode(&trailing)),
        (EndorsementErrorKind::TrailingBytes, good.len())
    );
}

#[test]
fn signing_input_layout() {
    let s = scope(4);
    let input = s.signing_input(&d48(0xaa), &d48(0xbb), b"payload").unwrap();
    let mut expected = AUTH_INPUT_PREFIX.to_vec();
    expected.extend_from_slice(&[0xaa; 48]);
    expected.extend_from_slice(&ctx(4).encode());
    expected.extend_from_slice(&4u64.to_be_bytes());
    expected.extend_from_slice(&(TAG.len() as u32).to_be_bytes());
    expected.extend_from_slice(TAG);
    expected.extend_from_slice(&3u64.to_be_bytes());
    expected.extend_from_slice(&[0xbb; 48]);
    expected.extend_from_slice(&7u32.to_be_bytes());
    expected.extend_from_slice(b"payload");
    expected.extend_from_slice(&48u32.to_be_bytes());
    expected.extend_from_slice(&[0x60; 48]);
    assert_eq!(input, expected);
    assert_eq!(&input[..11], b"ord/auth/1\0");
}

#[test]
fn genesis_uses_empty_prior_and_epoch_zero() {
    let g = genesis();
    let input = g.signing_input(&d48(1), &d48(2), b"g").unwrap();
    assert!(input.ends_with(&0u32.to_be_bytes()));
    assert_eq!(AuthScope::decode(&g.encode().unwrap()).unwrap(), g);
    let bad_epoch = AuthScope {
        ctx: Ctx {
            policy_epoch: 1,
            ..g.ctx
        },
        ..g.clone()
    };
    assert_eq!(
        kind(bad_epoch.encode()).0,
        EndorsementErrorKind::GenesisShape
    );
    let with_prior = AuthScope {
        prior_policy: Some(d48(9)),
        ..g.clone()
    };
    assert_eq!(
        kind(with_prior.signing_input(&d48(1), &d48(2), b"g")).0,
        EndorsementErrorKind::GenesisShape
    );
    let no_parent = AuthScope {
        parent: None,
        ..scope(4)
    };
    assert_eq!(
        kind(no_parent.encode()).0,
        EndorsementErrorKind::MissingPrior
    );
}

#[test]
fn foreign_log_with_same_key_and_payload_fails() {
    let home = scope(4);
    let foreign = scope(5);
    let key = d48(0xbb);
    let sh = d48(0xaa);
    let a = home.signing_input(&sh, &key, b"same payload").unwrap();
    let b = foreign.signing_input(&sh, &key, b"same payload").unwrap();
    assert_ne!(a, b, "log must be inside the signed bytes");
    let pkg = package(Role::AdminApprove, 0xbb);
    assert_eq!(check_scope(&home, &home, &pkg, KeyClass::Admin), Ok(()));
    let err = check_scope(&home, &foreign, &pkg, KeyClass::Admin).unwrap_err();
    assert_eq!(err.kind, EndorsementErrorKind::LogMismatch);
    assert_eq!(
        DomainError::from(err),
        DomainError::refused(RefusalReason::LogIdMismatch)
    );
    // Refusal changed nothing: the expected binding still accepts its own scope.
    assert_eq!(home, scope(4));
    assert_eq!(check_scope(&home, &home, &pkg, KeyClass::Admin), Ok(()));
}

#[test]
fn every_scope_field_is_checked() {
    use EndorsementErrorKind as K;
    let expected = scope(4);
    let pkg = package(Role::AdminApprove, 0xbb);
    let mutants: Vec<(AuthScope, K)> = vec![
        (
            AuthScope {
                ctx: Ctx {
                    domain: AuthorityDomainId::from_array([9; 16]),
                    ..ctx(4)
                },
                ..scope(4)
            },
            K::DomainMismatch,
        ),
        (
            AuthScope {
                ctx: Ctx {
                    journal: LogId::from_array([9; 16]),
                    ..ctx(4)
                },
                ..scope(4)
            },
            K::JournalMismatch,
        ),
        (
            AuthScope {
                ctx: Ctx {
                    repo: None,
                    ..ctx(4)
                },
                ..scope(4)
            },
            K::RepoMismatch,
        ),
        (
            AuthScope {
                ctx: Ctx {
                    policy_epoch: 8,
                    ..ctx(4)
                },
                ..scope(4)
            },
            K::EpochMismatch,
        ),
        (
            AuthScope {
                event_type: EventType::from_code(5).unwrap(),
                ..scope(4)
            },
            K::EventTypeMismatch,
        ),
        (
            AuthScope {
                tag: b"redaction/v1\0".to_vec(),
                ..scope(4)
            },
            K::TagMismatch,
        ),
        (
            AuthScope {
                role: Role::Proposer,
                ..scope(4)
            },
            K::RoleMismatch,
        ),
        (
            AuthScope {
                parent: Some(d48(0x51)),
                ..scope(4)
            },
            K::ParentMismatch,
        ),
        (
            AuthScope {
                prior_policy: Some(d48(0x61)),
                ..scope(4)
            },
            K::PriorPolicyMismatch,
        ),
    ];
    for (presented, want) in mutants {
        let err = check_scope(&expected, &presented, &pkg, KeyClass::Admin).unwrap_err();
        assert_eq!(err.kind, want);
    }
    let wrong_role_pkg = package(Role::Proposer, 0xbb);
    assert_eq!(
        check_scope(&expected, &expected, &wrong_role_pkg, KeyClass::Admin)
            .unwrap_err()
            .kind,
        K::RoleMismatch
    );
    assert_eq!(
        check_scope(&expected, &expected, &pkg, KeyClass::Subject)
            .unwrap_err()
            .kind,
        K::KeyClassMismatch
    );
}

#[test]
fn scope_roundtrip_and_decode_mutants() {
    let s = scope(4);
    let bytes = s.encode().unwrap();
    assert_eq!(AuthScope::decode(&bytes).unwrap(), s);
    let type_at = s.ctx.encode().len();
    assert_eq!(type_at, 76);
    assert_eq!(&bytes[type_at..type_at + 8], &4u64.to_be_bytes());

    let mut reserved = bytes.clone();
    reserved[type_at..type_at + 8].copy_from_slice(&9u64.to_be_bytes());
    assert_eq!(
        kind(AuthScope::decode(&reserved)),
        (EndorsementErrorKind::ReservedEventType, type_at)
    );
    let mut too_high = bytes.clone();
    too_high[type_at..type_at + 8].copy_from_slice(&13u64.to_be_bytes());
    assert_eq!(
        kind(AuthScope::decode(&too_high)),
        (EndorsementErrorKind::InvalidEventType, type_at)
    );

    let tag_at = type_at + 8;
    let role_at = tag_at + 4 + TAG.len();
    let mut no_nul = bytes.clone();
    no_nul[role_at - 1] = b'x';
    assert_eq!(
        kind(AuthScope::decode(&no_nul)),
        (EndorsementErrorKind::BadTag, tag_at)
    );
    let mut inner_nul = bytes.clone();
    inner_nul[tag_at + 4] = 0;
    assert_eq!(
        kind(AuthScope::decode(&inner_nul)),
        (EndorsementErrorKind::BadTag, tag_at)
    );

    for bad in [0u64, 10, 12] {
        let mut role = bytes.clone();
        role[role_at..role_at + 8].copy_from_slice(&bad.to_be_bytes());
        assert_eq!(
            kind(AuthScope::decode(&role)),
            (EndorsementErrorKind::InvalidRole, role_at),
            "role {bad}"
        );
    }

    let parent_at = role_at + 8;
    let mut parent = bytes[..parent_at].to_vec();
    parent.extend_from_slice(&20u32.to_be_bytes());
    parent.extend_from_slice(&[0x50; 20]);
    parent.extend_from_slice(&bytes[parent_at + 52..]);
    assert_eq!(
        kind(AuthScope::decode(&parent)),
        (EndorsementErrorKind::BadParentLength, parent_at)
    );
    let prior_at = parent_at + 52;
    let mut prior = bytes[..prior_at].to_vec();
    prior.extend_from_slice(&1u32.to_be_bytes());
    prior.push(0x60);
    assert_eq!(
        kind(AuthScope::decode(&prior)),
        (EndorsementErrorKind::BadPriorPolicyLength, prior_at)
    );
    assert_eq!(
        kind(AuthScope::decode(&bytes[..prior_at + 2])),
        (EndorsementErrorKind::Truncated, prior_at)
    );
    let mut trailing = bytes.clone();
    trailing.push(1);
    assert_eq!(
        kind(AuthScope::decode(&trailing)),
        (EndorsementErrorKind::TrailingBytes, bytes.len())
    );
}

#[test]
fn package_roundtrip_and_mutants() {
    let p = package(Role::ScopedArtifactPromotion, 7);
    let bytes = p.encode().unwrap();
    assert_eq!(&bytes[..8], &9u64.to_be_bytes());
    assert_eq!(&bytes[8..56], &[7; 48]);
    assert_eq!(Package::decode(&bytes).unwrap(), p);

    let mut reserved = bytes.clone();
    reserved[..8].copy_from_slice(&10u64.to_be_bytes());
    assert_eq!(
        kind(Package::decode(&reserved)),
        (EndorsementErrorKind::InvalidRole, 0)
    );
    let mut empty_alg = bytes[..56].to_vec();
    empty_alg.extend_from_slice(&0u32.to_be_bytes());
    empty_alg.extend_from_slice(&bytes[56 + 4 + 7..]);
    assert_eq!(
        kind(Package::decode(&empty_alg)),
        (EndorsementErrorKind::EmptySigAlg, 56)
    );
    let mut empty_sig = bytes[..67].to_vec();
    empty_sig.extend_from_slice(&0u32.to_be_bytes());
    assert_eq!(
        kind(Package::decode(&empty_sig)),
        (EndorsementErrorKind::EmptySignature, 67)
    );
    let mut huge = bytes.clone();
    huge[67..71].copy_from_slice(&u32::MAX.to_be_bytes());
    assert_eq!(
        kind(Package::decode(&huge)),
        (EndorsementErrorKind::LengthOverflow, 67)
    );
    let mut long_alg = bytes.clone();
    long_alg[56..60].copy_from_slice(&65u32.to_be_bytes());
    assert_eq!(
        kind(Package::decode(&long_alg)),
        (EndorsementErrorKind::LengthOverflow, 56)
    );
}

#[test]
fn package_list_order_and_duplicates() {
    let sorted = vec![
        package(Role::OriginalSubject, 9),
        package(Role::AdminApprove, 1),
        package(Role::AdminApprove, 2),
    ];
    let bytes = encode_packages(&sorted).unwrap();
    assert_eq!(&bytes[..4], &3u32.to_be_bytes());
    assert_eq!(decode_packages(&bytes).unwrap(), sorted);
    assert!(decode_packages(&0u32.to_be_bytes()).unwrap().is_empty());

    let unsorted = vec![sorted[1].clone(), sorted[0].clone()];
    assert_eq!(
        kind(encode_packages(&unsorted)).0,
        EndorsementErrorKind::UnsortedPackages
    );
    let dup = vec![sorted[1].clone(), sorted[1].clone()];
    assert_eq!(
        kind(encode_packages(&dup)).0,
        EndorsementErrorKind::DuplicatePackage
    );

    let one = sorted[0].encode().unwrap();
    let two = sorted[1].encode().unwrap();
    let mut wire = 2u32.to_be_bytes().to_vec();
    wire.extend_from_slice(&two);
    wire.extend_from_slice(&one);
    assert_eq!(
        kind(decode_packages(&wire)),
        (EndorsementErrorKind::UnsortedPackages, 4 + two.len())
    );
    let mut wire = 2u32.to_be_bytes().to_vec();
    wire.extend_from_slice(&two);
    wire.extend_from_slice(&two);
    assert_eq!(
        kind(decode_packages(&wire)),
        (EndorsementErrorKind::DuplicatePackage, 4 + two.len())
    );
    let mut short = 2u32.to_be_bytes().to_vec();
    short.extend_from_slice(&one);
    assert_eq!(
        kind(decode_packages(&short)),
        (EndorsementErrorKind::Truncated, 4 + one.len())
    );
    assert_eq!(
        kind(decode_packages(&65u32.to_be_bytes())),
        (EndorsementErrorKind::LengthOverflow, 0)
    );
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert_eq!(
        kind(decode_packages(&trailing)),
        (EndorsementErrorKind::TrailingBytes, bytes.len())
    );
}

#[test]
fn role_and_event_tables() {
    for code in 0..=12u64 {
        let role = Role::from_code(code);
        assert_eq!(role.is_some(), !matches!(code, 0 | 10 | 12), "role {code}");
        if let Some(role) = role {
            assert_eq!(role.code(), code);
        }
        let event = EventType::from_code(code);
        assert_eq!(event.is_ok(), code != 9, "event {code}");
    }
    assert_eq!(Role::ScopedArtifactPromotion.key_class(), KeyClass::Release);
    assert_eq!(Role::PredecessorLog.key_class(), KeyClass::Log);
}
