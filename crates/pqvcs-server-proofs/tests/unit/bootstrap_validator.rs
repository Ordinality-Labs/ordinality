use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_identity::certificate_lifecycle::{LifecycleError, RootQLedger};
use pqvcs_server_identity::repo_binding::{Expect as BindingExpect, RepoBinding};
use pqvcs_server_proofs::external_pin::PinFile;
use pqvcs_server_proofs::genesis_container::{GenesisContainer, RolePackage};

use crate::external_pin::pin_for;
use crate::genesis_container::{composite, fixture, hasher, Fx};
use pqvcs_server_identity::repo_binding::{Ctx, HashAlgorithm, PayloadId};
use pqvcs_server_proofs::bootstrap_validator::{
    decode_typed_key, record_verified_root, role_key, validate, BootstrapError,
    BootstrapSignatureVerifier, FirstBinding, SignatureRefusal,
};
use pqvcs_wire_test_support::wire as e;

// Feature: m4-server-core, Property AT-A-GEN: bootstrap admission and single-field negatives

#[derive(Debug, Default)]
struct AcceptSignatures {
    reject_root: bool,
    reject_template: bool,
}

impl BootstrapSignatureVerifier for AcceptSignatures {
    fn verify_root(
        &self,
        _algorithm: &[u8],
        _public_key: &[u8],
        _digest48: &[u8; 48],
        _signature: &[u8],
    ) -> Result<(), SignatureRefusal> {
        if self.reject_root {
            Err(SignatureRefusal)
        } else {
            Ok(())
        }
    }

    fn verify_role(
        &self,
        _algorithm: &[u8],
        _public_key: &[u8],
        _template: &[u8],
        _signature: &[u8],
    ) -> Result<(), SignatureRefusal> {
        if self.reject_template {
            Err(SignatureRefusal)
        } else {
            Ok(())
        }
    }
}

fn valid_input() -> (Vec<u8>, PinFile, Vec<u8>, BindingExpect, Vec<RolePackage>) {
    valid_fixture(fixture())
}

fn valid_fixture(f: Fx) -> (Vec<u8>, PinFile, Vec<u8>, BindingExpect, Vec<RolePackage>) {
    let f = f.with_g("proposerTypedPK", e::b(&composite(0x41, 0x42)));
    let pin = pin_for(&f);
    let mut genesis = f.decode().expect("fixture genesis");
    let admin_keys = genesis
        .body()
        .expect("genesis body")
        .recovery
        .admins
        .clone();
    for (package, (_, typed)) in genesis
        .packages
        .iter_mut()
        .filter(|package| package.role == 3)
        .zip(admin_keys.iter())
    {
        let mut reader = pqvcs_server_foundation::rec_codec::Reader::new(typed);
        let algorithm = reader.b().expect("admin algorithm").bytes.to_vec();
        let public = reader.b().expect("admin public key").bytes;
        package.signer =
            pqvcs_server_identity::certificate_lifecycle::typed_key_ids(&algorithm, public)
                .expect("admin key id")
                .0;
        package.sig_alg = algorithm;
    }
    genesis
        .packages
        .sort_by_key(|package| (package.role, package.signer));
    let authorizations = genesis
        .packages
        .iter()
        .filter(|package| matches!(package.role, 3 | 4))
        .cloned()
        .collect();
    let container = genesis.encode().expect("container encode");
    let body = genesis.body().expect("genesis body");
    let template_digest = hasher(&body.initial_repo_policy).to_array();
    let expect = BindingExpect {
        ctx: Ctx {
            domain: genesis.event.domain,
            journal: genesis.body().expect("genesis body").journal_log,
            repo: [0x32; 16],
            target_log: [0x33; 16],
            policy_epoch: 0,
        },
        genesis_template: PayloadId {
            algorithm: HashAlgorithm::Sha384,
            digest: template_digest.to_vec(),
        },
        genesis_region: body.region_tag.clone(),
        repo_already_bound: false,
        target_log_already_bound: false,
    };
    let binding = RepoBinding {
        ctx: expect.ctx,
        home: expect.ctx.domain,
        owner: body.initial_owner,
        template: expect.genesis_template.clone(),
        region: body.region_tag.clone(),
        cert: [0x44; 48],
    }
    .encode()
    .expect("binding encode");
    (container, pin, binding, expect, authorizations)
}

#[test]
fn signed_genesis_pin_and_unique_first_binding_are_admitted() {
    let (container, pin, binding, expect, authorizations) = valid_input();
    let admitted = validate(
        &container,
        &pin,
        FirstBinding {
            bytes: &binding,
            expect: &expect,
            authorizations: &authorizations,
        },
        &ProfileSet::all(),
        &hasher,
        &AcceptSignatures::default(),
        &mut RootQLedger::default(),
    )
    .expect("bootstrap should validate");
    assert_eq!(admitted.first_binding.ctx.repo, expect.ctx.repo);
    assert_eq!(
        admitted.genesis.body().unwrap().region_tag,
        expect.genesis_region
    );
}

#[test]
fn new_policy_signature_cannot_replace_genesis_template_signatures() {
    let (container, pin, binding, expect, authorizations) = valid_input();
    assert!(matches!(
        validate(
            &container,
            &pin,
            FirstBinding {
                bytes: &binding,
                expect: &expect,
                authorizations: &authorizations
            },
            &ProfileSet::all(),
            &hasher,
            &AcceptSignatures {
                reject_template: true,
                ..Default::default()
            },
            &mut RootQLedger::default(),
        ),
        Err(BootstrapError::TemplateSignature { .. })
    ));
    assert_eq!(
        validate(
            &container,
            &pin,
            FirstBinding {
                bytes: &binding,
                expect: &expect,
                authorizations: &[]
            },
            &ProfileSet::all(),
            &hasher,
            &AcceptSignatures::default(),
            &mut RootQLedger::default(),
        )
        .unwrap_err(),
        BootstrapError::MissingThreshold
    );
}

#[test]
fn wrong_root_signature_pin_and_repeated_binding_are_refused() {
    let (container, mut pin, binding, expect, authorizations) = valid_input();
    assert_eq!(
        validate(
            &container,
            &pin,
            FirstBinding {
                bytes: &binding,
                expect: &expect,
                authorizations: &authorizations
            },
            &ProfileSet::all(),
            &hasher,
            &AcceptSignatures {
                reject_root: true,
                ..Default::default()
            },
            &mut RootQLedger::default(),
        )
        .unwrap_err(),
        BootstrapError::RootSignature
    );

    pin.region = b"eu-west-1".to_vec();
    assert!(matches!(
        validate(
            &container,
            &pin,
            FirstBinding {
                bytes: &binding,
                expect: &expect,
                authorizations: &authorizations
            },
            &ProfileSet::all(),
            &hasher,
            &AcceptSignatures::default(),
            &mut RootQLedger::default(),
        ),
        Err(BootstrapError::Pin(_))
    ));

    let (container, pin, binding, mut expect, authorizations) = valid_input();
    expect.repo_already_bound = true;
    assert_eq!(
        validate(
            &container,
            &pin,
            FirstBinding {
                bytes: &binding,
                expect: &expect,
                authorizations: &authorizations
            },
            &ProfileSet::all(),
            &hasher,
            &AcceptSignatures::default(),
            &mut RootQLedger::default(),
        )
        .unwrap_err(),
        BootstrapError::NotFirstBinding
    );
}

#[test]
fn first_binding_must_use_epoch_zero() {
    let (container, pin, binding, mut expect, authorizations) = valid_input();
    let mut first_binding = RepoBinding::decode(&binding, &expect).expect("binding decode");
    expect.ctx.policy_epoch = 1;
    first_binding.ctx.policy_epoch = 1;
    let binding = first_binding.encode().expect("binding encode");
    assert_eq!(
        validate(
            &container,
            &pin,
            FirstBinding {
                bytes: &binding,
                expect: &expect,
                authorizations: &authorizations,
            },
            &ProfileSet::all(),
            &hasher,
            &AcceptSignatures::default(),
            &mut RootQLedger::default(),
        )
        .unwrap_err(),
        BootstrapError::PolicyEpochMismatch
    );
}

fn personal_input() -> (Vec<u8>, PinFile, Vec<u8>, BindingExpect, Vec<RolePackage>) {
    let f = fixture();
    let g = f.decode().unwrap();
    let body = g.body().unwrap();
    let recovery = composite(0x23, 0x23);
    let (alg, public) = decode_typed_key(&recovery).unwrap();
    let recovery_id = pqvcs_server_identity::certificate_lifecycle::typed_key_ids(&alg, public)
        .unwrap()
        .0;
    let mut policy = pqvcs_wire::policy::Policy::decode(&body.initial_repo_policy).unwrap();
    policy.voters = vec![pqvcs_wire::policy::Voter {
        account: [3; 16],
        typed_pk: recovery.clone(),
        role: 2,
    }];
    policy.update_threshold = 1;
    policy.wait_enabled = false;
    let recovery_policy = [
        e::u(1),
        e::u(0),
        e::u(0),
        e::list(&[]),
        e::b(&recovery),
        e::b(&[]),
    ]
    .concat();
    let mut f = f
        .with_g("recoveryPolicy", e::b(&recovery_policy))
        .with_g("initialRepoPolicy", e::b(&policy.encode().unwrap()));
    f.pkgs = [
        (2, body.proposer_key),
        (4, body.proposer_key),
        (5, recovery_id),
        (6, recovery_id),
    ]
    .into_iter()
    .map(|(role, signer)| {
        [
            e::u(role),
            e::b(&signer),
            e::b(pqvcs_server_foundation::wire::ALG_COMPOSITE_RFC),
            e::b(b"sig"),
        ]
        .concat()
    })
    .collect();
    let (container, pin, binding, expect, _) = valid_fixture(f);
    let genesis = GenesisContainer::decode(&container, &ProfileSet::all(), &hasher).unwrap();
    let authorizations = genesis
        .packages
        .iter()
        .filter(|p| matches!(p.role, 4 | 5))
        .cloned()
        .collect();
    (container, pin, binding, expect, authorizations)
}

#[test]
fn personal_recovery_authorizes_first_binding_and_pop_cannot_replace_it() {
    let (container, pin, binding, expect, mut authorizations) = personal_input();
    let admit = |auth: &[RolePackage]| {
        validate(
            &container,
            &pin,
            FirstBinding {
                bytes: &binding,
                expect: &expect,
                authorizations: auth,
            },
            &ProfileSet::all(),
            &hasher,
            &AcceptSignatures::default(),
            &mut RootQLedger::default(),
        )
    };
    admit(&authorizations).unwrap();
    assert_eq!(
        admit(&authorizations[..1]).unwrap_err(),
        BootstrapError::MissingThreshold
    );
    authorizations[1].role = 6;
    assert_eq!(
        admit(&authorizations).unwrap_err(),
        BootstrapError::MissingThreshold
    );
    authorizations[1].role = 3;
    assert_eq!(
        admit(&authorizations).unwrap_err(),
        BootstrapError::MissingThreshold
    );
}

// Independent wire-table construction; signatures in these tests commit
// to the complete input so raw-payload and cross-role copies are refused.
fn expected_input(
    genesis: &GenesisContainer,
    p: &RolePackage,
    binding: Option<(&BindingExpect, &[u8])>,
) -> Vec<u8> {
    let g = genesis.body().unwrap();
    let proposer = composite(0x41, 0x42);
    let typed = if matches!(p.role, 2 | 4) {
        proposer.as_slice()
    } else {
        role_key(p.role, &p.signer, genesis).unwrap()
    };
    let (alg, public) = decode_typed_key(typed).unwrap();
    let (_, components) =
        pqvcs_server_identity::certificate_lifecycle::typed_key_ids(&alg, public).unwrap();
    let profile = if alg == pqvcs_server_foundation::wire::ALG_STRICT {
        pqvcs_server_foundation::wire::PROFILE_STRICT_ID
    } else {
        pqvcs_server_foundation::wire::PROFILE_DEFAULT_ID
    };
    let mut out = b"ord/auth/1\0".to_vec();
    out.extend(
        [
            e::b(profile),
            e::b(&alg),
            e::list(&components.iter().map(|k| e::b(k)).collect::<Vec<_>>()),
        ]
        .concat(),
    );
    let (ctx, event, tag, subject, prior) = match binding {
        None => (
            [
                e::b(&genesis.event.domain),
                e::b(&g.journal_log),
                e::b(&[]),
                e::b(&g.journal_log),
                e::u(0),
            ]
            .concat(),
            0,
            pqvcs_server_identity::authority_event::TAG,
            g.initial_repo_policy.as_slice(),
            Vec::new(),
        ),
        Some((expect, payload)) => (
            [
                e::b(&expect.ctx.domain),
                e::b(&expect.ctx.journal),
                e::b(&expect.ctx.repo),
                e::b(&expect.ctx.target_log),
                e::u(expect.ctx.policy_epoch),
            ]
            .concat(),
            8,
            pqvcs_server_identity::repo_binding::TAG,
            payload,
            hasher(&g.initial_repo_policy).to_array().to_vec(),
        ),
    };
    out.extend(
        [
            ctx,
            e::u(event),
            e::b(tag),
            e::u(p.role),
            e::b(&p.signer),
            e::b(subject),
            e::b(&prior),
        ]
        .concat(),
    );
    out
}

#[derive(Debug)]
struct InputSignatures;

impl BootstrapSignatureVerifier for InputSignatures {
    fn verify_root(
        &self,
        _: &[u8],
        _: &[u8],
        _: &[u8; 48],
        _: &[u8],
    ) -> Result<(), SignatureRefusal> {
        Ok(())
    }
    fn verify_role(
        &self,
        _: &[u8],
        _: &[u8],
        input: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureRefusal> {
        if hasher(input).as_bytes() == signature {
            Ok(())
        } else {
            Err(SignatureRefusal)
        }
    }
}

#[test]
fn scoped_signatures_verify_and_raw_or_cross_role_replays_fail() {
    for input in [valid_input(), personal_input()] {
        let (container, pin, binding, expect, mut authorizations) = input;
        let mut genesis =
            GenesisContainer::decode(&container, &ProfileSet::all(), &hasher).unwrap();
        let signatures: Vec<_> = genesis
            .packages
            .iter()
            .map(|p| {
                hasher(&expected_input(&genesis, p, None))
                    .to_array()
                    .to_vec()
            })
            .collect();
        for (p, sig) in genesis.packages.iter_mut().zip(signatures) {
            p.sig = sig;
        }
        for p in &mut authorizations {
            p.sig = hasher(&expected_input(&genesis, p, Some((&expect, &binding))))
                .to_array()
                .to_vec();
        }
        let admit = |g: &GenesisContainer, auth: &[RolePackage]| {
            validate(
                &g.encode().unwrap(),
                &pin,
                FirstBinding {
                    bytes: &binding,
                    expect: &expect,
                    authorizations: auth,
                },
                &ProfileSet::all(),
                &hasher,
                &InputSignatures,
                &mut RootQLedger::default(),
            )
        };
        admit(&genesis, &authorizations).unwrap();
        let mut replay = genesis.clone();
        let proposer_sig = replay
            .packages
            .iter()
            .find(|p| p.role == 2)
            .unwrap()
            .sig
            .clone();
        replay
            .packages
            .iter_mut()
            .find(|p| p.role == 4)
            .unwrap()
            .sig = proposer_sig;
        assert!(matches!(
            admit(&replay, &authorizations),
            Err(BootstrapError::TemplateSignature { role: 4, .. })
        ));
        if let Some(recovery) = genesis.packages.iter().find(|p| p.role == 5) {
            let mut replay = genesis.clone();
            replay
                .packages
                .iter_mut()
                .find(|p| p.role == 6)
                .unwrap()
                .sig = recovery.sig.clone();
            assert!(matches!(
                admit(&replay, &authorizations),
                Err(BootstrapError::TemplateSignature { role: 6, .. })
            ));
        }
        let mut raw = genesis.clone();
        raw.packages[0].sig = hasher(&genesis.body().unwrap().initial_repo_policy)
            .to_array()
            .to_vec();
        assert!(matches!(
            admit(&raw, &authorizations),
            Err(BootstrapError::TemplateSignature { .. })
        ));
        let owner = authorizations.iter_mut().find(|p| p.role == 4).unwrap();
        owner.sig = genesis
            .packages
            .iter()
            .find(|p| p.role == 4)
            .unwrap()
            .sig
            .clone();
        assert!(matches!(
            admit(&genesis, &authorizations),
            Err(BootstrapError::TemplateSignature { role: 4, .. })
        ));
    }
}

#[test]
fn verified_genesis_leaf_is_shared_with_certificate_admission_and_halts_on_reuse() {
    use pqvcs_server_identity::certificate_lifecycle::{CertificateLifecycle, RootPin};
    use pqvcs_server_identity::strict_cert_fixtures::{
        decode_vector, primary_certificate_fixture, strict_package_bytes, VECTOR_Q0,
    };
    let vector = decode_vector(&VECTOR_Q0).unwrap();
    let cert_fixture = primary_certificate_fixture().unwrap();
    let package = strict_package_bytes(
        &cert_fixture.certificate_payload,
        vector.q,
        &vector.signature,
    )
    .unwrap();
    let cert = pqvcs_server_identity::logkeycert_v2::decode(
        &cert_fixture.certificate_payload,
        &ProfileSet::all(),
    )
    .unwrap();
    let root_pin = RootPin::new(
        cert.domain,
        Profile::Strict,
        pqvcs_server_identity::logkeycert_v2::ROOT_ALG_HSS.to_vec(),
        vector.public_key.to_vec(),
    )
    .unwrap();
    let root = root_pin.root_key_id;
    let mut lifecycle =
        CertificateLifecycle::new(cert.domain, [0xaa; 16], ProfileSet::all(), root_pin).unwrap();
    let mut genesis = fixture().decode().unwrap();
    let pqvcs_server_identity::authority_event::Body::Genesis(g) = &mut genesis.event.body else {
        unreachable!()
    };
    g.root_algorithm = pqvcs_server_identity::logkeycert_v2::ROOT_ALG_HSS.to_vec();
    g.root_key_id = root;
    genesis.root_package.sig = vector.signature.to_vec();
    genesis.root_package.index = 0u32.to_be_bytes().to_vec();
    let mut ledger = RootQLedger::default();
    record_verified_root(&genesis, [1; 48], b"genesis evidence", &mut ledger).unwrap();
    record_verified_root(&genesis, [1; 48], b"genesis evidence", &mut ledger).unwrap();
    assert_eq!(ledger.len(), 1);
    let err = lifecycle
        .admit_certificate(&package, &mut ledger, None)
        .unwrap_err();
    let LifecycleError::QConflict(conflict) = err else {
        panic!("expected leaf conflict")
    };
    assert_eq!(conflict.first_package, b"genesis evidence");
    assert_eq!(conflict.conflicting_package, package);
    assert!(lifecycle.halted());
    assert!(matches!(
        record_verified_root(&genesis, [1; 48], b"genesis evidence", &mut ledger),
        Err(BootstrapError::RootLedger(LifecycleError::RootLedgerHalted))
    ));
    let mut ledger = RootQLedger::default();
    ledger
        .record_use(root, 0, [2; 48], b"certificate evidence")
        .unwrap();
    assert!(matches!(
        record_verified_root(&genesis, [1; 48], b"genesis evidence", &mut ledger),
        Err(BootstrapError::RootLedger(LifecycleError::QConflict(_)))
    ));
}
