//! Bootstrap admission (M4 task 2.15).
//!
//! Bootstrap is admitted only when the genesis container is structurally
//! valid, its root signature and every required template role signature have
//! been verified, the independent pin matches, and the first repository
//! binding names the pinned owner, genesis template, and region. This keeps a
//! repository policy from authorizing itself without the independent genesis
//! trust path. Hashing and signature verification remain injected boundaries.

use std::fmt;

use crate::external_pin::{PinFile, PinMismatch};
use crate::genesis_container::{GenesisContainer, RolePackage};
use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{
    put_b, put_u64, Ctx, RecordError, RecordErrorKind, SignedHeader,
};
use pqvcs_server_identity::certificate_lifecycle::{LifecycleError, RootQLedger};
use pqvcs_server_identity::repo_binding::{
    Expect as BindingExpect, RepoBinding, WireError as BindingError,
};
use pqvcs_server_identity::rootdigest_v2::{self, RootPurpose};
use pqvcs_server_ops::cas::ObjectHasher;

/// Refusal from a cryptographic implementation. Details stay with the adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureRefusal;

/// Cryptographic operations required to admit a bootstrap package.
///
/// Root signatures cover the SHA-384 digest of `rootdigest/v2` purpose 2 over
/// the exact genesis event. Role signatures cover the canonical scoped
/// `ord/auth/1` input, including the exact template or binding payload.
pub trait BootstrapSignatureVerifier: fmt::Debug {
    /// Verifies the root's signature over the purpose-separated genesis digest.
    fn verify_root(
        &self,
        algorithm: &[u8],
        public_key: &[u8],
        digest48: &[u8; 48],
        signature: &[u8],
    ) -> Result<(), SignatureRefusal>;

    /// Verifies one role package over its complete scoped authorization input.
    fn verify_role(
        &self,
        algorithm: &[u8],
        public_key: &[u8],
        signing_input: &[u8],
        signature: &[u8],
    ) -> Result<(), SignatureRefusal>;
}

/// Inputs for the unique first repository binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstBinding<'a> {
    /// Canonical `repo-binding/v1` payload.
    pub bytes: &'a [u8],
    /// Expected scope and verifier pre-state; both uniqueness flags must be false.
    pub expect: &'a BindingExpect,
    /// Signatures from the genesis governance roster over the exact binding bytes.
    pub authorizations: &'a [RolePackage],
}

/// Successfully verified bootstrap evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedBootstrap {
    /// Decoded, checked genesis package.
    pub genesis: GenesisContainer,
    /// The first bound repository.
    pub first_binding: RepoBinding,
}

/// Bootstrap admission refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootstrapError {
    /// Genesis bytes failed structural or cross-field validation.
    Genesis(RecordError),
    /// The external pin did not match the genesis package.
    Pin(PinMismatch),
    /// The root signature could not be verified.
    RootSignature,
    /// Verified strict-root leaf evidence conflicts or the shared ledger halted.
    RootLedger(LifecycleError),
    /// A required template role signature could not be verified.
    TemplateSignature {
        /// Genesis role whose template signature failed.
        role: u64,
        /// Signer Key_ID from the role package.
        signer: [u8; 48],
    },
    /// The proposed first binding was already used in its pre-state.
    NotFirstBinding,
    /// The first binding payload did not match the genesis pin or scope.
    Binding(BindingError),
    /// The binding's owner differs from the pinned initial owner.
    OwnerMismatch,
    /// The unique first binding must use the genesis policy epoch.
    PolicyEpochMismatch,
    /// The first binding lacks a distinct genesis-roster threshold.
    MissingThreshold,
}

fn record_error(kind: RecordErrorKind) -> RecordError {
    RecordError::new(kind, 0)
}

fn role_key<'a>(role: u64, signer: &[u8; 48], genesis: &'a GenesisContainer) -> Option<&'a [u8]> {
    let g = genesis.body().ok()?;
    match role {
        2 | 4 => None, // Proposer keys are assembled in `verify_role_package`.
        3 => g.recovery.admins.iter().find_map(|(_, key)| {
            let (algorithm, public) = decode_typed_key(key)?;
            (pqvcs_server_identity::certificate_lifecycle::typed_key_ids(&algorithm, public)
                .ok()?
                .0
                == *signer)
                .then_some(key.as_slice())
        }),
        5 | 6 => (!g.recovery.personal_recovery_typed_pk.is_empty())
            .then_some(g.recovery.personal_recovery_typed_pk.as_slice())
            .filter(|key| {
                decode_typed_key(key)
                    .and_then(|(alg, public)| {
                        pqvcs_server_identity::certificate_lifecycle::typed_key_ids(&alg, public)
                            .ok()
                    })
                    .is_some_and(|ids| ids.0 == *signer)
            }),
        11 => (!g.recovery.notice_typed_pk.is_empty())
            .then_some(g.recovery.notice_typed_pk.as_slice())
            .filter(|key| {
                decode_typed_key(key)
                    .and_then(|(alg, public)| {
                        pqvcs_server_identity::certificate_lifecycle::typed_key_ids(&alg, public)
                            .ok()
                    })
                    .is_some_and(|ids| ids.0 == *signer)
            }),
        _ => None,
    }
}

fn verify_role_package<V: BootstrapSignatureVerifier>(
    package: &RolePackage,
    genesis: &GenesisContainer,
    template: &[u8],
    scope: &RoleScope,
    enabled: &ProfileSet,
    verifier: &V,
) -> Result<(), BootstrapError> {
    let g = genesis.body().map_err(BootstrapError::Genesis)?;
    let proposer_typed;
    let public = if matches!(package.role, 2 | 4) {
        if package.signer != g.proposer_key {
            return Err(BootstrapError::TemplateSignature {
                role: package.role,
                signer: package.signer,
            });
        }
        let mut value = Vec::new();
        pqvcs_server_foundation::rec_codec::put_b(&mut value, &g.proposer_alg)
            .map_err(BootstrapError::Genesis)?;
        pqvcs_server_foundation::rec_codec::put_b(&mut value, &g.proposer_public)
            .map_err(BootstrapError::Genesis)?;
        proposer_typed = value;
        proposer_typed.as_slice()
    } else {
        role_key(package.role, &package.signer, genesis).ok_or(
            BootstrapError::TemplateSignature {
                role: package.role,
                signer: package.signer,
            },
        )?
    };
    let (algorithm, key) = decode_typed_key(public).ok_or(BootstrapError::TemplateSignature {
        role: package.role,
        signer: package.signer,
    })?;
    if package.sig_alg != algorithm {
        return Err(BootstrapError::TemplateSignature {
            role: package.role,
            signer: package.signer,
        });
    }
    let (_, key_ids) = pqvcs_server_identity::certificate_lifecycle::typed_key_ids(&algorithm, key)
        .map_err(|_| BootstrapError::TemplateSignature {
            role: package.role,
            signer: package.signer,
        })?;
    let header = SignedHeader {
        profile: if algorithm == pqvcs_server_foundation::wire::ALG_STRICT {
            Profile::Strict
        } else {
            Profile::Default
        },
        algorithm,
        key_ids,
        profile_offset: 0,
    };
    header.admit(enabled).map_err(BootstrapError::Genesis)?;
    let input = scope
        .signing_input(&header, package, template)
        .map_err(BootstrapError::Genesis)?;
    verifier
        .verify_role(&package.sig_alg, key, &input, &package.sig)
        .map_err(|_| BootstrapError::TemplateSignature {
            role: package.role,
            signer: package.signer,
        })
}

/// Wire-table authorization scope. Uses the current 16-byte D identifiers
/// and canonical SH encoding, as certificate_lifecycle does for type 7.
struct RoleScope {
    ctx: Ctx,
    event_type: u64,
    tag: &'static [u8],
    prior_policy: Vec<u8>,
}

impl RoleScope {
    fn signing_input(
        &self,
        header: &SignedHeader,
        package: &RolePackage,
        subject: &[u8],
    ) -> Result<Vec<u8>, RecordError> {
        let mut out = pqvcs_server_identity::endorsement::AUTH_INPUT_PREFIX.to_vec();
        header.encode(&mut out)?;
        self.ctx.encode(&mut out)?;
        put_u64(&mut out, self.event_type);
        put_b(&mut out, self.tag)?;
        put_u64(&mut out, package.role);
        put_b(&mut out, &package.signer)?;
        put_b(&mut out, subject)?;
        put_b(&mut out, &self.prior_policy)?;
        Ok(out)
    }
}

fn decode_typed_key(bytes: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    let mut reader = pqvcs_server_foundation::rec_codec::Reader::new(bytes);
    let algorithm = reader.b().ok()?.bytes.to_vec();
    let key = reader.b().ok()?.bytes;
    reader.finish().ok()?;
    Some((algorithm, key))
}

fn record_verified_root(
    genesis: &GenesisContainer,
    digest: [u8; 48],
    evidence: &[u8],
    ledger: &mut RootQLedger,
) -> Result<(), BootstrapError> {
    let g = genesis.body().map_err(BootstrapError::Genesis)?;
    if g.root_algorithm == pqvcs_server_identity::logkeycert_v2::ROOT_ALG_HSS {
        let signature =
            pqvcs_server_identity::strict_hss_l1::HssL1Signature::decode(&genesis.root_package.sig)
                .map_err(|_| BootstrapError::RootSignature)?;
        if genesis.root_package.index != signature.q().to_be_bytes() {
            return Err(BootstrapError::RootSignature);
        }
        ledger
            .record_use(g.root_key_id, signature.q(), digest, evidence)
            .map_err(BootstrapError::RootLedger)?;
    } else if !genesis.root_package.index.is_empty() {
        return Err(BootstrapError::RootSignature);
    }
    Ok(())
}

/// Verifies and admits one bootstrap package and its unique first binding.
/// Pass the same durable root ledger used for certificate admission. Verified
/// genesis leaf evidence is retained even if later bootstrap checks refuse.
pub fn validate<H: ObjectHasher, V: BootstrapSignatureVerifier>(
    container_bytes: &[u8],
    pin: &PinFile,
    binding: FirstBinding<'_>,
    enabled: &ProfileSet,
    hasher: &H,
    verifier: &V,
    ledger: &mut RootQLedger,
) -> Result<ValidatedBootstrap, BootstrapError> {
    if ledger.conflict().is_some() {
        return Err(BootstrapError::RootLedger(LifecycleError::RootLedgerHalted));
    }
    if binding.expect.repo_already_bound || binding.expect.target_log_already_bound {
        return Err(BootstrapError::NotFirstBinding);
    }
    if binding.expect.ctx.policy_epoch != 0 {
        return Err(BootstrapError::PolicyEpochMismatch);
    }
    let genesis = GenesisContainer::decode(container_bytes, enabled, hasher)
        .map_err(BootstrapError::Genesis)?;
    pin.check(&genesis, hasher).map_err(BootstrapError::Pin)?;
    let g = genesis.body().map_err(BootstrapError::Genesis)?;
    let root_record = rootdigest_v2::encode(RootPurpose::AuthorityGenesis, &genesis.genesis)
        .map_err(|_| BootstrapError::Genesis(record_error(RecordErrorKind::InvalidValue)))?;
    let root_digest = hasher.digest(&root_record).to_array();
    verifier
        .verify_root(
            &g.root_algorithm,
            &g.root_key_bytes,
            &root_digest,
            &genesis.root_package.sig,
        )
        .map_err(|_| BootstrapError::RootSignature)?;
    record_verified_root(&genesis, root_digest, container_bytes, ledger)?;
    let template_scope = RoleScope {
        ctx: Ctx {
            domain: genesis.event.domain,
            journal: g.journal_log,
            repo: None,
            target_log: g.journal_log,
            policy_epoch: 0,
        },
        event_type: 0,
        tag: pqvcs_server_identity::authority_event::TAG,
        prior_policy: Vec::new(),
    };
    for package in &genesis.packages {
        verify_role_package(
            package,
            &genesis,
            &g.initial_repo_policy,
            &template_scope,
            enabled,
            verifier,
        )?;
    }
    let first_binding =
        RepoBinding::decode(binding.bytes, binding.expect).map_err(BootstrapError::Binding)?;
    let expected_template = hasher.digest(&g.initial_repo_policy).to_array();
    if binding.expect.ctx.domain != genesis.event.domain
        || binding.expect.ctx.journal != g.journal_log
        || binding.expect.genesis_template.algorithm
            != pqvcs_server_identity::repo_binding::HashAlgorithm::Sha384
        || binding.expect.genesis_template.digest.as_slice() != expected_template
        || binding.expect.genesis_region != g.region_tag
    {
        return Err(BootstrapError::Binding(BindingError {
            label: pqvcs_server_identity::repo_binding::ErrorLabel::ScopeMismatch,
            field: "template",
            offset: 0,
        }));
    }
    let initial_policy = pqvcs_wire::policy::Policy::decode(&g.initial_repo_policy)
        .map_err(BootstrapError::Genesis)?;
    initial_policy
        .admit(enabled)
        .map_err(BootstrapError::Genesis)?;
    let mut authorized_voters = std::collections::BTreeSet::new();
    let mut owner_authorized = false;
    let binding_scope = RoleScope {
        ctx: Ctx {
            domain: first_binding.ctx.domain,
            journal: first_binding.ctx.journal,
            repo: Some(first_binding.ctx.repo),
            target_log: first_binding.ctx.target_log,
            policy_epoch: 0,
        },
        event_type: 8,
        tag: pqvcs_server_identity::repo_binding::TAG,
        prior_policy: expected_template.to_vec(),
    };
    for package in binding.authorizations {
        let voter_role = match package.role {
            3 => g.recovery.mode == 2,
            5 => g.recovery.mode == 1,
            _ => false,
        };
        let allowed_role = match package.role {
            3 | 5 => voter_role,
            4 => !owner_authorized && package.signer == g.proposer_key,
            _ => false,
        };
        if !allowed_role
            || (matches!(package.role, 3 | 5) && !authorized_voters.insert(package.signer))
        {
            return Err(BootstrapError::MissingThreshold);
        }
        verify_role_package(
            package,
            &genesis,
            binding.bytes,
            &binding_scope,
            enabled,
            verifier,
        )?;
        if package.role == 4 {
            owner_authorized = true;
        }
    }
    if !owner_authorized
        || u64::try_from(authorized_voters.len()).unwrap_or(u64::MAX)
            < initial_policy.update_threshold
    {
        return Err(BootstrapError::MissingThreshold);
    }
    if first_binding.owner != g.initial_owner || first_binding.owner != pin.owner {
        return Err(BootstrapError::OwnerMismatch);
    }
    Ok(ValidatedBootstrap {
        genesis,
        first_binding,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::external_pin::tests::pin_for;
    use crate::genesis_container::tests::{composite, fixture, hasher, Fx};
    use pqvcs_server_identity::repo_binding::{Ctx, HashAlgorithm, PayloadId};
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
            CertificateLifecycle::new(cert.domain, [0xaa; 16], ProfileSet::all(), root_pin)
                .unwrap();
        let mut genesis = fixture().decode().unwrap();
        let pqvcs_server_identity::authority_event::Body::Genesis(g) = &mut genesis.event.body
        else {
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
}
