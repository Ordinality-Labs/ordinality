//! Bootstrap admission (M4 task 2.15).
//!
//! Bootstrap is admitted only when the genesis container is structurally
//! valid, its root signature and every required template role signature have
//! been verified, the independent pin matches, and the first repository
//! binding names the pinned owner, genesis template, and region. This keeps a
//! repository policy from authorizing itself without the independent genesis
//! trust path. Hashing and signature verification remain injected boundaries.

use std::fmt;

use crate::cas::ObjectHasher;
use crate::config::ProfileSet;
use crate::external_pin::{PinFile, PinMismatch};
use crate::genesis_container::{GenesisContainer, RolePackage};
use crate::rec_codec::{RecordError, RecordErrorKind};
use crate::repo_binding::{Expect as BindingExpect, RepoBinding, WireError as BindingError};
use crate::rootdigest_v2::{self, RootPurpose};

/// Refusal from a cryptographic implementation. Details stay with the adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignatureRefusal;

/// Cryptographic operations required to admit a bootstrap package.
///
/// Root signatures cover the SHA-384 digest of `rootdigest/v2` purpose 2 over
/// the exact genesis event. Role signatures cover the exact epoch-zero policy
/// bytes; the role and signer have already been matched to the genesis roster.
pub trait BootstrapSignatureVerifier: fmt::Debug {
    /// Verifies the root's signature over the purpose-separated genesis digest.
    fn verify_root(
        &self,
        algorithm: &[u8],
        public_key: &[u8],
        digest48: &[u8; 48],
        signature: &[u8],
    ) -> Result<(), SignatureRefusal>;

    /// Verifies one role package over the exact initial template bytes.
    fn verify_role(
        &self,
        algorithm: &[u8],
        public_key: &[u8],
        template: &[u8],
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
            (crate::certificate_lifecycle::typed_key_ids(&algorithm, public)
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
                        crate::certificate_lifecycle::typed_key_ids(&alg, public).ok()
                    })
                    .is_some_and(|ids| ids.0 == *signer)
            }),
        11 => (!g.recovery.notice_typed_pk.is_empty())
            .then_some(g.recovery.notice_typed_pk.as_slice())
            .filter(|key| {
                decode_typed_key(key)
                    .and_then(|(alg, public)| {
                        crate::certificate_lifecycle::typed_key_ids(&alg, public).ok()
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
        crate::rec_codec::put_b(&mut value, &g.proposer_alg).map_err(BootstrapError::Genesis)?;
        crate::rec_codec::put_b(&mut value, &g.proposer_public).map_err(BootstrapError::Genesis)?;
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
    verifier
        .verify_role(&package.sig_alg, key, template, &package.sig)
        .map_err(|_| BootstrapError::TemplateSignature {
            role: package.role,
            signer: package.signer,
        })
}

fn decode_typed_key(bytes: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    let mut reader = crate::rec_codec::Reader::new(bytes);
    let algorithm = reader.b().ok()?.bytes.to_vec();
    let key = reader.b().ok()?.bytes;
    reader.finish().ok()?;
    Some((algorithm, key))
}

/// Verifies and admits one bootstrap package and its unique first binding.
pub fn validate<H: ObjectHasher, V: BootstrapSignatureVerifier>(
    container_bytes: &[u8],
    pin: &PinFile,
    binding: FirstBinding<'_>,
    enabled: &ProfileSet,
    hasher: &H,
    verifier: &V,
) -> Result<ValidatedBootstrap, BootstrapError> {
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
    for package in &genesis.packages {
        verify_role_package(package, &genesis, &g.initial_repo_policy, verifier)?;
    }
    let first_binding =
        RepoBinding::decode(binding.bytes, binding.expect).map_err(BootstrapError::Binding)?;
    let expected_template = hasher.digest(&g.initial_repo_policy).to_array();
    if binding.expect.ctx.domain != genesis.event.domain
        || binding.expect.ctx.journal != g.journal_log
        || binding.expect.genesis_template.algorithm != crate::repo_binding::HashAlgorithm::Sha384
        || binding.expect.genesis_template.digest.as_slice() != expected_template
        || binding.expect.genesis_region != g.region_tag
    {
        return Err(BootstrapError::Binding(BindingError {
            label: crate::repo_binding::ErrorLabel::ScopeMismatch,
            field: "template",
            offset: 0,
        }));
    }
    let initial_policy =
        crate::policy::Policy::decode(&g.initial_repo_policy).map_err(BootstrapError::Genesis)?;
    initial_policy
        .admit(enabled)
        .map_err(BootstrapError::Genesis)?;
    let mut authorized_voters = std::collections::BTreeSet::new();
    let mut owner_authorized = false;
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
        verify_role_package(package, &genesis, binding.bytes, verifier)?;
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
    use crate::genesis_container::tests::{fixture, hasher};
    use crate::repo_binding::{Ctx, HashAlgorithm, PayloadId};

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
        let f = fixture();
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
            let mut reader = crate::rec_codec::Reader::new(typed);
            let algorithm = reader.b().expect("admin algorithm").bytes.to_vec();
            let public = reader.b().expect("admin public key").bytes;
            package.signer = crate::certificate_lifecycle::typed_key_ids(&algorithm, public)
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
            )
            .unwrap_err(),
            BootstrapError::PolicyEpochMismatch
        );
    }
}
