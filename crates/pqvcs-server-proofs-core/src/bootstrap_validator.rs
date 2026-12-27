//! Bootstrap admission (M4 task 2.15).
//!
//! Bootstrap is admitted only when the genesis container is structurally
//! valid, its root signature and every required template role signature have
//! been verified, the independent pin matches, and the first repository
//! binding names the pinned owner, genesis template, and region. This keeps a
//! repository policy from authorizing itself without the independent genesis
//! trust path. Hashing and signature verification remain injected boundaries.

use std::fmt;

use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::rec_codec::{
    put_b, put_u64, Ctx, RecordError, RecordErrorKind, SignedHeader,
};
use pqvcs_server_identity::certificate_lifecycle::{LifecycleError, RootQLedger};
use pqvcs_server_identity::repo_binding::{
    Expect as BindingExpect, RepoBinding, WireError as BindingError,
};
use pqvcs_server_identity::rootdigest_v2::{self, RootPurpose};
use pqvcs_server_ops_core::cas::ObjectHasher;
use pqvcs_server_proofs_custody::external_pin::{PinFile, PinMismatch};
use pqvcs_server_proofs_custody::genesis_container::{GenesisContainer, RolePackage};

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

#[doc(hidden)]
pub fn role_key<'a>(
    role: u64,
    signer: &[u8; 48],
    genesis: &'a GenesisContainer,
) -> Option<&'a [u8]> {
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

#[doc(hidden)]
pub fn decode_typed_key(bytes: &[u8]) -> Option<(Vec<u8>, &[u8])> {
    let mut reader = pqvcs_server_foundation::rec_codec::Reader::new(bytes);
    let algorithm = reader.b().ok()?.bytes.to_vec();
    let key = reader.b().ok()?.bytes;
    reader.finish().ok()?;
    Some((algorithm, key))
}

#[doc(hidden)]
pub fn record_verified_root(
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
