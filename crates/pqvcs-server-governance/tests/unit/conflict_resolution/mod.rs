use pqvcs_server_error::error::DomainError;
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{Ctx, HashAlg, TypedId};
use pqvcs_server_governance::merge_resolution::MergeResolution;
use pqvcs_server_identity::delegation_v2::ActionType as DelegationActionType;
use pqvcs_server_identity::identity_replay::PURPOSE_LAND;
use pqvcs_server_identity::identity_v2::PRINCIPAL_HUMAN;
use pqvcs_server_ops::merge_conflict::{MergeConflict, MergeConflictHash};
use pqvcs_wire::policy::{Policy, Rule};

use aws_lc_rs::digest::{digest, SHA384, SHA512};
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_governance::conflict_resolution::{
    authorize_resolution, check_scoped_grant, classify_conflict_list, remote_conflicts_from_merge,
    resolution_id, retain_conflict, retain_conflicts, retain_merge_conflicts, AcceptanceWindow,
    AuthorizeResolutionInput, ConflictResolutionError, ConflictResolutionErrorKind,
    DelegationScopeFacts, HumanKeyFacts, HumanResolverFacts, RemoteConflictShape,
    RemoteConflictSidecar, ResolutionPrestate, ResolverFacts, RetainedConflict,
    ScopedAgentResolverFacts, SidecarReason,
};
use pqvcs_server_governance::merge_resolution::{MergeMode, SignatureAlgorithm, SignedHeader};
use pqvcs_server_ops::merge_conflict::{ConflictMode, ConflictSide, ConflictTerm};
use pqvcs_wire::policy::Voter;

const DOMAIN: [u8; 16] = [0xd0; 16];
const JOURNAL: [u8; 16] = [0x10; 16];
const REPO: [u8; 16] = [0x20; 16];
const TARGET_LOG: [u8; 16] = [0x30; 16];
const ACCOUNT: [u8; 16] = [0xa0; 16];
const KEY: [u8; 48] = [0x44; 48];
const PATH: &[u8] = b"src/conflicted.txt";

struct NativeHash;

impl MergeConflictHash for NativeHash {
    fn sha384(&self, bytes: &[u8]) -> [u8; 48] {
        let digest = digest(&SHA384, bytes);
        let mut out = [0; 48];
        out.copy_from_slice(digest.as_ref());
        out
    }

    fn sha512(&self, bytes: &[u8]) -> [u8; 64] {
        let digest = digest(&SHA512, bytes);
        let mut out = [0; 64];
        out.copy_from_slice(digest.as_ref());
        out
    }
}

fn id(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    }
}

fn ctx() -> Ctx {
    Ctx {
        domain: DOMAIN,
        journal: JOURNAL,
        repo: Some(REPO),
        target_log: TARGET_LOG,
        policy_epoch: 7,
    }
}

fn resolution_ctx() -> pqvcs_server_governance::merge_resolution::Ctx {
    pqvcs_server_governance::merge_resolution::Ctx {
        domain: DOMAIN,
        journal: JOURNAL,
        repo: REPO,
        target_log: TARGET_LOG,
        policy_epoch: 7,
    }
}

fn term(side: ConflictSide, ordinal: u64, mode: ConflictMode, fill: u8) -> ConflictTerm {
    let object_digest = if mode == ConflictMode::AbsentOrEmpty {
        Vec::new()
    } else {
        vec![fill; 48]
    };
    ConflictTerm {
        side,
        base_ordinal: ordinal,
        mode,
        object_digest,
    }
}

fn conflict() -> MergeConflict {
    MergeConflict {
        ctx: ctx(),
        main: id(0x20),
        source: id(0x21),
        bases: vec![id(0x30)],
        path: PATH.to_vec(),
        terms: vec![
            term(ConflictSide::Base, 1, ConflictMode::Blob, 0x41),
            term(ConflictSide::Main, 0, ConflictMode::Executable, 0x42),
            term(ConflictSide::Source, 0, ConflictMode::Symlink, 0x43),
        ],
        policy: id(0x77),
    }
}

fn retained() -> RetainedConflict {
    retain_conflict(conflict(), HashAlg::Sha384, &NativeHash).unwrap()
}

fn resolution(path: &[u8]) -> MergeResolution {
    let remote = retained();
    MergeResolution {
        signed_header: SignedHeader {
            profile: Profile::Strict,
            algorithm: SignatureAlgorithm::MlDsa87,
            key_ids: vec![KEY],
        },
        ctx: resolution_ctx(),
        conflict: resolution_id(remote.fingerprint()),
        path: path.to_vec(),
        mode: MergeMode::Blob,
        object_digest: vec![0x55; 48],
    }
}

fn expected() -> ResolutionPrestate {
    ResolutionPrestate {
        ctx: resolution_ctx(),
        main: id(0x20),
        source: id(0x21),
        bases: vec![id(0x30)],
        terms: conflict().terms,
        path: PATH.to_vec(),
        policy: id(0x77),
        chosen_mode: MergeMode::Blob,
        chosen_object_digest: vec![0x55; 48],
        window: AcceptanceWindow {
            lower_ms: 10,
            upper_ms: 20,
        },
    }
}

fn human_key() -> HumanKeyFacts {
    HumanKeyFacts {
        account: ACCOUNT,
        principal_kind: PRINCIPAL_HUMAN,
        active_at_prestate: true,
        account_frozen_at_prestate: false,
        purposes: PURPOSE_LAND,
        not_after_ms: 100,
    }
}

fn resolver() -> ResolverFacts {
    ResolverFacts::Human(HumanResolverFacts {
        key: human_key(),
        signed_header_key_ids: vec![KEY],
    })
}

fn human_facts_mut(facts: &mut ResolverFacts) -> &mut HumanResolverFacts {
    match facts {
        ResolverFacts::Human(facts) => facts,
        ResolverFacts::ScopedAgent(_) => panic!("expected direct human resolver facts"),
    }
}

fn delegation_ctx() -> pqvcs_server_identity::delegation_v2::Ctx {
    pqvcs_server_identity::delegation_v2::Ctx {
        domain: DOMAIN,
        journal: JOURNAL,
        repo: REPO,
        target_log: TARGET_LOG,
        policy_epoch: 7,
    }
}

fn scoped_agent() -> ResolverFacts {
    ResolverFacts::ScopedAgent(ScopedAgentResolverFacts {
        agent_signed_header_key_ids: vec![KEY],
        delegator: human_key(),
        delegation: DelegationScopeFacts {
            ctx: delegation_ctx(),
            path_patterns: vec![PATH.to_vec()],
            action_types: vec![DelegationActionType::Land],
            not_before_ms: 10,
            expiry_ms: 100,
            active_at_prestate: true,
        },
    })
}

fn scoped_facts_mut(facts: &mut ResolverFacts) -> &mut ScopedAgentResolverFacts {
    match facts {
        ResolverFacts::ScopedAgent(facts) => facts,
        ResolverFacts::Human(_) => panic!("expected scoped-agent resolver facts"),
    }
}

fn grant(effect: u64, pattern: &[u8]) -> Rule {
    Rule::Grant {
        purpose: PURPOSE_LAND,
        account: ACCOUNT,
        pattern: pattern.to_vec(),
        effect,
    }
}

fn policy(rules: Vec<Rule>) -> Policy {
    Policy {
        domain: DOMAIN,
        repo: Some(REPO),
        epoch: 7,
        previous: vec![0x66; 48],
        proposer_account: [0x99; 16],
        proposer_key: [0x99; 48],
        update_threshold: 1,
        voters: vec![Voter {
            account: [0x98; 16],
            typed_pk: vec![1; 2_596],
            role: 1,
        }],
        e5_human: 4,
        e5_agent: 4,
        wait_enabled: false,
        max_requests: 1,
        request_lifetime_ms: 1_000,
        rules,
    }
}

fn authorizing_policy() -> Policy {
    policy(vec![
        grant(1, PATH),
        pqvcs_wire::policy::Rule::Merge {
            pattern: b"**".to_vec(),
            mode: 2,
        },
    ])
}

fn input<'a>(
    remote: &'a RetainedConflict,
    resolution: &'a MergeResolution,
    expected: &'a ResolutionPrestate,
    resolver: &'a ResolverFacts,
    policy: &'a Policy,
    profiles: &'a ProfileSet,
) -> AuthorizeResolutionInput<'a> {
    AuthorizeResolutionInput {
        active_profiles: profiles,
        remote,
        resolution,
        expected,
        resolver,
        policy,
    }
}

mod part_1;
