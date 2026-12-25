use pqvcs_server_error::error::{DomainError, RefusalReason};
use pqvcs_server_governance::conflict_resolution::AuthorizedResolution;
use pqvcs_server_governance::merge_record::{
    HashAlgorithm, MergeRecord, ObjectId as RecordObjectId,
};
use pqvcs_server_governance::merge_resolution::{
    MergeMode, MergeResolution, ObjectId as ResolutionObjectId,
};
use pqvcs_server_ops::dag_bases::{DagBaseErrorKind, DagLimits, DagLookup};
use pqvcs_server_ops::merge::{
    merge_base_set, BaseSnapshot, MergeInput, MergeLimits, MergeOutcome, MergedEntry, MergedTree,
    TreeEntry, TreeObjectMode, TreeSnapshot, MERGE_ENGINE_ID, MERGE_ENGINE_VERSION,
};
use pqvcs_server_ops::merge_conflict::MergeConflictHash;
use pqvcs_wire::policy::Policy;
use std::collections::BTreeMap;

// Feature: m4-server-core, Property AT-08/AT-C16: Tier 2 replay recomputation and first failing positions

use aws_lc_rs::digest::{digest, SHA384, SHA512};
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_governance::merge_resolution::{SignatureAlgorithm, SignedHeader};
use pqvcs_server_governance::tier2_replay::{
    replay_merge, ReplayError, ReplayErrorKind, ReplayLookup, ReplayPosition,
    ResolutionBudgetExceeded, ResolutionEvidence, ResolutionObject, ResolutionObjectBudget,
    ResultTreeHash, Tier2ReplayInput, Tier2ReplaySuccess, TrustedReplayContext,
};
use pqvcs_wire::policy::{Rule, Voter};

const REPO: [u8; 16] = [8; 16];
const PATH: &[u8] = b"a.txt";

fn id(fill: u8) -> Vec<u8> {
    vec![fill; 48]
}

fn digest_bytes(algorithm: HashAlgorithm, bytes: &[u8]) -> Vec<u8> {
    match algorithm {
        HashAlgorithm::Sha384 => digest(&SHA384, bytes).as_ref().to_vec(),
        HashAlgorithm::Sha512 => digest(&SHA512, bytes).as_ref().to_vec(),
    }
}

struct NativeHash;

impl MergeConflictHash for NativeHash {
    fn sha384(&self, bytes: &[u8]) -> [u8; 48] {
        let mut out = [0; 48];
        out.copy_from_slice(digest(&SHA384, bytes).as_ref());
        out
    }

    fn sha512(&self, bytes: &[u8]) -> [u8; 64] {
        let mut out = [0; 64];
        out.copy_from_slice(digest(&SHA512, bytes).as_ref());
        out
    }
}

fn canonical_test_tree(tree: &MergedTree) -> Vec<u8> {
    let mut out = b"tier2-test-tree".to_vec();
    for (path, entry) in tree.entries() {
        out.extend_from_slice(&(path.len() as u32).to_be_bytes());
        out.extend_from_slice(path);
        out.push(match entry.mode {
            TreeObjectMode::Blob => 1,
            TreeObjectMode::Executable => 2,
            TreeObjectMode::Symlink => 3,
            TreeObjectMode::GitLink => 4,
            TreeObjectMode::Directory => 5,
        });
        out.extend_from_slice(&(entry.bytes.len() as u32).to_be_bytes());
        out.extend_from_slice(&entry.bytes);
    }
    out
}

struct TestTreeHash;

impl ResultTreeHash for TestTreeHash {
    fn result_tree_digest(&self, algorithm: HashAlgorithm, tree: &MergedTree) -> Option<Vec<u8>> {
        Some(digest_bytes(algorithm, &canonical_test_tree(tree)))
    }
}

#[derive(Debug, Clone, PartialEq)]
struct TestLookup {
    parent_map: BTreeMap<Vec<u8>, Vec<Vec<u8>>>,
    tree_map: BTreeMap<Vec<u8>, TreeSnapshot>,
    object_map: BTreeMap<Vec<u8>, ResolutionObject>,
}

impl DagLookup for TestLookup {
    fn parents(&mut self, node: &[u8]) -> Option<Vec<Vec<u8>>> {
        self.parent_map.get(node).cloned()
    }
}

impl ReplayLookup for TestLookup {
    fn tree(&mut self, entry_id: &[u8]) -> Option<TreeSnapshot> {
        self.tree_map.get(entry_id).cloned()
    }

    fn resolution_object(
        &mut self,
        _mode: TreeObjectMode,
        object_digest: &[u8],
        budget: ResolutionObjectBudget,
    ) -> Result<Option<ResolutionObject>, ResolutionBudgetExceeded> {
        let Some(object) = self.object_map.get(object_digest) else {
            return Ok(None);
        };
        budget.check(object)?;
        Ok(Some(object.clone()))
    }
}

fn entry(mode: TreeObjectMode, digest_fill: u8, bytes: &[u8]) -> TreeEntry {
    TreeEntry::new(mode, vec![digest_fill; 48], bytes.to_vec()).unwrap()
}

fn snapshot(entries: Vec<(&[u8], TreeEntry)>) -> TreeSnapshot {
    TreeSnapshot::new(
        entries
            .into_iter()
            .map(|(path, entry)| (path.to_vec(), entry))
            .collect(),
    )
    .unwrap()
}

fn policy() -> Policy {
    Policy {
        domain: [9; 16],
        repo: Some(REPO),
        epoch: 1,
        previous: vec![0; 48],
        proposer_account: [1; 16],
        proposer_key: [2; 48],
        update_threshold: 1,
        voters: vec![Voter {
            account: [3; 16],
            typed_pk: b"typed-test-key".to_vec(),
            role: 1,
        }],
        e5_human: 4,
        e5_agent: 4,
        wait_enabled: false,
        max_requests: 1,
        request_lifetime_ms: 1,
        rules: vec![Rule::Merge {
            pattern: b"**".to_vec(),
            mode: 1,
        }],
    }
}

fn policy_id(policy: &Policy) -> Vec<u8> {
    digest_bytes(HashAlgorithm::Sha384, &policy.encode().unwrap())
}

fn typed_result(tree: &MergedTree) -> RecordObjectId {
    RecordObjectId {
        algorithm: HashAlgorithm::Sha384,
        digest: TestTreeHash
            .result_tree_digest(HashAlgorithm::Sha384, tree)
            .unwrap(),
    }
}

struct CleanFixture {
    lookup: TestLookup,
    policy: Policy,
    record: MergeRecord,
    base: Vec<u8>,
    main: Vec<u8>,
    source: Vec<u8>,
}

fn clean_fixture(heads_equal: bool) -> CleanFixture {
    let base = id(0xb0);
    let main = id(0xa0);
    let source = id(0xc0);
    let base_tree = snapshot(vec![(PATH, entry(TreeObjectMode::Blob, 1, b"base\n"))]);
    let main_tree = snapshot(vec![(PATH, entry(TreeObjectMode::Blob, 2, b"main\n"))]);
    let source_tree = if heads_equal {
        main_tree.clone()
    } else {
        base_tree.clone()
    };
    let policy = policy();
    let bases = vec![BaseSnapshot {
        entry_id: base.clone(),
        tree: base_tree.clone(),
    }];
    let outcome = merge_base_set(MergeInput {
        bases: &bases,
        main: &main_tree,
        source: &source_tree,
        policy: &policy,
        engine_version: MERGE_ENGINE_VERSION,
        limits: MergeLimits::interface_default(),
    })
    .unwrap();
    let MergeOutcome::Merged(result) = outcome else {
        panic!("clean fixture must merge");
    };
    let record = MergeRecord {
        engine_id: MERGE_ENGINE_ID.to_vec(),
        engine_version: MERGE_ENGINE_VERSION,
        repo: REPO,
        actual_head: main.clone(),
        source: source.clone(),
        bases: vec![base.clone()],
        policy_id: policy_id(&policy),
        resolutions: Vec::new(),
        result_tree: typed_result(&result),
    };
    let mut parent_map = BTreeMap::new();
    parent_map.insert(base.clone(), Vec::new());
    parent_map.insert(main.clone(), vec![base.clone()]);
    parent_map.insert(source.clone(), vec![base.clone()]);
    let mut tree_map = BTreeMap::new();
    tree_map.insert(base.clone(), base_tree);
    tree_map.insert(main.clone(), main_tree);
    tree_map.insert(source.clone(), source_tree);
    CleanFixture {
        lookup: TestLookup {
            parent_map,
            tree_map,
            object_map: BTreeMap::new(),
        },
        policy,
        record,
        base,
        main,
        source,
    }
}

fn replay<'a>(
    lookup: &mut TestLookup,
    record: &'a MergeRecord,
    policy: &'a Policy,
    resolutions: &'a [ResolutionEvidence<'a>],
) -> Result<Tier2ReplaySuccess, ReplayError> {
    replay_with_pins(
        lookup,
        record,
        policy,
        resolutions,
        TrustedReplayContext {
            repo: record.repo,
            actual_head: record.actual_head.clone(),
            source: record.source.clone(),
            policy_id: record.policy_id.clone(),
            hash_algorithm: record.result_tree.algorithm,
            conflict_context: pqvcs_server_foundation::rec_codec::Ctx {
                domain: [9; 16],
                journal: [4; 16],
                repo: Some(REPO),
                target_log: [5; 16],
                policy_epoch: 1,
            },
        },
        MergeLimits::interface_default(),
    )
}

fn replay_with_pins<'a>(
    lookup: &mut TestLookup,
    record: &'a MergeRecord,
    policy: &'a Policy,
    resolutions: &'a [ResolutionEvidence<'a>],
    trusted: TrustedReplayContext,
    merge_limits: MergeLimits,
) -> Result<Tier2ReplaySuccess, ReplayError> {
    replay_merge(
        lookup,
        Tier2ReplayInput {
            record,
            policy,
            resolutions,
            merge_limits,
            dag_limits: DagLimits::interface_default(),
            trusted,
        },
        &NativeHash,
        &TestTreeHash,
    )
}

fn expect_error(
    outcome: Result<Tier2ReplaySuccess, ReplayError>,
    kind: ReplayErrorKind,
    position: ReplayPosition,
) -> ReplayError {
    let error = outcome.expect_err("mutant must fail");
    assert_eq!(error.kind(), kind);
    assert_eq!(error.position(), position);
    error
}

struct ConflictFixture {
    lookup: TestLookup,
    policy: Policy,
    record: MergeRecord,
    resolution: MergeResolution,
    authorized: AuthorizedResolution,
}

fn signed_header() -> SignedHeader {
    SignedHeader {
        profile: Profile::Strict,
        algorithm: SignatureAlgorithm::MlDsa87,
        key_ids: vec![[7; 48]],
    }
}

fn conflict_fixture(include_resolution: bool) -> ConflictFixture {
    let base = id(0xb0);
    let main = id(0xa0);
    let source = id(0xc0);
    let base_tree = snapshot(vec![(PATH, entry(TreeObjectMode::Blob, 1, b"base\n"))]);
    let main_tree = snapshot(vec![(PATH, entry(TreeObjectMode::Blob, 2, b"main\n"))]);
    let source_tree = snapshot(vec![(PATH, entry(TreeObjectMode::Blob, 3, b"source\n"))]);
    let policy = policy();
    let object_digest = vec![0x99; 48];
    let resolution = MergeResolution {
        signed_header: signed_header(),
        ctx: pqvcs_server_governance::merge_resolution::Ctx {
            domain: [9; 16],
            journal: [4; 16],
            repo: REPO,
            target_log: [5; 16],
            policy_epoch: 1,
        },
        conflict: ResolutionObjectId {
            algorithm: pqvcs_server_governance::merge_resolution::HashAlgorithm::Sha384,
            digest: vec![0; 48],
        },
        path: PATH.to_vec(),
        mode: MergeMode::Blob,
        object_digest: object_digest.clone(),
    };
    let authorized = AuthorizedResolution {
        conflict_fingerprint: TypedId {
            alg: HashAlg::Sha384,
            digest: vec![0; 48],
        },
        path: PATH.to_vec(),
        mode: MergeMode::Blob,
        object_digest: object_digest.clone(),
        resolver_account: [6; 16],
    };

    let mut entries = BTreeMap::new();
    entries.insert(
        PATH.to_vec(),
        MergedEntry {
            mode: TreeObjectMode::Blob,
            bytes: b"resolved\n".to_vec(),
        },
    );
    let expected = MergedTree::new(entries).unwrap();
    let resolution_record_id = RecordObjectId {
        algorithm: HashAlgorithm::Sha384,
        digest: digest_bytes(HashAlgorithm::Sha384, &resolution.encode().unwrap()),
    };
    let mut record = MergeRecord {
        engine_id: MERGE_ENGINE_ID.to_vec(),
        engine_version: MERGE_ENGINE_VERSION,
        repo: REPO,
        actual_head: main.clone(),
        source: source.clone(),
        bases: vec![base.clone()],
        policy_id: policy_id(&policy),
        resolutions: if include_resolution {
            vec![resolution_record_id]
        } else {
            Vec::new()
        },
        result_tree: typed_result(&expected),
    };
    let mut parent_map = BTreeMap::new();
    parent_map.insert(base.clone(), Vec::new());
    parent_map.insert(main.clone(), vec![base.clone()]);
    parent_map.insert(source.clone(), vec![base.clone()]);
    let mut tree_map = BTreeMap::new();
    tree_map.insert(base.clone(), base_tree);
    tree_map.insert(main.clone(), main_tree);
    tree_map.insert(source.clone(), source_tree);
    let conflict = match merge_base_set(MergeInput {
        bases: &[BaseSnapshot {
            entry_id: base.clone(),
            tree: snapshot(vec![(PATH, entry(TreeObjectMode::Blob, 1, b"base\n"))]),
        }],
        main: tree_map.get(&main).unwrap(),
        source: tree_map.get(&source).unwrap(),
        policy: &policy,
        engine_version: MERGE_ENGINE_VERSION,
        limits: MergeLimits::interface_default(),
    })
    .unwrap()
    {
        MergeOutcome::Conflict(set) => set.conflicts()[0].clone(),
        _ => panic!("conflict fixture must conflict"),
    };
    let conflict_record = pqvcs_server_ops::merge_conflict::MergeConflict {
        ctx: pqvcs_server_foundation::rec_codec::Ctx {
            domain: [9; 16],
            journal: [4; 16],
            repo: Some(REPO),
            target_log: [5; 16],
            policy_epoch: 1,
        },
        main: TypedId {
            alg: HashAlg::Sha384,
            digest: main.clone(),
        },
        source: TypedId {
            alg: HashAlg::Sha384,
            digest: source.clone(),
        },
        bases: vec![TypedId {
            alg: HashAlg::Sha384,
            digest: base.clone(),
        }],
        path: conflict.path,
        terms: conflict.terms,
        policy: TypedId {
            alg: HashAlg::Sha384,
            digest: policy_id(&policy),
        },
    };
    let conflict_digest = conflict_record
        .fingerprint(HashAlg::Sha384, &NativeHash)
        .unwrap()
        .digest;
    let resolution = MergeResolution {
        conflict: ResolutionObjectId {
            algorithm: pqvcs_server_governance::merge_resolution::HashAlgorithm::Sha384,
            digest: conflict_digest.clone(),
        },
        ..resolution
    };
    let authorized = AuthorizedResolution {
        conflict_fingerprint: TypedId {
            alg: HashAlg::Sha384,
            digest: conflict_digest,
        },
        ..authorized
    };
    record.resolutions = if include_resolution {
        vec![RecordObjectId {
            algorithm: HashAlgorithm::Sha384,
            digest: digest_bytes(HashAlgorithm::Sha384, &resolution.encode().unwrap()),
        }]
    } else {
        Vec::new()
    };
    let mut object_map = BTreeMap::new();
    object_map.insert(
        object_digest.clone(),
        ResolutionObject {
            root: TreeEntry::new(
                TreeObjectMode::Blob,
                object_digest.clone(),
                b"resolved\n".to_vec(),
            )
            .unwrap(),
            descendants: Vec::new(),
        },
    );
    ConflictFixture {
        lookup: TestLookup {
            parent_map,
            tree_map,
            object_map,
        },
        policy,
        record,
        resolution,
        authorized,
    }
}

fn nested_fixture(
    compatible: bool,
) -> (
    ConflictFixture,
    Vec<MergeResolution>,
    Vec<AuthorizedResolution>,
) {
    let mut fixture = conflict_fixture(true);
    let base = fixture.record.bases[0].clone();
    fixture.lookup.tree_map.insert(
        base.clone(),
        snapshot(vec![
            (b"a", entry(TreeObjectMode::Directory, 1, b"")),
            (b"a/x", entry(TreeObjectMode::Blob, 2, b"base")),
        ]),
    );
    fixture
        .lookup
        .tree_map
        .insert(fixture.record.actual_head.clone(), TreeSnapshot::empty());
    fixture.lookup.tree_map.insert(
        fixture.record.source.clone(),
        snapshot(vec![
            (b"a", entry(TreeObjectMode::Directory, 3, b"")),
            (b"a/x", entry(TreeObjectMode::Blob, 4, b"source")),
        ]),
    );
    let bases = [BaseSnapshot {
        entry_id: base.clone(),
        tree: fixture.lookup.tree_map[&base].clone(),
    }];
    let outcome = merge_base_set(MergeInput {
        bases: &bases,
        main: &fixture.lookup.tree_map[&fixture.record.actual_head],
        source: &fixture.lookup.tree_map[&fixture.record.source],
        policy: &fixture.policy,
        engine_version: MERGE_ENGINE_VERSION,
        limits: MergeLimits::interface_default(),
    })
    .unwrap();
    let MergeOutcome::Conflict(conflicts) = outcome else {
        panic!("expected nested conflicts");
    };
    assert_eq!(
        conflicts
            .conflicts()
            .iter()
            .map(|conflict| conflict.path.as_slice())
            .collect::<Vec<_>>(),
        vec![b"a".as_slice(), b"a/x".as_slice()]
    );
    fixture.lookup.object_map.clear();
    fixture.lookup.object_map.insert(
        id(90),
        ResolutionObject {
            root: entry(TreeObjectMode::Directory, 90, b""),
            descendants: vec![(b"x".to_vec(), entry(TreeObjectMode::Blob, 91, b"chosen"))],
        },
    );
    let child_digest = if compatible { 91 } else { 92 };
    let child_bytes = if compatible {
        b"chosen".as_slice()
    } else {
        b"different".as_slice()
    };
    fixture.lookup.object_map.insert(
        id(child_digest),
        ResolutionObject {
            root: entry(TreeObjectMode::Blob, child_digest, child_bytes),
            descendants: Vec::new(),
        },
    );
    let mut resolutions = Vec::new();
    let mut authorizations = Vec::new();
    for conflict in conflicts.conflicts() {
        let fingerprint = pqvcs_server_ops::merge_conflict::MergeConflict {
            ctx: pqvcs_server_foundation::rec_codec::Ctx {
                domain: [9; 16],
                journal: [4; 16],
                repo: Some(REPO),
                target_log: [5; 16],
                policy_epoch: 1,
            },
            main: TypedId {
                alg: HashAlg::Sha384,
                digest: fixture.record.actual_head.clone(),
            },
            source: TypedId {
                alg: HashAlg::Sha384,
                digest: fixture.record.source.clone(),
            },
            bases: vec![TypedId {
                alg: HashAlg::Sha384,
                digest: base.clone(),
            }],
            path: conflict.path.clone(),
            terms: conflict.terms.clone(),
            policy: TypedId {
                alg: HashAlg::Sha384,
                digest: fixture.record.policy_id.clone(),
            },
        }
        .fingerprint(HashAlg::Sha384, &NativeHash)
        .unwrap();
        let (mode, object_digest) = if conflict.path == b"a" {
            (MergeMode::Directory, id(90))
        } else {
            (MergeMode::Blob, id(child_digest))
        };
        resolutions.push(MergeResolution {
            conflict: ResolutionObjectId {
                algorithm: pqvcs_server_governance::merge_resolution::HashAlgorithm::Sha384,
                digest: fingerprint.digest.clone(),
            },
            path: conflict.path.clone(),
            mode,
            object_digest: object_digest.clone(),
            ..fixture.resolution.clone()
        });
        authorizations.push(AuthorizedResolution {
            conflict_fingerprint: fingerprint,
            path: conflict.path.clone(),
            mode,
            object_digest,
            resolver_account: [6; 16],
        });
    }
    fixture.record.resolutions = resolutions
        .iter()
        .map(|resolution| RecordObjectId {
            algorithm: HashAlgorithm::Sha384,
            digest: digest_bytes(HashAlgorithm::Sha384, &resolution.encode().unwrap()),
        })
        .collect();
    fixture.record.resolutions.sort();
    let tree = MergedTree::new(BTreeMap::from([
        (
            b"a".to_vec(),
            MergedEntry {
                mode: TreeObjectMode::Directory,
                bytes: Vec::new(),
            },
        ),
        (
            b"a/x".to_vec(),
            MergedEntry {
                mode: TreeObjectMode::Blob,
                bytes: child_bytes.to_vec(),
            },
        ),
    ]))
    .unwrap();
    fixture.record.result_tree = typed_result(&tree);
    (fixture, resolutions, authorizations)
}

mod part_1;
