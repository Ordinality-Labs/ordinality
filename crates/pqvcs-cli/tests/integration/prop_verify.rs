//! Property 14: Operation histories verify and pinpoint tampering.
//!
//! Requirements 5.1, 5.3, 5.5, 5.7, 5.8, 16.1, 16.2, 16.4, 16.5, 16.6.
//!
//! Each case generates a history of Device-signed commands (snapshot, save,
//! restore, undo, redo and rescue, after init) through the library, checks
//! that it verifies and that its links hold by an independent reading of the
//! log, then applies one tampering of each class to a copy of the
//! repository and checks where `ord verify` fails. The expected position
//! comes from this file's own reference walk, never from `verify.rs`.
//!
//! The generator uses one signer. With more than one signer, removing or
//! swapping Operations that keep the View unchanged (run start, run end,
//! rescue) by different keys is not detectable by the seven checks, and
//! neither is removing the last Operation; agent Operations are Property 16.

use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use pqvcs_cli::commands::verify::Summary;
use pqvcs_cli::keys::{signer_path, Signer};
use pqvcs_cli::CliError;
use pqvcs_kernel::crypto::{Profile, PublicKey};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, Conflict, Tree, View};
use pqvcs_kernel::object::FileManifest;
use pqvcs_kernel::record::{
    op_type, LocalOperationRecord, PublicKeyFile, SignedRecord, StoredRecord,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_store::FsStore;
use pqvcs_keystore::KeyStore;

use pqvcs_cli_test_support::fixture::{
    copy_dir_linking_objects, frames, verify_at, write_frames, DeferredBatch, Hist, Item,
};
use pqvcs_cli_test_support::git::RepoTemplate;
use pqvcs_cli_test_support::TestDir;
use proptest::prelude::*;
use proptest::sample::Index;
use proptest::test_runner::RngSeed;

const CASES: u32 = 100;
const VERIFY_SHARD_SEEDS: [u64; 8] = [
    0x2e7b_94c1_58a3_f06d,
    0xd510_6f8e_b249_3c7a,
    0x7a39_c1e5_04d8_6b2f,
    0xb864_02a7_e91c_5d38,
    0x4c92_a50f_71d6_e83b,
    0x93f8_1d4c_60a5_2b7e,
    0x0a5d_e381_c947_f263,
    0x61b4_892e_3f0a_c75d,
];

fn shard_case_count(shard: usize) -> u32 {
    pqvcs_cli_test_support::shard_case_count(
        CASES,
        shard,
        VERIFY_SHARD_SEEDS.len(),
        pqvcs_cli_test_support::shard_offset("prop_verify"),
    )
}

fn verify_config(shard: usize, test_name: &'static str) -> ProptestConfig {
    let mut config = ProptestConfig::with_cases(shard_case_count(shard));
    config.rng_seed = RngSeed::Fixed(VERIFY_SHARD_SEEDS[shard]);
    config.source_file = Some(file!());
    config.test_name = Some(test_name);
    config
}

/// Every object reachable from `roots` that isn't in `seen` yet, added to it.
/// Panics if one is missing or doesn't hash to its ID. An independent walk:
/// it dispatches by canonical domain tag prefix, not by `check_object`.
fn reach(store: &FsStore, roots: &[ObjectId], seen: &mut HashSet<ObjectId>) -> Vec<ObjectId> {
    let mut new = Vec::new();
    let mut stack: Vec<ObjectId> = roots.to_vec();
    while let Some(id) = stack.pop() {
        if !seen.insert(id.clone()) {
            continue;
        }
        let bytes = store
            .get(&id)
            .unwrap_or_else(|e| panic!("{} not stored: {e}", id.render()));
        new.push(id);
        let tag = bytes
            .iter()
            .position(|&b| b == 0)
            .and_then(|nul| std::str::from_utf8(&bytes[..nul]).ok());
        match tag {
            Some("pqvcs/view/v1" | "pqvcs/view/v2" | "pqvcs/view/v3" | "pqvcs/view/v4") => {
                let v = View::decode(&bytes).unwrap();
                stack.push(v.working_copy.clone());
                stack.extend(v.branches().iter().map(|(_, r)| r.clone()));
            }
            Some("pqvcs/change/v1") => {
                let c = Change::decode(&bytes).unwrap();
                stack.extend(c.parents);
                stack.extend(c.predecessors);
                stack.push(c.tree);
            }
            Some("pqvcs/tree/v1") => {
                let t = Tree::decode(&bytes).unwrap();
                stack.extend(t.entries().iter().map(|e| e.target.clone()));
            }
            Some("pqvcs/conflict/v1" | "pqvcs/conflict/v2") => {
                let c = Conflict::decode(&bytes).unwrap();
                stack.extend(
                    [c.base, c.current, c.other]
                        .into_iter()
                        .filter_map(|s| s.target),
                );
            }
            Some("pqvcs/manifest/v1") => {
                let m = FileManifest::decode(&bytes).unwrap();
                stack.extend(m.chunks.into_iter().map(|(id, _)| id));
            }
            _ => {}
        }
    }
    new
}

fn content() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(b'a'..=b'd', 0..=12)
}

/// One Tree item of a random kind.
fn item() -> impl Strategy<Value = Item> {
    prop_oneof![
        6 => content().prop_map(Item::File),
        1 => prop::collection::vec(content(), 1..=3).prop_map(Item::Large),
        1 => (content(), content())
            .prop_map(|(x, y)| Item::Dir(vec![(b"x".to_vec(), x), (b"y".to_vec(), y)])),
        1 => (content(), content()).prop_map(|(a, b)| Item::Conflict(a, b)),
        1 => content().prop_map(Item::Unknown),
    ]
}

/// A random Tree: each of six names present or not, each a random kind of item.
fn items() -> impl Strategy<Value = Vec<(Vec<u8>, Item)>> {
    const NAMES: [&str; 6] = ["a", "b.txt", "dir", "big", "k", "sealed"];
    prop::collection::vec(prop::option::of(item()), NAMES.len()).prop_map(|slots| {
        NAMES
            .iter()
            .zip(slots)
            .filter_map(|(name, slot)| slot.map(|i| (name.as_bytes().to_vec(), i)))
            .collect()
    })
}

/// One command after init.
#[derive(Debug, Clone)]
enum Cmd {
    Snapshot(Vec<(Vec<u8>, Item)>),
    Save(Vec<u8>),
    Restore(Vec<(Vec<u8>, Item)>),
    /// A plain undo, or this snapshot when there is nothing to undo.
    Undo(Vec<(Vec<u8>, Item)>),
    /// A redo of an earlier undo, or this rescue when there is none.
    Redo(Index, Vec<u8>),
    Rescue(Vec<u8>),
}

fn cmd() -> impl Strategy<Value = Cmd> {
    prop_oneof![
        2 => items().prop_map(Cmd::Snapshot),
        1 => content().prop_map(Cmd::Save),
        1 => items().prop_map(Cmd::Restore),
        1 => items().prop_map(Cmd::Undo),
        1 => (any::<Index>(), content()).prop_map(|(i, c)| Cmd::Redo(i, c)),
        1 => content().prop_map(Cmd::Rescue),
    ]
}

/// Records all commands after init, batching consecutive non-undo commands into
/// a single store batch and deferred-checkpoint oplog batch.
fn record_commands(h: &mut Hist, cmds: &[Cmd]) {
    let mut undos = Vec::new();
    let mut i = 0;
    while i < cmds.len() {
        let is_undo_or_redo = matches!(&cmds[i], Cmd::Undo(_))
            || (matches!(&cmds[i], Cmd::Redo(_, _)) && !undos.is_empty());
        if !is_undo_or_redo {
            h.run_deferred_batch(|b: &mut DeferredBatch<'_>| {
                while i < cmds.len() {
                    match &cmds[i] {
                        Cmd::Snapshot(it) => b.snapshot(it),
                        Cmd::Save(msg) => b.save(msg),
                        Cmd::Restore(it) => b.snapshot_as(op_type::RESTORE, it),
                        Cmd::Rescue(c) => b.rescue(c),
                        Cmd::Redo(_, c) if undos.is_empty() => b.rescue(c),
                        Cmd::Undo(_) | Cmd::Redo(_, _) => break,
                    }
                    i += 1;
                }
            });
            continue;
        }
        match &cmds[i] {
            Cmd::Undo(it) => match h.undo_deferred() {
                Some(u) => undos.push(u),
                None => {
                    h.run_deferred_batch(|b| b.snapshot(it));
                }
            },
            Cmd::Redo(idx, _) => {
                let target = idx.get(&undos).clone();
                let u = h.undo_op_deferred(&target);
                undos.push(u);
            }
            _ => unreachable!(),
        }
        i += 1;
    }
}

/// Which Operation, byte, bit or object each tampering hits.
#[derive(Debug, Clone)]
struct Picks {
    flip_op: Index,
    flip_byte: Index,
    flip_bit: u8,
    swap_i: Index,
    swap_j: Index,
    remove: Index,
    signer_how: u8,
    signer_at: Index,
    signer_bit: u8,
    object: Index,
    object_remove: bool,
    object_byte: Index,
    object_bit: u8,
    resign: Index,
}

fn picks() -> impl Strategy<Value = Picks> {
    (
        (any::<Index>(), any::<Index>(), 0..8u8),
        (any::<Index>(), any::<Index>(), any::<Index>()),
        (0..4u8, any::<Index>(), 0..8u8),
        (any::<Index>(), any::<bool>(), any::<Index>(), 0..8u8),
        any::<Index>(),
    )
        .prop_map(
            |(
                (flip_op, flip_byte, flip_bit),
                (swap_i, swap_j, remove),
                (signer_how, signer_at, signer_bit),
                (object, object_remove, object_byte, object_bit),
                resign,
            )| Picks {
                flip_op,
                flip_byte,
                flip_bit,
                swap_i,
                swap_j,
                remove,
                signer_how,
                signer_at,
                signer_bit,
                object,
                object_remove,
                object_byte,
                object_bit,
                resign,
            },
        )
}

/// A whole case: the hash, the profile, the commands and the tamperings.
#[derive(Debug, Clone)]
struct Case {
    hash: HashAlgorithm,
    profile: Profile,
    cmds: Vec<Cmd>,
    picks: Picks,
}

fn case() -> impl Strategy<Value = Case> {
    (
        prop::sample::select(HashAlgorithm::ALL.to_vec()),
        prop::bool::weighted(0.25),
        prop::collection::vec(cmd(), 1..=8),
        picks(),
    )
        .prop_map(|(hash, strict, cmds, picks)| Case {
            hash,
            profile: if strict {
                Profile::Strict
            } else {
                Profile::Default
            },
            cmds,
            picks,
        })
}
fn failure(r: Result<Summary, CliError>, what: &str) -> u64 {
    match r {
        Err(CliError::Verify { position, .. }) => position,
        other => panic!("{what}: expected a verify failure, got {other:?}"),
    }
}

fn decode(body: &[u8]) -> (SignedRecord<LocalOperationRecord>, LocalOperationRecord) {
    let signed = StoredRecord::decode(body)
        .unwrap()
        .to_signed::<LocalOperationRecord>()
        .unwrap();
    let rec = signed.decode_record().unwrap();
    (signed, rec)
}

struct ShardKeys {
    default_signer: Option<Signer>,
    strict_signer: Option<Signer>,
    default_tamper: Option<PublicKey>,
    strict_tamper: Option<PublicKey>,
    templates: [Option<RepoTemplate>; 4],
}

impl ShardKeys {
    fn new() -> Self {
        Self {
            default_signer: None,
            strict_signer: None,
            default_tamper: None,
            strict_tamper: None,
            templates: [None, None, None, None],
        }
    }

    fn template_slot(hash: HashAlgorithm, profile: Profile) -> usize {
        match (hash, profile) {
            (HashAlgorithm::Sha384, Profile::Default) => 0,
            (HashAlgorithm::Sha384, Profile::Strict) => 1,
            (HashAlgorithm::Sha512, Profile::Default) => 2,
            (HashAlgorithm::Sha512, Profile::Strict) => 3,
        }
    }

    fn template_key(hash: HashAlgorithm, profile: Profile) -> &'static str {
        match (hash, profile) {
            (HashAlgorithm::Sha384, Profile::Default) => "prop-verify-sha384-default",
            (HashAlgorithm::Sha384, Profile::Strict) => "prop-verify-sha384-strict",
            (HashAlgorithm::Sha512, Profile::Default) => "prop-verify-sha512-default",
            (HashAlgorithm::Sha512, Profile::Strict) => "prop-verify-sha512-strict",
        }
    }

    fn signer_entry(profile: Profile) -> &'static str {
        match profile {
            Profile::Default => "prop-verify-default",
            Profile::Strict => "prop-verify-strict",
        }
    }

    fn tamper_entry(profile: Profile) -> &'static str {
        match profile {
            Profile::Default => "prop-verify-default-tamper",
            Profile::Strict => "prop-verify-strict-tamper",
        }
    }

    fn ensure_primary_template(&mut self, profile: Profile) {
        let primary_slot = Self::template_slot(HashAlgorithm::Sha384, profile);
        if self.templates[primary_slot].is_none() {
            let signer_entry = Self::signer_entry(profile);
            let tamper_entry = Self::tamper_entry(profile);
            let template =
                RepoTemplate::cached(Self::template_key(HashAlgorithm::Sha384, profile), |ord| {
                    let ks = KeyStore::file(ord.key_dir());
                    let (key, _) = ks.load_or_create_key_pair(signer_entry, profile).unwrap();
                    ks.load_or_create_key_pair(tamper_entry, profile).unwrap();
                    let mut h = Hist::new_with_signer(
                        &ord.work(),
                        HashAlgorithm::Sha384,
                        profile,
                        Signer::Device(key),
                    );
                    h.init();
                    h.close();
                });
            self.templates[primary_slot] = Some(template);
        }
    }

    fn load_signer_from_primary(&mut self, profile: Profile) -> Signer {
        self.ensure_primary_template(profile);
        let primary = self.templates[Self::template_slot(HashAlgorithm::Sha384, profile)]
            .as_ref()
            .unwrap();
        let key = KeyStore::file(primary.key_dir())
            .load_key_pair(Self::signer_entry(profile))
            .unwrap()
            .unwrap();
        Signer::Device(key)
    }

    fn take_signer(&mut self, profile: Profile) -> Signer {
        let slot = match profile {
            Profile::Default => &mut self.default_signer,
            Profile::Strict => &mut self.strict_signer,
        };
        if let Some(signer) = slot.take() {
            return signer;
        }
        self.load_signer_from_primary(profile)
    }

    fn put_signer(&mut self, profile: Profile, signer: Signer) {
        let slot = match profile {
            Profile::Default => &mut self.default_signer,
            Profile::Strict => &mut self.strict_signer,
        };
        *slot = Some(signer);
    }

    fn template_ord(&mut self, hash: HashAlgorithm, profile: Profile) -> PathBuf {
        self.ensure_primary_template(profile);
        let slot = Self::template_slot(hash, profile);
        if self.templates[slot].is_none() {
            let primary_slot = Self::template_slot(HashAlgorithm::Sha384, profile);
            let signer_entry = Self::signer_entry(profile);
            let template = RepoTemplate::cached_sharing_keys(
                Self::template_key(hash, profile),
                self.templates[primary_slot].as_ref().unwrap(),
                |ord| {
                    let key = KeyStore::file(ord.key_dir())
                        .load_key_pair(signer_entry)
                        .unwrap()
                        .unwrap();
                    let mut h =
                        Hist::new_with_signer(&ord.work(), hash, profile, Signer::Device(key));
                    h.init();
                    h.close();
                },
            );
            self.templates[slot] = Some(template);
        }
        self.templates[slot].as_ref().unwrap().work().join(".ord")
    }

    fn tamper_key(&mut self, profile: Profile) -> &PublicKey {
        let tamper_missing = match profile {
            Profile::Default => self.default_tamper.is_none(),
            Profile::Strict => self.strict_tamper.is_none(),
        };
        if tamper_missing {
            self.ensure_primary_template(profile);
            let primary = self.templates[Self::template_slot(HashAlgorithm::Sha384, profile)]
                .as_ref()
                .unwrap();
            let pub_key = KeyStore::file(primary.key_dir())
                .load_key_pair(Self::tamper_entry(profile))
                .unwrap()
                .unwrap()
                .public()
                .clone();
            match profile {
                Profile::Default => self.default_tamper = Some(pub_key),
                Profile::Strict => self.strict_tamper = Some(pub_key),
            }
        }
        match profile {
            Profile::Default => self.default_tamper.as_ref().unwrap(),
            Profile::Strict => self.strict_tamper.as_ref().unwrap(),
        }
    }
}

fn run_case(case: &Case, template_ord: &Path, signer: Signer, tamper_key: &PublicKey) -> Signer {
    let (hash, profile, p) = (case.hash, case.profile, &case.picks);
    let dir = TestDir::new("prop-verify");
    let root = dir.path().join("repo");
    std::fs::create_dir(&root).unwrap();
    copy_dir_linking_objects(template_ord, &root.join(".ord"));
    let mut h = Hist::open_with_signer(&root, profile, signer);

    // Generate history, then walk all operations in one pass to verify every
    // referenced object is stored and record its first reaching operation.
    let n_commands = case.cmds.len();
    record_commands(&mut h, &case.cmds);
    let mut seen = HashSet::new();
    let mut first_reach: HashMap<ObjectId, usize> = HashMap::new();
    for op in h.idx().ops() {
        let mut roots = Vec::with_capacity(1 + op.created.len());
        roots.push(op.output_view.clone());
        roots.extend(op.created.iter().cloned());
        for id in reach(h.repo().store(), &roots, &mut seen) {
            first_reach.insert(id, op.position);
        }
    }
    let n = h.idx().ops().len();
    assert_eq!(n, n_commands + 1);

    let s = h
        .verify()
        .unwrap_or_else(|e| panic!("clean history fails: {e}"));
    assert_eq!(s.operations as usize, n);
    assert_eq!(s.signers.len(), 1);
    assert_eq!(s.objects as usize, seen.len());
    let device_id = h.device.key().key_id();
    assert_eq!(s.signers[0].key_id, device_id);
    h.close();

    // The links, read independently from the log: first output to next
    // first input, and each record's previous hash is its predecessor's
    // payload hash (the zero hash first), never covering the signature.
    let oplog = h.ord().join("oplog");
    let original_oplog = std::fs::read(&oplog).unwrap();
    let bodies = frames(&oplog);
    assert_eq!(bodies.len(), n);
    let decoded: Vec<_> = bodies.iter().map(|b| decode(b)).collect();
    for (k, (_, rec)) in decoded.iter().enumerate() {
        match k.checked_sub(1).map(|p| &decoded[p]) {
            None => {
                assert_eq!(rec.operation_type, op_type::INIT);
                assert!(rec.inputs.is_empty());
                assert_eq!(rec.previous, hash.zero());
            }
            Some((prev_signed, prev)) => {
                assert_eq!(rec.inputs.first(), prev.outputs.first(), "op {k}");
                assert_eq!(rec.previous, hash.digest(&prev_signed.payload), "op {k}");
            }
        }
    }

    // verify_at opens read-only. Tamper directly in `root`, keeping the
    // original oplog and target object bytes in memory so each check leaves a
    // clean state for the next one without cloning the repository.

    // 1. One changed byte in one Operation's payload.
    {
        let k = p.flip_op.index(n);
        let mut b = bodies.clone();
        let mut stored = StoredRecord::decode(&b[k]).unwrap();
        let i = p.flip_byte.index(stored.payload.len());
        stored.payload[i] ^= 1 << p.flip_bit;
        b[k] = stored.encode().unwrap();
        write_frames(&oplog, &b);
        assert_eq!(
            failure(verify_at(&root), "payload byte"),
            k as u64,
            "byte {i} of op {k}"
        );
    }

    // 2. Two Operations swapped.
    if n >= 2 {
        let i = p.swap_i.index(n - 1);
        let j = i + 1 + p.swap_j.index(n - 1 - i);
        let mut b = bodies.clone();
        b.swap(i, j);
        write_frames(&oplog, &b);
        assert_eq!(
            failure(verify_at(&root), "swap"),
            i as u64,
            "swap {i} and {j}"
        );
    }

    // 3. An Operation removed (not the last: nothing comes after it to notice).
    if n >= 2 {
        let k = p.remove.index(n - 1);
        let mut b = bodies.clone();
        b.remove(k);
        write_frames(&oplog, &b);
        assert_eq!(
            failure(verify_at(&root), "removed op"),
            k as u64,
            "removed {k}"
        );
    }

    // 4. The signer file changed: another key, cut short, one byte flipped,
    // or removed. Its first Operation is init.
    {
        std::fs::write(&oplog, &original_oplog).unwrap();
        let repo = pqvcs_cli::repo::Repo::open(&root, pqvcs_cli::repo::LockMode::Read).unwrap();
        let path = signer_path(&repo, &device_id);
        drop(repo);
        let good = std::fs::read(&path).unwrap();
        // Unlink before writing so we never mutate a hardlinked template signer file.
        std::fs::remove_file(&path).unwrap();
        let how = p.signer_how;
        match how {
            0 => {
                let key = tamper_key.clone();
                std::fs::write(&path, PublicKeyFile { key }.encode().unwrap()).unwrap();
            }
            1 => std::fs::write(&path, &good[..p.signer_at.index(good.len())]).unwrap(),
            2 => {
                let mut bad = good.clone();
                let i = p.signer_at.index(bad.len());
                bad[i] ^= 1 << p.signer_bit;
                std::fs::write(&path, bad).unwrap();
            }
            _ => {}
        }
        assert_eq!(
            failure(verify_at(&root), "signer file"),
            0,
            "signer change {how}"
        );
        std::fs::write(&path, good).unwrap();
    }

    // 5. A reachable object changed or removed: fails at the first
    // Operation that reaches it.
    {
        let mut ids: Vec<&ObjectId> = first_reach.keys().collect();
        ids.sort_by_key(|id| id.render());
        let id = (*p.object.get(&ids)).clone();
        let expected = first_reach[&id] as u64;
        let store = FsStore::new(root.join(".ord"), hash);
        let path = store.object_path(&id);
        let good = std::fs::read(&path).unwrap();
        if p.object_remove {
            std::fs::remove_file(&path).unwrap();
        } else {
            let mut bytes = good.clone();
            let i = p.object_byte.index(bytes.len());
            bytes[i] ^= 1 << p.object_bit;
            // Unlink before writing so we never mutate a hardlinked template object.
            std::fs::remove_file(&path).unwrap();
            std::fs::write(&path, bytes).unwrap();
        }
        assert_eq!(
            failure(verify_at(&root), "object"),
            expected,
            "object {}",
            id.render()
        );
        std::fs::write(&path, &good).unwrap();
    }

    // 6. Another valid signature on the same payload still passes (E1).
    {
        let k = p.resign.index(n);
        let (signed, rec) = &decoded[k];
        let again = SignedRecord::sign(rec, h.device.key(), profile).unwrap();
        assert_eq!(again.payload, signed.payload);
        let mut b = bodies.clone();
        b[k] = StoredRecord::from_signed(&again).encode().unwrap();
        write_frames(&oplog, &b);
        let s = verify_at(&root).unwrap_or_else(|e| panic!("re-signed op {k} fails: {e}"));
        assert_eq!(s.operations as usize, n);
    }

    h.into_signer()
}

fn prop_operation_histories_verify_and_pinpoint_tampering_shard(
    shard: usize,
    test_name: &'static str,
) {
    if shard_case_count(shard) == 0 {
        return;
    }
    let keys = RefCell::new(ShardKeys::new());
    let mut runner = prop::test_runner::TestRunner::new(verify_config(shard, test_name));
    runner
        .run(&case(), |c| {
            let (template_ord, signer, tamper_key) = {
                let mut k = keys.borrow_mut();
                let template_ord = k.template_ord(c.hash, c.profile);
                let signer = k.take_signer(c.profile);
                let tamper_key = k.tamper_key(c.profile).clone();
                (template_ord, signer, tamper_key)
            };
            let signer = run_case(&c, &template_ord, signer, &tamper_key);
            keys.borrow_mut().put_signer(c.profile, signer);
            Ok(())
        })
        .unwrap();
}

#[test]
fn verify_config_carries_the_forked_test_name() {
    let config = verify_config(0, "forked-test");
    assert_eq!(config.test_name, Some("forked-test"));
}

#[test]
fn shard_keys_templates_match_each_hash_and_profile() {
    let mut keys = ShardKeys::new();
    for hash in HashAlgorithm::ALL {
        for profile in [Profile::Default, Profile::Strict] {
            let template_ord = keys.template_ord(hash, profile);
            let signer = keys.take_signer(profile);
            let dir = TestDir::new("prop-verify-template-check");
            let root = dir.path().join("repo");
            std::fs::create_dir(&root).unwrap();
            copy_dir_linking_objects(&template_ord, &root.join(".ord"));
            let h = Hist::open_with_signer(&root, profile, signer);
            assert_eq!(h.repo().config().hash, hash);
            assert_eq!(h.repo().config().profile, profile);
            assert_eq!(h.idx().ops().len(), 1);
            assert_eq!(h.idx().ops()[0].op_type, op_type::INIT);
            let summary = h.verify().unwrap();
            assert_eq!(summary.operations, 1);
            assert_eq!(summary.signers.len(), 1);
            assert_eq!(summary.signers[0].key_id, h.device.key().key_id());
            keys.put_signer(profile, h.into_signer());
        }
    }
}

// Feature: m2-local-daily-driver, Property 14: Operation histories verify and pinpoint tampering
#[test]
fn prop_operation_histories_verify_and_pinpoint_tampering_shard_0() {
    prop_operation_histories_verify_and_pinpoint_tampering_shard(
        0,
        concat!(
            module_path!(),
            "::prop_operation_histories_verify_and_pinpoint_tampering_shard_0"
        ),
    );
}

#[test]
fn prop_operation_histories_verify_and_pinpoint_tampering_shard_1() {
    prop_operation_histories_verify_and_pinpoint_tampering_shard(
        1,
        concat!(
            module_path!(),
            "::prop_operation_histories_verify_and_pinpoint_tampering_shard_1"
        ),
    );
}

#[test]
fn prop_operation_histories_verify_and_pinpoint_tampering_shard_2() {
    prop_operation_histories_verify_and_pinpoint_tampering_shard(
        2,
        concat!(
            module_path!(),
            "::prop_operation_histories_verify_and_pinpoint_tampering_shard_2"
        ),
    );
}

#[test]
fn prop_operation_histories_verify_and_pinpoint_tampering_shard_3() {
    prop_operation_histories_verify_and_pinpoint_tampering_shard(
        3,
        concat!(
            module_path!(),
            "::prop_operation_histories_verify_and_pinpoint_tampering_shard_3"
        ),
    );
}

#[test]
fn prop_operation_histories_verify_and_pinpoint_tampering_shard_4() {
    prop_operation_histories_verify_and_pinpoint_tampering_shard(
        4,
        concat!(
            module_path!(),
            "::prop_operation_histories_verify_and_pinpoint_tampering_shard_4"
        ),
    );
}

#[test]
fn prop_operation_histories_verify_and_pinpoint_tampering_shard_5() {
    prop_operation_histories_verify_and_pinpoint_tampering_shard(
        5,
        concat!(
            module_path!(),
            "::prop_operation_histories_verify_and_pinpoint_tampering_shard_5"
        ),
    );
}

#[test]
fn prop_operation_histories_verify_and_pinpoint_tampering_shard_6() {
    prop_operation_histories_verify_and_pinpoint_tampering_shard(
        6,
        concat!(
            module_path!(),
            "::prop_operation_histories_verify_and_pinpoint_tampering_shard_6"
        ),
    );
}

#[test]
fn prop_operation_histories_verify_and_pinpoint_tampering_shard_7() {
    prop_operation_histories_verify_and_pinpoint_tampering_shard(
        7,
        concat!(
            module_path!(),
            "::prop_operation_histories_verify_and_pinpoint_tampering_shard_7"
        ),
    );
}
