//! Golden vectors for M2's formats (vectors/history/), M2 Requirement 2.12.
//!
//! Every expected byte comes from the independent reference encoder in
//! `tests/reference/history.rs`, never from production code. The ignored test
//! [`write_history_vectors`] wrote the files from fixed inputs using only that
//! encoder:
//!
//! ```text
//! cargo test -p pqvcs-kernel --test integration -- --ignored backend_golden_history::write_history_vectors
//! ```
//!
//! The other tests read each case's inputs from the files, check that the
//! reference encoder still gives the file's bytes, then build the value with
//! the kernel and check its encoding, its IDs and its decoding byte for byte.
//! Nothing here depends on the ML-DSA context-string feature, so both builds
//! run the same checks. These files are part of the open format spec: if a
//! test fails, the format changed.

use crate::golden::{check_reference, header, ids, one_spec_id, spec_header, spec_ids};
use crate::reference;
use crate::vector_file;

use pqvcs_kernel::crypto::{KeyId, PublicKey, SigAlgorithm, Signature};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{
    Change, ChangeId, Conflict, ConflictOrigin, ConflictSide, EntryKind, MultiConflict, Tree,
    TreeEntry, View,
};
use pqvcs_kernel::record::{
    op_id, op_type, LocalOperationRecord, Payload, PublicKeyFile, SignedRecord, StoredRecord,
};
use reference::hash::lower_hex;
use reference::history as spec;
use vector_file::{parse, Case};

const TREE: &str = include_str!("../../vectors/history/tree.txt");
const CHANGE: &str = include_str!("../../vectors/history/change.txt");
const VIEW: &str = include_str!("../../vectors/history/view.txt");
const VIEW_V2: &str = include_str!("../../vectors/history/view-v2.txt");
const CONFLICT: &str = include_str!("../../vectors/history/conflict.txt");
const CONFLICT_V2: &str = include_str!("../../vectors/history/conflict-v2.txt");
const STORED_RECORD: &str = include_str!("../../vectors/history/stored-record.txt");
const PUBLIC_KEY: &str = include_str!("../../vectors/history/public-key.txt");
const OPERATIONS: &str = include_str!("../../vectors/history/operations.txt");

// ---- Reading cases ------------------------------------------------------------

fn ascii(b: &[u8]) -> &str {
    std::str::from_utf8(b).unwrap()
}

fn present_ids(case: &Case, prefix: &str) -> Vec<ObjectId> {
    ids(case, prefix).into_iter().map(Option::unwrap).collect()
}

fn one_id(case: &Case, prefix: &str) -> Option<ObjectId> {
    let mut all = ids(case, prefix);
    assert_eq!(all.len(), 1, "{}: {prefix}", case.id);
    all.remove(0)
}

/// Checks an object's encoding and both Object_IDs against the case.
fn check_object<T: Canonical + PartialEq + std::fmt::Debug>(case: &Case, value: &T) {
    let encoding = case.one("encoding");
    assert_eq!(
        hex::encode(value.encode().unwrap()),
        hex::encode(encoding),
        "{}: encoding",
        case.id
    );
    assert_eq!(&T::decode(encoding).unwrap(), value, "{}: decode", case.id);
    for (alg, key) in [
        (HashAlgorithm::Sha384, "sha384"),
        (HashAlgorithm::Sha512, "sha512"),
    ] {
        assert_eq!(
            ObjectId::of(alg, value).unwrap().digest(),
            case.one(key),
            "{}: {key}",
            case.id
        );
    }
}

fn kind(code: &[u8]) -> EntryKind {
    EntryKind::from_code(vector_file::be_u64(code)).unwrap()
}

// ---- Tests --------------------------------------------------------------------

#[test]
fn tree_vectors() {
    let cases = parse(TREE);
    assert_eq!(cases.len(), 3);
    for case in &cases {
        let names = case.all("entry_name");
        let kinds = case.all("entry_kind");
        let spec_targets = spec_ids(case, "entry");
        let targets = present_ids(case, "entry");
        assert_eq!(names.len(), kinds.len());
        let spec_entries: Vec<_> = names
            .iter()
            .zip(&kinds)
            .zip(spec_targets)
            .map(|((n, k), target)| spec::Entry {
                name: n.to_vec(),
                kind: vector_file::be_u64(k),
                target,
            })
            .collect();
        check_reference(case, &spec::tree(&spec_entries));
        let tree = Tree::new(
            names
                .iter()
                .zip(&kinds)
                .zip(targets)
                .map(|((n, k), target)| TreeEntry {
                    name: n.to_vec(),
                    kind: kind(k),
                    target,
                })
                .collect(),
        )
        .unwrap();
        check_object(case, &tree);
    }
    // One entry of every kind, in kind order 1 to 5 once sorted by name.
    let every = cases.iter().find(|c| c.id == "every-kind").unwrap();
    let codes: Vec<u64> = every
        .all("entry_kind")
        .iter()
        .map(|k| vector_file::be_u64(k))
        .collect();
    let mut sorted = codes.clone();
    sorted.sort();
    assert_eq!(sorted, [1, 2, 3, 4, 5]);
}

#[test]
fn change_vectors() {
    let cases = parse(CHANGE);
    assert_eq!(cases.len(), 2);
    for case in &cases {
        let id = case.one("change_id");
        let reference = spec::change(
            id,
            &spec_ids(case, "parent"),
            &spec_ids(case, "predecessor"),
            &one_spec_id(case, "tree"),
            case.one("description"),
            case.u64("time"),
        );
        check_reference(case, &reference);
        assert_eq!(
            spec::render_change_id(id),
            ascii(case.one("change_id_text")),
            "{}",
            case.id
        );
        let change = Change {
            id: ChangeId(id.try_into().unwrap()),
            parents: present_ids(case, "parent"),
            predecessors: present_ids(case, "predecessor"),
            tree: one_id(case, "tree").unwrap(),
            description: case.one("description").to_vec(),
            time: case.u64("time"),
        };
        check_object(case, &change);
        assert_eq!(change.id.render(), ascii(case.one("change_id_text")));
    }
}

#[test]
fn view_vectors() {
    let cases = parse(VIEW);
    assert_eq!(cases.len(), 2);
    for case in &cases {
        let names = case.all("branch_name");
        let spec_branches: Vec<_> = names
            .iter()
            .map(|n| n.to_vec())
            .zip(spec_ids(case, "branch"))
            .collect();
        check_reference(
            case,
            &spec::view(&one_spec_id(case, "working_copy"), &spec_branches),
        );
        let view = View::new(
            one_id(case, "working_copy").unwrap(),
            names
                .iter()
                .map(|n| n.to_vec())
                .zip(present_ids(case, "branch"))
                .collect(),
        )
        .unwrap();
        check_object(case, &view);
    }
}

#[test]
fn view_v2_vectors() {
    let cases = parse(VIEW_V2);
    assert_eq!(cases.len(), 2);
    for case in &cases {
        let branch_names = case.all("branch_name");
        let tag_names = case.all("tag_name");
        let view = View::new_with_workspaces(
            one_id(case, "working_copy").unwrap(),
            branch_names
                .iter()
                .map(|n| n.to_vec())
                .zip(present_ids(case, "branch"))
                .collect(),
            tag_names
                .iter()
                .map(|n| n.to_vec())
                .zip(present_ids(case, "tag"))
                .collect(),
            Vec::new(),
        )
        .unwrap();
        check_object(case, &view);
    }
}

#[test]
fn conflict_vectors() {
    let cases = parse(CONFLICT);
    assert_eq!(cases.len(), 2);
    for case in &cases {
        let sides = ["base", "current", "other"].map(|s| {
            let k = case.u64(&format!("{s}_kind"));
            let spec_side = spec::Side {
                kind: k,
                target: one_spec_id(case, s),
            };
            let side = ConflictSide {
                kind: EntryKind::from_code(k),
                target: one_id(case, s),
            };
            (spec_side, side)
        });
        check_reference(
            case,
            &spec::conflict(case.u64("origin"), &sides[0].0, &sides[1].0, &sides[2].0),
        );
        let [base, current, other] = sides.map(|(_, side)| side);
        let conflict = Conflict {
            origin: ConflictOrigin::from_code(case.u64("origin")).unwrap(),
            base,
            current,
            other,
        };
        check_object(case, &conflict);
    }
}

#[test]
fn conflict_v2_vectors() {
    let cases = parse(CONFLICT_V2);
    assert_eq!(cases.len(), 2);
    for case in &cases {
        let parse_side_list = |prefix: &str| {
            let kinds = case.all(&format!("{prefix}_kind"));
            let spec_targets = spec_ids(case, prefix);
            let targets = ids(case, prefix);
            assert_eq!(kinds.len(), spec_targets.len(), "{}: {prefix}", case.id);
            assert_eq!(kinds.len(), targets.len(), "{}: {prefix}", case.id);
            let mut spec_sides = Vec::with_capacity(kinds.len());
            let mut sides = Vec::with_capacity(kinds.len());
            for ((k, spec_target), target) in kinds.into_iter().zip(spec_targets).zip(targets) {
                let code = vector_file::be_u64(k);
                spec_sides.push(spec::Side {
                    kind: code,
                    target: spec_target,
                });
                sides.push(ConflictSide {
                    kind: EntryKind::from_code(code),
                    target,
                });
            }
            (spec_sides, sides)
        };
        let (spec_bases, bases) = parse_side_list("base");
        let (spec_adds, adds) = parse_side_list("add");
        check_reference(
            case,
            &spec::multi_conflict(case.u64("origin"), &spec_bases, &spec_adds),
        );
        let conflict = MultiConflict {
            origin: ConflictOrigin::from_code(case.u64("origin")).unwrap(),
            bases,
            adds,
        };
        check_object(case, &conflict);
        assert_eq!(
            MultiConflict::decode_any(case.one("encoding")).unwrap(),
            conflict,
            "{}: decode_any",
            case.id
        );
    }
}

#[test]
fn stored_record_vectors() {
    let cases = parse(STORED_RECORD);
    assert_eq!(cases.len(), 1);
    let case = &cases[0];
    let payload = case.one("payload");
    let alg_id = case.one("sig_alg");
    let sig = case.one("sig_bytes");
    let reference = spec::stored_record(payload, ascii(alg_id), sig);
    assert_eq!(lower_hex(&reference), lower_hex(case.one("encoding")));
    assert_eq!(
        lower_hex(&spec::frame(&reference)),
        lower_hex(case.one("frame"))
    );

    let stored = StoredRecord {
        payload: payload.to_vec(),
        signature: Signature::new(SigAlgorithm::from_id(alg_id).unwrap(), sig.to_vec()),
    };
    assert_eq!(stored.encode().unwrap(), case.one("encoding"));
    assert_eq!(StoredRecord::decode(case.one("encoding")).unwrap(), stored);
    // The payload is the snapshot operation from operations.txt, and its
    // Op_ID ignores the signature bytes.
    let ops = parse(OPERATIONS);
    let snapshot = ops.iter().find(|c| c.id == "snapshot").unwrap();
    assert_eq!(payload, snapshot.one("encoding"));
    let signed = stored.to_signed::<LocalOperationRecord>().unwrap();
    assert_eq!(
        op_id(&signed, HashAlgorithm::Sha384).digest(),
        snapshot.one("sha384")
    );
}

#[test]
fn stored_record_frames_are_what_the_operation_log_writes() {
    let case = &parse(STORED_RECORD)[0];
    let dir = std::env::temp_dir().join(format!("pqvcs-golden-history-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("oplog");
    let (mut log, _) = pqvcs_kernel::log::OpLogFile::open(&path).unwrap();
    log.append(&StoredRecord::decode(case.one("encoding")).unwrap())
        .unwrap();
    let written = std::fs::read(&path).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    assert_eq!(lower_hex(&written), lower_hex(case.one("frame")));
}

#[test]
fn public_key_vectors() {
    let cases = parse(PUBLIC_KEY);
    assert_eq!(cases.len(), 3);
    for case in &cases {
        let alg_id = case.one("alg");
        let key = case.one("public_key");
        let reference = spec::public_key_file(ascii(alg_id), key);
        assert_eq!(lower_hex(&reference), lower_hex(case.one("encoding")));
        let alg = SigAlgorithm::from_id(alg_id).unwrap();
        let file = PublicKeyFile {
            key: PublicKey::from_encoded(alg, key).unwrap(),
        };
        assert_eq!(file.encode().unwrap(), case.one("encoding"), "{}", case.id);
        assert_eq!(PublicKeyFile::decode(case.one("encoding")).unwrap(), file);
        assert_eq!(
            file.key.key_id().as_bytes(),
            case.one("key_id"),
            "{}",
            case.id
        );
    }
}

fn opt(b: &[u8]) -> Option<Vec<u8>> {
    (!b.is_empty()).then(|| b.to_vec())
}

#[test]
fn operation_vectors() {
    let cases = parse(OPERATIONS);
    assert_eq!(cases.len(), 23);
    let codes = [
        op_type::INIT,
        op_type::SNAPSHOT,
        op_type::SAVE,
        op_type::UNDO,
        op_type::RESTORE,
        op_type::RUN_START,
        op_type::RUN_END,
        op_type::UNDO_RUN,
        op_type::RESCUE,
        op_type::RUN_CLOSED,
        op_type::REBASE,
        op_type::MERGE,
        op_type::DUPLICATE,
        op_type::TAG,
        op_type::OP_RESTORE,
        op_type::UNDO_SELECTIVE,
        op_type::WORKSPACE,
        op_type::BRANCH,
        op_type::SWITCH,
        op_type::STASH_PUSH,
        op_type::STASH_POP,
        op_type::STASH_DROP,
        op_type::CHECKPOINT,
    ];
    for ((case, (code, name)), constant) in cases.iter().zip(spec::OP_TYPES).zip(codes) {
        assert_eq!(case.id, name);
        assert_eq!(case.u64("operation_type"), code, "{name}");
        assert_eq!(constant, code, "{name}");
        let reference = spec::local_op(
            &spec_header(case),
            &spec::LocalOp {
                op_type: code,
                repository: case.one("repository").to_vec(),
                signer: case.one("signer").to_vec(),
                delegation: opt(case.one("delegation")),
                agent_run: opt(case.one("agent_run")),
                previous: case.one("previous").to_vec(),
                inputs: spec_ids(case, "input"),
                outputs: spec_ids(case, "output"),
                client_time: case.u64("client_time"),
            },
        );
        check_reference(case, &reference);

        let payload = Payload {
            header: header(case),
            record: LocalOperationRecord {
                operation_type: constant,
                repository: case.one("repository").to_vec(),
                signer: KeyId::from_slice(case.one("signer")).unwrap(),
                delegation: opt(case.one("delegation")),
                agent_run: opt(case.one("agent_run")),
                previous: case.one("previous").to_vec(),
                inputs: present_ids(case, "input"),
                outputs: present_ids(case, "output"),
                client_time: case.u64("client_time"),
            },
        };
        let enc = payload.encode().unwrap();
        assert_eq!(
            hex::encode(&enc),
            hex::encode(case.one("encoding")),
            "{name}"
        );
        assert_eq!(
            Payload::<LocalOperationRecord>::decode(&enc).unwrap(),
            payload
        );
        // Op_IDs hash the payload only (E1): any signature gives the same ID.
        let signed: SignedRecord<LocalOperationRecord> =
            SignedRecord::from_parts(enc, Signature::new(payload.header.alg, vec![1, 2, 3]));
        for (alg, key) in [
            (HashAlgorithm::Sha384, "sha384"),
            (HashAlgorithm::Sha512, "sha512"),
        ] {
            assert_eq!(op_id(&signed, alg).digest(), case.one(key), "{name} {key}");
        }
    }

    // Each signer's Operations form one chain; undo, undo by agent run and
    // run closed name an earlier Operation by its Op_ID.
    let by_name = |n: &str| cases.iter().find(|c| c.id == n).unwrap();
    let device = [
        "init",
        "snapshot",
        "save",
        "undo",
        "restore",
        "undo-run",
        "rescue",
        "run-closed",
        "rebase",
        "merge",
        "duplicate",
        "tag",
        "op-restore",
        "undo-selective",
        "workspace",
        "branch",
        "switch",
        "stash-push",
        "stash-pop",
        "stash-drop",
        "checkpoint",
    ];
    let agent = ["run-start", "run-end"];
    for chain in [&device[..], &agent] {
        assert_eq!(by_name(chain[0]).one("previous"), [0; 48]);
        for pair in chain.windows(2) {
            assert_eq!(
                by_name(pair[1]).one("previous"),
                by_name(pair[0]).one("sha384"),
                "{} follows {}",
                pair[1],
                pair[0]
            );
        }
    }
    for (op, named) in [
        ("undo", "save"),
        ("undo-run", "run-start"),
        ("run-closed", "run-start"),
        ("op-restore", "save"),
        ("undo-selective", "save"),
        ("stash-pop", "stash-push"),
        ("stash-drop", "stash-push"),
    ] {
        assert_eq!(
            by_name(op).all("input_digest")[1],
            by_name(named).one("sha384"),
            "{op} names {named}"
        );
    }
}

#[test]
#[ignore = "writes the vector files; run by hand only when the format changes"]
fn write_history_vectors() {
    crate::backend_golden_history_writer::write_all();
}
