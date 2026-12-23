//! CLI integration tests for `ord diff`, `ord show`, `ord log -p/--stat`,
//! and `ord status` summaries.

use std::fs;
use std::process::Output;

use pqvcs_cli::keys::{delegation_path, Signer};
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::crypto::{default_composite_algorithm, KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{
    Change, ChangeId, Conflict, ConflictOrigin, ConflictSide, EntryKind, Tree, TreeEntry, View,
};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::record::{
    op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord, StoredRecord,
};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::{device_entry_name, KeyStore};

use crate::common::OrdHarness;

const ALG: HashAlgorithm = HashAlgorithm::Sha384;

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn ok(out: Output) -> Output {
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    out
}

fn op_count(ord: &OrdHarness) -> usize {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    idx.ops().len()
}

struct RepoFixture {
    ord: OrdHarness,
    repo: Repo,
    idx: OpIndex,
    you: Signer,
    agents: Vec<Signer>,
}

impl RepoFixture {
    fn new(name: &str) -> Self {
        let ord = OrdHarness::new(name);
        let repo = Repo::init(&ord.work(), ALG, Profile::Default).unwrap();
        let (idx, _) = OpIndex::open(&repo).unwrap();
        let key_dir = ord.key_dir();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let alg = default_composite_algorithm();
        let (secret, _) = KeyStore::file(key_dir)
            .load_or_create(device_entry_name(alg), Profile::Default)
            .unwrap();
        let you = Signer::Device(secret.key_pair().unwrap());
        Self {
            ord,
            repo,
            idx,
            you,
            agents: Vec::new(),
        }
    }

    fn add_agent(&mut self, run: [u8; 16], workload: &[u8]) -> usize {
        let key = KeyPair::generate(self.repo.config().profile).unwrap();
        let delegation = SignedRecord::sign(
            &DelegationRecord {
                delegator: self.you.key().key_id(),
                agent_public_key: key.public().clone(),
                workload: workload.to_vec(),
                agent_run: run.to_vec(),
                scopes: vec![DelegationScope {
                    repository: self.repo.config().repository.to_vec(),
                    patterns: vec![b"**".to_vec()],
                    actions: vec![ActionType::Land],
                }],
                not_before: 0,
                expiry: u64::MAX,
            },
            self.you.key(),
            self.repo.config().profile,
        )
        .unwrap();
        let path = delegation_path(&self.repo, &run);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(
            &path,
            StoredRecord::from_signed(&delegation).encode().unwrap(),
        )
        .unwrap();
        let delegation_id = delegation.entry_id(ALG);
        self.agents.push(Signer::Agent {
            key,
            delegation,
            delegation_id,
            run,
        });
        self.agents.len() - 1
    }

    fn put<T: Canonical>(&self, object: &T) -> ObjectId {
        self.repo.store().put(&object.encode().unwrap()).unwrap()
    }

    fn blob(&self, bytes: &[u8]) -> ObjectId {
        self.put(&Blob {
            content: bytes.to_vec(),
        })
    }

    fn tree(&self, entries: &[(&[u8], EntryKind, &ObjectId)]) -> ObjectId {
        let entries = entries
            .iter()
            .map(|(name, kind, target)| TreeEntry {
                name: name.to_vec(),
                kind: *kind,
                target: (*target).clone(),
            })
            .collect();
        self.put(&Tree::new(entries).unwrap())
    }

    fn change(
        &self,
        id: ChangeId,
        parents: &[&ObjectId],
        tree: &ObjectId,
        description: &[u8],
        time: u64,
    ) -> ObjectId {
        self.put(&Change {
            id,
            parents: parents.iter().map(|p| (*p).clone()).collect(),
            predecessors: Vec::new(),
            tree: tree.clone(),
            description: description.to_vec(),
            time,
        })
    }

    fn record_you(&mut self, kind: u64, wc: &ObjectId, branches: Vec<(Vec<u8>, ObjectId)>) {
        let view = View::new(wc.clone(), branches).unwrap();
        record(
            &self.repo,
            &mut self.idx,
            &self.you,
            kind,
            &view,
            std::slice::from_ref(wc),
            None,
        )
        .unwrap();
    }

    fn record_agent(&mut self, agent_idx: usize, kind: u64, wc: &ObjectId) {
        let view = View::new(wc.clone(), Vec::new()).unwrap();
        let signer = &self.agents[agent_idx];
        record(
            &self.repo,
            &mut self.idx,
            signer,
            kind,
            &view,
            std::slice::from_ref(wc),
            None,
        )
        .unwrap();
    }

    fn finish(self) -> OrdHarness {
        drop(self.idx);
        drop(self.repo);
        self.ord
    }
}

#[test]
fn diff_supports_default_revision_from_to_stat_name_only_context_paths_and_json() {
    let mut f = RepoFixture::new("diff-full-flags");

    let a1 = f.blob(b"l1\nl2\nl3\nl4\nl5\n");
    let b1 = f.blob(b"old_b\n");
    let del1 = f.blob(b"gone\n");
    let dir1 = f.tree(&[(b"sub.txt", EntryKind::File, &b1)]);
    let t1 = f.tree(&[
        (b"a.txt", EntryKind::File, &a1),
        (b"del.txt", EntryKind::File, &del1),
        (b"dir", EntryKind::Directory, &dir1),
    ]);
    let r1 = f.change(ChangeId::random().unwrap(), &[], &t1, b"root commit", 1_000);
    f.record_you(op_type::INIT, &r1, vec![(b"main".to_vec(), r1.clone())]);

    let a2 = f.blob(b"l1\nl2\nL3\nl4\nl5\n");
    let b2 = f.blob(b"new_b\nextra\n");
    let add2 = f.blob(b"added_line\n");
    let dir2 = f.tree(&[(b"sub.txt", EntryKind::File, &b2)]);
    let t2 = f.tree(&[
        (b"a.txt", EntryKind::File, &a2),
        (b"add.txt", EntryKind::File, &add2),
        (b"dir", EntryKind::Directory, &dir2),
    ]);
    let r2 = f.change(
        ChangeId::random().unwrap(),
        &[&r1],
        &t2,
        b"second commit",
        2_000,
    );
    f.record_you(op_type::SNAPSHOT, &r2, vec![(b"main".to_vec(), r2.clone())]);
    let ord = f.finish();

    let ops_before = op_count(&ord);
    let r1_hex = hex::encode(r1.digest());
    let r2_hex = hex::encode(r2.digest());

    // `-r <r2>` compares `r2` against its first parent `r1`.
    let out = ok(ord.run(["diff", "-r", &r2_hex[..12]]));
    let text = stdout(&out);
    assert!(text.contains("diff --ord a/a.txt b/a.txt"), "{text}");
    assert!(text.contains("-l3\n+L3\n"), "{text}");
    assert!(text.contains("diff --ord a/add.txt b/add.txt"), "{text}");
    assert!(text.contains("--- /dev/null\n+++ b/add.txt"), "{text}");
    assert!(text.contains("+added_line"), "{text}");
    assert!(text.contains("diff --ord a/del.txt b/del.txt"), "{text}");
    assert!(text.contains("--- a/del.txt\n+++ /dev/null"), "{text}");
    assert!(text.contains("-gone"), "{text}");
    assert!(
        text.contains("diff --ord a/dir/sub.txt b/dir/sub.txt"),
        "{text}"
    );

    // Context `-U 1` narrows context lines around `l3 -> L3`.
    let ctx1 = stdout(&ok(ord.run([
        "diff",
        "-r",
        &r2_hex[..12],
        "-U",
        "1",
        "a.txt",
    ])));
    assert!(ctx1.contains("@@ -2,3 +2,3 @@"), "{ctx1}");
    assert!(!ctx1.contains(" l1\n"), "{ctx1}");
    assert!(!ctx1.contains("add.txt"), "{ctx1}");

    // Directory path filter.
    let dir_only = stdout(&ok(ord.run(["diff", "-r", &r2_hex[..12], "dir"])));
    assert!(dir_only.contains("dir/sub.txt"), "{dir_only}");
    assert!(!dir_only.contains("a.txt"), "{dir_only}");

    // `--stat`
    let stat = stdout(&ok(ord.run(["diff", "-r", &r2_hex[..12], "--stat"])));
    assert!(stat.contains("a.txt"), "{stat}");
    assert!(stat.contains("dir/sub.txt"), "{stat}");
    assert!(
        stat.contains("4 files changed, 4 insertions(+), 3 deletions(-)"),
        "{stat}"
    );

    // `--name-only`
    let names = stdout(&ok(ord.run(["diff", "-r", &r2_hex[..12], "--name-only"])));
    assert_eq!(names, "a.txt\nadd.txt\ndel.txt\ndir/sub.txt\n");

    // `-r` on root revision diffs against empty tree.
    let root_diff = stdout(&ok(ord.run(["diff", "-r", &r1_hex[..12], "--name-only"])));
    assert_eq!(root_diff, "a.txt\ndel.txt\ndir/sub.txt\n");

    // `--from` / `--to`
    let from_to = stdout(&ok(ord.run([
        "diff",
        "--from",
        &r1_hex[..12],
        "--to",
        &r2_hex[..12],
        "--name-only",
    ])));
    assert_eq!(from_to, "a.txt\nadd.txt\ndel.txt\ndir/sub.txt\n");

    // `--json` envelope
    let json_out = stdout(&ok(ord.run([
        "diff",
        "-r",
        &r2_hex[..12],
        "--json",
        "a.txt",
    ])));
    assert!(
        json_out.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"diff\",\"ok\":true,\"data\":{"
        ),
        "{json_out}"
    );
    assert!(json_out.contains("\"path\":\"a.txt\""), "{json_out}");
    assert!(json_out.contains("\"change\":\"modified\""), "{json_out}");
    assert!(json_out.contains("\"insertions\":1"), "{json_out}");
    assert!(json_out.contains("\"deletions\":1"), "{json_out}");
    assert!(json_out.contains("\"patch\":\"diff --ord"), "{json_out}");

    // `--name-only --json` omits `patch` field.
    let name_only_json = stdout(&ok(ord.run([
        "diff",
        "-r",
        &r2_hex[..12],
        "--name-only",
        "--json",
        "a.txt",
    ])));
    assert!(
        name_only_json.contains("\"path\":\"a.txt\""),
        "{name_only_json}"
    );
    assert!(!name_only_json.contains("\"patch\":"), "{name_only_json}");

    // `--json` runtime error envelope on unknown revision
    let bad = ord.run(["diff", "-r", "deadbeef9999", "--json"]);
    assert_eq!(bad.status.code(), Some(1));
    assert!(bad.stdout.is_empty());
    let bad_err = stderr(&bad);
    assert!(
        bad_err.starts_with("{\"schema\":\"ordinality.cli.v1\",\"command\":\"diff\",\"ok\":false"),
        "{bad_err}"
    );

    // Strictly read-only: zero operations added.
    assert_eq!(op_count(&ord), ops_before);
}

#[test]
fn diff_handles_binary_symlink_kind_changed_conflict_and_merge_revisions() {
    let mut f = RepoFixture::new("diff-special-entries");

    let bin1 = f.blob(b"\x89PNG\x00\x01old");
    let link1 = f.blob(b"target/old");
    let mode1 = f.blob(b"#!/bin/sh\necho hi\n");
    let plain1 = f.blob(b"base\n");
    let t_base = f.tree(&[
        (b"bin.dat", EntryKind::File, &bin1),
        (b"link", EntryKind::Symlink, &link1),
        (b"run.sh", EntryKind::File, &mode1),
        (b"shared.txt", EntryKind::File, &plain1),
    ]);
    let r_base = f.change(ChangeId::random().unwrap(), &[], &t_base, b"base", 1_000);
    f.record_you(op_type::INIT, &r_base, Vec::new());

    // Side A (first parent of merge)
    let plain_a = f.blob(b"base\nfrom_a\n");
    let t_a = f.tree(&[
        (b"bin.dat", EntryKind::File, &bin1),
        (b"link", EntryKind::Symlink, &link1),
        (b"run.sh", EntryKind::File, &mode1),
        (b"shared.txt", EntryKind::File, &plain_a),
    ]);
    let r_a = f.change(
        ChangeId::random().unwrap(),
        &[&r_base],
        &t_a,
        b"side a",
        2_000,
    );
    f.record_you(op_type::SNAPSHOT, &r_a, Vec::new());

    // Side B (second parent of merge)
    let plain_b = f.blob(b"base\nfrom_b\n");
    let t_b = f.tree(&[
        (b"bin.dat", EntryKind::File, &bin1),
        (b"link", EntryKind::Symlink, &link1),
        (b"run.sh", EntryKind::File, &mode1),
        (b"shared.txt", EntryKind::File, &plain_b),
    ]);
    let r_b = f.change(
        ChangeId::random().unwrap(),
        &[&r_base],
        &t_b,
        b"side b",
        2_500,
    );
    f.record_you(op_type::SNAPSHOT, &r_b, Vec::new());

    // Merge revision with binary edit, symlink edit, mode-only kind change, and conflict.
    let bin2 = f.blob(b"\x89PNG\x00\x02new");
    let link2 = f.blob(b"target/new\x1b[31m");
    let conflict_obj = Conflict {
        origin: ConflictOrigin::Merge,
        base: ConflictSide::entry(EntryKind::File, plain1.clone()),
        current: ConflictSide::entry(EntryKind::File, plain_a.clone()),
        other: ConflictSide::entry(EntryKind::File, plain_b.clone()),
    };
    let conflict_id = f.put(&conflict_obj);
    let t_merge = f.tree(&[
        (b"bin.dat", EntryKind::File, &bin2),
        (b"link", EntryKind::Symlink, &link2),
        (b"run.sh", EntryKind::Executable, &mode1),
        (b"shared.txt", EntryKind::Conflict, &conflict_id),
    ]);
    let r_merge = f.change(
        ChangeId::random().unwrap(),
        &[&r_a, &r_b],
        &t_merge,
        b"merge a and b",
        3_000,
    );
    f.record_you(op_type::MERGE, &r_merge, Vec::new());
    let ord = f.finish();

    let merge_hex = hex::encode(r_merge.digest());
    let out = ok(ord.run(["diff", "-r", &merge_hex[..12]]));
    assert!(
        !out.stdout.contains(&0),
        "diff output must never emit raw NUL bytes"
    );
    let text = stdout(&out);
    assert!(
        text.contains("Binary files a/bin.dat and b/bin.dat differ"),
        "{text}"
    );
    assert!(
        text.contains("symlink target: target/old -> target/new\\x1b[31m")
            || text.contains("symlink changed: target/old -> target/new\\x1b[31m"),
        "{text}"
    );
    assert!(
        text.contains("old mode 100644") && text.contains("new mode 100755"),
        "{text}"
    );
    assert!(text.contains("shared.txt"), "{text}");
    assert!(text.contains("conflict"), "{text}");

    // `ord show` on merge revision lists both parents and diffstat.
    let show_out = stdout(&ok(ord.run(["show", "--stat"])));
    let pa = hex::encode(r_a.digest());
    let pb = hex::encode(r_b.digest());
    assert!(
        show_out.contains(&format!("parents:     {}, {}", &pa[..12], &pb[..12])),
        "{show_out}"
    );
    assert!(show_out.contains("bin.dat"), "{show_out}");
    assert!(show_out.contains("| Bin"), "{show_out}");
    assert!(show_out.contains("| Symlink"), "{show_out}");
    assert!(show_out.contains("| Conflict"), "{show_out}");
    assert!(
        show_out.contains("| Kind (file -> executable file)"),
        "{show_out}"
    );
}

#[test]
fn show_displays_metadata_agent_attribution_escaped_description_and_flags() {
    let mut f = RepoFixture::new("show-flags");
    let agent = f.add_agent([0xab; 16], b"coder-v1");

    let v1 = f.blob(b"hello\n");
    let t1 = f.tree(&[(b"msg.txt", EntryKind::File, &v1)]);
    let r1 = f.change(
        ChangeId::random().unwrap(),
        &[],
        &t1,
        b"init\x1b[31m",
        1_000,
    );
    f.record_you(op_type::INIT, &r1, vec![(b"main".to_vec(), r1.clone())]);

    let v2 = f.blob(b"hello\nworld\n");
    let t2 = f.tree(&[(b"msg.txt", EntryKind::File, &v2)]);
    let r2 = f.change(
        ChangeId::random().unwrap(),
        &[&r1],
        &t2,
        b"agent edit\nsecond",
        2_000,
    );
    f.record_agent(agent, op_type::SNAPSHOT, &r2);
    let ord = f.finish();

    let ops_before = op_count(&ord);

    // Default `ord show` shows metadata + stat + patch for `@`.
    let full = stdout(&ok(ord.run(["show"])));
    assert!(full.contains("change:      "), "{full}");
    assert!(full.contains("revision:    "), "{full}");
    assert!(
        full.contains("signer:      agent abababab coder-v1"),
        "{full}"
    );
    assert!(
        full.contains("description: agent edit\\x0asecond"),
        "{full}"
    );
    assert!(
        full.contains("1 file changed, 1 insertion(+), 0 deletions(-)"),
        "{full}"
    );
    assert!(full.contains("diff --ord a/msg.txt b/msg.txt"), "{full}");
    assert!(full.contains("+world"), "{full}");

    // `--stat` omits unified patch hunks.
    let stat_only = stdout(&ok(ord.run(["show", "--stat"])));
    assert!(
        stat_only.contains("1 file changed, 1 insertion(+)"),
        "{stat_only}"
    );
    assert!(!stat_only.contains("diff --ord"), "{stat_only}");

    // `--no-patch` omits both stat and patch hunks.
    let no_patch = stdout(&ok(ord.run(["show", "--no-patch"])));
    assert!(
        no_patch.contains("description: agent edit\\x0asecond"),
        "{no_patch}"
    );
    assert!(!no_patch.contains("1 file changed"), "{no_patch}");
    assert!(!no_patch.contains("diff --ord"), "{no_patch}");

    // Revset expression `description("init")` resolves root revision with escaped description.
    let root_show = stdout(&ok(ord.run([
        "show",
        "description(\"init\")",
        "--no-patch",
    ])));
    assert!(root_show.contains("parents:     none"), "{root_show}");
    assert!(
        root_show.contains("description: init\\x1b[31m"),
        "{root_show}"
    );

    // `--json`
    let json_show = stdout(&ok(ord.run(["show", "--json"])));
    assert!(
        json_show.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"show\",\"ok\":true,\"data\":{"
        ),
        "{json_show}"
    );
    assert!(
        json_show.contains("\"signer\":\"agent abababab coder-v1\""),
        "{json_show}"
    );
    assert!(json_show.contains("\"files\":["), "{json_show}");

    // Read-only guarantee.
    assert_eq!(op_count(&ord), ops_before);
}

#[test]
fn log_patch_and_stat_render_in_graph_and_no_graph_modes_with_path_filters() {
    let mut f = RepoFixture::new("log-patch-stat");

    let a1 = f.blob(b"alpha\n");
    let b1 = f.blob(b"beta\n");
    let t1 = f.tree(&[
        (b"a.txt", EntryKind::File, &a1),
        (b"b.txt", EntryKind::File, &b1),
    ]);
    let r1 = f.change(ChangeId::random().unwrap(), &[], &t1, b"first", 1_000);
    f.record_you(op_type::INIT, &r1, Vec::new());

    let a2 = f.blob(b"alpha\nalpha2\n");
    let t2 = f.tree(&[
        (b"a.txt", EntryKind::File, &a2),
        (b"b.txt", EntryKind::File, &b1),
    ]);
    let r2 = f.change(ChangeId::random().unwrap(), &[&r1], &t2, b"second", 2_000);
    f.record_you(op_type::SNAPSHOT, &r2, Vec::new());
    let ord = f.finish();

    let ops_before = op_count(&ord);

    // Graph mode with `--stat`
    let graph_stat = stdout(&ok(ord.run(["log", "--stat"])));
    assert!(graph_stat.contains("@ "), "{graph_stat}");
    assert!(graph_stat.contains("|  a.txt | 1 +"), "{graph_stat}");
    assert!(graph_stat.contains("o "), "{graph_stat}");
    assert!(graph_stat.contains("  b.txt | 1 +"), "{graph_stat}");

    // Graph mode with `-p` and path filter `a.txt`
    let graph_patch = stdout(&ok(ord.run(["log", "-p", "a.txt"])));
    assert!(
        graph_patch.contains("| diff --ord a/a.txt b/a.txt"),
        "{graph_patch}"
    );
    assert!(graph_patch.contains("| +alpha2"), "{graph_patch}");
    assert!(!graph_patch.contains("b.txt"), "{graph_patch}");

    // Flat `--no-graph` mode with `--stat` and `-p`
    let flat = stdout(&ok(ord.run(["log", "--no-graph", "--stat", "-p"])));
    assert!(
        flat.contains("  1 file changed, 1 insertion(+), 0 deletions(-)"),
        "{flat}"
    );
    assert!(flat.contains("  +alpha2"), "{flat}");

    assert_eq!(op_count(&ord), ops_before);
}

#[test]
fn status_shows_working_copy_description_counts_and_text_diffstats() {
    let mut f = RepoFixture::new("status-summary");

    let base_a = f.blob(b"one\ntwo\n");
    let base_del = f.blob(b"remove me\n");
    let t1 = f.tree(&[
        (b"a.txt", EntryKind::File, &base_a),
        (b"del.txt", EntryKind::File, &base_del),
    ]);
    let r1 = f.change(ChangeId::random().unwrap(), &[], &t1, b"parent", 1_000);
    f.record_you(op_type::INIT, &r1, Vec::new());

    let wc_change = f.change(
        ChangeId::random().unwrap(),
        &[&r1],
        &t1,
        b"wip: refactor\x1b[32m",
        2_000,
    );
    f.record_you(op_type::SNAPSHOT, &wc_change, Vec::new());
    let ord = f.finish();

    // Materialize files on disk and apply edits.
    fs::write(ord.work().join("a.txt"), b"one\ntwo-edited\nthree\n").unwrap();
    fs::write(ord.work().join("new.txt"), b"fresh1\nfresh2\n").unwrap();

    let out = stdout(&ok(ord.run(["status"])));
    assert!(
        out.contains("description: wip: refactor\\x1b[32m\n"),
        "{out}"
    );
    assert!(out.contains("  added new.txt\n"), "{out}");
    assert!(out.contains("  modified a.txt (+2/-1)\n"), "{out}");
    assert!(out.contains("  deleted del.txt\n"), "{out}");
    assert!(
        out.contains("summary: 1 added, 1 modified, 1 deleted (+4/-2)\n"),
        "{out}"
    );
}
