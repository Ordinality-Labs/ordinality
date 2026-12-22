//! Integration tests for `ord file {annotate, show, list, search}` and `ord blame`.

use std::fs;
use std::process::Output;

use pqvcs_cli::keys::{delegation_path, Signer};
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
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

use crate::common::Sor;

const ALG: HashAlgorithm = HashAlgorithm::Sha384;

#[derive(Clone, Copy)]
enum By {
    You,
    Other,
    Agent(usize),
}

struct Built {
    sor: Sor,
    repo: Repo,
    idx: OpIndex,
    you: Signer,
    other: Signer,
    agents: Vec<Signer>,
}

impl Built {
    fn new(name: &str) -> Self {
        let sor = Sor::new(name);
        let repo = Repo::init(&sor.work(), ALG, Profile::Default).unwrap();
        let (idx, _) = OpIndex::open(&repo).unwrap();
        let key_dir = sor.key_dir();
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
        let other = Signer::Device(KeyPair::generate(Profile::Default).unwrap());
        Self {
            sor,
            repo,
            idx,
            you,
            other,
            agents: Vec::new(),
        }
    }

    fn agent(&mut self, run: [u8; 16], workload: &[u8]) -> By {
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
        By::Agent(self.agents.len() - 1)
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
            predecessors: vec![],
            tree: tree.clone(),
            description: description.to_vec(),
            time,
        })
    }

    fn record(&mut self, by: By, kind: u64, wc: &ObjectId) -> ObjectId {
        let view = View::new(wc.clone(), vec![]).unwrap();
        let signer = match by {
            By::You => &self.you,
            By::Other => &self.other,
            By::Agent(i) => &self.agents[i],
        };
        record(
            &self.repo,
            &mut self.idx,
            signer,
            kind,
            &view,
            std::slice::from_ref(wc),
            None,
        )
        .unwrap()
    }

    fn you_prefix(&self) -> String {
        hex::encode(self.you.key().key_id().as_bytes())[..12].to_owned()
    }

    fn other_prefix(&self) -> String {
        hex::encode(self.other.key().key_id().as_bytes())[..12].to_owned()
    }

    fn finish(self) -> Sor {
        let Self { sor, repo, idx, .. } = self;
        drop(idx);
        drop(repo);
        sor
    }
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

fn rev_prefix(id: &ObjectId) -> String {
    hex::encode(id.digest())[..12].to_owned()
}

#[test]
fn annotate_and_blame_attribute_device_other_and_agent_lines() {
    let mut b = Built::new("file-annotate-signers");
    let run = [0xab; 16];
    let agent = b.agent(run, b"coder-bot");
    let you_key = b.you_prefix();
    let other_key = b.other_prefix();

    let b1 = b.blob(b"line one\nline two\n");
    let t1 = b.tree(&[(b"app.rs", EntryKind::File, &b1)]);
    let r1 = b.change(ChangeId([1; 16]), &[], &t1, b"init", 1_700_000_000_000);
    b.record(By::You, op_type::INIT, &r1);

    let b2 = b.blob(b"line one\nagent line\nline two\n");
    let t2 = b.tree(&[(b"app.rs", EntryKind::File, &b2)]);
    let r2 = b.change(
        ChangeId([2; 16]),
        &[&r1],
        &t2,
        b"agent edit",
        1_700_000_060_000,
    );
    b.record(agent, op_type::SNAPSHOT, &r2);

    let b3 = b.blob(b"line one\nagent line\nline two\nother\x1b[31m line\n");
    let t3 = b.tree(&[(b"app.rs", EntryKind::File, &b3)]);
    let r3 = b.change(
        ChangeId([3; 16]),
        &[&r2],
        &t3,
        b"other edit",
        1_700_000_120_000,
    );
    b.record(By::Other, op_type::SNAPSHOT, &r3);

    let sor = b.finish();

    let annotate = sor.run(["file", "annotate", "app.rs"]);
    assert_eq!(annotate.status.code(), Some(0), "{}", stderr(&annotate));
    let blame = sor.run(["blame", "app.rs"]);
    assert_eq!(blame.status.code(), Some(0), "{}", stderr(&blame));
    assert_eq!(annotate.stdout, blame.stdout);

    let text = stdout(&annotate);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 4, "{text}");
    assert!(lines[0].contains(&rev_prefix(&r1)), "{}", lines[0]);
    assert!(lines[0].contains(&format!("you {you_key}")), "{}", lines[0]);
    assert!(lines[0].ends_with("1: line one"), "{}", lines[0]);

    assert!(lines[1].contains(&rev_prefix(&r2)), "{}", lines[1]);
    assert!(
        lines[1].contains("agent abababab coder-bot"),
        "{}",
        lines[1]
    );
    assert!(lines[1].ends_with("2: agent line"), "{}", lines[1]);

    assert!(lines[2].contains(&rev_prefix(&r1)), "{}", lines[2]);
    assert!(lines[2].contains(&format!("you {you_key}")), "{}", lines[2]);
    assert!(lines[2].ends_with("3: line two"), "{}", lines[2]);

    assert!(lines[3].contains(&rev_prefix(&r3)), "{}", lines[3]);
    assert!(
        lines[3].contains(&format!("other device {other_key}")),
        "{}",
        lines[3]
    );
    // Control bytes in file content must be escaped in human output.
    assert!(lines[3].ends_with("4: other\\x1b[31m line"), "{}", lines[3]);
    assert!(!text.contains('\x1b'));

    // Range filter -L 2,3 and JSON envelope via both `file annotate` and `blame`.
    let range_json = sor.run(["file", "annotate", "-L", "2,3", "--json", "app.rs"]);
    assert_eq!(range_json.status.code(), Some(0), "{}", stderr(&range_json));
    let blame_json = sor.run(["blame", "-L", "2,3", "--json", "app.rs"]);
    assert_eq!(blame_json.status.code(), Some(0), "{}", stderr(&blame_json));
    assert_eq!(range_json.stdout, blame_json.stdout);

    let json_text = stdout(&range_json);
    assert!(
        json_text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"file annotate\",\"ok\":true,\"data\":{"
        ),
        "{json_text}"
    );
    assert!(json_text.contains("\"line_number\":2"), "{json_text}");
    assert!(json_text.contains("\"line_number\":3"), "{json_text}");
    assert!(!json_text.contains("\"line_number\":1"), "{json_text}");
    assert!(!json_text.contains("\"line_number\":4"), "{json_text}");
    assert!(
        json_text.contains("\"signer\":\"agent abababab coder-bot\""),
        "{json_text}"
    );

    // Historical revision `-r @-` sees state at r2.
    let prev = sor.run(["blame", "-r", "@-", "app.rs"]);
    assert_eq!(prev.status.code(), Some(0), "{}", stderr(&prev));
    assert_eq!(stdout(&prev).lines().count(), 3);
}

#[test]
fn annotate_across_merge_attributes_each_branch_line_to_its_origin() {
    let mut b = Built::new("file-annotate-merge");
    let run = [0xcd; 16];
    let agent = b.agent(run, b"merge-agent");
    let you_key = b.you_prefix();
    let other_key = b.other_prefix();

    let base_blob = b.blob(b"shared header\n");
    let base_tree = b.tree(&[(b"merged.txt", EntryKind::File, &base_blob)]);
    let r_base = b.change(
        ChangeId([10; 16]),
        &[],
        &base_tree,
        b"base",
        1_700_000_000_000,
    );
    b.record(By::You, op_type::INIT, &r_base);

    let a_blob = b.blob(b"shared header\nfrom branch A\n");
    let a_tree = b.tree(&[(b"merged.txt", EntryKind::File, &a_blob)]);
    let r_a = b.change(
        ChangeId([11; 16]),
        &[&r_base],
        &a_tree,
        b"branch a",
        1_700_000_010_000,
    );
    b.record(By::You, op_type::SNAPSHOT, &r_a);

    let b_blob = b.blob(b"shared header\nfrom branch B\n");
    let b_tree = b.tree(&[(b"merged.txt", EntryKind::File, &b_blob)]);
    let r_b = b.change(
        ChangeId([12; 16]),
        &[&r_base],
        &b_tree,
        b"branch b",
        1_700_000_020_000,
    );
    b.record(agent, op_type::SNAPSHOT, &r_b);

    let m_blob = b.blob(b"shared header\nfrom branch A\nfrom branch B\nmerge resolution\n");
    let m_tree = b.tree(&[(b"merged.txt", EntryKind::File, &m_blob)]);
    let r_merge = b.change(
        ChangeId([13; 16]),
        &[&r_a, &r_b],
        &m_tree,
        b"merge",
        1_700_000_030_000,
    );
    b.record(By::Other, op_type::SNAPSHOT, &r_merge);

    let sor = b.finish();
    let out = sor.run(["file", "annotate", "merged.txt"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 4, "{text}");

    assert!(lines[0].contains(&rev_prefix(&r_base)), "{}", lines[0]);
    assert!(lines[0].contains(&format!("you {you_key}")), "{}", lines[0]);
    assert!(lines[0].ends_with("1: shared header"), "{}", lines[0]);

    assert!(lines[1].contains(&rev_prefix(&r_a)), "{}", lines[1]);
    assert!(lines[1].contains(&format!("you {you_key}")), "{}", lines[1]);
    assert!(lines[1].ends_with("2: from branch A"), "{}", lines[1]);

    assert!(lines[2].contains(&rev_prefix(&r_b)), "{}", lines[2]);
    assert!(
        lines[2].contains("agent cdcdcdcd merge-agent"),
        "{}",
        lines[2]
    );
    assert!(lines[2].ends_with("3: from branch B"), "{}", lines[2]);

    assert!(lines[3].contains(&rev_prefix(&r_merge)), "{}", lines[3]);
    assert!(
        lines[3].contains(&format!("other device {other_key}")),
        "{}",
        lines[3]
    );
    assert!(lines[3].ends_with("4: merge resolution"), "{}", lines[3]);
}

#[test]
fn show_outputs_exact_blob_and_chunked_manifest_bytes_without_mutating_wc_or_ops() {
    let mut b = Built::new("file-show-readonly");

    let raw_small = b"\x00\x01\x1b[31mraw\r\n\xffbytes";
    let small_id = b.blob(raw_small);

    // Build a deterministic payload larger than BLOB_THRESHOLD so store_file creates a FileManifest.
    let mut raw_chunked = Vec::with_capacity(300_000);
    for i in 0u32..75_000 {
        raw_chunked.extend_from_slice(&i.to_le_bytes());
    }
    let chunked_id =
        store_file(b.repo.store(), ALG, &raw_chunked, &ChunkerParams::default()).unwrap();

    let t1 = b.tree(&[
        (b"big.bin", EntryKind::File, &chunked_id),
        (b"small.bin", EntryKind::File, &small_id),
    ]);
    let r1 = b.change(ChangeId([20; 16]), &[], &t1, b"v1", 1_700_000_000_000);
    b.record(By::You, op_type::INIT, &r1);

    let updated = b.blob(b"v2 working copy content\n");
    let t2 = b.tree(&[(b"small.bin", EntryKind::File, &updated)]);
    let r2 = b.change(ChangeId([21; 16]), &[&r1], &t2, b"v2", 1_700_000_010_000);
    b.record(By::You, op_type::SNAPSHOT, &r2);

    let op_count_before = b.idx.ops().len();
    let sor = b.finish();

    // Put distinct content in the working copy to prove `ord file show` never touches it.
    let wc_file = sor.work().join("small.bin");
    fs::write(&wc_file, b"untouched working copy").unwrap();

    let show_small = sor.run(["file", "show", "-r", "@-", "small.bin"]);
    assert_eq!(show_small.status.code(), Some(0), "{}", stderr(&show_small));
    assert_eq!(show_small.stdout, raw_small);

    let show_chunked = sor.run(["file", "show", "-r", "@-", "big.bin"]);
    assert_eq!(
        show_chunked.status.code(),
        Some(0),
        "{}",
        stderr(&show_chunked)
    );
    assert_eq!(show_chunked.stdout, raw_chunked);

    // Working copy and operation log must remain untouched.
    assert_eq!(fs::read(&wc_file).unwrap(), b"untouched working copy");
    let repo = Repo::open(&sor.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open(&repo).unwrap();
    assert_eq!(idx.ops().len(), op_count_before);
}

#[test]
fn list_and_search_work_across_revisions_skip_binaries_and_respect_c_and_r() {
    let mut b = Built::new("file-list-search");

    let a_v1 = b.blob(b"alpha target\nSecond LINE\n");
    let bin_v1 = b.blob(b"\x89PNG\x00\x00target inside binary\n");
    let sub_tree_v1 = b.tree(&[
        (b"bin.dat", EntryKind::File, &bin_v1),
        (b"note.txt", EntryKind::File, &a_v1),
    ]);
    let root_v1 = b.tree(&[
        (b"README.md", EntryKind::File, &a_v1),
        (b"src", EntryKind::Directory, &sub_tree_v1),
    ]);
    let r1 = b.change(ChangeId([30; 16]), &[], &root_v1, b"v1", 1_700_000_000_000);
    b.record(By::You, op_type::INIT, &r1);

    let a_v2 = b.blob(b"no match here\nother.value\n");
    let sub_tree_v2 = b.tree(&[
        (b"bin.dat", EntryKind::File, &bin_v1),
        (b"lib.rs", EntryKind::File, &a_v2),
    ]);
    let root_v2 = b.tree(&[(b"src", EntryKind::Directory, &sub_tree_v2)]);
    let r2 = b.change(
        ChangeId([31; 16]),
        &[&r1],
        &root_v2,
        b"v2",
        1_700_000_010_000,
    );
    b.record(By::You, op_type::SNAPSHOT, &r2);

    let sor = b.finish();
    fs::create_dir_all(sor.work().join("src")).unwrap();

    // `ord file list -r @-` lists sorted tracked paths at historical revision.
    let list_v1 = sor.run(["file", "list", "-r", "@-"]);
    assert_eq!(list_v1.status.code(), Some(0), "{}", stderr(&list_v1));
    assert_eq!(stdout(&list_v1), "README.md\nsrc/bin.dat\nsrc/note.txt\n");

    // `ord file list --json` uses ordinality.cli.v1 envelope.
    let list_json = sor.run(["file", "list", "-r", "@-", "--json", "src"]);
    assert_eq!(list_json.status.code(), Some(0), "{}", stderr(&list_json));
    let list_json_text = stdout(&list_json);
    assert!(
        list_json_text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"file list\",\"ok\":true,\"data\":{"
        ),
        "{list_json_text}"
    );
    assert!(
        list_json_text.contains("\"files\":[\"src/bin.dat\",\"src/note.txt\"]"),
        "{list_json_text}"
    );

    // Path outside repository fails cleanly (both human and --json).
    let outside = sor.run(["file", "list", "../outside"]);
    assert_eq!(outside.status.code(), Some(1));
    let outside_json = sor.run(["file", "list", "--json", "../outside"]);
    assert_eq!(outside_json.status.code(), Some(1));
    assert!(
        stderr(&outside_json).starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"file list\",\"ok\":false,"
        ),
        "{}",
        stderr(&outside_json)
    );

    // `ord file search -r @-` finds text matches and skips binary `src/bin.dat`.
    let search_v1 = sor.run(["file", "search", "-r", "@-", "target"]);
    assert_eq!(search_v1.status.code(), Some(0), "{}", stderr(&search_v1));
    assert_eq!(
        stdout(&search_v1),
        "README.md:1:alpha target\nsrc/note.txt:1:alpha target\n"
    );

    // Case-insensitive search (`-i`) and fixed-string search (`-F`).
    let search_ci = sor.run(["file", "search", "-r", "@-", "-i", "second line"]);
    assert_eq!(search_ci.status.code(), Some(0), "{}", stderr(&search_ci));
    assert_eq!(
        stdout(&search_ci),
        "README.md:2:Second LINE\nsrc/note.txt:2:Second LINE\n"
    );

    let search_fixed = sor.run(["file", "search", "-F", "other.value"]);
    assert_eq!(
        search_fixed.status.code(),
        Some(0),
        "{}",
        stderr(&search_fixed)
    );
    assert_eq!(stdout(&search_fixed), "src/lib.rs:2:other.value\n");

    let search_json = sor.run(["file", "search", "-F", "--json", "other.value"]);
    assert_eq!(
        search_json.status.code(),
        Some(0),
        "{}",
        stderr(&search_json)
    );
    let search_json_text = stdout(&search_json);
    assert!(
        search_json_text.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"file search\",\"ok\":true,\"data\":{"
        ),
        "{search_json_text}"
    );
    assert!(
        search_json_text.contains(
            "\"matches\":[{\"path\":\"src/lib.rs\",\"line_number\":2,\"line\":\"other.value\"}]"
        ),
        "{search_json_text}"
    );

    // Missing revision and invalid regex return non-zero exit code.
    let bad_rev = sor.run(["file", "search", "-r", "nonexistent-rev", "target"]);
    assert_eq!(bad_rev.status.code(), Some(1));
    let bad_regex = sor.run(["file", "search", "(unclosed"]);
    assert_eq!(bad_regex.status.code(), Some(1));

    // `-C` into subdirectory resolves relative paths from that subdirectory.
    let src_dir = sor.work().join("src");
    let show_c = sor.run(["-C", src_dir.to_str().unwrap(), "file", "show", "lib.rs"]);
    assert_eq!(show_c.status.code(), Some(0), "{}", stderr(&show_c));
    assert_eq!(show_c.stdout, b"no match here\nother.value\n");

    let list_c = sor.run(["-C", src_dir.to_str().unwrap(), "file", "list", "."]);
    assert_eq!(list_c.status.code(), Some(0), "{}", stderr(&list_c));
    assert_eq!(stdout(&list_c), "src/bin.dat\nsrc/lib.rs\n");

    // `-R` from outside the repository resolves repo-relative paths cleanly.
    let outside_dir = sor.dir().join("outside-caller");
    fs::create_dir_all(&outside_dir).unwrap();
    let mut cmd_r = sor.command([
        "-R",
        sor.work().to_str().unwrap(),
        "file",
        "search",
        "-r",
        "@-",
        "target",
        "src",
    ]);
    cmd_r.current_dir(&outside_dir);
    let out_r = cmd_r.output().unwrap();
    assert_eq!(out_r.status.code(), Some(0), "{}", stderr(&out_r));
    assert_eq!(stdout(&out_r), "src/note.txt:1:alpha target\n");
}

#[test]
fn search_supports_word_boundaries_anchors_and_rejects_unsupported_escapes() {
    let mut b = Built::new("file-search-regex-hardening");
    let src = b.blob(b"fn main() {}\nfn domain() {}\nmain_helper();\n");
    let tree = b.tree(&[(b"main.rs", EntryKind::File, &src)]);
    let r1 = b.change(ChangeId([40; 16]), &[], &tree, b"init", 1_700_000_000_000);
    b.record(By::You, op_type::INIT, &r1);
    let sor = b.finish();

    let whole_word = sor.run(["file", "search", r"\bmain\b"]);
    assert_eq!(whole_word.status.code(), Some(0), "{}", stderr(&whole_word));
    assert_eq!(stdout(&whole_word), "main.rs:1:fn main() {}\n");

    let non_boundary = sor.run(["file", "search", r"\Bmain\b"]);
    assert_eq!(
        non_boundary.status.code(),
        Some(0),
        "{}",
        stderr(&non_boundary)
    );
    assert_eq!(stdout(&non_boundary), "main.rs:2:fn domain() {}\n");

    let anchored = sor.run(["file", "search", r"\Amain_helper\(\);\z"]);
    assert_eq!(anchored.status.code(), Some(0), "{}", stderr(&anchored));
    assert_eq!(stdout(&anchored), "main.rs:3:main_helper();\n");

    let bad_hex = sor.run(["file", "search", "--json", r"\x41"]);
    assert_eq!(bad_hex.status.code(), Some(1));
    assert!(stdout(&bad_hex).is_empty(), "{}", stdout(&bad_hex));
    assert!(
        stderr(&bad_hex).contains("\"kind\":\"invalid_pattern\""),
        "{}",
        stderr(&bad_hex)
    );

    let bad_unicode = sor.run(["file", "search", "--json", r"\p{L}"]);
    assert_eq!(bad_unicode.status.code(), Some(1));
    assert!(
        stderr(&bad_unicode).contains("\"kind\":\"invalid_pattern\""),
        "{}",
        stderr(&bad_unicode)
    );
}

#[test]
fn blame_rejects_binary_files_and_skips_binary_ancestors() {
    let mut b = Built::new("file-blame-binary");
    let png_blob = b.blob(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR");
    let bin_tree = b.tree(&[
        (b"logo.png", EntryKind::File, &png_blob),
        (b"switched.txt", EntryKind::File, &png_blob),
    ]);
    let r1 = b.change(
        ChangeId([41; 16]),
        &[],
        &bin_tree,
        b"add binary",
        1_700_000_000_000,
    );
    b.record(By::You, op_type::INIT, &r1);

    let text_v2 = b.blob(b"first text line\n");
    let tree_v2 = b.tree(&[
        (b"logo.png", EntryKind::File, &png_blob),
        (b"switched.txt", EntryKind::File, &text_v2),
    ]);
    let r2 = b.change(
        ChangeId([42; 16]),
        &[&r1],
        &tree_v2,
        b"replace with text",
        1_700_000_010_000,
    );
    b.record(By::You, op_type::SNAPSHOT, &r2);

    let text_v3 = b.blob(b"first text line\nsecond text line\n");
    let tree_v3 = b.tree(&[
        (b"logo.png", EntryKind::File, &png_blob),
        (b"switched.txt", EntryKind::File, &text_v3),
    ]);
    let r3 = b.change(
        ChangeId([43; 16]),
        &[&r2],
        &tree_v3,
        b"append line",
        1_700_000_020_000,
    );
    b.record(By::Other, op_type::SNAPSHOT, &r3);

    let sor = b.finish();

    let bin_err = sor.run(["blame", "logo.png"]);
    assert_eq!(bin_err.status.code(), Some(1));
    assert!(stdout(&bin_err).is_empty(), "{}", stdout(&bin_err));
    assert!(
        stderr(&bin_err).contains("binary file"),
        "{}",
        stderr(&bin_err)
    );

    let bin_json = sor.run(["blame", "--json", "logo.png"]);
    assert_eq!(bin_json.status.code(), Some(1));
    assert!(stdout(&bin_json).is_empty(), "{}", stdout(&bin_json));
    assert!(
        stderr(&bin_json).contains("\"kind\":\"binary_file\""),
        "{}",
        stderr(&bin_json)
    );

    // Replacing a binary ancestor with text attributes lines cleanly without diffing binary bytes.
    let switched = sor.run(["blame", "switched.txt"]);
    assert_eq!(switched.status.code(), Some(0), "{}", stderr(&switched));
    let switched_text = stdout(&switched);
    let lines: Vec<&str> = switched_text.lines().collect();
    assert_eq!(lines.len(), 2, "{switched_text}");
    assert!(lines[0].contains(&rev_prefix(&r2)), "{}", lines[0]);
    assert!(lines[1].contains(&rev_prefix(&r3)), "{}", lines[1]);
}

#[test]
fn blame_bridges_across_resolved_conflict_ancestors() {
    let mut b = Built::new("file-blame-conflict-bridge");
    let run = [0xef; 16];
    let agent = b.agent(run, b"conflict-agent");
    let you_key = b.you_prefix();
    let other_key = b.other_prefix();

    let base_blob = b.blob(b"shared header\n");
    let base_tree = b.tree(&[(b"app.rs", EntryKind::File, &base_blob)]);
    let r_base = b.change(
        ChangeId([50; 16]),
        &[],
        &base_tree,
        b"base",
        1_700_000_000_000,
    );
    b.record(By::You, op_type::INIT, &r_base);

    let a_blob = b.blob(b"shared header\nfrom branch A\n");
    let a_tree = b.tree(&[(b"app.rs", EntryKind::File, &a_blob)]);
    let r_a = b.change(
        ChangeId([51; 16]),
        &[&r_base],
        &a_tree,
        b"branch a",
        1_700_000_010_000,
    );
    b.record(By::You, op_type::SNAPSHOT, &r_a);

    let b_blob = b.blob(b"shared header\nfrom branch B\n");
    let b_tree = b.tree(&[(b"app.rs", EntryKind::File, &b_blob)]);
    let r_b = b.change(
        ChangeId([52; 16]),
        &[&r_base],
        &b_tree,
        b"branch b",
        1_700_000_020_000,
    );
    b.record(agent, op_type::SNAPSHOT, &r_b);

    let conflict_id = b.put(&Conflict {
        origin: ConflictOrigin::Merge,
        base: ConflictSide::entry(EntryKind::File, base_blob.clone()),
        current: ConflictSide::entry(EntryKind::File, a_blob.clone()),
        other: ConflictSide::entry(EntryKind::File, b_blob.clone()),
    });
    let conflict_tree = b.tree(&[(b"app.rs", EntryKind::Conflict, &conflict_id)]);
    let r_conflict = b.change(
        ChangeId([53; 16]),
        &[&r_a, &r_b],
        &conflict_tree,
        b"conflicted merge",
        1_700_000_030_000,
    );
    b.record(By::You, op_type::SNAPSHOT, &r_conflict);

    let resolved_blob = b.blob(b"shared header\nfrom branch A\nfrom branch B\nresolved line\n");
    let resolved_tree = b.tree(&[(b"app.rs", EntryKind::File, &resolved_blob)]);
    let r_resolved = b.change(
        ChangeId([54; 16]),
        &[&r_conflict],
        &resolved_tree,
        b"resolve conflict",
        1_700_000_040_000,
    );
    b.record(By::Other, op_type::SNAPSHOT, &r_resolved);

    let sor = b.finish();
    let out = sor.run(["blame", "app.rs"]);
    assert_eq!(out.status.code(), Some(0), "{}", stderr(&out));
    let text = stdout(&out);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 4, "{text}");

    assert!(lines[0].contains(&rev_prefix(&r_base)), "{}", lines[0]);
    assert!(lines[0].contains(&format!("you {you_key}")), "{}", lines[0]);
    assert!(lines[0].ends_with("1: shared header"), "{}", lines[0]);

    assert!(lines[1].contains(&rev_prefix(&r_a)), "{}", lines[1]);
    assert!(lines[1].contains(&format!("you {you_key}")), "{}", lines[1]);
    assert!(lines[1].ends_with("2: from branch A"), "{}", lines[1]);

    assert!(lines[2].contains(&rev_prefix(&r_b)), "{}", lines[2]);
    assert!(
        lines[2].contains("agent efefefef conflict-agent"),
        "{}",
        lines[2]
    );
    assert!(lines[2].ends_with("3: from branch B"), "{}", lines[2]);

    assert!(lines[3].contains(&rev_prefix(&r_resolved)), "{}", lines[3]);
    assert!(
        lines[3].contains(&format!("other device {other_key}")),
        "{}",
        lines[3]
    );
    assert!(lines[3].ends_with("4: resolved line"), "{}", lines[3]);
}

#[test]
fn conflicted_and_missing_paths_emit_actionable_diagnostics_across_file_commands() {
    let mut b = Built::new("file-conflict-and-missing-diagnostics");
    let base_blob = b.blob(b"base\n");
    let left_blob = b.blob(b"left target\n");
    let right_blob = b.blob(b"right target\n");
    let ok_blob = b.blob(b"clean target\n");

    let conflict_id = b.put(&Conflict {
        origin: ConflictOrigin::Merge,
        base: ConflictSide::entry(EntryKind::File, base_blob),
        current: ConflictSide::entry(EntryKind::File, left_blob),
        other: ConflictSide::entry(EntryKind::File, right_blob),
    });
    let tree = b.tree(&[
        (b"conflict.txt", EntryKind::Conflict, &conflict_id),
        (b"ok.txt", EntryKind::File, &ok_blob),
    ]);
    let r1 = b.change(ChangeId([60; 16]), &[], &tree, b"init", 1_700_000_000_000);
    b.record(By::You, op_type::INIT, &r1);
    let sor = b.finish();

    // `show` on conflicted path mentions conflict and resolve flags.
    let show_conflict = sor.run(["file", "show", "conflict.txt"]);
    assert_eq!(show_conflict.status.code(), Some(1));
    assert!(
        stderr(&show_conflict).contains("conflicted"),
        "{}",
        stderr(&show_conflict)
    );
    assert!(
        stderr(&show_conflict).contains("ord resolve --list"),
        "{}",
        stderr(&show_conflict)
    );
    assert!(
        stderr(&show_conflict).contains("ord resolve --extract"),
        "{}",
        stderr(&show_conflict)
    );

    // `annotate` / `blame` on conflicted path emits path_conflicted under --json.
    let annotate_conflict = sor.run(["file", "annotate", "conflict.txt"]);
    assert_eq!(annotate_conflict.status.code(), Some(1));
    assert!(
        stderr(&annotate_conflict).contains("ord resolve --extract"),
        "{}",
        stderr(&annotate_conflict)
    );

    let blame_conflict_json = sor.run(["blame", "--json", "conflict.txt"]);
    assert_eq!(blame_conflict_json.status.code(), Some(1));
    assert!(
        stderr(&blame_conflict_json).contains("\"kind\":\"path_conflicted\""),
        "{}",
        stderr(&blame_conflict_json)
    );

    // `list` marks conflicted entries in text and JSON.
    let list_text = sor.run(["file", "list"]);
    assert_eq!(list_text.status.code(), Some(0), "{}", stderr(&list_text));
    assert_eq!(stdout(&list_text), "conflict.txt (conflicted)\nok.txt\n");

    let list_json = sor.run(["file", "list", "--json"]);
    assert_eq!(list_json.status.code(), Some(0), "{}", stderr(&list_json));
    let list_json_text = stdout(&list_json);
    assert!(
        list_json_text.contains("\"files\":[\"conflict.txt\",\"ok.txt\"]"),
        "{list_json_text}"
    );
    assert!(
        list_json_text.contains("\"conflicted\":[\"conflict.txt\"]"),
        "{list_json_text}"
    );

    // `search` warns on stderr when skipping conflicted files.
    let search_out = sor.run(["file", "search", "target"]);
    assert_eq!(search_out.status.code(), Some(0), "{}", stderr(&search_out));
    assert_eq!(stdout(&search_out), "ok.txt:1:clean target\n");
    assert!(
        stderr(&search_out).contains("skipping conflicted path conflict.txt"),
        "{}",
        stderr(&search_out)
    );

    // `list` and `search` return PathNotFound on unmatched explicit path filters.
    let list_missing = sor.run(["file", "list", "--json", "does-not-exist.rs"]);
    assert_eq!(list_missing.status.code(), Some(1));
    assert!(
        stderr(&list_missing).contains("\"kind\":\"path_not_found\""),
        "{}",
        stderr(&list_missing)
    );

    let search_missing = sor.run(["file", "search", "--json", "target", "does-not-exist.rs"]);
    assert_eq!(search_missing.status.code(), Some(1));
    assert!(
        stderr(&search_missing).contains("\"kind\":\"path_not_found\""),
        "{}",
        stderr(&search_missing)
    );
}
