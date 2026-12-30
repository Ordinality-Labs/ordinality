use std::path::Path;
use std::process::Command;

use pqvcs_cli_core::repo::Repo;
use pqvcs_cli_git::git::config::{find_and_read_read_only, FoundGitConfig};
use pqvcs_cli_git::git::promisor::{
    collect_promisor_entries_in_tree, hydrate_promisor_entries, rewrite_tree_with_replacements,
    try_load_promisor_ref, PromisorKey,
};
use pqvcs_kernel::chunk::{read_file, CHUNK_THRESHOLD};
use pqvcs_kernel::crypto::keys::Profile;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, GitPromisorRef, ObjectFormat};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{ChangeId, EntryKind, Tree, TreeEntry};
use pqvcs_kernel::object::{check_object, Blob, ObjectKind};
use pqvcs_kernel::store::ObjectStore;

fn run_git_bytes(dir: &Path, args: &[&str], stdin_bytes: &[u8]) -> Vec<u8> {
    use std::io::Write;
    use std::process::Stdio;

    let mut child = Command::new("git")
        .current_dir(dir)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("git should spawn");
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(stdin_bytes).expect("write git stdin");
    }
    let out = child.wait_with_output().expect("wait for git");
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out.stdout
}

fn temp_colocated_repo(tag: &str) -> (std::path::PathBuf, Repo) {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-promisor-test-{tag}-{}-{}",
        std::process::id(),
        hex::encode(ChangeId::random().expect("random id").0)
    ));
    std::fs::create_dir_all(&dir).expect("create temp dir");
    run_git_bytes(&dir, &["init", "--quiet", "--template=", "-b", "main"], b"");
    run_git_bytes(&dir, &["config", "core.autocrlf", "false"], b"");
    run_git_bytes(&dir, &["config", "core.eol", "lf"], b"");
    let repo = Repo::init(&dir, HashAlgorithm::Sha384, Profile::Default).expect("init repo");
    (dir, repo)
}

fn hash_git_blob(dir: &Path, bytes: &[u8]) -> GitId {
    let out = run_git_bytes(dir, &["hash-object", "-w", "--stdin"], bytes);
    let hex_str = String::from_utf8(out).expect("utf8 oid");
    let raw = hex::decode(hex_str.trim()).expect("hex oid");
    GitId::new(ObjectFormat::Sha1, &raw).expect("valid sha1 oid")
}

fn put_promisor(repo: &Repo, git_id: GitId) -> ObjectId {
    let pref = GitPromisorRef {
        id: git_id,
        filter: Some(b"blob:none".to_vec()),
    };
    repo.store()
        .put(&pref.encode().expect("encode promisor"))
        .expect("store promisor")
}

fn lookup_entry(store: &dyn ObjectStore, tree_id: &ObjectId, path: &[&[u8]]) -> TreeEntry {
    let mut cur = tree_id.clone();
    let last_idx = path.len().saturating_sub(1);
    for (idx, part) in path.iter().enumerate() {
        let raw = store.get(&cur).expect("read tree");
        let tree = Tree::decode(&raw).expect("decode tree");
        let entry = tree
            .entries()
            .iter()
            .find(|e| e.name.as_slice() == *part)
            .expect("entry present");
        if idx == last_idx {
            return entry.clone();
        }
        cur = entry.target.clone();
    }
    unreachable!("non-empty path")
}

#[test]
fn hydrate_shared_oid_symlink_and_large_file_keep_distinct_object_kinds() {
    let (dir, repo) = temp_colocated_repo("symlink-file");
    let FoundGitConfig::Ready(git, cfg) = find_and_read_read_only(&repo).expect("read git config")
    else {
        panic!("expected git config to be ready");
    };

    // Payload larger than CHUNK_THRESHOLD so regular files store as FileManifest
    // while symlinks must remain raw Blob objects.
    let large_len = usize::try_from(CHUNK_THRESHOLD)
        .expect("chunk threshold fits usize")
        .saturating_add(64);
    let payload = vec![b'x'; large_len];
    let git_oid = hash_git_blob(&dir, &payload);
    let promisor_target = put_promisor(&repo, git_oid);

    // Test both orderings: file before symlink and symlink before file.
    for (file_name, link_name) in [
        (b"a_file".as_slice(), b"z_link".as_slice()),
        (b"z_file", b"a_link"),
    ] {
        let mut entries = vec![
            TreeEntry {
                name: file_name.to_vec(),
                kind: EntryKind::File,
                target: promisor_target.clone(),
            },
            TreeEntry {
                name: link_name.to_vec(),
                kind: EntryKind::Symlink,
                target: promisor_target.clone(),
            },
        ];
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        let tree = Tree::new(entries).expect("build tree");
        let tree_id = repo
            .store()
            .put(&tree.encode().expect("encode tree"))
            .expect("store tree");

        let collected =
            collect_promisor_entries_in_tree(repo.store(), &tree_id, |_| true).expect("collect");
        assert_eq!(collected.len(), 2);

        let replacements =
            hydrate_promisor_entries(&repo, repo.store(), &git, &cfg, Some(&tree_id), &collected)
                .expect("hydrate");
        assert_eq!(replacements.len(), 2);

        let file_key = PromisorKey {
            path: file_name.to_vec(),
            kind: EntryKind::File,
            target: promisor_target.clone(),
        };
        let link_key = PromisorKey {
            path: link_name.to_vec(),
            kind: EntryKind::Symlink,
            target: promisor_target.clone(),
        };
        let file_id = replacements.get(&file_key).expect("file hydrated");
        let link_id = replacements.get(&link_key).expect("symlink hydrated");
        assert_ne!(file_id, link_id);

        let file_raw = repo.store().get(file_id).expect("read hydrated file");
        assert_eq!(
            check_object(&file_raw).expect("check file object"),
            ObjectKind::FileManifest
        );
        let link_raw = repo.store().get(link_id).expect("read hydrated symlink");
        assert_eq!(
            check_object(&link_raw).expect("check symlink object"),
            ObjectKind::Blob
        );
        let link_blob = Blob::decode(&link_raw).expect("decode symlink blob");
        assert_eq!(link_blob.content, payload);

        let rewritten_id =
            rewrite_tree_with_replacements(repo.store(), &tree_id, &replacements).expect("rewrite");
        let rewritten_file = lookup_entry(repo.store(), &rewritten_id, &[file_name]);
        let rewritten_link = lookup_entry(repo.store(), &rewritten_id, &[link_name]);
        assert_eq!(rewritten_file.target, *file_id);
        assert_eq!(rewritten_link.target, *link_id);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn hydrate_shared_oid_applies_per_path_gitattributes_and_preserves_out_of_cone() {
    let (dir, repo) = temp_colocated_repo("attrs-sparse");
    let FoundGitConfig::Ready(git, cfg) = find_and_read_read_only(&repo).expect("read git config")
    else {
        panic!("expected git config to be ready");
    };

    let raw_lf = b"hello\nworld\n";
    let git_oid = hash_git_blob(&dir, raw_lf);
    let promisor_target = put_promisor(&repo, git_oid);

    let attrs_blob = repo
        .store()
        .put(
            &Blob {
                content: b"*.crlf text eol=crlf\n*.lf text eol=lf\n".to_vec(),
            }
            .encode()
            .expect("encode attrs"),
        )
        .expect("store attrs");

    let in_cone_tree = Tree::new(vec![
        TreeEntry {
            name: b"a.crlf".to_vec(),
            kind: EntryKind::File,
            target: promisor_target.clone(),
        },
        TreeEntry {
            name: b"b.lf".to_vec(),
            kind: EntryKind::File,
            target: promisor_target.clone(),
        },
        TreeEntry {
            name: b"c.crlf".to_vec(),
            kind: EntryKind::Symlink,
            target: promisor_target.clone(),
        },
    ])
    .expect("in-cone tree");
    let in_cone_id = repo
        .store()
        .put(&in_cone_tree.encode().expect("encode in-cone"))
        .expect("store in-cone");

    let out_of_cone_tree = Tree::new(vec![TreeEntry {
        name: b"shared.crlf".to_vec(),
        kind: EntryKind::File,
        target: promisor_target.clone(),
    }])
    .expect("out-of-cone tree");
    let out_of_cone_id = repo
        .store()
        .put(&out_of_cone_tree.encode().expect("encode out-of-cone"))
        .expect("store out-of-cone");

    let root_tree = Tree::new(vec![
        TreeEntry {
            name: b".gitattributes".to_vec(),
            kind: EntryKind::File,
            target: attrs_blob,
        },
        TreeEntry {
            name: b"in-cone".to_vec(),
            kind: EntryKind::Directory,
            target: in_cone_id,
        },
        TreeEntry {
            name: b"out-of-cone".to_vec(),
            kind: EntryKind::Directory,
            target: out_of_cone_id,
        },
    ])
    .expect("root tree");
    let root_id = repo
        .store()
        .put(&root_tree.encode().expect("encode root"))
        .expect("store root");

    let collected = collect_promisor_entries_in_tree(repo.store(), &root_id, |path| {
        path.starts_with(b"in-cone/")
    })
    .expect("collect in-cone");
    assert_eq!(collected.len(), 3);

    let replacements =
        hydrate_promisor_entries(&repo, repo.store(), &git, &cfg, Some(&root_id), &collected)
            .expect("hydrate");
    assert_eq!(replacements.len(), 3);

    let rewritten_id =
        rewrite_tree_with_replacements(repo.store(), &root_id, &replacements).expect("rewrite");

    let crlf_entry = lookup_entry(repo.store(), &rewritten_id, &[b"in-cone", b"a.crlf"]);
    let lf_entry = lookup_entry(repo.store(), &rewritten_id, &[b"in-cone", b"b.lf"]);
    let link_entry = lookup_entry(repo.store(), &rewritten_id, &[b"in-cone", b"c.crlf"]);
    let sparse_entry = lookup_entry(
        repo.store(),
        &rewritten_id,
        &[b"out-of-cone", b"shared.crlf"],
    );

    assert_eq!(
        read_file(repo.store(), &crlf_entry.target).expect("read crlf"),
        b"hello\r\nworld\r\n"
    );
    assert_eq!(
        read_file(repo.store(), &lf_entry.target).expect("read lf"),
        b"hello\nworld\n"
    );
    let link_blob = Blob::decode(&repo.store().get(&link_entry.target).expect("read link"))
        .expect("decode link blob");
    assert_eq!(link_blob.content, raw_lf);

    // Out-of-cone entry sharing the exact same GitPromisorRef target must remain deferred.
    assert_eq!(sparse_entry.target, promisor_target);
    assert!(
        try_load_promisor_ref(repo.store(), &sparse_entry.target)
            .expect("check promisor")
            .is_some(),
        "out-of-cone sparse entry must remain a GitPromisorRef"
    );

    let _ = std::fs::remove_dir_all(&dir);
}
