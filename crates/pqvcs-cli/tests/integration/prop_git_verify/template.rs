use std::fs;
use std::io::Write as _;
use std::path::PathBuf;
use std::sync::LazyLock;

use pqvcs_cli::repo::Repo;
use pqvcs_kernel::crypto::{default_composite_algorithm, KeyPair};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{git_object_id, GitId, GitObjectType, ObjectFormat};
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::record::PublicKeyFile;
use pqvcs_keystore::{device_entry_name, KeyStore};

use pqvcs_cli_test_support::checked_action as git_ok;
use pqvcs_cli_test_support::git::{verify_git_version, RepoTemplate};

use super::{commit_body, git_in, git_stdin_in, ALG, PROFILE};

/// A pre-initialized `.git` directory and constant `0x5a` submodule tree
/// cached once per object format per run scope.
pub(super) struct GitTemplate {
    _template: RepoTemplate,
    pub(super) git_dir: PathBuf,
    pub(super) submodule: GitId,
    pub(super) tree_id: GitId,
}

impl GitTemplate {
    fn new(format: ObjectFormat) -> Self {
        let key = match format {
            ObjectFormat::Sha1 => "prop-git-verify-git-sha1",
            ObjectFormat::Sha256 => "prop-git-verify-git-sha256",
        };
        let digest_len = format.digest_len();
        let (template, (submodule, tree_id)) = RepoTemplate::cached_with_metadata(
            key,
            |ord| {
                verify_git_version();
                let work = ord.work();
                fs::create_dir_all(&work).unwrap();

                let mut init = vec!["init", "--quiet", "--template="];
                if format == ObjectFormat::Sha256 {
                    init.push("--object-format=sha256");
                }
                git_ok(git_in(ord.dir(), &work, &init), "git init");
                fs::OpenOptions::new()
                    .append(true)
                    .open(work.join(".git/config"))
                    .expect("open template .git/config")
                    .write_all(b"\n[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n")
                    .expect("append template .git/config");

                let submodule = GitId::new(format, &vec![0x5a; digest_len]).unwrap();
                let spec = format!("160000 commit {}\tsub\n", hex::encode(submodule.bytes()));
                let out = git_ok(
                    git_stdin_in(ord.dir(), &work, &["mktree"], spec.as_bytes()),
                    "git mktree",
                );
                let tree_hex = String::from_utf8(out).unwrap().trim().to_owned();
                let tree_id = GitId::new(format, &hex::decode(&tree_hex).unwrap()).unwrap();

                // Check `git_object_id` parity against `git hash-object -t commit` once per ObjectFormat.
                let root_body = commit_body(&tree_id, &[], Some(ChangeId([0x11; 16])), b"root\n");
                let root_id = git_object_id(format, GitObjectType::Commit, &root_body);
                let child_body =
                    commit_body(&tree_id, std::slice::from_ref(&root_id), None, b"child\n");
                let child_id = git_object_id(format, GitObjectType::Commit, &child_body);
                let args = ["hash-object", "-t", "commit", "--stdin"];
                for (body, expected) in [(&root_body, &root_id), (&child_body, &child_id)] {
                    let out = git_ok(
                        git_stdin_in(ord.dir(), &work, &args, body),
                        "git hash-object",
                    );
                    assert_eq!(
                        String::from_utf8(out).unwrap().trim(),
                        hex::encode(expected.bytes())
                    );
                }

                (submodule, tree_id)
            },
            |(submodule, tree_id)| {
                let mut out = Vec::with_capacity(digest_len * 2);
                out.extend_from_slice(submodule.bytes());
                out.extend_from_slice(tree_id.bytes());
                out
            },
            |bytes| {
                assert_eq!(
                    bytes.len(),
                    digest_len * 2,
                    "unexpected GitTemplate metadata length"
                );
                let (sub_bytes, tree_bytes) = bytes.split_at(digest_len);
                (
                    GitId::new(format, sub_bytes).unwrap(),
                    GitId::new(format, tree_bytes).unwrap(),
                )
            },
        );
        let git_dir = template.work().join(".git");
        Self {
            _template: template,
            git_dir,
            submodule,
            tree_id,
        }
    }
}

pub(super) fn shared_git_template(format: ObjectFormat) -> &'static GitTemplate {
    static SHA1: LazyLock<GitTemplate> = LazyLock::new(|| GitTemplate::new(ObjectFormat::Sha1));
    static SHA256: LazyLock<GitTemplate> = LazyLock::new(|| GitTemplate::new(ObjectFormat::Sha256));
    match format {
        ObjectFormat::Sha1 => &SHA1,
        ObjectFormat::Sha256 => &SHA256,
    }
}

/// A keypair and `.ord` skeleton made once per run scope: copies of it are
/// byte-identical to what `Repo::init` and the first recorded Operation would
/// persist, without repeating key generation or durable-write cost per shard.
pub(super) fn shared_fixture() -> &'static (KeyPair, RepoTemplate, PathBuf, Vec<u8>) {
    static FIXTURE: LazyLock<(KeyPair, RepoTemplate, PathBuf, Vec<u8>)> = LazyLock::new(|| {
        let entry = device_entry_name(default_composite_algorithm());
        let (template, repository) = RepoTemplate::cached_with_metadata(
            "prop-git-verify-ord",
            |ord| {
                let (key, _) = KeyStore::file(ord.key_dir())
                    .load_or_create_key_pair(entry, PROFILE)
                    .unwrap();
                let work = ord.work();
                let ord_dir = work.join(".ord");
                let repository = {
                    let repo = Repo::init(&work, ALG, PROFILE).unwrap();
                    repo.config().repository.to_vec()
                };
                let signers = ord_dir.join("signers");
                fs::create_dir_all(&signers).unwrap();
                let encoded = PublicKeyFile {
                    key: key.public().clone(),
                }
                .encode()
                .unwrap();
                fs::write(signers.join(hex::encode(key.key_id().as_bytes())), encoded).unwrap();
                repository
            },
            |repo| repo.clone(),
            |bytes| bytes.to_vec(),
        );
        let key = KeyStore::file(template.key_dir())
            .load_key_pair(entry)
            .unwrap()
            .unwrap();
        let ord_dir = template.work().join(".ord");
        (key, template, ord_dir, repository)
    });
    &FIXTURE
}
