pub(in crate::git::export) mod export {
    use std::fs;

    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::git::{GitSyncRecord, HeadState, ObjectFormat};
    use pqvcs_kernel::history::{ChangeId, Conflict, ConflictOrigin, ConflictSide};

    use super::super::{
        commit_body, config, export, export_with_config, git_hex, load, loose_object_exists,
        op_type, parse_commit_body, parse_tree, plan_refs, ref_for_branch, rehydrate_commits,
        store, take_export_git_tree_reads, tree_body, AttributeScratch, AttributesLoader, BTreeMap,
        BTreeSet, BuildError, CatFile, Change, CliError, EntryKind, ExportReport, ExportedCommit,
        Exporter, ForeignEntry, Git, GitCommitRecord, GitId, GitObjectType, GitState, GitTreeEntry,
        HashMap, KernelError, LooseWriter, NewCommit, ObjectId, Objects, Origin, RefStorage, Repo,
        Tree, TreeBuilder, TreeEntry, View, MAIN_REF,
    };
    use crate::git::binary::test_support::{isolate_git_env, real_git, EnvGuard};
    use crate::git::mapping;
    use pqvcs_cli_core::ops::record;
    use pqvcs_cli_core::ops::test_support::{fixture, init, Fixture};
    use pqvcs_kernel::store::ObjectStore;

    pub(in crate::git::export) const FORMAT: ObjectFormat = ObjectFormat::Sha1;

    pub(in crate::git::export) struct Scratch {
        pub(in crate::git::export) fixture: Fixture,
        git: Git,
        pub(in crate::git::export) _env: EnvGuard,
    }

    impl Scratch {
        pub(in crate::git::export) fn new() -> Self {
            let mut env = EnvGuard::new();
            let mut fixture = fixture();
            let home = fixture.repo.dir().join("test-home");
            fs::create_dir(&home).unwrap();
            isolate_git_env(&mut env, &home);
            env.remove("ORD_GIT");
            init(&mut fixture);
            let root = fixture.repo.root();
            let out = real_git(root, &["init", "--template=", "-qb", "main"]);
            assert!(out.status.success(), "git init: {out:?}");
            let git = Git::find(root).unwrap();
            let scratch = Self {
                fixture,
                git,
                _env: env,
            };
            scratch.git(&["config", "user.name", "Export Test"]);
            scratch.git(&["config", "user.email", "export@ord.invalid"]);
            scratch.git(&["config", "core.autocrlf", "false"]);
            scratch.git(&["config", "core.filemode", "false"]);
            scratch
        }
        pub(in crate::git::export) fn git(&self, args: &[&str]) -> Vec<u8> {
            let out = real_git(self.fixture.repo.root(), args);
            assert!(out.status.success(), "git {args:?}: {out:?}");
            out.stdout
        }
        fn writer(&self) -> LooseWriter {
            LooseWriter::new(self.git.git_dir().join("objects"), FORMAT)
        }
        fn remove_object(&self, git: &GitId) {
            let hex = git_hex(git);
            let (dir, name) = hex.split_at(2);
            fs::remove_file(self.git.git_dir().join("objects").join(dir).join(name)).unwrap();
        }
        pub(in crate::git::export) fn plan(&mut self) -> ExportReport {
            let f = &mut self.fixture;
            let mapping = mapping::load(&f.repo, &f.idx).unwrap();
            let len = f.idx.ops().len();
            let report = export(&f.repo, &mut f.idx, &f.device, &mapping, &self.git).unwrap();
            assert_eq!(
                f.idx.ops().len(),
                len,
                "object export recorded an Operation"
            );
            report
        }
        fn record_sync(&mut self, kind: u64, view: &View, sync: &GitSyncRecord) {
            let f = &mut self.fixture;
            let sync = store(&f.repo, sync).unwrap();
            record(&f.repo, &mut f.idx, &f.device, kind, view, &[sync], None).unwrap();
        }
        pub fn revision(&self, tag: u8, tree: &ObjectId, parents: &[ObjectId]) -> ObjectId {
            store(
                &self.fixture.repo,
                &Change {
                    id: ChangeId([tag; 16]),
                    parents: parents.to_vec(),
                    predecessors: vec![],
                    tree: tree.clone(),
                    description: format!("revision {tag}\n").into_bytes(),
                    time: 1_700_000_000_987,
                },
            )
            .unwrap()
        }
        pub fn save(&mut self, tip: &ObjectId, branches: &[(&[u8], &ObjectId)]) -> View {
            let empty = store(&self.fixture.repo, &Tree::empty()).unwrap();
            let wc = self.revision(99, &empty, std::slice::from_ref(tip));
            let branches = branches
                .iter()
                .map(|(name, id)| (name.to_vec(), (*id).clone()))
                .collect();
            let view = View::new(wc.clone(), branches).unwrap();
            let f = &mut self.fixture;
            record(
                &f.repo,
                &mut f.idx,
                &f.device,
                op_type::SAVE,
                &view,
                &[tip.clone(), wc],
                None,
            )
            .unwrap();
            view
        }
        pub fn remember_export(&mut self, view: &View, report: &ExportReport) {
            let mut refs = Vec::new();
            for update in &report.updates {
                let git = update.new.as_ref().unwrap();
                let name = std::str::from_utf8(&update.name).unwrap();
                self.git(&["update-ref", name, &git_hex(git)]);
                refs.push((update.name.clone(), git.clone()));
            }
            let sync = GitSyncRecord::new(
                FORMAT,
                report
                    .head
                    .clone()
                    .unwrap_or_else(|| report.observed.head.clone()),
                refs,
                report
                    .commits
                    .iter()
                    .map(|item| item.record.clone())
                    .collect(),
                vec![],
            )
            .unwrap();
            self.record_sync(op_type::GIT_EXPORT, view, &sync);
        }
        pub(in crate::git::export) fn record_of(&self, commit: &ExportedCommit) -> GitCommitRecord {
            load(&self.fixture.repo, &commit.record).unwrap()
        }
        pub(in crate::git::export) fn tree_of(&self, id: &GitId) -> Vec<GitTreeEntry> {
            let mut reader = CatFile::start(&self.git).unwrap();
            let (kind, body) = reader.read(id).unwrap().unwrap();
            assert_eq!(kind, GitObjectType::Tree);
            parse_tree(FORMAT, &body).unwrap()
        }
        pub(in crate::git::export) fn raw(&self, kind: &str, id: &GitId) -> Vec<u8> {
            self.git(&["cat-file", kind, &git_hex(id)])
        }
    }

    pub fn entry(name: &[u8], kind: EntryKind, target: ObjectId) -> TreeEntry {
        TreeEntry {
            name: name.to_vec(),
            kind,
            target,
        }
    }

    pub(in crate::git::export) fn blob(repo: &Repo, bytes: &[u8]) -> ObjectId {
        store_file(
            repo.store(),
            repo.config().hash,
            bytes,
            &ChunkerParams::default(),
        )
        .unwrap()
    }

    pub(in crate::git::export) fn tree(repo: &Repo, entries: Vec<TreeEntry>) -> ObjectId {
        store(repo, &Tree::new(entries).unwrap()).unwrap()
    }

    pub fn get<'a>(entries: &'a [GitTreeEntry], name: &[u8]) -> &'a GitTreeEntry {
        entries.iter().find(|entry| entry.name == name).unwrap()
    }

    fn init_view(scratch: &Scratch) -> View {
        let f = &scratch.fixture;
        load(&f.repo, f.idx.current_view().unwrap()).unwrap()
    }

    fn observe(
        scratch: &mut Scratch,
        view: &View,
        revision: &ObjectId,
        tree: GitId,
        boundary_parents: Vec<GitId>,
        foreign: Vec<ForeignEntry>,
    ) -> GitId {
        let change: Change = load(&scratch.fixture.repo, revision).unwrap();
        let body = commit_body(&NewCommit {
            tree,
            parents: boundary_parents.clone(),
            name: b"Original".to_vec(),
            email: b"original@ord.invalid".to_vec(),
            time_ms: 1000,
            change_id: change.id,
            message: b"observed\n".to_vec(),
            ord_signer: None,
            ord_agent_run: None,
        })
        .unwrap();
        let writer = scratch.writer();
        let git = writer.write(GitObjectType::Commit, &body).unwrap();
        writer.flush().unwrap();
        let record = GitCommitRecord::with_boundary_parents(
            git.clone(),
            body,
            revision.clone(),
            Origin::Observed,
            foreign,
            boundary_parents,
        )
        .unwrap();
        let record = store(&scratch.fixture.repo, &record).unwrap();
        let sync = GitSyncRecord::new(
            FORMAT,
            HeadState::Unborn(MAIN_REF.to_vec()),
            vec![],
            vec![record],
            vec![revision.clone()],
        )
        .unwrap();
        scratch.record_sync(op_type::GIT_IMPORT, view, &sync);
        git
    }

    #[test]
    fn rejects_30_level_shared_subtree_dag_during_export() {
        let mut scratch = Scratch::new();
        let repo = &scratch.fixture.repo;
        let file = blob(repo, b"marker\n");
        let mut subtree = tree(repo, vec![entry(b"f.txt", EntryKind::File, file)]);
        for _ in 0..30 {
            subtree = tree(
                repo,
                vec![
                    entry(b"a", EntryKind::Directory, subtree.clone()),
                    entry(b"b", EntryKind::Directory, subtree),
                ],
            );
        }

        let cfg = config::read(&scratch.git, repo).unwrap();
        let empty = tree(repo, vec![]);
        let mut attrs_loader = AttributesLoader::new(repo, &cfg);
        let attrs = attrs_loader.load(repo, &empty).unwrap();
        let mut scratch_attr = AttributeScratch::new(repo, &cfg);
        let mut objects = Objects {
            repo,
            store: repo.store(),
            git: &scratch.git,
            cfg: &cfg,
            writer: scratch.writer(),
            reader: None,
            checker: None,
        };
        let driver_fingerprints = convert::compute_driver_fingerprints(repo.root(), &cfg);
        let current_snapshot = convert::snapshot_for_attrs(&attrs, &driver_fingerprints);
        let filter_policy = FilterReusePolicy::new(&cfg, &current_snapshot, None);
        let mut builder = TreeBuilder::new(
            &mut objects,
            &mut attrs_loader,
            &attrs,
            None,
            &filter_policy,
            &mut scratch_attr,
            &[],
        );
        let direct_err = builder
            .directory(b"", Some(&subtree), None, &[])
            .unwrap_err();
        assert!(
            matches!(
                direct_err,
                BuildError::Cli(CliError::Kernel(KernelError::Decode(
                    pqvcs_kernel::DecodeError::InvalidValue {
                        field: "working-copy tree entry limit",
                    }
                )))
            ),
            "unexpected error: {direct_err:?}"
        );

        let revision = scratch.revision(1, &subtree, &[]);
        scratch.save(&revision, &[(b"main", &revision)]);
        let f = &mut scratch.fixture;
        let mapping = mapping::load(&f.repo, &f.idx).unwrap();
        let export_err =
            export(&f.repo, &mut f.idx, &f.device, &mapping, &scratch.git).unwrap_err();
        assert!(
            matches!(
                export_err,
                CliError::Kernel(KernelError::Decode(
                    pqvcs_kernel::DecodeError::InvalidValue {
                        field: "working-copy tree entry limit",
                    }
                ))
            ),
            "unexpected error: {export_err:?}"
        );
    }

    #[test]
    fn rejects_300_level_nested_ord_and_foreign_trees_during_export() {
        let scratch = Scratch::new();
        let repo = &scratch.fixture.repo;
        let file = blob(repo, b"deep\n");
        let mut subtree = tree(repo, vec![entry(b"f.txt", EntryKind::File, file)]);
        for _ in 0..300 {
            subtree = tree(repo, vec![entry(b"d", EntryKind::Directory, subtree)]);
        }

        let cfg = config::read(&scratch.git, repo).unwrap();
        let empty = tree(repo, vec![]);
        let mut attrs_loader = AttributesLoader::new(repo, &cfg);
        let attrs = attrs_loader.load(repo, &empty).unwrap();
        let mut scratch_attr = AttributeScratch::new(repo, &cfg);
        let mut objects = Objects {
            repo,
            store: repo.store(),
            git: &scratch.git,
            cfg: &cfg,
            writer: scratch.writer(),
            reader: None,
            checker: None,
        };
        let driver_fingerprints = convert::compute_driver_fingerprints(repo.root(), &cfg);
        let current_snapshot = convert::snapshot_for_attrs(&attrs, &driver_fingerprints);
        let filter_policy = FilterReusePolicy::new(&cfg, &current_snapshot, None);
        let mut builder = TreeBuilder::new(
            &mut objects,
            &mut attrs_loader,
            &attrs,
            None,
            &filter_policy,
            &mut scratch_attr,
            &[],
        );
        let direct_err = builder
            .directory(b"", Some(&subtree), None, &[])
            .unwrap_err();
        assert!(
            matches!(
                direct_err,
                BuildError::Cli(CliError::Kernel(KernelError::Decode(
                    pqvcs_kernel::DecodeError::InvalidValue {
                        field: "working-copy tree depth limit",
                    }
                )))
            ),
            "unexpected error: {direct_err:?}"
        );

        let foreign_blob = builder
            .objects
            .writer
            .write(GitObjectType::Blob, b"foreign\n")
            .unwrap();
        let mut deep_path = Vec::new();
        for _ in 0..300 {
            deep_path.extend_from_slice(b"d/");
        }
        deep_path.extend_from_slice(b".ord");
        let foreign = [ForeignEntry {
            path: deep_path,
            mode: 0o100644,
            id: foreign_blob,
        }];
        let foreign_err = builder
            .directory(b"", Some(&empty), None, &foreign)
            .unwrap_err();
        assert!(
            matches!(
                foreign_err,
                BuildError::Cli(CliError::Kernel(KernelError::Decode(
                    pqvcs_kernel::DecodeError::InvalidValue {
                        field: "working-copy tree depth limit",
                    }
                )))
            ),
            "unexpected error: {foreign_err:?}"
        );
    }

    fn loose_object_count(git: &Git) -> usize {
        let objects = git.git_dir().join("objects");
        let mut count = 0;
        for entry in fs::read_dir(&objects).unwrap() {
            let entry = entry.unwrap();
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            if name.len() == 2 && name.bytes().all(|b| b.is_ascii_hexdigit()) {
                count += fs::read_dir(entry.path()).unwrap().count();
            }
        }
        count
    }

    #[test]
    fn reuses_unchanged_packed_sibling_blobs_after_git_gc() {
        let mut scratch = Scratch::new();
        let repo = &scratch.fixture.repo;
        let keep_a = blob(repo, b"sibling a\n");
        let keep_b = blob(repo, b"sibling b\n");
        let exec_blob = blob(repo, b"#!/bin/sh\necho hi\n");
        let link_blob = blob(repo, b"keep_a");
        let conflict = store(
            repo,
            &Conflict {
                origin: ConflictOrigin::UndoRun,
                current: ConflictSide::entry(EntryKind::File, blob(repo, b"mine\n")),
                base: ConflictSide::entry(EntryKind::File, blob(repo, b"base\n")),
                other: ConflictSide::absent(),
            },
        )
        .unwrap();
        let edit_v1 = blob(repo, b"v1\n");
        let edit_v2 = blob(repo, b"v2\n");

        let tree_v1 = tree(
            repo,
            vec![
                entry(b"keep_a", EntryKind::File, keep_a.clone()),
                entry(b"keep_b", EntryKind::File, keep_b.clone()),
                entry(b"exec", EntryKind::Executable, exec_blob.clone()),
                entry(b"link", EntryKind::Symlink, link_blob.clone()),
                entry(b"conflicted", EntryKind::Conflict, conflict.clone()),
                entry(b"edit", EntryKind::File, edit_v1),
            ],
        );
        let rev1 = scratch.revision(1, &tree_v1, &[]);
        let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
        let report1 = scratch.plan();
        scratch.remember_export(&view1, &report1);
        let rec1 = scratch.record_of(&report1.commits[0]);
        let parsed1 = parse_commit_body(FORMAT, &rec1.body).unwrap();
        let entries1 = scratch.tree_of(&parsed1.tree);

        scratch.git(&["gc", "--prune=now", "--quiet"]);
        assert_eq!(loose_object_count(&scratch.git), 0);

        let tree_v2 = tree(
            &scratch.fixture.repo,
            vec![
                entry(b"keep_a", EntryKind::File, keep_a),
                entry(b"keep_b", EntryKind::File, keep_b),
                entry(b"exec", EntryKind::Executable, exec_blob),
                entry(b"link", EntryKind::Symlink, link_blob),
                entry(b"conflicted", EntryKind::Conflict, conflict),
                entry(b"edit", EntryKind::File, edit_v2),
            ],
        );
        let rev2 = scratch.revision(2, &tree_v2, std::slice::from_ref(&rev1));
        scratch.save(&rev2, &[(b"main", &rev2)]);
        let report2 = scratch.plan();
        assert!(report2.warnings.is_empty());
        assert_eq!(report2.commits.len(), 1);

        let rec2 = scratch.record_of(&report2.commits[0]);
        let parsed2 = parse_commit_body(FORMAT, &rec2.body).unwrap();
        let entries2 = scratch.tree_of(&parsed2.tree);
        for name in [
            b"keep_a".as_slice(),
            b"keep_b",
            b"exec",
            b"link",
            b"conflicted",
        ] {
            let before = get(&entries1, name);
            let after = get(&entries2, name);
            assert_eq!(after.id, before.id);
            assert_eq!(after.mode, before.mode);
            assert!(
                !loose_object_exists(&scratch.git, &after.id),
                "unchanged sibling {:?} should not be rewritten as loose",
                std::str::from_utf8(name)
            );
        }
        assert_eq!(scratch.raw("blob", &get(&entries2, b"edit").id), b"v2\n");
        // Only the modified blob, the new root tree, and the new commit should be loose.
        assert_eq!(loose_object_count(&scratch.git), 3);

        scratch.git(&["update-ref", "refs/heads/main", &git_hex(&rec2.id)]);
        assert!(scratch.git(&["fsck", "--strict"]).is_empty());
    }

    #[test]
    fn missing_parent_blob_reexports_and_non_blob_parent_fails() {
        let mut scratch = Scratch::new();
        let repo = &scratch.fixture.repo;
        let keep = blob(repo, b"keep\n");
        let edit_v1 = blob(repo, b"v1\n");
        let edit_v2 = blob(repo, b"v2\n");

        let tree_v1 = tree(
            repo,
            vec![
                entry(b"keep", EntryKind::File, keep.clone()),
                entry(b"edit", EntryKind::File, edit_v1),
            ],
        );
        let rev1 = scratch.revision(1, &tree_v1, &[]);
        let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
        let report1 = scratch.plan();
        scratch.remember_export(&view1, &report1);
        let rec1 = scratch.record_of(&report1.commits[0]);
        let parsed1 = parse_commit_body(FORMAT, &rec1.body).unwrap();
        let keep_git_id = get(&scratch.tree_of(&parsed1.tree), b"keep").id.clone();

        // Remove the parent blob from Git so reuse must fall back to re-exporting it.
        scratch.remove_object(&keep_git_id);
        assert!(!loose_object_exists(&scratch.git, &keep_git_id));

        let tree_v2 = tree(
            &scratch.fixture.repo,
            vec![
                entry(b"keep", EntryKind::File, keep.clone()),
                entry(b"edit", EntryKind::File, edit_v2),
            ],
        );
        let rev2 = scratch.revision(2, &tree_v2, std::slice::from_ref(&rev1));
        scratch.save(&rev2, &[(b"main", &rev2)]);
        let report2 = scratch.plan();
        assert!(report2.warnings.is_empty());
        let rec2 = scratch.record_of(&report2.commits[0]);
        let parsed2 = parse_commit_body(FORMAT, &rec2.body).unwrap();
        assert_eq!(
            get(&scratch.tree_of(&parsed2.tree), b"keep").id,
            keep_git_id
        );
        assert!(loose_object_exists(&scratch.git, &keep_git_id));
        assert_eq!(scratch.raw("blob", &keep_git_id), b"keep\n");
        scratch.git(&["update-ref", "refs/heads/main", &git_hex(&rec2.id)]);
        assert!(scratch.git(&["fsck", "--strict"]).is_empty());

        // Now test a corrupt packed parent tree entry whose ID points to a Git tree object
        // rather than a blob: Objects::exists must reject the type mismatch with GitData.
        let mut corrupt = Scratch::new();
        let old_wc = init_view(&corrupt);
        let keep = blob(&corrupt.fixture.repo, b"keep\n");
        let edit_a = blob(&corrupt.fixture.repo, b"a\n");
        let edit_b = blob(&corrupt.fixture.repo, b"b\n");
        let parent_tree_ord = tree(
            &corrupt.fixture.repo,
            vec![
                entry(b"keep", EntryKind::File, keep.clone()),
                entry(b"edit", EntryKind::File, edit_a),
            ],
        );
        let parent_rev = corrupt.revision(10, &parent_tree_ord, &[]);
        let writer = corrupt.writer();
        let wrong_type_id = writer.write(GitObjectType::Tree, b"").unwrap();
        let edit_git_id = writer.write(GitObjectType::Blob, b"a\n").unwrap();
        let bad_root = writer
            .write(
                GitObjectType::Tree,
                &tree_body(&[
                    GitTreeEntry {
                        mode: 0o100644,
                        name: b"keep".to_vec(),
                        id: wrong_type_id,
                    },
                    GitTreeEntry {
                        mode: 0o100644,
                        name: b"edit".to_vec(),
                        id: edit_git_id,
                    },
                ])
                .unwrap(),
            )
            .unwrap();
        writer.flush().unwrap();
        let bad_commit = observe(&mut corrupt, &old_wc, &parent_rev, bad_root, vec![], vec![]);
        corrupt.git(&["update-ref", "refs/heads/main", &git_hex(&bad_commit)]);
        corrupt.git(&["gc", "--prune=now", "--quiet"]);

        let child_tree_ord = tree(
            &corrupt.fixture.repo,
            vec![
                entry(b"keep", EntryKind::File, keep),
                entry(b"edit", EntryKind::File, edit_b),
            ],
        );
        let child_rev = corrupt.revision(11, &child_tree_ord, std::slice::from_ref(&parent_rev));
        corrupt.save(&child_rev, &[(b"main", &child_rev)]);
        let f = &mut corrupt.fixture;
        let mapping = mapping::load(&f.repo, &f.idx).unwrap();
        let err = export(&f.repo, &mut f.idx, &f.device, &mapping, &corrupt.git).unwrap_err();
        assert!(
            matches!(
                err,
                CliError::GitData("unexpected Git object type during export")
            ),
            "expected GitData type mismatch, got {err:?}"
        );
    }

    #[test]
    fn gitattributes_changes_force_reexport_of_unchanged_siblings() {
        let mut scratch = Scratch::new();
        let root = scratch.fixture.repo.root().to_owned();
        fs::create_dir(root.join("tools")).unwrap();
        fs::write(root.join("tools/filter.sh"), b"tr a-z A-Z\n").unwrap();
        scratch.git(&["config", "filter.custom.clean", "sh tools/filter.sh"]);
        scratch.git(&["config", "filter.custom.required", "true"]);

        let utf16: Vec<u8> = "hi\n".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let repo = &scratch.fixture.repo;
        let crlf_blob = blob(repo, b"one\r\ntwo\r\n");
        let enc_blob = blob(repo, &utf16);
        let filt_blob = blob(repo, b"hello\n");
        let plain_blob = blob(repo, b"plain\n");

        let tree1 = tree(
            repo,
            vec![
                entry(
                    b".gitattributes",
                    EntryKind::File,
                    blob(repo, b"*.filt filter=custom\n"),
                ),
                entry(b"a.txt", EntryKind::File, crlf_blob.clone()),
                entry(b"b.enc", EntryKind::File, enc_blob.clone()),
                entry(b"c.filt", EntryKind::File, filt_blob.clone()),
                entry(b"d.bin", EntryKind::File, plain_blob.clone()),
            ],
        );
        let rev1 = scratch.revision(1, &tree1, &[]);
        let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
        let report1 = scratch.plan();
        scratch.remember_export(&view1, &report1);
        let rec1 = scratch.record_of(&report1.commits[0]);
        let entries1 = scratch.tree_of(&parse_commit_body(FORMAT, &rec1.body).unwrap().tree);
        assert_eq!(
            scratch.raw("blob", &get(&entries1, b"a.txt").id),
            b"one\r\ntwo\r\n"
        );
        assert_eq!(scratch.raw("blob", &get(&entries1, b"b.enc").id), utf16);
        assert_eq!(
            scratch.raw("blob", &get(&entries1, b"c.filt").id),
            b"HELLO\n"
        );

        scratch.git(&["gc", "--prune=now", "--quiet"]);
        // Change the filter script so re-running the clean filter produces distinct output.
        fs::write(root.join("tools/filter.sh"), b"printf 'FILTERED\\n'\n").unwrap();

        let tree2 = tree(
            &scratch.fixture.repo,
            vec![
                entry(
                    b".gitattributes",
                    EntryKind::File,
                    blob(
                        &scratch.fixture.repo,
                        b"*.txt text\n*.enc working-tree-encoding=UTF-16LE\n*.filt filter=custom\n",
                    ),
                ),
                entry(b"a.txt", EntryKind::File, crlf_blob),
                entry(b"b.enc", EntryKind::File, enc_blob),
                entry(b"c.filt", EntryKind::File, filt_blob),
                entry(b"d.bin", EntryKind::File, plain_blob),
            ],
        );
        let rev2 = scratch.revision(2, &tree2, std::slice::from_ref(&rev1));
        scratch.save(&rev2, &[(b"main", &rev2)]);
        let report2 = scratch.plan();
        assert!(report2.warnings.is_empty());
        let rec2 = scratch.record_of(&report2.commits[0]);
        let entries2 = scratch.tree_of(&parse_commit_body(FORMAT, &rec2.body).unwrap().tree);
        assert_eq!(
            scratch.raw("blob", &get(&entries2, b"a.txt").id),
            b"one\ntwo\n"
        );
        assert_eq!(scratch.raw("blob", &get(&entries2, b"b.enc").id), b"hi\n");
        assert_eq!(
            scratch.raw("blob", &get(&entries2, b"c.filt").id),
            b"FILTERED\n"
        );
        // Unaffected sibling `d.bin` still reuses its packed parent blob.
        assert_eq!(get(&entries2, b"d.bin").id, get(&entries1, b"d.bin").id);
        assert!(!loose_object_exists(
            &scratch.git,
            &get(&entries2, b"d.bin").id
        ));
    }

    fn collect_object_files(objects_dir: &std::path::Path) -> BTreeSet<std::path::PathBuf> {
        let mut out = BTreeSet::new();
        let mut stack = vec![objects_dir.to_path_buf()];
        while let Some(dir) = stack.pop() {
            let Ok(entries) = fs::read_dir(&dir) else {
                continue;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else {
                    out.insert(path);
                }
            }
        }
        out
    }

    #[test]
    fn export_batch_reads_staged_parent_records_and_flushes_atomically() {
        let mut scratch = Scratch::new();
        let repo = &scratch.fixture.repo;
        let tree1 = tree(
            repo,
            vec![entry(b"a.txt", EntryKind::File, blob(repo, b"v1\n"))],
        );
        let tree2 = tree(
            repo,
            vec![
                entry(b"a.txt", EntryKind::File, blob(repo, b"v1\n")),
                entry(b"b.txt", EntryKind::File, blob(repo, b"v2\n")),
            ],
        );
        let tree3 = tree(
            repo,
            vec![
                entry(b"a.txt", EntryKind::File, blob(repo, b"v1\n")),
                entry(b"b.txt", EntryKind::File, blob(repo, b"v2\n")),
                entry(b"c.txt", EntryKind::File, blob(repo, b"v3\n")),
            ],
        );
        let rev1 = scratch.revision(1, &tree1, &[]);
        let rev2 = scratch.revision(2, &tree2, std::slice::from_ref(&rev1));
        let rev3 = scratch.revision(3, &tree3, std::slice::from_ref(&rev2));
        scratch.save(&rev3, &[(b"main", &rev3)]);

        // First exercise Exporter directly on an uncommitted FsStoreBatch so
        // rev2 and rev3 must read rev1/rev2's staged GitCommitRecord via record_for.
        let cfg = config::read(&scratch.git, &scratch.fixture.repo).unwrap();
        let mapping = mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
        let wc = load::<View>(
            &scratch.fixture.repo,
            scratch.fixture.idx.current_view().unwrap(),
        )
        .unwrap()
        .working_copy;
        let batch = scratch.fixture.repo.store().batch();
        let staged_records: Vec<ObjectId> = {
            let mut exporter = Exporter {
                objects: Objects {
                    repo: &scratch.fixture.repo,
                    store: &batch,
                    git: &scratch.git,
                    cfg: &cfg,
                    writer: scratch.writer(),
                    reader: None,
                    checker: None,
                },
                attrs_loader: AttributesLoader::new(&scratch.fixture.repo, &cfg),
                scratch: AttributeScratch::new(&scratch.fixture.repo, &cfg),
                filter_state: FilterState::load(&scratch.fixture.repo),
                driver_fingerprints: convert::compute_driver_fingerprints(
                    scratch.fixture.repo.root(),
                    &cfg,
                ),
                idx: &scratch.fixture.idx,
                signer: &scratch.fixture.device,
                mapping: &mapping,
                resolved: HashMap::new(),
                written: HashMap::new(),
                commits: Vec::new(),
                warnings: Vec::new(),
            };
            exporter.resolve(&rev3, &wc).unwrap();
            assert_eq!(exporter.commits.len(), 3);
            exporter.commits.iter().map(|c| c.record.clone()).collect()
        };
        for record_id in &staged_records {
            assert!(batch.contains(record_id).unwrap());
            assert!(
                !scratch.fixture.repo.store().contains(record_id).unwrap(),
                "staged GitCommitRecord must not be visible before finish()"
            );
        }
        drop(batch);

        // Now run export_with_config end-to-end and verify all 3 records are durable.
        let report = export_with_config(
            &scratch.fixture.repo,
            &mut scratch.fixture.idx,
            &scratch.fixture.device,
            &mapping,
            &scratch.git,
            &cfg,
            None,
        )
        .unwrap();
        assert_eq!(report.commits.len(), 3);
        for commit in &report.commits {
            assert!(scratch
                .fixture
                .repo
                .store()
                .contains(&commit.record)
                .unwrap());
        }
    }

    #[test]
    fn aborted_export_leaves_zero_stray_temp_files_or_uncommitted_records() {
        let mut scratch = Scratch::new();
        let repo = &scratch.fixture.repo;
        let ok_tree = tree(
            repo,
            vec![entry(b"ok.txt", EntryKind::File, blob(repo, b"ok\n"))],
        );
        let ok_rev = scratch.revision(1, &ok_tree, &[]);

        // Build a second revision whose tree exceeds the depth budget so
        // ok_rev stages its GitCommitRecord into &batch, then bad_rev fails.
        let file = blob(repo, b"deep\n");
        let mut deep_tree = tree(repo, vec![entry(b"f.txt", EntryKind::File, file)]);
        for _ in 0..300 {
            deep_tree = tree(repo, vec![entry(b"d", EntryKind::Directory, deep_tree)]);
        }
        let bad_rev = scratch.revision(2, &deep_tree, std::slice::from_ref(&ok_rev));
        scratch.save(&ok_rev, &[(b"main", &ok_rev), (b"broken", &bad_rev)]);

        let cfg = config::read(&scratch.git, &scratch.fixture.repo).unwrap();
        let mapping = mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
        let objects_dir = scratch.fixture.repo.dir().join("objects");
        let before_objects = collect_object_files(&objects_dir);

        let err = export_with_config(
            &scratch.fixture.repo,
            &mut scratch.fixture.idx,
            &scratch.fixture.device,
            &mapping,
            &scratch.git,
            &cfg,
            None,
        )
        .unwrap_err();
        assert!(matches!(err, CliError::Kernel(KernelError::Decode(_))));

        let after_objects = collect_object_files(&objects_dir);
        assert_eq!(
            after_objects, before_objects,
            "aborted batched export must not leave uncommitted records or temp files"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rehydrate_commits_reuses_batch_sessions_across_chain() {
        let mut scratch = Scratch::new();
        let repo = &scratch.fixture.repo;
        let tree1 = tree(
            repo,
            vec![entry(b"a.txt", EntryKind::File, blob(repo, b"one\n"))],
        );
        let rev1 = scratch.revision(1, &tree1, &[]);
        let tree2 = tree(
            repo,
            vec![entry(b"a.txt", EntryKind::File, blob(repo, b"two\n"))],
        );
        let rev2 = scratch.revision(2, &tree2, std::slice::from_ref(&rev1));
        let tree3 = tree(
            repo,
            vec![entry(b"a.txt", EntryKind::File, blob(repo, b"three\n"))],
        );
        let rev3 = scratch.revision(3, &tree3, std::slice::from_ref(&rev2));
        scratch.save(&rev3, &[(b"main", &rev3)]);

        let report = scratch.plan();
        assert!(report.warnings.is_empty());
        assert_eq!(report.commits.len(), 3);
        let record_ids: Vec<ObjectId> = report.commits.iter().map(|c| c.record.clone()).collect();
        for commit in &report.commits {
            scratch.remove_object(&commit.git);
        }

        let log_path = scratch.fixture.repo.dir().join("rehydrate-spawns.log");
        let real_git_path = crate::git::binary::find_on_path().unwrap();
        let _wrapper_dir =
            crate::git::binary::test_support::TestDir::new_executable("export-rehydrate-log");
        let wrapper = crate::git::binary::test_support::fake_git(
            _wrapper_dir.path(),
            "git-rehydrate-log",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\nexec {} \"$@\"\n",
                crate::git::binary::test_support::shell_quote(&log_path),
                crate::git::binary::test_support::shell_quote(&real_git_path),
            ),
            "",
        );
        let mut env = EnvGuard::new();
        env.set("ORD_GIT", &wrapper);
        let git = Git::find(scratch.fixture.repo.root()).unwrap();
        let cfg = config::read(&git, &scratch.fixture.repo).unwrap();
        let mapping = mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
        fs::write(&log_path, b"").unwrap();

        let warnings =
            rehydrate_commits(&scratch.fixture.repo, &git, &cfg, &mapping, &record_ids).unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");

        let spawns: Vec<String> = fs::read_to_string(&log_path)
            .unwrap()
            .lines()
            .map(ToOwned::to_owned)
            .collect();
        let batch_check_spawns = spawns
            .iter()
            .filter(|line| line.contains("cat-file --batch-check"))
            .count();
        let full_batch_spawns = spawns
            .iter()
            .filter(|line| line.contains("cat-file --batch") && !line.contains("--batch-check"))
            .count();
        assert!(
            batch_check_spawns <= 1,
            "expected at most 1 cat-file --batch-check spawn across 3-commit chain, got {batch_check_spawns}: {spawns:?}"
        );
        assert!(
            full_batch_spawns <= 1,
            "expected at most 1 cat-file --batch spawn across 3-commit chain, got {full_batch_spawns}: {spawns:?}"
        );
        for commit in &report.commits {
            assert!(loose_object_exists(&git, &commit.git));
        }
    }
    #[test]
    fn sequential_export_skips_parent_tree_reads_and_reloads_disk_attributes_once() {
        let mut scratch = Scratch::new();
        let dir_count = 32_usize;
        let mut subdirs: Vec<TreeEntry> = (0..dir_count)
            .map(|i| {
                let file_blob = blob(&scratch.fixture.repo, format!("init {i}\n").as_bytes());
                let sub = tree(
                    &scratch.fixture.repo,
                    vec![entry(b"file.txt", EntryKind::File, file_blob)],
                );
                entry(format!("d{i:02}").as_bytes(), EntryKind::Directory, sub)
            })
            .collect();

        let root0 = tree(&scratch.fixture.repo, subdirs.clone());
        let mut prev_rev = scratch.revision(1, &root0, &[]);
        let view0 = scratch.save(&prev_rev, &[(b"main", &prev_rev)]);
        let report0 = scratch.plan();
        scratch.remember_export(&view0, &report0);

        // Record 5 sequential Ordinality revisions without exporting yet.
        let commit_count = 5_usize;
        for step in 0..commit_count {
            let updated = blob(
                &scratch.fixture.repo,
                format!("updated {step}\n").as_bytes(),
            );
            let sub = tree(
                &scratch.fixture.repo,
                vec![entry(b"file.txt", EntryKind::File, updated)],
            );
            subdirs[step].target = sub;
            let root = tree(&scratch.fixture.repo, subdirs.clone());
            let rev = scratch.revision(
                u8::try_from(step + 2).unwrap(),
                &root,
                std::slice::from_ref(&prev_rev),
            );
            scratch.save(&rev, &[(b"main", &rev)]);
            prev_rev = rev;
        }

        let _ = take_export_git_tree_reads();
        let _ = super::super::super::attributes::take_disk_attribute_reads();
        let _ = super::super::super::attributes::take_ord_attr_tree_decodes();

        let report = scratch.plan();
        assert!(report.warnings.is_empty());
        assert_eq!(report.commits.len(), commit_count);

        let git_tree_reads = take_export_git_tree_reads();
        let disk_attr_reads = super::super::super::attributes::take_disk_attribute_reads();
        let ord_tree_decodes = super::super::super::attributes::take_ord_attr_tree_decodes();

        // Each commit reads only its parent root + 1 changed parent directory
        // (2 reads per commit = 10 total). Unchanged sibling directories must
        // reuse via Objects::exists without calling Objects::read.
        assert_eq!(
            git_tree_reads,
            commit_count * 2,
            "unchanged directories must not read parent Git tree bodies (got {git_tree_reads})"
        );
        // Disk attributes (global + .git/info/attributes) are read once for the entire export session.
        assert!(
            disk_attr_reads <= 2,
            "disk attributes must be read once per export session (got {disk_attr_reads})"
        );
        // Base parent tree (1 + 32 = 33) + 5 commits * (root + 1 changed dir = 2) = 43 decodes.
        assert_eq!(
            ord_tree_decodes,
            (1 + dir_count) + commit_count * 2,
            "unchanged Ordinality subtrees must not be re-decoded across commits (got {ord_tree_decodes})"
        );

        let tip = &report.commits[commit_count - 1].git;
        scratch.git(&["update-ref", "refs/heads/main", &git_hex(tip)]);
        assert!(scratch.git(&["fsck", "--strict"]).is_empty());
    }

    #[test]
    fn rehydrate_commits_reuses_unchanged_parent_subtrees_and_matches_tree_ids() {
        let mut scratch = Scratch::new();
        let dir_count = 32_usize;
        let mut subdirs: Vec<TreeEntry> = (0..dir_count)
            .map(|i| {
                let file_blob = blob(&scratch.fixture.repo, format!("init {i}\n").as_bytes());
                let sub = tree(
                    &scratch.fixture.repo,
                    vec![entry(b"file.txt", EntryKind::File, file_blob)],
                );
                entry(format!("d{i:02}").as_bytes(), EntryKind::Directory, sub)
            })
            .collect();

        let root0 = tree(&scratch.fixture.repo, subdirs.clone());
        let mut prev_rev = scratch.revision(1, &root0, &[]);
        let view0 = scratch.save(&prev_rev, &[(b"main", &prev_rev)]);
        let report0 = scratch.plan();
        scratch.remember_export(&view0, &report0);
        let base_git = report0.commits[0].git.clone();
        scratch.git(&["update-ref", "refs/heads/main", &git_hex(&base_git)]);

        // Export a chain of 4 commits, each modifying 1 directory.
        let commit_count = 4_usize;
        for step in 0..commit_count {
            let updated = blob(
                &scratch.fixture.repo,
                format!("rehydrate {step}\n").as_bytes(),
            );
            let sub = tree(
                &scratch.fixture.repo,
                vec![entry(b"file.txt", EntryKind::File, updated)],
            );
            subdirs[step].target = sub;
            let root = tree(&scratch.fixture.repo, subdirs.clone());
            let rev = scratch.revision(
                u8::try_from(step + 2).unwrap(),
                &root,
                std::slice::from_ref(&prev_rev),
            );
            scratch.save(&rev, &[(b"main", &rev)]);
            prev_rev = rev;
        }
        let report = scratch.plan();
        assert!(report.warnings.is_empty());
        assert_eq!(report.commits.len(), commit_count);

        // Prune the 4 newly exported commits and their root/changed trees from Git
        // while keeping base_git and its 32 untouched subtree objects intact.
        let mut record_ids = Vec::new();
        let mut expected_trees = Vec::new();
        for exported in &report.commits {
            let rec = scratch.record_of(exported);
            let parsed = parse_commit_body(FORMAT, &rec.body).unwrap();
            expected_trees.push(parsed.tree.clone());
            scratch.remove_object(&exported.git);
            scratch.remove_object(&parsed.tree);
            record_ids.push(exported.record.clone());
        }

        let f = &scratch.fixture;
        let cfg = config::read(&scratch.git, &f.repo).unwrap();
        let mapping = mapping::load(&f.repo, &f.idx).unwrap();

        let _ = take_export_git_tree_reads();
        let _ = super::super::super::attributes::take_disk_attribute_reads();
        let _ = super::super::super::attributes::take_ord_attr_tree_decodes();

        let warnings =
            rehydrate_commits(&f.repo, &scratch.git, &cfg, &mapping, &record_ids).unwrap();
        assert!(warnings.is_empty(), "unexpected warnings: {warnings:?}");

        let git_tree_reads = take_export_git_tree_reads();
        let disk_attr_reads = super::super::super::attributes::take_disk_attribute_reads();
        let ord_tree_decodes = super::super::super::attributes::take_ord_attr_tree_decodes();

        // Each rehydrated commit reads only its parent root + 1 changed subdir (2 reads).
        assert_eq!(
            git_tree_reads,
            commit_count * 2,
            "rehydrate_commits must reuse unchanged parent subtrees (got {git_tree_reads} reads)"
        );
        assert!(
            disk_attr_reads <= 2,
            "rehydrate_commits must load disk attributes once (got {disk_attr_reads})"
        );
        assert_eq!(
            ord_tree_decodes,
            (1 + dir_count) + commit_count * 2,
            "rehydrate_commits must cache Ordinality subtree scans (got {ord_tree_decodes})"
        );

        // Verify bit-identical commit and tree IDs and full Git integrity.
        for (exported, expected_tree) in report.commits.iter().zip(&expected_trees) {
            let body = scratch.raw("commit", &exported.git);
            let parsed = parse_commit_body(FORMAT, &body).unwrap();
            assert_eq!(&parsed.tree, expected_tree);
        }
        let tip = &report.commits[commit_count - 1].git;
        scratch.git(&["update-ref", "refs/heads/main", &git_hex(tip)]);
        assert!(scratch.git(&["fsck", "--strict"]).is_empty());
    }

    #[test]
    fn root_gitattributes_change_reexports_nested_subdirectories_and_preserves_overrides() {
        let mut scratch = Scratch::new();
        let repo = &scratch.fixture.repo;
        let crlf_blob = blob(repo, b"one\r\ntwo\r\n");
        let keep_blob = blob(repo, b"keep\r\nline\r\n");

        let override_dir = tree(
            repo,
            vec![
                entry(b".gitattributes", EntryKind::File, blob(repo, b"* -text\n")),
                entry(b"keep.txt", EntryKind::File, keep_blob.clone()),
            ],
        );
        let sub_dir = tree(
            repo,
            vec![
                entry(b"nested.txt", EntryKind::File, crlf_blob.clone()),
                entry(b"override", EntryKind::Directory, override_dir),
            ],
        );
        let tree1 = tree(
            repo,
            vec![
                entry(b".gitattributes", EntryKind::File, blob(repo, b"* -text\n")),
                entry(b"root.txt", EntryKind::File, crlf_blob.clone()),
                entry(b"sub", EntryKind::Directory, sub_dir.clone()),
            ],
        );
        let rev1 = scratch.revision(1, &tree1, &[]);
        let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
        let report1 = scratch.plan();
        scratch.remember_export(&view1, &report1);
        let rec1 = scratch.record_of(&report1.commits[0]);
        let entries1 = scratch.tree_of(&parse_commit_body(FORMAT, &rec1.body).unwrap().tree);
        let sub1 = scratch.tree_of(&get(&entries1, b"sub").id);
        let override1 = scratch.tree_of(&get(&sub1, b"override").id);
        assert_eq!(
            scratch.raw("blob", &get(&entries1, b"root.txt").id),
            b"one\r\ntwo\r\n"
        );
        assert_eq!(
            scratch.raw("blob", &get(&sub1, b"nested.txt").id),
            b"one\r\ntwo\r\n"
        );
        assert_eq!(
            scratch.raw("blob", &get(&override1, b"keep.txt").id),
            b"keep\r\nline\r\n"
        );

        scratch.git(&["gc", "--prune=now", "--quiet"]);

        let tree2 = tree(
            &scratch.fixture.repo,
            vec![
                entry(
                    b".gitattributes",
                    EntryKind::File,
                    blob(&scratch.fixture.repo, b"* text\n"),
                ),
                entry(b"root.txt", EntryKind::File, crlf_blob),
                entry(b"sub", EntryKind::Directory, sub_dir),
            ],
        );
        let rev2 = scratch.revision(2, &tree2, std::slice::from_ref(&rev1));
        scratch.save(&rev2, &[(b"main", &rev2)]);
        let report2 = scratch.plan();
        assert!(report2.warnings.is_empty());
        let rec2 = scratch.record_of(&report2.commits[0]);
        let entries2 = scratch.tree_of(&parse_commit_body(FORMAT, &rec2.body).unwrap().tree);
        let sub2 = scratch.tree_of(&get(&entries2, b"sub").id);
        let override2 = scratch.tree_of(&get(&sub2, b"override").id);
        assert_eq!(
            scratch.raw("blob", &get(&entries2, b"root.txt").id),
            b"one\ntwo\n"
        );
        assert_eq!(
            scratch.raw("blob", &get(&sub2, b"nested.txt").id),
            b"one\ntwo\n"
        );
        assert_eq!(
            scratch.raw("blob", &get(&override2, b"keep.txt").id),
            b"keep\r\nline\r\n"
        );
        // Unaffected leaf blob under `sub/override/` still reuses its packed parent blob.
        assert_eq!(
            get(&override2, b"keep.txt").id,
            get(&override1, b"keep.txt").id
        );
        assert!(!loose_object_exists(
            &scratch.git,
            &get(&override2, b"keep.txt").id
        ));
    }

    #[test]
    fn clean_filter_script_change_reexports_unchanged_subdirectory() {
        let mut scratch = Scratch::new();
        let root = scratch.fixture.repo.root().to_owned();
        fs::create_dir(root.join("tools")).unwrap();
        fs::write(root.join("tools/filter.sh"), b"tr a-z A-Z\n").unwrap();
        scratch.git(&["config", "filter.custom.clean", "sh tools/filter.sh"]);
        scratch.git(&["config", "filter.custom.required", "true"]);

        let repo = &scratch.fixture.repo;
        let attrs_blob = blob(repo, b"*.filt filter=custom\n");
        let filt_blob = blob(repo, b"hello\n");
        let plain_blob = blob(repo, b"plain\n");
        let sub_dir = tree(
            repo,
            vec![
                entry(b"c.filt", EntryKind::File, filt_blob),
                entry(b"d.bin", EntryKind::File, plain_blob),
            ],
        );
        let tree1 = tree(
            repo,
            vec![
                entry(b".gitattributes", EntryKind::File, attrs_blob.clone()),
                entry(b"note.txt", EntryKind::File, blob(repo, b"v1\n")),
                entry(b"sub", EntryKind::Directory, sub_dir.clone()),
            ],
        );
        let rev1 = scratch.revision(1, &tree1, &[]);
        let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
        let report1 = scratch.plan();
        scratch.remember_export(&view1, &report1);
        let rec1 = scratch.record_of(&report1.commits[0]);
        let entries1 = scratch.tree_of(&parse_commit_body(FORMAT, &rec1.body).unwrap().tree);
        let sub1 = scratch.tree_of(&get(&entries1, b"sub").id);
        assert_eq!(scratch.raw("blob", &get(&sub1, b"c.filt").id), b"HELLO\n");

        scratch.git(&["gc", "--prune=now", "--quiet"]);
        fs::write(root.join("tools/filter.sh"), b"printf 'FILTERED\\n'\n").unwrap();

        // Leave `.gitattributes` and `sub/` unchanged in Ordinality; only touch `note.txt`.
        let tree2 = tree(
            &scratch.fixture.repo,
            vec![
                entry(b".gitattributes", EntryKind::File, attrs_blob),
                entry(
                    b"note.txt",
                    EntryKind::File,
                    blob(&scratch.fixture.repo, b"v2\n"),
                ),
                entry(b"sub", EntryKind::Directory, sub_dir),
            ],
        );
        let rev2 = scratch.revision(2, &tree2, std::slice::from_ref(&rev1));
        scratch.save(&rev2, &[(b"main", &rev2)]);
        let report2 = scratch.plan();
        assert!(report2.warnings.is_empty());
        let rec2 = scratch.record_of(&report2.commits[0]);
        let entries2 = scratch.tree_of(&parse_commit_body(FORMAT, &rec2.body).unwrap().tree);
        let sub2 = scratch.tree_of(&get(&entries2, b"sub").id);
        assert_eq!(
            scratch.raw("blob", &get(&sub2, b"c.filt").id),
            b"FILTERED\n"
        );
        // Unaffected sibling `sub/d.bin` still reuses its packed parent blob.
        assert_eq!(get(&sub2, b"d.bin").id, get(&sub1, b"d.bin").id);
        assert!(!loose_object_exists(&scratch.git, &get(&sub2, b"d.bin").id));
    }

    #[test]
    fn rehydrate_commits_preserves_crlf_text_auto_parent_context() {
        let mut scratch = Scratch::new();
        let repo = &scratch.fixture.repo;

        // Parent commit stores `a.txt` with CRLF in Git (no `text=auto` yet).
        let tree1 = tree(
            repo,
            vec![entry(
                b"a.txt",
                EntryKind::File,
                blob(repo, b"one\r\ntwo\r\n"),
            )],
        );
        let rev1 = scratch.revision(1, &tree1, &[]);
        let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
        let report1 = scratch.plan();
        assert!(report1.warnings.is_empty());
        let rec1 = scratch.record_of(&report1.commits[0]);
        scratch.git(&["update-ref", "refs/heads/main", &git_hex(&rec1.id)]);
        scratch.remember_export(&view1, &report1);

        // Child commit enables `*.txt text=auto` and edits `a.txt` with CRLF.
        // Because the parent Git blob has CRLF, Git's `text=auto` preserves CRLF.
        let repo = &scratch.fixture.repo;
        let tree2 = tree(
            repo,
            vec![
                entry(
                    b".gitattributes",
                    EntryKind::File,
                    blob(repo, b"*.txt text=auto\n"),
                ),
                entry(
                    b"a.txt",
                    EntryKind::File,
                    blob(repo, b"one\r\ntwo\r\nthree\r\n"),
                ),
            ],
        );
        let rev2 = scratch.revision(2, &tree2, std::slice::from_ref(&rev1));
        scratch.save(&rev2, &[(b"main", &rev2)]);
        let report2 = scratch.plan();
        assert!(report2.warnings.is_empty());
        let rec2 = scratch.record_of(&report2.commits[0]);
        let parsed2 = parse_commit_body(FORMAT, &rec2.body).unwrap();
        let entries2 = scratch.tree_of(&parsed2.tree);
        assert_eq!(
            scratch.raw("blob", &get(&entries2, b"a.txt").id),
            b"one\r\ntwo\r\nthree\r\n",
            "planned export must preserve CRLF via parent context"
        );

        // Prune the unreferenced child commit while keeping refs/heads/main at parent.
        scratch.git(&["gc", "--prune=now", "--quiet"]);
        let cfg = config::read(&scratch.git, &scratch.fixture.repo).unwrap();
        let mapping = mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
        let commit_records: Vec<ObjectId> = report2
            .commits
            .iter()
            .map(|exported| exported.record.clone())
            .collect();
        let warnings = rehydrate_commits(
            &scratch.fixture.repo,
            &scratch.git,
            &cfg,
            &mapping,
            &commit_records,
        )
        .unwrap();
        assert!(
            warnings.is_empty(),
            "rehydrate_commits should rebuild CRLF text=auto commit without warnings: {warnings:?}"
        );
        let rebuilt_tree_hex = String::from_utf8(
            scratch.git(&["rev-parse", &format!("{}^{{tree}}", git_hex(&rec2.id))]),
        )
        .unwrap()
        .trim()
        .to_owned();
        assert_eq!(rebuilt_tree_hex, git_hex(&parsed2.tree));
    }

    #[test]
    fn plan_refs_skips_case_colliding_branches_on_ignorecase_files_backend() {
        let mut scratch = Scratch::new();
        let repo = &scratch.fixture.repo;
        let tree1 = tree(
            repo,
            vec![entry(b"a.txt", EntryKind::File, blob(repo, b"one\n"))],
        );
        let tree2 = tree(
            repo,
            vec![entry(b"a.txt", EntryKind::File, blob(repo, b"two\n"))],
        );
        let rev1 = scratch.revision(1, &tree1, &[]);
        let rev2 = scratch.revision(2, &tree2, std::slice::from_ref(&rev1));
        scratch.save(&rev2, &[(b"Feature", &rev1), (b"feature", &rev2)]);

        let mut cfg = config::read(&scratch.git, &scratch.fixture.repo).unwrap();
        cfg.ref_storage = RefStorage::Files;
        cfg.ignorecase = true;
        let mapping = mapping::Mapping::empty();
        let report = export_with_config(
            &scratch.fixture.repo,
            &mut scratch.fixture.idx,
            &scratch.fixture.device,
            &mapping,
            &scratch.git,
            &cfg,
            None,
        )
        .unwrap();

        // Exactly one of the two colliding branches is planned; the other is
        // skipped with a case-collision warning.
        assert_eq!(report.updates.len(), 1, "{:?}", report.updates);
        assert_eq!(report.updates[0].name, b"refs/heads/Feature");
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("refs/heads/feature") && w.contains("case collision")),
            "{:?}",
            report.warnings
        );

        // Reftable stores ref names case-sensitively even when ignorecase is true.
        cfg.ref_storage = RefStorage::Reftable;
        let mut reftable_report = ExportReport {
            observed: GitState {
                head: HeadState::Unborn(MAIN_REF.to_vec()),
                head_commit: None,
                refs: BTreeMap::new(),
                raw_tag_oids: BTreeMap::new(),
            },
            updates: Vec::new(),
            head: None,
            head_commit: None,
            commits: Vec::new(),
            warnings: Vec::new(),
        };
        let view = init_view(&scratch);
        let wc: Change = load(&scratch.fixture.repo, &view.working_copy).unwrap();
        let mut resolved = HashMap::new();
        resolved.insert(rev1.clone(), Ok(GitId::new(FORMAT, &[1; 20]).unwrap()));
        resolved.insert(rev2.clone(), Ok(GitId::new(FORMAT, &[2; 20]).unwrap()));
        plan_refs(
            &scratch.fixture.repo,
            &scratch.fixture.idx,
            &mapping,
            &cfg,
            &view,
            wc.parents.first(),
            &resolved,
            None,
            &mut reftable_report,
        )
        .unwrap();
        assert_eq!(reftable_report.updates.len(), 2);
        assert!(reftable_report.warnings.is_empty());
    }

    #[test]
    fn plan_refs_skips_new_branch_colliding_with_existing_ref_on_ignorecase_files() {
        let mut scratch = Scratch::new();
        let repo = &scratch.fixture.repo;
        let tree1 = tree(
            repo,
            vec![entry(b"a.txt", EntryKind::File, blob(repo, b"one\n"))],
        );
        let rev1 = scratch.revision(1, &tree1, &[]);
        scratch.save(&rev1, &[(b"Main", &rev1)]);

        let mut cfg = config::read(&scratch.git, &scratch.fixture.repo).unwrap();
        cfg.ref_storage = RefStorage::Files;
        cfg.ignorecase = true;
        let mapping = mapping::Mapping::empty();
        let view = init_view(&scratch);
        let wc: Change = load(&scratch.fixture.repo, &view.working_copy).unwrap();
        let mut observed_refs = BTreeMap::new();
        observed_refs.insert(
            b"refs/heads/main".to_vec(),
            GitId::new(FORMAT, &[9; 20]).unwrap(),
        );
        let mut report = ExportReport {
            observed: GitState {
                head: HeadState::Attached(b"refs/heads/main".to_vec()),
                head_commit: None,
                refs: observed_refs,
                raw_tag_oids: BTreeMap::new(),
            },
            updates: Vec::new(),
            head: None,
            head_commit: None,
            commits: Vec::new(),
            warnings: Vec::new(),
        };
        let mut resolved = HashMap::new();
        resolved.insert(rev1.clone(), Ok(GitId::new(FORMAT, &[1; 20]).unwrap()));
        plan_refs(
            &scratch.fixture.repo,
            &scratch.fixture.idx,
            &mapping,
            &cfg,
            &view,
            wc.parents.first(),
            &resolved,
            None,
            &mut report,
        )
        .unwrap();

        assert!(report.updates.is_empty(), "{:?}", report.updates);
        assert!(
            report.warnings.iter().any(|w| {
                w.contains("refs/heads/Main")
                    && w.contains("refs/heads/main")
                    && w.contains("case collision")
            }),
            "{:?}",
            report.warnings
        );
    }

    #[test]
    fn warns_when_omitting_unmaterializable_conflicts() {
        let mut scratch = Scratch::new();
        let repo = &scratch.fixture.repo;

        let binary_absent_current = store(
            repo,
            &Conflict {
                origin: ConflictOrigin::Merge,
                current: ConflictSide::absent(),
                base: ConflictSide::entry(EntryKind::File, blob(repo, b"\x00\x01")),
                other: ConflictSide::entry(EntryKind::File, blob(repo, b"\x00\x02")),
            },
        )
        .unwrap();

        let symlink_conflict = store(
            repo,
            &Conflict {
                origin: ConflictOrigin::Merge,
                current: ConflictSide::entry(EntryKind::Symlink, blob(repo, b"target-a")),
                base: ConflictSide::entry(EntryKind::Symlink, blob(repo, b"target-base")),
                other: ConflictSide::entry(EntryKind::Symlink, blob(repo, b"target-b")),
            },
        )
        .unwrap();

        let sub_dir = tree(
            repo,
            vec![entry(b"child.txt", EntryKind::File, blob(repo, b"hi\n"))],
        );
        let dir_vs_file_conflict = store(
            repo,
            &Conflict {
                origin: ConflictOrigin::Merge,
                current: ConflictSide::entry(EntryKind::Directory, sub_dir),
                base: ConflictSide::absent(),
                other: ConflictSide::entry(EntryKind::File, blob(repo, b"file\n")),
            },
        )
        .unwrap();

        let keep = blob(repo, b"kept\n");
        let root = tree(
            repo,
            vec![
                entry(b"bin.dat", EntryKind::Conflict, binary_absent_current),
                entry(b"dir_or_file", EntryKind::Conflict, dir_vs_file_conflict),
                entry(b"keep.txt", EntryKind::File, keep),
                entry(b"link", EntryKind::Conflict, symlink_conflict),
            ],
        );
        let rev = scratch.revision(1, &root, &[]);
        scratch.save(&rev, &[(b"main", &rev)]);

        let report = scratch.plan();
        assert_eq!(report.commits.len(), 1);
        let rev_hex = hex::encode(rev.digest());

        for omitted in ["bin.dat", "dir_or_file", "link"] {
            assert!(
                report
                    .warnings
                    .iter()
                    .any(|w| w.contains(omitted) && w.contains(&rev_hex)),
                "expected warning naming {omitted} and {rev_hex}, got: {:?}",
                report.warnings
            );
        }

        // The exported Git tree still succeeds and keeps non-omitted entries.
        let rec = scratch.record_of(&report.commits[0]);
        let parsed = parse_commit_body(FORMAT, &rec.body).unwrap();
        let entries = scratch.tree_of(&parsed.tree);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].name, b"keep.txt");
    }

    mod case_fold_tests;
}
