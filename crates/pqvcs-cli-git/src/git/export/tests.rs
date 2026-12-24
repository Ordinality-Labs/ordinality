mod export {
    use std::fs;

    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::git::{GitSyncRecord, HeadState, ObjectFormat};
    use pqvcs_kernel::history::{ChangeId, Conflict, ConflictOrigin, ConflictSide};

    use super::super::*;
    use crate::git::binary::test_support::{isolate_git_env, real_git, EnvGuard};
    use crate::git::mapping;
    use pqvcs_cli_core::ops::record;
    use pqvcs_cli_core::ops::test_support::{fixture, init, Fixture};

    const FORMAT: ObjectFormat = ObjectFormat::Sha1;

    struct Scratch {
        fixture: Fixture,
        git: Git,
        _env: EnvGuard,
    }

    impl Scratch {
        fn new() -> Self {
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

        fn git(&self, args: &[&str]) -> Vec<u8> {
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

        fn plan(&mut self) -> ExportReport {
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

        fn revision(&self, tag: u8, tree: &ObjectId, parents: &[ObjectId]) -> ObjectId {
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

        fn save(&mut self, tip: &ObjectId, branches: &[(&[u8], &ObjectId)]) -> View {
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

        fn remember_export(&mut self, view: &View, report: &ExportReport) {
            let mut refs = Vec::new();
            for update in &report.updates {
                let git = update.new.as_ref().unwrap();
                let name = std::str::from_utf8(&update.name).unwrap();
                self.git(&["update-ref", name, &git_hex(git)]);
                refs.push((update.name.clone(), git.clone()));
            }
            let sync = GitSyncRecord::new(
                FORMAT,
                report.head.clone().unwrap(),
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

        fn record_of(&self, commit: &ExportedCommit) -> GitCommitRecord {
            load(&self.fixture.repo, &commit.record).unwrap()
        }

        fn tree_of(&self, id: &GitId) -> Vec<GitTreeEntry> {
            let mut reader = CatFile::start(&self.git).unwrap();
            let (kind, body) = reader.read(id).unwrap().unwrap();
            assert_eq!(kind, GitObjectType::Tree);
            parse_tree(FORMAT, &body).unwrap()
        }

        fn raw(&self, kind: &str, id: &GitId) -> Vec<u8> {
            self.git(&["cat-file", kind, &git_hex(id)])
        }
    }

    fn entry(name: &[u8], kind: EntryKind, target: ObjectId) -> TreeEntry {
        TreeEntry {
            name: name.to_vec(),
            kind,
            target,
        }
    }

    fn blob(repo: &Repo, bytes: &[u8]) -> ObjectId {
        store_file(
            repo.store(),
            repo.config().hash,
            bytes,
            &ChunkerParams::default(),
        )
        .unwrap()
    }

    fn tree(repo: &Repo, entries: Vec<TreeEntry>) -> ObjectId {
        store(repo, &Tree::new(entries).unwrap()).unwrap()
    }

    fn get<'a>(entries: &'a [GitTreeEntry], name: &[u8]) -> &'a GitTreeEntry {
        entries.iter().find(|entry| entry.name == name).unwrap()
    }

    #[test]
    fn writes_parent_first_with_git_modes_and_reuses_unchanged_directory() {
        let mut scratch = Scratch::new();
        let repo = &scratch.fixture.repo;
        let raw = blob(repo, b"raw\r\n");
        let attrs = blob(repo, b"regular text\nexecutable text\n");
        let subdir = tree(repo, vec![entry(b"raw", EntryKind::File, raw)]);
        let parent_tree = tree(
            repo,
            vec![
                entry(b".gitattributes", EntryKind::File, attrs.clone()),
                entry(b"dir", EntryKind::Directory, subdir.clone()),
            ],
        );
        let parent = scratch.revision(1, &parent_tree, &[]);
        let second_parent = scratch.revision(2, &parent_tree, &[]);
        let conflict = store(
            repo,
            &Conflict {
                origin: ConflictOrigin::UndoRun,
                current: ConflictSide::entry(EntryKind::File, blob(repo, b"mine\r\n")),
                base: ConflictSide::entry(EntryKind::File, blob(repo, b"base\n")),
                other: ConflictSide::absent(),
            },
        )
        .unwrap();
        let link = GitId::new(FORMAT, &[7; 20]).unwrap();
        let module = store(repo, &GitLink { id: link.clone() }).unwrap();
        let tip_tree = tree(
            repo,
            vec![
                entry(b"dir", EntryKind::Directory, subdir),
                entry(b".gitattributes", EntryKind::File, attrs),
                entry(b"regular", EntryKind::File, blob(repo, b"one\r\ntwo\r\n")),
                entry(
                    b"executable",
                    EntryKind::Executable,
                    blob(repo, b"#!script\r\n"),
                ),
                entry(b"link", EntryKind::Symlink, blob(repo, b"regular")),
                entry(b"conflicted", EntryKind::Conflict, conflict),
                entry(b"module", EntryKind::Submodule, module),
            ],
        );
        let tip = scratch.revision(3, &tip_tree, &[parent.clone(), second_parent.clone()]);
        scratch.save(&tip, &[(b"main", &tip)]);
        let report = scratch.plan();
        assert!(report.warnings.is_empty());
        assert!(report.observed.refs.is_empty());
        assert_eq!(report.observed.head, HeadState::Unborn(MAIN_REF.to_vec()));
        assert_eq!(report.head, Some(HeadState::Attached(MAIN_REF.to_vec())));
        assert!(!scratch.git.git_dir().join("index").exists());
        assert_eq!(scratch.git(&["symbolic-ref", "HEAD"]), b"refs/heads/main\n");
        assert!(scratch.git(&["for-each-ref"]).is_empty());
        assert_eq!(
            report
                .commits
                .iter()
                .map(|item| &item.revision)
                .collect::<Vec<_>>(),
            vec![&parent, &second_parent, &tip]
        );
        let parent_record = scratch.record_of(&report.commits[0]);
        let parent_body = parse_commit_body(FORMAT, &parent_record.body).unwrap();
        let tip_record = scratch.record_of(&report.commits[2]);
        let body = parse_commit_body(FORMAT, &tip_record.body).unwrap();
        assert_eq!(tip_record.origin, Origin::Exported);
        assert_eq!(
            body.parents,
            vec![report.commits[0].git.clone(), report.commits[1].git.clone()]
        );
        assert_eq!(
            body.author,
            b"Export Test <export@ord.invalid> 1700000000 +0000"
        );
        assert_eq!(body.committer, body.author);
        assert_eq!(body.ord_change, Some(ChangeId([3; 16])));
        assert_eq!(body.message, b"revision 3\n");
        let expected = [
            (b"regular".as_slice(), 0o100644, b"one\ntwo\n".as_slice()),
            (b"executable", 0o100755, b"#!script\n"),
            (b"link", 0o120000, b"regular"),
            (b"conflicted", 0o100644, b"<<<<<<< current\nmine\r\n||||||| after agent run\nbase\n=======\n>>>>>>> before agent run\n"),
        ];
        let entries = scratch.tree_of(&body.tree);
        for (name, mode, bytes) in expected {
            let entry = get(&entries, name);
            assert_eq!(entry.mode, mode);
            assert_eq!(scratch.raw("blob", &entry.id), bytes);
        }
        let directory = get(&entries, b"dir");
        assert_eq!(directory.mode, 0o040000);
        assert_eq!(
            directory.id,
            get(&scratch.tree_of(&parent_body.tree), b"dir").id
        );
        let nested = scratch.tree_of(&directory.id);
        assert_eq!(scratch.raw("blob", &get(&nested, b"raw").id), b"raw\r\n");
        let module = get(&entries, b"module");
        assert_eq!((module.mode, &module.id), (0o160000, &link));
        assert_eq!(scratch.raw("commit", &tip_record.id), tip_record.body);
        let all = scratch.git(&[
            "cat-file",
            "--batch-all-objects",
            "--batch-check=%(objectname)",
        ]);
        for id in std::str::from_utf8(&all).unwrap().lines() {
            scratch.git(&["cat-file", "-p", id]);
        }
        scratch.git(&["update-ref", "refs/heads/main", &git_hex(&tip_record.id)]);
        assert!(scratch.git(&["fsck", "--strict"]).is_empty());
    }

    #[test]
    fn restores_a_pruned_commit_then_rewrites_it_when_clean_changes_the_tree() {
        let mut scratch = Scratch::new();
        let repo = &scratch.fixture.repo;
        let root = tree(
            repo,
            vec![entry(b"file", EntryKind::File, blob(repo, b"raw\r\n"))],
        );
        let tip = scratch.revision(1, &root, &[]);
        let view = scratch.save(&tip, &[(b"main", &tip)]);
        let first = scratch.plan();
        scratch.remember_export(&view, &first);
        let old = scratch.record_of(&first.commits[0]);
        let parsed = parse_commit_body(FORMAT, &old.body).unwrap();
        let empty = scratch.plan();
        assert!(empty.commits.is_empty() && empty.updates.is_empty() && empty.warnings.is_empty());
        assert!(empty.head.is_none());

        scratch.remove_object(&old.id);
        scratch.remove_object(&get(&scratch.tree_of(&parsed.tree), b"file").id);
        scratch.remove_object(&parsed.tree);
        let restored = scratch.plan();
        assert_eq!(restored.commits.len(), 1);
        assert_eq!(restored.commits[0].revision, tip);
        assert_eq!(scratch.record_of(&restored.commits[0]), old);
        assert_eq!(scratch.raw("commit", &old.id), old.body);
        assert!(restored.updates.is_empty() && restored.head.is_none());
        assert!(scratch.git(&["fsck", "--strict"]).is_empty());

        scratch.remove_object(&old.id);
        scratch.git(&["config", "core.autocrlf", "true"]);
        scratch.git(&["config", "user.name", "Not the original author"]);
        let rebuilt = scratch.plan();
        assert_eq!(rebuilt.commits.len(), 1);
        let new = scratch.record_of(&rebuilt.commits[0]);
        assert_ne!(new.id, old.id);
        let new_body = parse_commit_body(FORMAT, &new.body).unwrap();
        assert_eq!(new_body.author, parsed.author);
        assert_eq!(new_body.committer, parsed.committer);
        assert_eq!(new_body.ord_change, parsed.ord_change);
        assert_eq!(new_body.message, parsed.message);
        assert_eq!(
            scratch.raw("blob", &get(&scratch.tree_of(&new_body.tree), b"file").id),
            b"raw\n"
        );
        assert_eq!(rebuilt.updates[0].old.as_ref(), Some(&old.id));
        assert_eq!(rebuilt.updates[0].new.as_ref(), Some(&new.id));
    }

    #[test]
    fn foreign_entries_survive_until_shadowed_and_missing_ones_block_dependent_refs() {
        let mut scratch = Scratch::new();
        let old_wc = init_view(&scratch);
        let empty = store(&scratch.fixture.repo, &Tree::empty()).unwrap();
        let parent = scratch.revision(1, &empty, &[]);
        let writer = scratch.writer();
        let payload = writer
            .write(GitObjectType::Blob, b"hidden content\n")
            .unwrap();
        let dir = writer
            .write(
                GitObjectType::Tree,
                &tree_body(&[GitTreeEntry {
                    mode: 0o100644,
                    name: b"keep".to_vec(),
                    id: payload.clone(),
                }])
                .unwrap(),
            )
            .unwrap();
        let root = writer
            .write(
                GitObjectType::Tree,
                &tree_body(&[GitTreeEntry {
                    mode: 0o040000,
                    name: b"foreign".to_vec(),
                    id: dir.clone(),
                }])
                .unwrap(),
            )
            .unwrap();
        writer.flush().unwrap();
        let foreign = ForeignEntry {
            path: b"foreign/keep".to_vec(),
            mode: 0o100644,
            id: payload.clone(),
        };
        observe(
            &mut scratch,
            &old_wc,
            &parent,
            root,
            vec![],
            vec![foreign.clone()],
        );
        let tip = scratch.revision(2, &empty, std::slice::from_ref(&parent));
        let repo = &scratch.fixture.repo;
        let replacement = tree(
            repo,
            vec![entry(
                b"foreign",
                EntryKind::File,
                blob(repo, b"replacement"),
            )],
        );
        let child = scratch.revision(3, &replacement, std::slice::from_ref(&tip));
        let independent = scratch.revision(4, &empty, &[]);
        scratch.save(
            &child,
            &[(b"main", &child), (b"parked:other/topic:2", &independent)],
        );
        let report = scratch.plan();
        assert_eq!(report.commits.len(), 3);
        let inherited = scratch.record_of(&report.commits[0]);
        assert_eq!(inherited.foreign_entries(), std::slice::from_ref(&foreign));
        let body = parse_commit_body(FORMAT, &inherited.body).unwrap();
        assert_eq!(get(&scratch.tree_of(&body.tree), b"foreign").id, dir);
        assert!(scratch
            .record_of(&report.commits[1])
            .foreign_entries()
            .is_empty());

        scratch.remove_object(&payload);
        let blocked = scratch.plan();
        assert_eq!(blocked.commits.len(), 1);
        assert_eq!(blocked.commits[0].revision, independent);
        assert!(blocked.head.is_none());
        assert_eq!(blocked.updates.len(), 1);
        assert_eq!(blocked.updates[0].name, b"refs/ord/parked/other%2Ftopic/2");
        assert!(blocked
            .warnings
            .iter()
            .any(|msg| msg.contains("refs/heads/main") && msg.contains("foreign/keep")));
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
    fn missing_boundary_commit_leaves_ref_at_observed_value() {
        let mut scratch = Scratch::new();
        let empty = store(&scratch.fixture.repo, &Tree::empty()).unwrap();
        let revision = scratch.revision(1, &empty, &[]);
        let writer = scratch.writer();
        let root = writer.write(GitObjectType::Tree, b"").unwrap();
        writer.flush().unwrap();
        let boundary = GitId::new(FORMAT, &[9; 20]).unwrap();
        let view = init_view(&scratch);
        let old = observe(
            &mut scratch,
            &view,
            &revision,
            root,
            vec![boundary.clone()],
            vec![],
        );
        scratch.save(&revision, &[(b"main", &revision)]);
        fs::write(
            scratch.git.git_dir().join("refs/heads/main"),
            format!("{}\n", git_hex(&old)),
        )
        .unwrap();
        scratch.remove_object(&old);
        let report = scratch.plan();
        assert!(report.commits.is_empty() && report.updates.is_empty() && report.head.is_none());
        assert_eq!(report.observed.refs.get(MAIN_REF), Some(&old));
        assert!(report
            .warnings
            .iter()
            .any(|msg| msg.contains("boundary commit") && msg.contains(&git_hex(&boundary))));
    }

    #[test]
    fn plans_only_explicit_ref_deletions_and_prefers_the_sync_head() {
        let mut scratch = Scratch::new();
        let empty = store(&scratch.fixture.repo, &Tree::empty()).unwrap();
        let tip = scratch.revision(1, &empty, &[]);
        let view = scratch.save(&tip, &[(b"main", &tip), (b"topic", &tip), (b"gone", &tip)]);
        let mut first = scratch.plan();
        first.head = Some(HeadState::Attached(b"refs/heads/topic".to_vec()));
        scratch.remember_export(&view, &first);
        let git = &first.commits[0].git;
        scratch.git(&["update-ref", "refs/heads/git-only", &git_hex(git)]);
        scratch.save(&tip, &[(b"main", &tip), (b"topic", &tip)]);
        let planned = scratch.plan();
        assert!(planned.commits.is_empty());
        assert_eq!(
            planned.head,
            Some(HeadState::Attached(b"refs/heads/topic".to_vec()))
        );
        assert_eq!(planned.updates.len(), 1);
        assert_eq!(planned.updates[0].name, b"refs/heads/gone");
        assert_eq!(planned.updates[0].old.as_ref(), Some(git));
        assert_eq!(planned.updates[0].new, None);
    }

    #[test]
    fn catch_up_export_converts_each_revision_under_its_own_attributes() {
        let mut scratch = Scratch::new();
        let root = scratch.fixture.repo.root().to_owned();
        let ord_dir = scratch.fixture.repo.dir().to_owned();
        let utf16: Vec<u8> = "hi\n".encode_utf16().flat_map(u16::to_le_bytes).collect();
        // The checkout holds the later save's rules, plus a deeper file that
        // turns the encoding off, in the work tree and the index.
        fs::write(root.join(".gitattributes"), b"").unwrap();
        fs::create_dir(root.join("sub")).unwrap();
        fs::write(
            root.join("sub/.gitattributes"),
            b"*.txt -working-tree-encoding\n",
        )
        .unwrap();
        scratch.git(&["add", ".gitattributes", "sub/.gitattributes"]);
        fs::create_dir(scratch.git.git_dir().join("info")).unwrap();
        fs::write(
            scratch.git.git_dir().join("info/attributes"),
            b"*.dat working-tree-encoding=UTF-16LE\n",
        )
        .unwrap();
        fs::write(
            ord_dir.join("global-attributes"),
            b"*.glob working-tree-encoding=UTF-16LE\n",
        )
        .unwrap();
        let relative = ord_dir
            .strip_prefix(&root)
            .unwrap()
            .join("global-attributes");
        scratch.git(&["config", "core.attributesFile", relative.to_str().unwrap()]);

        let repo = &scratch.fixture.repo;
        let encoded = blob(repo, &utf16);
        let sub = tree(
            repo,
            vec![entry(b"b.txt", EntryKind::File, encoded.clone())],
        );
        let rules = b"*.txt working-tree-encoding=UTF-16LE\n";
        let first_tree = tree(
            repo,
            vec![
                entry(b".gitattributes", EntryKind::File, blob(repo, rules)),
                entry(b"a.dat", EntryKind::File, encoded.clone()),
                entry(b"a.glob", EntryKind::File, encoded.clone()),
                entry(b"notes.txt", EntryKind::File, encoded.clone()),
                entry(b"sub", EntryKind::Directory, sub),
            ],
        );
        let second_tree = tree(
            repo,
            vec![
                entry(b".gitattributes", EntryKind::File, blob(repo, b"")),
                entry(b"notes.txt", EntryKind::File, encoded),
            ],
        );
        let first = scratch.revision(1, &first_tree, &[]);
        let second = scratch.revision(2, &second_tree, std::slice::from_ref(&first));
        scratch.save(&second, &[(b"main", &second)]);
        let report = scratch.plan();
        assert!(report.warnings.is_empty());
        assert_eq!(report.commits.len(), 2);
        assert_eq!(report.commits[0].revision, first);

        let tree_of = |commit: &ExportedCommit| {
            let record = scratch.record_of(commit);
            let tree = parse_commit_body(FORMAT, &record.body).unwrap().tree;
            scratch.tree_of(&tree)
        };
        let entries = tree_of(&report.commits[0]);
        for name in [b"notes.txt".as_slice(), b"a.dat", b"a.glob"] {
            assert_eq!(scratch.raw("blob", &get(&entries, name).id), b"hi\n");
        }
        let nested = scratch.tree_of(&get(&entries, b"sub").id);
        assert_eq!(scratch.raw("blob", &get(&nested, b"b.txt").id), b"hi\n");
        let entries = tree_of(&report.commits[1]);
        assert_eq!(scratch.raw("blob", &get(&entries, b"notes.txt").id), utf16);
        assert!(!ord_dir.join("git/attributes").exists());
        assert_eq!(
            scratch.git(&["ls-files"]),
            b".gitattributes\nsub/.gitattributes\n"
        );
    }

    #[test]
    fn delegated_clean_filters_run_from_the_checkout() {
        let mut scratch = Scratch::new();
        let root = scratch.fixture.repo.root().to_owned();
        fs::create_dir(root.join("tools")).unwrap();
        fs::write(root.join("tools/upper.sh"), b"tr a-z A-Z\n").unwrap();
        scratch.git(&["config", "filter.upper.clean", "sh tools/upper.sh"]);
        scratch.git(&["config", "filter.upper.required", "true"]);
        scratch.git(&["config", "--add", "filter.off.clean", "sh tools/upper.sh"]);
        scratch.git(&["config", "--add", "filter.off.clean", ""]);
        let repo = &scratch.fixture.repo;
        let rules = blob(repo, b"*.up filter=upper\n*.off filter=off\n");
        let text = blob(repo, b"hi\n");
        let root_tree = tree(
            repo,
            vec![
                entry(b".gitattributes", EntryKind::File, rules),
                entry(b"a.off", EntryKind::File, text.clone()),
                entry(b"a.up", EntryKind::File, text),
            ],
        );
        let revision = scratch.revision(1, &root_tree, &[]);
        scratch.save(&revision, &[(b"main", &revision)]);
        let report = scratch.plan();
        assert!(report.warnings.is_empty());
        let record = scratch.record_of(&report.commits[0]);
        let tree = parse_commit_body(FORMAT, &record.body).unwrap().tree;
        let entries = scratch.tree_of(&tree);
        assert_eq!(scratch.raw("blob", &get(&entries, b"a.up").id), b"HI\n");
        assert_eq!(scratch.raw("blob", &get(&entries, b"a.off").id), b"hi\n");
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
        let mut builder = TreeBuilder::new(
            &mut objects,
            &mut attrs_loader,
            &attrs,
            None,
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
        let mut builder = TreeBuilder::new(
            &mut objects,
            &mut attrs_loader,
            &attrs,
            None,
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
                idx: &scratch.fixture.idx,
                signer: &scratch.fixture.device,
                mapping: &mapping,
                resolved: HashMap::new(),
                written: HashMap::new(),
                commits: Vec::new(),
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

    #[cfg(unix)]
    #[test]
    fn export_reuses_unchanged_filtered_parent_blobs_and_batches_clean() {
        let mut scratch = Scratch::new();
        let root = scratch.fixture.repo.root().to_owned();
        fs::create_dir(root.join("tools")).unwrap();
        fs::write(root.join("tools/upper.sh"), b"tr a-z A-Z\n").unwrap();
        scratch.git(&["config", "filter.upper.clean", "sh tools/upper.sh"]);
        scratch.git(&["config", "filter.upper.required", "true"]);

        let log_path = scratch.fixture.repo.dir().join("export-git.log");
        let _wrapper_dir =
            crate::git::binary::test_support::TestDir::new_executable("export-wrapper-bin");
        let real_git_path = crate::git::binary::find_on_path().unwrap();
        let wrapper = crate::git::binary::test_support::fake_git(
            _wrapper_dir.path(),
            "git",
            &format!(
                "#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\nexec {} \"$@\"\n",
                crate::git::binary::test_support::shell_quote(&log_path),
                crate::git::binary::test_support::shell_quote(&real_git_path),
            ),
            "",
        );
        scratch._env.set("ORD_GIT", &wrapper);
        scratch.git = Git::find(&root).unwrap();

        let utf16le: Vec<u8> = "hi\n".encode_utf16().flat_map(u16::to_le_bytes).collect();
        let rules = b"*.id ident\n*.enc working-tree-encoding=UTF-16LE\n*.up filter=upper\n";
        let repo = &scratch.fixture.repo;

        // Commit 1: 11 ident files + 1 encoded + 1 filtered file -> 1 batched hash-object --stdin-paths call.
        let mut entries_v1 = vec![
            entry(b".gitattributes", EntryKind::File, blob(repo, rules)),
            entry(b"doc.enc", EntryKind::File, blob(repo, &utf16le)),
            entry(b"doc.up", EntryKind::File, blob(repo, b"hello\n")),
        ];
        let mut ident_blobs = Vec::new();
        for i in 0..11 {
            let b = blob(
                repo,
                format!("file {i} $Id: 0000000000000000000000000000000000000000 $\n").as_bytes(),
            );
            ident_blobs.push(b.clone());
            entries_v1.push(entry(format!("f_{i:02}.id").as_bytes(), EntryKind::File, b));
        }
        let tree1 = tree(repo, entries_v1);
        let rev1 = scratch.revision(1, &tree1, &[]);
        let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
        let report1 = scratch.plan();
        assert!(report1.warnings.is_empty());
        scratch.remember_export(&view1, &report1);

        let rec1 = scratch.record_of(&report1.commits[0]);
        let git_entries1 = scratch.tree_of(&parse_commit_body(FORMAT, &rec1.body).unwrap().tree);
        assert_eq!(
            scratch.raw("blob", &get(&git_entries1, b"doc.enc").id),
            b"hi\n"
        );
        assert_eq!(
            scratch.raw("blob", &get(&git_entries1, b"doc.up").id),
            b"HELLO\n"
        );
        assert_eq!(
            scratch.raw("blob", &get(&git_entries1, b"f_00.id").id),
            b"file 0 $Id$\n"
        );

        let log1 = fs::read_to_string(&log_path).unwrap();
        let batch_clean_1 = log1
            .lines()
            .filter(|line| line.contains("hash-object -w --stdin-paths"))
            .count();
        let single_clean_1 = log1
            .lines()
            .filter(|line| line.contains("hash-object -w --stdin "))
            .count();
        let scratch_config_1 = log1
            .lines()
            .filter(|line| line.contains("config -z --list") && !line.contains("--show-origin"))
            .count();
        assert_eq!(
            batch_clean_1, 1,
            "expected 1 batched hash-object call\n{log1}"
        );
        assert_eq!(
            single_clean_1, 0,
            "expected 0 single hash-object calls\n{log1}"
        );
        assert_eq!(
            scratch_config_1, 0,
            "expected 0 AttributeScratch config -z --list calls\n{log1}"
        );

        // Commit 2: edit 1 of the 11 ident files; 10 ident + doc.enc + doc.up are unchanged.
        fs::write(&log_path, b"").unwrap();
        let repo = &scratch.fixture.repo;
        let mut entries_v2 = vec![
            entry(b".gitattributes", EntryKind::File, blob(repo, rules)),
            entry(b"doc.enc", EntryKind::File, blob(repo, &utf16le)),
            entry(b"doc.up", EntryKind::File, blob(repo, b"hello\n")),
        ];
        for (i, orig_blob) in ident_blobs.iter().enumerate() {
            let b = if i == 0 {
                blob(
                    repo,
                    b"edited 0 $Id: 1111111111111111111111111111111111111111 $\n",
                )
            } else {
                orig_blob.clone()
            };
            entries_v2.push(entry(format!("f_{i:02}.id").as_bytes(), EntryKind::File, b));
        }
        let tree2 = tree(repo, entries_v2);
        let rev2 = scratch.revision(2, &tree2, std::slice::from_ref(&rev1));
        scratch.save(&rev2, &[(b"main", &rev2)]);
        let report2 = scratch.plan();
        assert!(report2.warnings.is_empty());

        let rec2 = scratch.record_of(&report2.commits[0]);
        let git_entries2 = scratch.tree_of(&parse_commit_body(FORMAT, &rec2.body).unwrap().tree);
        assert_eq!(
            scratch.raw("blob", &get(&git_entries2, b"f_00.id").id),
            b"edited 0 $Id$\n"
        );
        // All 10 unchanged ident siblings, doc.enc, and doc.up reused their parent blobs.
        for i in 1..11 {
            let name = format!("f_{i:02}.id");
            assert_eq!(
                get(&git_entries2, name.as_bytes()).id,
                get(&git_entries1, name.as_bytes()).id
            );
        }
        assert_eq!(
            get(&git_entries2, b"doc.enc").id,
            get(&git_entries1, b"doc.enc").id
        );
        assert_eq!(
            get(&git_entries2, b"doc.up").id,
            get(&git_entries1, b"doc.up").id
        );

        let log2 = fs::read_to_string(&log_path).unwrap();
        let hash_object_calls_2 = log2
            .lines()
            .filter(|line| line.contains("hash-object"))
            .count();
        assert_eq!(
            hash_object_calls_2, 1,
            "expected exactly 1 hash-object call for 1-file edit\n{log2}"
        );
    }

    #[test]
    fn export_never_writes_or_deletes_remote_tracking_refs() {
        let mut scratch = Scratch::new();
        let t1 = tree(
            &scratch.fixture.repo,
            vec![entry(
                b"a.txt",
                EntryKind::File,
                blob(&scratch.fixture.repo, b"one\n"),
            )],
        );
        let rev1 = scratch.revision(1, &t1, &[]);
        let view1 = scratch.save(&rev1, &[(b"main", &rev1)]);
        let report1 = scratch.plan();
        scratch.remember_export(&view1, &report1);

        // Simulate a remote-tracking ref present in Git and in the sync record.
        let main_git = scratch.record_of(&report1.commits[0]).id;
        let remote_ref = b"refs/remotes/origin/main".to_vec();
        let hex_id = hex::encode(main_git.bytes());
        scratch.git(&["update-ref", "refs/remotes/origin/main", &hex_id]);
        let sync_with_remote = GitSyncRecord::new(
            FORMAT,
            HeadState::Attached(b"refs/heads/main".to_vec()),
            vec![
                (b"refs/heads/main".to_vec(), main_git.clone()),
                (remote_ref.clone(), main_git.clone()),
            ],
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        let sync_id = scratch
            .fixture
            .repo
            .store()
            .put(&sync_with_remote.encode().unwrap())
            .unwrap();
        record(
            &scratch.fixture.repo,
            &mut scratch.fixture.idx,
            &scratch.fixture.device,
            op_type::GIT_IMPORT,
            &view1,
            &[sync_id],
            None,
        )
        .unwrap();

        // Create a new local commit on main and plan export.
        let t2 = tree(
            &scratch.fixture.repo,
            vec![entry(
                b"a.txt",
                EntryKind::File,
                blob(&scratch.fixture.repo, b"two\n"),
            )],
        );
        let rev2 = scratch.revision(2, &t2, std::slice::from_ref(&rev1));
        scratch.save(&rev2, &[(b"main", &rev2)]);
        let report2 = scratch.plan();

        // Export plan must NEVER contain any ref update or deletion under refs/remotes/.
        assert!(
            report2
                .updates
                .iter()
                .all(|u| !u.name.starts_with(b"refs/remotes/")),
            "export unexpectedly targeted a remote-tracking ref: {:?}",
            report2.updates
        );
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
        let view: View = load(
            &scratch.fixture.repo,
            scratch.fixture.idx.current_view().unwrap(),
        )
        .unwrap();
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
        let view: View = load(
            &scratch.fixture.repo,
            scratch.fixture.idx.current_view().unwrap(),
        )
        .unwrap();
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
    fn plan_refs_allows_case_only_branch_rename_and_preserves_head_on_ignorecase_files() {
        let mut scratch = Scratch::new();
        let repo = &scratch.fixture.repo;
        let tree1 = tree(
            repo,
            vec![entry(b"a.txt", EntryKind::File, blob(repo, b"one\n"))],
        );
        let rev1 = scratch.revision(1, &tree1, &[]);
        let view1 = scratch.save(&rev1, &[(b"Foo", &rev1)]);
        let git1 = GitId::new(FORMAT, &[1; 20]).unwrap();
        let sync1 = GitSyncRecord::new(
            FORMAT,
            HeadState::Attached(b"refs/heads/Foo".to_vec()),
            vec![(b"refs/heads/Foo".to_vec(), git1.clone())],
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        scratch.record_sync(op_type::GIT_EXPORT, &view1, &sync1);

        // Rename Foo -> foo in Ordinality.
        let view2 = scratch.save(&rev1, &[(b"foo", &rev1)]);
        let mapping = mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
        let mut cfg = config::read(&scratch.git, &scratch.fixture.repo).unwrap();
        cfg.ref_storage = RefStorage::Files;
        cfg.ignorecase = true;

        let mut observed_refs = BTreeMap::new();
        observed_refs.insert(b"refs/heads/Foo".to_vec(), git1.clone());
        let mut report = ExportReport {
            observed: GitState {
                head: HeadState::Attached(b"refs/heads/Foo".to_vec()),
                head_commit: Some(git1.clone()),
                refs: observed_refs,
                raw_tag_oids: BTreeMap::new(),
            },
            updates: Vec::new(),
            head: None,
            head_commit: None,
            commits: Vec::new(),
            warnings: Vec::new(),
        };
        let wc: Change = load(&scratch.fixture.repo, &view2.working_copy).unwrap();
        let mut resolved = HashMap::new();
        resolved.insert(rev1.clone(), Ok(git1.clone()));
        plan_refs(
            &scratch.fixture.repo,
            &scratch.fixture.idx,
            &mapping,
            &cfg,
            &view2,
            wc.parents.first(),
            &resolved,
            &mut report,
        )
        .unwrap();

        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert!(
            report.updates.iter().any(|u| u.name == b"refs/heads/Foo"
                && u.old.as_ref() == Some(&git1)
                && u.new.is_none()),
            "expected delete of refs/heads/Foo: {:?}",
            report.updates
        );
        assert!(
            report.updates.iter().any(|u| u.name == b"refs/heads/foo"
                && u.old.is_none()
                && u.new.as_ref() == Some(&git1)),
            "expected create of refs/heads/foo: {:?}",
            report.updates
        );
        assert_eq!(
            report.head,
            Some(HeadState::Attached(b"refs/heads/foo".to_vec())),
            "HEAD should stay attached to renamed branch refs/heads/foo"
        );
    }

    #[test]
    fn plan_refs_allows_case_only_tag_rename_on_ignorecase_files() {
        let mut scratch = Scratch::new();
        let repo = &scratch.fixture.repo;
        let tree1 = tree(
            repo,
            vec![entry(b"a.txt", EntryKind::File, blob(repo, b"one\n"))],
        );
        let rev1 = scratch.revision(1, &tree1, &[]);
        let empty = store(repo, &Tree::empty()).unwrap();
        let wc1 = scratch.revision(91, &empty, std::slice::from_ref(&rev1));
        let view1 = View::new_with_tags(
            wc1.clone(),
            vec![(b"main".to_vec(), rev1.clone())],
            vec![(b"V1".to_vec(), rev1.clone())],
        )
        .unwrap();
        record(
            &scratch.fixture.repo,
            &mut scratch.fixture.idx,
            &scratch.fixture.device,
            op_type::SAVE,
            &view1,
            &[rev1.clone(), wc1],
            None,
        )
        .unwrap();

        let git1 = GitId::new(FORMAT, &[1; 20]).unwrap();
        let sync1 = GitSyncRecord::new(
            FORMAT,
            HeadState::Attached(b"refs/heads/main".to_vec()),
            vec![
                (b"refs/heads/main".to_vec(), git1.clone()),
                (b"refs/tags/V1".to_vec(), git1.clone()),
            ],
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        scratch.record_sync(op_type::GIT_EXPORT, &view1, &sync1);

        let wc2 = scratch.revision(92, &empty, std::slice::from_ref(&rev1));
        let view2 = View::new_with_tags(
            wc2.clone(),
            vec![(b"main".to_vec(), rev1.clone())],
            vec![(b"v1".to_vec(), rev1.clone())],
        )
        .unwrap();
        record(
            &scratch.fixture.repo,
            &mut scratch.fixture.idx,
            &scratch.fixture.device,
            op_type::SAVE,
            &view2,
            &[rev1.clone(), wc2],
            None,
        )
        .unwrap();

        let mapping = mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
        let mut cfg = config::read(&scratch.git, &scratch.fixture.repo).unwrap();
        cfg.ref_storage = RefStorage::Files;
        cfg.ignorecase = true;

        let mut observed_refs = BTreeMap::new();
        observed_refs.insert(b"refs/heads/main".to_vec(), git1.clone());
        observed_refs.insert(b"refs/tags/V1".to_vec(), git1.clone());
        let mut report = ExportReport {
            observed: GitState {
                head: HeadState::Attached(b"refs/heads/main".to_vec()),
                head_commit: Some(git1.clone()),
                refs: observed_refs,
                raw_tag_oids: BTreeMap::new(),
            },
            updates: Vec::new(),
            head: None,
            head_commit: None,
            commits: Vec::new(),
            warnings: Vec::new(),
        };
        let wc: Change = load(&scratch.fixture.repo, &view2.working_copy).unwrap();
        let mut resolved = HashMap::new();
        resolved.insert(rev1.clone(), Ok(git1.clone()));
        plan_refs(
            &scratch.fixture.repo,
            &scratch.fixture.idx,
            &mapping,
            &cfg,
            &view2,
            wc.parents.first(),
            &resolved,
            &mut report,
        )
        .unwrap();

        assert!(report.warnings.is_empty(), "{:?}", report.warnings);
        assert!(
            report
                .updates
                .iter()
                .any(|u| u.name == b"refs/tags/V1" && u.new.is_none()),
            "{:?}",
            report.updates
        );
        assert!(
            report
                .updates
                .iter()
                .any(|u| u.name == b"refs/tags/v1" && u.new.as_ref() == Some(&git1)),
            "{:?}",
            report.updates
        );
    }

    #[test]
    fn plan_refs_allows_case_mismatched_df_swap_on_ignorecase_files() {
        for (old_branch, new_branch) in [
            (b"Foo".as_slice(), b"foo/bar".as_slice()),
            (b"foo/bar", b"Foo"),
        ] {
            let mut scratch = Scratch::new();
            let repo = &scratch.fixture.repo;
            let tree1 = tree(
                repo,
                vec![entry(b"a.txt", EntryKind::File, blob(repo, b"one\n"))],
            );
            let rev1 = scratch.revision(1, &tree1, &[]);
            let view1 = scratch.save(&rev1, &[(old_branch, &rev1)]);
            let git1 = GitId::new(FORMAT, &[1; 20]).unwrap();
            let old_ref = ref_for_branch(old_branch);
            let new_ref = ref_for_branch(new_branch);
            let sync1 = GitSyncRecord::new(
                FORMAT,
                HeadState::Attached(old_ref.clone()),
                vec![(old_ref.clone(), git1.clone())],
                Vec::new(),
                Vec::new(),
            )
            .unwrap();
            scratch.record_sync(op_type::GIT_EXPORT, &view1, &sync1);

            let view2 = scratch.save(&rev1, &[(new_branch, &rev1)]);
            let mapping = mapping::load(&scratch.fixture.repo, &scratch.fixture.idx).unwrap();
            let mut cfg = config::read(&scratch.git, &scratch.fixture.repo).unwrap();
            cfg.ref_storage = RefStorage::Files;
            cfg.ignorecase = true;

            let mut observed_refs = BTreeMap::new();
            observed_refs.insert(old_ref.clone(), git1.clone());
            let mut report = ExportReport {
                observed: GitState {
                    head: HeadState::Attached(old_ref.clone()),
                    head_commit: Some(git1.clone()),
                    refs: observed_refs,
                    raw_tag_oids: BTreeMap::new(),
                },
                updates: Vec::new(),
                head: None,
                head_commit: None,
                commits: Vec::new(),
                warnings: Vec::new(),
            };
            let wc: Change = load(&scratch.fixture.repo, &view2.working_copy).unwrap();
            let mut resolved = HashMap::new();
            resolved.insert(rev1.clone(), Ok(git1.clone()));
            plan_refs(
                &scratch.fixture.repo,
                &scratch.fixture.idx,
                &mapping,
                &cfg,
                &view2,
                wc.parents.first(),
                &resolved,
                &mut report,
            )
            .unwrap();

            assert!(report.warnings.is_empty(), "{:?}", report.warnings);
            assert!(
                report
                    .updates
                    .iter()
                    .any(|u| u.name == old_ref && u.new.is_none()),
                "{:?}",
                report.updates
            );
            assert!(
                report
                    .updates
                    .iter()
                    .any(|u| u.name == new_ref && u.new.as_ref() == Some(&git1)),
                "{:?}",
                report.updates
            );
        }
    }

    #[test]
    fn plan_refs_skips_simultaneous_folded_df_colliding_refs_on_ignorecase_files() {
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
        scratch.save(&rev2, &[(b"Foo", &rev1), (b"foo/bar", &rev2)]);

        let mapping = mapping::Mapping::empty();
        let view: View = load(
            &scratch.fixture.repo,
            scratch.fixture.idx.current_view().unwrap(),
        )
        .unwrap();
        let wc: Change = load(&scratch.fixture.repo, &view.working_copy).unwrap();
        let git1 = GitId::new(FORMAT, &[1; 20]).unwrap();
        let git2 = GitId::new(FORMAT, &[2; 20]).unwrap();
        let mut resolved = HashMap::new();
        resolved.insert(rev1.clone(), Ok(git1.clone()));
        resolved.insert(rev2.clone(), Ok(git2.clone()));

        let mut cfg = config::read(&scratch.git, &scratch.fixture.repo).unwrap();
        cfg.ref_storage = RefStorage::Files;
        cfg.ignorecase = true;
        let mut report = ExportReport {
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
        plan_refs(
            &scratch.fixture.repo,
            &scratch.fixture.idx,
            &mapping,
            &cfg,
            &view,
            wc.parents.first(),
            &resolved,
            &mut report,
        )
        .unwrap();

        assert_eq!(report.updates.len(), 1, "{:?}", report.updates);
        assert_eq!(report.updates[0].name, b"refs/heads/Foo");
        assert!(
            report.warnings.iter().any(|w| {
                w.contains("refs/heads/foo/bar")
                    && w.contains("refs/heads/Foo")
                    && w.contains("case collision")
            }),
            "{:?}",
            report.warnings
        );

        // When refs/heads/foo/bar already exists in Git and is not scheduled for deletion,
        // it must win over the new refs/heads/Foo.
        let mut observed_refs = BTreeMap::new();
        observed_refs.insert(b"refs/heads/foo/bar".to_vec(), git2.clone());
        let mut existing_wins_report = ExportReport {
            observed: GitState {
                head: HeadState::Attached(b"refs/heads/foo/bar".to_vec()),
                head_commit: Some(git2.clone()),
                refs: observed_refs,
                raw_tag_oids: BTreeMap::new(),
            },
            updates: Vec::new(),
            head: None,
            head_commit: None,
            commits: Vec::new(),
            warnings: Vec::new(),
        };
        plan_refs(
            &scratch.fixture.repo,
            &scratch.fixture.idx,
            &mapping,
            &cfg,
            &view,
            wc.parents.first(),
            &resolved,
            &mut existing_wins_report,
        )
        .unwrap();

        assert!(
            existing_wins_report.updates.is_empty(),
            "{:?}",
            existing_wins_report.updates
        );
        assert!(
            existing_wins_report.warnings.iter().any(|w| {
                w.contains("refs/heads/Foo")
                    && w.contains("refs/heads/foo/bar")
                    && w.contains("case collision")
            }),
            "{:?}",
            existing_wins_report.warnings
        );

        // Case-sensitive files backend and reftable backend keep both refs.
        for (storage, ignorecase) in [(RefStorage::Files, false), (RefStorage::Reftable, true)] {
            cfg.ref_storage = storage;
            cfg.ignorecase = ignorecase;
            let mut exact_report = ExportReport {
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
            plan_refs(
                &scratch.fixture.repo,
                &scratch.fixture.idx,
                &mapping,
                &cfg,
                &view,
                wc.parents.first(),
                &resolved,
                &mut exact_report,
            )
            .unwrap();
            assert_eq!(exact_report.updates.len(), 2);
            assert!(exact_report.warnings.is_empty());
        }
    }
}
