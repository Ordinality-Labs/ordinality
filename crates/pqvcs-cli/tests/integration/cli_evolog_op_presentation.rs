//! Presentation, graph rendering, export, and paging integration tests for
//! `ord evolog` and `ord op {log, show, diff}`.

use std::fs;

use pqvcs_cli::keys::Signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_cli::term::strip_ansi;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{default_composite_algorithm, KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::record::{op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::{device_entry_name, KeyStore};

use crate::in_process_runner::{OrdHarness, OrdHarnessInProcessExt};

fn stdout(out: &std::process::Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &std::process::Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

fn ok(out: std::process::Output, context: &str) -> String {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{context} failed:\nstdout:\n{}\nstderr:\n{}",
        stdout(&out),
        stderr(&out),
    );
    stdout(&out)
}

#[cfg(unix)]
fn inspect_ops(ord: &OrdHarness) -> Vec<pqvcs_cli::ops::IndexedOp> {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    idx.ops().to_vec()
}

#[test]
fn evolog_color_relative_time_unique_prefixes_and_stat_markers() {
    let ord = OrdHarness::shared("evolog-presentation");
    ok(ord.run_in_process(["init", "--no-git"]), "init");

    fs::write(ord.work().join("a.txt"), b"v1\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "base"]), "save base");

    fs::write(ord.work().join("a.txt"), b"v2\n").unwrap();
    fs::write(ord.work().join("b.txt"), b"temp\n").unwrap();
    ok(ord.run_in_process(["status"]), "status snapshot");

    fs::write(ord.work().join("a.txt"), b"v3\n").unwrap();
    fs::write(ord.work().join("c.txt"), b"added\n").unwrap();
    ok(
        ord.run_in_process(["restore", "--from", "@-", "b.txt"]),
        "restore b.txt",
    );
    ok(
        ord.run_in_process(["save", "-m", "evolved\x1b[31m"]),
        "save evolved",
    );

    let target_prefix = {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let view_id = idx.current_view().unwrap();
        let view = View::decode(&repo.store().get(view_id).unwrap()).unwrap();
        let wc = Change::decode(&repo.store().get(&view.working_copy).unwrap()).unwrap();
        hex::encode(wc.parents[0].digest())[..12].to_owned()
    };

    // Colored + relative time + --stat.
    let colored_rel = ok(
        ord.run_in_process([
            "--color",
            "always",
            "--time",
            "relative",
            "evolog",
            "-r",
            &target_prefix,
            "--stat",
        ]),
        "colored relative evolog --stat",
    );
    assert!(colored_rel.contains('\x1b'), "{colored_rel:?}");
    assert!(colored_rel.contains("just now"), "{colored_rel}");
    // Unique Change_ID (bold magenta), Revision/Op_ID (bold blue), dim suffix.
    assert!(colored_rel.contains("\x1b[1;35m"), "{colored_rel:?}");
    assert!(colored_rel.contains("\x1b[1;34m"), "{colored_rel:?}");
    assert!(colored_rel.contains("\x1b[0m\x1b[2m"), "{colored_rel:?}");
    // Colored A / M / D path markers.
    assert!(
        colored_rel.contains("\x1b[32mA\x1b[0m c.txt"),
        "{colored_rel:?}"
    );
    assert!(
        colored_rel.contains("\x1b[33mM\x1b[0m a.txt"),
        "{colored_rel:?}"
    );
    assert!(
        colored_rel.contains("\x1b[31mD\x1b[0m b.txt"),
        "{colored_rel:?}"
    );
    // Untrusted control bytes escaped before ANSI wrapping.
    assert!(colored_rel.contains("evolved\\x1b[31m"), "{colored_rel:?}");
    assert!(!colored_rel.contains("evolved\x1b[31m"), "{colored_rel:?}");

    // Stripping ANSI from colored UTC output must match plain UTC output byte-for-byte
    // in both graph and --no-graph modes.
    for extra in [&[][..], &["--no-graph"][..]] {
        let mut colored_args = vec![
            "--color",
            "always",
            "--time",
            "utc",
            "evolog",
            "-r",
            &target_prefix,
            "--stat",
        ];
        colored_args.extend_from_slice(extra);
        let colored_utc = ok(ord.run_in_process(&colored_args), "colored utc evolog");

        let mut plain_args = vec![
            "--color",
            "never",
            "--time",
            "utc",
            "--no-pager",
            "evolog",
            "-r",
            &target_prefix,
            "--stat",
        ];
        plain_args.extend_from_slice(extra);
        let plain_utc = ok(ord.run_in_process(&plain_args), "plain utc evolog");

        assert!(colored_utc.contains('\x1b'), "{colored_utc:?}");
        assert!(!plain_utc.as_bytes().contains(&0x1b), "{plain_utc:?}");
        assert_eq!(strip_ansi(&colored_utc), plain_utc);

        // NO_COLOR=1 overrides CLICOLOR_FORCE=1 and emits zero ESC bytes.
        let mut no_color_args = vec!["evolog", "-r", &target_prefix, "--stat"];
        no_color_args.extend_from_slice(extra);
        let no_color_out = ord.run_in_process_with_env(
            &ord.work(),
            &no_color_args,
            &[
                ("NO_COLOR", Some(std::ffi::OsStr::new("1"))),
                ("CLICOLOR_FORCE", Some(std::ffi::OsStr::new("1"))),
                ("TERM", Some(std::ffi::OsStr::new("xterm-256color"))),
            ],
        );
        assert_eq!(no_color_out.status.code(), Some(0));
        assert!(!no_color_out.stdout.contains(&0x1b));
    }

    // --json stays plain and byte-identical even with --color always --time relative CLICOLOR_FORCE=1.
    let json_plain = ok(
        ord.run_in_process(["evolog", "-r", &target_prefix, "--stat", "--json"]),
        "evolog --json plain",
    );
    let json_forced_out = ord.run_in_process_with_env(
        &ord.work(),
        [
            "--color",
            "always",
            "--time",
            "relative",
            "evolog",
            "-r",
            &target_prefix,
            "--stat",
            "--json",
        ],
        &[
            ("CLICOLOR_FORCE", Some(std::ffi::OsStr::new("1"))),
            (
                "ORD_PAGER",
                Some(std::ffi::OsStr::new("/nonexistent-pager-should-never-run")),
            ),
        ],
    );
    assert_eq!(json_forced_out.status.code(), Some(0));
    assert_eq!(stdout(&json_forced_out), json_plain);
    assert!(!json_forced_out.stdout.contains(&0x1b));
}

#[test]
fn evolog_unicode_graph_semantic_glyphs_and_dot_mermaid_exports() {
    let ord = OrdHarness::shared("evolog-unicode-export");
    let repo = Repo::init(&ord.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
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
    let device = Signer::Device(secret.key_pair().unwrap());

    let run = [0xa5; 16];
    let agent_kp = KeyPair::generate(Profile::Default).unwrap();
    let now = SystemClock.now();
    let delegation_rec = DelegationRecord {
        delegator: device.key().key_id(),
        agent_public_key: agent_kp.public().clone(),
        workload: b"local:evolog-agent".to_vec(),
        agent_run: run.to_vec(),
        scopes: vec![DelegationScope {
            repository: repo.config().repository.to_vec(),
            patterns: vec![b"**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before: now.saturating_sub(60_000),
        expiry: now.saturating_add(3_600_000),
    };
    let delegation = SignedRecord::sign(&delegation_rec, device.key(), Profile::Default).unwrap();
    let delegation_id = delegation.entry_id(repo.config().hash);
    let agent = Signer::Agent {
        key: agent_kp,
        delegation,
        delegation_id,
        run,
    };

    let put_blob = |content: &[u8]| {
        repo.store()
            .put(
                &Blob {
                    content: content.to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap()
    };
    let t_clean = repo
        .store()
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"a.txt".to_vec(),
                kind: EntryKind::File,
                target: put_blob(b"clean\n"),
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();
    let t_conflict = repo
        .store()
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"c.txt".to_vec(),
                kind: EntryKind::Conflict,
                target: put_blob(b"conflict-placeholder"),
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();

    let cid = ChangeId::random().unwrap();
    let rev_regular = repo
        .store()
        .put(
            &Change {
                id: cid,
                parents: vec![],
                predecessors: vec![],
                tree: t_clean.clone(),
                description: b"regular base".to_vec(),
                time: now.saturating_sub(4_000),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let v0 = View::new(rev_regular.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &device,
        op_type::INIT,
        &v0,
        std::slice::from_ref(&rev_regular),
        None,
    )
    .unwrap();

    let rev_conflict = repo
        .store()
        .put(
            &Change {
                id: cid,
                parents: vec![],
                predecessors: vec![rev_regular.clone()],
                tree: t_conflict,
                description: b"conflicted rewrite".to_vec(),
                time: now.saturating_sub(3_000),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let v1 = View::new(rev_conflict.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &device,
        op_type::SNAPSHOT,
        &v1,
        std::slice::from_ref(&rev_conflict),
        None,
    )
    .unwrap();

    let rev_agent = repo
        .store()
        .put(
            &Change {
                id: cid,
                parents: vec![],
                predecessors: vec![rev_regular.clone()],
                tree: t_clean.clone(),
                description: b"agent rewrite".to_vec(),
                time: now.saturating_sub(2_000),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let v2 = View::new(rev_agent.clone(), vec![]).unwrap();
    record(&repo, &mut idx, &agent, op_type::RUN_START, &v1, &[], None).unwrap();
    record(
        &repo,
        &mut idx,
        &agent,
        op_type::SNAPSHOT,
        &v2,
        std::slice::from_ref(&rev_agent),
        None,
    )
    .unwrap();
    record(&repo, &mut idx, &agent, op_type::RUN_END, &v2, &[], None).unwrap();

    let rev_wc = repo
        .store()
        .put(
            &Change {
                id: cid,
                parents: vec![],
                predecessors: vec![rev_conflict.clone(), rev_agent.clone()],
                tree: t_clean,
                description: b"working copy tip".to_vec(),
                time: now.saturating_sub(1_000),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let v3 = View::new(rev_wc.clone(), vec![(b"main".to_vec(), rev_wc.clone())]).unwrap();
    record(
        &repo,
        &mut idx,
        &device,
        op_type::SNAPSHOT,
        &v3,
        std::slice::from_ref(&rev_wc),
        None,
    )
    .unwrap();
    drop(idx);
    drop(repo);

    // Unicode graph with all four semantic glyphs and box-drawing connectors.
    let unicode = ok(
        ord.run_in_process(["--color", "never", "evolog", "--graph-style", "unicode"]),
        "evolog --graph-style unicode",
    );
    assert!(!unicode.as_bytes().contains(&0x1b), "{unicode:?}");
    assert!(unicode.contains("@ "), "working copy glyph:\n{unicode}");
    assert!(unicode.contains("× "), "conflicted glyph:\n{unicode}");
    assert!(unicode.contains("◆ "), "agent glyph:\n{unicode}");
    assert!(unicode.contains("○ "), "regular glyph:\n{unicode}");
    assert!(
        unicode.contains("├─╮"),
        "unicode fork connector:\n{unicode}"
    );
    assert!(
        unicode.contains("│ "),
        "unicode vertical connector:\n{unicode}"
    );
    assert!(
        unicode.contains("├─╯"),
        "unicode merge connector:\n{unicode}"
    );

    // Colored Unicode graph strips cleanly to plain Unicode graph.
    let unicode_color = ok(
        ord.run_in_process([
            "--color",
            "always",
            "--time",
            "utc",
            "evolog",
            "--graph-style",
            "unicode",
        ]),
        "evolog --color always --graph-style unicode",
    );
    assert!(unicode_color.contains('\x1b'));
    assert_eq!(strip_ansi(&unicode_color), unicode);

    // ASCII graph with all four ASCII glyphs.
    let ascii = ok(
        ord.run_in_process(["--color", "never", "evolog", "--graph-style", "ascii"]),
        "evolog --graph-style ascii",
    );
    assert!(!ascii.as_bytes().contains(&0x1b));
    assert!(ascii.contains("@ "), "{ascii}");
    assert!(ascii.contains("! "), "{ascii}");
    assert!(ascii.contains("a "), "{ascii}");
    assert!(ascii.contains("o "), "{ascii}");
    assert!(ascii.contains("|\\"), "{ascii}");
    assert!(ascii.contains("|/"), "{ascii}");

    // DOT export (non-empty and empty).
    let dot = ok(
        ord.run_in_process(["evolog", "--format", "dot"]),
        "evolog --format dot",
    );
    assert!(
        dot.starts_with("digraph ord_log {\n  rankdir=TB;\n"),
        "{dot}"
    );
    assert!(dot.ends_with("}\n"), "{dot}");
    assert!(dot.contains("shape=octagon"), "conflicted DOT node:\n{dot}");
    assert!(dot.contains("[conflict]"), "conflict label in DOT:\n{dot}");
    assert!(dot.contains("shape=diamond"), "agent DOT node:\n{dot}");
    assert!(dot.contains(" -> "), "edges in DOT:\n{dot}");

    let empty_dot = ok(
        ord.run_in_process(["evolog", "-n", "0", "--format", "dot"]),
        "evolog -n 0 --format dot",
    );
    assert_eq!(empty_dot, "digraph ord_log {\n  rankdir=TB;\n}\n");

    // Mermaid export (non-empty and empty).
    let mermaid = ok(
        ord.run_in_process(["evolog", "--format", "mermaid"]),
        "evolog --format mermaid",
    );
    assert!(mermaid.starts_with("flowchart TD\n"), "{mermaid}");
    assert!(mermaid.contains("classDef workingCopy"), "{mermaid}");
    assert!(mermaid.contains("classDef conflicted"), "{mermaid}");
    assert!(mermaid.contains("classDef agent"), "{mermaid}");
    assert!(mermaid.contains("classDef regular"), "{mermaid}");
    assert!(mermaid.contains(" --> "), "{mermaid}");

    let empty_mermaid = ok(
        ord.run_in_process(["evolog", "-n", "0", "--format", "mermaid"]),
        "evolog -n 0 --format mermaid",
    );
    assert_eq!(empty_mermaid, "flowchart TD\n");

    // Reject --format combined with --json.
    for fmt in ["text", "dot", "mermaid", "html"] {
        let conflict = ord.run_in_process(["evolog", "--format", fmt, "--json"]);
        assert_ne!(
            conflict.status.code(),
            Some(0),
            "expected --format {fmt} --json to be rejected"
        );
    }
}

#[test]
fn op_log_show_and_diff_presentation_color_relative_time_and_json_invariance() {
    let ord = OrdHarness::shared("op-presentation");
    let repo = Repo::init(&ord.work(), HashAlgorithm::Sha384, Profile::Default).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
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
    let device = Signer::Device(secret.key_pair().unwrap());

    let put_blob = |content: &[u8]| {
        repo.store()
            .put(
                &Blob {
                    content: content.to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap()
    };
    let put_tree = |entries: Vec<TreeEntry>| {
        repo.store()
            .put(&Tree::new(entries).unwrap().encode().unwrap())
            .unwrap()
    };

    let now = SystemClock.now();
    let t0 = put_tree(vec![
        TreeEntry {
            name: b"keep.txt".to_vec(),
            kind: EntryKind::File,
            target: put_blob(b"v1"),
        },
        TreeEntry {
            name: b"drop.txt".to_vec(),
            kind: EntryKind::File,
            target: put_blob(b"gone"),
        },
    ]);
    let r0 = repo
        .store()
        .put(
            &Change {
                id: ChangeId::random().unwrap(),
                parents: vec![],
                predecessors: vec![],
                tree: t0,
                description: b"init rev".to_vec(),
                time: now.saturating_sub(2_000),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let v0 = View::new(
        r0.clone(),
        vec![
            (b"main".to_vec(), r0.clone()),
            (b"old-branch".to_vec(), r0.clone()),
        ],
    )
    .unwrap();
    let op0 = record(
        &repo,
        &mut idx,
        &device,
        op_type::INIT,
        &v0,
        std::slice::from_ref(&r0),
        None,
    )
    .unwrap();

    let t1 = put_tree(vec![
        TreeEntry {
            name: b"add.txt".to_vec(),
            kind: EntryKind::File,
            target: put_blob(b"added"),
        },
        TreeEntry {
            name: b"keep.txt".to_vec(),
            kind: EntryKind::File,
            target: put_blob(b"v2"),
        },
    ]);
    let r1 = repo
        .store()
        .put(
            &Change {
                id: ChangeId::random().unwrap(),
                parents: vec![r0.clone()],
                predecessors: vec![],
                tree: t1,
                description: b"desc\x1b[31m".to_vec(),
                time: now.saturating_sub(1_000),
            }
            .encode()
            .unwrap(),
        )
        .unwrap();
    let v1 = View::new(
        r1.clone(),
        vec![
            (b"feat\x1b[31m".to_vec(), r1.clone()),
            (b"main".to_vec(), r1.clone()),
        ],
    )
    .unwrap();
    let op1 = record(
        &repo,
        &mut idx,
        &device,
        op_type::SNAPSHOT,
        &v1,
        std::slice::from_ref(&r1),
        None,
    )
    .unwrap();
    drop(idx);
    drop(repo);

    let op0_prefix = hex::encode(op0.digest())[..12].to_owned();
    let op1_prefix = hex::encode(op1.digest())[..12].to_owned();

    // 1. `ord --color always --time relative op log` matches `ord --color always --time relative log --ops`.
    let op_log_colored = ok(
        ord.run_in_process(["--color", "always", "--time", "relative", "op", "log"]),
        "op log colored relative",
    );
    let log_ops_colored = ok(
        ord.run_in_process(["--color", "always", "--time", "relative", "log", "--ops"]),
        "log --ops colored relative",
    );
    assert_eq!(op_log_colored, log_ops_colored);
    assert!(op_log_colored.contains('\x1b'));
    assert!(op_log_colored.contains("just now"), "{op_log_colored}");

    // 2. `ord --color always --time relative op show @ --stat`.
    let show_colored_rel = ok(
        ord.run_in_process([
            "--color", "always", "--time", "relative", "op", "show", "@", "--stat",
        ]),
        "op show colored relative",
    );
    assert!(
        show_colored_rel.contains("\x1b[1mop:\x1b[0m"),
        "{show_colored_rel:?}"
    );
    assert!(
        show_colored_rel.contains("\x1b[36mjust now\x1b[0m"),
        "{show_colored_rel:?}"
    );
    assert!(
        show_colored_rel.contains("\x1b[32madded\x1b[0m"),
        "{show_colored_rel:?}"
    );
    assert!(
        show_colored_rel.contains("\x1b[33mmoved\x1b[0m"),
        "{show_colored_rel:?}"
    );
    assert!(
        show_colored_rel.contains("\x1b[31mdeleted\x1b[0m"),
        "{show_colored_rel:?}"
    );
    assert!(
        show_colored_rel.contains("\x1b[1;36mfeat\\x1b[31m\x1b[0m"),
        "{show_colored_rel:?}"
    );
    assert!(
        show_colored_rel.contains("desc\\x1b[31m"),
        "{show_colored_rel:?}"
    );
    assert!(
        show_colored_rel.contains("\x1b[32mA\x1b[0m add.txt"),
        "{show_colored_rel:?}"
    );
    assert!(
        show_colored_rel.contains("\x1b[33mM\x1b[0m keep.txt"),
        "{show_colored_rel:?}"
    );
    assert!(
        show_colored_rel.contains("\x1b[31mD\x1b[0m drop.txt"),
        "{show_colored_rel:?}"
    );

    // 3. `ord --color always --time relative op diff --from <op0> --to <op1> --stat`.
    let diff_colored_rel = ok(
        ord.run_in_process([
            "--color",
            "always",
            "--time",
            "relative",
            "op",
            "diff",
            "--from",
            &op0_prefix,
            "--to",
            &op1_prefix,
            "--stat",
        ]),
        "op diff colored relative",
    );
    assert!(
        diff_colored_rel.contains("\x1b[1mfrom:\x1b[0m"),
        "{diff_colored_rel:?}"
    );
    assert!(
        diff_colored_rel.contains("\x1b[1mto:\x1b[0m"),
        "{diff_colored_rel:?}"
    );
    assert!(
        diff_colored_rel.contains("\x1b[36mjust now\x1b[0m"),
        "{diff_colored_rel:?}"
    );
    assert!(
        diff_colored_rel.contains("\x1b[32madded\x1b[0m"),
        "{diff_colored_rel:?}"
    );
    assert!(
        diff_colored_rel.contains("\x1b[33mmoved\x1b[0m"),
        "{diff_colored_rel:?}"
    );
    assert!(
        diff_colored_rel.contains("\x1b[31mdeleted\x1b[0m"),
        "{diff_colored_rel:?}"
    );
    assert!(
        diff_colored_rel.contains("\x1b[32mA\x1b[0m add.txt"),
        "{diff_colored_rel:?}"
    );
    assert!(
        diff_colored_rel.contains("\x1b[33mM\x1b[0m keep.txt"),
        "{diff_colored_rel:?}"
    );
    assert!(
        diff_colored_rel.contains("\x1b[31mD\x1b[0m drop.txt"),
        "{diff_colored_rel:?}"
    );

    // 4. ANSI-stripped UTC output matches plain UTC output byte-for-byte, and NO_COLOR / --json emit zero ESC bytes.
    let subcommands: Vec<Vec<&str>> = vec![
        vec!["op", "log"],
        vec!["op", "show", "@", "--stat"],
        vec![
            "op",
            "diff",
            "--from",
            &op0_prefix,
            "--to",
            &op1_prefix,
            "--stat",
        ],
    ];
    for sub in subcommands {
        let mut colored_args = vec!["--color", "always", "--time", "utc"];
        colored_args.extend(&sub);
        let colored = ok(ord.run_in_process(&colored_args), "op colored utc");

        let mut plain_args = vec!["--color", "never", "--time", "utc", "--no-pager"];
        plain_args.extend(&sub);
        let plain = ok(ord.run_in_process(&plain_args), "op plain utc");

        assert!(colored.contains('\x1b'));
        assert!(!plain.as_bytes().contains(&0x1b));
        assert_eq!(strip_ansi(&colored), plain);

        let no_color = ord.run_in_process_with_env(
            &ord.work(),
            &sub,
            &[
                ("NO_COLOR", Some(std::ffi::OsStr::new("1"))),
                ("CLICOLOR_FORCE", Some(std::ffi::OsStr::new("1"))),
            ],
        );
        assert_eq!(no_color.status.code(), Some(0));
        assert!(!no_color.stdout.contains(&0x1b));

        let mut json_args = sub.clone();
        json_args.push("--json");
        let json_plain = ok(ord.run_in_process(&json_args), "op --json");

        let mut json_forced_args = vec!["--color", "always", "--time", "relative"];
        json_forced_args.extend(&json_args);
        let json_forced = ord.run_in_process_with_env(
            &ord.work(),
            &json_forced_args,
            &[
                ("CLICOLOR_FORCE", Some(std::ffi::OsStr::new("1"))),
                (
                    "ORD_PAGER",
                    Some(std::ffi::OsStr::new("/nonexistent-pager-should-never-run")),
                ),
            ],
        );
        assert_eq!(json_forced.status.code(), Some(0));
        assert_eq!(stdout(&json_forced), json_plain);
        assert!(!json_forced.stdout.contains(&0x1b));
    }
}

#[cfg(unix)]
fn run_ord_in_pty(
    ord: &OrdHarness,
    pager_script: &std::path::Path,
    args: &[&str],
) -> (std::process::ExitStatus, Vec<u8>) {
    use std::ffi::{CStr, OsString};
    use std::io::{ErrorKind, Read};
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::io::{AsRawFd, FromRawFd};
    use std::process::{Command, Stdio};

    let master_fd = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY) };
    assert!(
        master_fd >= 0,
        "posix_openpt failed: {}",
        std::io::Error::last_os_error()
    );
    let mut master = unsafe { fs::File::from_raw_fd(master_fd) };

    assert_eq!(
        unsafe { libc::grantpt(master.as_raw_fd()) },
        0,
        "grantpt failed: {}",
        std::io::Error::last_os_error()
    );
    assert_eq!(
        unsafe { libc::unlockpt(master.as_raw_fd()) },
        0,
        "unlockpt failed: {}",
        std::io::Error::last_os_error()
    );

    let slave_name_ptr = unsafe { libc::ptsname(master.as_raw_fd()) };
    assert!(
        !slave_name_ptr.is_null(),
        "ptsname failed: {}",
        std::io::Error::last_os_error()
    );
    let slave_path = OsString::from_vec(
        unsafe { CStr::from_ptr(slave_name_ptr) }
            .to_bytes()
            .to_vec(),
    );

    let slave = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_NOCTTY)
        .open(&slave_path)
        .unwrap_or_else(|e| panic!("open PTY slave {:?} failed: {e}", slave_path));
    let slave_out = slave.try_clone().unwrap();
    let slave_err = slave.try_clone().unwrap();

    let mut cmd = Command::new(pqvcs_cli_test_support::binary());
    cmd.args(args)
        .current_dir(ord.work())
        .stdin(Stdio::from(slave))
        .stdout(Stdio::from(slave_out))
        .stderr(Stdio::from(slave_err))
        .env("PQVCS_KEY_DIR", ord.key_dir())
        .env("PQVCS_SIGN_KEY_DIR", ord.sign_key_dir())
        .env("ORD_CONFIG_HOME", ord.dir().join("config-home"))
        .env("ORD_PAGER", pager_script)
        .env("TERM", "xterm-256color")
        .env_remove("NO_COLOR")
        .env_remove("ORD_AGENT_RUN")
        .env_remove("ORD_AGENT_KEY");

    let mut child = cmd.spawn().unwrap();
    // Drop `cmd` immediately so the parent closes all slave PTY descriptors and
    // the master reader thread receives EOF (or EIO on Linux) once the child exits.
    drop(cmd);

    let reader = std::thread::spawn(move || {
        let mut output = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            match master.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => output.extend_from_slice(&buf[..n]),
                Err(e) if e.kind() == ErrorKind::Interrupted => continue,
                Err(e) if e.raw_os_error() == Some(libc::EIO) => break,
                Err(e) => panic!("read PTY master failed: {e}"),
            }
        }
        output
    });

    let status = child.wait().unwrap();
    let output = reader.join().unwrap();
    (status, output)
}

#[cfg(unix)]
#[test]
fn evolog_and_op_invoke_ord_pager_on_tty_and_skip_with_no_pager_or_json() {
    use std::os::unix::fs::PermissionsExt;

    let ord = OrdHarness::shared_executable("evolog-op-pager");
    ok(ord.run_in_process(["init", "--no-git"]), "init");
    fs::write(ord.work().join("file.txt"), b"v1\n").unwrap();
    ok(ord.run_in_process(["save", "-m", "first"]), "save");

    let op0_prefix = hex::encode(inspect_ops(&ord)[0].op_id.digest())[..12].to_owned();
    let capture_path = ord.dir().join("pager-capture.txt");
    let pager_script = ord.dir().join("fake-pager.sh");
    fs::write(
        &pager_script,
        format!("#!/bin/sh\ncat > \"{}\"\n", capture_path.to_str().unwrap()),
    )
    .unwrap();
    fs::set_permissions(&pager_script, fs::Permissions::from_mode(0o755)).unwrap();

    let run_in_pty = |args: &[&str]| {
        let _ = fs::remove_file(&capture_path);
        let (status, output) = run_ord_in_pty(&ord, &pager_script, args);
        assert_eq!(
            status.code(),
            Some(0),
            "PTY command {:?} failed: {}",
            args,
            String::from_utf8_lossy(&output)
        );
    };

    // Each read-only history command must pipe its output through ORD_PAGER on a TTY.
    for (args, expected_fragment) in [
        (vec!["evolog"], "you "),
        (vec!["op", "log"], "save"),
        (vec!["op", "show", "@"], "op:"),
        (vec!["op", "diff", "--from", &op0_prefix], "from:"),
    ] {
        run_in_pty(&args);
        let captured = fs::read_to_string(&capture_path).unwrap_or_else(|e| {
            panic!("expected ORD_PAGER to be invoked for {args:?}, read error: {e}")
        });
        assert!(
            captured.contains(expected_fragment),
            "expected {expected_fragment:?} in paged output for {args:?}, got:\n{captured}"
        );
    }

    // --no-pager and --json must NOT invoke ORD_PAGER even on a TTY.
    for args in [
        vec!["--no-pager", "evolog"],
        vec!["--no-pager", "op", "log"],
        vec!["evolog", "--json"],
        vec!["op", "show", "@", "--json"],
    ] {
        run_in_pty(&args);
        assert!(
            !capture_path.exists(),
            "ORD_PAGER should not have been invoked for {args:?}"
        );
    }
}
