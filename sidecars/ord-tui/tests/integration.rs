//! End-to-end integration tests for `ord-tui` against a real `.ord` repository.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::Duration;

mod common;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use ord_tui::app::{App, Banner, Tab};
use ord_tui::client::OrdClient;
use ord_tui::graph::render_graph_prefixes;
use ord_tui::modal::{ActiveModal, ConfirmAction, ConfirmModal};
use ord_tui::model::{
    AgentFileChange, AgentListData, AgentRunSummary, AgentShowData, BlameData, BlameLine, DiffData,
    DiffFile, DiffSummary, EvologData, EvologEntry, FileListData, LogData, LogRevision, ProofIds,
    ProofShowData, RehearseCandidate, RehearseExcluded, RehearsePlanData, RehearseTotals,
    RehearseWavePlacement, RehearseWavePlan, RehearseWaveRow, ResolveConflict, ResolveListData,
    ResolveShowEntry, ResolveSideSummary, StatusChange, StatusData, StatusGit, StatusGitHead,
    UndoFilePlan, UndoPlanData, VerifiedSigner, VerifyData,
};
use ord_tui::sanitize::is_unsafe_display_char;
use ord_tui::ui;

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn ord_binary() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("sidecars/ord-tui is two levels below repo root");
    let exe_name = if cfg!(windows) { "ord.exe" } else { "ord" };
    let debug_bin = repo_root.join("target").join("debug").join(exe_name);
    assert!(
        debug_bin.is_file(),
        "expected built ord binary at {} (run `cargo build --locked -p pqvcs-cli --bin ord`)",
        debug_bin.display()
    );
    debug_bin
}

fn run_ord(ord: &Path, cwd: &Path, key_dir: &Path, args: &[&str]) {
    if args.first() == Some(&"agent") {
        common::ensure_ci_linux_userns_for_agent();
    }
    let out = Command::new(ord)
        .current_dir(cwd)
        .env("PQVCS_KEY_DIR", key_dir)
        .args(args)
        .output()
        .expect("spawn ord");
    assert!(
        out.status.success(),
        "ord {:?} failed:\nstdout: {}\nstderr: {}",
        args,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn render_to_string_at(app: &App, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("create test terminal");
    terminal
        .draw(|frame| ui::draw(frame, app))
        .expect("draw frame");
    let buffer = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buffer.area.height {
        for x in 0..buffer.area.width {
            out.push_str(buffer[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn render_to_string(app: &App) -> String {
    render_to_string_at(app, 120, 32)
}

#[test]
fn tui_renders_live_repo_and_handles_dry_run_first_agent_undo() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let ord = ord_binary();
    let base = std::env::temp_dir().join(format!("ord-tui-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let repo = base.join("repo");
    let key_dir = base.join("keys");
    fs::create_dir_all(&repo).expect("create repo dir");
    fs::create_dir_all(&key_dir).expect("create key dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700))
            .expect("chmod 700 key_dir");
    }

    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    fs::write(repo.join("hello.txt"), "line one\nline two\n").expect("write hello.txt");
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "initial commit"]);

    // Run a coding agent that creates agent_note.txt
    if cfg!(windows) {
        run_ord(
            &ord,
            &repo,
            &key_dir,
            &[
                "agent",
                "--name",
                "demo-agent",
                "--",
                "cmd",
                "/C",
                "echo agent change > agent_note.txt",
            ],
        );
    } else {
        run_ord(
            &ord,
            &repo,
            &key_dir,
            &[
                "agent",
                "--name",
                "demo-agent",
                "--",
                "sh",
                "-c",
                "printf 'agent change\\n' > agent_note.txt",
            ],
        );
    }

    // Modify hello.txt in working copy for live status/diff inspection
    fs::write(
        repo.join("hello.txt"),
        "line one\nline two modified\nline three\n",
    )
    .expect("modify hello.txt");

    // Ensure key dir is visible to `ord` subprocesses invoked by OrdClient.
    // SAFETY: single-threaded test process setup before invoking child commands.
    unsafe {
        std::env::set_var("PQVCS_KEY_DIR", &key_dir);
    }

    let client = OrdClient::new(ord.clone(), repo.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(
        app.wait_for_idle(Duration::from_secs(15)),
        "initial status fetch should complete"
    );

    // 1. Status tab renders working-copy Change ID and modified file
    assert!(!app.status.working_copy.is_empty());
    let status_screen = render_to_string(&app);
    assert!(status_screen.contains("Ordinality TUI"));
    assert!(status_screen.contains("hello.txt"));

    // 2. Log tab renders revision graph and initial commit (loaded lazily on first visit)
    app.select_tab(Tab::Log);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    let log_screen = render_to_string(&app);
    assert!(log_screen.contains("initial commit"));

    // 3. Diff tab renders unified diff hunks
    app.select_tab(Tab::Diff);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    let diff_screen = render_to_string(&app);
    assert!(diff_screen.contains("hello.txt"));

    // 4. Blame tab renders per-line Change IDs and content (and navigates across files)
    app.select_tab(Tab::Blame);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    let blame_screen_0 = render_to_string(&app);
    assert!(blame_screen_0.contains("agent change"));
    app.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    let blame_screen_1 = render_to_string(&app);
    assert!(blame_screen_1.contains("line one"));

    // 5. Evolog tab renders evolution entries
    app.select_tab(Tab::Evolog);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    let evolog_screen = render_to_string(&app);
    assert!(evolog_screen.contains("Evolution Log"));

    // 6. Conflicts tab renders clean state
    app.select_tab(Tab::Conflicts);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    let conflicts_screen = render_to_string(&app);
    assert!(conflicts_screen.contains("No active conflicts"));

    // 7. Agents tab lists demo-agent and supports dry-run-first undo
    app.select_tab(Tab::Agents);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert_eq!(app.agents.runs.len(), 1);
    let agents_screen = render_to_string(&app);
    assert!(agents_screen.contains("demo-agent"));

    // Press 'u' to open dry-run preview modal (no mutation yet)
    app.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::NONE));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(app.modal.is_some());
    let modal_screen = render_to_string(&app);
    assert!(modal_screen.contains("Dry-Run Preview"));
    assert!(modal_screen.contains("agent_note.txt"));
    assert!(repo.join("agent_note.txt").exists());

    // Press 'n' to cancel — file must remain untouched
    app.handle_key(KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE));
    assert!(app.modal.is_none());
    assert!(repo.join("agent_note.txt").exists());

    // Press 'u' then 'y' to confirm undo
    app.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::NONE));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    app.handle_key(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(app.modal.is_none());
    assert!(
        !repo.join("agent_note.txt").exists(),
        "agent_note.txt should be removed after confirmed undo"
    );

    // 8. Proof & Waves tab renders offline verification PASS
    app.select_tab(Tab::ProofAndWaves);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    let proof_screen = render_to_string(&app);
    assert!(proof_screen.contains("Offline Repository Verification: PASS"));

    // Also verify 80x24 rendering shows all 8 tabs including tabs 7 and 8
    let narrow_screen = render_to_string_at(&app, 80, 24);
    assert!(
        narrow_screen.contains("7:Agents") && narrow_screen.contains("8:Proof"),
        "expected tabs 7 and 8 to remain visible at 80x24:\n{narrow_screen}"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn tui_surfaces_structured_error_hint_for_non_repository() {
    let ord = ord_binary();
    let empty_dir = std::env::temp_dir().join(format!("ord-tui-nonrepo-{}", std::process::id()));
    let _ = fs::remove_dir_all(&empty_dir);
    fs::create_dir_all(&empty_dir).expect("create empty dir");

    let client = OrdClient::new(ord, empty_dir.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    let banner = app.banner.as_ref().expect("error banner should be set");
    assert!(banner.is_error);
    assert!(
        banner.hint.as_deref().unwrap_or("").contains("ord init"),
        "expected structured recovery hint, got: {:?}",
        banner.hint
    );

    let screen = render_to_string(&app);
    assert!(screen.contains("ERROR:"));
    assert!(screen.contains("Hint:"));

    let _ = fs::remove_dir_all(&empty_dir);
}

#[test]
fn client_terminates_options_before_leading_dash_filenames() {
    let ord = ord_binary();
    let base = std::env::temp_dir().join(format!("ord-tui-leading-dash-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let repo = base.join("repo");
    let key_dir = base.join("keys");
    fs::create_dir_all(&repo).expect("create repo dir");
    fs::create_dir_all(&key_dir).expect("create key dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700))
            .expect("chmod 700 key_dir");
    }

    run_ord(
        &ord,
        &repo,
        &key_dir,
        &["init", "--no-git", "--non-interactive"],
    );
    fs::write(repo.join("--help"), "canary line\n").expect("write --help");
    run_ord(
        &ord,
        &repo,
        &key_dir,
        &[
            "save",
            "-m",
            "add leading-dash filename",
            "--non-interactive",
        ],
    );

    let client = OrdClient::new(ord, repo.clone(), "5s".to_owned());

    let blame = client
        .blame("--help")
        .expect("blame should treat --help as a file path");
    assert!(
        blame
            .lines
            .iter()
            .any(|line| line.content.contains("canary line")),
        "expected canary line in blame output, got: {:?}",
        blame.lines
    );

    let err = client
        .proof_show(Path::new("--help"))
        .expect_err("non-bundle --help file should fail as invalid proof bundle");
    assert_eq!(
        err.kind(),
        "invalid_proof_bundle",
        "expected invalid_proof_bundle error, got: {err}"
    );

    let _ = fs::remove_dir_all(&base);
}

fn render_and_assert_safe(app: &App, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("create test terminal");
    terminal
        .draw(|frame| ui::draw(frame, app))
        .expect("draw frame");
    let buffer = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..buffer.area.height {
        for x in 0..buffer.area.width {
            let sym = buffer[(x, y)].symbol();
            assert!(
                !sym.chars().any(is_unsafe_display_char),
                "unsafe control or bidi char rendered at ({x}, {y}) on tab {:?}: {:?}",
                app.active_tab,
                sym
            );
            out.push_str(sym);
        }
        out.push('\n');
    }
    out
}

#[test]
fn tui_sanitizes_control_and_bidi_sequences_in_live_repo() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let ord = ord_binary();
    let base = std::env::temp_dir().join(format!("ord-tui-sanitize-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let repo = base.join("repo");
    let key_dir = base.join("keys");
    fs::create_dir_all(&repo).expect("create repo dir");
    fs::create_dir_all(&key_dir).expect("create key dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700))
            .expect("chmod 700 key_dir");
    }

    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);

    // Filename with Unicode Bidi RLO (valid on Unix and Windows) and, on Unix, raw ESC/BEL.
    let bidi_name = "evil_\u{202e}txt.rs";
    let initial_content = "\t\x1b]0;ORD_TUI_MARKER\x07\x1b[31mred\x1b[0m\u{202e}spoof\n";
    fs::write(repo.join(bidi_name), initial_content).expect("write bidi file");

    #[cfg(unix)]
    {
        let esc_name = "esc_\x1b[31m_file.txt";
        fs::write(repo.join(esc_name), "osc:\x1b]0;ORD_TUI_MARKER\x07\n").expect("write esc file");
    }

    run_ord(
        &ord,
        &repo,
        &key_dir,
        &["save", "-m", "msg \x1b]0;ORD_TUI_MARKER\x07 \u{202e}end"],
    );

    // Modify file in working copy so Diff tab has live unified patch lines with control/bidi chars.
    let updated_content =
        "\t\x1b]0;ORD_TUI_MARKER\x07\x1b[31mred\x1b[0m\u{202e}spoof\n\t+\x1b]0;ORD_TUI_MARKER\x07\x1b[31mnew\u{202e}\n";
    fs::write(repo.join(bidi_name), updated_content).expect("modify bidi file");

    // SAFETY: serialized by ENV_LOCK across tests in this integration binary.
    unsafe {
        std::env::set_var("PQVCS_KEY_DIR", &key_dir);
    }

    let client = OrdClient::new(ord, repo, "5s".to_owned());
    let mut app = App::new(client, None);

    // Render every tab and assert zero raw control or bidi characters appear in any cell.
    for tab in Tab::ALL {
        app.select_tab(tab);
        assert!(app.wait_for_idle(Duration::from_secs(15)));
        let _ = render_and_assert_safe(&app, 180, 40);
    }

    // Diff tab must contain literal hex escapes and expanded tabs.
    app.select_tab(Tab::Diff);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    let diff_screen = render_and_assert_safe(&app, 180, 40);
    assert!(
        diff_screen.contains("\\x1b]0;ORD_TUI_MARKER\\x07"),
        "expected escaped OSC sequence in Diff tab:\n{diff_screen}"
    );
    assert!(
        diff_screen.contains("\\x1b[31m"),
        "expected escaped CSI sequence in Diff tab:\n{diff_screen}"
    );
    assert!(
        diff_screen.contains("\\xe2\\x80\\xae"),
        "expected escaped RLO sequence in Diff tab:\n{diff_screen}"
    );

    // Blame tab: select the bidi file and check rendered blame lines and file list.
    app.select_tab(Tab::Blame);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    if let Some(idx) = app.files.files.iter().position(|f| f == bidi_name) {
        app.blame_file_selected = idx;
        app.request_blame(bidi_name);
        assert!(app.wait_for_idle(Duration::from_secs(15)));
    }
    let blame_screen = render_and_assert_safe(&app, 180, 40);
    assert!(
        blame_screen.contains("\\x1b]0;ORD_TUI_MARKER\\x07"),
        "expected escaped OSC sequence in Blame tab:\n{blame_screen}"
    );
    assert!(
        blame_screen.contains("\\x1b[31m"),
        "expected escaped CSI sequence in Blame tab:\n{blame_screen}"
    );
    assert!(
        blame_screen.contains("\\xe2\\x80\\xae"),
        "expected escaped RLO sequence in Blame tab:\n{blame_screen}"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn tui_sanitizes_defense_in_depth_fields_across_all_panels() {
    let payload = "\x1b]0;ORD_TUI_MARKER\x07\x1b[31m\u{202e}\u{0085}\u{2028}";
    let client = OrdClient::new(
        PathBuf::from("ord-nonexistent-for-unit-render"),
        PathBuf::from(format!("/tmp/repo_{payload}")),
        "5s".to_owned(),
    );
    let mut app = App::new_offline(client, None);
    app.banner = Some(Banner {
        is_error: true,
        message: format!("err {payload}"),
        hint: Some(format!("hint {payload}")),
    });
    app.status = StatusData {
        working_copy: format!("wc_{payload}"),
        working_copy_prefix: format!("wcp_{payload}"),
        parent: Some(format!("par_{payload}")),
        parent_prefix: None,
        changes: vec![StatusChange {
            path: format!("path_{payload}"),
            kind: "modified".to_owned(),
            line_endings: None,
        }],
        conflicts: vec![],
        rescues: vec![],
        git: Some(StatusGit {
            status: format!("st_{payload}"),
            reason: Some(format!("rsn_{payload}")),
            message: None,
            head: Some(StatusGitHead {
                state: format!("hd_{payload}"),
                branch: Some(format!("br_{payload}")),
                oid_prefix: Some(format!("oid_{payload}")),
            }),
            pending_index: None,
            operation: None,
        }),
        warnings: vec![format!("warn_{payload}")],
    };
    app.log = LogData {
        schema: String::new(),
        mode: String::new(),
        revisions: vec![LogRevision {
            change_id: format!("cid_{payload}"),
            revision: format!("rev_{payload}"),
            parents: vec![],
            effective_parents: vec![],
            time: 0,
            timestamp: format!("ts_{payload}"),
            signer: format!("sig_{payload}"),
            agent_run: Some(format!("run_{payload}")),
            tag: None,
            description: format!("line1 {payload}\nline2 {payload}"),
            working_copy: true,
            has_conflict: true,
            branches: vec![format!("b_{payload}")],
            remotes: vec![],
            tags: vec![],
        }],
    };
    app.log_graph_prefixes = render_graph_prefixes(&app.log.revisions);
    app.log_revset = Some(format!("rv_{payload}"));
    app.diff = DiffData {
        from: None,
        to: String::new(),
        to_tree: None,
        files: vec![DiffFile {
            path: format!("df_{payload}"),
            change: format!("ch_{payload}"),
            binary: false,
            insertions: Some(1),
            deletions: Some(0),
            old_path: None,
            patch: Some(format!("@@ -1 +1 @@\n+\t{payload}\n")),
        }],
        summary: DiffSummary {
            files: 1,
            insertions: 1,
            deletions: 0,
        },
    };
    app.diff_target_label = format!("lbl_{payload}");
    app.files = FileListData {
        revision: String::new(),
        files: vec![format!("fl_{payload}")],
        conflicted: vec![],
    };
    app.blame = BlameData {
        revision: String::new(),
        path: format!("bp_{payload}"),
        lines: vec![BlameLine {
            line_number: 1,
            change_id: format!("bc_{payload}"),
            revision: String::new(),
            timestamp: String::new(),
            signer: format!("bs_{payload}"),
            provenance: None,
            origin_path: None,
            content: format!("\t{payload}"),
        }],
    };
    app.evolog = EvologData {
        revision: String::new(),
        entries: vec![EvologEntry {
            change_id: format!("ec_{payload}"),
            revision: format!("er_{payload}"),
            timestamp: format!("et_{payload}"),
            signer: format!("es_{payload}"),
            op_id: None,
            op_type: Some(format!("op_{payload}")),
            tags: vec![],
            description: format!("ed_{payload}"),
            predecessors: vec![],
            is_working_copy: true,
        }],
    };
    app.evolog_target = format!("etgt_{payload}");
    app.conflicts = ResolveListData {
        schema: String::new(),
        mode: String::new(),
        revision: String::new(),
        is_working_copy: true,
        conflicts: vec![ResolveConflict {
            path: format!("cp_{payload}"),
            kind: format!("ck_{payload}"),
            origin: Some(format!("co_{payload}")),
            multi_sided: true,
            modified_on_disk: true,
            hunk_count: Some(2),
            sides: vec![
                ResolveSideSummary {
                    role: format!("cr_{payload}"),
                    label: format!("cl_{payload}"),
                    kind: format!("csk_{payload}"),
                    detail: Some(format!("cd_{payload}")),
                },
                ResolveSideSummary {
                    role: "base".to_owned(),
                    label: format!("cb_{payload}"),
                    kind: "file".to_owned(),
                    detail: None,
                },
            ],
        }],
    };
    app.conflict_preview = Some(ResolveShowEntry {
        path: format!("cp_{payload}"),
        kind: format!("ck_{payload}"),
        origin: Some(format!("co_{payload}")),
        multi_sided: true,
        modified_on_disk: true,
        hunk_count: Some(2),
        hunks: Vec::new(),
        sides: vec![ResolveSideSummary {
            role: format!("cr_{payload}"),
            label: format!("cl_{payload}"),
            kind: format!("csk_{payload}"),
            detail: Some(format!("cd_{payload}")),
        }],
        preview: format!("<<<<<<< ours\n\t{payload}\n>>>>>>> theirs"),
    });
    app.agents = AgentListData {
        runs: vec![AgentRunSummary {
            run_id: format!("ar_{payload}"),
            workload: Some(format!("aw_{payload}")),
            status: format!("as_{payload}"),
            started_at: format!("ast_{payload}"),
            ended_at: Some(format!("ae_{payload}")),
            operations: 1,
            undone: false,
            duration_secs: None,
            description: None,
            command: None,
            exit_code: None,
        }],
    };
    app.agent_detail = Some(AgentShowData {
        run_id: format!("ar_{payload}"),
        workload: Some(format!("aw_{payload}")),
        status: format!("as_{payload}"),
        started_at: format!("ast_{payload}"),
        ended_at: Some(format!("ae_{payload}")),
        operations: 1,
        undone: false,
        changed_paths: vec![],
        changes: vec![AgentFileChange {
            path: format!("ap_{payload}"),
            action: format!("aa_{payload}"),
            added_lines: Some(1),
            removed_lines: Some(0),
            binary: false,
        }],
    });
    app.modal = Some(ActiveModal::Confirm(ConfirmModal {
        title: format!(" Title {payload} "),
        header: format!("Dry-Run Preview: ord undo --run ur_{payload}"),
        lines: vec![format!("  - [ua_{payload}] up_{payload}")],
        confirm_prompt: format!("Confirm {payload}"),
        scroll: 0,
        action: ConfirmAction::AgentUndo {
            run_id: format!("ur_{payload}"),
            plan: UndoPlanData {
                schema: String::new(),
                mode: String::new(),
                dry_run: true,
                noop: false,
                op_id: None,
                run_id: None,
                working_copy: None,
                plans: vec![UndoFilePlan {
                    path: format!("up_{payload}"),
                    action: format!("ua_{payload}"),
                }],
            },
        },
    }));
    app.verify = Some(VerifyData {
        operations: 1,
        signers: vec![VerifiedSigner {
            key_id: format!("vk_{payload}"),
            kind: format!("vt_{payload}"),
            label: Some(format!("vl_{payload}")),
            trusted: true,
            run: None,
        }],
        objects: 1,
        unknown_kind_objects: 0,
        warnings: vec![format!("vw_{payload}")],
    });
    app.proof_show = Some(ProofShowData {
        diagnostic_only: true,
        schema: Some(format!("ps_{payload}")),
        ids: Some(ProofIds {
            bundle_id: Some(format!("pb_{payload}")),
            proof_digest: None,
            change_id: Some(format!("pc_{payload}")),
        }),
    });
    app.rehearse = Some(RehearsePlanData {
        schema: String::new(),
        stage: format!("rs_{payload}"),
        complete: true,
        incomplete_reason: None,
        candidates: vec![RehearseCandidate {
            index: 0,
            source: String::new(),
            name: format!("rn_{payload}"),
            head: None,
            availability: String::new(),
            state: String::new(),
            reason: None,
        }],
        totals: RehearseTotals::default(),
        waves: Some(RehearseWavePlan {
            rule: String::new(),
            note: String::new(),
            real_conflict_waves: 1,
            file_overlap_waves: 0,
            waves: vec![RehearseWaveRow {
                wave: 1,
                members: vec![RehearseWavePlacement {
                    index: 0,
                    explanation: format!("re_{payload}"),
                }],
                verified: true,
            }],
            excluded: vec![RehearseExcluded {
                index: 0,
                state: format!("rx_{payload}"),
                reason: Some(format!("rr_{payload}")),
            }],
        }),
    });
    app.rehearse_error = Some(format!("rerr_{payload}"));

    // Render all tabs with undo modal open, then with undo modal closed and info banner.
    for tab in Tab::ALL {
        app.active_tab = tab;
        let screen = render_and_assert_safe(&app, 180, 40);
        assert!(
            screen.contains("\\x1b"),
            "expected escaped ESC on tab {tab:?}"
        );
        assert!(
            screen.contains("\\xe2\\x80\\xae"),
            "expected escaped RLO on tab {tab:?}"
        );
    }

    app.modal = None;
    app.rehearse = None;
    app.banner = Some(Banner {
        is_error: false,
        message: format!("info {payload}"),
        hint: None,
    });
    for tab in Tab::ALL {
        app.active_tab = tab;
        let screen = render_and_assert_safe(&app, 180, 40);
        assert!(
            screen.contains("\\x1b"),
            "expected escaped ESC on tab {tab:?} without modal"
        );
    }
}
