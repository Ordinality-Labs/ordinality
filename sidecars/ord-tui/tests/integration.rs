//! End-to-end integration tests for `ord-tui` against a real `.ord` repository.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use ord_tui::app::{App, Tab};
use ord_tui::client::OrdClient;
use ord_tui::ui;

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

fn render_to_string(app: &App) -> String {
    let backend = TestBackend::new(120, 32);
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

#[test]
fn tui_renders_live_repo_and_handles_dry_run_first_agent_undo() {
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

    // 1. Status tab renders working-copy Change ID and modified file
    assert!(!app.status.working_copy.is_empty());
    let status_screen = render_to_string(&app);
    assert!(status_screen.contains("Ordinality TUI"));
    assert!(status_screen.contains("hello.txt"));

    // 2. Log tab renders revision graph and initial commit
    app.active_tab = Tab::Log;
    let log_screen = render_to_string(&app);
    assert!(log_screen.contains("initial commit"));

    // 3. Diff tab renders unified diff hunks
    app.active_tab = Tab::Diff;
    let diff_screen = render_to_string(&app);
    assert!(diff_screen.contains("hello.txt"));

    // 4. Blame tab renders per-line Change IDs and content (and navigates across files)
    app.active_tab = Tab::Blame;
    let blame_screen_0 = render_to_string(&app);
    assert!(blame_screen_0.contains("agent change"));
    app.handle_key(KeyEvent::new(KeyCode::Char('j'), KeyModifiers::NONE));
    let blame_screen_1 = render_to_string(&app);
    assert!(blame_screen_1.contains("line one"));

    // 5. Evolog tab renders evolution entries
    app.active_tab = Tab::Evolog;
    let evolog_screen = render_to_string(&app);
    assert!(evolog_screen.contains("Evolution Log"));

    // 6. Conflicts tab renders clean state
    app.active_tab = Tab::Conflicts;
    let conflicts_screen = render_to_string(&app);
    assert!(conflicts_screen.contains("No active conflicts"));

    // 7. Agents tab lists demo-agent and supports dry-run-first undo
    app.active_tab = Tab::Agents;
    assert_eq!(app.agents.runs.len(), 1);
    let agents_screen = render_to_string(&app);
    assert!(agents_screen.contains("demo-agent"));

    // Press 'u' to open dry-run preview modal (no mutation yet)
    app.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::NONE));
    assert!(app.undo_modal.is_some());
    let modal_screen = render_to_string(&app);
    assert!(modal_screen.contains("Dry-Run Preview"));
    assert!(modal_screen.contains("agent_note.txt"));
    assert!(repo.join("agent_note.txt").exists());

    // Press 'n' to cancel — file must remain untouched
    app.handle_key(KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE));
    assert!(app.undo_modal.is_none());
    assert!(repo.join("agent_note.txt").exists());

    // Press 'u' then 'y' to confirm undo
    app.handle_key(KeyEvent::new(KeyCode::Char('u'), KeyModifiers::NONE));
    app.handle_key(KeyEvent::new(KeyCode::Char('y'), KeyModifiers::NONE));
    assert!(app.undo_modal.is_none());
    assert!(
        !repo.join("agent_note.txt").exists(),
        "agent_note.txt should be removed after confirmed undo"
    );

    // 8. Proof & Waves tab renders offline verification PASS
    app.active_tab = Tab::ProofAndWaves;
    let proof_screen = render_to_string(&app);
    assert!(proof_screen.contains("Offline Repository Verification: PASS"));

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn tui_surfaces_structured_error_hint_for_non_repository() {
    let ord = ord_binary();
    let empty_dir = std::env::temp_dir().join(format!("ord-tui-nonrepo-{}", std::process::id()));
    let _ = fs::remove_dir_all(&empty_dir);
    fs::create_dir_all(&empty_dir).expect("create empty dir");

    let client = OrdClient::new(ord, empty_dir.clone(), "5s".to_owned());
    let app = App::new(client, None);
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
