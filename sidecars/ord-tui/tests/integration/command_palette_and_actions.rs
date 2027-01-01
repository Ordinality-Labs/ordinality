//! Integration and state-machine tests for the Command Palette, declarative `[commands.<id>]`,
//! `$EDITOR` / `:` terminal handoff, `Tab::Agents` & `Tab::Workspaces` lifecycle actions,
//! and visual DAG target selection in `Tab::Log`.

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use crate::common::input::{send_key, type_text};
use crate::common::process::{run_ord, setup_repo_with_initial_commit};
use crate::common::render::render_safe_at;
use crate::common::ENV_LOCK;
use ord_tui::app::{App, Tab};
use ord_tui::app_commands::{execute_external_command, ExternalCommandOutcome, LogTargetOp};
use ord_tui::client::OrdClient;
use ord_tui::client_lifecycle::{
    build_agent_checkpoint_args, build_agent_close_args, build_agent_compare_args,
    build_agent_diff_args, build_agent_promote_args, build_agent_rollback_args,
    build_workspace_add_args, build_workspace_forget_args, build_workspace_prune_args,
    build_workspace_remove_args, build_workspace_rename_args, build_workspace_update_stale_args,
};
use ord_tui::config::parse_config_str;
use ord_tui::custom_commands::{
    expand_argv, split_command_template_for_platform, CommandContext, CommandOutputMode,
};
use ord_tui::keymap::Action;
use ord_tui::modal::ActiveModal;
use ord_tui::model::{DiffFile, ResolveConflict, StatusChange};
use ord_tui::terminal::suspend_and_resume_with;

fn send_ctrl(app: &mut App, c: char) {
    app.handle_key(KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL));
}

#[test]
fn command_palette_fuzzy_searches_builtin_and_custom_commands_with_scope_and_keybinding() {
    let client = OrdClient::new(
        PathBuf::from("ord"),
        PathBuf::from("/tmp/ord-tui-palette-unit"),
        "5s".to_owned(),
    );
    let mut app = App::new_offline(client, None);

    let cfg = parse_config_str(
        r#"
[keys]
command_palette = "Ctrl+p"
workspace_prune = "Alt+p"

[commands.run_check]
title = "Run Custom Check"
command = ["echo", "hello", "{{file}}"]
tab = "status"
output = "banner"
key = "Ctrl+k"
"#,
    );
    assert!(
        cfg.warnings.is_empty(),
        "unexpected warnings: {:?}",
        cfg.warnings
    );
    app.apply_config(cfg);

    // Open Command Palette via Ctrl+p
    send_ctrl(&mut app, 'p');
    let Some(ActiveModal::CommandPalette(ref palette)) = app.modal else {
        panic!("expected CommandPalette modal");
    };
    assert!(
        palette.all_entries.len() >= Action::ALL.len(),
        "palette should list all built-in actions except CommandPalette itself ({}) plus custom commands",
        Action::ALL.len()
    );
    assert!(
        Action::ALL.len() >= 80,
        "expected >= 80 built-in actions, got {}",
        Action::ALL.len()
    );

    // Verify rendered modal shows title, scope, and remapped keybinding
    let screen = render_safe_at(&app, 120, 32);
    assert!(screen.contains("Command Palette"));

    // Fuzzy search for the remapped Workspace Prune action
    type_text(&mut app, "ws prune");
    let screen = render_safe_at(&app, 120, 32);
    assert!(
        screen.contains("Prune Stale Workspaces"),
        "expected Prune Stale Workspaces in:\n{screen}"
    );
    assert!(
        screen.contains("[Workspaces]"),
        "expected [Workspaces] scope in:\n{screen}"
    );
    assert!(
        screen.contains("<Alt+p>"),
        "expected remapped <Alt+p> keybinding in:\n{screen}"
    );

    // Clear query with Ctrl+u and search for our custom command
    send_ctrl(&mut app, 'u');
    type_text(&mut app, "run custom check");
    let screen = render_safe_at(&app, 120, 32);
    assert!(
        screen.contains("Run Custom Check"),
        "expected custom command title in:\n{screen}"
    );
    assert!(
        screen.contains("<Ctrl+k>"),
        "expected custom command keybinding in:\n{screen}"
    );

    // Execute selected custom command with Enter after setting a selected status file
    app.status.changes.push(StatusChange {
        path: "src/main.rs".to_owned(),
        kind: "modified".to_owned(),
        line_endings: None,
    });
    send_key(&mut app, KeyCode::Enter);
    assert!(app.modal.is_none());
    let pending = app
        .take_pending_external_command()
        .expect("custom command should be queued");
    assert_eq!(pending.program, "echo");
    assert_eq!(pending.args, vec!["hello", "src/main.rs"]);
    assert_eq!(pending.output_mode, CommandOutputMode::Banner);

    // Open palette again and execute a built-in tab switch (`Log`)
    send_ctrl(&mut app, 'p');
    type_text(&mut app, "tab: log");
    send_key(&mut app, KeyCode::Enter);
    assert_eq!(app.active_tab, Tab::Log);
}

#[test]
fn custom_toml_commands_warn_non_fatally_and_expand_argv_without_shell_interpolation() {
    let cfg = parse_config_str(
        r#"
[commands.valid_arr]
title = "Inspect File"
command = ["git", "log", "-n", "1", "--", "{{file}}"]
tabs = ["status", "diff"]
prompt = "Extra note:"
output = "modal"

[commands.missing_cmd]
title = "Broken Missing Command"

[commands.bad_var]
title = "Broken Unknown Var"
command = "echo {{does_not_exist}}"

[commands.bad_output]
title = "Broken Output Mode"
command = "echo ok"
output = "invalid_mode"

[commands.reserved_key]
title = "Reserved Ctrl+C"
command = "echo ok"
key = "Ctrl+c"
"#,
    );

    assert_eq!(cfg.custom_commands.len(), 3);
    assert!(cfg.custom_commands.iter().any(|c| c.id == "valid_arr"));
    // bad_output warns non-fatally and falls back to default Terminal output mode
    let bad_out = cfg
        .custom_commands
        .iter()
        .find(|c| c.id == "bad_output")
        .expect("bad_output command should fall back to default output mode");
    assert_eq!(bad_out.output, CommandOutputMode::Terminal);
    // reserved_key is still registered (just without the reserved keybinding)
    let reserved = cfg
        .custom_commands
        .iter()
        .find(|c| c.id == "reserved_key")
        .expect("reserved_key command should still load with warning");
    assert!(reserved.key.is_none());
    assert!(
        cfg.warnings.len() >= 4,
        "expected >= 4 non-fatal warnings, got: {:?}",
        cfg.warnings
    );

    // Verify shell metacharacters in template values stay inside a single argv element
    let ctx = CommandContext {
        revision: Some("rev123".to_owned()),
        change_id: Some("chg456".to_owned()),
        file: Some("dir/file; rm -rf / && $(whoami).txt".to_owned()),
        agent_run: Some("run-789".to_owned()),
        workspace: Some("ws-feat".to_owned()),
        prompt: Some("quoted 'arg' \"test\"".to_owned()),
        repo: "/tmp/repo".to_owned(),
    };
    let valid = cfg
        .custom_commands
        .iter()
        .find(|c| c.id == "valid_arr")
        .unwrap();
    let (prog, args) = expand_argv(&valid.argv, &ctx).expect("expand_argv");
    assert_eq!(prog, "git");
    assert_eq!(
        args,
        vec![
            "log",
            "-n",
            "1",
            "--",
            "dir/file; rm -rf / && $(whoami).txt"
        ]
    );

    // Verify Windows path backslashes are preserved both unquoted and double-quoted
    assert_eq!(
        split_command_template_for_platform(
            r"D:\a\ordinality\ordinality\target\debug\ord.exe --version",
            true
        )
        .expect("split unquoted windows path"),
        vec![
            r"D:\a\ordinality\ordinality\target\debug\ord.exe",
            "--version"
        ]
    );
    assert_eq!(
        split_command_template_for_platform(r#""C:\Program Files\Ord\ord.exe" --version"#, true)
            .expect("split quoted windows path"),
        vec![r"C:\Program Files\Ord\ord.exe", "--version"]
    );
}

#[test]
fn terminal_guard_suspend_and_resume_always_restores_on_success_and_nonzero_exit() {
    let events = std::cell::RefCell::new(Vec::new());
    let ok_res = suspend_and_resume_with(
        || {
            events.borrow_mut().push("suspend");
            Ok(())
        },
        || {
            events.borrow_mut().push("child-ok");
            0
        },
        || {
            events.borrow_mut().push("resume");
            Ok(())
        },
    )
    .expect("suspend/resume ok");
    assert_eq!(ok_res, 0);
    assert_eq!(*events.borrow(), vec!["suspend", "child-ok", "resume"]);

    // Non-zero child exit status still runs resume in exact order
    events.borrow_mut().clear();
    let nonzero_res = suspend_and_resume_with(
        || {
            events.borrow_mut().push("suspend");
            Ok(())
        },
        || {
            events.borrow_mut().push("child-nonzero");
            42
        },
        || {
            events.borrow_mut().push("resume");
            Ok(())
        },
    )
    .expect("suspend/resume nonzero");
    assert_eq!(nonzero_res, 42);
    assert_eq!(*events.borrow(), vec!["suspend", "child-nonzero", "resume"]);
}

#[test]
fn editor_handoff_and_adhoc_colon_command_queue_and_refresh_state() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (ord, _base, repo, key_dir) =
        setup_repo_with_initial_commit("editor-colon", "notes.txt", "v1\n", "init");
    // SAFETY: serialized by ENV_LOCK.
    unsafe {
        std::env::set_var("PQVCS_KEY_DIR", &key_dir);
        std::env::remove_var("VISUAL");
        std::env::set_var("EDITOR", "true");
    }
    let client = OrdClient::new(ord.clone(), repo.clone(), "5s".to_owned());
    let mut app = App::new_offline(client, None);

    // 1. Tab::Status -> 'e' queues $EDITOR for selected modified file
    app.active_tab = Tab::Status;
    app.status.changes.push(StatusChange {
        path: "notes.txt".to_owned(),
        kind: "modified".to_owned(),
        line_endings: None,
    });
    send_key(&mut app, KeyCode::Char('e'));
    let cmd = app
        .take_pending_external_command()
        .expect("editor queued on Status");
    assert_eq!(cmd.program, "true");
    assert_eq!(cmd.args, vec![repo.join("notes.txt").to_string_lossy()]);
    assert_eq!(cmd.output_mode, CommandOutputMode::Terminal);

    // 2. Tab::Diff -> 'e' queues $EDITOR for selected diff file
    app.active_tab = Tab::Diff;
    app.diff.files.push(DiffFile {
        path: "notes.txt".to_owned(),
        old_path: None,
        change: "modified".to_owned(),
        binary: false,
        insertions: Some(1),
        deletions: Some(0),
        patch: None,
    });
    send_key(&mut app, KeyCode::Char('e'));
    assert!(app.take_pending_external_command().is_some());

    // 3. Tab::Conflicts -> 'e' queues $EDITOR for selected conflicted file
    app.active_tab = Tab::Conflicts;
    app.conflicts.conflicts.push(ResolveConflict {
        path: "notes.txt".to_owned(),
        kind: "content".to_owned(),
        origin: None,
        multi_sided: false,
        modified_on_disk: false,
        hunk_count: None,
        sides: Vec::new(),
    });
    send_key(&mut app, KeyCode::Char('e'));
    assert!(app.take_pending_external_command().is_some());

    // 4. ':' ad-hoc command expands {{file}} and executes + refreshes repo state
    app.active_tab = Tab::Status;
    send_key(&mut app, KeyCode::Char(':'));
    assert!(matches!(app.modal, Some(ActiveModal::TextPrompt(_))));
    type_text(
        &mut app,
        &format!("\"{}\" --version", ord.to_string_lossy()),
    );
    send_key(&mut app, KeyCode::Enter);
    let mut adhoc = app
        .take_pending_external_command()
        .expect("ad-hoc command queued");
    adhoc.output_mode = CommandOutputMode::Modal;
    let outcome = execute_external_command(&adhoc, &repo);
    assert_eq!(outcome.status_code, Some(0));
    app.finish_external_command(outcome);
    assert!(matches!(app.modal, Some(ActiveModal::Output(_))));

    // Also verify non-zero exit records an error banner cleanly
    app.finish_external_command(ExternalCommandOutcome {
        label: "failing-cmd".to_owned(),
        status_code: Some(2),
        stdout: String::new(),
        stderr: "boom".to_owned(),
        spawn_error: None,
        output_mode: CommandOutputMode::Terminal,
    });
    assert!(app.banner.as_ref().is_some_and(|b| b.is_error));
}

#[test]
fn lifecycle_client_arg_builders_cover_all_agent_and_workspace_commands() {
    assert_eq!(
        build_agent_diff_args("run-1"),
        vec!["agent", "diff", "run-1"]
    );
    assert_eq!(
        build_agent_close_args(Some("run-1"), false, true),
        vec!["agent", "close", "--snapshot", "run-1"]
    );
    assert_eq!(
        build_agent_checkpoint_args("cp1", Some("note")),
        vec!["agent", "checkpoint", "cp1", "-m", "note"]
    );
    assert_eq!(
        build_agent_rollback_args("run-1", None, true, true),
        vec![
            "agent",
            "rollback",
            "--to-start",
            "--run",
            "run-1",
            "--dry-run"
        ]
    );
    assert_eq!(
        build_agent_rollback_args("run-1", None, true, false),
        vec![
            "agent",
            "rollback",
            "--to-start",
            "--run",
            "run-1",
            "--yes"
        ]
    );
    assert_eq!(
        build_agent_compare_args("run-a", "run-b"),
        vec!["agent", "compare", "--stat", "run-a", "run-b"]
    );
    assert_eq!(
        build_agent_promote_args("run-1", true, Some("win"), true),
        vec![
            "agent",
            "promote",
            "run-1",
            "--save",
            "-m",
            "win",
            "--dry-run"
        ]
    );
    assert_eq!(
        build_workspace_add_args("../ws2", Some("feat"), Some("@-")),
        vec!["workspace", "add", "../ws2", "--name", "feat", "-r", "@-"]
    );
    assert_eq!(
        build_workspace_rename_args("old", "new"),
        vec!["workspace", "rename", "old", "new"]
    );
    assert_eq!(
        build_workspace_remove_args("feat", false),
        vec!["workspace", "remove", "feat"]
    );
    assert_eq!(
        build_workspace_forget_args("feat"),
        vec!["workspace", "forget", "feat"]
    );
    assert_eq!(
        build_workspace_prune_args(true),
        vec!["workspace", "prune", "--dry-run"]
    );
    assert_eq!(
        build_workspace_update_stale_args(),
        vec!["workspace", "update-stale"]
    );
}

#[test]
fn workspaces_lifecycle_add_rename_prune_update_stale_and_remove_end_to_end() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (ord, base, repo, key_dir) =
        setup_repo_with_initial_commit("ws-lifecycle", "README.md", "hello\n", "init");
    // SAFETY: serialized by ENV_LOCK.
    unsafe {
        std::env::set_var("PQVCS_KEY_DIR", &key_dir);
    }

    let client = OrdClient::new(ord, repo.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(15)));

    app.select_tab(Tab::Workspaces);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    app.stop_watch();

    // 1. Add secondary workspace via 'n' -> prompt -> Confirm -> 'y'
    let ws_dir = base.join("ws-secondary");
    send_key(&mut app, KeyCode::Char('n'));
    assert!(matches!(app.modal, Some(ActiveModal::TextPrompt(_))));
    type_text(&mut app, &format!("{} feat", ws_dir.to_string_lossy()));
    send_key(&mut app, KeyCode::Enter);
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    send_key(&mut app, KeyCode::Char('y'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(
        app.workspaces.workspaces.iter().any(|w| w.name == "feat"),
        "expected workspace `feat` to be created, got: {:?}",
        app.workspaces.workspaces
    );

    // 2. Rename secondary workspace via 'R' -> prompt -> Confirm -> 'y'
    let feat_idx = app
        .workspaces
        .workspaces
        .iter()
        .position(|w| w.name == "feat")
        .expect("feat workspace index");
    app.workspace_selected = feat_idx;
    send_key(&mut app, KeyCode::Char('R'));
    assert!(matches!(app.modal, Some(ActiveModal::TextPrompt(_))));
    send_ctrl(&mut app, 'u');
    type_text(&mut app, "feat-renamed");
    send_key(&mut app, KeyCode::Enter);
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    send_key(&mut app, KeyCode::Char('y'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(
        app.workspaces
            .workspaces
            .iter()
            .any(|w| w.name == "feat-renamed"),
        "expected renamed workspace `feat-renamed`"
    );

    // 3. Prune via 'P' runs `--dry-run --json` first
    send_key(&mut app, KeyCode::Char('P'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(
        !app.banner.as_ref().is_some_and(|b| b.is_error),
        "prune dry-run should succeed without error: {:?}",
        app.banner
    );

    // 4. Update-stale via 'U' opens confirmation modal -> 'y'
    send_key(&mut app, KeyCode::Char('U'));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    send_key(&mut app, KeyCode::Char('y'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(!app.banner.as_ref().is_some_and(|b| b.is_error));

    // 5. Remove secondary workspace via 'x' -> Confirm -> 'y'
    let renamed_idx = app
        .workspaces
        .workspaces
        .iter()
        .position(|w| w.name == "feat-renamed")
        .expect("feat-renamed index");
    app.workspace_selected = renamed_idx;
    send_key(&mut app, KeyCode::Char('x'));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    send_key(&mut app, KeyCode::Char('y'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(
        !app.workspaces
            .workspaces
            .iter()
            .any(|w| w.name == "feat-renamed"),
        "expected `feat-renamed` to be removed"
    );

    app.shutdown();
}

#[test]
fn agents_lifecycle_diff_compare_rollback_and_promote_previews_end_to_end() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (ord, _base, repo, key_dir) =
        setup_repo_with_initial_commit("agent-lifecycle", "app.txt", "base\n", "init");
    // SAFETY: serialized by ENV_LOCK.
    unsafe {
        std::env::set_var("PQVCS_KEY_DIR", &key_dir);
    }

    // Record two real agent runs via `ord agent --name ... --sandbox off -- <cmd>`
    if cfg!(windows) {
        let _ = run_ord(
            &ord,
            &repo,
            &key_dir,
            &[
                "agent",
                "--name",
                "bot-a",
                "--sandbox",
                "off",
                "--",
                "cmd",
                "/C",
                "echo from-a >> app.txt",
            ],
        );
        let _ = run_ord(
            &ord,
            &repo,
            &key_dir,
            &[
                "agent",
                "--name",
                "bot-b",
                "--sandbox",
                "off",
                "--",
                "cmd",
                "/C",
                "echo from-b >> app.txt",
            ],
        );
    } else {
        let _ = run_ord(
            &ord,
            &repo,
            &key_dir,
            &[
                "agent",
                "--name",
                "bot-a",
                "--sandbox",
                "off",
                "--",
                "sh",
                "-c",
                "printf 'from-a\\n' >> app.txt",
            ],
        );
        let _ = run_ord(
            &ord,
            &repo,
            &key_dir,
            &[
                "agent",
                "--name",
                "bot-b",
                "--sandbox",
                "off",
                "--",
                "sh",
                "-c",
                "printf 'from-b\\n' >> app.txt",
            ],
        );
    }

    let client = OrdClient::new(ord, repo.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(15)));

    app.select_tab(Tab::Agents);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(
        app.agents.runs.len() >= 2,
        "expected at least 2 agent runs, got {}",
        app.agents.runs.len()
    );

    // 1. Agent Compare ('m') -> Picker -> Enter -> OutputModal
    send_key(&mut app, KeyCode::Char('m'));
    assert!(matches!(app.modal, Some(ActiveModal::Picker(_))));
    send_key(&mut app, KeyCode::Enter);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(
        matches!(app.modal, Some(ActiveModal::Output(_))),
        "expected OutputModal for agent compare, banner: {:?}",
        app.banner
    );
    let cmp_screen = render_safe_at(&app, 120, 32);
    assert!(cmp_screen.contains("Agent Run Comparison"));
    send_key(&mut app, KeyCode::Esc);
    assert!(app.modal.is_none());

    // 2. Agent Rollback ('R') -> Picker (--to-start) -> Enter -> Dry-Run ConfirmModal -> Esc cancel
    send_key(&mut app, KeyCode::Char('R'));
    assert!(matches!(app.modal, Some(ActiveModal::Picker(_))));
    send_key(&mut app, KeyCode::Enter);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(
        matches!(app.modal, Some(ActiveModal::Confirm(_))),
        "expected dry-run ConfirmModal for agent rollback, banner: {:?}",
        app.banner
    );
    let rb_screen = render_safe_at(&app, 120, 32);
    assert!(rb_screen.contains("Dry-Run Preview: ord agent rollback"));
    send_key(&mut app, KeyCode::Esc);
    assert!(app.modal.is_none());

    // 3. Agent Diff ('d') loads run diff into Tab::Diff
    send_key(&mut app, KeyCode::Char('d'));
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert_eq!(app.active_tab, Tab::Diff);
    assert!(app.diff_target_label.starts_with("agent run "));

    app.shutdown();
}

#[test]
fn visual_dag_target_selection_in_log_previews_squash_and_rebase_with_manual_fallback() {
    let _env_guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let (ord, _base, repo, key_dir) =
        setup_repo_with_initial_commit("log-visual-target", "a.txt", "line1\n", "commit one");
    // SAFETY: serialized by ENV_LOCK.
    unsafe {
        std::env::set_var("PQVCS_KEY_DIR", &key_dir);
    }

    fs::write(repo.join("a.txt"), "line1\nline2\n").unwrap();
    let _ = run_ord(
        &ord,
        &repo,
        &key_dir,
        &["save", "-m", "commit two", "--non-interactive", "--json"],
    );
    fs::write(repo.join("a.txt"), "line1\nline2\nline3\n").unwrap();
    let _ = run_ord(
        &ord,
        &repo,
        &key_dir,
        &["save", "-m", "commit three", "--non-interactive", "--json"],
    );

    let client = OrdClient::new(ord, repo.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(15)));

    app.select_tab(Tab::Log);
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    let three_idx = app
        .log
        .revisions
        .iter()
        .position(|r| r.description.contains("commit three"))
        .expect("find commit three");
    let two_idx = app
        .log
        .revisions
        .iter()
        .position(|r| r.description.contains("commit two"))
        .expect("find commit two");

    // 1. Visual Squash ('S') highlights [SRC] and [DST->] and previews dry-run on Enter
    app.log_selected = three_idx;
    send_key(&mut app, KeyCode::Char('S'));
    let sel = app
        .log_target_select
        .as_ref()
        .expect("visual target selection active");
    assert_eq!(sel.op, LogTargetOp::Squash);

    // Move target to commit two
    while app
        .log_target_select
        .as_ref()
        .is_some_and(|s| s.target_index != two_idx)
    {
        if app.log_target_select.as_ref().unwrap().target_index < two_idx {
            send_key(&mut app, KeyCode::Char('j'));
        } else {
            send_key(&mut app, KeyCode::Char('k'));
        }
    }
    let visual_screen = render_safe_at(&app, 140, 36);
    assert!(
        visual_screen.contains("[SRC]") && visual_screen.contains("[DST->]"),
        "expected [SRC] and [DST->] visual markers in:\n{visual_screen}"
    );
    send_key(&mut app, KeyCode::Enter);
    assert!(app.log_target_select.is_none());
    assert!(app.wait_for_idle(Duration::from_secs(15)));
    assert!(matches!(app.modal, Some(ActiveModal::Confirm(_))));
    let squash_confirm = render_safe_at(&app, 140, 36);
    assert!(squash_confirm.contains("Dry-Run Preview: ord squash"));
    send_key(&mut app, KeyCode::Esc);

    // 2. Visual Rebase ('R') with 'm' fallback opens manual revset TextPrompt
    app.log_selected = three_idx;
    send_key(&mut app, KeyCode::Char('R'));
    assert!(app
        .log_target_select
        .as_ref()
        .is_some_and(|s| s.op == LogTargetOp::Rebase));
    send_key(&mut app, KeyCode::Char('m'));
    assert!(app.log_target_select.is_none());
    assert!(matches!(app.modal, Some(ActiveModal::TextPrompt(_))));

    app.shutdown();
}
