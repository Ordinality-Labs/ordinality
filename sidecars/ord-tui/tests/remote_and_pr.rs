//! Tests for remote sync (`git fetch`, `pull`, `git push`, `git sync`) and
//! pull request (`ord pr`) workflows in `ord-tui`.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::Terminal;

use ord_tui::app::{App, Tab, TabLoadState};
use ord_tui::client::OrdClient;
use ord_tui::modal::{ActiveModal, ConfirmAction, PickerAction};
use ord_tui::ui;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ctrl_key(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ord-tui-remote-pr-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn write_fake_ord_script(dir: &Path, body: &str) -> PathBuf {
    let script = dir.join("fake-ord.sh");
    fs::write(&script, format!("#!/bin/sh\nset -eu\n{body}\n")).expect("write fake ord");
    let mut perms = fs::metadata(&script).expect("stat").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script, perms).expect("chmod");
    script
}

fn render_at(app: &App, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("terminal");
    terminal
        .draw(|frame| ui::draw(frame, app))
        .expect("draw screen");
    let buf = terminal.backend().buffer();
    let mut out = String::new();
    for y in 0..height {
        for x in 0..width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn full_mock_ord_body(log_file: &Path) -> String {
    format!(
        r#"
echo "$@" >> "{}"
case "$*" in
  *" pr status --stack"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.status","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","trunk":"main","entries":[{{"position":1,"head_ref":"feat/a","base_ref":"main","is_current":true,"pr":{{"number":42,"title":"Add remote sync","state":"OPEN","draft":false,"url":"https://github.com/Ordinality-Labs/ordinality/pull/42"}},"checks":{{"total":3,"pass":3,"fail":0,"pending":0,"summary":"pass"}},"review_decision":"APPROVED","ready":true}}]}}}}'
    ;;
  *" pr status"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.status","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","branch":"feat/a","current_branch":{{"number":42,"title":"Add remote sync","state":"OPEN","head_ref":"feat/a","base_ref":"main","author":"alice","url":"https://github.com/Ordinality-Labs/ordinality/pull/42"}}}}}}'
    ;;
  *" status"*)
    echo '{{"schema":"ordinality.cli.v1","command":"status","ok":true,"data":{{"working_copy":"aaaa111122223333","working_copy_prefix":"aaaa1111","change_id":"cccc111122223333","change_prefix":"cccc1111","branches":["feat/a"],"changes":[],"warnings":[]}}}}'
    ;;
  *"git fetch"*)
    echo '{{"schema":"ordinality.cli.v1","command":"git.fetch","ok":true,"data":{{"remote":"origin","prune":true,"imported_commits":3,"parked_refs":[]}}}}'
    ;;
  *"pull --stack --dry-run"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pull","ok":true,"data":{{"remote":"origin","branch":"feat/a","upstream":"origin/main","action":"rebase_stack","stack_branches":["feat/a","feat/b"],"rebased_count":2,"dry_run":true}}}}'
    ;;
  *"pull --stack"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pull","ok":true,"data":{{"remote":"origin","branch":"feat/a","upstream":"origin/main","action":"rebased_stack","stack_branches":["feat/a","feat/b"],"rebased_count":2,"dry_run":false}}}}'
    ;;
  *"pull --dry-run"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pull","ok":true,"data":{{"remote":"origin","branch":"feat/a","upstream":"origin/main","action":"fast_forward","stack_branches":[],"rebased_count":0,"dry_run":true}}}}'
    ;;
  *" pull"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pull","ok":true,"data":{{"remote":"origin","branch":"feat/a","upstream":"origin/main","action":"fast_forwarded","stack_branches":[],"rebased_count":0,"dry_run":false}}}}'
    ;;
  *"git push"*"--dry-run"*)
    echo '{{"schema":"ordinality.cli.v1","command":"git.push","ok":true,"data":{{"remote":"origin","up_to_date":false,"exported_commits":2,"refspecs":["refs/heads/feat/a:refs/heads/feat/a"],"dry_run":true}}}}'
    ;;
  *"git push"*)
    echo '{{"schema":"ordinality.cli.v1","command":"git.push","ok":true,"data":{{"remote":"origin","up_to_date":false,"exported_commits":2,"refspecs":["refs/heads/feat/a:refs/heads/feat/a"],"dry_run":false}}}}'
    ;;
  *"git sync"*)
    echo '{{"schema":"ordinality.cli.v1","command":"git.sync","ok":true,"data":{{"changed":true,"imported_commits":1,"exported_commits":2,"updated_refs":[{{"action":"updated","name":"refs/heads/feat/a"}}],"parked_refs":[]}}}}'
    ;;
  *"pr list"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.list","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","requests":[{{"number":42,"title":"Add remote sync","state":"OPEN","head_ref":"feat/a","base_ref":"main","author":"alice","url":"https://github.com/Ordinality-Labs/ordinality/pull/42"}},{{"number":43,"title":"Stack follow-up","state":"OPEN","head_ref":"feat/b","base_ref":"feat/a","author":"bob","url":"https://github.com/Ordinality-Labs/ordinality/pull/43"}}]}}}}'
    ;;
  *"pr view"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.view","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","number":42,"title":"Add remote sync","state":"OPEN","draft":false,"author":"alice","head_ref":"feat/a","base_ref":"main","url":"https://github.com/Ordinality-Labs/ordinality/pull/42","body":"Implements remote sync and PR views."}}}}'
    ;;
  *"pr checks"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.checks","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","number":42,"checks":[{{"name":"ci / test","state":"SUCCESS","bucket":"pass","link":"https://ci.example/1"}}]}}}}'
    ;;
  *"pr comments"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.comments","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","number":42,"comments":[{{"author":"reviewer","body":"Looks great!","created_at":"2026-12-28T00:00:00Z"}}],"threads":[{{"path":"src/main.rs","line":10,"is_resolved":false,"comments":[{{"author":"reviewer","body":"Check edge case","created_at":"2026-12-28T00:01:00Z"}}]}}]}}}}'
    ;;
  *"pr check"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.check","ok":true,"data":{{"status":"ready","trunk":"main","branches":[{{"branch":"feat/a","ready":true,"issues":[]}}]}}}}'
    ;;
  *"pr sync --dry-run"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.sync","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","remote":"origin","trunk":"main","dry_run":true,"stack_branches":[{{"head_ref":"feat/a","base_ref":"main"}}],"pruned_branches":[],"rebased_branches":[],"pushed_branches":[],"retargeted":[]}}}}'
    ;;
  *"pr sync"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.sync","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","remote":"origin","trunk":"main","dry_run":false,"stack_branches":[{{"head_ref":"feat/a","base_ref":"main"}}],"pruned_branches":[],"rebased_branches":["feat/a"],"pushed_branches":["feat/a"],"retargeted":[]}}}}'
    ;;
  *"pr create"*"--dry-run"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.create","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","dry_run":true,"pushed_branches":["feat/a"],"requests":[{{"number":0,"action":"create","head_ref":"feat/a","base_ref":"main","title":"My PR"}}]}}}}'
    ;;
  *"pr create"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.create","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","dry_run":false,"pushed_branches":["feat/a"],"requests":[{{"number":44,"action":"created","head_ref":"feat/a","base_ref":"main","title":"My PR"}}]}}}}'
    ;;
  *"pr checkout"*"--dry-run"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.checkout","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","number":42,"dry_run":true,"command":["git","fetch","origin","pull/42/head"]}}}}'
    ;;
  *"pr checkout"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.checkout","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","number":42,"dry_run":false,"command":["git","fetch","origin","pull/42/head"]}}}}'
    ;;
  *"pr ready"*"--dry-run"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.ready","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","number":42,"undo":true,"dry_run":true,"command":["gh","pr","ready","42","--undo"]}}}}'
    ;;
  *"pr ready"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.ready","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","number":42,"undo":true,"dry_run":false,"command":["gh","pr","ready","42","--undo"]}}}}'
    ;;
  *)
    echo '{{"schema":"ordinality.cli.v1","command":"unknown","ok":false,"error":{{"kind":"unknown_command","message":"unexpected command","hint":"check mock"}}}}'
    exit 1
    ;;
esac
"#,
        log_file.display()
    )
}

#[test]
fn pull_requests_tab_is_offline_by_default_and_opt_in_loads_forge_data() {
    let dir = temp_dir("opt-in");
    let log_file = dir.join("calls.log");
    let script = write_fake_ord_script(&dir, &full_mock_ord_body(&log_file));
    let client = OrdClient::new(script, dir.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    // Switching to Tab::PullRequests must NOT trigger any forge calls.
    app.handle_key(key(KeyCode::Char('9')));
    assert_eq!(app.active_tab, Tab::PullRequests);
    assert!(app.wait_for_idle(Duration::from_secs(2)));
    assert!(!app.pr_loaded_from_forge);
    let log_before = fs::read_to_string(&log_file).unwrap_or_default();
    assert!(
        !log_before.contains("pr status") && !log_before.contains("pr list"),
        "expected zero forge calls before pressing `r`, got:\n{log_before}"
    );

    // Offline placeholder should be rendered cleanly.
    let offline_screen = render_at(&app, 100, 30);
    assert!(offline_screen.contains("Offline by default"));

    // Pressing `K` runs offline `ord pr check --stack`.
    app.handle_key(key(KeyCode::Char('K')));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert!(app.pr_check_report.is_some());

    // Pressing `r` explicitly fetches PR status, stack, and open PRs from forge.
    app.handle_key(key(KeyCode::Char('r')));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert!(app.pr_loaded_from_forge);
    assert_eq!(app.visible_prs().len(), 2);
    assert!(app.pr_stack.is_some());

    // Pressing Enter loads PR details, CI checks, and review comments.
    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert_eq!(app.pr_detail.as_ref().map(|d| d.number), Some(42));
    assert_eq!(app.pr_checks.as_ref().map(|c| c.checks.len()), Some(1));
    assert_eq!(app.pr_comments.as_ref().map(|c| c.threads.len()), Some(1));

    // Render full detail view and verify key fields appear.
    let loaded_screen = render_at(&app, 120, 40);
    assert!(loaded_screen.contains("#42"));
    assert!(loaded_screen.contains("Add remote sync"));
    assert!(loaded_screen.contains("Stack Status"));
    assert!(loaded_screen.contains("ci / test"));
    assert!(loaded_screen.contains("Looks great!"));
    assert!(loaded_screen.contains("src/main.rs:10"));

    // Verify 80x24 narrow-width rendering keeps all 9 tabs visible including 9:PRs.
    let narrow_screen = render_at(&app, 80, 24);
    for label in [
        "1:Status", "2:Log", "3:Diff", "4:Blame", "5:Evo", "6:Conf", "7:Agents", "8:Proof", "9:PRs",
    ] {
        assert!(
            narrow_screen.contains(label),
            "expected tab {label:?} to be visible at 80x24:\n{narrow_screen}"
        );
    }

    app.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn remote_sync_and_pr_mutations_use_dry_run_confirmation_and_invalidate_local_tabs() {
    let dir = temp_dir("mutations");
    let log_file = dir.join("calls.log");
    let script = write_fake_ord_script(&dir, &full_mock_ord_body(&log_file));
    let client = OrdClient::new(script, dir.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    // 1. `F` executes `ord git fetch --prune`
    app.handle_key(key(KeyCode::Char('F')));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert!(app
        .banner
        .as_ref()
        .is_some_and(|b| !b.is_error && b.message.contains("fetched origin")));

    // 2. `p` opens pull picker -> select stack -> dry-run confirm modal -> `y` executes pull --stack
    app.handle_key(key(KeyCode::Char('p')));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::Picker(ref p)) if p.action == PickerAction::PullMode
    ));
    app.handle_key(key(KeyCode::Down));
    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::Confirm(ref c)) if matches!(c.action, ConfirmAction::Pull { stack: true })
    ));
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert!(app
        .banner
        .as_ref()
        .is_some_and(|b| !b.is_error && b.message.contains("pulled feat/a")));
    assert_eq!(app.tab_states[Tab::Log.index()], TabLoadState::Dirty);

    // 3. `P` opens push picker -> Enter -> dry-run confirm -> `y` executes push
    app.handle_key(key(KeyCode::Char('P')));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::Picker(ref p)) if p.action == PickerAction::PushMode
    ));
    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::Confirm(ref c))
            if matches!(c.action, ConfirmAction::GitPush { force_with_lease: false })
    ));
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert!(app
        .banner
        .as_ref()
        .is_some_and(|b| !b.is_error && b.message.contains("pushed to 'origin'")));

    // 4. `Y` executes `ord git sync`
    app.handle_key(key(KeyCode::Char('Y')));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert!(app
        .banner
        .as_ref()
        .is_some_and(|b| !b.is_error && b.message.contains("git sync complete")));

    // 5. Switch to Tab::PullRequests, load PRs, and verify guarded `y` (sync), `o` (checkout),
    //    `N` (create), `M` (ready/draft).
    app.handle_key(key(KeyCode::Char('9')));
    app.handle_key(key(KeyCode::Char('r')));
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    // `y` -> pr sync dry-run -> confirm
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::Confirm(ref c)) if matches!(c.action, ConfirmAction::PrSync)
    ));
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    // `o` -> pr checkout dry-run -> confirm
    app.handle_key(key(KeyCode::Char('o')));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::Confirm(ref c)) if matches!(c.action, ConfirmAction::PrCheckout { number: 42 })
    ));
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    // `N` -> pr create picker -> title prompt -> dry-run -> confirm
    app.handle_key(key(KeyCode::Char('N')));
    app.handle_key(key(KeyCode::Enter));
    for ch in "My PR".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::Confirm(ref c)) if matches!(c.action, ConfirmAction::PrCreate { .. })
    ));
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    // `M` -> pr ready dry-run -> confirm
    app.handle_key(key(KeyCode::Char('M')));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::Confirm(ref c)) if matches!(c.action, ConfirmAction::PrReady { number: 42, .. })
    ));
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    app.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn esc_cancels_in_flight_remote_subprocess_cleanly() {
    let dir = temp_dir("cancel");
    let script = write_fake_ord_script(
        &dir,
        r#"
case "$*" in
  *" status"*)
    echo '{"schema":"ordinality.cli.v1","command":"status","ok":true,"data":{"working_copy":"aaaa","working_copy_prefix":"aaaa","change_id":"cccc","change_prefix":"cccc","branches":["main"],"changes":[],"warnings":[]}}'
    ;;
  *"git fetch"*)
    sleep 30
    ;;
esac
"#,
    );
    let client = OrdClient::new(script, dir.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    app.handle_key(key(KeyCode::Char('F')));
    assert!(app.has_in_flight_remote());

    let start = Instant::now();
    app.handle_key(key(KeyCode::Esc));
    assert!(!app.has_in_flight_remote());
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "cancellation should return immediately"
    );
    assert!(app
        .banner
        .as_ref()
        .is_some_and(|b| !b.is_error && b.message.contains("cancelled")));

    app.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn structured_forge_error_kind_and_hint_render_in_footer() {
    let dir = temp_dir("error");
    let script = write_fake_ord_script(
        &dir,
        r#"
case "$*" in
  *"pr status"*|*"pr list"*)
    echo '{"schema":"ordinality.cli.v1","command":"pr.status","ok":false,"error":{"kind":"forge_auth_required","message":"GitHub CLI is not authenticated","hint":"Run `gh auth login` to authenticate"}}'
    exit 1
    ;;
  *" status"*)
    echo '{"schema":"ordinality.cli.v1","command":"status","ok":true,"data":{"working_copy":"aaaa","working_copy_prefix":"aaaa","change_id":"cccc","change_prefix":"cccc","branches":["main"],"changes":[],"warnings":[]}}'
    ;;
esac
"#,
    );
    let client = OrdClient::new(script, dir.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    app.handle_key(key(KeyCode::Char('9')));
    app.handle_key(key(KeyCode::Char('r')));
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    let banner = app.banner.as_ref().expect("expected error banner");
    assert!(banner.is_error);
    assert!(banner.message.contains("forge_auth_required"));
    assert_eq!(
        banner.hint.as_deref(),
        Some("Run `gh auth login` to authenticate")
    );

    let screen = render_at(&app, 100, 24);
    assert!(screen.contains("forge_auth_required"));
    assert!(screen.contains("gh auth login"));

    app.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn git_menu_routes_to_canonical_remote_workflows_and_cancels_on_esc_and_ctrl_x() {
    let dir = temp_dir("git-menu-parity");
    let log_file = dir.join("calls.log");
    let script = write_fake_ord_script(&dir, &full_mock_ord_body(&log_file));
    let client = OrdClient::new(script, dir.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    // `y` -> Fetch (index 1) runs `ord git fetch --prune` via canonical handler.
    app.handle_key(key(KeyCode::Char('y')));
    app.handle_key(key(KeyCode::Down));
    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert!(app
        .banner
        .as_ref()
        .is_some_and(|b| !b.is_error && b.message.contains("fetched origin")));
    let log_after_fetch = fs::read_to_string(&log_file).unwrap_or_default();
    assert!(
        log_after_fetch.contains("git fetch --prune"),
        "expected `y` -> Fetch to pass `--prune`, got:\n{log_after_fetch}"
    );

    // `y` -> Pull (index 2) opens canonical PullMode picker (same as `p`).
    app.handle_key(key(KeyCode::Char('y')));
    app.handle_key(key(KeyCode::Down));
    app.handle_key(key(KeyCode::Down));
    app.handle_key(key(KeyCode::Enter));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::Picker(ref p)) if p.action == PickerAction::PullMode
    ));
    app.handle_key(key(KeyCode::Esc));

    // `y` -> Push (index 3) opens canonical PushMode picker (same as `P`).
    app.handle_key(key(KeyCode::Char('y')));
    for _ in 0..3 {
        app.handle_key(key(KeyCode::Down));
    }
    app.handle_key(key(KeyCode::Enter));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::Picker(ref p)) if p.action == PickerAction::PushMode
    ));
    app.handle_key(key(KeyCode::Esc));

    // `y` -> Sync (index 0) runs canonical `ord git sync`.
    app.handle_key(key(KeyCode::Char('y')));
    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert!(app
        .banner
        .as_ref()
        .is_some_and(|b| !b.is_error && b.message.contains("git sync complete")));

    app.shutdown();
    let _ = fs::remove_dir_all(&dir);

    // Verify Ctrl+x cancels `F` (direct shortcut) and Esc cancels `y`-menu fetch.
    let cancel_dir = temp_dir("git-menu-cancel");
    let cancel_script = write_fake_ord_script(
        &cancel_dir,
        r#"
case "$*" in
  *" status"*)
    echo '{"schema":"ordinality.cli.v1","command":"status","ok":true,"data":{"working_copy":"aaaa","working_copy_prefix":"aaaa","change_id":"cccc","change_prefix":"cccc","branches":["main"],"changes":[],"warnings":[]}}'
    ;;
  *"git fetch"*|*"git sync"*)
    sleep 30
    ;;
esac
"#,
    );
    let cancel_client = OrdClient::new(cancel_script, cancel_dir.clone(), "5s".to_owned());
    let mut cancel_app = App::new(cancel_client, None);
    assert!(cancel_app.wait_for_idle(Duration::from_secs(5)));

    // Start via direct `F`, cancel via `Ctrl+x`.
    cancel_app.handle_key(key(KeyCode::Char('F')));
    assert!(cancel_app.has_in_flight_remote());
    cancel_app.handle_key(ctrl_key('x'));
    assert!(!cancel_app.has_in_flight_remote());
    assert!(cancel_app
        .banner
        .as_ref()
        .is_some_and(|b| !b.is_error && b.message.contains("cancelled")));

    // Start via `y` menu -> Sync, cancel via `Esc`.
    cancel_app.handle_key(key(KeyCode::Char('y')));
    cancel_app.handle_key(key(KeyCode::Enter));
    assert!(cancel_app.has_in_flight_remote());
    cancel_app.handle_key(key(KeyCode::Esc));
    assert!(!cancel_app.has_in_flight_remote());
    assert!(cancel_app
        .banner
        .as_ref()
        .is_some_and(|b| !b.is_error && b.message.contains("cancelled")));

    cancel_app.shutdown();
    let _ = fs::remove_dir_all(&cancel_dir);
}

#[test]
fn pull_requests_footer_is_tab_aware_and_fits_80_columns() {
    let dir = temp_dir("pr-footer");
    let log_file = dir.join("calls.log");
    let script = write_fake_ord_script(&dir, &full_mock_ord_body(&log_file));
    let client = OrdClient::new(script, dir.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    app.banner = None;

    // On Tab::PullRequests, footer shows PR meanings for `y` and `M` and never shows
    // shadowed global `Remote/Git` or `Ops` labels.
    app.handle_key(key(KeyCode::Char('9')));
    assert_eq!(app.active_tab, Tab::PullRequests);
    app.banner = None;

    let wide = render_at(&app, 120, 24);
    let wide_footer: String = wide.lines().rev().take(3).collect::<Vec<_>>().join("\n");
    assert!(
        wide_footer.contains("y:Sync"),
        "wide PR footer missing y:Sync:\n{wide_footer}"
    );
    assert!(
        wide_footer.contains("M:Ready"),
        "wide PR footer missing M:Ready:\n{wide_footer}"
    );
    assert!(
        !wide_footer.contains("Remote/Git") && !wide_footer.contains("Ops"),
        "PR footer must not advertise shadowed global labels:\n{wide_footer}"
    );

    let narrow = render_at(&app, 80, 24);
    let narrow_footer: String = narrow.lines().rev().take(3).collect::<Vec<_>>().join("\n");
    assert!(
        narrow_footer.contains("y:Sync"),
        "80-col PR footer missing y:Sync:\n{narrow_footer}"
    );
    assert!(
        narrow_footer.contains("M:Rdy"),
        "80-col PR footer missing M:Rdy:\n{narrow_footer}"
    );
    assert!(
        narrow_footer.contains("?:Help"),
        "80-col PR footer truncated ?:Help:\n{narrow_footer}"
    );
    assert!(
        narrow_footer.contains("q:Quit"),
        "80-col PR footer truncated q:Quit:\n{narrow_footer}"
    );
    assert!(
        !narrow_footer.contains("Remote/Git") && !narrow_footer.contains("Ops"),
        "80-col PR footer must not advertise shadowed global labels:\n{narrow_footer}"
    );

    // Status tab at 80 columns also keeps core navigation keys without truncation.
    app.handle_key(key(KeyCode::Char('1')));
    app.banner = None;
    let status_narrow = render_at(&app, 80, 24);
    let status_footer: String = status_narrow
        .lines()
        .rev()
        .take(3)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        status_footer.contains("?:Help") && status_footer.contains("q:Quit"),
        "80-col Status footer truncated core keys:\n{status_footer}"
    );

    app.shutdown();
    let _ = fs::remove_dir_all(&dir);
}
