//! Integration tests for Pull Request detail sub-views (Overview / Diff / Threads),
//! lazy `ord pr diff` fetching, inline thread cursor selection, and dry-run
//! review, thread reply, thread resolve/unresolve, and merge modals.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use crossterm::event::KeyCode;

use crate::common::input::{ctrl, key};
use crate::common::process::write_executable;
use crate::common::render::render_at;
use ord_tui::app::{App, PaneFocus, Tab};
use ord_tui::client::OrdClient;
use ord_tui::modal::{ActiveModal, ConfirmAction, PickerAction, PromptAction};
use ord_tui::model_remote::{
    PrDetailView, PrMergeParams, PrReplyParams, PrResolveThreadParams, PrReviewParams,
};
use ord_tui::worker::{CancelSlot, RequestKind};

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ord-tui-pr-review-{name}-{}-{}",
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
    write_executable(&script, &format!("#!/bin/sh\nset -eu\n{body}\n"));
    script
}

fn type_str(app: &mut App, text: &str) {
    for ch in text.chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
}

fn review_mock_ord_body(log_file: &Path) -> String {
    format!(
        r#"
echo "$@" >> "{}"
case "$*" in
  *" pr status --stack"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.status","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","trunk":"main","entries":[{{"position":1,"head_ref":"feat/a","base_ref":"main","is_current":true,"pr":{{"number":42,"title":"Add PR review modals","state":"OPEN","draft":false,"url":"https://github.com/Ordinality-Labs/ordinality/pull/42"}},"checks":{{"total":2,"pass":2,"fail":0,"pending":0,"summary":"pass"}},"review_decision":"REVIEW_REQUIRED","ready":true}}]}}}}'
    ;;
  *" pr status"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.status","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","branch":"feat/a","current_branch":{{"number":42,"title":"Add PR review modals","state":"OPEN","head_ref":"feat/a","base_ref":"main","author":"alice","url":"https://github.com/Ordinality-Labs/ordinality/pull/42"}}}}}}'
    ;;
  *" status"*)
    echo '{{"schema":"ordinality.cli.v1","command":"status","ok":true,"data":{{"working_copy":"aaaa111122223333","working_copy_prefix":"aaaa1111","change_id":"cccc111122223333","change_prefix":"cccc1111","branches":["feat/a"],"changes":[],"warnings":[]}}}}'
    ;;
  *"pr list"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.list","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","requests":[{{"number":42,"title":"Add PR review modals","state":"OPEN","head_ref":"feat/a","base_ref":"main","author":"alice","url":"https://github.com/Ordinality-Labs/ordinality/pull/42"}}]}}}}'
    ;;
  *"pr view"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.view","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","number":42,"title":"Add PR review modals","state":"OPEN","draft":false,"author":"alice","head_ref":"feat/a","base_ref":"main","url":"https://github.com/Ordinality-Labs/ordinality/pull/42","body":"Implements tabbed PR views and dry-run review modals."}}}}'
    ;;
  *"pr checks"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.checks","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","number":42,"checks":[{{"name":"ci / test","state":"SUCCESS","bucket":"pass","link":"https://ci.example/1"}}]}}}}'
    ;;
  *"pr comments"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.comments","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","number":42,"comments":[{{"author":"reviewer","body":"Looks promising!","created_at":"2026-12-28T00:00:00Z"}}],"threads":[{{"id":"th_1","path":"src/lib.rs","line":12,"resolved":false,"comments":[{{"id":"c_1","author":"reviewer","body":"Handle empty body","created_at":"2026-12-28T00:01:00Z"}}]}},{{"id":"th_2","path":"src/ui_pr.rs","line":88,"resolved":true,"comments":[{{"id":"c_2","author":"bob","body":"Sanitize patch lines","created_at":"2026-12-28T00:02:00Z"}}]}}]}}}}'
    ;;
  *"pr diff"*)
    printf '%s\n' '{{"schema":"ordinality.cli.v1","command":"pr.diff","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","number":42,"diff":"diff --git a/src/lib.rs b/src/lib.rs\n--- a/src/lib.rs\n+++ b/src/lib.rs\n@@ -1,3 +1,4 @@\n fn main() {{\n-    println!(\"old\");\n+    println!(\"new\u001b[31m\u202e\");\n }}\n"}}}}'
    ;;
  *"pr review"*"--dry-run"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.review","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","number":42,"action":"request-changes","dry_run":true,"comment_count":0,"command":["gh","pr","review","42","--request-changes","--body","Please add tests"]}}}}'
    ;;
  *"pr review"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.review","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","number":42,"action":"request-changes","dry_run":false,"comment_count":0,"command":["gh","pr","review","42","--request-changes","--body","Please add tests"]}}}}'
    ;;
  *"pr reply"*"--dry-run"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.reply","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","number":42,"thread_id":"th_2","dry_run":true,"command":["gh","api","graphql","-F","threadId=th_2"]}}}}'
    ;;
  *"pr reply"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.reply","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","number":42,"thread_id":"th_2","dry_run":false,"command":["gh","api","graphql","-F","threadId=th_2"]}}}}'
    ;;
  *"pr resolve-thread"*"--undo"*"--dry-run"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.resolve_thread","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","number":42,"thread_id":"th_2","resolved":false,"dry_run":true,"command":["gh","api","graphql","-f","query=unresolveReviewThread"]}}}}'
    ;;
  *"pr resolve-thread"*"--undo"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.resolve_thread","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","number":42,"thread_id":"th_2","resolved":false,"dry_run":false,"command":["gh","api","graphql","-f","query=unresolveReviewThread"]}}}}'
    ;;
  *"pr resolve-thread"*"--dry-run"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.resolve_thread","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","number":42,"thread_id":"th_1","resolved":true,"dry_run":true,"command":["gh","api","graphql","-f","query=resolveReviewThread"]}}}}'
    ;;
  *"pr resolve-thread"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.resolve_thread","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","number":42,"thread_id":"th_1","resolved":true,"dry_run":false,"command":["gh","api","graphql","-f","query=resolveReviewThread"]}}}}'
    ;;
  *"pr merge"*"--dry-run"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.merge","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","number":42,"method":"squash","delete_branch":true,"auto":false,"queue":false,"dry_run":true,"command":["gh","pr","merge","42","--squash","--delete-branch"]}}}}'
    ;;
  *"pr merge"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.merge","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","number":42,"method":"squash","delete_branch":true,"auto":false,"queue":false,"dry_run":false,"outcome":"merged","command":["gh","pr","merge","42","--squash","--delete-branch"]}}}}'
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

fn load_pr_tab(app: &mut App) {
    app.handle_key(key(KeyCode::Char('9')));
    assert_eq!(app.active_tab, Tab::PullRequests);
    app.handle_key(key(KeyCode::Char('r')));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
}

#[test]
fn pr_diff_subview_fetches_lazily_keeps_no_diff_on_view_and_supports_layout_and_wrap() {
    let dir = temp_dir("diff-lazy");
    let log_file = dir.join("calls.log");
    let script = write_fake_ord_script(&dir, &review_mock_ord_body(&log_file));
    let client = OrdClient::new(script, dir.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    load_pr_tab(&mut app);

    // Overview is active by default; `ord pr view --no-diff` was called, and `ord pr diff` was NOT called yet.
    assert_eq!(app.pr_detail_view, PrDetailView::Overview);
    let log_before = fs::read_to_string(&log_file).expect("read log");
    assert!(
        log_before.contains("pr view 42 --no-diff"),
        "expected --no-diff on pr view:\n{log_before}"
    );
    assert!(
        !log_before.contains("pr diff 42"),
        "pr diff must not be fetched eagerly on Overview:\n{log_before}"
    );

    // Pressing `d` switches to the Diff sub-view and lazily runs `ord pr diff 42`.
    app.handle_key(key(KeyCode::Char('d')));
    assert_eq!(app.pr_detail_view, PrDetailView::Diff);
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    let log_after = fs::read_to_string(&log_file).expect("read log");
    assert!(
        log_after.contains("pr diff 42"),
        "expected lazy pr diff 42 fetch:\n{log_after}"
    );
    assert!(app.pr_diff.as_ref().is_some_and(|d| d.number == 42));

    let screen = render_at(&app, 140, 30);
    assert!(
        screen.contains("[Diff"),
        "Diff sub-tab header missing:\n{screen}"
    );
    assert!(
        screen.contains("src/lib.rs"),
        "Diff file header missing:\n{screen}"
    );
    assert!(
        !screen.contains('\u{001b}') && !screen.contains('\u{202e}'),
        "untrusted ANSI/bidi sequences must be sanitized in PR diff:\n{screen}"
    );

    // Toggle layout (`v`) and wrap (`W`) on Tab::PullRequests.
    let initial_layout = app.diff_layout;
    app.handle_key(key(KeyCode::Char('v')));
    assert_ne!(app.diff_layout, initial_layout);
    let split_screen = render_at(&app, 150, 30);
    assert!(
        split_screen.contains("[Diff: Split]"),
        "Split diff label missing:\n{split_screen}"
    );

    let initial_wrap = app.wrap_code;
    app.handle_key(key(KeyCode::Char('W')));
    assert_ne!(app.wrap_code, initial_wrap);

    // Cycling with `s` steps Diff -> Threads -> Overview.
    app.handle_key(key(KeyCode::Char('s')));
    assert_eq!(app.pr_detail_view, PrDetailView::Threads);
    app.handle_key(key(KeyCode::Char('s')));
    assert_eq!(app.pr_detail_view, PrDetailView::Overview);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pr_threads_subview_cursor_selection_reply_and_resolve_unresolve_refresh() {
    let dir = temp_dir("threads");
    let log_file = dir.join("calls.log");
    let script = write_fake_ord_script(&dir, &review_mock_ord_body(&log_file));
    let client = OrdClient::new(script, dir.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    load_pr_tab(&mut app);

    // Verify thread IDs and comment IDs were parsed from `ord pr comments --json`.
    let comments = app.pr_comments.as_ref().expect("pr comments loaded");
    assert_eq!(comments.threads.len(), 2);
    assert_eq!(comments.threads[0].id.as_deref(), Some("th_1"));
    assert_eq!(comments.threads[0].comments[0].id.as_deref(), Some("c_1"));
    assert_eq!(comments.threads[1].id.as_deref(), Some("th_2"));
    assert!(comments.threads[1].resolved);

    // Switch to Threads sub-view (`t`) and focus the right pane (`Tab`).
    app.handle_key(key(KeyCode::Char('t')));
    assert_eq!(app.pr_detail_view, PrDetailView::Threads);
    app.handle_key(key(KeyCode::Tab));
    assert_eq!(app.focused_pane, PaneFocus::Right);
    assert_eq!(app.pr_thread_selected, 0);

    // Move cursor to thread #2 (`th_2`, already resolved).
    app.handle_key(key(KeyCode::Char('j')));
    assert_eq!(app.pr_thread_selected, 1);

    let threads_screen = render_at(&app, 140, 30);
    assert!(
        threads_screen.contains("[Threads"),
        "Threads sub-tab header missing:\n{threads_screen}"
    );
    assert!(
        threads_screen.contains("src/ui_pr.rs:88") && threads_screen.contains("resolved"),
        "second thread details missing:\n{threads_screen}"
    );

    // Reply (`a`) to selected thread `th_2` -> TextPromptModal -> --dry-run ConfirmModal -> execute -> refresh.
    app.handle_key(key(KeyCode::Char('a')));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::TextPrompt(ref p)) if matches!(p.action, PromptAction::PrReplyBody { number: 42, ref thread_id } if thread_id == "th_2")
    ));
    type_str(&mut app, "Fixed in latest commit");
    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::Confirm(ref c)) if matches!(c.action, ConfirmAction::PrReply(ref p) if p.number == 42 && p.thread_id == "th_2")
    ));

    let calls_before_confirm = fs::read_to_string(&log_file)
        .expect("read log")
        .lines()
        .count();
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert!(app.modal.is_none());

    let log_after_reply = fs::read_to_string(&log_file).expect("read log");
    assert!(log_after_reply
        .contains("pr reply 42 --thread th_2 --body Fixed in latest commit --dry-run"));
    assert!(
        log_after_reply.contains("pr reply 42 --thread th_2 --body Fixed in latest commit\n")
            || log_after_reply.lines().any(|l| l
                .contains("pr reply 42 --thread th_2 --body Fixed in latest commit")
                && !l.contains("--dry-run"))
    );
    assert!(
        log_after_reply.lines().count() > calls_before_confirm + 1,
        "expected post-mutation PR refresh calls after reply:\n{log_after_reply}"
    );

    // Resolve/Unresolve (`x`) on resolved thread `th_2` sends `--undo`.
    app.handle_key(key(KeyCode::Char('x')));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::Confirm(ref c)) if matches!(c.action, ConfirmAction::PrResolveThread(ref p) if p.thread_id == "th_2" && p.undo)
    ));
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    // Move back up (`k`) to unresolved thread `th_1` and press `x` -> no `--undo`.
    app.handle_key(key(KeyCode::Char('k')));
    assert_eq!(app.pr_thread_selected, 0);
    app.handle_key(key(KeyCode::Char('x')));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::Confirm(ref c)) if matches!(c.action, ConfirmAction::PrResolveThread(ref p) if p.thread_id == "th_1" && !p.undo)
    ));
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    let final_log = fs::read_to_string(&log_file).expect("read log");
    assert!(final_log.contains("pr resolve-thread 42 --thread th_2 --undo --dry-run"));
    assert!(final_log.contains("pr resolve-thread 42 --thread th_1 --dry-run"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pr_review_and_merge_modals_preview_dry_run_execute_and_refresh() {
    let dir = temp_dir("review-merge");
    let log_file = dir.join("calls.log");
    let script = write_fake_ord_script(&dir, &review_mock_ord_body(&log_file));
    let client = OrdClient::new(script, dir.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    load_pr_tab(&mut app);

    // 1) Review flow (`R`): Verdict picker -> Request changes -> Body prompt -> Dry-run confirm -> Execute.
    app.handle_key(key(KeyCode::Char('R')));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::Picker(ref p)) if matches!(p.action, PickerAction::PrReviewVerdict { number: 42 })
    ));
    // Move to "Request changes" (index 1) and submit.
    app.handle_key(key(KeyCode::Char('j')));
    app.handle_key(key(KeyCode::Enter));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::TextPrompt(ref p)) if matches!(p.action, PromptAction::PrReviewBody { number: 42, ref action } if action == "request-changes")
    ));

    // Empty body for RequestChanges is rejected cleanly without running CLI.
    app.handle_key(key(KeyCode::Enter));
    assert!(app.modal.is_none());
    assert!(app
        .banner
        .as_ref()
        .is_some_and(|b| b.message.contains("body is required")));

    // Re-open review modal, pick Request changes, enter body, submit.
    app.handle_key(key(KeyCode::Char('R')));
    app.handle_key(key(KeyCode::Char('j')));
    app.handle_key(key(KeyCode::Enter));
    type_str(&mut app, "Please add tests");
    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::Confirm(ref c)) if matches!(c.action, ConfirmAction::PrReview(ref p) if p.number == 42 && p.action == "request-changes")
    ));
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert!(app.modal.is_none());

    // 2) Merge flow (`m`): Merge mode picker -> Squash + delete branch -> Dry-run confirm -> Execute.
    app.handle_key(key(KeyCode::Char('m')));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::Picker(ref p)) if matches!(p.action, PickerAction::PrMergeMode { number: 42 })
    ));
    // Item 3 is "Squash and merge (delete branch)".
    app.handle_key(key(KeyCode::Char('j')));
    app.handle_key(key(KeyCode::Char('j')));
    app.handle_key(key(KeyCode::Char('j')));
    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::Confirm(ref c)) if matches!(c.action, ConfirmAction::PrMerge(ref p) if p.number == 42 && p.method == "squash" && p.delete_branch)
    ));
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert!(app.modal.is_none());

    let log = fs::read_to_string(&log_file).expect("read log");
    assert!(log.contains("pr review 42 --request-changes --body Please add tests --dry-run"));
    assert!(log.lines().any(|l| l
        .contains("pr review 42 --request-changes --body Please add tests")
        && !l.contains("--dry-run")));
    assert!(log.contains("pr merge 42 --squash --delete-branch --dry-run"));
    assert!(log
        .lines()
        .any(|l| l.contains("pr merge 42 --squash --delete-branch") && !l.contains("--dry-run")));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn forge_capability_error_surfaces_cleanly_in_status_bar() {
    let dir = temp_dir("capability-err");
    let log_file = dir.join("calls.log");
    let body = format!(
        r#"
echo "$@" >> "{}"
case "$*" in
  *" pr status --stack"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.status","ok":true,"data":{{"forge":"gitlab","repo":"org/repo","trunk":"main","entries":[{{"position":1,"head_ref":"feat/a","base_ref":"main","is_current":true,"pr":{{"number":42,"title":"GitLab MR","state":"OPEN","draft":false}},"ready":true}}]}}}}'
    ;;
  *" pr status"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.status","ok":true,"data":{{"forge":"gitlab","repo":"org/repo","branch":"feat/a"}}}}'
    ;;
  *" status"*)
    echo '{{"schema":"ordinality.cli.v1","command":"status","ok":true,"data":{{"working_copy":"aaaa","working_copy_prefix":"aaaa","change_id":"cccc","change_prefix":"cccc","branches":["feat/a"],"changes":[],"warnings":[]}}}}'
    ;;
  *"pr list"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.list","ok":true,"data":{{"forge":"gitlab","repo":"org/repo","requests":[{{"number":42,"title":"GitLab MR","state":"OPEN","head_ref":"feat/a","base_ref":"main"}}]}} }}'
    ;;
  *"pr view"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.view","ok":true,"data":{{"forge":"gitlab","repo":"org/repo","number":42,"title":"GitLab MR","state":"OPEN"}}}}'
    ;;
  *"pr checks"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.checks","ok":true,"data":{{"forge":"gitlab","repo":"org/repo","number":42,"checks":[]}}}}'
    ;;
  *"pr comments"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.comments","ok":true,"data":{{"forge":"gitlab","repo":"org/repo","number":42,"comments":[],"threads":[{{"id":"th_gl_1","path":"src/main.rs","line":5,"resolved":false,"comments":[{{"author":"alice","body":"Check"}}]}}]}}}}'
    ;;
  *"pr resolve-thread"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.resolve_thread","ok":false,"error":{{"kind":"capability_unsupported","message":"Forge gitlab does not support thread resolution","hint":"Resolve threads in the GitLab web UI"}}}}'
    exit 1
    ;;
  *)
    echo '{{"schema":"ordinality.cli.v1","command":"unknown","ok":false,"error":{{"kind":"unknown_command","message":"unexpected"}}}}'
    exit 1
    ;;
esac
"#,
        log_file.display()
    );
    let script = write_fake_ord_script(&dir, &body);
    let client = OrdClient::new(script, dir.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    load_pr_tab(&mut app);
    app.handle_key(key(KeyCode::Char('t')));
    app.handle_key(key(KeyCode::Char('x')));
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    assert!(app.modal.is_none());
    let banner = app.banner.as_ref().expect("capability error surfaced");
    assert!(banner.is_error, "expected error banner: {banner:?}");
    let err = &banner.message;
    assert!(err.contains("capability_unsupported"), "{err}");
    assert!(err.contains("does not support thread resolution"), "{err}");
    assert!(
        banner
            .hint
            .as_deref()
            .is_some_and(|h| h.contains("GitLab web UI")),
        "expected hint in banner: {banner:?}"
    );

    let screen = render_at(&app, 140, 24);
    assert!(screen.contains("capability_unsupported"), "{screen}");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn esc_cancels_in_flight_pr_diff_and_cancel_slots_isolate_review_mutations() {
    // 1) Verify CancelSlot isolation for all 5 new RequestKind variants.
    assert_eq!(
        RequestKind::PrDiff { number: 42 }.cancel_slot(),
        CancelSlot::PrDiff
    );
    let review_params = PrReviewParams {
        number: 42,
        action: "approve".to_owned(),
        body: None,
    };
    assert_eq!(
        RequestKind::PrReview {
            params: review_params.clone(),
            dry_run: true,
        }
        .cancel_slot(),
        CancelSlot::PrAction
    );
    assert_eq!(
        RequestKind::PrReview {
            params: review_params,
            dry_run: false,
        }
        .cancel_slot(),
        CancelSlot::WriteMutation
    );
    let reply_params = PrReplyParams {
        number: 42,
        thread_id: "th_1".to_owned(),
        body: "Done".to_owned(),
    };
    assert_eq!(
        RequestKind::PrReply {
            params: reply_params.clone(),
            dry_run: true,
        }
        .cancel_slot(),
        CancelSlot::PrAction
    );
    assert_eq!(
        RequestKind::PrReply {
            params: reply_params,
            dry_run: false,
        }
        .cancel_slot(),
        CancelSlot::WriteMutation
    );
    let resolve_params = PrResolveThreadParams {
        number: 42,
        thread_id: "th_1".to_owned(),
        undo: false,
    };
    assert_eq!(
        RequestKind::PrResolveThread {
            params: resolve_params.clone(),
            dry_run: true,
        }
        .cancel_slot(),
        CancelSlot::PrAction
    );
    assert_eq!(
        RequestKind::PrResolveThread {
            params: resolve_params,
            dry_run: false,
        }
        .cancel_slot(),
        CancelSlot::WriteMutation
    );
    let merge_params = PrMergeParams {
        number: 42,
        method: "squash".to_owned(),
        delete_branch: true,
        auto: false,
        queue: false,
    };
    assert_eq!(
        RequestKind::PrMerge {
            params: merge_params.clone(),
            dry_run: true,
        }
        .cancel_slot(),
        CancelSlot::PrAction
    );
    assert_eq!(
        RequestKind::PrMerge {
            params: merge_params,
            dry_run: false,
        }
        .cancel_slot(),
        CancelSlot::WriteMutation
    );

    // 2) Verify `Esc` cancels a slow in-flight `ord pr diff` cleanly.
    let dir = temp_dir("cancel-diff");
    let body = r#"
case "$*" in
  *" status"*)
    echo '{"schema":"ordinality.cli.v1","command":"status","ok":true,"data":{"working_copy":"aaaa","working_copy_prefix":"aaaa","change_id":"cccc","change_prefix":"cccc","branches":["feat/a"],"changes":[],"warnings":[]}}'
    ;;
  *"pr status --stack"*)
    echo '{"schema":"ordinality.cli.v1","command":"pr.status","ok":true,"data":{"forge":"github","repo":"org/repo","trunk":"main","entries":[{"position":1,"head_ref":"feat/a","base_ref":"main","is_current":true,"pr":{"number":42,"title":"Slow diff","state":"OPEN","draft":false},"ready":true}]}}'
    ;;
  *"pr status"*)
    echo '{"schema":"ordinality.cli.v1","command":"pr.status","ok":true,"data":{"forge":"github","repo":"org/repo","branch":"feat/a"}}'
    ;;
  *"pr list"*)
    echo '{"schema":"ordinality.cli.v1","command":"pr.list","ok":true,"data":{"forge":"github","repo":"org/repo","requests":[{"number":42,"title":"Slow diff","state":"OPEN","head_ref":"feat/a","base_ref":"main"}]}}'
    ;;
  *"pr diff"*)
    sleep 10
    ;;
  *)
    echo '{"schema":"ordinality.cli.v1","command":"ok","ok":true,"data":{}}'
    ;;
esac
"#;
    let script = write_fake_ord_script(&dir, body);
    let client = OrdClient::new(script, dir.clone(), "20s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    app.handle_key(key(KeyCode::Char('9')));
    app.handle_key(key(KeyCode::Char('r')));
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    // Trigger slow `ord pr diff 42` via `d`.
    app.handle_key(key(KeyCode::Char('d')));
    assert!(app.has_in_flight_remote());

    let started = Instant::now();
    app.handle_key(key(KeyCode::Esc));
    assert!(app.wait_for_idle(Duration::from_secs(3)));
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "Esc should cancel in-flight pr diff promptly"
    );
    assert!(
        app.banner
            .as_ref()
            .is_some_and(|b| b.message.to_ascii_lowercase().contains("cancel")),
        "expected cancellation banner, got: {:?}",
        app.banner
    );

    // 3) Verify new actions appear in Command Palette on Tab::PullRequests.
    app.handle_key(ctrl('p'));
    let palette_screen = render_at(&app, 140, 30);
    assert!(palette_screen.contains("PR: View Diff"), "{palette_screen}");
    assert!(
        palette_screen.contains("PR: Submit Review"),
        "{palette_screen}"
    );
    assert!(
        palette_screen.contains("PR: Merge Pull Request"),
        "{palette_screen}"
    );

    let _ = fs::remove_dir_all(&dir);
}
