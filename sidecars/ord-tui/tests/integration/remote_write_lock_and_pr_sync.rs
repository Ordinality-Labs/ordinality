//! Unit and integration tests for unified remote/PR write locking,
//! CancelSlot isolation, PR selection clearing + UI mismatch guards,
//! and unloaded draft PR ready-toggle resolution.

#[cfg(unix)]
use std::fs;
#[cfg(unix)]
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::time::Duration;

use crossterm::event::KeyCode;

use crate::common::input::key;
use crate::common::process::dummy_client;
#[cfg(unix)]
use crate::common::process::{is_process_alive, wait_for_pid_file, write_executable};
use crate::common::render::render_at;
use ord_tui::app::{App, Tab};
use ord_tui::client::ClientError;
#[cfg(unix)]
use ord_tui::client::OrdClient;
use ord_tui::modal::{ActiveModal, ConfirmAction, ConfirmModal};
use ord_tui::model::EnvelopeError;
use ord_tui::model_remote::{
    PrCheckItem, PrChecksData, PrCommentsData, PrListData, PrSummary, PrTopLevelComment, PrViewData,
};
#[cfg(unix)]
use ord_tui::model_remote::{PrStackEntry, PrStackPrInfo, PrStackStatusData};
use ord_tui::worker::{CancelSlot, RequestKind, WorkerPayload, WorkerResponse};

#[test]
fn request_kind_cancel_slots_isolate_remote_and_pr_writes_from_reads_and_dry_runs() {
    // Non-dry-run remote and PR writes MUST use CancelSlot::WriteMutation.
    let write_kinds = [
        RequestKind::GitColocate,
        RequestKind::GitSync,
        RequestKind::Pull {
            stack: false,
            dry_run: false,
        },
        RequestKind::Pull {
            stack: true,
            dry_run: false,
        },
        RequestKind::GitPush {
            dry_run: false,
            force_with_lease: false,
        },
        RequestKind::GitPush {
            dry_run: false,
            force_with_lease: true,
        },
        RequestKind::PrSync { dry_run: false },
        RequestKind::PrCreate {
            title: None,
            stack: false,
            draft: false,
            push: true,
            dry_run: false,
        },
        RequestKind::PrCheckout {
            number: 42,
            dry_run: false,
        },
        RequestKind::PrReady {
            number: 42,
            undo: false,
            dry_run: false,
        },
    ];
    for kind in write_kinds {
        assert_eq!(
            kind.cancel_slot(),
            CancelSlot::WriteMutation,
            "expected WriteMutation slot for {kind:?}"
        );
    }

    // Read-only GitFetch and remote dry-run previews MUST stay on CancelSlot::RemoteSync.
    assert_eq!(
        RequestKind::GitFetch { prune: true }.cancel_slot(),
        CancelSlot::RemoteSync
    );
    assert_eq!(
        RequestKind::Pull {
            stack: false,
            dry_run: true
        }
        .cancel_slot(),
        CancelSlot::RemoteSync
    );
    assert_eq!(
        RequestKind::GitPush {
            dry_run: true,
            force_with_lease: false
        }
        .cancel_slot(),
        CancelSlot::RemoteSync
    );

    // PR dry-run previews MUST stay on CancelSlot::PrAction.
    assert_eq!(
        RequestKind::PrSync { dry_run: true }.cancel_slot(),
        CancelSlot::PrAction
    );
    assert_eq!(
        RequestKind::PrCreate {
            title: None,
            stack: false,
            draft: false,
            push: true,
            dry_run: true
        }
        .cancel_slot(),
        CancelSlot::PrAction
    );
    assert_eq!(
        RequestKind::PrCheckout {
            number: 42,
            dry_run: true
        }
        .cancel_slot(),
        CancelSlot::PrAction
    );
    assert_eq!(
        RequestKind::PrReady {
            number: 42,
            undo: false,
            dry_run: true
        }
        .cancel_slot(),
        CancelSlot::PrAction
    );
}

fn confirm_action(app: &mut App, action: ConfirmAction) {
    app.modal = Some(ActiveModal::Confirm(ConfirmModal {
        title: " Confirm ".to_owned(),
        header: "Header".to_owned(),
        lines: vec!["line".to_owned()],
        confirm_prompt: "Press [y]".to_owned(),
        scroll: 0,
        action,
    }));
    app.handle_key(key(KeyCode::Char('y')));
}

fn sample_error() -> ClientError {
    ClientError::Envelope {
        command: "remote".to_owned(),
        error: EnvelopeError {
            kind: "remote_error".to_owned(),
            message: "simulated failure".to_owned(),
            hint: None,
        },
    }
}

#[test]
fn remote_and_pr_writes_acquire_write_lock_block_concurrent_writes_and_release_on_error() {
    let mut app = App::new_offline(dummy_client(), None);

    type WriteLockCase = (
        &'static str,
        Box<dyn FnOnce(&mut App)>,
        Box<dyn FnOnce(u64) -> WorkerPayload>,
    );
    let cases: Vec<WriteLockCase> = vec![
        (
            "Pull",
            Box::new(|a| confirm_action(a, ConfirmAction::Pull { stack: false })),
            Box::new(|_| WorkerPayload::Pull {
                stack: false,
                dry_run: false,
                result: Err(sample_error()),
            }),
        ),
        (
            "GitPush",
            Box::new(|a| {
                confirm_action(
                    a,
                    ConfirmAction::GitPush {
                        force_with_lease: false,
                    },
                )
            }),
            Box::new(|_| WorkerPayload::GitPush {
                dry_run: false,
                force_with_lease: false,
                result: Err(sample_error()),
            }),
        ),
        (
            "GitSync",
            Box::new(|a| a.request_git_sync()),
            Box::new(|_| WorkerPayload::GitSync(Err(sample_error()))),
        ),
        (
            "GitColocate",
            Box::new(|a| a.dispatch_git_colocate()),
            Box::new(|_| WorkerPayload::GitColocate(Err(sample_error()))),
        ),
        (
            "PrSync",
            Box::new(|a| confirm_action(a, ConfirmAction::PrSync)),
            Box::new(|_| WorkerPayload::PrSync {
                dry_run: false,
                result: Err(sample_error()),
            }),
        ),
        (
            "PrCreate",
            Box::new(|a| {
                confirm_action(
                    a,
                    ConfirmAction::PrCreate {
                        title: None,
                        stack: false,
                        draft: false,
                        push: true,
                    },
                )
            }),
            Box::new(|_| WorkerPayload::PrCreate {
                title: None,
                stack: false,
                draft: false,
                push: true,
                dry_run: false,
                result: Err(sample_error()),
            }),
        ),
        (
            "PrCheckout",
            Box::new(|a| confirm_action(a, ConfirmAction::PrCheckout { number: 42 })),
            Box::new(|_| WorkerPayload::PrCheckout {
                number: 42,
                dry_run: false,
                result: Err(sample_error()),
            }),
        ),
        (
            "PrReady",
            Box::new(|a| {
                confirm_action(
                    a,
                    ConfirmAction::PrReady {
                        number: 42,
                        undo: false,
                    },
                )
            }),
            Box::new(|_| WorkerPayload::PrReady {
                number: 42,
                undo: false,
                dry_run: false,
                result: Err(sample_error()),
            }),
        ),
    ];

    for (label, start, make_err_payload) in cases {
        start(&mut app);
        assert!(
            app.has_active_write_mutation(),
            "{label} must acquire active_write_mutation"
        );
        let req_id = match &app.modal {
            Some(ActiveModal::Loading(loading)) => {
                assert!(
                    loading.cancel_slot.is_none(),
                    "{label} LoadingModal must be non-cancellable"
                );
                loading.request_id
            }
            other => panic!("{label} expected LoadingModal, got {other:?}"),
        };

        // Pressing Esc must NOT cancel or close the LoadingModal.
        app.handle_key(key(KeyCode::Esc));
        assert!(
            app.has_active_write_mutation(),
            "{label} Esc must not release active_write_mutation"
        );
        assert!(
            matches!(app.modal, Some(ActiveModal::Loading(ref l)) if l.request_id == req_id),
            "{label} Esc must keep LoadingModal open"
        );

        // Starting another write while locked must be rejected without replacing request_id.
        app.request_git_sync();
        assert!(
            matches!(app.modal, Some(ActiveModal::Loading(ref l)) if l.request_id == req_id),
            "{label} concurrent write must be blocked"
        );
        assert!(
            app.banner
                .as_ref()
                .is_some_and(|b| b.message.contains("already in progress")),
            "{label} expected write-lock info banner, got {:?}",
            app.banner
        );

        // Error response must release active_write_mutation and close LoadingModal.
        app.apply_worker_response(WorkerResponse {
            id: req_id,
            payload: make_err_payload(req_id),
        });
        assert!(
            !app.has_active_write_mutation(),
            "{label} failure must release active_write_mutation"
        );
        assert!(
            app.modal.is_none(),
            "{label} failure must close LoadingModal"
        );
    }
}

#[test]
fn pr_selection_change_clears_stale_details_and_ui_guards_mismatched_numbers() {
    let mut app = App::new_offline(dummy_client(), None);
    app.active_tab = Tab::PullRequests;
    app.pr_loaded_from_forge = true;
    app.pr_list = PrListData {
        forge: "github".to_owned(),
        repo: "Ordinality-Labs/ordinality".to_owned(),
        state: "open".to_owned(),
        requests: vec![
            PrSummary {
                number: 42,
                title: "First PR".to_owned(),
                state: "OPEN".to_owned(),
                author: "alice".to_owned(),
                base_ref: "main".to_owned(),
                head_ref: "feat/one".to_owned(),
                head_oid: "aaa".to_owned(),
                url: "https://example.invalid/42".to_owned(),
            },
            PrSummary {
                number: 43,
                title: "Second PR".to_owned(),
                state: "OPEN".to_owned(),
                author: "bob".to_owned(),
                base_ref: "main".to_owned(),
                head_ref: "feat/two".to_owned(),
                head_oid: "bbb".to_owned(),
                url: "https://example.invalid/43".to_owned(),
            },
        ],
    };
    app.pr_detail = Some(PrViewData {
        number: 42,
        title: "First PR".to_owned(),
        state: "OPEN".to_owned(),
        draft: false,
        author: "alice".to_owned(),
        head_ref: "feat/one".to_owned(),
        base_ref: "main".to_owned(),
        body: "Unique body for PR 42".to_owned(),
        ..PrViewData::default()
    });
    app.pr_checks = Some(PrChecksData {
        number: 42,
        checks: vec![PrCheckItem {
            name: "ci / pr-42-check".to_owned(),
            state: "SUCCESS".to_owned(),
            bucket: "pass".to_owned(),
            url: String::new(),
        }],
        ..PrChecksData::default()
    });
    app.pr_comments = Some(PrCommentsData {
        number: 42,
        comments: vec![PrTopLevelComment {
            author: "reviewer".to_owned(),
            body: "Unique comment for PR 42".to_owned(),
            created_at: String::new(),
        }],
        ..PrCommentsData::default()
    });

    // Moving selection from #42 to #43 clears pr_detail, pr_checks, and pr_comments immediately.
    app.handle_key(key(KeyCode::Down));
    assert_eq!(app.selected_pr().map(|p| p.number), Some(43));
    assert!(app.pr_detail.is_none());
    assert!(app.pr_checks.is_none());
    assert!(app.pr_comments.is_none());

    // Even if mismatched #42 data were present out-of-band while #43 is selected,
    // ui_pr.rs must NEVER render #42's details, checks, or comments.
    app.pr_detail = Some(PrViewData {
        number: 42,
        title: "First PR".to_owned(),
        body: "Unique body for PR 42".to_owned(),
        ..PrViewData::default()
    });
    app.pr_checks = Some(PrChecksData {
        number: 42,
        checks: vec![PrCheckItem {
            name: "ci / pr-42-check".to_owned(),
            state: "SUCCESS".to_owned(),
            bucket: "pass".to_owned(),
            url: String::new(),
        }],
        ..PrChecksData::default()
    });
    app.pr_comments = Some(PrCommentsData {
        number: 42,
        comments: vec![PrTopLevelComment {
            author: "reviewer".to_owned(),
            body: "Unique comment for PR 42".to_owned(),
            created_at: String::new(),
        }],
        ..PrCommentsData::default()
    });

    let screen = render_at(&app, 120, 35);
    assert!(
        screen.contains("Selected PR #43"),
        "expected Selected PR #43 summary:\n{screen}"
    );
    assert!(
        !screen.contains("Unique body for PR 42"),
        "stale PR #42 detail must not render when #43 is selected:\n{screen}"
    );
    assert!(
        !screen.contains("ci / pr-42-check"),
        "stale PR #42 checks must not render when #43 is selected:\n{screen}"
    );
    assert!(
        !screen.contains("Unique comment for PR 42"),
        "stale PR #42 comments must not render when #43 is selected:\n{screen}"
    );
}

#[cfg(unix)]
fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "ord-tui-write-lock-{name}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_nanos()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

#[cfg(unix)]
fn write_fake_ord_script(dir: &Path, body: &str) -> PathBuf {
    let script = dir.join("fake-ord.sh");
    write_executable(&script, &format!("#!/bin/sh\nset -eu\n{body}\n"));
    script
}

#[cfg(unix)]
#[test]
fn git_fetch_and_esc_leave_active_remote_write_subprocess_running() {
    let dir = temp_dir("fetch-vs-pull");
    let pull_pid_file = dir.join("pull.pid");
    let release_file = dir.join("release.gate");
    let script = write_fake_ord_script(
        &dir,
        &format!(
            r#"
case "$*" in
  *" status"*)
    echo '{{"schema":"ordinality.cli.v1","command":"status","ok":true,"data":{{"working_copy":"aaaa","working_copy_prefix":"aaaa","change_id":"cccc","change_prefix":"cccc","branches":["feat/a"],"changes":[],"warnings":[]}}}}'
    ;;
  *"git fetch"*)
    echo '{{"schema":"ordinality.cli.v1","command":"git.fetch","ok":true,"data":{{"remote":"origin","prune":true,"imported_commits":1,"parked_refs":[]}}}}'
    ;;
  *"pull --dry-run"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pull","ok":true,"data":{{"remote":"origin","branch":"feat/a","upstream":"origin/main","action":"fast_forward","stack_branches":[],"rebased_count":0,"dry_run":true}}}}'
    ;;
  *" pull"*)
    printf '%s\n' "$$" > "{pid}"
    while [ ! -f "{gate}" ]; do
      sleep 0.05
    done
    echo '{{"schema":"ordinality.cli.v1","command":"pull","ok":true,"data":{{"remote":"origin","branch":"feat/a","upstream":"origin/main","action":"fast_forwarded","stack_branches":[],"rebased_count":0,"dry_run":false}}}}'
    ;;
esac
"#,
            pid = pull_pid_file.display(),
            gate = release_file.display()
        ),
    );

    let client = OrdClient::new(script, dir.clone(), "10s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    // Confirm `ord pull` via picker -> dry-run -> 'y'.
    app.handle_key(key(KeyCode::Char('p')));
    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::Confirm(ref c)) if matches!(c.action, ConfirmAction::Pull { stack: false })
    ));
    app.handle_key(key(KeyCode::Char('y')));

    let pull_pid = wait_for_pid_file(&pull_pid_file, Duration::from_secs(5));
    assert!(is_process_alive(pull_pid));
    assert!(app.has_active_write_mutation());
    assert!(matches!(app.modal, Some(ActiveModal::Loading(_))));

    // Pressing Esc MUST NOT cancel the active pull subprocess.
    app.handle_key(key(KeyCode::Esc));
    assert!(is_process_alive(pull_pid));
    assert!(app.has_active_write_mutation());

    // Dispatching read-only GitFetch while Pull is active MUST NOT kill Pull,
    // and cancel_in_flight_remote MUST NOT kill Pull either.
    app.request_remote_fetch();
    assert!(app.has_in_flight_remote());
    assert!(is_process_alive(pull_pid));
    assert!(app.cancel_in_flight_remote());
    assert!(!app.has_in_flight_remote());
    assert!(
        is_process_alive(pull_pid),
        "cancel_in_flight_remote must never terminate an active remote write"
    );
    assert!(app.has_active_write_mutation());

    // Let Pull finish and verify it completes cleanly and releases the write lock.
    fs::write(&release_file, "go").expect("write gate");
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert!(!app.has_active_write_mutation());
    assert!(app.modal.is_none());
    assert!(
        app.banner
            .as_ref()
            .is_some_and(|b| !b.is_error && b.message.contains("pulled feat/a")),
        "expected pull completion banner, got {:?}",
        app.banner
    );

    app.shutdown();
    let _ = fs::remove_dir_all(&dir);
}

#[cfg(unix)]
#[test]
fn pressing_m_on_unloaded_draft_pr_fetches_pr_view_and_previews_mark_ready_without_undo() {
    let dir = temp_dir("draft-ready");
    let log_file = dir.join("calls.log");
    let script = write_fake_ord_script(
        &dir,
        &format!(
            r#"
echo "$@" >> "{log}"
case "$*" in
  *" status"*)
    echo '{{"schema":"ordinality.cli.v1","command":"status","ok":true,"data":{{"working_copy":"aaaa","working_copy_prefix":"aaaa","change_id":"cccc","change_prefix":"cccc","branches":["feat/a"],"changes":[],"warnings":[]}}}}'
    ;;
  *"pr view 43"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.view","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","number":43,"title":"Draft follow-up","state":"OPEN","draft":true,"author":"bob","head_ref":"feat/b","base_ref":"feat/a","url":"https://github.com/Ordinality-Labs/ordinality/pull/43","body":"Draft body"}}}}'
    ;;
  *"pr ready 43"*"--dry-run"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.ready","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","number":43,"undo":false,"dry_run":true,"command":["gh","pr","ready","43"]}}}}'
    ;;
  *"pr ready 42"*"--undo"*"--dry-run"*)
    echo '{{"schema":"ordinality.cli.v1","command":"pr.ready","ok":true,"data":{{"forge":"github","repo":"Ordinality-Labs/ordinality","number":42,"undo":true,"dry_run":true,"command":["gh","pr","ready","42","--undo"]}}}}'
    ;;
  *)
    echo '{{"schema":"ordinality.cli.v1","command":"unknown","ok":false,"error":{{"kind":"unknown_command","message":"unexpected command","hint":""}}}}'
    exit 1
    ;;
esac
"#,
            log = log_file.display()
        ),
    );

    let client = OrdClient::new(script, dir.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    app.active_tab = Tab::PullRequests;
    app.pr_loaded_from_forge = true;
    app.pr_list = PrListData {
        forge: "github".to_owned(),
        repo: "Ordinality-Labs/ordinality".to_owned(),
        state: "open".to_owned(),
        requests: vec![
            PrSummary {
                number: 42,
                title: "Ready PR".to_owned(),
                state: "OPEN".to_owned(),
                author: "alice".to_owned(),
                base_ref: "main".to_owned(),
                head_ref: "feat/a".to_owned(),
                head_oid: "aaa".to_owned(),
                url: "https://example.invalid/42".to_owned(),
            },
            PrSummary {
                number: 43,
                title: "Draft follow-up".to_owned(),
                state: "OPEN".to_owned(),
                author: "bob".to_owned(),
                base_ref: "feat/a".to_owned(),
                head_ref: "feat/b".to_owned(),
                head_oid: "bbb".to_owned(),
                url: "https://example.invalid/43".to_owned(),
            },
        ],
    };
    // pr_stack only knows about #42 (draft: false), NOT #43.
    app.pr_stack = Some(PrStackStatusData {
        forge: "github".to_owned(),
        repo: "Ordinality-Labs/ordinality".to_owned(),
        trunk: "main".to_owned(),
        branch: Some("feat/a".to_owned()),
        stack: true,
        entries: vec![PrStackEntry {
            position: 1,
            head_ref: "feat/a".to_owned(),
            base_ref: "main".to_owned(),
            is_current: true,
            pr: Some(PrStackPrInfo {
                number: 42,
                title: "Ready PR".to_owned(),
                state: "OPEN".to_owned(),
                draft: false,
                base_ref: "main".to_owned(),
                head_ref: "feat/a".to_owned(),
                url: "https://example.invalid/42".to_owned(),
            }),
            ..PrStackEntry::default()
        }],
    });

    // 1. Select unloaded draft PR #43 (pr_detail is None and #43 is not in pr_stack).
    app.handle_key(key(KeyCode::Down));
    assert_eq!(app.selected_pr().map(|p| p.number), Some(43));
    assert!(app.pr_detail.is_none());

    // Pressing `M` must fetch `pr view 43` first, read `draft: true`, and preview
    // `ord pr ready 43 --dry-run` WITHOUT `--undo`.
    app.handle_key(key(KeyCode::Char('M')));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert_eq!(
        app.pr_detail.as_ref().map(|d| (d.number, d.draft)),
        Some((43, true))
    );
    match &app.modal {
        Some(ActiveModal::Confirm(confirm)) => {
            assert!(
                matches!(
                    confirm.action,
                    ConfirmAction::PrReady {
                        number: 43,
                        undo: false
                    }
                ),
                "expected PrReady {{ number: 43, undo: false }}, got {:?}",
                confirm.action
            );
            assert!(
                !confirm.header.contains("--undo"),
                "marking draft PR ready must not include --undo: {}",
                confirm.header
            );
        }
        other => panic!(
            "expected ConfirmModal for PR #43, got {other:?}, banner={:?}",
            app.banner
        ),
    }
    app.handle_key(key(KeyCode::Esc));

    let calls = fs::read_to_string(&log_file).unwrap_or_default();
    assert!(
        calls.contains("pr view 43"),
        "expected pr view 43 in calls:\n{calls}"
    );
    assert!(
        calls.contains("pr ready 43") && !calls.contains("pr ready 43 --undo"),
        "expected pr ready 43 without --undo in calls:\n{calls}"
    );

    // 2. Move back to #42 (clears pr_detail, but #42 has draft: false in pr_stack).
    // Pressing `M` resolves draft: false from pr_stack and previews `--undo` directly.
    app.handle_key(key(KeyCode::Up));
    assert_eq!(app.selected_pr().map(|p| p.number), Some(42));
    assert!(app.pr_detail.is_none());
    app.handle_key(key(KeyCode::Char('M')));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert!(matches!(
        app.modal,
        Some(ActiveModal::Confirm(ref c))
            if matches!(c.action, ConfirmAction::PrReady { number: 42, undo: true })
    ));

    app.shutdown();
    let _ = fs::remove_dir_all(&dir);
}
