//! Integration tests for `Tab::Workspaces` and live `ord agent watch --all --json`
//! streaming in `ord-tui`.

use std::fs;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crossterm::event::KeyCode;

use crate::common::input::key;
use crate::common::process::{init_repo_and_keys, ord_binary, run_ord};
use crate::common::render::render_to_string;
use ord_tui::app::{App, PaneFocus, Tab, TabLoadState};
use ord_tui::client::OrdClient;

#[cfg(windows)]
#[test]
#[ignore]
fn workspaces_supervision_agent_worker_helper() {
    let Some(live_file) = std::env::var_os("ORD_TUI_LIVE_FILE") else {
        return;
    };
    let ready_file = std::env::var_os("ORD_TUI_READY_FILE").expect("ORD_TUI_READY_FILE");
    let stop_file = std::env::var_os("ORD_TUI_STOP_FILE").expect("ORD_TUI_STOP_FILE");
    fs::write(&live_file, b"live-from-tui\n").expect("write live.txt");
    fs::write(&ready_file, b"ready\n").expect("write ready-agent");
    let stop_path = std::path::PathBuf::from(stop_file);
    let deadline = Instant::now() + Duration::from_secs(30);
    while !stop_path.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn workspaces_tab_loads_status_streams_watch_events_and_renders_cleanly() {
    let ord = ord_binary();
    let (base, repo_dir, key_dir) = init_repo_and_keys("ws-test");
    let ws_a = base.join("ws-a");

    run_ord(&ord, &repo_dir, &key_dir, &["init", "--no-git"]);
    fs::write(repo_dir.join("hello.txt"), b"initial\n").unwrap();
    run_ord(&ord, &repo_dir, &key_dir, &["save", "-m", "init"]);
    run_ord(
        &ord,
        &repo_dir,
        &key_dir,
        &[
            "workspace",
            "add",
            ws_a.to_str().unwrap(),
            "--name",
            "worker-a",
        ],
    );
    // Make worker-a dirty so workspace list --status reports dirty_count = 1.
    fs::write(ws_a.join("hello.txt"), b"modified in worker-a\n").unwrap();

    let client = OrdClient::new(ord.clone(), repo_dir.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    app.watch_interval = "50ms".to_owned();
    assert!(app.wait_for_idle(Duration::from_secs(10)));

    // Press '0' to open Tab::Workspaces.
    app.handle_key(key(KeyCode::Char('0')));
    assert_eq!(app.active_tab, Tab::Workspaces);
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert_eq!(
        app.tab_states[Tab::Workspaces.index()],
        TabLoadState::Loaded
    );
    assert_eq!(app.workspaces.workspaces.len(), 2);
    let worker = app
        .workspaces
        .workspaces
        .iter()
        .find(|w| w.name == "worker-a")
        .expect("worker-a listed");
    assert!(worker.available);
    assert_eq!(worker.dirty_count, 1);

    // Verify keyboard navigation works without blocking while on Tab::Workspaces.
    app.handle_key(key(KeyCode::Down));
    assert_eq!(app.workspace_selected, 1);
    app.handle_key(key(KeyCode::Tab));
    assert_eq!(app.focused_pane, PaneFocus::Right);
    app.handle_key(key(KeyCode::Char('a')));
    assert!(app.watch_filter_selected);

    // Start a real short-lived background agent run in worker-a and restart live watch.
    crate::common::process::ensure_ci_linux_userns_for_agent();
    let stop_file = base.join("stop-agent");
    let ready_file = base.join("ready-agent");
    #[cfg(windows)]
    let mut agent_child = {
        let helper = std::env::current_exe().expect("current test binary");
        Command::new(&ord)
            .current_dir(&ws_a)
            .env("ORD_KEY_DIR", &key_dir)
            .env("ORD_TUI_LIVE_FILE", ws_a.join("live.txt"))
            .env("ORD_TUI_READY_FILE", &ready_file)
            .env("ORD_TUI_STOP_FILE", &stop_file)
            .args([
                "agent",
                "--allow-write",
                base.to_str().unwrap(),
                "--allow-env=ORD_TUI_LIVE_FILE",
                "--allow-env=ORD_TUI_READY_FILE",
                "--allow-env=ORD_TUI_STOP_FILE",
                "--",
                helper.to_str().unwrap(),
                "workspaces_supervision::workspaces_supervision_agent_worker_helper",
                "--exact",
                "--ignored",
                "--nocapture",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    };
    #[cfg(not(windows))]
    let mut agent_child = {
        let script = format!(
            "echo live-from-tui > '{}/live.txt'; echo ready > '{}'; while [ ! -f '{}' ]; do sleep 0.05; done",
            ws_a.display(),
            ready_file.display(),
            stop_file.display(),
        );
        Command::new(&ord)
            .current_dir(&ws_a)
            .env("ORD_KEY_DIR", &key_dir)
            .args([
                "agent",
                "--allow-write",
                base.to_str().unwrap(),
                "--",
                "sh",
                "-c",
                &script,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    };

    let deadline = Instant::now() + Duration::from_secs(10);
    while !ready_file.exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    assert!(ready_file.exists(), "background agent did not become ready");

    app.watch_filter_selected = false;
    app.start_watch();
    assert!(app.watch_active);

    let stream_deadline = Instant::now() + Duration::from_secs(10);
    let mut saw_live_file = false;
    while Instant::now() < stream_deadline {
        app.poll_worker();
        if app
            .watch_events
            .iter()
            .any(|ev| ev.workspace == "worker-a" && ev.files.iter().any(|f| f.path == "live.txt"))
        {
            saw_live_file = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    assert!(
        saw_live_file,
        "expected live watch event for worker-a/live.txt, got: {:?}",
        app.watch_events
    );

    // Render Tab::Workspaces on Ratatui TestBackend and verify workspace + live event text.
    let text = render_to_string(&app);
    assert!(text.contains("0:Workspaces"), "{text}");
    assert!(text.contains("worker-a"), "{text}");
    assert!(text.contains("live.txt"), "{text}");
    assert!(text.contains("LIVE"), "{text}");

    // Cancel watch cleanly via shutdown() while the agent is still running.
    app.shutdown();
    assert!(!app.watch_active);

    fs::write(&stop_file, b"stop").unwrap();
    let _ = agent_child.wait();
    let _ = fs::remove_dir_all(&base);
}
