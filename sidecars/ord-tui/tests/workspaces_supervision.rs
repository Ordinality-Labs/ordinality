//! Integration tests for `Tab::Workspaces` and live `ord agent watch --all --json`
//! streaming in `ord-tui`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ord_tui::app::{App, PaneFocus, Tab, TabLoadState};
use ord_tui::client::OrdClient;
use ord_tui::ui;
use ratatui::backend::TestBackend;
use ratatui::Terminal;

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ord_binary() -> PathBuf {
    if let Ok(path) = std::env::var("ORD_BIN") {
        return PathBuf::from(path);
    }
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("sidecars/ord-tui sits two levels below workspace root");
    let candidate = workspace_root
        .join("target")
        .join("debug")
        .join(if cfg!(windows) { "ord.exe" } else { "ord" });
    assert!(
        candidate.is_file(),
        "expected built ord binary at {} (run `cargo build --locked -p pqvcs-cli --bin ord`)",
        candidate.display()
    );
    candidate
}

fn run_ord(ord: &Path, dir: &Path, key_dir: &Path, args: &[&str]) {
    let out = Command::new(ord)
        .current_dir(dir)
        .env("ORD_KEY_DIR", key_dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "ord {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn workspaces_tab_loads_status_streams_watch_events_and_renders_cleanly() {
    let ord = ord_binary();
    let base = std::env::temp_dir().join(format!(
        "ord-tui-ws-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let repo_dir = base.join("primary");
    let ws_a = base.join("ws-a");
    let key_dir = base.join("keys");
    fs::create_dir_all(&repo_dir).unwrap();
    fs::create_dir_all(&key_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700)).unwrap();
    }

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
    #[cfg(target_os = "linux")]
    if std::env::var_os("CI").is_some()
        && fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
            .ok()
            .is_some_and(|v| v.trim() != "0")
    {
        let _ = Command::new("sudo")
            .args([
                "-n",
                "sysctl",
                "-w",
                "kernel.apparmor_restrict_unprivileged_userns=0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    let stop_file = base.join("stop-agent");
    let ready_file = base.join("ready-agent");
    let script = format!(
        "echo live-from-tui > '{}/live.txt'; echo ready > '{}'; while [ ! -f '{}' ]; do sleep 0.05; done",
        ws_a.display(),
        ready_file.display(),
        stop_file.display(),
    );
    let mut agent_child = Command::new(&ord)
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
        .unwrap();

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
    let backend = TestBackend::new(120, 32);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|frame| ui::draw(frame, &app)).unwrap();
    let rendered = terminal.backend().buffer().clone();
    let mut text = String::new();
    for y in 0..rendered.area.height {
        for x in 0..rendered.area.width {
            text.push_str(rendered[(x, y)].symbol());
        }
        text.push('\n');
    }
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
