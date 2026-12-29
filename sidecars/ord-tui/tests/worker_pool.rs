//! Integration tests for the `std::thread` worker pool:
//! non-blocking quit with child cleanup, Blame/Agents debouncing,
//! concurrent ProofAndWaves execution with incremental rendering,
//! and superseded in-flight child cancellation.

#[cfg(unix)]
use std::fs;
use std::path::PathBuf;
#[cfg(unix)]
use std::time::{Duration, Instant};

#[cfg(unix)]
use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
#[cfg(unix)]
use ratatui::backend::TestBackend;
#[cfg(unix)]
use ratatui::Terminal;

use ord_tui::app::{App, Tab};
#[cfg(unix)]
use ord_tui::app::{TabLoadState, SELECTION_DEBOUNCE};
use ord_tui::client::OrdClient;
use ord_tui::model::{ProofIds, ProofShowData, RehearsePlanData, RehearseTotals, VerifyData};
#[cfg(unix)]
use ord_tui::ui;
use ord_tui::worker::{WorkerPayload, WorkerResponse};

#[cfg(unix)]
fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

#[cfg(unix)]
fn ctrl(c: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(c), KeyModifiers::CONTROL)
}

#[cfg(unix)]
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

#[cfg(unix)]
fn write_executable(path: &std::path::Path, content: &str) {
    use std::os::unix::fs::PermissionsExt;
    fs::write(path, content).expect("write stub script");
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).expect("chmod stub script");
}

#[cfg(unix)]
fn wait_for_pid_file(path: &std::path::Path, timeout: Duration) -> u32 {
    let deadline = Instant::now() + timeout;
    loop {
        if let Ok(raw) = fs::read_to_string(path)
            && let Ok(pid) = raw.trim().parse::<u32>()
        {
            return pid;
        }
        assert!(
            Instant::now() < deadline,
            "timed out waiting for pid file {}",
            path.display()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[cfg(unix)]
fn is_process_alive(pid: u32) -> bool {
    std::process::Command::new("kill")
        .args(["-0", &pid.to_string()])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

#[cfg(unix)]
#[test]
fn quit_keys_exit_under_100ms_and_reap_running_ord_children() {
    let base = std::env::temp_dir().join(format!("ord-tui-quit-reap-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("create temp dir");

    let verify_pid_file = base.join("verify.pid");
    let blame_pid_file = base.join("blame.pid");
    let stub = base.join("ord-slow.sh");

    let script = format!(
        r#"#!/bin/sh
for arg in "$@"; do
  case "$arg" in
    status)
      printf '%s\n' '{{"schema":"ordinality.cli.v1","command":"status","ok":true,"data":{{"working_copy":"wc1","working_copy_prefix":"wc1","changes":[],"conflicts":[],"warnings":[]}}}}'
      exit 0
      ;;
    verify)
      printf '%s\n' "$$" > "{verify_pid}"
      exec sleep 30
      ;;
    rehearse)
      printf '%s\n' '{{"schema":"ordinality.cli.v1","command":"rehearse plan","ok":true,"data":{{"schema":"pqvcs/rehearse/v1","stage":"plan","complete":true,"candidates":[],"totals":{{"candidates":0,"pairs":0,"clean_disjoint":0,"clean_overlap":0,"conflict":0,"error":0}}}}}}'
      exit 0
      ;;
    blame)
      printf '%s\n' "$$" > "{blame_pid}"
      exec sleep 30
      ;;
  esac
done
exit 1
"#,
        verify_pid = verify_pid_file.display(),
        blame_pid = blame_pid_file.display(),
    );
    write_executable(&stub, &script);

    // 1. Pressing 'q' while `ord verify` is running exits within 100 ms and leaves no orphan.
    let client = OrdClient::new(stub.clone(), base.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    app.select_tab(Tab::ProofAndWaves);
    let verify_pid = wait_for_pid_file(&verify_pid_file, Duration::from_secs(5));
    assert!(
        is_process_alive(verify_pid),
        "expected verify child {verify_pid} to be running"
    );

    let start = Instant::now();
    app.handle_key(key(KeyCode::Char('q')));
    drop(app);
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_millis(100),
        "expected 'q' shutdown to complete within 100 ms, took {elapsed:?}"
    );
    assert!(
        !is_process_alive(verify_pid),
        "orphan verify child {verify_pid} still alive after quit"
    );

    // 2. Pressing Ctrl+C while `ord blame` is running exits within 100 ms and leaves no orphan.
    let client = OrdClient::new(stub, base.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    app.request_blame("slow.rs");
    let blame_pid = wait_for_pid_file(&blame_pid_file, Duration::from_secs(5));
    assert!(
        is_process_alive(blame_pid),
        "expected blame child {blame_pid} to be running"
    );

    let start = Instant::now();
    app.handle_key(ctrl('c'));
    drop(app);
    let elapsed = start.elapsed();

    assert!(
        elapsed < Duration::from_millis(100),
        "expected Ctrl+C shutdown to complete within 100 ms, took {elapsed:?}"
    );
    assert!(
        !is_process_alive(blame_pid),
        "orphan blame child {blame_pid} still alive after Ctrl+C"
    );

    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn rapid_scrolling_in_blame_and_agents_debounces_to_single_final_subprocess() {
    let base = std::env::temp_dir().join(format!("ord-tui-debounce-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("create temp dir");

    let log_file = base.join("calls.log");
    let stub = base.join("ord-debounce.sh");

    let script = format!(
        r#"#!/bin/sh
printf '%s\n' "$*" >> "{log}"
last=""
for arg in "$@"; do
  last="$arg"
done
for arg in "$@"; do
  case "$arg" in
    status)
      printf '%s\n' '{{"schema":"ordinality.cli.v1","command":"status","ok":true,"data":{{"working_copy":"wc1","working_copy_prefix":"wc1","changes":[],"conflicts":[],"warnings":[]}}}}'
      exit 0
      ;;
    file)
      printf '%s\n' '{{"schema":"ordinality.cli.v1","command":"file list","ok":true,"data":{{"revision":"r1","files":["f0.rs","f1.rs","f2.rs","f3.rs","f4.rs","f5.rs"],"conflicted":[]}}}}'
      exit 0
      ;;
    blame)
      printf '{{"schema":"ordinality.cli.v1","command":"blame","ok":true,"data":{{"revision":"r1","path":"%s","lines":[{{"line_number":1,"change_id":"c1","revision":"r1","timestamp":"now","signer":"alice","content":"line of %s"}}]}}}}\n' "$last" "$last"
      exit 0
      ;;
    agent)
      for sub in "$@"; do
        if [ "$sub" = "list" ]; then
          printf '%s\n' '{{"schema":"ordinality.cli.v1","command":"agent list","ok":true,"data":{{"runs":[{{"run_id":"run-0","status":"ok","started_at":"t0","operations":1}},{{"run_id":"run-1","status":"ok","started_at":"t1","operations":1}},{{"run_id":"run-2","status":"ok","started_at":"t2","operations":1}},{{"run_id":"run-3","status":"ok","started_at":"t3","operations":1}},{{"run_id":"run-4","status":"ok","started_at":"t4","operations":1}},{{"run_id":"run-5","status":"ok","started_at":"t5","operations":1}}]}}}}'
          exit 0
        elif [ "$sub" = "show" ]; then
          printf '{{"schema":"ordinality.cli.v1","command":"agent show","ok":true,"data":{{"run_id":"%s","status":"ok","started_at":"t","operations":1,"undone":false,"changed_paths":[],"changes":[]}}}}\n' "$last"
          exit 0
        fi
      done
      ;;
  esac
done
exit 1
"#,
        log = log_file.display()
    );
    write_executable(&stub, &script);

    let read_calls = |needle: &str| -> Vec<String> {
        fs::read_to_string(&log_file)
            .unwrap_or_default()
            .lines()
            .filter(|line| line.contains(needle))
            .map(str::to_owned)
            .collect()
    };

    let client = OrdClient::new(stub, base.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    // --- Tab::Blame rapid 5x Down ---
    app.select_tab(Tab::Blame);
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert_eq!(app.blame_file_selected, 0);
    assert_eq!(read_calls("blame --").len(), 1);

    for _ in 0..5 {
        app.handle_key(key(KeyCode::Down));
    }
    // Selection updates immediately; loading indicator is active; no new blame spawned yet.
    assert_eq!(app.blame_file_selected, 5);
    assert!(app.is_blame_loading());
    assert!(!app.poll_worker());
    assert_eq!(
        read_calls("blame --").len(),
        1,
        "no blame subprocess should spawn before debounce window elapses"
    );

    // After the debounce window elapses, poll_worker dispatches exactly ONE final blame call.
    std::thread::sleep(SELECTION_DEBOUNCE + Duration::from_millis(40));
    assert!(app.poll_worker());
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    let blame_calls = read_calls("blame --");
    assert_eq!(
        blame_calls.len(),
        2,
        "expected initial blame + 1 debounced final blame, got: {blame_calls:?}"
    );
    assert!(blame_calls[1].contains("f5.rs"));
    assert_eq!(app.blame.path, "f5.rs");

    // --- Tab::Agents rapid 5x Down ---
    app.select_tab(Tab::Agents);
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert_eq!(app.agent_selected, 0);
    assert_eq!(read_calls("agent show").len(), 1);

    for _ in 0..5 {
        app.handle_key(key(KeyCode::Down));
    }
    assert_eq!(app.agent_selected, 5);
    assert!(app.is_agent_detail_loading());
    assert!(!app.poll_worker());
    assert_eq!(
        read_calls("agent show").len(),
        1,
        "no agent show subprocess should spawn before debounce window elapses"
    );

    std::thread::sleep(SELECTION_DEBOUNCE + Duration::from_millis(40));
    assert!(app.poll_worker());
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    let agent_calls = read_calls("agent show");
    assert_eq!(
        agent_calls.len(),
        2,
        "expected initial agent show + 1 debounced final agent show, got: {agent_calls:?}"
    );
    assert!(agent_calls[1].contains("run-5"));
    assert_eq!(
        app.agent_detail.as_ref().map(|d| d.run_id.as_str()),
        Some("run-5")
    );

    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn proof_and_waves_runs_verify_proof_show_and_rehearse_concurrently_and_renders_incrementally() {
    let base = std::env::temp_dir().join(format!("ord-tui-concurrent-pw-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("create temp dir");

    let stub = base.join("ord-pw.sh");
    let proof_path = base.join("bundle.ocp");
    fs::write(&proof_path, "dummy").expect("write dummy proof path");

    // rehearse finishes fast (0.05s); verify and proof each take 0.35s.
    // Sequentially: >= 0.75s. Concurrently: ~0.35s.
    let script = r#"#!/bin/sh
for arg in "$@"; do
  case "$arg" in
    status)
      printf '%s\n' '{"schema":"ordinality.cli.v1","command":"status","ok":true,"data":{"working_copy":"wc1","working_copy_prefix":"wc1","changes":[],"conflicts":[],"warnings":[]}}'
      exit 0
      ;;
    verify)
      sleep 0.35
      printf '%s\n' '{"schema":"ordinality.cli.v1","command":"verify","ok":true,"data":{"operations":42,"objects":100,"signers":[],"warnings":[]}}'
      exit 0
      ;;
    proof)
      sleep 0.35
      printf '%s\n' '{"schema":"ordinality.cli.v1","command":"proof show","ok":true,"data":{"schema":"ocp/v1","ids":{"bundle_id":"bnd-123","change_id":"chg-456"}}}'
      exit 0
      ;;
    rehearse)
      sleep 0.05
      printf '%s\n' '{"schema":"ordinality.cli.v1","command":"rehearse plan","ok":true,"data":{"schema":"pqvcs/rehearse/v1","stage":"plan","complete":true,"candidates":[],"totals":{"candidates":3,"pairs":3,"clean_disjoint":3,"clean_overlap":0,"conflict":0,"error":0}}}'
      exit 0
      ;;
  esac
done
exit 1
"#;
    write_executable(&stub, script);

    let client = OrdClient::new(stub, base.clone(), "5s".to_owned());
    let mut app = App::new(client, Some(proof_path));
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    let open_start = Instant::now();
    app.select_tab(Tab::ProofAndWaves);
    let open_elapsed = open_start.elapsed();

    // Opening the tab must return control immediately without blocking on subprocesses.
    assert!(
        open_elapsed < Duration::from_millis(50),
        "opening ProofAndWaves blocked for {open_elapsed:?}"
    );
    assert_eq!(
        app.tab_states[Tab::ProofAndWaves.index()],
        TabLoadState::Loading
    );
    assert!(app.is_verify_loading());
    assert!(app.is_proof_show_loading());
    assert!(app.is_rehearse_loading());

    let initial_screen = render_to_string(&app);
    assert!(initial_screen.contains("Running offline verification..."));
    assert!(initial_screen.contains("Inspecting proof bundle..."));
    assert!(initial_screen.contains("Loading M9a rehearsal waves..."));

    // Poll until fast `rehearse` finishes while slow `verify` is still running.
    let mut saw_incremental = false;
    let poll_deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < poll_deadline {
        app.poll_worker();
        if app.rehearse.is_some() && app.is_verify_loading() {
            let mid_screen = render_to_string(&app);
            assert!(mid_screen.contains("Candidates: 3"));
            assert!(mid_screen.contains("Running offline verification..."));
            saw_incremental = true;
            break;
        }
        if !app.is_loading() {
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(
        saw_incremental,
        "expected rehearse_plan to populate incrementally while verify was still running"
    );

    assert!(app.wait_for_idle(Duration::from_secs(5)));
    let total_elapsed = open_start.elapsed();
    assert!(
        total_elapsed < Duration::from_millis(680),
        "expected verify, proof_show, and rehearse_plan to run concurrently (< 680 ms), took {total_elapsed:?}"
    );

    assert_eq!(
        app.tab_states[Tab::ProofAndWaves.index()],
        TabLoadState::Loaded
    );
    assert_eq!(app.verify.as_ref().map(|v| v.operations), Some(42));
    assert_eq!(
        app.proof_show
            .as_ref()
            .and_then(|p| p.ids.as_ref())
            .and_then(|i| i.bundle_id.as_deref()),
        Some("bnd-123")
    );
    assert_eq!(app.rehearse.as_ref().map(|r| r.totals.candidates), Some(3));

    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn superseded_in_flight_blame_child_is_terminated_immediately() {
    let base = std::env::temp_dir().join(format!("ord-tui-supersede-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("create temp dir");

    let slow_pid_file = base.join("slow_blame.pid");
    let stub = base.join("ord-supersede.sh");

    let script = format!(
        r#"#!/bin/sh
last=""
for arg in "$@"; do
  last="$arg"
done
for arg in "$@"; do
  case "$arg" in
    status)
      printf '%s\n' '{{"schema":"ordinality.cli.v1","command":"status","ok":true,"data":{{"working_copy":"wc1","working_copy_prefix":"wc1","changes":[],"conflicts":[],"warnings":[]}}}}'
      exit 0
      ;;
    blame)
      if [ "$last" = "slow.rs" ]; then
        printf '%s\n' "$$" > "{slow_pid}"
        exec sleep 30
      fi
      printf '{{"schema":"ordinality.cli.v1","command":"blame","ok":true,"data":{{"revision":"r2","path":"%s","lines":[{{"line_number":1,"change_id":"c2","revision":"r2","timestamp":"now","signer":"alice","content":"fast result"}}]}}}}\n' "$last"
      exit 0
      ;;
  esac
done
exit 1
"#,
        slow_pid = slow_pid_file.display()
    );
    write_executable(&stub, &script);

    let client = OrdClient::new(stub, base.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    // Start slow blame and wait until it is definitely running.
    app.request_blame("slow.rs");
    let slow_pid = wait_for_pid_file(&slow_pid_file, Duration::from_secs(5));
    assert!(is_process_alive(slow_pid));

    // Supersede with fast blame; slow child must be killed and fast result must win.
    app.request_blame("fast.rs");
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert_eq!(app.blame.path, "fast.rs");
    assert_eq!(app.blame.lines[0].content, "fast result");

    // Wait briefly for OS reaping if needed and verify slow child is gone.
    let deadline = Instant::now() + Duration::from_millis(500);
    while is_process_alive(slow_pid) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        !is_process_alive(slow_pid),
        "superseded slow blame child {slow_pid} should have been terminated"
    );

    let _ = fs::remove_dir_all(&base);
}

#[test]
fn stale_proof_and_waves_responses_are_discarded_by_generation_id() {
    let client = OrdClient::new(
        PathBuf::from("ord-nonexistent"),
        PathBuf::from("/tmp/ord-tui-stale-pw"),
        "5s".to_owned(),
    );
    let mut app = App::new_offline(client, Some(PathBuf::from("bundle.ocp")));

    // First refresh allocates ids: verify=1, proof_show=2, rehearse=3.
    app.refresh_tab(Tab::ProofAndWaves);
    // Second refresh supersedes them: verify=4, proof_show=5, rehearse=6.
    app.refresh_tab(Tab::ProofAndWaves);

    // Newer responses arrive first.
    app.apply_worker_response(WorkerResponse {
        id: 4,
        payload: WorkerPayload::Verify(Ok(VerifyData {
            operations: 99,
            objects: 200,
            ..VerifyData::default()
        })),
    });
    app.apply_worker_response(WorkerResponse {
        id: 5,
        payload: WorkerPayload::ProofShow(Ok(ProofShowData {
            schema: Some("ocp/v2".to_owned()),
            diagnostic_only: true,
            ids: Some(ProofIds {
                bundle_id: Some("new-bundle".to_owned()),
                change_id: None,
                proof_digest: None,
            }),
        })),
    });
    app.apply_worker_response(WorkerResponse {
        id: 6,
        payload: WorkerPayload::RehearsePlan(Ok(RehearsePlanData {
            schema: String::new(),
            stage: "new".to_owned(),
            complete: true,
            incomplete_reason: None,
            candidates: vec![],
            totals: RehearseTotals {
                candidates: 7,
                ..RehearseTotals::default()
            },
            waves: None,
        })),
    });

    // Late stale responses (1, 2, 3) arrive out of order and must be ignored.
    app.apply_worker_response(WorkerResponse {
        id: 1,
        payload: WorkerPayload::Verify(Ok(VerifyData {
            operations: 1,
            objects: 1,
            ..VerifyData::default()
        })),
    });
    app.apply_worker_response(WorkerResponse {
        id: 2,
        payload: WorkerPayload::ProofShow(Ok(ProofShowData {
            schema: Some("ocp/v1".to_owned()),
            diagnostic_only: true,
            ids: Some(ProofIds {
                bundle_id: Some("stale-bundle".to_owned()),
                change_id: None,
                proof_digest: None,
            }),
        })),
    });
    app.apply_worker_response(WorkerResponse {
        id: 3,
        payload: WorkerPayload::RehearsePlan(Ok(RehearsePlanData {
            schema: String::new(),
            stage: "stale".to_owned(),
            complete: false,
            incomplete_reason: None,
            candidates: vec![],
            totals: RehearseTotals {
                candidates: 1,
                ..RehearseTotals::default()
            },
            waves: None,
        })),
    });

    assert_eq!(app.verify.as_ref().map(|v| v.operations), Some(99));
    assert_eq!(
        app.proof_show
            .as_ref()
            .and_then(|p| p.ids.as_ref())
            .and_then(|i| i.bundle_id.as_deref()),
        Some("new-bundle")
    );
    assert_eq!(app.rehearse.as_ref().map(|r| r.totals.candidates), Some(7));
}

#[cfg(unix)]
#[test]
fn oplog_debounces_selection_and_cancels_pending_op_show_on_tab_switch() {
    let base = std::env::temp_dir().join(format!("ord-tui-oplog-debounce-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("create temp dir");

    let log_file = base.join("calls.log");
    let stub = base.join("ord-oplog-debounce.sh");

    let script = format!(
        r#"#!/bin/sh
printf '%s\n' "$*" >> "{log}"
last=""
for arg in "$@"; do
  last="$arg"
done
for arg in "$@"; do
  case "$arg" in
    status)
      printf '%s\n' '{{"schema":"ordinality.cli.v1","command":"status","ok":true,"data":{{"working_copy":"wc1","working_copy_prefix":"wc1","changes":[],"conflicts":[],"warnings":[]}}}}'
      exit 0
      ;;
    op)
      for sub in "$@"; do
        if [ "$sub" = "log" ]; then
          printf '%s\n' '{{"schema":"ordinality.cli.v1","command":"op log","ok":true,"data":{{"operations":[{{"op_id":"op-0","position":5,"time":1,"timestamp":"t0","op_type":"save","signer":"alice","signer_key_id":"k1","output_view":"v0","created":[],"undone":false}},{{"op_id":"op-1","position":4,"time":1,"timestamp":"t1","op_type":"save","signer":"alice","signer_key_id":"k1","output_view":"v1","created":[],"undone":false}},{{"op_id":"op-2","position":3,"time":1,"timestamp":"t2","op_type":"save","signer":"alice","signer_key_id":"k1","output_view":"v2","created":[],"undone":false}},{{"op_id":"op-3","position":2,"time":1,"timestamp":"t3","op_type":"save","signer":"alice","signer_key_id":"k1","output_view":"v3","created":[],"undone":false}},{{"op_id":"op-4","position":1,"time":1,"timestamp":"t4","op_type":"save","signer":"alice","signer_key_id":"k1","output_view":"v4","created":[],"undone":false}}]}}}}'
          exit 0
        elif [ "$sub" = "show" ]; then
          printf '{{"schema":"ordinality.cli.v1","command":"op show","ok":true,"data":{{"op_id":"%s","position":1,"time":1,"timestamp":"t","op_type":"save","signer":"alice","signer_key_id":"k1","output_view":"v","created":[],"undone":false,"created_revisions":[],"working_copy":{{"before":null,"after":"wc1","changed":false}},"branches":[]}}}}\n' "$last"
          exit 0
        fi
      done
      ;;
  esac
done
exit 1
"#,
        log = log_file.display()
    );
    write_executable(&stub, &script);

    let read_calls = |needle: &str| -> Vec<String> {
        fs::read_to_string(&log_file)
            .unwrap_or_default()
            .lines()
            .filter(|line| line.contains(needle))
            .map(str::to_owned)
            .collect()
    };

    let client = OrdClient::new(stub, base.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    app.select_tab(Tab::Oplog);
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert_eq!(app.oplog_selected, 0);
    assert_eq!(read_calls("op show").len(), 1);
    assert_eq!(
        app.oplog_detail.as_ref().map(|d| d.entry.op_id.as_str()),
        Some("op-0")
    );

    // Rapid 4x Down debounces to a single final `ord op show` for op-4.
    for _ in 0..4 {
        app.handle_key(key(KeyCode::Down));
    }
    assert_eq!(app.oplog_selected, 4);
    assert!(app.is_oplog_detail_loading());
    assert!(!app.poll_worker());
    assert_eq!(read_calls("op show").len(), 1);

    std::thread::sleep(SELECTION_DEBOUNCE + Duration::from_millis(40));
    assert!(app.poll_worker());
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    let show_calls = read_calls("op show");
    assert_eq!(
        show_calls.len(),
        2,
        "expected initial op show + 1 debounced final op show, got: {show_calls:?}"
    );
    assert!(show_calls[1].contains("op-4"));
    assert_eq!(
        app.oplog_detail.as_ref().map(|d| d.entry.op_id.as_str()),
        Some("op-4")
    );

    // Moving selection and immediately switching away from Tab::Oplog cancels the pending timer.
    app.handle_key(key(KeyCode::Up));
    assert_eq!(app.oplog_selected, 3);
    assert!(app.is_oplog_detail_loading());
    app.select_tab(Tab::Status);
    assert!(!app.is_oplog_detail_loading());

    std::thread::sleep(SELECTION_DEBOUNCE + Duration::from_millis(40));
    assert!(!app.poll_worker());
    assert_eq!(
        read_calls("op show").len(),
        2,
        "switching away from Tab::Oplog must cancel pending debounced op show"
    );

    let _ = fs::remove_dir_all(&base);
}

#[cfg(unix)]
#[test]
fn conflicts_preview_debounces_cancels_on_empty_filter_and_fetches_immediately_on_enter() {
    let base =
        std::env::temp_dir().join(format!("ord-tui-conflict-preview-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(&base).expect("create temp dir");

    let call_log = base.join("calls.log");
    let stub = base.join("ord-conflicts.sh");

    let script = format!(
        r#"#!/bin/sh
printf '%s\n' "$*" >> "{log}"
sub=""
mode=""
path=""
after_dd=0
for arg in "$@"; do
  if [ "$after_dd" -eq 1 ]; then
    path="$arg"
    break
  fi
  case "$arg" in
    --) after_dd=1 ;;
    status|resolve) sub="$arg" ;;
    --list|--show) mode="$arg" ;;
  esac
done
case "$sub:$mode" in
  status:)
    printf '%s\n' '{{"schema":"ordinality.cli.v1","command":"status","ok":true,"data":{{"working_copy":"wc1","working_copy_prefix":"wc1","changes":[],"conflicts":[],"warnings":[]}}}}'
    ;;
  resolve:--list)
    printf '%s\n' '{{"schema":"ordinality.cli.v1","command":"resolve","ok":true,"data":{{"schema":"pqvcs/resolve/v1","mode":"list","revision":"rev1","is_working_copy":true,"conflicts":[{{"path":"c0.rs","kind":"text","origin":"merge","multi_sided":false,"modified_on_disk":false,"hunk_count":1,"sides":[{{"role":"add","label":"ours","kind":"file","detail":"10 bytes"}}]}},{{"path":"c1.rs","kind":"text","origin":"merge","multi_sided":false,"modified_on_disk":false,"hunk_count":1,"sides":[]}},{{"path":"c2.rs","kind":"text","origin":"merge","multi_sided":false,"modified_on_disk":false,"hunk_count":2,"sides":[]}},{{"path":"-dash.rs","kind":"binary","origin":"rebase","multi_sided":false,"modified_on_disk":true,"hunk_count":null,"sides":[]}}]}}}}'
    ;;
  resolve:--show)
    printf '{{"schema":"ordinality.cli.v1","command":"resolve","ok":true,"data":{{"schema":"pqvcs/resolve/v1","mode":"show","revision":"rev1","is_working_copy":true,"conflicts":[{{"path":"%s","kind":"text","origin":"merge","multi_sided":false,"modified_on_disk":false,"hunk_count":1,"sides":[{{"role":"add","label":"ours","kind":"file","detail":"10 bytes"}}],"preview":"preview for %s"}}]}}}}\n' "$path" "$path"
    ;;
  *)
    printf '%s\n' '{{"schema":"ordinality.cli.v1","command":"unknown","ok":true,"data":{{}}}}'
    ;;
esac
"#,
        log = call_log.display()
    );
    write_executable(&stub, &script);

    let read_calls = |needle: &str| -> Vec<String> {
        fs::read_to_string(&call_log)
            .unwrap_or_default()
            .lines()
            .filter(|line| line.contains(needle))
            .map(str::to_owned)
            .collect()
    };

    let client = OrdClient::new(stub, base.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    app.select_tab(Tab::Conflicts);
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert_eq!(app.conflict_selected, 0);
    assert_eq!(read_calls("resolve --show --").len(), 1);
    assert_eq!(
        app.conflict_preview.as_ref().map(|p| p.path.as_str()),
        Some("c0.rs")
    );

    // Rapid 3x Down reaches `-dash.rs` with no immediate subprocess spawn.
    for _ in 0..3 {
        app.handle_key(key(KeyCode::Down));
    }
    assert_eq!(app.conflict_selected, 3);
    assert!(app.is_conflict_preview_loading());
    assert!(!app.poll_worker());
    assert_eq!(
        read_calls("resolve --show --").len(),
        1,
        "no resolve --show subprocess should spawn before debounce window elapses"
    );

    std::thread::sleep(SELECTION_DEBOUNCE + Duration::from_millis(40));
    assert!(app.poll_worker());
    assert!(app.wait_for_idle(Duration::from_secs(5)));

    let show_calls = read_calls("resolve --show --");
    assert_eq!(show_calls.len(), 2, "got calls: {show_calls:?}");
    assert!(show_calls[1].contains("resolve --show -- -dash.rs"));
    assert_eq!(
        app.conflict_preview.as_ref().map(|p| p.path.as_str()),
        Some("-dash.rs")
    );

    // Enter triggers immediate fetch without waiting for debounce.
    app.handle_key(key(KeyCode::Up));
    assert!(app.is_conflict_preview_loading());
    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(5)));
    assert_eq!(read_calls("resolve --show --").len(), 3);
    assert_eq!(
        app.conflict_preview.as_ref().map(|p| p.path.as_str()),
        Some("c2.rs")
    );

    // Filtering out all conflicts clears conflict_preview and cancels pending fetches.
    app.handle_key(key(KeyCode::Char('/')));
    for ch in "zzz-no-match".chars() {
        app.handle_key(key(KeyCode::Char(ch)));
    }
    assert!(app.conflict_preview.is_none());
    assert!(!app.is_conflict_preview_loading());

    let _ = fs::remove_dir_all(&base);
}
