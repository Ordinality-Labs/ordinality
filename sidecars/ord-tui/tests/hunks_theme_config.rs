//! Integration tests for `Tab::Diff` native hunk selection (`Space`, `{`/`}`, `c`/`Esc`,
//! `x` restore, `L` split, `S` squash), semantic `Theme` presets & overrides,
//! configurable `Keymap` (including non-remappable `Ctrl+c` and dynamic `?` help),
//! and TOML configuration loading (`--config`, `ORD_TUI_CONFIG`, non-fatal fallback).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::Duration;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::backend::TestBackend;
use ratatui::style::Color;
use ratatui::Terminal;

use ord_tui::app::{App, Tab};
use ord_tui::client::OrdClient;
use ord_tui::config::{load_config_from_path, parse_config_str, resolve_config_path};
use ord_tui::keymap::{Action, KeyBinding, Keymap};
use ord_tui::modal::ActiveModal;
use ord_tui::theme::{parse_color, Theme, ThemePreset};
use ord_tui::ui;

static ENV_LOCK: Mutex<()> = Mutex::new(());

fn key(code: KeyCode) -> KeyEvent {
    KeyEvent::new(code, KeyModifiers::NONE)
}

fn ctrl(ch: char) -> KeyEvent {
    KeyEvent::new(KeyCode::Char(ch), KeyModifiers::CONTROL)
}

fn render_text(app: &App, width: u16, height: u16) -> String {
    let backend = TestBackend::new(width, height);
    let mut terminal = Terminal::new(backend).expect("test terminal");
    terminal.draw(|f| ui::draw(f, app)).expect("draw");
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

fn setup_two_hunk_repo(name: &str) -> (PathBuf, PathBuf, PathBuf, PathBuf) {
    let ord = ord_binary();
    let base = std::env::temp_dir().join(format!("ord-tui-hunks-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&base);
    let repo = base.join("repo");
    let key_dir = base.join("keys");
    fs::create_dir_all(&repo).expect("create repo dir");
    fs::create_dir_all(&key_dir).expect("create key dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&key_dir, fs::Permissions::from_mode(0o700)).expect("chmod keys");
    }

    run_ord(&ord, &repo, &key_dir, &["init", "--no-git"]);
    let initial: String = (1..=10).map(|i| format!("line {i}\n")).collect();
    fs::write(repo.join("notes.txt"), &initial).expect("write initial");
    run_ord(&ord, &repo, &key_dir, &["save", "-m", "base"]);

    let edited =
        initial
            .replacen("line 1\n", "LINE ONE\n", 1)
            .replacen("line 10\n", "LINE TEN\n", 1);
    fs::write(repo.join("notes.txt"), &edited).expect("write edited");

    (base, ord, repo, key_dir)
}

#[test]
fn theme_presets_and_color_overrides() {
    let dark = Theme::from_preset(ThemePreset::Dark);
    let light = Theme::from_preset(ThemePreset::Light);
    let hc = Theme::from_preset(ThemePreset::HighContrast);
    assert_ne!(dark.accent, light.accent);
    assert_ne!(dark.border_unfocused, hc.border_unfocused);

    assert_eq!(
        parse_color("#ff8800").unwrap(),
        Color::Rgb(0xff, 0x88, 0x00)
    );
    assert_eq!(parse_color("242").unwrap(), Color::Indexed(242));
    assert_eq!(parse_color("dark_gray").unwrap(), Color::DarkGray);
    assert!(parse_color("not-a-color").is_err());

    let mut custom = Theme::dark();
    custom.apply_override("accent", "#112233").unwrap();
    assert_eq!(custom.accent, Color::Rgb(0x11, 0x22, 0x33));
    assert!(custom.apply_override("nonexistent_token", "red").is_err());
}

#[test]
fn keymap_remapping_ctrl_c_guard_and_dynamic_help() {
    let mut km = Keymap::default();

    // Ctrl+c must be rejected when remapping any action.
    assert!(km
        .set_action_bindings(Action::Quit, &["ctrl+c".to_owned()])
        .is_err());
    assert!(km
        .set_action_bindings(Action::Refresh, &["Ctrl+C".to_owned()])
        .is_err());

    // Valid remapping updates resolution and dynamic help overlay output.
    km.set_action_bindings(Action::Quit, &["Q".to_owned()])
        .unwrap();
    km.set_action_bindings(Action::ToggleHunk, &["t".to_owned()])
        .unwrap();
    assert_eq!(
        km.resolve(key(KeyCode::Char('Q')), Tab::Diff),
        Some(Action::Quit)
    );
    assert_eq!(
        km.resolve(key(KeyCode::Char('t')), Tab::Diff),
        Some(Action::ToggleHunk)
    );
    assert_eq!(KeyBinding::parse("space").unwrap().to_string(), "Space");

    let client = OrdClient::new(PathBuf::from("ord"), PathBuf::from("."), "5s".to_owned());
    let mut app = App::new_offline(client, None);
    app.keymap = km;
    app.show_help = true;
    let screen = render_text(&app, 110, 34);
    assert!(
        screen.contains("Q / Ctrl+c"),
        "help overlay should dynamically show remapped Quit key:\n{screen}"
    );
    assert!(
        screen.contains("t / c (Diff)"),
        "help overlay should dynamically show remapped ToggleHunk key:\n{screen}"
    );

    // Ctrl+c always exits even when help overlay is open and Quit was remapped to 'Q'.
    app.handle_key(ctrl('c'));
    assert!(app.should_quit);
}

#[test]
fn toml_config_parsing_precedence_and_non_fatal_fallback() {
    let good = parse_config_str(
        r##"
[theme]
preset = "light"
accent = "#abcdef"

[keys]
quit = "Q"
toggle_hunk = ["t", "Space"]
"##,
    );
    assert!(
        good.warnings.is_empty(),
        "unexpected warnings: {:?}",
        good.warnings
    );
    assert_eq!(good.theme.accent, Color::Rgb(0xab, 0xcd, 0xef));
    assert_eq!(
        good.keymap.resolve(key(KeyCode::Char('Q')), Tab::Status),
        Some(Action::Quit)
    );

    // Invalid syntax falls back to defaults with a warning.
    let bad_syntax = parse_config_str("not valid toml === [");
    assert!(!bad_syntax.warnings.is_empty());
    assert_eq!(bad_syntax.theme, Theme::dark());

    // Invalid preset, color, key, and Ctrl+c remap produce non-fatal warnings.
    let bad_values = parse_config_str(
        r#"
[theme]
preset = "neon"
accent = "ultraviolet"
bogus_token = "red"

[keys]
quit = "ctrl+c"
unknown_action = "x"
"#,
    );
    assert!(bad_values.warnings.len() >= 5, "{:?}", bad_values.warnings);

    // Applying config with warnings surfaces a non-fatal banner.
    let client = OrdClient::new(PathBuf::from("ord"), PathBuf::from("."), "5s".to_owned());
    let mut app = App::new_offline(client, None);
    app.apply_config(bad_values);
    let banner = app.banner.as_ref().expect("warning banner expected");
    assert!(!banner.is_error);
    assert!(banner.message.contains("config warning"));

    // Config path precedence: --config > ORD_TUI_CONFIG > XDG_CONFIG_HOME.
    let _guard = ENV_LOCK.lock().unwrap();
    let dir = std::env::temp_dir().join(format!("ord-tui-cfg-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    let cli_cfg = dir.join("cli.toml");
    let env_cfg = dir.join("env.toml");
    fs::write(&cli_cfg, "[theme]\npreset = \"high-contrast\"\n").unwrap();
    fs::write(&env_cfg, "[theme]\npreset = \"light\"\n").unwrap();

    unsafe {
        std::env::set_var("ORD_TUI_CONFIG", &env_cfg);
    }
    assert_eq!(
        resolve_config_path(Some(&cli_cfg)),
        Some((cli_cfg.clone(), true))
    );
    assert_eq!(resolve_config_path(None), Some((env_cfg.clone(), true)));

    let loaded = load_config_from_path(&cli_cfg, true);
    assert!(loaded.warnings.is_empty());
    assert_eq!(loaded.theme, Theme::high_contrast());

    unsafe {
        std::env::remove_var("ORD_TUI_CONFIG");
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn diff_tab_hunk_selection_restore_split_and_squash_end_to_end() {
    let _guard = ENV_LOCK.lock().unwrap();
    let (base, ord, repo, key_dir) = setup_two_hunk_repo("e2e");
    unsafe {
        std::env::set_var("PQVCS_KEY_DIR", &key_dir);
    }

    let client = OrdClient::new(ord.clone(), repo.clone(), "5s".to_owned());
    let mut app = App::new(client, None);
    assert!(app.wait_for_idle(Duration::from_secs(10)));

    // Switch to Tab::Diff and load working-copy diff (2 hunks in notes.txt).
    app.handle_key(key(KeyCode::Char('3')));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert_eq!(app.active_tab, Tab::Diff);
    assert!(app.diff.to_tree.is_some(), "diff must carry to_tree");

    // Navigate hunks with } / {, toggle with Space, clear with c / Esc.
    assert_eq!(app.focused_diff_hunk_number(), Some(1));
    app.handle_key(key(KeyCode::Char(' ')));
    assert_eq!(app.selected_hunk_specs(), vec!["notes.txt:1"]);

    let screen = render_text(&app, 150, 30);
    assert!(
        screen.contains("[1 sel]"),
        "file list badge missing:\n{screen}"
    );
    assert!(
        screen.contains(">[x] #1"),
        "focused selected hunk marker missing:\n{screen}"
    );

    app.handle_key(key(KeyCode::Char('}')));
    assert_eq!(app.focused_diff_hunk_number(), Some(2));
    app.handle_key(key(KeyCode::Char(' ')));
    assert_eq!(app.selected_hunk_specs(), vec!["notes.txt:1,2"]);

    app.handle_key(key(KeyCode::Char('c')));
    assert_eq!(app.selected_hunk_count(), 0);

    // Re-select hunk #1 and clear with Esc.
    app.handle_key(key(KeyCode::Char('{')));
    assert_eq!(app.focused_diff_hunk_number(), Some(1));
    app.handle_key(key(KeyCode::Char(' ')));
    assert_eq!(app.selected_hunk_count(), 1);
    app.handle_key(key(KeyCode::Esc));
    assert_eq!(app.selected_hunk_count(), 0);

    // 1. Hunk Restore (`x`): select hunk #1 -> dry-run ConfirmModal with preview_diff -> confirm (`y`).
    app.handle_key(key(KeyCode::Char(' ')));
    app.handle_key(key(KeyCode::Char('x')));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    match &app.modal {
        Some(ActiveModal::Confirm(confirm)) => {
            let body = confirm.lines.join("\n");
            assert!(
                body.contains("Preview diff:"),
                "missing preview diff:\n{body}"
            );
            assert!(
                body.contains("LINE ONE"),
                "missing hunk #1 in preview:\n{body}"
            );
        }
        other => panic!("expected ConfirmModal for hunk restore, got {other:?}"),
    }
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    let after_restore = fs::read_to_string(repo.join("notes.txt")).unwrap();
    assert!(after_restore.contains("line 1\n"), "{after_restore}");
    assert!(after_restore.contains("LINE TEN\n"), "{after_restore}");

    // Re-apply both edits for split & squash tests.
    let edited = after_restore.replacen("line 1\n", "LINE ONE\n", 1);
    fs::write(repo.join("notes.txt"), &edited).unwrap();
    app.handle_key(key(KeyCode::Char('r')));
    assert!(app.wait_for_idle(Duration::from_secs(10)));

    // 2. Hunk Squash (`S`): select hunk #1 -> prompt -> Enter (default @-) -> dry-run ConfirmModal -> confirm (`y`).
    app.handle_key(key(KeyCode::Char(' ')));
    app.handle_key(key(KeyCode::Char('S')));
    assert!(matches!(app.modal, Some(ActiveModal::TextPrompt(_))));
    app.handle_key(key(KeyCode::Enter));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    match &app.modal {
        Some(ActiveModal::Confirm(confirm)) => {
            let body = confirm.lines.join("\n");
            assert!(
                body.contains("Preview diff:"),
                "missing squash preview diff:\n{body}"
            );
        }
        other => panic!("expected ConfirmModal for hunk squash, got {other:?}"),
    }
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.wait_for_idle(Duration::from_secs(10)));

    // Save remaining edits and add two hunks to a committed revision to test Hunk Split (`L`).
    let initial: String = (1..=10).map(|i| format!("line {i}\n")).collect();
    let two_hunks =
        initial
            .replacen("line 1\n", "SPLIT ONE\n", 1)
            .replacen("line 10\n", "SPLIT TEN\n", 1);
    fs::write(repo.join("notes.txt"), &two_hunks).unwrap();
    app.handle_key(key(KeyCode::Char('r')));
    assert!(app.wait_for_idle(Duration::from_secs(10)));

    // 3. Hunk Split (`L`): select hunk #1 -> dry-run ConfirmModal with preview_diff -> confirm (`y`).
    app.handle_key(key(KeyCode::Char(' ')));
    app.handle_key(key(KeyCode::Char('L')));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    match &app.modal {
        Some(ActiveModal::Confirm(confirm)) => {
            let body = confirm.lines.join("\n");
            assert!(
                body.contains("Preview diff:"),
                "missing split preview diff:\n{body}"
            );
        }
        other => panic!("expected ConfirmModal for hunk split, got {other:?}"),
    }
    app.handle_key(key(KeyCode::Char('y')));
    assert!(app.wait_for_idle(Duration::from_secs(10)));
    assert!(app.modal.is_none());

    app.shutdown();
    let _ = fs::remove_dir_all(&base);
}
