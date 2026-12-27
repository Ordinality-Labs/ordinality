use super::*;
use crate::env::EnvGuard;

#[test]
fn color_precedence_respects_json_flags_and_env() {
    let mut env = EnvGuard::new();
    env.remove("NO_COLOR");
    env.remove("TERM");
    env.remove("CLICOLOR_FORCE");

    // Auto follows TTY when no env vars are set.
    assert!(
        Presentation::resolve_with_tty(
            ColorChoice::Auto,
            false,
            None,
            false,
            Verbosity::Normal,
            true
        )
        .color
    );
    assert!(
        !Presentation::resolve_with_tty(
            ColorChoice::Auto,
            false,
            None,
            false,
            Verbosity::Normal,
            false
        )
        .color
    );

    // CLICOLOR_FORCE enables color on non-TTY when NO_COLOR/TERM=dumb are unset.
    env.set("CLICOLOR_FORCE", "1");
    assert!(
        Presentation::resolve_with_tty(
            ColorChoice::Auto,
            false,
            None,
            false,
            Verbosity::Normal,
            false
        )
        .color
    );
    assert!(
        !Presentation::resolve_with_tty(
            ColorChoice::Never,
            false,
            None,
            false,
            Verbosity::Normal,
            true
        )
        .color
    );

    // NO_COLOR overrides CLICOLOR_FORCE and TTY, but explicit --color=always overrides NO_COLOR.
    env.set("NO_COLOR", "1");
    assert!(
        !Presentation::resolve_with_tty(
            ColorChoice::Auto,
            false,
            None,
            false,
            Verbosity::Normal,
            true
        )
        .color
    );
    assert!(
        Presentation::resolve_with_tty(
            ColorChoice::Always,
            false,
            None,
            false,
            Verbosity::Normal,
            false
        )
        .color
    );

    // TERM=dumb disables auto color even with CLICOLOR_FORCE.
    env.remove("NO_COLOR");
    env.set("TERM", "dumb");
    assert!(
        !Presentation::resolve_with_tty(
            ColorChoice::Auto,
            false,
            None,
            false,
            Verbosity::Normal,
            true
        )
        .color
    );

    // Empty NO_COLOR does not disable color.
    env.remove("TERM");
    env.set("NO_COLOR", "");
    assert!(
        Presentation::resolve_with_tty(
            ColorChoice::Auto,
            false,
            None,
            false,
            Verbosity::Normal,
            true
        )
        .color
    );

    // --json forces color off, pager off, and UTC time regardless of flags/env/TTY,
    // while preserving the requested verbosity.
    let json_pres = Presentation::resolve_with_tty(
        ColorChoice::Always,
        false,
        Some(TimeChoice::Relative),
        true,
        Verbosity::Normal,
        true,
    );
    assert_eq!(json_pres, Presentation::json());

    let json_verbose = Presentation::resolve_with_tty(
        ColorChoice::Always,
        false,
        Some(TimeChoice::Relative),
        true,
        Verbosity::Verbose,
        true,
    );
    assert!(!json_verbose.color);
    assert!(!json_verbose.pager);
    assert_eq!(json_verbose.time, TimeFormat::Utc);
    assert!(json_verbose.json);
    assert_eq!(json_verbose.verbosity, Verbosity::Verbose);
}

#[test]
fn time_and_pager_resolution_adapt_to_tty_and_flags() {
    let tty = Presentation::resolve_with_tty(
        ColorChoice::Auto,
        false,
        None,
        false,
        Verbosity::Normal,
        true,
    );
    assert!(tty.pager);
    assert_eq!(tty.time, TimeFormat::Relative);
    assert_eq!(tty.verbosity, Verbosity::Normal);

    let tty_no_pager = Presentation::resolve_with_tty(
        ColorChoice::Auto,
        true,
        Some(TimeChoice::Utc),
        false,
        Verbosity::Quiet,
        true,
    );
    assert!(!tty_no_pager.pager);
    assert_eq!(tty_no_pager.time, TimeFormat::Utc);
    assert!(tty_no_pager.is_quiet());

    let piped = Presentation::resolve_with_tty(
        ColorChoice::Auto,
        false,
        None,
        false,
        Verbosity::Verbose,
        false,
    );
    assert!(!piped.pager);
    assert_eq!(piped.time, TimeFormat::Utc);
    assert!(piped.is_verbose());

    let piped_rel = Presentation::resolve_with_tty(
        ColorChoice::Auto,
        false,
        Some(TimeChoice::Relative),
        false,
        Verbosity::Normal,
        false,
    );
    assert!(!piped_rel.pager);
    assert_eq!(piped_rel.time, TimeFormat::Relative);
}

#[test]
fn shortest_unique_prefixes_handles_collisions_duplicates_and_short_ids() {
    let ids = ["abcdef12", "abcd9999", "abcdef12", "ab", "zzzzzzzz", ""];
    let map = shortest_unique_prefixes(ids, MIN_UNIQUE_PREFIX);
    assert_eq!(map.get("abcdef12"), Some(&5));
    assert_eq!(map.get("abcd9999"), Some(&5));
    assert_eq!(map.get("zzzzzzzz"), Some(&4));
    assert_eq!(map.get("ab"), Some(&2));
    assert_eq!(map.get(""), Some(&0));

    // Colliding beyond displayed length never panics when formatting.
    let styled = Style::colored().format_unique_prefix("abcdef12", 12, Style::change_id_unique);
    assert_eq!(styled, "\x1b[1;35mabcdef12\x1b[0m");

    // Normal split highlights prefix and dims suffix.
    let split = Style::colored().format_unique_prefix("abcdef12", 5, Style::change_id_unique);
    assert_eq!(split, "\x1b[1;35mabcde\x1b[0m\x1b[2mf12\x1b[0m");

    // Plain style emits zero escape bytes.
    let plain = Style::plain().format_unique_prefix("abcdef12", 5, Style::change_id_unique);
    assert_eq!(plain, "abcdef12");
    assert!(!plain.as_bytes().contains(&0x1b));
}

#[test]
fn relative_time_handles_past_present_future_and_extreme_values() {
    let now = 1_700_000_000_000u64; // 2023-11-14T22:13:20Z
    assert_eq!(format_relative_time(now, now), "just now");
    assert_eq!(format_relative_time(now - 59_999, now), "just now");
    assert_eq!(format_relative_time(now - 60_000, now), "1m ago");
    assert_eq!(format_relative_time(now - 5 * 60_000, now), "5m ago");
    assert_eq!(format_relative_time(now - 3 * 3_600_000, now), "3h ago");
    assert_eq!(format_relative_time(now - 4 * 86_400_000, now), "4d ago");
    assert_eq!(
        format_relative_time(now - 30 * 86_400_000, now),
        "2023-10-15"
    );

    // Future clock skew.
    assert_eq!(format_relative_time(now + 30_000, now), "just now");
    assert_eq!(format_relative_time(now + 5 * 60_000, now), "in 5m");
    assert_eq!(format_relative_time(now + 2 * 3_600_000, now), "in 2h");
    assert_eq!(format_relative_time(now + 3 * 86_400_000, now), "in 3d");
    assert_eq!(
        format_relative_time(now + 40 * 86_400_000, now),
        "2023-12-24"
    );

    // Extreme values never panic.
    assert_eq!(format_relative_time(0, now), "1970-01-01");
    assert_eq!(
        format_relative_time(u64::MAX, now),
        format!("ms:{}", u64::MAX)
    );
    assert_eq!(format_relative_time(0, u64::MAX), "1970-01-01");
}

#[test]
fn pager_command_resolution_and_missing_binary_fallback() {
    let mut env = EnvGuard::new();
    env.remove("ORD_PAGER");
    env.remove("PAGER");
    #[cfg(not(windows))]
    assert_eq!(
        resolve_pager_command(None),
        Some(("less".to_owned(), vec!["-FRX".to_owned()]))
    );

    env.set("PAGER", "more -s");
    assert_eq!(
        resolve_pager_command(None),
        Some(("more".to_owned(), vec!["-s".to_owned()]))
    );

    env.set("ORD_PAGER", "less '-R' \"--quit-if-one-screen\"");
    assert_eq!(
        resolve_pager_command(None),
        Some((
            "less".to_owned(),
            vec!["-R".to_owned(), "--quit-if-one-screen".to_owned()]
        ))
    );

    env.set("ORD_PAGER", "   ");
    assert_eq!(resolve_pager_command(None), None);

    // Unavailable pager returns Ok(false) so caller falls back cleanly.
    assert!(!try_run_pager("/nonexistent-ord-pager-binary-for-test", &[], "hello\n").unwrap());
}

#[test]
fn vt_enablement_fallback_disables_auto_color_on_failed_console_only() {
    use std::cell::Cell;

    let mut env = EnvGuard::new();
    env.remove("NO_COLOR");
    env.remove("TERM");
    env.remove("CLICOLOR_FORCE");

    // Auto + interactive + VT enabled => color on.
    let calls = Cell::new(0usize);
    let enabled = Presentation::resolve_with_tty_and_vt(
        ColorChoice::Auto,
        false,
        None,
        false,
        Verbosity::Normal,
        true,
        || {
            calls.set(calls.get() + 1);
            VtEnableResult::Enabled
        },
    );
    assert!(enabled.color);
    assert_eq!(calls.get(), 1);

    // Auto + interactive + non-console PTY (e.g. MinTTY/MSYS2) => color stays on.
    calls.set(0);
    let pty = Presentation::resolve_with_tty_and_vt(
        ColorChoice::Auto,
        false,
        None,
        false,
        Verbosity::Normal,
        true,
        || {
            calls.set(calls.get() + 1);
            VtEnableResult::NotConsole
        },
    );
    assert!(pty.color);
    assert_eq!(calls.get(), 1);

    // Auto + interactive + legacy console SetConsoleMode failure => plain text (zero 0x1b).
    calls.set(0);
    let failed = Presentation::resolve_with_tty_and_vt(
        ColorChoice::Auto,
        false,
        None,
        false,
        Verbosity::Normal,
        true,
        || {
            calls.set(calls.get() + 1);
            VtEnableResult::Failed
        },
    );
    assert!(!failed.color);
    assert_eq!(calls.get(), 1);
    let rendered = failed.style().ok("clean");
    assert_eq!(rendered, "clean");
    assert!(!rendered.as_bytes().contains(&0x1b));

    // Explicit --color=always keeps color on even if VT enablement fails.
    calls.set(0);
    let forced_always = Presentation::resolve_with_tty_and_vt(
        ColorChoice::Always,
        false,
        None,
        false,
        Verbosity::Normal,
        true,
        || {
            calls.set(calls.get() + 1);
            VtEnableResult::Failed
        },
    );
    assert!(forced_always.color);
    assert_eq!(calls.get(), 1);

    // CLICOLOR_FORCE keeps color on even if VT enablement fails.
    env.set("CLICOLOR_FORCE", "1");
    calls.set(0);
    let forced_env = Presentation::resolve_with_tty_and_vt(
        ColorChoice::Auto,
        false,
        None,
        false,
        Verbosity::Normal,
        true,
        || {
            calls.set(calls.get() + 1);
            VtEnableResult::Failed
        },
    );
    assert!(forced_env.color);
    assert_eq!(calls.get(), 1);
    env.remove("CLICOLOR_FORCE");

    // Non-TTY, --color=never, NO_COLOR, TERM=dumb, and --json never probe VT mode.
    calls.set(0);
    let non_tty = Presentation::resolve_with_tty_and_vt(
        ColorChoice::Auto,
        false,
        None,
        false,
        Verbosity::Normal,
        false,
        || {
            calls.set(calls.get() + 1);
            VtEnableResult::Failed
        },
    );
    assert!(!non_tty.color);
    assert_eq!(calls.get(), 0);

    let never = Presentation::resolve_with_tty_and_vt(
        ColorChoice::Never,
        false,
        None,
        false,
        Verbosity::Normal,
        true,
        || {
            calls.set(calls.get() + 1);
            VtEnableResult::Failed
        },
    );
    assert!(!never.color);
    assert_eq!(calls.get(), 0);

    let json_mode = Presentation::resolve_with_tty_and_vt(
        ColorChoice::Always,
        false,
        None,
        true,
        Verbosity::Normal,
        true,
        || {
            calls.set(calls.get() + 1);
            VtEnableResult::Failed
        },
    );
    assert_eq!(json_mode, Presentation::json());
    assert_eq!(calls.get(), 0);

    env.set("NO_COLOR", "1");
    let no_color = Presentation::resolve_with_tty_and_vt(
        ColorChoice::Auto,
        false,
        None,
        false,
        Verbosity::Normal,
        true,
        || {
            calls.set(calls.get() + 1);
            VtEnableResult::Failed
        },
    );
    assert!(!no_color.color);
    assert_eq!(calls.get(), 0);
    env.remove("NO_COLOR");

    env.set("TERM", "dumb");
    let dumb = Presentation::resolve_with_tty_and_vt(
        ColorChoice::Auto,
        false,
        None,
        false,
        Verbosity::Normal,
        true,
        || {
            calls.set(calls.get() + 1);
            VtEnableResult::Failed
        },
    );
    assert!(!dumb.color);
    assert_eq!(calls.get(), 0);
}

#[test]
fn windows_default_pager_prefers_path_then_git_usr_bin_then_git_bin_then_none() {
    let dir = crate::ops::test_support::TestDir::new();
    let git_root = dir.0.join("Git");
    let git_cmd = git_root.join("cmd");
    let git_usr_bin = git_root.join("usr").join("bin");
    let git_bin = git_root.join("bin");
    std::fs::create_dir_all(&git_cmd).unwrap();
    std::fs::create_dir_all(&git_usr_bin).unwrap();
    std::fs::create_dir_all(&git_bin).unwrap();

    let git_exe = git_cmd.join("git.exe");
    std::fs::write(&git_exe, b"").unwrap();
    let usr_bin_less = git_usr_bin.join("less.exe");
    let bin_less = git_bin.join("less.exe");

    // Neither PATH nor Git has less.exe => None (no more.com fallback).
    assert_eq!(resolve_windows_default_pager(None, Some(&git_exe)), None);
    assert_eq!(resolve_windows_default_pager(None, None), None);

    // Only bin\less.exe exists => resolves bin\less.exe with ["-FRX"].
    std::fs::write(&bin_less, b"").unwrap();
    assert_eq!(
        resolve_windows_default_pager(None, Some(&git_exe)),
        Some((
            bin_less.to_string_lossy().into_owned(),
            vec!["-FRX".to_owned()]
        ))
    );

    // Both usr\bin\less.exe and bin\less.exe exist => prefers usr\bin\less.exe.
    std::fs::write(&usr_bin_less, b"").unwrap();
    assert_eq!(
        resolve_windows_default_pager(None, Some(&git_exe)),
        Some((
            usr_bin_less.to_string_lossy().into_owned(),
            vec!["-FRX".to_owned()]
        ))
    );

    // less on PATH takes precedence over Git-relative less.exe.
    assert_eq!(
        resolve_windows_default_pager(Some(dir.0.join("path-less.exe")), Some(&git_exe)),
        Some(("less".to_owned(), vec!["-FRX".to_owned()]))
    );
}

#[cfg(unix)]
#[test]
fn try_run_pager_resolves_program_through_executable_command_for_and_env_path() {
    use std::os::unix::fs::PermissionsExt;

    let dir = crate::ops::test_support::TestDir::new();
    let bin = dir.0.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let capture = dir.0.join("captured.txt");
    let pager = bin.join("ord-test-pager");
    std::fs::write(
        &pager,
        format!("#!/bin/sh\ncat > \"{}\"\n", capture.display()),
    )
    .unwrap();
    std::fs::set_permissions(&pager, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mut env = EnvGuard::new();
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut entries = vec![bin];
    entries.extend(std::env::split_paths(&path));
    env.set("PATH", std::env::join_paths(entries).unwrap());

    assert!(try_run_pager("ord-test-pager", &[], "paged-output\n").unwrap());
    assert_eq!(std::fs::read_to_string(&capture).unwrap(), "paged-output\n");
}

#[cfg(windows)]
#[test]
fn try_run_pager_spawns_extensionless_cmd_and_bat_shims_via_pathext() {
    let dir = crate::ops::test_support::TestDir::new();
    let bin = dir.0.join("bin");
    std::fs::create_dir_all(&bin).unwrap();

    let cmd_out = dir.0.join("cmd-out.txt");
    let bat_out = dir.0.join("bat-out.txt");
    std::fs::write(
        bin.join("mypager.cmd"),
        format!("@echo off\r\nfindstr \"^\" > \"{}\"\r\n", cmd_out.display()),
    )
    .unwrap();
    std::fs::write(
        bin.join("batpager.bat"),
        format!("@echo off\r\nfindstr \"^\" > \"{}\"\r\n", bat_out.display()),
    )
    .unwrap();

    let mut env = EnvGuard::new();
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut entries = vec![bin.clone()];
    entries.extend(std::env::split_paths(&path));
    env.set("PATH", std::env::join_paths(entries).unwrap());
    env.set("PATHEXT", ".CMD;.BAT;.EXE");

    assert!(try_run_pager("mypager", &[], "hello-cmd\r\n").unwrap());
    assert!(std::fs::read_to_string(&cmd_out)
        .unwrap()
        .contains("hello-cmd"));

    assert!(try_run_pager("batpager", &[], "hello-bat\r\n").unwrap());
    assert!(std::fs::read_to_string(&bat_out)
        .unwrap()
        .contains("hello-bat"));
}

#[cfg(windows)]
#[test]
fn resolve_pager_command_discovers_git_for_windows_less_when_unset() {
    let dir = crate::ops::test_support::TestDir::new();
    let empty_path = dir.0.join("empty-path");
    let git_root = dir.0.join("Git");
    let git_cmd = git_root.join("cmd");
    let git_usr_bin = git_root.join("usr").join("bin");
    std::fs::create_dir_all(&empty_path).unwrap();
    std::fs::create_dir_all(&git_cmd).unwrap();
    std::fs::create_dir_all(&git_usr_bin).unwrap();

    let git_exe = git_cmd.join("git.exe");
    let less_exe = git_usr_bin.join("less.exe");
    std::fs::write(&git_exe, b"").unwrap();
    std::fs::write(&less_exe, b"").unwrap();

    let mut env = EnvGuard::new();
    env.remove("ORD_PAGER");
    env.remove("PAGER");
    env.set("PATH", &empty_path);
    env.set("ORD_GIT", &git_exe);

    let (program, args) = resolve_pager_command().expect("expected Git-relative less.exe");
    assert_eq!(args, vec!["-FRX".to_owned()]);
    assert_eq!(
        std::fs::canonicalize(program).unwrap(),
        std::fs::canonicalize(&less_exe).unwrap()
    );
}

#[test]
fn intraline_emphasis_styles_respect_enabled_flag() {
    let colored = Style::colored();
    assert_eq!(colored.added_emphasis("new"), "\x1b[1;7;32mnew\x1b[0m");
    assert_eq!(colored.deleted_emphasis("old"), "\x1b[1;7;31mold\x1b[0m");
    assert_eq!(colored.added_emphasis(""), "");
    assert_eq!(colored.deleted_emphasis(""), "");

    let plain = Style::plain();
    let added = plain.added_emphasis("new");
    let deleted = plain.deleted_emphasis("old");
    assert_eq!(added, "new");
    assert_eq!(deleted, "old");
    assert!(!added.as_bytes().contains(&0x1b));
    assert!(!deleted.as_bytes().contains(&0x1b));
}

#[test]
fn resolve_skips_tty_probe_when_json_or_settings_are_fixed() {
    use std::cell::Cell;

    let mut env = EnvGuard::new();
    env.remove("NO_COLOR");
    env.remove("TERM");
    env.remove("CLICOLOR_FORCE");

    let probe = |color, no_pager, time, is_json, tty_val| {
        let calls = Cell::new(0usize);
        let pres = Presentation::resolve_with_tty_probe_and_vt(
            color,
            no_pager,
            time,
            is_json,
            Verbosity::Normal,
            || {
                calls.set(calls.get() + 1);
                tty_val
            },
            || VtEnableResult::Enabled,
        );
        (pres, calls.get())
    };

    // JSON mode never probes TTY, even when flags would otherwise ask for it.
    let (pres, calls) = probe(ColorChoice::Auto, false, None, true, true);
    assert_eq!(pres, Presentation::json());
    assert_eq!(calls, 0);

    // Explicit flags disabling color, pager, and fixing time never probe TTY.
    let (pres, calls) = probe(ColorChoice::Never, true, Some(TimeChoice::Utc), false, true);
    assert_eq!(pres, Presentation::plain());
    assert_eq!(calls, 0);

    // Explicit --color=always with fixed pager/time probes TTY once so Win32 VT
    // mode can be enabled when stdout is an interactive console.
    let (pres, calls) = probe(
        ColorChoice::Always,
        true,
        Some(TimeChoice::Relative),
        false,
        false,
    );
    assert!(pres.color);
    assert!(!pres.pager);
    assert_eq!(pres.time, TimeFormat::Relative);
    assert_eq!(calls, 1);

    // NO_COLOR with --no-pager and explicit --time also skips TTY probe.
    env.set("NO_COLOR", "1");
    let (pres, calls) = probe(ColorChoice::Auto, true, Some(TimeChoice::Utc), false, true);
    assert_eq!(pres, Presentation::plain());
    assert_eq!(calls, 0);

    // TERM=dumb with --no-pager and explicit --time also skips TTY probe.
    env.remove("NO_COLOR");
    env.set("TERM", "dumb");
    let (pres, calls) = probe(ColorChoice::Auto, true, Some(TimeChoice::Utc), false, true);
    assert_eq!(pres, Presentation::plain());
    assert_eq!(calls, 0);

    // When TTY is needed by multiple settings, probe runs at most once.
    env.remove("TERM");
    let (pres, calls) = probe(ColorChoice::Auto, false, None, false, true);
    assert!(pres.color);
    assert!(pres.pager);
    assert_eq!(pres.time, TimeFormat::Relative);
    assert_eq!(calls, 1);
}

#[test]
fn stderr_color_resolves_independently_from_stdout_tty() {
    let mut env = EnvGuard::new();
    env.remove("NO_COLOR");
    env.remove("TERM");
    env.remove("CLICOLOR_FORCE");

    // Redirecting stdout does not disable interactive stderr color.
    let stdout_piped = Presentation::resolve_with_ttys(
        ColorChoice::Auto,
        false,
        None,
        false,
        Verbosity::Normal,
        false,
        true,
    );
    assert!(!stdout_piped.color);
    assert!(stdout_piped.stderr_color);
    assert!(!stdout_piped.style().is_enabled());
    assert!(stdout_piped.stderr_style().is_enabled());

    // Redirecting stderr disables stderr color even when stdout is a TTY.
    let stderr_piped = Presentation::resolve_with_ttys(
        ColorChoice::Auto,
        false,
        None,
        false,
        Verbosity::Normal,
        true,
        false,
    );
    assert!(stderr_piped.color);
    assert!(!stderr_piped.stderr_color);
    assert!(stderr_piped.style().is_enabled());
    assert!(!stderr_piped.stderr_style().is_enabled());

    // NO_COLOR, TERM=dumb, --color=never, and --json all disable stderr color.
    env.set("NO_COLOR", "1");
    assert!(
        !Presentation::resolve_with_ttys(
            ColorChoice::Auto,
            false,
            None,
            false,
            Verbosity::Normal,
            true,
            true
        )
        .stderr_color
    );
    env.remove("NO_COLOR");
    env.set("TERM", "dumb");
    assert!(
        !Presentation::resolve_with_ttys(
            ColorChoice::Auto,
            false,
            None,
            false,
            Verbosity::Normal,
            true,
            true
        )
        .stderr_color
    );
    env.remove("TERM");
    assert!(
        !Presentation::resolve_with_ttys(
            ColorChoice::Never,
            false,
            None,
            false,
            Verbosity::Normal,
            true,
            true
        )
        .stderr_color
    );
    assert!(
        !Presentation::resolve_with_ttys(
            ColorChoice::Always,
            false,
            None,
            true,
            Verbosity::Normal,
            true,
            true
        )
        .stderr_color
    );

    // CLICOLOR_FORCE and --color=always enable stderr color on non-TTY stderr.
    env.set("CLICOLOR_FORCE", "1");
    assert!(
        Presentation::resolve_with_ttys(
            ColorChoice::Auto,
            false,
            None,
            false,
            Verbosity::Normal,
            false,
            false
        )
        .stderr_color
    );
    env.remove("CLICOLOR_FORCE");
    assert!(
        Presentation::resolve_with_ttys(
            ColorChoice::Always,
            false,
            None,
            false,
            Verbosity::Normal,
            false,
            false
        )
        .stderr_color
    );
}

#[test]
fn style_format_error_and_warning_emit_ansi_when_colored_and_zero_escapes_when_plain() {
    let colored_err = Style::colored().format_error("boom");
    assert_eq!(colored_err, "\x1b[1;31mord:\x1b[0m boom");

    let colored_warn = Style::colored().format_warning("careful");
    assert_eq!(colored_warn, "\x1b[1;33mord: warning:\x1b[0m careful");

    let plain_err = Style::plain().format_error("boom");
    assert_eq!(plain_err, "ord: boom");
    assert!(!plain_err.as_bytes().contains(&0x1b));

    let plain_warn = Style::plain().format_warning("careful");
    assert_eq!(plain_warn, "ord: warning: careful");
    assert!(!plain_warn.as_bytes().contains(&0x1b));
}

#[test]
fn ui_preferences_precedence_for_color_pager_and_time() {
    let mut env = EnvGuard::new();
    env.remove("NO_COLOR");
    env.remove("TERM");
    env.remove("CLICOLOR_FORCE");
    env.remove("ORD_PAGER");
    env.remove("PAGER");

    // ui.color = never disables color on TTY, overridden by --color always, --color auto, and CLICOLOR_FORCE.
    let never_color = UiPreferences {
        color: Some(ColorChoice::Never),
        ..UiPreferences::default()
    };
    assert!(
        !Presentation::resolve_with_tty_and_prefs(
            None,
            false,
            None,
            false,
            Verbosity::Normal,
            &never_color,
            true,
        )
        .color
    );
    assert!(
        Presentation::resolve_with_tty_and_prefs(
            Some(ColorChoice::Always),
            false,
            None,
            false,
            Verbosity::Normal,
            &never_color,
            false,
        )
        .color
    );
    assert!(
        Presentation::resolve_with_tty_and_prefs(
            Some(ColorChoice::Auto),
            false,
            None,
            false,
            Verbosity::Normal,
            &never_color,
            true,
        )
        .color
    );
    env.set("CLICOLOR_FORCE", "1");
    assert!(
        Presentation::resolve_with_tty_and_prefs(
            None,
            false,
            None,
            false,
            Verbosity::Normal,
            &never_color,
            true,
        )
        .color
    );
    env.remove("CLICOLOR_FORCE");

    // ui.color = always enables color even on non-TTY, overridden by NO_COLOR, TERM=dumb, --color never, --color auto, and --json.
    let always_color = UiPreferences {
        color: Some(ColorChoice::Always),
        ..UiPreferences::default()
    };
    assert!(
        Presentation::resolve_with_tty_and_prefs(
            None,
            false,
            None,
            false,
            Verbosity::Normal,
            &always_color,
            false,
        )
        .color
    );
    assert!(
        !Presentation::resolve_with_tty_and_prefs(
            Some(ColorChoice::Auto),
            false,
            None,
            false,
            Verbosity::Normal,
            &always_color,
            false,
        )
        .color
    );
    env.set("NO_COLOR", "1");
    assert!(
        !Presentation::resolve_with_tty_and_prefs(
            None,
            false,
            None,
            false,
            Verbosity::Normal,
            &always_color,
            true,
        )
        .color
    );
    env.remove("NO_COLOR");
    env.set("TERM", "dumb");
    assert!(
        !Presentation::resolve_with_tty_and_prefs(
            None,
            false,
            None,
            false,
            Verbosity::Normal,
            &always_color,
            true,
        )
        .color
    );
    env.remove("TERM");

    // ui.pager = never disables paging on TTY unless ORD_PAGER/PAGER overrides it.
    let never_pager = UiPreferences {
        pager: Some("never".to_owned()),
        ..UiPreferences::default()
    };
    assert!(
        !Presentation::resolve_with_tty_and_prefs(
            None,
            false,
            None,
            false,
            Verbosity::Normal,
            &never_pager,
            true,
        )
        .pager
    );
    assert_eq!(resolve_pager_command(Some("never")), None);
    env.set("ORD_PAGER", "cat");
    assert!(
        Presentation::resolve_with_tty_and_prefs(
            None,
            false,
            None,
            false,
            Verbosity::Normal,
            &never_pager,
            true,
        )
        .pager
    );
    assert_eq!(
        resolve_pager_command(Some("never")),
        Some(("cat".to_owned(), Vec::new()))
    );
    env.remove("ORD_PAGER");

    // Custom ui.pager command runs when ORD_PAGER and PAGER are unset, and ORD_PAGER="" disables it.
    assert_eq!(
        resolve_pager_command(Some("less -R")),
        Some(("less".to_owned(), vec!["-R".to_owned()]))
    );
    env.set("PAGER", "more");
    assert_eq!(
        resolve_pager_command(Some("less -R")),
        Some(("more".to_owned(), Vec::new()))
    );
    env.set("ORD_PAGER", "");
    assert_eq!(resolve_pager_command(Some("less -R")), None);
    env.remove("ORD_PAGER");
    env.remove("PAGER");

    // ui.time controls timestamp format when --time is omitted; --time and --json override it.
    let utc_time = UiPreferences {
        time: Some(TimePref::Utc),
        ..UiPreferences::default()
    };
    assert_eq!(
        Presentation::resolve_with_tty_and_prefs(
            None,
            false,
            None,
            false,
            Verbosity::Normal,
            &utc_time,
            true,
        )
        .time,
        TimeFormat::Utc
    );
    assert_eq!(
        Presentation::resolve_with_tty_and_prefs(
            None,
            false,
            Some(TimeChoice::Relative),
            false,
            Verbosity::Normal,
            &utc_time,
            true,
        )
        .time,
        TimeFormat::Relative
    );
    let rel_time = UiPreferences {
        time: Some(TimePref::Relative),
        ..UiPreferences::default()
    };
    assert_eq!(
        Presentation::resolve_with_tty_and_prefs(
            None,
            false,
            None,
            false,
            Verbosity::Normal,
            &rel_time,
            false,
        )
        .time,
        TimeFormat::Relative
    );
    assert_eq!(
        Presentation::resolve_with_tty_and_prefs(
            None,
            false,
            None,
            true,
            Verbosity::Normal,
            &rel_time,
            true,
        ),
        Presentation::json()
    );

    // validate_pager_command accepts auto, never, and valid commands; rejects blank and unterminated quotes.
    assert!(validate_pager_command("auto").is_ok());
    assert!(validate_pager_command("never").is_ok());
    assert!(validate_pager_command("less -FRX").is_ok());
    assert!(validate_pager_command("   ").is_err());
    assert!(validate_pager_command("less 'unterminated").is_err());
    assert!(validate_pager_command("\"\"").is_err());
}
