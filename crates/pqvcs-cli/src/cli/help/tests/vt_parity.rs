use std::cell::Cell;
use std::ffi::OsString;

use pqvcs_cli_core::env::EnvGuard;
use pqvcs_cli_runtime::VtEnableResult;

use crate::cli::help::top_level::resolve_top_level_help_with_vt;
use crate::cli::help::{
    TopLevelHelpStream, TOP_LEVEL_ALL_HELP_ANSI, TOP_LEVEL_ALL_HELP_PLAIN,
    TOP_LEVEL_LONG_HELP_ANSI, TOP_LEVEL_LONG_HELP_PLAIN, TOP_LEVEL_SHORT_HELP_ANSI,
    TOP_LEVEL_SHORT_HELP_PLAIN,
};

#[test]
fn top_level_help_fast_path_gates_ansi_on_target_stream_vt_result() {
    let os = |items: &[&str]| -> Vec<OsString> { items.iter().map(OsString::from).collect() };

    let mut env = EnvGuard::new();
    env.remove("NO_COLOR");
    env.remove("TERM");
    env.remove("CLICOLOR");
    env.remove("CLICOLOR_FORCE");

    // Interactive Auto mode gates ANSI on target-stream VT enablement.
    for (vt, expect_ansi) in [
        (VtEnableResult::Enabled, true),
        (VtEnableResult::NotConsole, true),
        (VtEnableResult::Failed, false),
    ] {
        let stdout_cases: &[(&[&str], &str, &str)] = &[
            (
                &["ord.exe", "-h"],
                TOP_LEVEL_SHORT_HELP_ANSI,
                TOP_LEVEL_SHORT_HELP_PLAIN,
            ),
            (
                &["ord.exe", "--help"],
                TOP_LEVEL_LONG_HELP_ANSI,
                TOP_LEVEL_LONG_HELP_PLAIN,
            ),
            (
                &["ord.exe", "help"],
                TOP_LEVEL_LONG_HELP_ANSI,
                TOP_LEVEL_LONG_HELP_PLAIN,
            ),
            (
                &["ord.exe", "help", "--all"],
                TOP_LEVEL_ALL_HELP_ANSI,
                TOP_LEVEL_ALL_HELP_PLAIN,
            ),
        ];
        for &(args, ansi_text, plain_text) in stdout_cases {
            let (out_vt, err_vt) = (Cell::new(0usize), Cell::new(0usize));
            let help = resolve_top_level_help_with_vt(
                &os(args),
                || true,
                || false,
                || {
                    out_vt.set(out_vt.get() + 1);
                    vt
                },
                || {
                    err_vt.set(err_vt.get() + 1);
                    vt
                },
            )
            .unwrap();
            assert_eq!(help.stream, TopLevelHelpStream::Stdout);
            assert_eq!(help.exit_code, 0);
            assert_eq!(help.text, if expect_ansi { ansi_text } else { plain_text });
            assert_eq!(
                (out_vt.get(), err_vt.get()),
                (1, 0),
                "args={args:?} vt={vt:?}"
            );
            if !expect_ansi {
                assert!(!help.text.as_bytes().contains(&0x1b));
            }
        }

        let (out_vt, err_vt) = (Cell::new(0usize), Cell::new(0usize));
        let bare = resolve_top_level_help_with_vt(
            &os(&["ord.exe"]),
            || false,
            || true,
            || {
                out_vt.set(out_vt.get() + 1);
                vt
            },
            || {
                err_vt.set(err_vt.get() + 1);
                vt
            },
        )
        .unwrap();
        assert_eq!(bare.stream, TopLevelHelpStream::Stderr);
        assert_eq!(bare.exit_code, 2);
        assert_eq!(
            bare.text,
            if expect_ansi {
                TOP_LEVEL_SHORT_HELP_ANSI
            } else {
                TOP_LEVEL_SHORT_HELP_PLAIN
            }
        );
        assert_eq!((out_vt.get(), err_vt.get()), (0, 1), "vt={vt:?}");
        if !expect_ansi {
            assert!(!bare.text.as_bytes().contains(&0x1b));
        }
    }

    // Forced color (--color=always and CLICOLOR_FORCE=1) attempts VT enablement on a
    // TTY without downgrading to plain text on Failed, and skips VT off-TTY.
    let always_tty_vt = Cell::new(0usize);
    let always_tty = resolve_top_level_help_with_vt(
        &os(&["ord.exe", "--color=always", "--help"]),
        || true,
        || false,
        || {
            always_tty_vt.set(always_tty_vt.get() + 1);
            VtEnableResult::Failed
        },
        || unreachable!("stderr VT should not be called for --help"),
    )
    .unwrap();
    assert_eq!(always_tty.text, TOP_LEVEL_LONG_HELP_ANSI);
    assert_eq!(always_tty_vt.get(), 1);

    let always_pipe_vt = Cell::new(0usize);
    let always_pipe = resolve_top_level_help_with_vt(
        &os(&["ord.exe", "--color=always", "--help"]),
        || false,
        || false,
        || {
            always_pipe_vt.set(always_pipe_vt.get() + 1);
            VtEnableResult::Failed
        },
        || unreachable!("stderr VT should not be called for --help"),
    )
    .unwrap();
    assert_eq!(always_pipe.text, TOP_LEVEL_LONG_HELP_ANSI);
    assert_eq!(always_pipe_vt.get(), 0);

    env.set("CLICOLOR_FORCE", "1");
    let force_tty_vt = Cell::new(0usize);
    let force_tty = resolve_top_level_help_with_vt(
        &os(&["ord.exe"]),
        || false,
        || true,
        || unreachable!("stdout VT should not be called for bare ord"),
        || {
            force_tty_vt.set(force_tty_vt.get() + 1);
            VtEnableResult::Failed
        },
    )
    .unwrap();
    assert_eq!(force_tty.text, TOP_LEVEL_SHORT_HELP_ANSI);
    assert_eq!(force_tty_vt.get(), 1);
    env.remove("CLICOLOR_FORCE");

    // Non-TTY, --color=never, --json, NO_COLOR, TERM=dumb, and CLICOLOR=0 never probe VT.
    let vt_calls = Cell::new(0usize);
    let non_tty = resolve_top_level_help_with_vt(
        &os(&["ord.exe", "--help"]),
        || false,
        || false,
        || {
            vt_calls.set(vt_calls.get() + 1);
            VtEnableResult::Enabled
        },
        || {
            vt_calls.set(vt_calls.get() + 1);
            VtEnableResult::Enabled
        },
    )
    .unwrap();
    assert_eq!(non_tty.text, TOP_LEVEL_LONG_HELP_PLAIN);
    assert_eq!(vt_calls.get(), 0);

    for (args, env_pair) in [
        (&["ord.exe", "--color=never", "--help"][..], None),
        (&["ord.exe", "--color=always", "--json", "--help"], None),
        (&["ord.exe", "--help"], Some(("NO_COLOR", "1"))),
        (&["ord.exe", "--help"], Some(("TERM", "dumb"))),
        (&["ord.exe", "--help"], Some(("CLICOLOR", "0"))),
    ] {
        if let Some((k, v)) = env_pair {
            env.set(k, v);
        }
        let calls = Cell::new(0usize);
        let help = resolve_top_level_help_with_vt(
            &os(args),
            || true,
            || true,
            || {
                calls.set(calls.get() + 1);
                VtEnableResult::Enabled
            },
            || {
                calls.set(calls.get() + 1);
                VtEnableResult::Enabled
            },
        )
        .unwrap();
        assert_eq!(
            help.text, TOP_LEVEL_LONG_HELP_PLAIN,
            "args={args:?} env={env_pair:?}"
        );
        assert_eq!(calls.get(), 0, "args={args:?} env={env_pair:?}");
        if let Some((k, _)) = env_pair {
            env.remove(k);
        }
    }
}
