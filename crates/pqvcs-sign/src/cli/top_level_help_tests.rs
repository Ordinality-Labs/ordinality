use std::cell::Cell;
use std::ffi::OsString;

use pqvcs_platform_signers::win_console::VtEnableResult;

use super::top_level_help::{
    resolve_top_level_help_with_vt, TopLevelHelpStream, TOP_LEVEL_LONG_HELP_ANSI,
    TOP_LEVEL_LONG_HELP_PLAIN, TOP_LEVEL_SHORT_HELP_ANSI, TOP_LEVEL_SHORT_HELP_PLAIN,
};

fn os_args(items: &[&str]) -> Vec<OsString> {
    items.iter().map(OsString::from).collect()
}

#[test]
fn top_level_help_gates_interactive_ansi_on_target_stream_vt_result() {
    if std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty())
        && std::env::var_os("TERM").is_none_or(|v| v != "dumb")
        && std::env::var_os("CLICOLOR_FORCE").is_none_or(|v| v.is_empty() || v == "0")
        && std::env::var_os("CLICOLOR").is_none_or(|v| v != "0")
    {
        for (vt, expect_ansi) in [
            (VtEnableResult::Enabled, true),
            (VtEnableResult::NotConsole, true),
            (VtEnableResult::Failed, false),
        ] {
            let stdout_cases: &[(&[&str], &str, &str)] = &[
                (
                    &["pqvcs-sign.exe", "-h"],
                    TOP_LEVEL_SHORT_HELP_ANSI,
                    TOP_LEVEL_SHORT_HELP_PLAIN,
                ),
                (
                    &["pqvcs-sign.exe", "--help"],
                    TOP_LEVEL_LONG_HELP_ANSI,
                    TOP_LEVEL_LONG_HELP_PLAIN,
                ),
                (
                    &["pqvcs-sign.exe", "help"],
                    TOP_LEVEL_LONG_HELP_ANSI,
                    TOP_LEVEL_LONG_HELP_PLAIN,
                ),
            ];
            for &(args, ansi_text, plain_text) in stdout_cases {
                let (out_vt, err_vt) = (Cell::new(0usize), Cell::new(0usize));
                let help = resolve_top_level_help_with_vt(
                    &os_args(args),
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
                &os_args(&["pqvcs-sign.exe"]),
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
    }
}

#[test]
fn top_level_help_forced_and_suppressed_color_vt_behavior() {
    let tty_vt = Cell::new(0usize);
    let forced_tty = resolve_top_level_help_with_vt(
        &os_args(&["pqvcs-sign.exe", "--color=always", "--help"]),
        || true,
        || false,
        || {
            tty_vt.set(tty_vt.get() + 1);
            VtEnableResult::Failed
        },
        || unreachable!("stderr VT should not be called for --help"),
    )
    .unwrap();
    assert_eq!(forced_tty.text, TOP_LEVEL_LONG_HELP_ANSI);
    assert_eq!(tty_vt.get(), 1);

    let pipe_vt = Cell::new(0usize);
    let forced_pipe = resolve_top_level_help_with_vt(
        &os_args(&["pqvcs-sign.exe", "--color=always", "--help"]),
        || false,
        || false,
        || {
            pipe_vt.set(pipe_vt.get() + 1);
            VtEnableResult::Failed
        },
        || unreachable!("stderr VT should not be called for --help"),
    )
    .unwrap();
    assert_eq!(forced_pipe.text, TOP_LEVEL_LONG_HELP_ANSI);
    assert_eq!(pipe_vt.get(), 0);

    for args in [
        &["pqvcs-sign.exe", "--color=never", "--help"][..],
        &["pqvcs-sign.exe", "--color=always", "--json", "--help"],
    ] {
        let calls = Cell::new(0usize);
        let help = resolve_top_level_help_with_vt(
            &os_args(args),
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
        assert_eq!(help.text, TOP_LEVEL_LONG_HELP_PLAIN, "args={args:?}");
        assert_eq!(calls.get(), 0, "args={args:?}");
    }
}
