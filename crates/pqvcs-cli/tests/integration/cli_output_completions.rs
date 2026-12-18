//! Integration tests for `--color`, `--no-pager`, `NO_COLOR`, and
//! `ord completions <shell>`.

use std::fs;
use std::process::Output;

use crate::common::Sor;

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

fn ok(out: Output) -> Output {
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout: {}\nstderr: {}",
        stdout(&out),
        stderr(&out)
    );
    out
}

fn init_with_change(name: &str) -> Sor {
    let sor = Sor::new(name);
    ok(sor.run(["init", "--no-git"]));
    fs::write(sor.work().join("café.txt"), b"hello\n").unwrap();
    ok(sor.run(["save", "-m", "initial café"]));
    fs::write(sor.work().join("café.txt"), b"updated\n").unwrap();
    fs::write(sor.work().join("added.txt"), b"new\n").unwrap();
    sor
}

#[test]
fn color_flags_control_ansi_output_on_log_status_and_who() {
    let sor = init_with_change("output-color");

    for args in [
        &["status"][..],
        &["log"][..],
        &["log", "--ops"][..],
        &["who"][..],
        &["who", "café.txt"][..],
    ] {
        // Default (--color=auto) on a non-TTY pipe emits no ANSI escapes.
        let auto = ok(sor.run(args));
        let auto_text = stdout(&auto);
        assert!(
            !auto_text.contains('\x1b'),
            "piped auto output should be plain for {args:?}: {auto_text:?}"
        );

        // --color=never emits no ANSI escapes.
        let mut never_args = vec!["--color=never"];
        never_args.extend_from_slice(args);
        let never = ok(sor.run(&never_args));
        assert_eq!(stdout(&never), auto_text, "{args:?}");

        // --color=always emits ANSI SGR sequences even when piped and NO_COLOR is set.
        let mut always_args = vec!["--color=always"];
        always_args.extend_from_slice(args);
        let mut cmd = sor.command(&always_args);
        cmd.env("NO_COLOR", "1").env("TERM", "dumb");
        let always = ok(cmd.output().unwrap());
        let always_text = stdout(&always);
        assert!(
            always_text.contains("\x1b["),
            "--color=always should emit ANSI SGR codes for {args:?}: {always_text:?}"
        );
    }

    // Printable UTF-8 is preserved in status and log output.
    let status_text = stdout(&ok(sor.run(["status"])));
    assert!(status_text.contains("modified café.txt"), "{status_text}");
    let log_text = stdout(&ok(sor.run(["log"])));
    assert!(log_text.contains("initial café"), "{log_text}");
}

#[test]
fn no_pager_flag_is_accepted_globally() {
    let sor = init_with_change("output-no-pager");

    for args in [
        &["--no-pager", "status"][..],
        &["status", "--no-pager"][..],
        &["--no-pager", "log"][..],
        &["log", "--no-pager"][..],
        &["--no-pager", "who"][..],
        &["who", "--no-pager"][..],
    ] {
        let mut cmd = sor.command(args);
        cmd.env("ORD_PAGER", "ord-nonexistent-pager-binary");
        let out = ok(cmd.output().unwrap());
        assert!(!stdout(&out).is_empty(), "{args:?}");
    }
}

#[test]
fn json_commands_remain_plain_even_with_color_always() {
    let sor = Sor::new("output-json-color-always");
    let plain = ok(sor.run(["version", "--json"]));
    let colored = ok(sor.run(["--color=always", "version", "--json"]));
    assert_eq!(colored.stdout, plain.stdout);
    assert!(!colored.stdout.contains(&0x1b));
}

#[test]
fn completions_generate_scripts_for_all_shells_outside_a_repo() {
    let sor = Sor::new("completions-all");

    for (shell, markers) in [
        (
            "bash",
            &[
                "complete -F _ord_completions -o bashdefault -o default ord",
                "complete -F _ord_completions -o bashdefault -o default ordinality",
                "--color",
                "--no-pager",
                "completions",
                "git__sync",
            ][..],
        ),
        (
            "zsh",
            &[
                "#compdef ord ordinality",
                "compdef _ord ord ordinality",
                "--color",
                "--no-pager",
                "_ord_completions",
                "_ord_git",
            ][..],
        ),
        (
            "fish",
            &[
                "complete -c ord ",
                "complete -c ordinality ",
                "-l color",
                "-l no-pager",
                "bash zsh fish powershell",
            ][..],
        ),
        (
            "powershell",
            &[
                "Register-ArgumentCompleter -Native -CommandName @('ord', 'ordinality')",
                "'--color'",
                "'--no-pager'",
                "'completions'",
                "'git__sync'",
            ][..],
        ),
    ] {
        let out = ok(sor.run(["completions", shell]));
        let script = stdout(&out);
        assert!(stderr(&out).is_empty(), "{shell}: {}", stderr(&out));
        for marker in markers {
            assert!(
                script.contains(marker),
                "{shell} completion missing {marker:?}"
            );
        }

        #[cfg(unix)]
        if shell == "bash" {
            let mut bash = std::process::Command::new("bash");
            bash.arg("-n")
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            let mut child = bash.spawn().unwrap();
            use std::io::Write as _;
            child
                .stdin
                .take()
                .unwrap()
                .write_all(script.as_bytes())
                .unwrap();
            let check = child.wait_with_output().unwrap();
            assert!(
                check.status.success(),
                "bash -n failed: {}",
                String::from_utf8_lossy(&check.stderr)
            );
        }
    }
}
