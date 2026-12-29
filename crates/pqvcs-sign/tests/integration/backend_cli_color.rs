//! Integration tests for `--color`, environment precedence, and zero-dependency
//! `SignStyle` ANSI output across every `pqvcs-sign` subcommand.

use crate::common;

use std::process::Output;

use common::Tool;
use pqvcs_kernel::crypto::{KeyPair, Profile};

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            let _ = chars.by_ref().find(|&c| c == 'm');
        } else {
            out.push(ch);
        }
    }
    out
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

fn clear_color_env(cmd: &mut std::process::Command) -> &mut std::process::Command {
    cmd.env_remove("NO_COLOR")
        .env_remove("CLICOLOR")
        .env_remove("CLICOLOR_FORCE")
        .env("TERM", "xterm-256color")
}

fn run_with_color_env(tool: &Tool, args: &[&str], extra_env: &[(&str, &str)]) -> Output {
    let mut cmd = tool.command(args);
    clear_color_env(&mut cmd);
    cmd.envs(extra_env.iter().copied());
    cmd.output().unwrap()
}

fn assert_colored_matches_plain(
    tool: &Tool,
    args: &[&str],
    extra_env: &[(&str, &str)],
    label: &str,
) -> String {
    let mut plain_args = vec!["--color=never"];
    plain_args.extend_from_slice(args);
    let plain_out = run_with_color_env(tool, &plain_args, extra_env);
    assert!(
        plain_out.status.success(),
        "{label} plain failed: {}",
        stderr(&plain_out)
    );
    let plain_stdout = stdout(&plain_out);
    let plain_stderr = stderr(&plain_out);
    assert!(
        !plain_stdout.contains('\x1b'),
        "{label} plain stdout had ANSI: {plain_stdout:?}"
    );
    assert!(
        !plain_stderr.contains('\x1b'),
        "{label} plain stderr had ANSI: {plain_stderr:?}"
    );

    let mut color_args = vec!["--color=always"];
    color_args.extend_from_slice(args);
    let color_out = run_with_color_env(tool, &color_args, extra_env);
    assert!(
        color_out.status.success(),
        "{label} colored failed: {}",
        stderr(&color_out)
    );
    let color_stdout = stdout(&color_out);
    assert!(
        color_stdout.contains("\x1b["),
        "{label} colored stdout missing ANSI: {color_stdout:?}"
    );
    assert_eq!(
        strip_ansi(&color_stdout),
        plain_stdout,
        "{label} strip_ansi(colored) != plain"
    );
    color_stdout
}

#[test]
fn all_subcommands_emit_ansi_with_color_always_and_strip_to_plain() {
    let tool = Tool::new("color-subcommands");
    let (pair, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let secret_text = secret.to_text().unwrap();
    let key_id = hex::encode(pair.key_id().as_bytes());
    let env = [("PQVCS_SIGNING_KEY", secret_text.as_str())];

    // 1. --version (fast path)
    let version_colored = assert_colored_matches_plain(&tool, &["--version"], &[], "version");
    assert!(version_colored.contains("\x1b[1mpqvcs-sign\x1b[0m"));

    // 2. key (fast path)
    let key_colored = assert_colored_matches_plain(&tool, &["key"], &env, "key");
    assert!(key_colored.contains(&format!("\x1b[36m{key_id}\x1b[0m")));

    // 3. sign (with --tag upload hint)
    std::fs::write(tool.dir().join("a.bin"), b"alpha").unwrap();
    let sign_plain = run_with_color_env(
        &tool,
        &["--color=never", "sign", "--tag", "v1.0.0", "a.bin"],
        &env,
    );
    assert!(sign_plain.status.success(), "{}", stderr(&sign_plain));
    assert!(!stdout(&sign_plain).contains('\x1b'));

    std::fs::remove_file(tool.dir().join("a.bin.pqsig")).unwrap();
    let sign_colored = run_with_color_env(
        &tool,
        &["--color=always", "sign", "--tag", "v1.0.0", "a.bin"],
        &env,
    );
    assert!(sign_colored.status.success(), "{}", stderr(&sign_colored));
    let sign_colored_out = stdout(&sign_colored);
    assert!(sign_colored_out.contains("\x1b[1;32msigned\x1b[0m"));
    assert_eq!(strip_ansi(&sign_colored_out), stdout(&sign_plain));

    // 4. verify (single file, fast path)
    let verify_colored = assert_colored_matches_plain(
        &tool,
        &["verify", "a.bin", "--key", &key_id],
        &[],
        "verify-single",
    );
    assert!(verify_colored.contains("\x1b[1;32mverified\x1b[0m"));
    assert!(verify_colored.contains("\x1b[36mclaims checked"));
    assert!(verify_colored.contains("\x1b[33munchecked signer claims"));

    // 5. verify (batch pass)
    std::fs::write(tool.dir().join("b.bin"), b"beta").unwrap();
    let sign_b = run_with_color_env(&tool, &["sign", "b.bin"], &env);
    assert!(sign_b.status.success(), "{}", stderr(&sign_b));
    let batch_colored = assert_colored_matches_plain(
        &tool,
        &["verify", "a.bin", "b.bin", "--key", &key_id],
        &[],
        "verify-batch",
    );
    assert!(batch_colored.contains("\x1b[1;32mverified\x1b[0m a.bin"));
    assert!(batch_colored.contains("\x1b[1;32mverified\x1b[0m b.bin"));

    // 6. inspect (fast path)
    let inspect_colored =
        assert_colored_matches_plain(&tool, &["inspect", "a.bin.pqsig"], &[], "inspect");
    assert!(inspect_colored
        .contains("\x1b[1;33mnot verified: this only shows what the file says\x1b[0m"));

    // 7. keygen
    let keygen_plain = run_with_color_env(
        &tool,
        &["--color=never", "keygen", "--out", "k-plain.key"],
        &[],
    );
    assert!(keygen_plain.status.success(), "{}", stderr(&keygen_plain));
    assert!(!stdout(&keygen_plain).contains('\x1b'));

    let keygen_colored = run_with_color_env(
        &tool,
        &["--color=always", "keygen", "--out", "k-color.key"],
        &[],
    );
    assert!(
        keygen_colored.status.success(),
        "{}",
        stderr(&keygen_colored)
    );
    let keygen_out = stdout(&keygen_colored);
    assert!(keygen_out.contains("\x1b[1;32mCreated CI signing key\x1b[0m"));
    assert!(!strip_ansi(&keygen_out).contains('\x1b'));

    // 8. key revoke
    let revoke_plain = run_with_color_env(
        &tool,
        &[
            "--color=never",
            "key",
            "revoke",
            "--reason",
            "scheduled",
            "--out",
            "rev-plain.json",
        ],
        &env,
    );
    assert!(revoke_plain.status.success(), "{}", stderr(&revoke_plain));
    assert!(!stdout(&revoke_plain).contains('\x1b'));

    let revoke_colored = run_with_color_env(
        &tool,
        &[
            "--color=always",
            "key",
            "revoke",
            "--reason",
            "scheduled",
            "--out",
            "rev-color.json",
        ],
        &env,
    );
    assert!(
        revoke_colored.status.success(),
        "{}",
        stderr(&revoke_colored)
    );
    let revoke_out = stdout(&revoke_colored);
    assert!(revoke_out.contains("\x1b[1;31mrevoked\x1b[0m"));
    assert_eq!(
        strip_ansi(&revoke_out).replace("rev-color.json", "rev-plain.json"),
        stdout(&revoke_plain)
    );

    // 9. key rotate
    let rotate_colored = run_with_color_env(
        &tool,
        &[
            "--color=always",
            "key",
            "rotate",
            "--new-key-out",
            "rot.key",
            "--manifest-out",
            "rot-manifest.json",
        ],
        &env,
    );
    assert!(
        rotate_colored.status.success(),
        "{}",
        stderr(&rotate_colored)
    );
    let rotate_out = stdout(&rotate_colored);
    assert!(rotate_out.contains("\x1b[1;32mrotated\x1b[0m"));
    assert!(!strip_ansi(&rotate_out).contains('\x1b'));

    // 10. key attest-oidc (offline JWT payload)
    // Minimal base64url header.payload.sig (attest-oidc parses claims without online JWKS).
    let header_b64 = "eyJhbGciOiJFUzI1NiJ9"; // {"alg":"ES256"}
    let payload_json = format!(
        r#"{{"iss":"https://token.actions.githubusercontent.com","sub":"repo:org/demo:ref:refs/heads/main","repository":"org/demo","aud":"pqvcs-sign:{key_id}"}}"#
    );
    let payload_b64 = base64url_encode(payload_json.as_bytes());
    let fake_jwt = format!("{header_b64}.{payload_b64}.AAAA");
    let oidc_env = [
        ("PQVCS_SIGNING_KEY", secret_text.as_str()),
        ("PQVCS_OIDC_TOKEN", fake_jwt.as_str()),
    ];
    let attest_plain = run_with_color_env(
        &tool,
        &[
            "--color=never",
            "key",
            "attest-oidc",
            "--out",
            "att-plain.json",
        ],
        &oidc_env,
    );
    assert!(attest_plain.status.success(), "{}", stderr(&attest_plain));
    assert!(!stdout(&attest_plain).contains('\x1b'));

    let attest_colored = run_with_color_env(
        &tool,
        &[
            "--color=always",
            "key",
            "attest-oidc",
            "--out",
            "att-color.json",
        ],
        &oidc_env,
    );
    assert!(
        attest_colored.status.success(),
        "{}",
        stderr(&attest_colored)
    );
    let attest_out = stdout(&attest_colored);
    assert!(attest_out.contains("\x1b[1;32mattested\x1b[0m"));
    assert_eq!(
        strip_ansi(&attest_out).replace("att-color.json", "att-plain.json"),
        stdout(&attest_plain)
    );

    // 11. setup-ci --print-secret: stdout secret stays unstyled; stderr warning is styled.
    let setup_colored = run_with_color_env(
        &tool,
        &[
            "--color=always",
            "setup-ci",
            "--repo",
            "octo-org/octo-repo",
            "--print-secret",
        ],
        &[],
    );
    assert!(setup_colored.status.success(), "{}", stderr(&setup_colored));
    assert!(
        !stdout(&setup_colored).contains('\x1b'),
        "secret on stdout must never contain ANSI"
    );
    let setup_err = stderr(&setup_colored);
    assert!(setup_err.contains("\x1b[1;33mwarning:\x1b[0m"));
    assert!(setup_err.contains("\x1b[1;32mCreated CI signing key\x1b[0m"));
    assert!(!strip_ansi(&setup_err).contains('\x1b'));
}

#[cfg(unix)]
#[test]
fn setup_ci_with_standin_gh_emits_ansi_with_color_always() {
    let tool = Tool::new("color-setup-ci-gh");
    let gh = common::StandInGh::install(tool.dir());
    let mut cmd = tool.command(["--color=always", "setup-ci", "--repo", "octo-org/octo-repo"]);
    clear_color_env(&mut cmd);
    gh.apply(&mut cmd);
    let colored = cmd.output().unwrap();
    assert!(colored.status.success(), "{}", stderr(&colored));
    let out = stdout(&colored);
    assert!(out.contains("\x1b[1;32mCreated CI signing key\x1b[0m"));
    assert!(out.contains("\x1b[2mAdd this line to your README or SECURITY.md:\x1b[0m"));
    assert!(!strip_ansi(&out).contains('\x1b'));
}

#[test]
fn verify_failures_and_errors_emit_bold_red_on_stderr() {
    let tool = Tool::new("color-verify-fail");
    let (pair, secret) = KeyPair::generate_exportable(Profile::Strict).unwrap();
    let secret_text = secret.to_text().unwrap();
    let key_id = hex::encode(pair.key_id().as_bytes());
    let env = [("PQVCS_SIGNING_KEY", secret_text.as_str())];

    std::fs::write(tool.dir().join("good.bin"), b"good").unwrap();
    std::fs::write(tool.dir().join("bad.bin"), b"bad").unwrap();
    assert!(
        run_with_color_env(&tool, &["sign", "good.bin", "bad.bin"], &env)
            .status
            .success()
    );
    // Tamper bad.bin so verification fails.
    std::fs::write(tool.dir().join("bad.bin"), b"tampered").unwrap();

    // Single-file failure: bold red `NOT VERIFIED:` on stderr.
    let single_plain = run_with_color_env(
        &tool,
        &["--color=never", "verify", "bad.bin", "--key", &key_id],
        &[],
    );
    assert!(!single_plain.status.success());
    assert!(!stderr(&single_plain).contains('\x1b'));

    let single_colored = run_with_color_env(
        &tool,
        &["--color=always", "verify", "bad.bin", "--key", &key_id],
        &[],
    );
    assert!(!single_colored.status.success());
    let single_err = stderr(&single_colored);
    assert!(single_err.contains("\x1b[1;31mNOT VERIFIED:\x1b[0m"));
    assert_eq!(strip_ansi(&single_err), stderr(&single_plain));

    // Batch failure: bold red `NOT VERIFIED` per file + summary on stderr.
    let batch_plain = run_with_color_env(
        &tool,
        &[
            "--color=never",
            "verify",
            "good.bin",
            "bad.bin",
            "--key",
            &key_id,
        ],
        &[],
    );
    assert!(!batch_plain.status.success());
    assert!(!stderr(&batch_plain).contains('\x1b'));

    let batch_colored = run_with_color_env(
        &tool,
        &[
            "--color=always",
            "verify",
            "good.bin",
            "bad.bin",
            "--key",
            &key_id,
        ],
        &[],
    );
    assert!(!batch_colored.status.success());
    let batch_err = stderr(&batch_colored);
    assert!(batch_err.contains("\x1b[1;31mNOT VERIFIED\x1b[0m bad.bin:"));
    assert_eq!(strip_ansi(&batch_err), stderr(&batch_plain));

    // Non-verify error: bold red `pqvcs-sign:` prefix on stderr.
    let err_plain = run_with_color_env(&tool, &["--color=never", "inspect", "missing.pqsig"], &[]);
    assert!(!err_plain.status.success());
    assert!(!stderr(&err_plain).contains('\x1b'));

    let err_colored =
        run_with_color_env(&tool, &["--color=always", "inspect", "missing.pqsig"], &[]);
    assert!(!err_colored.status.success());
    let err_text = stderr(&err_colored);
    assert!(err_text.contains("\x1b[1;31mpqvcs-sign:\x1b[0m"));
    assert_eq!(strip_ansi(&err_text), stderr(&err_plain));
}

#[test]
fn env_precedence_json_quiet_and_git_signer_compat() {
    let tool = Tool::new("color-env-precedence");

    // Non-TTY pipe default emits zero ANSI bytes.
    let default_out = run_with_color_env(&tool, &["--version"], &[]);
    assert!(default_out.status.success());
    assert!(!stdout(&default_out).contains('\x1b'));
    assert!(!stderr(&default_out).contains('\x1b'));

    // CLICOLOR_FORCE=1 enables styling on non-TTY output.
    let forced = run_with_color_env(&tool, &["--version"], &[("CLICOLOR_FORCE", "1")]);
    assert!(forced.status.success());
    assert!(stdout(&forced).contains("\x1b["));

    // NO_COLOR=1 overrides CLICOLOR_FORCE=1.
    let no_color = run_with_color_env(
        &tool,
        &["--version"],
        &[("CLICOLOR_FORCE", "1"), ("NO_COLOR", "1")],
    );
    assert!(no_color.status.success());
    assert!(!stdout(&no_color).contains('\x1b'));

    // TERM=dumb overrides CLICOLOR_FORCE=1.
    let dumb = run_with_color_env(
        &tool,
        &["--version"],
        &[("CLICOLOR_FORCE", "1"), ("TERM", "dumb")],
    );
    assert!(dumb.status.success());
    assert!(!stdout(&dumb).contains('\x1b'));

    // CLICOLOR=0 disables styling.
    let clicolor_zero = run_with_color_env(
        &tool,
        &["--version"],
        &[("CLICOLOR_FORCE", "1"), ("CLICOLOR", "0")],
    );
    assert!(clicolor_zero.status.success());
    assert!(!stdout(&clicolor_zero).contains('\x1b'));

    // --color=always overrides NO_COLOR=1, TERM=dumb, and CLICOLOR=0.
    let always_over_no_color = run_with_color_env(
        &tool,
        &["--color=always", "--version"],
        &[("NO_COLOR", "1"), ("TERM", "dumb"), ("CLICOLOR", "0")],
    );
    assert!(always_over_no_color.status.success());
    assert!(stdout(&always_over_no_color).contains("\x1b["));

    // --color=never overrides CLICOLOR_FORCE=1.
    let never_over_force = run_with_color_env(
        &tool,
        &["--color=never", "--version"],
        &[("CLICOLOR_FORCE", "1")],
    );
    assert!(never_over_force.status.success());
    assert!(!stdout(&never_over_force).contains('\x1b'));

    // --json emits zero ANSI bytes on stdout and stderr even with --color=always and CLICOLOR_FORCE=1.
    let json_ok = run_with_color_env(
        &tool,
        &["--json", "--color=always", "--version"],
        &[("CLICOLOR_FORCE", "1")],
    );
    assert!(json_ok.status.success());
    assert!(!stdout(&json_ok).contains('\x1b'));
    assert!(!stderr(&json_ok).contains('\x1b'));

    let json_err = run_with_color_env(
        &tool,
        &["--json", "--color=always", "inspect", "missing.pqsig"],
        &[("CLICOLOR_FORCE", "1")],
    );
    assert!(!json_err.status.success());
    assert!(!stdout(&json_err).contains('\x1b'));
    assert!(!stderr(&json_err).contains('\x1b'));

    // --quiet suppresses stdout even with --color=always.
    let quiet_ok = run_with_color_env(&tool, &["--quiet", "--color=always", "--version"], &[]);
    assert!(quiet_ok.status.success());
    assert!(stdout(&quiet_ok).is_empty());
    assert!(stderr(&quiet_ok).is_empty());

    // git-signer -Y stays completely unstyled even with CLICOLOR_FORCE=1.
    let ssh_compat =
        run_with_color_env(&tool, &["-Y", "unsupported-op"], &[("CLICOLOR_FORCE", "1")]);
    assert!(!ssh_compat.status.success());
    assert!(!stdout(&ssh_compat).contains('\x1b'));
    assert!(!stderr(&ssh_compat).contains('\x1b'));
}

fn base64url_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = *chunk.get(1).unwrap_or(&0);
        let b2 = *chunk.get(2).unwrap_or(&0);
        out.push(TABLE[(b0 >> 2) as usize] as char);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize] as char);
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize] as char);
        }
    }
    out
}
