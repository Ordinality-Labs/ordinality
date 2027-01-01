//! Pre-rendered top-level help fast path for bare `pqvcs-sign`, `pqvcs-sign -h`,
//! `pqvcs-sign --help`, and `pqvcs-sign help`.
//!
//! Serves static plain or ANSI-styled help text in a single buffered write
//! before `clap` command construction. Automated parity tests in
//! `crates/pqvcs-sign/src/cli/tests.rs` verify byte-for-byte equality with both
//! `build_shallow_top_level_command()` and `Cli::command()`.

use std::ffi::{OsStr, OsString};
use std::io::{self, Write as _};
use std::path::Path;
use std::process::ExitCode;

use pqvcs_platform_signers::win_console::{enable_stderr_vt, enable_stdout_vt, VtEnableResult};

use super::fast_path::parse_color_arg;
use super::should_emit_clap_ansi_with_tty_and_vt;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TopLevelHelpStream {
    Stdout,
    Stderr,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum TopLevelHelpKind {
    ShortStdout,
    ShortStderr,
    LongStdout,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct TopLevelHelp {
    pub(super) text: &'static str,
    pub(super) stream: TopLevelHelpStream,
    pub(super) exit_code: u8,
}

impl TopLevelHelp {
    pub(super) fn write_and_exit_code(self) -> ExitCode {
        match self.stream {
            TopLevelHelpStream::Stdout => {
                let _ = io::stdout().lock().write_all(self.text.as_bytes());
            }
            TopLevelHelpStream::Stderr => {
                let _ = io::stderr().lock().write_all(self.text.as_bytes());
            }
        }
        ExitCode::from(self.exit_code)
    }
}

fn is_pqvcs_sign_binary_name(arg: &OsStr) -> bool {
    let Some(name) = Path::new(arg).file_name().and_then(OsStr::to_str) else {
        return false;
    };
    #[cfg(windows)]
    {
        name.eq_ignore_ascii_case("pqvcs-sign") || name.eq_ignore_ascii_case("pqvcs-sign.exe")
    }
    #[cfg(not(windows))]
    {
        name == "pqvcs-sign" || name.eq_ignore_ascii_case("pqvcs-sign.exe")
    }
}

/// Classifies `raw_args` (including `argv[0]`) as a top-level help invocation
/// when `argv[0]` is `pqvcs-sign` (or `pqvcs-sign.exe`) and all leading flags
/// are valid, non-conflicting, non-duplicate [`GlobalArgs`](super::GlobalArgs)
/// options.
///
/// Any unknown, invalid, duplicate, or conflicting flag returns `None` so
/// execution falls through to `clap` error reporting.
pub(super) fn match_top_level_help_kind(raw_args: &[OsString]) -> Option<TopLevelHelpKind> {
    if !raw_args
        .first()
        .is_some_and(|arg| is_pqvcs_sign_binary_name(arg))
    {
        return None;
    }
    if raw_args.len() <= 1 {
        return Some(TopLevelHelpKind::ShortStderr);
    }

    let mut seen_json = false;
    let mut seen_quiet = false;
    let mut seen_color = false;

    let mut idx = 1usize;
    while let Some(arg) = raw_args.get(idx) {
        let text = arg.to_str()?;
        if text == "-h" {
            return (idx.saturating_add(1) == raw_args.len())
                .then_some(TopLevelHelpKind::ShortStdout);
        }
        if text == "--help" || text == "help" {
            return (idx.saturating_add(1) == raw_args.len())
                .then_some(TopLevelHelpKind::LongStdout);
        }
        if text == "--json" {
            if seen_json || seen_quiet {
                return None;
            }
            seen_json = true;
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "-q" || text == "--quiet" {
            if seen_quiet || seen_json {
                return None;
            }
            seen_quiet = true;
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "--color" {
            if seen_color {
                return None;
            }
            let next = raw_args.get(idx.saturating_add(1))?.to_str()?;
            parse_color_arg(next)?;
            seen_color = true;
            idx = idx.saturating_add(2);
            continue;
        }
        if let Some(rest) = text.strip_prefix("--color=") {
            if seen_color {
                return None;
            }
            parse_color_arg(rest)?;
            seen_color = true;
            idx = idx.saturating_add(1);
            continue;
        }
        return None;
    }

    None
}

/// Resolves a pre-rendered top-level help response for `raw_args` (including
/// `argv[0]`), honoring `--color`, `--json`, `NO_COLOR`, `TERM=dumb`,
/// `CLICOLOR_FORCE`, `CLICOLOR`, terminal detection, and Win32 VT enablement.
pub(super) fn resolve_top_level_help(
    raw_args: &[OsString],
    stdout_is_terminal: impl FnOnce() -> bool,
    stderr_is_terminal: impl FnOnce() -> bool,
) -> Option<TopLevelHelp> {
    resolve_top_level_help_with_vt(
        raw_args,
        stdout_is_terminal,
        stderr_is_terminal,
        enable_stdout_vt,
        enable_stderr_vt,
    )
}

/// Resolves a pre-rendered top-level help response with injectable VT
/// enablement callbacks so unit tests avoid mutating process console handles.
pub(super) fn resolve_top_level_help_with_vt(
    raw_args: &[OsString],
    stdout_is_terminal: impl FnOnce() -> bool,
    stderr_is_terminal: impl FnOnce() -> bool,
    enable_stdout_vt: impl FnOnce() -> VtEnableResult,
    enable_stderr_vt: impl FnOnce() -> VtEnableResult,
) -> Option<TopLevelHelp> {
    let kind = match_top_level_help_kind(raw_args)?;
    let (stream, exit_code, use_stderr) = match kind {
        TopLevelHelpKind::ShortStdout | TopLevelHelpKind::LongStdout => {
            (TopLevelHelpStream::Stdout, 0, false)
        }
        TopLevelHelpKind::ShortStderr => (TopLevelHelpStream::Stderr, 2, true),
    };
    let use_ansi = should_emit_clap_ansi_with_tty_and_vt(
        raw_args,
        use_stderr,
        stdout_is_terminal,
        stderr_is_terminal,
        enable_stdout_vt,
        enable_stderr_vt,
    );
    let text = match (kind, use_ansi) {
        (TopLevelHelpKind::ShortStdout | TopLevelHelpKind::ShortStderr, false) => {
            TOP_LEVEL_SHORT_HELP_PLAIN
        }
        (TopLevelHelpKind::ShortStdout | TopLevelHelpKind::ShortStderr, true) => {
            TOP_LEVEL_SHORT_HELP_ANSI
        }
        (TopLevelHelpKind::LongStdout, false) => TOP_LEVEL_LONG_HELP_PLAIN,
        (TopLevelHelpKind::LongStdout, true) => TOP_LEVEL_LONG_HELP_ANSI,
    };
    Some(TopLevelHelp {
        text,
        stream,
        exit_code,
    })
}

pub(super) const TOP_LEVEL_SHORT_HELP_PLAIN: &str = "\
Signs release files and CI artifacts with post-quantum signatures, and verifies them against Key_IDs a project publishes

Usage: pqvcs-sign [OPTIONS] [COMMAND]

Commands:
  sign                Sign files: writes <file>.pqsig for each one
  verify              Verify files against Key_IDs the project publishes
  inspect             Show what a .pqsig or .pqbundle file says, without verifying anything
  key                 Show the Key_ID and profile this computer would sign with (creates a laptop key if missing outside CI)
  setup-ci            Create a CI signing key and save it as a GitHub Actions secret (or print it to stdout with --print-secret)
  keygen              Generate a new local or CI signing key and write it to a new file
  git-signer          Git gpg.program adapter for signing and verifying commits and tags
  attest              Sign an in-toto Statement v1 DSSE attestation and package it as a .pqbundle
  verify-attestation  Verify a DSSE / in-toto Statement v1 .pqbundle attestation against an artifact
  help                Print this message or the help of the given subcommand(s)

Options:
  -V, --version       Print the version, the build kind, the composite algorithm ID, and HTTPS transport status
      --json          Write one minified JSON envelope (`ordinality.sign.v1`) instead of human prose
  -q, --quiet         Suppress standard output on success
      --color <WHEN>  When to emit ANSI color in human-readable output [default: auto] [possible values: auto, always, never]
  -h, --help          Print help (see more with '--help')
";

pub(super) const TOP_LEVEL_LONG_HELP_PLAIN: &str = concat!(
    "Signs release files and CI artifacts with post-quantum signatures, and verifies them against Key_IDs a project publishes.\n\n",
    "Early developer preview: supports local software keys, native OS keychain storage (macOS Keychain, Linux Secret Service, Windows Credential Manager), native PKCS#11 module loading (`cryptoki`, requires `--features pkcs11`) and helper bridges (`PQVCS_PKCS11_HELPER`), native HTTPS cloud KMS signers (AWS KMS SigV4, GCP KMS, Azure Key Vault) plus custom proxy/helper bridges (`PQVCS_KMS_ENDPOINT` / `PQVCS_KMS_HELPER`), online HTTPS or offline OIDC JWKS verification with interactive PKCE login, Rekor v1 and custom transparency log inclusion proofs (`--tlog-url` / `--tlog-key` / `--tlog-root`), built-in RFC 3161 TSA requests (`--tsa-url`) and verification, and forge-compatible OpenSSH `SSHSIG` / dual `.pqsig` Git commit signing; makes no FIPS or CNSA 2.0 certification claims. Standard prebuilt release binaries, Homebrew packages, the evaluation container, and `actions/sign` include `https-transport`; default `cargo build -p pqvcs-sign` builds and `pqvcs-sign-offline` archives are offline-only for HTTPS (rebuild with `--features https-transport` for online cloud KMS, `PQVCS_KMS_ENDPOINT`, online OIDC JWKS discovery, `--tlog-url`, and `--tsa-url`, or pass `--oidc-jwks` / `--offline` for offline OIDC verification).\n\n",
    "Usage: pqvcs-sign [OPTIONS] [COMMAND]\n\n",
    "Commands:\n",
    "  sign                Sign files: writes <file>.pqsig for each one\n",
    "  verify              Verify files against Key_IDs the project publishes\n",
    "  inspect             Show what a .pqsig or .pqbundle file says, without verifying anything\n",
    "  key                 Show the Key_ID and profile this computer would sign with (creates a laptop key if missing outside CI)\n",
    "  setup-ci            Create a CI signing key and save it as a GitHub Actions secret (or print it to stdout with --print-secret)\n",
    "  keygen              Generate a new local or CI signing key and write it to a new file\n",
    "  git-signer          Git gpg.program adapter for signing and verifying commits and tags\n",
    "  attest              Sign an in-toto Statement v1 DSSE attestation and package it as a .pqbundle\n",
    "  verify-attestation  Verify a DSSE / in-toto Statement v1 .pqbundle attestation against an artifact\n",
    "  help                Print this message or the help of the given subcommand(s)\n\n",
    "Options:\n",
    "  -V, --version\n",
    "          Print the version, the build kind, the composite algorithm ID, and HTTPS transport status\n\n",
    "      --json\n",
    "          Write one minified JSON envelope (`ordinality.sign.v1`) instead of human prose\n\n",
    "  -q, --quiet\n",
    "          Suppress standard output on success\n\n",
    "      --color <WHEN>\n",
    "          When to emit ANSI color in human-readable output\n\n",
    "          Possible values:\n",
    "          - auto:   Enable ANSI color automatically on interactive terminals unless disabled by environment\n",
    "          - always: Always emit ANSI color for human-readable output (still forced off for JSON output)\n",
    "          - never:  Never emit ANSI color\n",
    "          \n",
    "          [default: auto]\n\n",
    "  -h, --help\n",
    "          Print help (see a summary with '-h')\n"
);

pub(super) const TOP_LEVEL_SHORT_HELP_ANSI: &str = "\
Signs release files and CI artifacts with post-quantum signatures, and verifies them against Key_IDs a project publishes

\x1b[1m\x1b[4mUsage:\x1b[0m \x1b[1mpqvcs-sign\x1b[0m [OPTIONS] [COMMAND]

\x1b[1m\x1b[4mCommands:\x1b[0m
  \x1b[1msign\x1b[0m                Sign files: writes <file>.pqsig for each one
  \x1b[1mverify\x1b[0m              Verify files against Key_IDs the project publishes
  \x1b[1minspect\x1b[0m             Show what a .pqsig or .pqbundle file says, without verifying anything
  \x1b[1mkey\x1b[0m                 Show the Key_ID and profile this computer would sign with (creates a laptop key if missing outside CI)
  \x1b[1msetup-ci\x1b[0m            Create a CI signing key and save it as a GitHub Actions secret (or print it to stdout with --print-secret)
  \x1b[1mkeygen\x1b[0m              Generate a new local or CI signing key and write it to a new file
  \x1b[1mgit-signer\x1b[0m          Git gpg.program adapter for signing and verifying commits and tags
  \x1b[1mattest\x1b[0m              Sign an in-toto Statement v1 DSSE attestation and package it as a .pqbundle
  \x1b[1mverify-attestation\x1b[0m  Verify a DSSE / in-toto Statement v1 .pqbundle attestation against an artifact
  \x1b[1mhelp\x1b[0m                Print this message or the help of the given subcommand(s)

\x1b[1m\x1b[4mOptions:\x1b[0m
  \x1b[1m-V\x1b[0m, \x1b[1m--version\x1b[0m       Print the version, the build kind, the composite algorithm ID, and HTTPS transport status
      \x1b[1m--json\x1b[0m          Write one minified JSON envelope (`ordinality.sign.v1`) instead of human prose
  \x1b[1m-q\x1b[0m, \x1b[1m--quiet\x1b[0m         Suppress standard output on success
      \x1b[1m--color\x1b[0m <WHEN>  When to emit ANSI color in human-readable output [default: auto] [possible values: auto, always, never]
  \x1b[1m-h\x1b[0m, \x1b[1m--help\x1b[0m          Print help (see more with '--help')
";

pub(super) const TOP_LEVEL_LONG_HELP_ANSI: &str = concat!(
    "Signs release files and CI artifacts with post-quantum signatures, and verifies them against Key_IDs a project publishes.\n\n",
    "Early developer preview: supports local software keys, native OS keychain storage (macOS Keychain, Linux Secret Service, Windows Credential Manager), native PKCS#11 module loading (`cryptoki`, requires `--features pkcs11`) and helper bridges (`PQVCS_PKCS11_HELPER`), native HTTPS cloud KMS signers (AWS KMS SigV4, GCP KMS, Azure Key Vault) plus custom proxy/helper bridges (`PQVCS_KMS_ENDPOINT` / `PQVCS_KMS_HELPER`), online HTTPS or offline OIDC JWKS verification with interactive PKCE login, Rekor v1 and custom transparency log inclusion proofs (`--tlog-url` / `--tlog-key` / `--tlog-root`), built-in RFC 3161 TSA requests (`--tsa-url`) and verification, and forge-compatible OpenSSH `SSHSIG` / dual `.pqsig` Git commit signing; makes no FIPS or CNSA 2.0 certification claims. Standard prebuilt release binaries, Homebrew packages, the evaluation container, and `actions/sign` include `https-transport`; default `cargo build -p pqvcs-sign` builds and `pqvcs-sign-offline` archives are offline-only for HTTPS (rebuild with `--features https-transport` for online cloud KMS, `PQVCS_KMS_ENDPOINT`, online OIDC JWKS discovery, `--tlog-url`, and `--tsa-url`, or pass `--oidc-jwks` / `--offline` for offline OIDC verification).\n\n",
    "\x1b[1m\x1b[4mUsage:\x1b[0m \x1b[1mpqvcs-sign\x1b[0m [OPTIONS] [COMMAND]\n\n",
    "\x1b[1m\x1b[4mCommands:\x1b[0m\n",
    "  \x1b[1msign\x1b[0m                Sign files: writes <file>.pqsig for each one\n",
    "  \x1b[1mverify\x1b[0m              Verify files against Key_IDs the project publishes\n",
    "  \x1b[1minspect\x1b[0m             Show what a .pqsig or .pqbundle file says, without verifying anything\n",
    "  \x1b[1mkey\x1b[0m                 Show the Key_ID and profile this computer would sign with (creates a laptop key if missing outside CI)\n",
    "  \x1b[1msetup-ci\x1b[0m            Create a CI signing key and save it as a GitHub Actions secret (or print it to stdout with --print-secret)\n",
    "  \x1b[1mkeygen\x1b[0m              Generate a new local or CI signing key and write it to a new file\n",
    "  \x1b[1mgit-signer\x1b[0m          Git gpg.program adapter for signing and verifying commits and tags\n",
    "  \x1b[1mattest\x1b[0m              Sign an in-toto Statement v1 DSSE attestation and package it as a .pqbundle\n",
    "  \x1b[1mverify-attestation\x1b[0m  Verify a DSSE / in-toto Statement v1 .pqbundle attestation against an artifact\n",
    "  \x1b[1mhelp\x1b[0m                Print this message or the help of the given subcommand(s)\n\n",
    "\x1b[1m\x1b[4mOptions:\x1b[0m\n",
    "  \x1b[1m-V\x1b[0m, \x1b[1m--version\x1b[0m\n",
    "          Print the version, the build kind, the composite algorithm ID, and HTTPS transport status\n\n",
    "      \x1b[1m--json\x1b[0m\n",
    "          Write one minified JSON envelope (`ordinality.sign.v1`) instead of human prose\n\n",
    "  \x1b[1m-q\x1b[0m, \x1b[1m--quiet\x1b[0m\n",
    "          Suppress standard output on success\n\n",
    "      \x1b[1m--color\x1b[0m <WHEN>\n",
    "          When to emit ANSI color in human-readable output\n\n",
    "          Possible values:\n",
    "          - \x1b[1mauto\x1b[0m:   Enable ANSI color automatically on interactive terminals unless disabled by environment\n",
    "          - \x1b[1malways\x1b[0m: Always emit ANSI color for human-readable output (still forced off for JSON output)\n",
    "          - \x1b[1mnever\x1b[0m:  Never emit ANSI color\n",
    "          \n",
    "          [default: auto]\n\n",
    "  \x1b[1m-h\x1b[0m, \x1b[1m--help\x1b[0m\n",
    "          Print help (see a summary with '-h')\n"
);
