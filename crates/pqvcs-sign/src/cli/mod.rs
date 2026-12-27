//! CLI argument definitions and two-stage lazy `clap` subcommand dispatch for
//! `pqvcs-sign`.
//!
//! Stage one scans `args` past leading global flags (`--json`, `-q`, `--quiet`,
//! `--color <WHEN>`, `--color=<WHEN>`) to identify the top-level subcommand
//! (and, for `key`, an optional nested lifecycle child: `rotate`, `revoke`, or
//! `attest-oidc`). Stage two builds a scoped `clap::Command` containing only
//! [`GlobalArgs`] and the matched command path, falling back to full
//! [`Cli::command()`] whenever top-level help/version, `key` help, unknown
//! flags, `--`, or non-UTF-8 flag tokens are encountered.

use std::ffi::{OsStr, OsString};
use std::io::{self, IsTerminal as _, Write as _};
use std::path::PathBuf;
use std::process::ExitCode;

use clap::error::ErrorKind;
use clap::{
    Arg, ArgAction, Args, Command as ClapCommand, CommandFactory, FromArgMatches, Parser,
    Subcommand, ValueEnum,
};

use crate::error::ToolError;
use crate::git_signer::{self, GitSignerArgs};
use crate::json;
use crate::keys::{self, KeyArgs, KeyBaseArgs, KeyCommand, ProfileArg};
use crate::oidc::AttestOidcArgs;
use crate::output::{self, OutputMode};
use crate::revocation::{KeyRevokeArgs, KeyRotateArgs};
use crate::setup_ci::{self, KeygenArgs, SetupCiArgs};
use crate::sign::{self, SignArgs};
use crate::verify::{self, InspectArgs, VerifyArgs};
use crate::version;

/// Global `--color` flag value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub(crate) enum ColorChoice {
    /// Enable ANSI color automatically on interactive terminals unless disabled by environment.
    #[default]
    Auto,
    /// Always emit ANSI color for human-readable output (still forced off for JSON output).
    Always,
    /// Never emit ANSI color.
    Never,
}

/// Global flags accepted before or after any `pqvcs-sign` subcommand.
#[derive(Debug, Args)]
pub(crate) struct GlobalArgs {
    /// Write one minified JSON envelope (`ordinality.sign.v1`) instead of human prose.
    #[arg(long, global = true, conflicts_with = "quiet")]
    pub(crate) json: bool,
    /// Suppress standard output on success.
    #[arg(short = 'q', long, global = true, conflicts_with = "json")]
    pub(crate) quiet: bool,
    /// When to emit ANSI color in human-readable output.
    #[arg(
        long = "color",
        value_enum,
        default_value_t = ColorChoice::Auto,
        value_name = "WHEN",
        global = true
    )]
    pub(crate) color: ColorChoice,
}

const CLI_ABOUT: &str = "Signs release files and CI artifacts with post-quantum signatures, and verifies them against Key_IDs a project publishes";

const CLI_LONG_ABOUT: &str = "\
Signs release files and CI artifacts with post-quantum signatures, and verifies them against Key_IDs a project publishes.

Early developer preview: supports local software keys, Unix-only OS keychain lookup (macOS/Linux; no native Windows keychain), external PKCS#11 helper bridges (`PQVCS_PKCS11_HELPER`; no native HSM driver), and external cloud KMS helper or custom HTTPS proxy bridges (`PQVCS_KMS_HELPER` / `PQVCS_KMS_ENDPOINT`; no native cloud SDKs), plus online HTTPS or offline OIDC JWKS verification, optional transparency log inclusion proofs (`--tlog-url` / `--tlog-key`), and RFC 3161 TSA verification; makes no FIPS or CNSA 2.0 certification claims.";

#[derive(Debug, Parser)]
#[command(
    name = "pqvcs-sign",
    about = CLI_ABOUT,
    long_about = CLI_LONG_ABOUT,
    disable_version_flag = true,
    arg_required_else_help = true
)]
pub(crate) struct Cli {
    /// Print the version, the build kind and the composite algorithm ID.
    #[arg(short = 'V', long)]
    pub(crate) version: bool,
    /// Global output and color flags.
    #[command(flatten)]
    pub(crate) global: GlobalArgs,
    /// The selected subcommand.
    #[command(subcommand)]
    pub(crate) command: Option<Command>,
}

impl Cli {
    /// Resolves the active [`OutputMode`] from the parsed global flags.
    pub(crate) fn output_mode(&self) -> OutputMode {
        if self.global.json {
            OutputMode::Json
        } else if self.global.quiet {
            OutputMode::Quiet
        } else {
            OutputMode::Human
        }
    }
}

/// Top-level `pqvcs-sign` subcommands.
#[derive(Debug, Subcommand)]
pub(crate) enum Command {
    /// Sign files: writes <file>.pqsig for each one.
    Sign(SignArgs),
    /// Verify files against Key_IDs the project publishes.
    Verify(Box<VerifyArgs>),
    /// Show what a .pqsig file says, without verifying anything.
    Inspect(InspectArgs),
    /// Show the Key_ID and profile this computer would sign with (creates a laptop key if missing outside CI).
    Key(KeyArgs),
    /// Create a CI signing key and save it as a GitHub Actions secret (or print it to stdout with --print-secret).
    SetupCi(SetupCiArgs),
    /// Generate a new local or CI signing key and write it to a new file.
    Keygen(KeygenArgs),
    /// Git gpg.program adapter for signing and verifying commits and tags.
    GitSigner(GitSignerArgs),
}

impl Command {
    /// Wire/CLI name of this subcommand.
    pub(crate) fn name(&self) -> &'static str {
        match self {
            Self::Sign(_) => "sign",
            Self::Verify(_) => "verify",
            Self::Inspect(_) => "inspect",
            Self::Key(_) => "key",
            Self::SetupCi(_) => "setup-ci",
            Self::Keygen(_) => "keygen",
            Self::GitSigner(_) => "git-signer",
        }
    }
}

/// Maximum number of CLI tokens (after `argv[0]`) that a fast-path
/// invocation can contain: `key`, one of `--json`/`-q`/`--quiet`,
/// `--key-file <F>`, and `--profile <P>` (6 tokens total).
const MAX_FAST_PATH_ARGS: usize = 6;

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FastPath {
    Version(OutputMode),
    Key {
        mode: OutputMode,
        key_file: Option<PathBuf>,
        profile: Option<ProfileArg>,
    },
}

fn is_version_flag(arg: &OsStr) -> bool {
    arg == OsStr::new("--version") || arg == OsStr::new("-V")
}

fn is_quiet_flag(arg: &OsStr) -> bool {
    arg == OsStr::new("-q") || arg == OsStr::new("--quiet")
}

fn parse_profile_arg(val: &str) -> Option<ProfileArg> {
    match val {
        "default" => Some(ProfileArg::Default),
        "strict" => Some(ProfileArg::Strict),
        _ => None,
    }
}

fn match_version_fast_path(args: &[OsString]) -> Option<OutputMode> {
    match args {
        [a] if is_version_flag(a.as_os_str()) => Some(OutputMode::Human),
        [a, b]
            if (is_version_flag(a.as_os_str()) && b.as_os_str() == OsStr::new("--json"))
                || (a.as_os_str() == OsStr::new("--json") && is_version_flag(b.as_os_str())) =>
        {
            Some(OutputMode::Json)
        }
        [a, b]
            if (is_version_flag(a.as_os_str()) && is_quiet_flag(b.as_os_str()))
                || (is_quiet_flag(a.as_os_str()) && is_version_flag(b.as_os_str())) =>
        {
            Some(OutputMode::Quiet)
        }
        _ => None,
    }
}

fn match_key_fast_path(args: &[OsString]) -> Option<FastPath> {
    let mut iter = args.iter();
    let mut seen_key = false;
    let mut seen_json = false;
    let mut seen_quiet = false;
    let mut key_file: Option<PathBuf> = None;
    let mut profile: Option<ProfileArg> = None;

    while let Some(raw) = iter.next() {
        let arg = raw.to_str()?;
        if !seen_key {
            match arg {
                "key" => seen_key = true,
                "--json" => {
                    if seen_json || seen_quiet {
                        return None;
                    }
                    seen_json = true;
                }
                "-q" | "--quiet" => {
                    if seen_quiet || seen_json {
                        return None;
                    }
                    seen_quiet = true;
                }
                _ => return None,
            }
            continue;
        }

        match arg {
            "--json" => {
                if seen_json || seen_quiet {
                    return None;
                }
                seen_json = true;
            }
            "-q" | "--quiet" => {
                if seen_quiet || seen_json {
                    return None;
                }
                seen_quiet = true;
            }
            "--key-file" => {
                if key_file.is_some() {
                    return None;
                }
                let val = iter.next()?.to_str()?;
                if val.is_empty() || val.starts_with('-') {
                    return None;
                }
                key_file = Some(PathBuf::from(val));
            }
            "--profile" => {
                if profile.is_some() {
                    return None;
                }
                let val = iter.next()?.to_str()?;
                profile = Some(parse_profile_arg(val)?);
            }
            _ => {
                if let Some(val) = arg.strip_prefix("--key-file=") {
                    if key_file.is_some() || val.is_empty() || val.starts_with('-') {
                        return None;
                    }
                    key_file = Some(PathBuf::from(val));
                } else {
                    let val = arg.strip_prefix("--profile=")?;
                    if profile.is_some() {
                        return None;
                    }
                    profile = Some(parse_profile_arg(val)?);
                }
            }
        }
    }

    if !seen_key {
        return None;
    }
    let mode = if seen_json {
        OutputMode::Json
    } else if seen_quiet {
        OutputMode::Quiet
    } else {
        OutputMode::Human
    };
    Some(FastPath::Key {
        mode,
        key_file,
        profile,
    })
}

/// Fast path for bare `--version` / `-V` and plain `key` invocations
/// (optionally combined with `--json`, `-q`, `--quiet`, `--key-file`, or
/// `--profile`), bypassing `clap` completely.
pub(crate) fn match_fast_path(args: &[OsString]) -> Option<FastPath> {
    if args.len() > MAX_FAST_PATH_ARGS {
        return None;
    }
    if let Some(mode) = match_version_fast_path(args) {
        return Some(FastPath::Version(mode));
    }
    match_key_fast_path(args)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TopCommand {
    Sign,
    Verify,
    Inspect,
    Key,
    SetupCi,
    Keygen,
    GitSigner,
}

impl TopCommand {
    const ALL: [Self; 7] = [
        Self::Sign,
        Self::Verify,
        Self::Inspect,
        Self::Key,
        Self::SetupCi,
        Self::Keygen,
        Self::GitSigner,
    ];

    fn from_name(name: &str) -> Option<Self> {
        match name {
            "sign" => Some(Self::Sign),
            "verify" => Some(Self::Verify),
            "inspect" => Some(Self::Inspect),
            "key" => Some(Self::Key),
            "setup-ci" => Some(Self::SetupCi),
            "keygen" => Some(Self::Keygen),
            "git-signer" => Some(Self::GitSigner),
            _ => None,
        }
    }

    fn cli_name(self) -> &'static str {
        match self {
            Self::Sign => "sign",
            Self::Verify => "verify",
            Self::Inspect => "inspect",
            Self::Key => "key",
            Self::SetupCi => "setup-ci",
            Self::Keygen => "keygen",
            Self::GitSigner => "git-signer",
        }
    }

    fn apply_about(self, cmd: ClapCommand) -> ClapCommand {
        match self {
            Self::Sign => cmd
                .about("Sign files: writes <file>.pqsig for each one")
                .long_about(None),
            Self::Verify => cmd
                .about("Verify files against Key_IDs the project publishes")
                .long_about(None),
            Self::Inspect => cmd
                .about("Show what a .pqsig file says, without verifying anything")
                .long_about(None),
            Self::Key => cmd
                .about("Show the Key_ID and profile this computer would sign with (creates a laptop key if missing outside CI)")
                .long_about(None),
            Self::SetupCi => cmd
                .about("Create a CI signing key and save it as a GitHub Actions secret (or print it to stdout with --print-secret)")
                .long_about(None),
            Self::Keygen => cmd
                .about("Generate a new local or CI signing key and write it to a new file")
                .long_about(None),
            Self::GitSigner => cmd
                .about("Git gpg.program adapter for signing and verifying commits and tags")
                .long_about(None),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyChild {
    Rotate,
    Revoke,
    AttestOidc,
}

impl KeyChild {
    const ALL: [Self; 3] = [Self::Rotate, Self::Revoke, Self::AttestOidc];

    fn from_name(name: &str) -> Option<Self> {
        match name {
            "rotate" => Some(Self::Rotate),
            "revoke" => Some(Self::Revoke),
            "attest-oidc" => Some(Self::AttestOidc),
            _ => None,
        }
    }

    const fn cli_name(self) -> &'static str {
        match self {
            Self::Rotate => "rotate",
            Self::Revoke => "revoke",
            Self::AttestOidc => "attest-oidc",
        }
    }

    const fn about(self) -> &'static str {
        match self {
            Self::Rotate => {
                "Rotate a signing key, generating a replacement key and signed rotation manifest"
            }
            Self::Revoke => {
                "Revoke a signing key, emitting or updating a signed revocation manifest"
            }
            Self::AttestOidc => {
                "Bind an ephemeral signing key to a GitHub OIDC JWT and optional RFC 3161 timestamp"
            }
        }
    }

    fn build_shallow_command(self) -> ClapCommand {
        ClapCommand::new(self.cli_name())
            .about(self.about())
            .long_about(None)
    }

    fn build_command(self) -> ClapCommand {
        let base = ClapCommand::new(self.cli_name());
        let cmd = match self {
            Self::Rotate => KeyRotateArgs::augment_args(base),
            Self::Revoke => KeyRevokeArgs::augment_args(base),
            Self::AttestOidc => AttestOidcArgs::augment_args(base),
        };
        cmd.about(self.about()).long_about(None)
    }

    fn extract(self, matches: &clap::ArgMatches) -> Result<KeyCommand, clap::Error> {
        match self {
            Self::Rotate => Ok(KeyCommand::Rotate(KeyRotateArgs::from_arg_matches(
                matches,
            )?)),
            Self::Revoke => Ok(KeyCommand::Revoke(KeyRevokeArgs::from_arg_matches(
                matches,
            )?)),
            Self::AttestOidc => Ok(KeyCommand::AttestOidc(AttestOidcArgs::from_arg_matches(
                matches,
            )?)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyDispatch {
    /// `pqvcs-sign key` with no nested lifecycle subcommand.
    BaseOnly,
    /// `pqvcs-sign key <child>` with a single matched lifecycle subcommand.
    Child(KeyChild),
    /// `pqvcs-sign key --help`, `pqvcs-sign key -h`, `pqvcs-sign help key`,
    /// or `pqvcs-sign key help` with shallow child summaries.
    HelpSummary,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StageOneMatch {
    top: TopCommand,
    key_dispatch: Option<KeyDispatch>,
    via_help: bool,
}

fn is_hyphen_prefixed(arg: &OsStr) -> bool {
    arg.as_encoded_bytes().first() == Some(&b'-')
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeadingScan {
    Token(usize),
    HelpFlag,
    EndOfArgs,
    Fallback,
}

fn scan_leading_global_flags(args: &[OsString], mut idx: usize) -> LeadingScan {
    while let Some(arg) = args.get(idx) {
        let Some(text) = arg.to_str() else {
            return LeadingScan::Fallback;
        };
        if text == "-h" || text == "--help" {
            return LeadingScan::HelpFlag;
        }
        if matches!(text, "--" | "-V" | "--version") {
            return LeadingScan::Fallback;
        }
        if matches!(text, "--json" | "-q" | "--quiet") {
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "--color" {
            let Some(next) = args.get(idx.saturating_add(1)) else {
                return LeadingScan::Fallback;
            };
            let Some(next_text) = next.to_str() else {
                return LeadingScan::Fallback;
            };
            if next_text.starts_with('-') {
                return LeadingScan::Fallback;
            }
            idx = idx.saturating_add(2);
            continue;
        }
        if text.starts_with("--color=") {
            idx = idx.saturating_add(1);
            continue;
        }
        if text.starts_with('-') {
            return LeadingScan::Fallback;
        }
        return LeadingScan::Token(idx);
    }
    LeadingScan::EndOfArgs
}

/// Skip known leading global flags starting at `idx`, returning the index of
/// the first non-flag token or `None` to fall back to full `Cli::command()`.
fn skip_global_flags(args: &[OsString], idx: usize) -> Option<usize> {
    match scan_leading_global_flags(args, idx) {
        LeadingScan::Token(token_idx) => Some(token_idx),
        LeadingScan::HelpFlag | LeadingScan::EndOfArgs | LeadingScan::Fallback => None,
    }
}

fn is_top_level_help_request(args: &[OsString]) -> bool {
    if args.len() <= 1 {
        return true;
    }
    match scan_leading_global_flags(args, 1) {
        LeadingScan::HelpFlag => true,
        LeadingScan::Token(idx) => {
            args.get(idx).and_then(|arg| arg.to_str()) == Some("help")
                && idx.saturating_add(1) == args.len()
        }
        LeadingScan::EndOfArgs | LeadingScan::Fallback => false,
    }
}

fn has_help_flag_before_separator(args: &[OsString]) -> bool {
    for arg in args {
        if arg == OsStr::new("--") {
            return false;
        }
        if arg == OsStr::new("-h") || arg == OsStr::new("--help") {
            return true;
        }
    }
    false
}

/// Inspect arguments following `key` to determine whether a nested lifecycle
/// subcommand (`rotate`, `revoke`, `attest-oidc`), `key` help, or base `key`
/// flags are invoked, or whether parsing should fall back to full
/// `Cli::command()`.
fn scan_key_dispatch(args: &[OsString], start_idx: usize) -> Option<(KeyDispatch, bool)> {
    let mut idx = start_idx;
    while let Some(arg) = args.get(idx) {
        let text = arg.to_str()?;
        if text == "-h" || text == "--help" {
            return Some((KeyDispatch::HelpSummary, false));
        }
        if matches!(text, "--" | "-V" | "--version") {
            return None;
        }
        if matches!(text, "--json" | "-q" | "--quiet") {
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "--color" {
            let next = args.get(idx.saturating_add(1))?;
            let next_text = next.to_str()?;
            if next_text.starts_with('-') {
                return None;
            }
            idx = idx.saturating_add(2);
            continue;
        }
        if text.starts_with("--color=") {
            idx = idx.saturating_add(1);
            continue;
        }
        if matches!(
            text,
            "--key-file" | "--signer-backend" | "--key-uri" | "--ca-bundle" | "--profile"
        ) {
            let next = args.get(idx.saturating_add(1))?;
            if is_hyphen_prefixed(next.as_os_str()) {
                return None;
            }
            idx = idx.saturating_add(2);
            continue;
        }
        if text.starts_with("--key-file=")
            || text.starts_with("--signer-backend=")
            || text.starts_with("--key-uri=")
            || text.starts_with("--ca-bundle=")
            || text.starts_with("--profile=")
        {
            idx = idx.saturating_add(1);
            continue;
        }
        if text.starts_with('-') {
            return None;
        }
        if text == "help" {
            let next_idx = idx.saturating_add(1);
            if next_idx == args.len() {
                return Some((KeyDispatch::HelpSummary, true));
            }
            let child_idx = skip_global_flags(args, next_idx)?;
            let child_name = args.get(child_idx)?.to_str()?;
            let child = KeyChild::from_name(child_name)?;
            return Some((KeyDispatch::Child(child), true));
        }
        let child = KeyChild::from_name(text)?;
        return Some((KeyDispatch::Child(child), false));
    }

    Some((KeyDispatch::BaseOnly, false))
}

fn scan_stage_one(args: &[OsString]) -> Option<StageOneMatch> {
    let top_idx = skip_global_flags(args, 1)?;
    let top_name = args.get(top_idx)?.to_str()?;

    if top_name == "help" {
        let target_idx = skip_global_flags(args, top_idx.saturating_add(1))?;
        let target_name = args.get(target_idx)?.to_str()?;
        let top = TopCommand::from_name(target_name)?;
        if top != TopCommand::Key {
            return Some(StageOneMatch {
                top,
                key_dispatch: None,
                via_help: true,
            });
        }
        let next_idx = target_idx.saturating_add(1);
        if next_idx == args.len() {
            return Some(StageOneMatch {
                top,
                key_dispatch: Some(KeyDispatch::HelpSummary),
                via_help: true,
            });
        }
        if has_help_flag_before_separator(args.get(next_idx..).unwrap_or_default()) {
            return Some(StageOneMatch {
                top,
                key_dispatch: Some(KeyDispatch::HelpSummary),
                via_help: true,
            });
        }
        let child_idx = skip_global_flags(args, next_idx)?;
        let child_name = args.get(child_idx)?.to_str()?;
        let child = KeyChild::from_name(child_name)?;
        return Some(StageOneMatch {
            top,
            key_dispatch: Some(KeyDispatch::Child(child)),
            via_help: true,
        });
    }

    let top = TopCommand::from_name(top_name)?;

    if top != TopCommand::Key {
        return Some(StageOneMatch {
            top,
            key_dispatch: None,
            via_help: false,
        });
    }

    let (key_dispatch, via_help) = scan_key_dispatch(args, top_idx.saturating_add(1))?;
    Some(StageOneMatch {
        top,
        key_dispatch: Some(key_dispatch),
        via_help,
    })
}

fn build_top_subcommand(stage_one: StageOneMatch) -> ClapCommand {
    let base = ClapCommand::new(stage_one.top.cli_name());
    let cmd = match stage_one.top {
        TopCommand::Sign => SignArgs::augment_args(base),
        TopCommand::Verify => VerifyArgs::augment_args(base),
        TopCommand::Inspect => InspectArgs::augment_args(base),
        TopCommand::Key => {
            let mut base = KeyBaseArgs::augment_args(base);
            match stage_one.key_dispatch {
                Some(KeyDispatch::Child(child)) => {
                    if !stage_one.via_help {
                        base = base.disable_help_subcommand(true);
                    }
                    base.subcommand(child.build_command())
                }
                Some(KeyDispatch::HelpSummary) => {
                    for child in KeyChild::ALL {
                        base = base.subcommand(child.build_shallow_command());
                    }
                    base
                }
                Some(KeyDispatch::BaseOnly) | None => base.disable_help_subcommand(true),
            }
        }
        TopCommand::SetupCi => SetupCiArgs::augment_args(base),
        TopCommand::Keygen => KeygenArgs::augment_args(base),
        TopCommand::GitSigner => GitSignerArgs::augment_args(base),
    };
    stage_one.top.apply_about(cmd)
}

fn add_version_arg(cmd: ClapCommand) -> ClapCommand {
    cmd.arg(
        Arg::new("version")
            .short('V')
            .long("version")
            .action(ArgAction::SetTrue)
            .help("Print the version, the build kind and the composite algorithm ID"),
    )
}

fn build_shallow_top_level_command() -> ClapCommand {
    let mut root = add_version_arg(
        ClapCommand::new("pqvcs-sign")
            .disable_version_flag(true)
            .arg_required_else_help(true),
    );
    root = GlobalArgs::augment_args(root)
        .about(CLI_ABOUT)
        .long_about(CLI_LONG_ABOUT);
    for top in TopCommand::ALL {
        root = root.subcommand(top.apply_about(ClapCommand::new(top.cli_name())));
    }
    root
}

fn build_scoped_command(stage_one: StageOneMatch) -> ClapCommand {
    let mut root = add_version_arg(
        ClapCommand::new("pqvcs-sign")
            .disable_version_flag(true)
            .arg_required_else_help(true),
    );
    let keep_help_subcommand =
        stage_one.via_help || matches!(stage_one.key_dispatch, Some(KeyDispatch::HelpSummary));
    if !keep_help_subcommand {
        root = root.disable_help_subcommand(true);
    }
    let root = GlobalArgs::augment_args(root);
    root.subcommand(build_top_subcommand(stage_one))
}

fn extract_top_command(
    stage_one: StageOneMatch,
    sub_matches: &clap::ArgMatches,
) -> Result<Option<Command>, clap::Error> {
    let command = match stage_one.top {
        TopCommand::Sign => Command::Sign(SignArgs::from_arg_matches(sub_matches)?),
        TopCommand::Verify => Command::Verify(Box::new(VerifyArgs::from_arg_matches(sub_matches)?)),
        TopCommand::Inspect => Command::Inspect(InspectArgs::from_arg_matches(sub_matches)?),
        TopCommand::Key => {
            let base = KeyBaseArgs::from_arg_matches(sub_matches)?;
            let action = match stage_one.key_dispatch {
                Some(KeyDispatch::Child(child)) => {
                    let Some((_, child_matches)) = sub_matches.subcommand() else {
                        return Ok(None);
                    };
                    Some(child.extract(child_matches)?)
                }
                Some(KeyDispatch::BaseOnly) | Some(KeyDispatch::HelpSummary) | None => None,
            };
            Command::Key(base.into_key_args(action))
        }
        TopCommand::SetupCi => Command::SetupCi(SetupCiArgs::from_arg_matches(sub_matches)?),
        TopCommand::Keygen => Command::Keygen(KeygenArgs::from_arg_matches(sub_matches)?),
        TopCommand::GitSigner => Command::GitSigner(GitSignerArgs::from_arg_matches(sub_matches)?),
    };
    Ok(Some(command))
}

fn validate_cli(cli: &Cli, cmd: &mut ClapCommand) -> Result<(), clap::Error> {
    if cli.global.json && cli.global.quiet {
        return Err(cmd.error(
            ErrorKind::ArgumentConflict,
            "--json can't be combined with --quiet",
        ));
    }
    if matches!(cli.command, Some(Command::SetupCi(ref a)) if a.print_secret)
        && (cli.global.json || cli.global.quiet)
    {
        return Err(cmd.error(
            ErrorKind::ArgumentConflict,
            "--print-secret can't be combined with --json or --quiet",
        ));
    }
    match (&cli.command, cli.version) {
        (None, true) | (Some(_), false) => Ok(()),
        (Some(_), true) => Err(cmd.error(
            ErrorKind::ArgumentConflict,
            "--version can't be combined with a command",
        )),
        (None, false) => Err(cmd.error(ErrorKind::MissingSubcommand, "a command is required")),
    }
}

/// Parses `args` (including `argv[0]`) using two-stage lazy `clap` dispatch,
/// falling back to full [`Cli::command()`] when required, and applies all
/// post-parse conflict checks.
pub(crate) fn parse_cli_from(args: &[OsString]) -> Result<Cli, clap::Error> {
    if let Some(stage_one) = scan_stage_one(args) {
        let mut cmd = build_scoped_command(stage_one);
        let matches = cmd.try_get_matches_from_mut(args)?;
        let global = GlobalArgs::from_arg_matches(&matches).map_err(|err| err.format(&mut cmd))?;
        if let Some((_, sub_matches)) = matches.subcommand()
            && let Some(command) =
                extract_top_command(stage_one, sub_matches).map_err(|err| err.format(&mut cmd))?
        {
            let cli = Cli {
                version: false,
                global,
                command: Some(command),
            };
            validate_cli(&cli, &mut cmd)?;
            return Ok(cli);
        }
    }

    if is_top_level_help_request(args) {
        let mut cmd = build_shallow_top_level_command();
        let _matches = cmd.try_get_matches_from_mut(args)?;
    }

    let mut cmd = Cli::command();
    let matches = cmd.try_get_matches_from_mut(args)?;
    let cli = Cli::from_arg_matches(&matches).map_err(|err| err.format(&mut cmd))?;
    validate_cli(&cli, &mut cmd)?;
    Ok(cli)
}

fn run(command: &Command, mode: OutputMode) -> Result<(), ToolError> {
    match command {
        Command::Sign(a) => sign::sign_with_mode(a, mode),
        Command::Verify(a) => verify::verify_with_mode(a, mode),
        Command::Inspect(a) => verify::inspect_with_mode(a, mode),
        Command::Key(a) => keys::key_with_mode(a, mode),
        Command::SetupCi(a) => setup_ci::setup_ci_with_mode(a, mode),
        Command::Keygen(a) => setup_ci::keygen_with_mode(a, mode),
        Command::GitSigner(a) => git_signer::git_signer_with_mode(a, mode),
    }
}

fn finish_exit(
    result: Result<(), ToolError>,
    command_name: &'static str,
    mode: OutputMode,
    is_verify: bool,
) -> ExitCode {
    match result {
        Ok(()) => ExitCode::SUCCESS,
        // Whoever read the output stopped reading (`| head`): a clean exit.
        Err(e) if output::is_closed_stdout(&e) => ExitCode::SUCCESS,
        Err(e) if mode.is_json() => {
            json::write_error_stream(command_name, &e);
            ExitCode::FAILURE
        }
        // Batch verification already printed one `NOT VERIFIED <file>: <reason>`
        // line per failed input; print only the summary line without repeating
        // `NOT VERIFIED:`.
        Err(e @ ToolError::BatchVerify { .. }) => {
            errln!("{e}");
            ExitCode::FAILURE
        }
        // Requirement 9.8: one typed reason on standard error for single-file
        // verification failures; pre-verification setup errors fall through to
        // the `pqvcs-sign:` prefix.
        Err(e) if is_verify && !e.is_verify_setup_error() => {
            errln!("NOT VERIFIED: {e}");
            ExitCode::FAILURE
        }
        Err(e) => {
            errln!("pqvcs-sign: {e}");
            ExitCode::FAILURE
        }
    }
}

fn should_emit_clap_ansi(args: &[OsString], use_stderr: bool) -> bool {
    let mut color = None;
    let mut is_json = false;
    let mut idx = 1usize;
    while let Some(arg) = args.get(idx) {
        let Some(text) = arg.to_str() else {
            idx = idx.saturating_add(1);
            continue;
        };
        if text == "--" {
            break;
        }
        if text == "--json" {
            is_json = true;
            idx = idx.saturating_add(1);
            continue;
        }
        if text == "--color" {
            if let Some(next) = args.get(idx.saturating_add(1)).and_then(|v| v.to_str()) {
                match next {
                    "always" => color = Some(ColorChoice::Always),
                    "never" => color = Some(ColorChoice::Never),
                    "auto" => color = Some(ColorChoice::Auto),
                    _ => {}
                }
                idx = idx.saturating_add(2);
                continue;
            }
        } else if let Some(rest) = text.strip_prefix("--color=") {
            match rest {
                "always" => color = Some(ColorChoice::Always),
                "never" => color = Some(ColorChoice::Never),
                "auto" => color = Some(ColorChoice::Auto),
                _ => {}
            }
        }
        idx = idx.saturating_add(1);
    }
    if is_json || color == Some(ColorChoice::Never) {
        return false;
    }
    if color == Some(ColorChoice::Always) {
        return true;
    }
    if std::env::var_os("NO_COLOR").is_some_and(|v| !v.is_empty()) {
        return false;
    }
    if std::env::var_os("TERM").is_some_and(|v| v == "dumb") {
        return false;
    }
    if std::env::var_os("CLICOLOR_FORCE").is_some_and(|v| !v.is_empty() && v != "0") {
        return true;
    }
    if std::env::var_os("CLICOLOR").is_some_and(|v| v == "0") {
        return false;
    }
    if use_stderr {
        io::stderr().is_terminal()
    } else {
        io::stdout().is_terminal()
    }
}

fn exit_clap_error(err: &clap::Error, args: &[OsString]) -> ExitCode {
    let use_stderr = err.use_stderr();
    let styled = err.render();
    let rendered = if should_emit_clap_ansi(args, use_stderr) {
        styled.ansi().to_string()
    } else {
        styled.to_string()
    };
    let _ = if use_stderr {
        io::stderr().lock().write_all(rendered.as_bytes())
    } else {
        io::stdout().lock().write_all(rendered.as_bytes())
    };
    ExitCode::from(u8::try_from(err.exit_code()).unwrap_or(2))
}

/// Entrypoint for the `pqvcs-sign` binary.
pub(crate) fn run_binary() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().collect();
    match match_fast_path(args.get(1..).unwrap_or_default()) {
        Some(FastPath::Version(mode)) => {
            return finish_exit(version::version_with_mode(mode), "version", mode, false);
        }
        Some(FastPath::Key {
            mode,
            key_file,
            profile,
        }) => {
            let args = KeyArgs::plain(key_file, profile);
            return finish_exit(keys::key_with_mode(&args, mode), "key", mode, false);
        }
        None => {}
    }

    let parsed = match parse_cli_from(&args) {
        Ok(cli) => cli,
        Err(err) => return exit_clap_error(&err, &args),
    };
    let mode = parsed.output_mode();
    let (command_name, result) = match &parsed.command {
        Some(command) => (command.name(), run(command, mode)),
        None => ("version", version::version_with_mode(mode)),
    };
    let is_verify = matches!(parsed.command, Some(Command::Verify(_)));
    finish_exit(result, command_name, mode, is_verify)
}

#[cfg(test)]
mod tests;
