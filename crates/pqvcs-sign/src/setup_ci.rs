//! `setup-ci` (store a new CI key as a GitHub Actions secret through `gh`) and
//! `keygen` (write a new CI key to a new file). Requirement 4. Task 5.2.
//!
//! The Secret_Key_Text reaches `gh` only on its standard input, written from
//! the `SecretText` buffer itself; it is never in `gh`'s arguments or
//! environment, and `setup-ci` never writes it to disk (Requirement 4.2).

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use pqvcs_kernel::crypto::{KeyPair, Profile, SecretText};

use crate::display::escape;
use crate::error::ToolError;
use crate::json;
use crate::keys::{create_private, profile_name, write_key, ProfileArg, SIGNING_KEY_VAR};
use crate::output::{OutputFormat, OutputMode};
use crate::style::SignStyle;
use crate::version::interim_key_note;

/// The Actions secret `setup-ci` writes unless `--secret-name` says otherwise.
pub const DEFAULT_SECRET_NAME: &str = "PQVCS_SIGNING_KEY";

/// Flags for `pqvcs-sign setup-ci`.
#[derive(Debug)]
pub struct SetupCiArgs {
    /// The GitHub repository, as owner/name.
    pub repo: String,
    /// The Actions secret's name (default PQVCS_SIGNING_KEY).
    pub secret_name: Option<String>,
    /// The new key's profile (default: default).
    pub profile: Option<ProfileArg>,
    /// Replace an existing secret of the same name. Destroys the old key for good.
    pub replace: bool,
    /// Print the secret to standard output instead of running gh.
    pub print_secret: bool,
}

/// Flags for `pqvcs-sign keygen`.
#[derive(Debug)]
pub struct KeygenArgs {
    /// The new key file. Must not exist.
    pub out: PathBuf,
    /// The new key's profile (default: default).
    pub profile: Option<ProfileArg>,
}

/// `owner/name`, each part letters, digits, `-`, `_` or `.`, and not starting
/// with `-`, so it can't be read as a `gh` flag.
fn parse_repo(s: &str) -> Result<String, String> {
    let part_ok = |p: &str| {
        !p.is_empty()
            && !p.starts_with('-')
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    match s.split_once('/') {
        Some((owner, name)) if part_ok(owner) && part_ok(name) => Ok(s.to_owned()),
        _ => Err("expected owner/name, for example octo-org/octo-repo".to_owned()),
    }
}

/// A GitHub secret name: letters, digits and `_`, not starting with a digit
/// or `GITHUB_`.
fn parse_secret_name(s: &str) -> Result<String, String> {
    let ok = s
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        && !s.to_ascii_uppercase().starts_with("GITHUB_");
    if ok {
        Ok(s.to_owned())
    } else {
        Err(
            "a secret name has only letters, digits and _, and can't start with a digit or GITHUB_"
                .to_owned(),
        )
    }
}

/// `pqvcs-sign setup-ci`: creates a CI key and stores it as an Actions secret
/// (Requirements 4.1 to 4.5, 4.9, 4.10), formatting output according to `mode`.
pub fn setup_ci_with_mode(args: &SetupCiArgs, mode: OutputMode) -> Result<(), ToolError> {
    let name = args.secret_name.as_deref().unwrap_or(DEFAULT_SECRET_NAME);
    let profile = args.profile.map_or(Profile::Default, Profile::from);

    if args.print_secret {
        let (pair, text) = generate(profile)?;
        let err_style = mode.stderr_style();
        errln!(
            "{} the next line on standard output is a private signing key. Anyone who \
             has it can sign as you. Store it only as the CI secret {name}, and don't save it \
             anywhere else.",
            err_style.warn("warning:")
        );
        // shortcut: stdout's buffer and the terminal's scrollback keep a copy
        // we can't clear; upgrade with the M2 OS keystore.
        let mut out = io::stdout().lock();
        out.write_all(text.as_str().as_bytes())
            .and_then(|()| out.write_all(b"\n"))
            .and_then(|()| out.flush())
            .map_err(|source| ToolError::Io {
                path: PathBuf::from(crate::output::STDOUT_PATH),
                source,
            })?;
        drop(out);
        print_created(
            &pair,
            &format!("Print it into the CI secret {name}."),
            true,
            err_style,
        )?;
        print_readme_line(&pair, true, err_style)?;
        return Ok(());
    }

    // Names only, before any key exists (Requirement 4.9).
    let listed = gh_output(&[
        "secret", "list", "--repo", &args.repo, "--app", "actions", "--json", "name", "--jq",
        ".[].name",
    ])?;
    let exists = listed
        .lines()
        .any(|line| line.trim().eq_ignore_ascii_case(name));
    if exists && !args.replace {
        return Err(ToolError::SecretExists {
            name: name.to_owned(),
        });
    }

    let (pair, text) = generate(profile)?;
    // On failure `text` and `pair` drop here, so the key is gone (Requirement 4.4).
    gh_set_secret(name, &args.repo, &text)?;
    drop(text);

    match mode.format() {
        OutputFormat::Human => {
            let style = mode.stdout_style();
            print_created(
                &pair,
                &format!(
                    "Saved it as the GitHub Actions secret {name} in {}.",
                    args.repo
                ),
                false,
                style,
            )?;
            if exists {
                outln!(
                    "{}",
                    style.warn(&format!(
                        "The old key in {name} is gone for good. Tell your users to pin the new Key_ID \
                         instead of the old one, or use `pqvcs-sign key rotate` / `pqvcs-sign key revoke` \
                         before replacing a key to publish a signed revocation manifest."
                    ))
                );
            }
            print_readme_line(&pair, false, style)?;
            Ok(())
        }
        OutputFormat::Quiet => Ok(()),
        OutputFormat::Json => {
            let key_id = hex::encode(pair.key_id().as_bytes());
            let alg = escape(pair.alg().id());
            let note = interim_key_note(pair.alg());
            json::write_success_stream("setup-ci", |w| {
                w.object(|obj| {
                    obj.field_str("key_id", &key_id);
                    obj.field_str("profile", profile_name(pair.profile()));
                    obj.field_str("algorithm", &alg);
                    obj.field_str("repo", &args.repo);
                    obj.field_str("secret_name", name);
                    obj.field_bool("replaced", exists);
                    obj.field_opt_str("interim_note", note.as_deref());
                });
            })
        }
    }
}

/// `pqvcs-sign keygen`: writes a new CI key to a new file (Requirement 4.8),
/// mode 0600 on Unix, formatting output according to `mode`. Never replaces a file.
pub fn keygen_with_mode(args: &KeygenArgs, mode: OutputMode) -> Result<(), ToolError> {
    let profile = args.profile.map_or(Profile::Default, Profile::from);
    let (pair, text) = generate(profile)?;
    let path = &args.out;
    let mut file = create_private(path).map_err(|source| {
        if source.kind() == io::ErrorKind::AlreadyExists {
            ToolError::KeyStore {
                path: path.clone(),
                reason: "already exists; keygen never replaces a file",
            }
        } else {
            ToolError::Io {
                path: path.clone(),
                source,
            }
        }
    })?;
    if let Err(source) = write_key(&mut file, &text) {
        drop(file);
        // The file is the one this run just created, so removing it deletes
        // nobody's key.
        let _ = std::fs::remove_file(path);
        return Err(ToolError::Io {
            path: path.clone(),
            source,
        });
    }
    match mode.format() {
        OutputFormat::Human => print_created(
            &pair,
            &format!(
                "Wrote it to {}. Pass it to pqvcs-sign in {SIGNING_KEY_VAR} or with --key-file.",
                path.display()
            ),
            false,
            mode.stdout_style(),
        ),
        OutputFormat::Quiet => Ok(()),
        OutputFormat::Json => {
            let key_id = hex::encode(pair.key_id().as_bytes());
            let alg = escape(pair.alg().id());
            let path_str = path.display().to_string();
            let note = interim_key_note(pair.alg());
            json::write_success_stream("keygen", |w| {
                w.object(|obj| {
                    obj.field_str("key_id", &key_id);
                    obj.field_str("profile", profile_name(pair.profile()));
                    obj.field_str("algorithm", &alg);
                    obj.field_str("path", &path_str);
                    obj.field_opt_str("interim_note", note.as_deref());
                });
            })
        }
    }
}

fn generate(profile: Profile) -> Result<(KeyPair, SecretText), ToolError> {
    let (pair, secret) = KeyPair::generate_exportable(profile)?;
    let text = secret.to_text()?;
    Ok((pair, text))
}

/// `Created CI signing key <Key_ID> (<profile label>)`, then `then`, and the
/// Interim_Build note when it applies; on standard error if `to_stderr`.
fn print_created(
    pair: &KeyPair,
    then: &str,
    to_stderr: bool,
    style: SignStyle,
) -> Result<(), ToolError> {
    let mut text = format!(
        "{} {} ({} profile, {})\n{then}",
        style.ok("Created CI signing key"),
        style.key_id(&hex::encode(pair.key_id().as_bytes())),
        profile_name(pair.profile()),
        escape(pair.alg().id())
    );
    if let Some(note) = interim_key_note(pair.alg()) {
        text.push('\n');
        text.push_str(&style.warn(&note));
    }
    if to_stderr {
        errln!("{text}");
    } else {
        outln!("{text}");
    }
    Ok(())
}

/// The ready-to-paste README line (Requirement 4.3).
fn print_readme_line(pair: &KeyPair, to_stderr: bool, style: SignStyle) -> Result<(), ToolError> {
    let id = hex::encode(pair.key_id().as_bytes());
    let styled_id = style.key_id(&id);
    let text = format!(
        "{}\n  Release files are signed by key {styled_id}. \
         Check one with: pqvcs-sign verify <file> --key {styled_id}",
        style.dim("Add this line to your README or SECURITY.md:")
    );
    if to_stderr {
        errln!("{text}");
    } else {
        outln!("{text}");
    }
    Ok(())
}

/// A `gh` command with no signing key in its environment.
fn gh(args: &[&str]) -> Command {
    let mut cmd = Command::new("gh");
    cmd.args(args)
        .env_remove(SIGNING_KEY_VAR)
        .env_remove("INPUT_KEY");
    cmd
}

fn gh_start_error(e: &io::Error) -> ToolError {
    if e.kind() == io::ErrorKind::NotFound {
        ToolError::Gh(
            "gh is not installed: install GitHub CLI (https://cli.github.com) and run \
             `gh auth login`, or use --print-secret"
                .to_owned(),
        )
    } else {
        ToolError::Gh(format!("could not run gh: {e}"))
    }
}

/// `gh`'s failure: what it ran, its exit status and its standard error.
fn gh_failed(what: &str, status: std::process::ExitStatus, stderr: &[u8]) -> ToolError {
    let detail = String::from_utf8_lossy(stderr);
    let detail = detail.trim();
    ToolError::Gh(if detail.is_empty() {
        format!("{what} failed ({status}); is gh signed in (`gh auth status`)?")
    } else {
        format!("{what} failed ({status}): {detail}")
    })
}

/// Runs `gh` with no standard input and returns its standard output.
fn gh_output(args: &[&str]) -> Result<String, ToolError> {
    let out = gh(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| gh_start_error(&e))?;
    if !out.status.success() {
        return Err(gh_failed("gh secret list", out.status, &out.stderr));
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}

/// `gh secret set <name> --repo <repo> --app actions`, with the secret on
/// standard input only.
fn gh_set_secret(name: &str, repo: &str, text: &SecretText) -> Result<(), ToolError> {
    let mut child = gh(&["secret", "set", name, "--repo", repo, "--app", "actions"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| gh_start_error(&e))?;
    let written = match child.stdin.take() {
        Some(mut stdin) => stdin.write_all(text.as_str().as_bytes()),
        None => Err(io::Error::other("no pipe to gh")),
    };
    // Standard input is closed here, so gh sees the end of the secret.
    let out = child.wait_with_output().map_err(|e| gh_start_error(&e))?;
    if !out.status.success() {
        // gh never echoes standard input, but never show the secret anyway.
        let secret = text.as_str().as_bytes();
        let stderr = if !secret.is_empty() && out.stderr.windows(secret.len()).any(|w| w == secret)
        {
            b"(gh's output withheld)".to_vec()
        } else {
            out.stderr
        };
        return Err(gh_failed("gh secret set", out.status, &stderr));
    }
    written.map_err(|e| ToolError::Gh(format!("could not send the secret to gh: {e}")))
}

impl clap::Args for SetupCiArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            clap::Arg::new("repo")
                .value_parser(clap::builder::ValueParser::new(parse_repo))
                .long("repo")
                .required(true)
                .value_name("OWNER/NAME")
                .help("The GitHub repository, as owner/name"),
        );
        cmd = cmd.arg(
            clap::Arg::new("secret_name")
                .value_parser(clap::builder::ValueParser::new(parse_secret_name))
                .long("secret-name")
                .value_name("N")
                .help("The Actions secret's name (default PQVCS_SIGNING_KEY)"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::value_enum::<ProfileArg>("profile")
                .long("profile")
                .value_name("P")
                .help("The new key's profile (default: default)"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::flag("replace")
                .long("replace")
                .help("Replace an existing secret of the same name. Destroys the old key for good"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::flag("print_secret")
                .long("print-secret")
                .conflicts_with_all(["json", "quiet"])
                .help("Print the secret to standard output instead of running gh"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for SetupCiArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            repo: crate::cli::args_helper::take_req(matches, "repo")?,
            secret_name: crate::cli::args_helper::take_opt(matches, "secret_name")?,
            profile: crate::cli::args_helper::take_opt(matches, "profile")?,
            replace: crate::cli::args_helper::take_flag(matches, "replace"),
            print_secret: crate::cli::args_helper::take_flag(matches, "print_secret"),
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for KeygenArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            crate::cli::args_helper::path("out")
                .short('o')
                .long("output")
                .required(true)
                .value_name("PATH")
                .visible_alias("out")
                .help("The new key file. Must not exist"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::value_enum::<ProfileArg>("profile")
                .long("profile")
                .value_name("P")
                .help("The new key's profile (default: default)"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for KeygenArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            out: crate::cli::args_helper::take_req(matches, "out")?,
            profile: crate::cli::args_helper::take_opt(matches, "profile")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
