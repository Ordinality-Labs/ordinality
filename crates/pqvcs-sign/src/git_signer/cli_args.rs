//! Manual `clap` trait implementations for `git_signer`.

use super::{
    parse_key_id, GitSignFormat, GitSignerArgs, ProfileArg, SignerBackendArg, KEY_URI_HELP,
    SIGNER_BACKEND_HELP,
};

impl clap::ValueEnum for GitSignFormat {
    fn value_variants<'a>() -> &'a [Self] {
        &[Self::Pq, Self::Ssh, Self::Dual]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(match self {
            Self::Pq => clap::builder::PossibleValue::new("pq").help("Post-quantum `.pqsig` armored in a PGP block (`gpg.program` mode)"),
            Self::Ssh => clap::builder::PossibleValue::new("ssh").help("Forge-compatible OpenSSH `SSHSIG` v1 (`gpg.ssh.program` mode)"),
            Self::Dual => clap::builder::PossibleValue::new("dual").help("Dual mode: emit OpenSSH `SSHSIG` v1 for Git/forge verification plus a companion `.pqsig` file"),
        })
    }
}

impl clap::Args for GitSignerArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            crate::cli::args_helper::flag("detach_sign")
                .short('b')
                .long("detach-sign")
                .help("Create a detached signature (Git passes `-b` / `-bsau`)"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::flag("sign")
                .short('s')
                .long("sign")
                .help("Make a signature (Git passes `-s` / `-bsau`)"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::flag("armor")
                .short('a')
                .long("armor")
                .help("Create ASCII-armored output (Git passes `-a` / `-bsau`)"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::string("local_user")
                .short('u')
                .long("local-user")
                .value_name("USER")
                .help("Signer user ID or key identifier (Git passes `-u <user>`)"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::flag("verify")
                .long("verify")
                .help("Verify a detached signature (`--verify <sig-file> [payload-file|-]`)"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::u32_arg("status_fd")
                .long("status-fd")
                .value_name("FD")
                .help("File descriptor number for GPG `[GNUPG:]` status lines (e.g. `1` or `2`)"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::string("keyid_format")
                .long("keyid-format")
                .value_name("FMT")
                .help("Accepted for GPG compatibility (`--keyid-format=long`)"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::path("output")
                .short('o')
                .long("output")
                .value_name("FILE")
                .help("Write signature output to this file instead of stdout"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::flag("batch")
                .long("batch")
                .help("Accepted for GPG compatibility"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::flag("no_tty")
                .long("no-tty")
                .help("Accepted for GPG compatibility"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::flag("verbose")
                .short('v')
                .long("verbose")
                .help("Accepted for GPG compatibility"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::flag("yes")
                .long("yes")
                .help("Accepted for GPG compatibility"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::path("key_file")
                .long("key-file")
                .value_name("F")
                .help("Use the key in this file instead of PQVCS_SIGNING_KEY or the laptop key"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::value_enum::<SignerBackendArg>("signer_backend")
                .long("signer-backend")
                .value_name("BACKEND")
                .help(SIGNER_BACKEND_HELP),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::string("key_uri")
                .long("key-uri")
                .value_name("URI")
                .help(KEY_URI_HELP),
        );
        cmd = cmd.arg(crate::cli::args_helper::path("ca_bundle").long("ca-bundle").value_name("PATH").help("Trusted PEM CA bundle for custom HTTPS cloud KMS proxy endpoints (`PQVCS_KMS_ENDPOINT`; requires `--features https-transport`)"));
        cmd = cmd.arg(
            crate::cli::args_helper::value_enum::<ProfileArg>("profile")
                .long("profile")
                .value_name("P")
                .help("The profile the signing key must have (`default` or `strict`)"),
        );
        cmd = cmd.arg(
            clap::Arg::new("pins")
                .action(clap::ArgAction::Append)
                .value_parser(clap::builder::ValueParser::new(parse_key_id))
                .long("pin")
                .value_name("KEY_ID")
                .help("Pinned Key_ID allowed when verifying (repeatable)"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::path("pins_file")
                .long("pins-file")
                .value_name("PATH")
                .help("File containing allowed Key_IDs when verifying"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::path("revocation_file")
                .long("revocation-file")
                .value_name("PATH")
                .help("Signed revocation manifest to check when verifying"),
        );
        cmd = cmd.arg(clap::Arg::new("revocation_authorities").action(clap::ArgAction::Append).value_parser(clap::builder::ValueParser::new(parse_key_id)).long("revocation-authority").value_name("KEY_ID").help("Pinned revocation authority Key_ID allowed to sign revocations for other keys (repeatable)"));
        cmd = cmd.arg(
            crate::cli::args_helper::value_enum::<GitSignFormat>("format")
                .long("format")
                .value_name("FMT")
                .help("Signature format (`pq`, `ssh`, or `dual`; or set PQVCS_GIT_FORMAT)"),
        );
        cmd = cmd.arg(crate::cli::args_helper::path("ssh_key").long("ssh-key").value_name("PATH").help("OpenSSH Ed25519 private key file for `--format ssh|dual` (or set PQVCS_GIT_SSH_KEY)"));
        cmd = cmd.arg(crate::cli::args_helper::path("pqsig_dir").long("pqsig-dir").value_name("DIR").help("Directory to store companion `.pqsig` files in `--format dual` mode (or set PQVCS_GIT_PQSIG_DIR)"));
        cmd = cmd.arg(crate::cli::args_helper::paths("files").value_name("FILES").help("Positional files (`<sig_file> <payload_file>` for `--verify`, or `[payload_file]` for sign)"));
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for GitSignerArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            detach_sign: crate::cli::args_helper::take_flag(matches, "detach_sign"),
            sign: crate::cli::args_helper::take_flag(matches, "sign"),
            armor: crate::cli::args_helper::take_flag(matches, "armor"),
            local_user: crate::cli::args_helper::take_opt(matches, "local_user")?,
            verify: crate::cli::args_helper::take_flag(matches, "verify"),
            status_fd: crate::cli::args_helper::take_opt(matches, "status_fd")?,
            keyid_format: crate::cli::args_helper::take_opt(matches, "keyid_format")?,
            output: crate::cli::args_helper::take_opt(matches, "output")?,
            batch: crate::cli::args_helper::take_flag(matches, "batch"),
            no_tty: crate::cli::args_helper::take_flag(matches, "no_tty"),
            verbose: crate::cli::args_helper::take_flag(matches, "verbose"),
            yes: crate::cli::args_helper::take_flag(matches, "yes"),
            key_file: crate::cli::args_helper::take_opt(matches, "key_file")?,
            signer_backend: crate::cli::args_helper::take_opt(matches, "signer_backend")?,
            key_uri: crate::cli::args_helper::take_opt(matches, "key_uri")?,
            ca_bundle: crate::cli::args_helper::take_opt(matches, "ca_bundle")?,
            profile: crate::cli::args_helper::take_opt(matches, "profile")?,
            pins: crate::cli::args_helper::take_vec(matches, "pins")?,
            pins_file: crate::cli::args_helper::take_opt(matches, "pins_file")?,
            revocation_file: crate::cli::args_helper::take_opt(matches, "revocation_file")?,
            revocation_authorities: crate::cli::args_helper::take_vec(
                matches,
                "revocation_authorities",
            )?,
            format: crate::cli::args_helper::take_opt(matches, "format")?,
            ssh_key: crate::cli::args_helper::take_opt(matches, "ssh_key")?,
            pqsig_dir: crate::cli::args_helper::take_opt(matches, "pqsig_dir")?,
            files: crate::cli::args_helper::take_vec(matches, "files")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
