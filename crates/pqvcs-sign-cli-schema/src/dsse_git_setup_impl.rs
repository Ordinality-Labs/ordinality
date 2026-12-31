//! Manual `clap` trait implementations for `attest`, `verify-attestation`, `git-signer`, `setup-ci`, and `keygen`.

use crate::args::{AttestArgs, GitSignerArgs, KeygenArgs, SetupCiArgs, VerifyAttestationArgs};
use crate::types::{
    parse_key_id, parse_repo, parse_secret_name, GitSignFormat, HashArg, ProfileArg,
    SignerBackendArg, KEY_URI_HELP, SIGNER_BACKEND_HELP,
};

impl clap::Args for AttestArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            crate::args_helper::path("file")
                .required(true)
                .value_name("FILE")
                .help("Subject artifact file to attest"),
        );
        cmd = cmd.arg(
            crate::args_helper::string("predicate_type")
                .long("predicate-type")
                .value_name("TYPE")
                .default_value("slsa-provenance")
                .help("Predicate type (`slsa-provenance`, `spdx`, `cyclonedx`, or a full URI)"),
        );
        cmd = cmd.arg(crate::args_helper::path("predicate").long("predicate").value_name("PATH").help("Path to a JSON predicate file (optional for `slsa-provenance`, required for other types)"));
        cmd = cmd.arg(
            crate::args_helper::path("out")
                .short('o')
                .long("out")
                .value_name("PATH")
                .help("Output `.pqbundle` path (defaults to `<FILE>.intoto.pqbundle`)"),
        );
        cmd = cmd.arg(
            crate::args_helper::value_enum::<HashArg>("hash")
                .long("hash")
                .value_name("ALG")
                .default_value("sha384")
                .help("Subject digest hash algorithm"),
        );
        cmd = cmd.arg(
            crate::args_helper::string("name")
                .long("name")
                .value_name("NAME")
                .help("Subject name to record (defaults to FILE's file name)"),
        );
        cmd = cmd.arg(
            crate::args_helper::string("repo")
                .long("repo")
                .value_name("REPO")
                .help("Optional source repository URI for synthesized SLSA provenance"),
        );
        cmd = cmd.arg(
            crate::args_helper::string("revision")
                .long("revision")
                .value_name("REV")
                .help("Optional source revision for synthesized SLSA provenance"),
        );
        cmd = cmd.arg(
            crate::args_helper::string("run")
                .long("run")
                .value_name("RUN")
                .help("Optional CI run URI for synthesized SLSA provenance"),
        );
        cmd = cmd.arg(
            crate::args_helper::flag("force")
                .short('f')
                .long("force")
                .help("Replace an existing output bundle file"),
        );
        cmd = cmd.arg(
            crate::args_helper::path("oidc_attestation")
                .long("oidc-attestation")
                .value_name("PATH")
                .help("Optional OIDC attestation JSON file to embed in the `.pqbundle`"),
        );
        cmd = cmd.arg(
            crate::args_helper::path("tlog_proof")
                .long("tlog-proof")
                .value_name("PATH")
                .help("Optional transparency log proof JSON file to embed in the `.pqbundle`"),
        );
        cmd = cmd.arg(
            crate::args_helper::path("revocation_file")
                .long("revocation-file")
                .value_name("PATH")
                .help("Optional signed revocation manifest JSON file to embed in the `.pqbundle`"),
        );
        cmd = cmd.arg(
            crate::args_helper::path("timestamp_token")
                .long("timestamp-token")
                .value_name("PATH")
                .help("Optional RFC 3161 DER timestamp token file to embed in the `.pqbundle`"),
        );
        cmd = cmd.arg(
            crate::args_helper::path("key_file")
                .long("key-file")
                .value_name("F")
                .help("Use the key in this file instead of PQVCS_SIGNING_KEY or the laptop key"),
        );
        cmd = cmd.arg(
            crate::args_helper::value_enum::<SignerBackendArg>("signer_backend")
                .long("signer-backend")
                .value_name("BACKEND")
                .help(SIGNER_BACKEND_HELP),
        );
        cmd = cmd.arg(
            crate::args_helper::string("key_uri")
                .long("key-uri")
                .value_name("URI")
                .help(KEY_URI_HELP),
        );
        cmd = cmd.arg(crate::args_helper::path("ca_bundle").long("ca-bundle").value_name("PATH").help("Trusted PEM CA bundle for custom HTTPS endpoints (requires `--features https-transport`)"));
        cmd = cmd.arg(
            crate::args_helper::value_enum::<ProfileArg>("profile")
                .long("profile")
                .value_name("P")
                .help("The profile the key must have"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for AttestArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            file: crate::args_helper::take_req(matches, "file")?,
            predicate_type: crate::args_helper::take_req(matches, "predicate_type")?,
            predicate: crate::args_helper::take_opt(matches, "predicate")?,
            out: crate::args_helper::take_opt(matches, "out")?,
            hash: crate::args_helper::take_req(matches, "hash")?,
            name: crate::args_helper::take_opt(matches, "name")?,
            repo: crate::args_helper::take_opt(matches, "repo")?,
            revision: crate::args_helper::take_opt(matches, "revision")?,
            run: crate::args_helper::take_opt(matches, "run")?,
            force: crate::args_helper::take_flag(matches, "force"),
            oidc_attestation: crate::args_helper::take_opt(matches, "oidc_attestation")?,
            tlog_proof: crate::args_helper::take_opt(matches, "tlog_proof")?,
            revocation_file: crate::args_helper::take_opt(matches, "revocation_file")?,
            timestamp_token: crate::args_helper::take_opt(matches, "timestamp_token")?,
            key_file: crate::args_helper::take_opt(matches, "key_file")?,
            signer_backend: crate::args_helper::take_opt(matches, "signer_backend")?,
            key_uri: crate::args_helper::take_opt(matches, "key_uri")?,
            ca_bundle: crate::args_helper::take_opt(matches, "ca_bundle")?,
            profile: crate::args_helper::take_opt(matches, "profile")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for VerifyAttestationArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            crate::args_helper::path("file")
                .required(true)
                .value_name("FILE")
                .help("Subject artifact file whose digest must match the attestation"),
        );
        cmd = cmd.arg(
            crate::args_helper::path("bundle")
                .long("bundle")
                .required(true)
                .value_name("PATH")
                .help("Path to the `.pqbundle` attestation file"),
        );
        cmd = cmd.arg(
            clap::Arg::new("keys")
                .action(clap::ArgAction::Append)
                .value_parser(clap::builder::ValueParser::new(parse_key_id))
                .long("key")
                .value_name("KEY_ID")
                .help("A pinned Key_ID (96 hex characters). Repeat for several"),
        );
        cmd = cmd.arg(
            crate::args_helper::paths("key_files")
                .long("key-file")
                .value_name("PATH")
                .help("Read pinned Key_IDs from this file. Repeat for several"),
        );
        cmd = cmd.arg(crate::args_helper::string("predicate_type").long("predicate-type").value_name("TYPE").help("Expected predicate type (`slsa-provenance`, `spdx`, `cyclonedx`, or a full URI)"));
        cmd = cmd.arg(crate::args_helper::string("name").long("name").value_name("NAME").help("Expected subject name (if omitted, any subject matching the file digest is accepted)"));
        cmd = cmd.arg(
            crate::args_helper::string("oidc_issuer")
                .long("oidc-issuer")
                .value_name("URL")
                .help("Verify an OIDC-attested ephemeral key issued by this issuer URL"),
        );
        cmd = cmd.arg(crate::args_helper::string("oidc_repo").long("oidc-repo").value_name("OWNER/NAME").help("Verify an OIDC-attested ephemeral key scoped to this repository (`owner/name`)"));
        cmd = cmd.arg(crate::args_helper::string("oidc_subject").long("oidc-subject").value_name("SUBJECT").help("Verify an OIDC-attested ephemeral key scoped to this subject (`sub` or verified `email`)"));
        cmd = cmd.arg(
            crate::args_helper::path("oidc_jwks")
                .long("oidc-jwks")
                .value_name("PATH")
                .help("Path to an offline OIDC JWKS JSON snapshot (or set PQVCS_OIDC_JWKS_FILE)"),
        );
        cmd = cmd.arg(
            crate::args_helper::path("oidc_attestation")
                .long("oidc-attestation")
                .value_name("PATH")
                .help("Explicit OIDC attestation file (otherwise uses embedded bundle material)"),
        );
        cmd = cmd.arg(
            crate::args_helper::flag("offline")
                .long("offline")
                .help("Disable online HTTPS OIDC discovery; require `--oidc-jwks` or cached JWKS"),
        );
        cmd = cmd.arg(
            crate::args_helper::path("ca_bundle")
                .long("ca-bundle")
                .value_name("PATH")
                .help("Optional PEM CA bundle for HTTPS OIDC discovery"),
        );
        cmd = cmd.arg(crate::args_helper::path("tsa_cert").long("tsa-cert").value_name("PATH").help("Trusted RFC 3161 TSA certificate (PEM or DER) to verify bound timestamp tokens"));
        cmd = cmd.arg(
            clap::Arg::new("tlog_key")
                .value_parser(clap::builder::ValueParser::new(parse_key_id))
                .long("tlog-key")
                .value_name("KEY_ID")
                .help("Require and pin this transparency log operator Key_ID (96 hex characters)"),
        );
        cmd = cmd.arg(
            crate::args_helper::string("tlog_root")
                .long("tlog-root")
                .value_name("HEX")
                .help("Require and pin this transparency log checkpoint Merkle root hash (hex)"),
        );
        cmd = cmd.arg(crate::args_helper::path("revocation_file").long("revocation-file").value_name("PATH").help("Signed revocation manifest checked offline (in addition to any manifest embedded in the bundle)"));
        cmd = cmd.arg(
            clap::Arg::new("revocation_authorities")
                .action(clap::ArgAction::Append)
                .value_parser(clap::builder::ValueParser::new(parse_key_id))
                .long("revocation-authority")
                .value_name("KEY_ID")
                .help(
                    "Pinned revocation authority Key_ID allowed to sign revocations for other keys",
                ),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for VerifyAttestationArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            file: crate::args_helper::take_req(matches, "file")?,
            bundle: crate::args_helper::take_req(matches, "bundle")?,
            keys: crate::args_helper::take_vec(matches, "keys")?,
            key_files: crate::args_helper::take_vec(matches, "key_files")?,
            predicate_type: crate::args_helper::take_opt(matches, "predicate_type")?,
            name: crate::args_helper::take_opt(matches, "name")?,
            oidc_issuer: crate::args_helper::take_opt(matches, "oidc_issuer")?,
            oidc_repo: crate::args_helper::take_opt(matches, "oidc_repo")?,
            oidc_subject: crate::args_helper::take_opt(matches, "oidc_subject")?,
            oidc_jwks: crate::args_helper::take_opt(matches, "oidc_jwks")?,
            oidc_attestation: crate::args_helper::take_opt(matches, "oidc_attestation")?,
            offline: crate::args_helper::take_flag(matches, "offline"),
            ca_bundle: crate::args_helper::take_opt(matches, "ca_bundle")?,
            tsa_cert: crate::args_helper::take_opt(matches, "tsa_cert")?,
            tlog_key: crate::args_helper::take_opt(matches, "tlog_key")?,
            tlog_root: crate::args_helper::take_opt(matches, "tlog_root")?,
            revocation_file: crate::args_helper::take_opt(matches, "revocation_file")?,
            revocation_authorities: crate::args_helper::take_vec(
                matches,
                "revocation_authorities",
            )?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for GitSignerArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            crate::args_helper::flag("detach_sign")
                .short('b')
                .long("detach-sign")
                .help("Create a detached signature (Git passes `-b` / `-bsau`)"),
        );
        cmd = cmd.arg(
            crate::args_helper::flag("sign")
                .short('s')
                .long("sign")
                .help("Make a signature (Git passes `-s` / `-bsau`)"),
        );
        cmd = cmd.arg(
            crate::args_helper::flag("armor")
                .short('a')
                .long("armor")
                .help("Create ASCII-armored output (Git passes `-a` / `-bsau`)"),
        );
        cmd = cmd.arg(
            crate::args_helper::string("local_user")
                .short('u')
                .long("local-user")
                .value_name("USER")
                .help("Signer user ID or key identifier (Git passes `-u <user>`)"),
        );
        cmd = cmd.arg(
            crate::args_helper::flag("verify")
                .long("verify")
                .help("Verify a detached signature (`--verify <sig-file> [payload-file|-]`)"),
        );
        cmd = cmd.arg(
            crate::args_helper::u32_arg("status_fd")
                .long("status-fd")
                .value_name("FD")
                .help("File descriptor number for GPG `[GNUPG:]` status lines (e.g. `1` or `2`)"),
        );
        cmd = cmd.arg(
            crate::args_helper::string("keyid_format")
                .long("keyid-format")
                .value_name("FMT")
                .help("Accepted for GPG compatibility (`--keyid-format=long`)"),
        );
        cmd = cmd.arg(
            crate::args_helper::path("output")
                .short('o')
                .long("output")
                .value_name("FILE")
                .help("Write signature output to this file instead of stdout"),
        );
        cmd = cmd.arg(
            crate::args_helper::flag("batch")
                .long("batch")
                .help("Accepted for GPG compatibility"),
        );
        cmd = cmd.arg(
            crate::args_helper::flag("no_tty")
                .long("no-tty")
                .help("Accepted for GPG compatibility"),
        );
        cmd = cmd.arg(
            crate::args_helper::flag("verbose")
                .short('v')
                .long("verbose")
                .help("Accepted for GPG compatibility"),
        );
        cmd = cmd.arg(
            crate::args_helper::flag("yes")
                .long("yes")
                .help("Accepted for GPG compatibility"),
        );
        cmd = cmd.arg(
            crate::args_helper::path("key_file")
                .long("key-file")
                .value_name("F")
                .help("Use the key in this file instead of PQVCS_SIGNING_KEY or the laptop key"),
        );
        cmd = cmd.arg(
            crate::args_helper::value_enum::<SignerBackendArg>("signer_backend")
                .long("signer-backend")
                .value_name("BACKEND")
                .help(SIGNER_BACKEND_HELP),
        );
        cmd = cmd.arg(
            crate::args_helper::string("key_uri")
                .long("key-uri")
                .value_name("URI")
                .help(KEY_URI_HELP),
        );
        cmd = cmd.arg(crate::args_helper::path("ca_bundle").long("ca-bundle").value_name("PATH").help("Trusted PEM CA bundle for custom HTTPS cloud KMS proxy endpoints (`PQVCS_KMS_ENDPOINT`; requires `--features https-transport`)"));
        cmd = cmd.arg(
            crate::args_helper::value_enum::<ProfileArg>("profile")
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
            crate::args_helper::path("pins_file")
                .long("pins-file")
                .value_name("PATH")
                .help("File containing allowed Key_IDs when verifying"),
        );
        cmd = cmd.arg(
            crate::args_helper::path("revocation_file")
                .long("revocation-file")
                .value_name("PATH")
                .help("Signed revocation manifest to check when verifying"),
        );
        cmd = cmd.arg(clap::Arg::new("revocation_authorities").action(clap::ArgAction::Append).value_parser(clap::builder::ValueParser::new(parse_key_id)).long("revocation-authority").value_name("KEY_ID").help("Pinned revocation authority Key_ID allowed to sign revocations for other keys (repeatable)"));
        cmd = cmd.arg(
            crate::args_helper::value_enum::<GitSignFormat>("format")
                .long("format")
                .value_name("FMT")
                .help("Signature format (`pq`, `ssh`, or `dual`; or set PQVCS_GIT_FORMAT)"),
        );
        cmd = cmd.arg(crate::args_helper::path("ssh_key").long("ssh-key").value_name("PATH").help("OpenSSH Ed25519 private key file for `--format ssh|dual` (or set PQVCS_GIT_SSH_KEY)"));
        cmd = cmd.arg(crate::args_helper::path("pqsig_dir").long("pqsig-dir").value_name("DIR").help("Directory to store companion `.pqsig` files in `--format dual` mode (or set PQVCS_GIT_PQSIG_DIR)"));
        cmd = cmd.arg(crate::args_helper::paths("files").value_name("FILES").help("Positional files (`<sig_file> <payload_file>` for `--verify`, or `[payload_file]` for sign)"));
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
            detach_sign: crate::args_helper::take_flag(matches, "detach_sign"),
            sign: crate::args_helper::take_flag(matches, "sign"),
            armor: crate::args_helper::take_flag(matches, "armor"),
            local_user: crate::args_helper::take_opt(matches, "local_user")?,
            verify: crate::args_helper::take_flag(matches, "verify"),
            status_fd: crate::args_helper::take_opt(matches, "status_fd")?,
            keyid_format: crate::args_helper::take_opt(matches, "keyid_format")?,
            output: crate::args_helper::take_opt(matches, "output")?,
            batch: crate::args_helper::take_flag(matches, "batch"),
            no_tty: crate::args_helper::take_flag(matches, "no_tty"),
            verbose: crate::args_helper::take_flag(matches, "verbose"),
            yes: crate::args_helper::take_flag(matches, "yes"),
            key_file: crate::args_helper::take_opt(matches, "key_file")?,
            signer_backend: crate::args_helper::take_opt(matches, "signer_backend")?,
            key_uri: crate::args_helper::take_opt(matches, "key_uri")?,
            ca_bundle: crate::args_helper::take_opt(matches, "ca_bundle")?,
            profile: crate::args_helper::take_opt(matches, "profile")?,
            pins: crate::args_helper::take_vec(matches, "pins")?,
            pins_file: crate::args_helper::take_opt(matches, "pins_file")?,
            revocation_file: crate::args_helper::take_opt(matches, "revocation_file")?,
            revocation_authorities: crate::args_helper::take_vec(
                matches,
                "revocation_authorities",
            )?,
            format: crate::args_helper::take_opt(matches, "format")?,
            ssh_key: crate::args_helper::take_opt(matches, "ssh_key")?,
            pqsig_dir: crate::args_helper::take_opt(matches, "pqsig_dir")?,
            files: crate::args_helper::take_vec(matches, "files")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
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
            crate::args_helper::value_enum::<ProfileArg>("profile")
                .long("profile")
                .value_name("P")
                .help("The new key's profile (default: default)"),
        );
        cmd =
            cmd.arg(crate::args_helper::flag("replace").long("replace").help(
                "Replace an existing secret of the same name. Destroys the old key for good",
            ));
        cmd = cmd.arg(
            crate::args_helper::flag("print_secret")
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
            repo: crate::args_helper::take_req(matches, "repo")?,
            secret_name: crate::args_helper::take_opt(matches, "secret_name")?,
            profile: crate::args_helper::take_opt(matches, "profile")?,
            replace: crate::args_helper::take_flag(matches, "replace"),
            print_secret: crate::args_helper::take_flag(matches, "print_secret"),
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
            crate::args_helper::path("out")
                .short('o')
                .long("output")
                .required(true)
                .value_name("PATH")
                .visible_alias("out")
                .help("The new key file. Must not exist"),
        );
        cmd = cmd.arg(
            crate::args_helper::value_enum::<ProfileArg>("profile")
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
            out: crate::args_helper::take_req(matches, "out")?,
            profile: crate::args_helper::take_opt(matches, "profile")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
