//! Manual `clap` trait implementations for `verify`.

use super::{parse_digest, parse_key_id, InspectArgs, ProfileArg, VerifyArgs};

impl clap::Args for VerifyArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            crate::cli::args_helper::paths("files")
                .required(true)
                .value_name("FILES")
                .help("The files to verify"),
        );
        cmd = cmd.arg(
            clap::Arg::new("keys")
                .action(clap::ArgAction::Append)
                .value_parser(clap::builder::ValueParser::new(parse_key_id))
                .long("key")
                .value_name("KEY_ID")
                .required_unless_present_any([
                    "key_files",
                    "oidc_repo",
                    "oidc_issuer",
                    "oidc_subject",
                ])
                .help("A Key_ID the project publishes (96 hex characters). Repeat for several"),
        );
        cmd = cmd.arg(crate::cli::args_helper::paths("key_files").long("key-file").value_name("PATH").required_unless_present_any(["keys", "oidc_repo", "oidc_issuer", "oidc_subject"]).help("Read pinned Key_IDs from this file (one 96-hex Key_ID per line; blank lines and `#` comments ignored). Repeat for several"));
        cmd = cmd.arg(crate::cli::args_helper::string("oidc_issuer").long("oidc-issuer").value_name("URL").help("Verify an OIDC-attested ephemeral key issued by this issuer URL (default: GitHub Actions; online JWKS discovery requires `--features https-transport`, pass `--oidc-jwks` or `--offline` in default builds)"));
        cmd = cmd.arg(crate::cli::args_helper::string("oidc_repo").long("oidc-repo").value_name("OWNER/NAME").help("Verify an OIDC-attested ephemeral key scoped to this repository (`owner/name`; online JWKS discovery requires `--features https-transport`, pass `--oidc-jwks` or `--offline` in default builds)"));
        cmd = cmd.arg(crate::cli::args_helper::string("oidc_subject").long("oidc-subject").value_name("SUBJECT").help("Verify an OIDC-attested ephemeral key scoped to this subject (`sub` or verified `email` claim)"));
        cmd = cmd.arg(
            crate::cli::args_helper::path("oidc_jwks")
                .long("oidc-jwks")
                .value_name("PATH")
                .help("Path to an offline OIDC JWKS JSON snapshot (or set PQVCS_OIDC_JWKS_FILE)"),
        );
        cmd = cmd.arg(crate::cli::args_helper::path("oidc_attestation").long("oidc-attestation").value_name("PATH").help("Explicit OIDC attestation file (default: <FILE>.pqsig.oidc.json or oidc-attestation.json)"));
        cmd = cmd.arg(crate::cli::args_helper::flag("offline").long("offline").help("Disable online HTTPS OIDC discovery (which requires `--features https-transport`); require explicit --oidc-jwks or cached JWKS"));
        cmd = cmd.arg(crate::cli::args_helper::path("ca_bundle").long("ca-bundle").value_name("PATH").help("Optional PEM CA bundle for HTTPS OIDC discovery (or set PQVCS_CA_BUNDLE; requires `--features https-transport`)"));
        cmd = cmd.arg(crate::cli::args_helper::path("tlog_proof").long("tlog-proof").value_name("PATH").help("Explicit transparency log proof file (requires --tlog-key or --tlog-root; default: <FILE>.pqsig.tlog.json when pinned; one input only)"));
        cmd = cmd.arg(
            clap::Arg::new("tlog_key")
                .value_parser(clap::builder::ValueParser::new(parse_key_id))
                .long("tlog-key")
                .value_name("KEY_ID")
                .help("Require and pin this transparency log operator Key_ID (96 hex characters)"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::string("tlog_root")
                .long("tlog-root")
                .value_name("HEX")
                .help("Require and pin this transparency log checkpoint Merkle root hash (hex)"),
        );
        cmd = cmd.arg(crate::cli::args_helper::path("tsa_cert").long("tsa-cert").value_name("PATH").help("Trusted RFC 3161 TSA certificate (PEM or DER) to verify bound timestamp tokens (or set PQVCS_TSA_CERT_FILE)"));
        cmd = cmd.arg(crate::cli::args_helper::path("revocation_file").long("revocation-file").value_name("PATH").help("Signed revocation manifest (`pqvcs-sign key revoke` / `key rotate`) checked offline"));
        cmd = cmd.arg(clap::Arg::new("revocation_authorities").action(clap::ArgAction::Append).value_parser(clap::builder::ValueParser::new(parse_key_id)).long("revocation-authority").value_name("KEY_ID").help("Pinned revocation authority Key_ID allowed to sign revocations for other keys (96 hex chars). Repeat for several"));
        cmd = cmd.arg(
            crate::cli::args_helper::path("sig")
                .long("sig")
                .value_name("S")
                .conflicts_with_all(["sig_dir", "bundle"])
                .help("The signature file (default: FILE.pqsig; one input only)"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::path("sig_dir")
                .long("sig-dir")
                .value_name("D")
                .conflicts_with_all(["sig", "bundle"])
                .help("Look for .pqsig files in this directory instead of next to each file"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::path("bundle")
                .long("bundle")
                .value_name("PATH")
                .conflicts_with_all(["sig", "sig_dir"])
                .help(
                    "Single-file offline verification bundle (`<FILE>.pqbundle`; one input only)",
                ),
        );
        cmd = cmd.arg(
            clap::Arg::new("digest")
                .value_parser(clap::builder::ValueParser::new(parse_digest))
                .long("digest")
                .value_name("D")
                .help("Also require this digest, as sha384:<hex> or sha512:<hex> (one input only)"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::value_enum::<ProfileArg>("profile")
                .long("profile")
                .value_name("P")
                .help("The profile the signature must use"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::string("name")
                .long("name")
                .value_name("N")
                .help("The signed name to expect, instead of FILE's file name (one input only)"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::string("repo")
                .long("repo")
                .value_name("R")
                .help("The signed source repository to expect"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::string("revision")
                .long("revision")
                .value_name("V")
                .help("The signed source revision to expect"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::string("tag")
                .long("tag")
                .value_name("T")
                .help("The signed release tag to expect"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::string("run")
                .long("run")
                .value_name("U")
                .help("The signed CI run to expect"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for VerifyArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            files: crate::cli::args_helper::take_vec(matches, "files")?,
            keys: crate::cli::args_helper::take_vec(matches, "keys")?,
            key_files: crate::cli::args_helper::take_vec(matches, "key_files")?,
            oidc_issuer: crate::cli::args_helper::take_opt(matches, "oidc_issuer")?,
            oidc_repo: crate::cli::args_helper::take_opt(matches, "oidc_repo")?,
            oidc_subject: crate::cli::args_helper::take_opt(matches, "oidc_subject")?,
            oidc_jwks: crate::cli::args_helper::take_opt(matches, "oidc_jwks")?,
            oidc_attestation: crate::cli::args_helper::take_opt(matches, "oidc_attestation")?,
            offline: crate::cli::args_helper::take_flag(matches, "offline"),
            ca_bundle: crate::cli::args_helper::take_opt(matches, "ca_bundle")?,
            tlog_proof: crate::cli::args_helper::take_opt(matches, "tlog_proof")?,
            tlog_key: crate::cli::args_helper::take_opt(matches, "tlog_key")?,
            tlog_root: crate::cli::args_helper::take_opt(matches, "tlog_root")?,
            tsa_cert: crate::cli::args_helper::take_opt(matches, "tsa_cert")?,
            revocation_file: crate::cli::args_helper::take_opt(matches, "revocation_file")?,
            revocation_authorities: crate::cli::args_helper::take_vec(
                matches,
                "revocation_authorities",
            )?,
            sig: crate::cli::args_helper::take_opt(matches, "sig")?,
            sig_dir: crate::cli::args_helper::take_opt(matches, "sig_dir")?,
            bundle: crate::cli::args_helper::take_opt(matches, "bundle")?,
            digest: crate::cli::args_helper::take_opt(matches, "digest")?,
            profile: crate::cli::args_helper::take_opt(matches, "profile")?,
            name: crate::cli::args_helper::take_opt(matches, "name")?,
            repo: crate::cli::args_helper::take_opt(matches, "repo")?,
            revision: crate::cli::args_helper::take_opt(matches, "revision")?,
            tag: crate::cli::args_helper::take_opt(matches, "tag")?,
            run: crate::cli::args_helper::take_opt(matches, "run")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for InspectArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            crate::cli::args_helper::path("signature")
                .required(true)
                .value_name("FILE")
                .help("The .pqsig or .pqbundle file to show"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for InspectArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            signature: crate::cli::args_helper::take_req(matches, "signature")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
