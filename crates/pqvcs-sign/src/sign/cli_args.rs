//! Manual `clap` trait implementations for `sign`.

use super::{HashArg, ProfileArg, SignArgs, SignerBackendArg, KEY_URI_HELP, SIGNER_BACKEND_HELP};

impl clap::ValueEnum for HashArg {
    fn value_variants<'a>() -> &'a [Self] {
        &[Self::Sha384, Self::Sha512]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(match self {
            Self::Sha384 => clap::builder::PossibleValue::new("sha384").help("SHA-384"),
            Self::Sha512 => clap::builder::PossibleValue::new("sha512").help("SHA-512"),
        })
    }
}

impl clap::Args for SignArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            crate::cli::args_helper::paths("files")
                .required(true)
                .value_name("FILES")
                .help("The files to sign"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::path("out_dir")
                .long("out-dir")
                .value_name("D")
                .help("Write the .pqsig files here instead of next to each file"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::value_enum::<HashArg>("hash")
                .long("hash")
                .value_name("ALG")
                .default_value("sha384")
                .help("The artifact digest's hash algorithm"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::string("name")
                .long("name")
                .value_name("N")
                .help("The artifact name to sign, instead of the file name (one input only)"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::string("repo")
                .long("repo")
                .value_name("R")
                .help("Source repository claim"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::string("revision")
                .long("revision")
                .value_name("V")
                .help("Source revision claim"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::string("tag")
                .long("tag")
                .value_name("T")
                .help("Release tag claim"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::string("run")
                .long("run")
                .value_name("U")
                .help("CI run claim"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::flag("force")
                .short('f')
                .long("force")
                .help("Replace existing .pqsig files"),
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
        cmd = cmd.arg(crate::cli::args_helper::string("tlog_url").long("tlog-url").value_name("URL").help("Submit signed statements to this HTTPS transparency log and write <FILE>.pqsig.tlog.json (or set PQVCS_TLOG_URL; requires `--features https-transport`)"));
        cmd = cmd.arg(crate::cli::args_helper::path("ca_bundle").long("ca-bundle").value_name("PATH").help("Trusted PEM CA bundle for custom HTTPS cloud KMS proxy (`PQVCS_KMS_ENDPOINT`) or transparency log endpoints (requires `--features https-transport`)"));
        cmd = cmd.arg(crate::cli::args_helper::flag("bundle").long("bundle").help("Write one self-contained `.pqbundle` (`ordinality.bundle.v1`) per file instead of separate `.pqsig` / `.tlog.json` sidecars"));
        cmd = cmd.arg(
            crate::cli::args_helper::path("oidc_attestation")
                .long("oidc-attestation")
                .value_name("PATH")
                .requires("bundle")
                .help("Optional OIDC attestation JSON file to embed when `--bundle` is set"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::path("revocation_file")
                .long("revocation-file")
                .value_name("PATH")
                .requires("bundle")
                .help(
                    "Optional signed revocation manifest JSON file to embed when `--bundle` is set",
                ),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::path("timestamp_token")
                .long("timestamp-token")
                .value_name("PATH")
                .requires("bundle")
                .help("Optional RFC 3161 DER timestamp token file to embed when `--bundle` is set"),
        );
        cmd = cmd.arg(
            crate::cli::args_helper::value_enum::<ProfileArg>("profile")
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

impl clap::FromArgMatches for SignArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            files: crate::cli::args_helper::take_vec(matches, "files")?,
            out_dir: crate::cli::args_helper::take_opt(matches, "out_dir")?,
            hash: crate::cli::args_helper::take_req(matches, "hash")?,
            name: crate::cli::args_helper::take_opt(matches, "name")?,
            repo: crate::cli::args_helper::take_opt(matches, "repo")?,
            revision: crate::cli::args_helper::take_opt(matches, "revision")?,
            tag: crate::cli::args_helper::take_opt(matches, "tag")?,
            run: crate::cli::args_helper::take_opt(matches, "run")?,
            force: crate::cli::args_helper::take_flag(matches, "force"),
            key_file: crate::cli::args_helper::take_opt(matches, "key_file")?,
            signer_backend: crate::cli::args_helper::take_opt(matches, "signer_backend")?,
            key_uri: crate::cli::args_helper::take_opt(matches, "key_uri")?,
            tlog_url: crate::cli::args_helper::take_opt(matches, "tlog_url")?,
            ca_bundle: crate::cli::args_helper::take_opt(matches, "ca_bundle")?,
            bundle: crate::cli::args_helper::take_flag(matches, "bundle"),
            oidc_attestation: crate::cli::args_helper::take_opt(matches, "oidc_attestation")?,
            revocation_file: crate::cli::args_helper::take_opt(matches, "revocation_file")?,
            timestamp_token: crate::cli::args_helper::take_opt(matches, "timestamp_token")?,
            profile: crate::cli::args_helper::take_opt(matches, "profile")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
