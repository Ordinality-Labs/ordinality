//! Manual `clap` trait implementations for `sign`, `verify`, and `inspect`.

use crate::args::{InspectArgs, SignArgs, VerifyArgs};
use crate::types::{
    parse_digest, parse_key_id, HashArg, ProfileArg, SignerBackendArg, KEY_URI_HELP,
    SIGNER_BACKEND_HELP,
};

impl clap::Args for SignArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            crate::args_helper::paths("files")
                .required(true)
                .value_name("FILES")
                .help("The files to sign"),
        );
        cmd = cmd.arg(
            crate::args_helper::path("out_dir")
                .long("out-dir")
                .value_name("D")
                .help("Write the .pqsig files here instead of next to each file"),
        );
        cmd = cmd.arg(
            crate::args_helper::value_enum::<HashArg>("hash")
                .long("hash")
                .value_name("ALG")
                .default_value("sha384")
                .help("The artifact digest's hash algorithm"),
        );
        cmd = cmd.arg(
            crate::args_helper::string("name")
                .long("name")
                .value_name("N")
                .help("The artifact name to sign, instead of the file name (one input only)"),
        );
        cmd = cmd.arg(
            crate::args_helper::string("repo")
                .long("repo")
                .value_name("R")
                .help("Source repository claim"),
        );
        cmd = cmd.arg(
            crate::args_helper::string("revision")
                .long("revision")
                .value_name("V")
                .help("Source revision claim"),
        );
        cmd = cmd.arg(
            crate::args_helper::string("tag")
                .long("tag")
                .value_name("T")
                .help("Release tag claim"),
        );
        cmd = cmd.arg(
            crate::args_helper::string("run")
                .long("run")
                .value_name("U")
                .help("CI run claim"),
        );
        cmd = cmd.arg(
            crate::args_helper::flag("force")
                .short('f')
                .long("force")
                .help("Replace existing .pqsig files"),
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
        cmd = cmd.arg(crate::args_helper::string("tlog_url").long("tlog-url").value_name("URL").help("Submit signed statements to this HTTPS transparency log and write <FILE>.pqsig.tlog.json (or set PQVCS_TLOG_URL; requires `--features https-transport`)"));
        cmd = cmd.arg(crate::args_helper::path("ca_bundle").long("ca-bundle").value_name("PATH").help("Trusted PEM CA bundle for custom HTTPS cloud KMS proxy (`PQVCS_KMS_ENDPOINT`) or transparency log endpoints (requires `--features https-transport`)"));
        cmd = cmd.arg(crate::args_helper::flag("bundle").long("bundle").help("Write one self-contained `.pqbundle` (`ordinality.bundle.v1`) per file instead of separate `.pqsig` / `.tlog.json` sidecars"));
        cmd = cmd.arg(
            crate::args_helper::path("oidc_attestation")
                .long("oidc-attestation")
                .value_name("PATH")
                .requires("bundle")
                .help("Optional OIDC attestation JSON file to embed when `--bundle` is set"),
        );
        cmd = cmd.arg(
            crate::args_helper::path("revocation_file")
                .long("revocation-file")
                .value_name("PATH")
                .requires("bundle")
                .help(
                    "Optional signed revocation manifest JSON file to embed when `--bundle` is set",
                ),
        );
        cmd = cmd.arg(
            crate::args_helper::path("timestamp_token")
                .long("timestamp-token")
                .value_name("PATH")
                .requires("bundle")
                .help("Optional RFC 3161 DER timestamp token file to embed when `--bundle` is set"),
        );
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

impl clap::FromArgMatches for SignArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            files: crate::args_helper::take_vec(matches, "files")?,
            out_dir: crate::args_helper::take_opt(matches, "out_dir")?,
            hash: crate::args_helper::take_req(matches, "hash")?,
            name: crate::args_helper::take_opt(matches, "name")?,
            repo: crate::args_helper::take_opt(matches, "repo")?,
            revision: crate::args_helper::take_opt(matches, "revision")?,
            tag: crate::args_helper::take_opt(matches, "tag")?,
            run: crate::args_helper::take_opt(matches, "run")?,
            force: crate::args_helper::take_flag(matches, "force"),
            key_file: crate::args_helper::take_opt(matches, "key_file")?,
            signer_backend: crate::args_helper::take_opt(matches, "signer_backend")?,
            key_uri: crate::args_helper::take_opt(matches, "key_uri")?,
            tlog_url: crate::args_helper::take_opt(matches, "tlog_url")?,
            ca_bundle: crate::args_helper::take_opt(matches, "ca_bundle")?,
            bundle: crate::args_helper::take_flag(matches, "bundle"),
            oidc_attestation: crate::args_helper::take_opt(matches, "oidc_attestation")?,
            revocation_file: crate::args_helper::take_opt(matches, "revocation_file")?,
            timestamp_token: crate::args_helper::take_opt(matches, "timestamp_token")?,
            profile: crate::args_helper::take_opt(matches, "profile")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for VerifyArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.arg(
            crate::args_helper::paths("files")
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
        cmd = cmd.arg(crate::args_helper::paths("key_files").long("key-file").value_name("PATH").required_unless_present_any(["keys", "oidc_repo", "oidc_issuer", "oidc_subject"]).help("Read pinned Key_IDs from this file (one 96-hex Key_ID per line; blank lines and `#` comments ignored). Repeat for several"));
        cmd = cmd.arg(crate::args_helper::string("oidc_issuer").long("oidc-issuer").value_name("URL").help("Verify an OIDC-attested ephemeral key issued by this issuer URL (default: GitHub Actions; online JWKS discovery requires `--features https-transport`, pass `--oidc-jwks` or `--offline` in default builds)"));
        cmd = cmd.arg(crate::args_helper::string("oidc_repo").long("oidc-repo").value_name("OWNER/NAME").help("Verify an OIDC-attested ephemeral key scoped to this repository (`owner/name`; online JWKS discovery requires `--features https-transport`, pass `--oidc-jwks` or `--offline` in default builds)"));
        cmd = cmd.arg(crate::args_helper::string("oidc_subject").long("oidc-subject").value_name("SUBJECT").help("Verify an OIDC-attested ephemeral key scoped to this subject (`sub` or verified `email` claim)"));
        cmd = cmd.arg(
            crate::args_helper::path("oidc_jwks")
                .long("oidc-jwks")
                .value_name("PATH")
                .help("Path to an offline OIDC JWKS JSON snapshot (or set PQVCS_OIDC_JWKS_FILE)"),
        );
        cmd = cmd.arg(crate::args_helper::path("oidc_attestation").long("oidc-attestation").value_name("PATH").help("Explicit OIDC attestation file (default: <FILE>.pqsig.oidc.json or oidc-attestation.json)"));
        cmd = cmd.arg(crate::args_helper::flag("offline").long("offline").help("Disable online HTTPS OIDC discovery (which requires `--features https-transport`); require explicit --oidc-jwks or cached JWKS"));
        cmd = cmd.arg(crate::args_helper::path("ca_bundle").long("ca-bundle").value_name("PATH").help("Optional PEM CA bundle for HTTPS OIDC discovery (or set PQVCS_CA_BUNDLE; requires `--features https-transport`)"));
        cmd = cmd.arg(crate::args_helper::path("tlog_proof").long("tlog-proof").value_name("PATH").help("Explicit transparency log proof file (requires --tlog-key or --tlog-root; default: <FILE>.pqsig.tlog.json when pinned; one input only)"));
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
        cmd = cmd.arg(crate::args_helper::path("tsa_cert").long("tsa-cert").value_name("PATH").help("Trusted RFC 3161 TSA certificate (PEM or DER) to verify bound timestamp tokens (or set PQVCS_TSA_CERT_FILE)"));
        cmd = cmd.arg(crate::args_helper::path("revocation_file").long("revocation-file").value_name("PATH").help("Signed revocation manifest (`pqvcs-sign key revoke` / `key rotate`) checked offline"));
        cmd = cmd.arg(clap::Arg::new("revocation_authorities").action(clap::ArgAction::Append).value_parser(clap::builder::ValueParser::new(parse_key_id)).long("revocation-authority").value_name("KEY_ID").help("Pinned revocation authority Key_ID allowed to sign revocations for other keys (96 hex chars). Repeat for several"));
        cmd = cmd.arg(
            crate::args_helper::path("sig")
                .long("sig")
                .value_name("S")
                .conflicts_with_all(["sig_dir", "bundle"])
                .help("The signature file (default: FILE.pqsig; one input only)"),
        );
        cmd = cmd.arg(
            crate::args_helper::path("sig_dir")
                .long("sig-dir")
                .value_name("D")
                .conflicts_with_all(["sig", "bundle"])
                .help("Look for .pqsig files in this directory instead of next to each file"),
        );
        cmd = cmd.arg(
            crate::args_helper::path("bundle")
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
            crate::args_helper::value_enum::<ProfileArg>("profile")
                .long("profile")
                .value_name("P")
                .help("The profile the signature must use"),
        );
        cmd = cmd.arg(
            crate::args_helper::string("name")
                .long("name")
                .value_name("N")
                .help("The signed name to expect, instead of FILE's file name (one input only)"),
        );
        cmd = cmd.arg(
            crate::args_helper::string("repo")
                .long("repo")
                .value_name("R")
                .help("The signed source repository to expect"),
        );
        cmd = cmd.arg(
            crate::args_helper::string("revision")
                .long("revision")
                .value_name("V")
                .help("The signed source revision to expect"),
        );
        cmd = cmd.arg(
            crate::args_helper::string("tag")
                .long("tag")
                .value_name("T")
                .help("The signed release tag to expect"),
        );
        cmd = cmd.arg(
            crate::args_helper::string("run")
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
            files: crate::args_helper::take_vec(matches, "files")?,
            keys: crate::args_helper::take_vec(matches, "keys")?,
            key_files: crate::args_helper::take_vec(matches, "key_files")?,
            oidc_issuer: crate::args_helper::take_opt(matches, "oidc_issuer")?,
            oidc_repo: crate::args_helper::take_opt(matches, "oidc_repo")?,
            oidc_subject: crate::args_helper::take_opt(matches, "oidc_subject")?,
            oidc_jwks: crate::args_helper::take_opt(matches, "oidc_jwks")?,
            oidc_attestation: crate::args_helper::take_opt(matches, "oidc_attestation")?,
            offline: crate::args_helper::take_flag(matches, "offline"),
            ca_bundle: crate::args_helper::take_opt(matches, "ca_bundle")?,
            tlog_proof: crate::args_helper::take_opt(matches, "tlog_proof")?,
            tlog_key: crate::args_helper::take_opt(matches, "tlog_key")?,
            tlog_root: crate::args_helper::take_opt(matches, "tlog_root")?,
            tsa_cert: crate::args_helper::take_opt(matches, "tsa_cert")?,
            revocation_file: crate::args_helper::take_opt(matches, "revocation_file")?,
            revocation_authorities: crate::args_helper::take_vec(
                matches,
                "revocation_authorities",
            )?,
            sig: crate::args_helper::take_opt(matches, "sig")?,
            sig_dir: crate::args_helper::take_opt(matches, "sig_dir")?,
            bundle: crate::args_helper::take_opt(matches, "bundle")?,
            digest: crate::args_helper::take_opt(matches, "digest")?,
            profile: crate::args_helper::take_opt(matches, "profile")?,
            name: crate::args_helper::take_opt(matches, "name")?,
            repo: crate::args_helper::take_opt(matches, "repo")?,
            revision: crate::args_helper::take_opt(matches, "revision")?,
            tag: crate::args_helper::take_opt(matches, "tag")?,
            run: crate::args_helper::take_opt(matches, "run")?,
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
            crate::args_helper::path("signature")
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
            signature: crate::args_helper::take_req(matches, "signature")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
