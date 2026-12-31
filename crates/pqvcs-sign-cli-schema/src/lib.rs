//! Pure `clap` CLI schema and argument definitions for `pqvcs-sign`.
//!
//! This crate intentionally depends only on `clap` and the Rust standard
//! library so workspace packaging tools (`pqvcs-sign-assets`) can generate
//! shell completions and recursive `man1` pages without pulling in
//! cryptographic, keystore, or kernel dependencies.

#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented
    )
)]
#![forbid(unsafe_code)]
#![warn(missing_docs, missing_debug_implementations)]

mod args;
#[cfg(test)]
mod tests;
mod types;

use clap::{Args, Command as ClapCommand, CommandFactory, Parser, Subcommand};

pub use args::{
    AttestArgs, AttestOidcArgs, GitSignerArgs, InspectArgs, KeyArgs, KeyBaseArgs, KeyCommand,
    KeyRevokeArgs, KeyRotateArgs, KeygenArgs, SetupCiArgs, SignArgs, VerifyArgs,
    VerifyAttestationArgs,
};
pub use types::{
    parse_digest, parse_key_id, ArtifactDigestArg, ColorChoice, GitSignFormat, HashArg, KeyIdArg,
    ProfileArg, SignerBackendArg,
};

/// Short top-level description for `pqvcs-sign`.
pub const CLI_ABOUT: &str = "Signs release files and CI artifacts with post-quantum signatures, and verifies them against Key_IDs a project publishes";

/// Long top-level description for `pqvcs-sign`.
pub const CLI_LONG_ABOUT: &str = "\
Signs release files and CI artifacts with post-quantum signatures, and verifies them against Key_IDs a project publishes.

Early developer preview: supports local software keys, native OS keychain storage (macOS Keychain, Linux Secret Service, Windows Credential Manager), native PKCS#11 module loading (`cryptoki`, requires `--features pkcs11`) and helper bridges (`PQVCS_PKCS11_HELPER`), native HTTPS cloud KMS signers (AWS KMS SigV4, GCP KMS, Azure Key Vault) plus custom proxy/helper bridges (`PQVCS_KMS_ENDPOINT` / `PQVCS_KMS_HELPER`), online HTTPS or offline OIDC JWKS verification with interactive PKCE login, Rekor v1 and custom transparency log inclusion proofs (`--tlog-url` / `--tlog-key` / `--tlog-root`), built-in RFC 3161 TSA requests (`--tsa-url`) and verification, and forge-compatible OpenSSH `SSHSIG` / dual `.pqsig` Git commit signing; makes no FIPS or CNSA 2.0 certification claims. Standard prebuilt release binaries, Homebrew packages, the evaluation container, and `actions/sign` include `https-transport`; default `cargo build -p pqvcs-sign` builds and `pqvcs-sign-offline` archives are offline-only for HTTPS (rebuild with `--features https-transport` for online cloud KMS, `PQVCS_KMS_ENDPOINT`, online OIDC JWKS discovery, `--tlog-url`, and `--tsa-url`, or pass `--oidc-jwks` / `--offline` for offline OIDC verification).";

/// Global flags accepted before or after any `pqvcs-sign` subcommand.
#[derive(Debug, Args)]
pub struct GlobalArgs {
    /// Write one minified JSON envelope (`ordinality.sign.v1`) instead of human prose.
    #[arg(long, global = true, conflicts_with = "quiet")]
    pub json: bool,
    /// Suppress standard output on success.
    #[arg(short = 'q', long, global = true, conflicts_with = "json")]
    pub quiet: bool,
    /// When to emit ANSI color in human-readable output.
    #[arg(
        long = "color",
        value_enum,
        default_value_t = ColorChoice::Auto,
        value_name = "WHEN",
        global = true
    )]
    pub color: ColorChoice,
}

/// Top-level `pqvcs-sign` CLI parser schema.
#[derive(Debug, Parser)]
#[command(
    name = "pqvcs-sign",
    about = CLI_ABOUT,
    long_about = CLI_LONG_ABOUT,
    disable_version_flag = true,
    arg_required_else_help = true
)]
pub struct Cli {
    /// Print the version, the build kind, the composite algorithm ID, and HTTPS transport status.
    #[arg(short = 'V', long)]
    pub version: bool,
    /// Global output and color flags.
    #[command(flatten)]
    pub global: GlobalArgs,
    /// The selected subcommand.
    #[command(subcommand)]
    pub command: Option<Command>,
}

/// Top-level `pqvcs-sign` subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Sign files: writes <file>.pqsig for each one.
    Sign(SignArgs),
    /// Verify files against Key_IDs the project publishes.
    Verify(Box<VerifyArgs>),
    /// Show what a .pqsig or .pqbundle file says, without verifying anything.
    Inspect(InspectArgs),
    /// Show the Key_ID and profile this computer would sign with (creates a laptop key if missing outside CI).
    Key(KeyArgs),
    /// Create a CI signing key and save it as a GitHub Actions secret (or print it to stdout with --print-secret).
    SetupCi(SetupCiArgs),
    /// Generate a new local or CI signing key and write it to a new file.
    Keygen(KeygenArgs),
    /// Git gpg.program adapter for signing and verifying commits and tags.
    GitSigner(GitSignerArgs),
    /// Sign an in-toto Statement v1 DSSE attestation and package it as a .pqbundle.
    Attest(AttestArgs),
    /// Verify a DSSE / in-toto Statement v1 .pqbundle attestation against an artifact.
    VerifyAttestation(Box<VerifyAttestationArgs>),
}

impl Command {
    /// Wire/CLI name of this subcommand.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Sign(_) => "sign",
            Self::Verify(_) => "verify",
            Self::Inspect(_) => "inspect",
            Self::Key(_) => "key",
            Self::SetupCi(_) => "setup-ci",
            Self::Keygen(_) => "keygen",
            Self::GitSigner(_) => "git-signer",
            Self::Attest(_) => "attest",
            Self::VerifyAttestation(_) => "verify-attestation",
        }
    }
}

/// Builds the full `clap::Command` definition for `pqvcs-sign` so external
/// packaging tools can generate shell completions and man pages without adding
/// `clap_complete` or `clap_mangen` to `pqvcs-sign` or linking cryptographic
/// dependencies into asset generators.
pub fn build_cli_command() -> ClapCommand {
    Cli::command()
}
