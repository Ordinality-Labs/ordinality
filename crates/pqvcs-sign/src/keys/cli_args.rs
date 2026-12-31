//! Manual `clap` trait implementations for `keys`.

use super::{
    AttestOidcArgs, KeyArgs, KeyBaseArgs, KeyCommand, KeyRevokeArgs, KeyRotateArgs, ProfileArg,
    SignerBackendArg, KEY_URI_HELP, SIGNER_BACKEND_HELP,
};

impl clap::ValueEnum for SignerBackendArg {
    fn value_variants<'a>() -> &'a [Self] {
        &[
            Self::Software,
            Self::OsKeychain,
            Self::Pkcs11,
            Self::CloudKms,
        ]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(match self {
            Self::Software => clap::builder::PossibleValue::new("software").help("Local software key (`--key-file`, `PQVCS_SIGNING_KEY`, or laptop key)"),
            Self::OsKeychain => clap::builder::PossibleValue::new("os-keychain").help("Native OS keychain lookup (`keychain://...` on macOS Keychain, Linux Secret Service, and Windows Credential Manager)"),
            Self::Pkcs11 => clap::builder::PossibleValue::new("pkcs11").help("Native PKCS#11 module loading (`pkcs11:...` via `cryptoki`, requires `--features pkcs11`) or optional external helper bridge (`PQVCS_PKCS11_HELPER`)"),
            Self::CloudKms => clap::builder::PossibleValue::new("cloud-kms").help("Native HTTPS cloud KMS signers (`awskms://...`, `gcpkms://...`, `azurekms://...`, `kms://...`; AWS KMS SigV4, GCP KMS, Azure Key Vault) or custom proxy/helper bridges (`PQVCS_KMS_ENDPOINT` / `PQVCS_KMS_HELPER`; native HTTPS and `PQVCS_KMS_ENDPOINT` require `--features https-transport`)"),
        })
    }
}

impl clap::ValueEnum for ProfileArg {
    fn value_variants<'a>() -> &'a [Self] {
        &[Self::Default, Self::Strict]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(match self {
            Self::Default => clap::builder::PossibleValue::new("default")
                .help("Composite ML-DSA-87 + ECDSA P-384"),
            Self::Strict => clap::builder::PossibleValue::new("strict").help("ML-DSA-87 only"),
        })
    }
}

impl clap::Args for KeyBaseArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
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
                .help("The profile the key must have"),
        );
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for KeyBaseArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            key_file: crate::cli::args_helper::take_opt(matches, "key_file")?,
            signer_backend: crate::cli::args_helper::take_opt(matches, "signer_backend")?,
            key_uri: crate::cli::args_helper::take_opt(matches, "key_uri")?,
            ca_bundle: crate::cli::args_helper::take_opt(matches, "ca_bundle")?,
            profile: crate::cli::args_helper::take_opt(matches, "profile")?,
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Args for KeyArgs {
    fn augment_args(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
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
                .help("The profile the key must have"),
        );
        cmd = <KeyCommand as clap::Subcommand>::augment_subcommands(cmd);
        cmd
    }

    fn augment_args_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_args(cmd)
    }
}

impl clap::FromArgMatches for KeyArgs {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        Ok(Self {
            key_file: crate::cli::args_helper::take_opt(matches, "key_file")?,
            signer_backend: crate::cli::args_helper::take_opt(matches, "signer_backend")?,
            key_uri: crate::cli::args_helper::take_opt(matches, "key_uri")?,
            ca_bundle: crate::cli::args_helper::take_opt(matches, "ca_bundle")?,
            profile: crate::cli::args_helper::take_opt(matches, "profile")?,
            action: if matches.subcommand().is_some() {
                Some(<KeyCommand as clap::FromArgMatches>::from_arg_matches_mut(
                    matches,
                )?)
            } else {
                None
            },
        })
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}

impl clap::Subcommand for KeyCommand {
    fn augment_subcommands(cmd: clap::Command) -> clap::Command {
        let mut cmd = cmd;
        cmd = cmd.subcommand(<KeyRotateArgs as clap::Args>::augment_args(
            clap::Command::new("rotate").about(
                "Rotate a signing key, generating a replacement key and signed rotation manifest",
            ),
        ));
        cmd = cmd.subcommand(<KeyRevokeArgs as clap::Args>::augment_args(
            clap::Command::new("revoke")
                .about("Revoke a signing key, emitting or updating a signed revocation manifest"),
        ));
        cmd = cmd.subcommand(<AttestOidcArgs as clap::Args>::augment_args(clap::Command::new("attest-oidc").about("Bind an ephemeral signing key to a GitHub OIDC JWT and optional RFC 3161 timestamp")));
        cmd
    }

    fn augment_subcommands_for_update(cmd: clap::Command) -> clap::Command {
        Self::augment_subcommands(cmd)
    }

    fn has_subcommand(name: &str) -> bool {
        matches!(name, "rotate" | "revoke" | "attest-oidc")
    }
}

impl clap::FromArgMatches for KeyCommand {
    fn from_arg_matches(matches: &clap::ArgMatches) -> Result<Self, clap::Error> {
        Self::from_arg_matches_mut(&mut matches.clone())
    }

    fn from_arg_matches_mut(matches: &mut clap::ArgMatches) -> Result<Self, clap::Error> {
        let Some((name, mut sub_matches)) = matches.remove_subcommand() else {
            return Err(crate::cli::args_helper::missing_subcommand());
        };
        let _ = &mut sub_matches;
        match name.as_str() {
            "rotate" => Ok(Self::Rotate(
                <KeyRotateArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "revoke" => Ok(Self::Revoke(
                <KeyRevokeArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            "attest-oidc" => Ok(Self::AttestOidc(
                <AttestOidcArgs as clap::FromArgMatches>::from_arg_matches_mut(&mut sub_matches)?,
            )),
            _ => Err(crate::cli::args_helper::unknown_subcommand(&name)),
        }
    }

    fn update_from_arg_matches(&mut self, matches: &clap::ArgMatches) -> Result<(), clap::Error> {
        *self = Self::from_arg_matches(matches)?;
        Ok(())
    }
}
