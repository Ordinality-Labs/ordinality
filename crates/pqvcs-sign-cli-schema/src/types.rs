//! Pure-std `ValueEnum` types, value parsers, and shared help constants for
//! `pqvcs-sign`.

/// Shared `--signer-backend` CLI help text across `pqvcs-sign` subcommands.
pub const SIGNER_BACKEND_HELP: &str = "Select a signer backend (`software`, native `os-keychain` on macOS Keychain / Linux Secret Service / Windows Credential Manager, native `pkcs11` via `cryptoki` (requires `--features pkcs11`) or optional `PQVCS_PKCS11_HELPER`, or native HTTPS / proxy / helper `cloud-kms`; native HTTPS cloud KMS and `PQVCS_KMS_ENDPOINT` require `--features https-transport`).";

/// Shared `--key-uri` CLI help text across `pqvcs-sign` subcommands.
pub const KEY_URI_HELP: &str = "Key URI for a pluggable signer backend (`keychain://...`, `pkcs11:...`, `awskms://...`, `gcpkms://...`, `azurekms://...`, `kms://...`).";

/// Global `--color` flag value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ColorChoice {
    /// Enable ANSI color automatically on interactive terminals unless disabled by environment.
    #[default]
    Auto,
    /// Always emit ANSI color for human-readable output (still forced off for JSON output).
    Always,
    /// Never emit ANSI color.
    Never,
}

impl clap::ValueEnum for ColorChoice {
    fn value_variants<'a>() -> &'a [Self] {
        &[Self::Auto, Self::Always, Self::Never]
    }

    fn to_possible_value(&self) -> Option<clap::builder::PossibleValue> {
        Some(match self {
            Self::Auto => clap::builder::PossibleValue::new("auto").help("Enable ANSI color automatically on interactive terminals unless disabled by environment"),
            Self::Always => clap::builder::PossibleValue::new("always").help("Always emit ANSI color for human-readable output (still forced off for JSON output)"),
            Self::Never => clap::builder::PossibleValue::new("never").help("Never emit ANSI color"),
        })
    }
}

/// A `--hash` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashArg {
    /// SHA-384.
    Sha384,
    /// SHA-512.
    Sha512,
}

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

/// A `--signer-backend` value selecting which signing backend to use.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignerBackendArg {
    /// Local software key (`--key-file`, `PQVCS_SIGNING_KEY`, or laptop key).
    Software,
    /// Native OS keychain lookup (`keychain://...` on macOS Keychain, Linux Secret Service, and Windows Credential Manager).
    OsKeychain,
    /// Native PKCS#11 module loading (`pkcs11:...` via `cryptoki`, requires `--features pkcs11`) or optional external helper bridge (`PQVCS_PKCS11_HELPER`).
    Pkcs11,
    /// Native HTTPS cloud KMS signers (`awskms://...`, `gcpkms://...`, `azurekms://...`, `kms://...`; AWS KMS SigV4, GCP KMS, Azure Key Vault) or custom proxy/helper bridges (`PQVCS_KMS_ENDPOINT` / `PQVCS_KMS_HELPER`; native HTTPS and `PQVCS_KMS_ENDPOINT` require `--features https-transport`).
    CloudKms,
}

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

/// A `--profile` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProfileArg {
    /// Composite ML-DSA-87 + ECDSA P-384.
    Default,
    /// ML-DSA-87 only.
    Strict,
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

/// Signature format emitted by `pqvcs-sign git-signer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GitSignFormat {
    /// Post-quantum `.pqsig` armored in a PGP block (`gpg.program` mode).
    Pq,
    /// Forge-compatible OpenSSH `SSHSIG` v1 (`gpg.ssh.program` mode).
    Ssh,
    /// Dual mode: emit OpenSSH `SSHSIG` v1 for Git/forge verification plus a companion `.pqsig` file.
    Dual,
}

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

/// Parsed 48-byte `Key_ID` value from a 96-character hexadecimal CLI argument.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyIdArg(pub [u8; 48]);

impl KeyIdArg {
    /// Raw 48-byte `Key_ID` slice.
    pub const fn as_bytes(&self) -> &[u8; 48] {
        &self.0
    }
}

/// Parsed `--digest` CLI value (`sha384:<96 lowercase hex>` or `sha512:<128 lowercase hex>`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ArtifactDigestArg {
    /// SHA-384 digest (48 bytes).
    Sha384([u8; 48]),
    /// SHA-512 digest (64 bytes).
    Sha512([u8; 64]),
}

fn decode_hex_nibble(b: u8, allow_upper: bool) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(b.wrapping_sub(b'a').wrapping_add(10)),
        b'A'..=b'F' if allow_upper => Some(b.wrapping_sub(b'A').wrapping_add(10)),
        _ => None,
    }
}

fn decode_hex_array<const N: usize>(s: &str, allow_upper: bool) -> Option<[u8; N]> {
    let bytes = s.as_bytes();
    if bytes.len() != N.saturating_mul(2) {
        return None;
    }
    let mut out = [0u8; N];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (dst, &[hi_byte, lo_byte]) in out.iter_mut().zip(pairs) {
        let hi = decode_hex_nibble(hi_byte, allow_upper)?;
        let lo = decode_hex_nibble(lo_byte, allow_upper)?;
        *dst = (hi << 4) | lo;
    }
    Some(out)
}

/// A `Key_ID`: exactly 96 hexadecimal characters, either case.
pub fn parse_key_id(s: &str) -> Result<KeyIdArg, String> {
    decode_hex_array::<48>(s, true)
        .map(KeyIdArg)
        .ok_or_else(|| "expected a Key_ID: 96 hexadecimal characters".to_owned())
}

/// An `Artifact_Digest` in its rendered form (`sha384:<96 lowercase hex>` or `sha512:<128 lowercase hex>`).
pub fn parse_digest(s: &str) -> Result<ArtifactDigestArg, String> {
    let bad = || "expected sha384:<96 lowercase hex> or sha512:<128 lowercase hex>".to_owned();
    let (alg, hex_digest) = s.split_once(':').ok_or_else(bad)?;
    match alg {
        "sha384" => decode_hex_array::<48>(hex_digest, false)
            .map(ArtifactDigestArg::Sha384)
            .ok_or_else(bad),
        "sha512" => decode_hex_array::<64>(hex_digest, false)
            .map(ArtifactDigestArg::Sha512)
            .ok_or_else(bad),
        _ => Err(bad()),
    }
}

/// `owner/name`, each part letters, digits, `-`, `_` or `.`, and not starting
/// with `-`, so it can't be read as a `gh` flag.
pub fn parse_repo(s: &str) -> Result<String, String> {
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
pub fn parse_secret_name(s: &str) -> Result<String, String> {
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
