use std::path::PathBuf;

use super::SignerBackendKind;
use crate::error::KeyStoreError;

/// Parsed key URI targeting a pluggable signer backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyUri {
    /// Local key file (`file://<path>`).
    File(PathBuf),
    /// OS keychain entry (`keychain://<service>/<account>`).
    OsKeychain {
        /// Keychain service name.
        service: String,
        /// Keychain account/label name.
        account: String,
        /// Canonical normalized URI string.
        raw: String,
    },
    /// RFC 7512 PKCS#11 URI (`pkcs11:token=...;object=...`).
    Pkcs11 {
        /// Token label (optional if slot-id is given).
        token: Option<String>,
        /// Key object label.
        object: String,
        /// Optional slot ID.
        slot_id: Option<String>,
        /// Optional PKCS#11 module path.
        module_path: Option<String>,
        /// Canonical URI string.
        raw: String,
    },
    /// Cloud KMS key URI (`kms://<provider>/<key-id>`, `awskms://...`,
    /// `gcpkms://...`, `azurekms://...`).
    CloudKms {
        /// Cloud provider identifier (`aws`, `gcp`, `azure`, `local`, etc.).
        provider: String,
        /// Provider-specific key identifier or resource path.
        key_id: String,
        /// Canonical URI string.
        raw: String,
    },
}

impl KeyUri {
    /// Parses a key URI string into a typed [`KeyUri`].
    pub fn parse(input: &str) -> Result<Self, KeyStoreError> {
        let trimmed = input.trim();
        if trimmed.is_empty() {
            return Err(KeyStoreError::Backend {
                backend: "key-uri",
                reason: "key URI must not be empty".to_owned(),
            });
        }
        if let Some(rest) = trimmed.strip_prefix("file://") {
            if rest.is_empty() {
                return Err(KeyStoreError::Backend {
                    backend: "software",
                    reason: "file:// URI is missing a path".to_owned(),
                });
            }
            return Ok(Self::File(PathBuf::from(rest)));
        }
        if let Some(rest) = trimmed.strip_prefix("keychain://") {
            let (service, account) = match rest.split_once('/') {
                Some((s, a)) if !s.is_empty() && !a.is_empty() => (s, a),
                None if !rest.is_empty() => ("pqvcs-sign", rest),
                _ => {
                    return Err(KeyStoreError::Backend {
                        backend: "os-keychain",
                        reason: "expected keychain://<service>/<account> or keychain://<account>"
                            .to_owned(),
                    });
                }
            };
            validate_uri_segment("os-keychain", service)?;
            validate_uri_segment("os-keychain", account)?;
            return Ok(Self::OsKeychain {
                service: service.to_owned(),
                account: account.to_owned(),
                raw: format!("keychain://{service}/{account}"),
            });
        }
        if let Some(rest) = trimmed.strip_prefix("pkcs11:") {
            return parse_pkcs11_uri(rest, trimmed);
        }
        if let Some(rest) = trimmed.strip_prefix("kms://") {
            let Some((provider, key_id)) = rest.split_once('/') else {
                return Err(KeyStoreError::Backend {
                    backend: "cloud-kms",
                    reason: "expected kms://<provider>/<key-id>".to_owned(),
                });
            };
            if provider.is_empty() || key_id.is_empty() {
                return Err(KeyStoreError::Backend {
                    backend: "cloud-kms",
                    reason: "expected kms://<provider>/<key-id>".to_owned(),
                });
            }
            validate_uri_segment("cloud-kms", provider)?;
            validate_kms_key_id(key_id)?;
            return Ok(Self::CloudKms {
                provider: provider.to_owned(),
                key_id: key_id.to_owned(),
                raw: trimmed.to_owned(),
            });
        }
        for (prefix, provider) in [
            ("awskms://", "aws"),
            ("gcpkms://", "gcp"),
            ("azurekms://", "azure"),
        ] {
            if let Some(rest) = trimmed.strip_prefix(prefix) {
                let key_id = rest.trim_start_matches('/');
                if key_id.is_empty() {
                    return Err(KeyStoreError::Backend {
                        backend: "cloud-kms",
                        reason: format!("expected {prefix}<key-id>"),
                    });
                }
                validate_kms_key_id(key_id)?;
                return Ok(Self::CloudKms {
                    provider: provider.to_owned(),
                    key_id: key_id.to_owned(),
                    raw: trimmed.to_owned(),
                });
            }
        }
        Err(KeyStoreError::Backend {
            backend: "key-uri",
            reason: format!(
                "unsupported key URI scheme in '{trimmed}'; expected keychain://, pkcs11:, kms://, awskms://, gcpkms://, azurekms://, or file://"
            ),
        })
    }

    /// The backend kind implied by this URI.
    pub fn backend_kind(&self) -> SignerBackendKind {
        match self {
            Self::File(_) => SignerBackendKind::Software,
            Self::OsKeychain { .. } => SignerBackendKind::OsKeychain,
            Self::Pkcs11 { .. } => SignerBackendKind::Pkcs11,
            Self::CloudKms { .. } => SignerBackendKind::CloudKms,
        }
    }
}

fn validate_uri_segment(backend: &'static str, s: &str) -> Result<(), KeyStoreError> {
    if s.is_empty()
        || s == "."
        || s == ".."
        || s.contains("..")
        || s.contains('/')
        || s.contains('\\')
        || s.bytes().any(|b| b.is_ascii_control())
    {
        return Err(KeyStoreError::Backend {
            backend,
            reason: format!("invalid URI segment '{s}'"),
        });
    }
    Ok(())
}

fn validate_kms_key_id(key_id: &str) -> Result<(), KeyStoreError> {
    if key_id.is_empty()
        || key_id.contains("..")
        || key_id.contains('\\')
        || key_id.bytes().any(|b| b.is_ascii_control())
    {
        return Err(KeyStoreError::Backend {
            backend: "cloud-kms",
            reason: format!("invalid KMS key identifier '{key_id}'"),
        });
    }
    Ok(())
}

fn parse_pkcs11_uri(body: &str, raw: &str) -> Result<KeyUri, KeyStoreError> {
    let mut token: Option<String> = None;
    let mut object: Option<String> = None;
    let mut slot_id: Option<String> = None;
    let mut module_path: Option<String> = None;

    let (path_part, query_part) = match body.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (body, None),
    };
    for pair in path_part.split(';').filter(|s| !s.is_empty()) {
        let Some((k, v)) = pair.split_once('=') else {
            return Err(KeyStoreError::Backend {
                backend: "pkcs11",
                reason: format!("malformed PKCS#11 attribute '{pair}'"),
            });
        };
        let v = v.trim();
        if v.is_empty() || v.bytes().any(|b| b.is_ascii_control()) {
            return Err(KeyStoreError::Backend {
                backend: "pkcs11",
                reason: format!("invalid PKCS#11 value for '{k}'"),
            });
        }
        match k.trim() {
            "token" => token = Some(v.to_owned()),
            "object" => object = Some(v.to_owned()),
            "slot-id" => slot_id = Some(v.to_owned()),
            "module-path" => module_path = Some(v.to_owned()),
            _ => {}
        }
    }
    if let Some(query) = query_part {
        for pair in query.split('&').filter(|s| !s.is_empty()) {
            if let Some((k, v)) = pair.split_once('=')
                && k.trim() == "module-path"
                && !v.trim().is_empty()
            {
                module_path = Some(v.trim().to_owned());
            }
        }
    }
    let Some(object) = object else {
        return Err(KeyStoreError::Backend {
            backend: "pkcs11",
            reason: "PKCS#11 URI must specify object=<label>".to_owned(),
        });
    };
    validate_uri_segment("pkcs11", &object)?;
    if let Some(ref t) = token {
        validate_uri_segment("pkcs11", t)?;
    }
    Ok(KeyUri::Pkcs11 {
        token,
        object,
        slot_id,
        module_path,
        raw: raw.to_owned(),
    })
}
