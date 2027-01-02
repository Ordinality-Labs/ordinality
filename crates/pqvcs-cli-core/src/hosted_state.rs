//! Strictly local, zero-network read-only inspection of `.ord/` hosted
//! enrollment pins, transport profiles, and per-user mTLS credentials.
//!
//! Secret fields (`peer_secret_hex`, `private_key_pkcs8_der_hex`) are never
//! retained, returned, formatted, or logged.

use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::helpers::read_bounded;

/// Canonical enrollment pin filename inside `.ord/`.
pub(crate) const HOSTED_ENROLLMENT_FILE: &str = "hosted-enrollment";
/// Legacy/alternate pin filename inspected read-only by diagnostics if present.
pub(crate) const HOSTED_PIN_ALT_FILE: &str = "hosted-pin";
/// Transport profile filename inside `.ord/`.
pub(crate) const HOSTED_TRANSPORT_FILE: &str = "hosted-transport";
/// Default per-user mTLS credentials filename inside `.ord/`.
pub const HOSTED_CREDENTIALS_FILE: &str = "hosted-credentials.conf";

const TRANSPORT_PROFILE_SCHEMA: &str = "pqvcs/hosted-transport-profile/v1";
const CLIENT_CREDENTIALS_SCHEMA: &str = "pqvcs/hosted-client-credentials/v1";
const KNOWN_TRANSPORT_KEYS: &[&str] = &[
    "schema",
    "endpoint",
    "service_identity",
    "ca_cert_der_hex",
    "service_leaf_digest",
    "credentials_path",
];
const KNOWN_CREDENTIALS_KEYS: &[&str] = &[
    "schema",
    "identity",
    "peer_secret_hex",
    "cert_chain_der_hex",
    "private_key_pkcs8_der_hex",
    "expires_at_ms",
];
const PIN_MAGIC_V1: &[u8] = b"pqvcs/hosted-enrollment-pin/v1\0";
const PIN_MAGIC_V2: &[u8] = b"pqvcs/hosted-enrollment-pin/v2\0";
const MAX_LOCAL_HOSTED_FILE_BYTES: u64 = 256 * 1024;

/// Non-secret summary of a local `.ord/hosted-enrollment` (or `.ord/hosted-pin`) file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedPinSummary {
    /// Whether an enrollment pin file exists.
    pub present: bool,
    /// Filename found inside `.ord/` (`hosted-enrollment` or `hosted-pin`), if present.
    pub filename: Option<&'static str>,
    /// Whether the pin file starts with a recognized enrollment pin header.
    pub valid: bool,
    /// Safe diagnostic error if the pin file could not be read or validated.
    pub error: Option<String>,
}

/// Non-secret summary of `.ord/hosted-transport`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedTransportSummary {
    /// Whether `.ord/hosted-transport` exists.
    pub present: bool,
    /// Whether `.ord/hosted-transport` parsed cleanly.
    pub valid: bool,
    /// Configured appliance endpoint (`host:port`), if parsed.
    pub endpoint: Option<String>,
    /// Configured appliance TLS service identity, if parsed.
    pub service_identity: Option<String>,
    /// Optional `credentials_path` configured in the transport profile.
    pub credentials_path: Option<String>,
    /// Safe diagnostic error if the transport profile is malformed or unreadable.
    pub error: Option<String>,
}

/// Non-secret summary of local per-user mTLS credentials (`.ord/hosted-credentials.conf`
/// or the path referenced by `.ord/hosted-transport`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostedCredentialsSummary {
    /// Whether a credentials file exists on disk.
    pub present: bool,
    /// Path that was inspected (`.ord/hosted-credentials.conf` or `credentials_path`).
    pub path: Option<PathBuf>,
    /// Whether the credentials file parsed cleanly.
    pub valid: bool,
    /// Authenticated identity (`identity = ...`), if parsed.
    pub identity: Option<String>,
    /// Credential expiry timestamp in Unix epoch milliseconds, from explicit
    /// `expires_at_ms` metadata or parsed from the leaf X.509 certificate `notAfter`.
    pub expires_at_ms: Option<u64>,
    /// Whether the credential is expired relative to the inspection clock.
    pub expired: Option<bool>,
    /// Whether Unix file permissions restrict access to owner-only (`mode & 0o077 == 0`)
    /// and the path is not a symlink. Always `true` on non-Unix platforms unless symlinked.
    pub permissions_ok: bool,
    /// Safe diagnostic warning when permissions are overly broad or symlinked.
    pub permissions_warning: Option<String>,
    /// Safe diagnostic error if the credentials file could not be read or parsed.
    pub error: Option<String>,
}

impl HostedCredentialsSummary {
    /// Empty summary for unenrolled or credential-free repositories.
    pub fn absent() -> Self {
        Self {
            present: false,
            path: None,
            valid: false,
            identity: None,
            expires_at_ms: None,
            expired: None,
            permissions_ok: true,
            permissions_warning: None,
            error: None,
        }
    }
}

/// Combined strictly local hosted state snapshot for a repository's `.ord/` directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalHostedState {
    /// Enrollment pin file status.
    pub pin: HostedPinSummary,
    /// Transport profile status.
    pub transport: HostedTransportSummary,
    /// Per-user credentials status.
    pub credentials: HostedCredentialsSummary,
}

impl LocalHostedState {
    /// Returns `true` if any hosted state file (pin, transport, or credentials) exists.
    pub fn has_any_hosted_state(&self) -> bool {
        self.pin.present || self.transport.present || self.credentials.present
    }
}

/// Returns current wall-clock time in Unix epoch milliseconds.
pub fn current_time_ms() -> u64 {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis();
    u64::try_from(millis).unwrap_or(u64::MAX)
}

/// Inspects `.ord/hosted-enrollment` (or `.ord/hosted-pin`), `.ord/hosted-transport`,
/// and `.ord/hosted-credentials.conf` (or `credentials_path` from transport) strictly
/// locally without making any network calls.
pub fn inspect_local_hosted_state(ord_dir: &Path, now_ms: u64) -> LocalHostedState {
    let pin = inspect_pin(ord_dir);
    let transport = inspect_transport(ord_dir);
    let credentials = inspect_credentials_with_transport(ord_dir, &transport, now_ms);
    LocalHostedState {
        pin,
        transport,
        credentials,
    }
}

/// Inspects local hosted credentials for `ord_dir` at `now_ms`.
pub fn inspect_hosted_credentials(ord_dir: &Path, now_ms: u64) -> HostedCredentialsSummary {
    let transport = inspect_transport(ord_dir);
    inspect_credentials_with_transport(ord_dir, &transport, now_ms)
}

/// Removes the `credentials_path = ...` line from `.ord/hosted-transport` if present.
/// Returns `Ok(true)` if the file was updated, `Ok(false)` if absent or no line existed.
pub fn clear_transport_credentials_path(ord_dir: &Path) -> io::Result<bool> {
    let path = ord_dir.join(HOSTED_TRANSPORT_FILE);
    let raw = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err),
    };
    let mut removed = false;
    let mut out = String::with_capacity(raw.len());
    for line in raw.lines() {
        let trimmed = line.trim();
        let is_creds = trimmed
            .split_once('=')
            .is_some_and(|(k, _)| k.trim() == "credentials_path");
        if is_creds {
            removed = true;
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    if !removed {
        return Ok(false);
    }
    pqvcs_kernel::atomic_rename::atomic_publish_file(
        &path,
        out.as_bytes(),
        pqvcs_kernel::atomic_rename::AtomicPublishOptions::default()
            .with_temp_prefix(".hosted-transport.tmp")
            .with_sync_parent_dir(true),
    )
    .map_err(|err| err.source)?;
    Ok(true)
}

/// Appends `expires_at_ms = <ms>` to a hosted credentials config if missing.
pub fn append_expires_at_ms(mut conf: String, expires_at_ms: u64) -> String {
    if expires_at_ms > 0
        && !conf
            .lines()
            .any(|line| line.trim_start().starts_with("expires_at_ms"))
    {
        if !conf.ends_with('\n') {
            conf.push('\n');
        }
        conf.push_str(&format!("expires_at_ms = {expires_at_ms}\n"));
    }
    conf
}

/// Formats a Unix epoch millisecond timestamp as an ISO-8601 UTC string (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn format_utc_ms(epoch_ms: u64) -> String {
    let total_secs = epoch_ms / 1000;
    let secs_of_day = total_secs % 86_400;
    let days = total_secs / 86_400;
    let hour = secs_of_day / 3600;
    let minute = (secs_of_day % 3600) / 60;
    let second = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

fn inspect_pin(ord_dir: &Path) -> HostedPinSummary {
    let primary = ord_dir.join(HOSTED_ENROLLMENT_FILE);
    let alt = ord_dir.join(HOSTED_PIN_ALT_FILE);
    let (path, filename) = if primary.exists() {
        (primary, HOSTED_ENROLLMENT_FILE)
    } else if alt.exists() {
        (alt, HOSTED_PIN_ALT_FILE)
    } else {
        return HostedPinSummary {
            present: false,
            filename: None,
            valid: false,
            error: None,
        };
    };

    match read_bounded_bytes(&path, 16_384) {
        Ok(bytes) => {
            let valid = bytes.starts_with(PIN_MAGIC_V2) || bytes.starts_with(PIN_MAGIC_V1);
            HostedPinSummary {
                present: true,
                filename: Some(filename),
                valid,
                error: (!valid).then(|| "unrecognized hosted enrollment pin header".to_owned()),
            }
        }
        Err(err) => HostedPinSummary {
            present: true,
            filename: Some(filename),
            valid: false,
            error: Some(err),
        },
    }
}

fn inspect_transport(ord_dir: &Path) -> HostedTransportSummary {
    let path = ord_dir.join(HOSTED_TRANSPORT_FILE);
    if !path.exists() {
        return HostedTransportSummary {
            present: false,
            valid: false,
            endpoint: None,
            service_identity: None,
            credentials_path: None,
            error: None,
        };
    }

    let bytes = match read_bounded_bytes(&path, MAX_LOCAL_HOSTED_FILE_BYTES) {
        Ok(b) => b,
        Err(err) => {
            return HostedTransportSummary {
                present: true,
                valid: false,
                endpoint: None,
                service_identity: None,
                credentials_path: None,
                error: Some(err),
            };
        }
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return HostedTransportSummary {
            present: true,
            valid: false,
            endpoint: None,
            service_identity: None,
            credentials_path: None,
            error: Some("hosted-transport is not valid UTF-8".to_owned()),
        };
    };
    let map = match parse_kv(text) {
        Ok(m) => m,
        Err(err) => {
            return HostedTransportSummary {
                present: true,
                valid: false,
                endpoint: None,
                service_identity: None,
                credentials_path: None,
                error: Some(err),
            };
        }
    };

    let has_unknown_key = map.keys().any(|k| !KNOWN_TRANSPORT_KEYS.contains(k));
    let schema_ok = map
        .get("schema")
        .is_some_and(|s| *s == TRANSPORT_PROFILE_SCHEMA);
    let endpoint = map
        .get("endpoint")
        .copied()
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let service_identity = map
        .get("service_identity")
        .copied()
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let credentials_path = map
        .get("credentials_path")
        .copied()
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let has_ca = map.get("ca_cert_der_hex").is_some_and(|v| {
        !v.is_empty() && v.len() % 2 == 0 && v.bytes().all(|b| b.is_ascii_hexdigit())
    });
    let has_digest = map
        .get("service_leaf_digest")
        .is_some_and(|v| v.len() == 96 && v.bytes().all(|b| b.is_ascii_hexdigit()));

    let valid = !has_unknown_key
        && schema_ok
        && endpoint.is_some()
        && service_identity.is_some()
        && has_ca
        && has_digest;
    let error = if has_unknown_key {
        Some("hosted-transport contains unknown key".to_owned())
    } else if !schema_ok {
        Some("unsupported hosted-transport schema".to_owned())
    } else if !valid {
        Some("hosted-transport is missing required fields or has invalid hex".to_owned())
    } else {
        None
    };

    HostedTransportSummary {
        present: true,
        valid,
        endpoint,
        service_identity,
        credentials_path,
        error,
    }
}

fn inspect_credentials_with_transport(
    ord_dir: &Path,
    transport: &HostedTransportSummary,
    now_ms: u64,
) -> HostedCredentialsSummary {
    let default_path = ord_dir.join(HOSTED_CREDENTIALS_FILE);
    let candidate = if let Some(configured) = transport.credentials_path.as_deref() {
        let p = PathBuf::from(configured);
        if p.is_absolute() {
            p
        } else {
            ord_dir.join(p)
        }
    } else {
        default_path
    };

    let meta = match fs::symlink_metadata(&candidate) {
        Ok(m) => m,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return HostedCredentialsSummary {
                present: false,
                path: transport.credentials_path.as_ref().map(|_| candidate),
                valid: false,
                identity: None,
                expires_at_ms: None,
                expired: None,
                permissions_ok: true,
                permissions_warning: None,
                error: None,
            };
        }
        Err(err) => {
            return HostedCredentialsSummary {
                present: true,
                path: Some(candidate),
                valid: false,
                identity: None,
                expires_at_ms: None,
                expired: None,
                permissions_ok: false,
                permissions_warning: None,
                error: Some(format!("cannot stat credentials file: {err}")),
            };
        }
    };

    let (permissions_ok, permissions_warning) = check_credentials_permissions(&meta);

    let bytes = match read_bounded_bytes(&candidate, MAX_LOCAL_HOSTED_FILE_BYTES) {
        Ok(b) => b,
        Err(err) => {
            return HostedCredentialsSummary {
                present: true,
                path: Some(candidate),
                valid: false,
                identity: None,
                expires_at_ms: None,
                expired: None,
                permissions_ok,
                permissions_warning,
                error: Some(err),
            };
        }
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return HostedCredentialsSummary {
            present: true,
            path: Some(candidate),
            valid: false,
            identity: None,
            expires_at_ms: None,
            expired: None,
            permissions_ok,
            permissions_warning,
            error: Some("credentials file is not valid UTF-8".to_owned()),
        };
    };

    let map = match parse_kv(text) {
        Ok(m) => m,
        Err(err) => {
            return HostedCredentialsSummary {
                present: true,
                path: Some(candidate),
                valid: false,
                identity: None,
                expires_at_ms: None,
                expired: None,
                permissions_ok,
                permissions_warning,
                error: Some(err),
            };
        }
    };

    if map.keys().any(|k| !KNOWN_CREDENTIALS_KEYS.contains(k)) {
        return HostedCredentialsSummary {
            present: true,
            path: Some(candidate),
            valid: false,
            identity: None,
            expires_at_ms: None,
            expired: None,
            permissions_ok,
            permissions_warning,
            error: Some("credentials file contains unknown key".to_owned()),
        };
    }

    if map
        .get("schema")
        .is_none_or(|s| *s != CLIENT_CREDENTIALS_SCHEMA)
    {
        return HostedCredentialsSummary {
            present: true,
            path: Some(candidate),
            valid: false,
            identity: None,
            expires_at_ms: None,
            expired: None,
            permissions_ok,
            permissions_warning,
            error: Some("unsupported client credentials schema".to_owned()),
        };
    }

    let identity = map
        .get("identity")
        .copied()
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let has_peer_secret = map
        .get("peer_secret_hex")
        .is_some_and(|v| v.len() >= 64 && v.len() % 2 == 0);
    let has_private_key = map
        .get("private_key_pkcs8_der_hex")
        .is_some_and(|v| !v.is_empty() && v.len() % 2 == 0);

    let cert_expiry_ms = map
        .get("cert_chain_der_hex")
        .and_then(|chain| chain.split(',').next())
        .map(str::trim)
        .filter(|leaf| !leaf.is_empty())
        .and_then(|leaf_hex| hex::decode(leaf_hex).ok())
        .and_then(|leaf_der| parse_x509_not_after_ms(&leaf_der));

    let explicit_expiry_ms = map
        .get("expires_at_ms")
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0);

    let expires_at_ms = explicit_expiry_ms.or(cert_expiry_ms);
    let expired = expires_at_ms.map(|exp| now_ms >= exp);
    let valid = identity.is_some() && has_peer_secret && has_private_key;
    let error = (!valid).then(|| "credentials file is missing required fields".to_owned());

    HostedCredentialsSummary {
        present: true,
        path: Some(candidate),
        valid,
        identity,
        expires_at_ms,
        expired,
        permissions_ok,
        permissions_warning,
        error,
    }
}

fn check_credentials_permissions(meta: &fs::Metadata) -> (bool, Option<String>) {
    if meta.file_type().is_symlink() {
        return (
            false,
            Some("credentials file must not be a symlink".to_owned()),
        );
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return (
                false,
                Some(format!(
                    "credentials file has mode {mode:04o}; restrict to owner-only (chmod 600)"
                )),
            );
        }
    }
    (true, None)
}

fn read_bounded_bytes(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    read_bounded(path, max_bytes).map_err(|err| format!("cannot read file: {err}"))
}

fn parse_kv(input: &str) -> Result<BTreeMap<&str, &str>, String> {
    let mut map = BTreeMap::new();
    for raw_line in input.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err("malformed key=value line".to_owned());
        };
        if map.insert(key.trim(), value.trim()).is_some() {
            return Err("duplicate key in config file".to_owned());
        }
    }
    Ok(map)
}

/// Extracts `Validity.notAfter` from a DER-encoded X.509 certificate as Unix epoch milliseconds.
pub(crate) fn parse_x509_not_after_ms(der: &[u8]) -> Option<u64> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (cert_body, _) = read_der_tlv(der, 0x30)?;
    // TBSCertificate ::= SEQUENCE { [0] version OPTIONAL, serialNumber, signature, issuer, validity, ... }
    let (mut tbs, _) = read_der_tlv(cert_body, 0x30)?;

    // Optional explicit [0] version tag (0xA0)
    if tbs.first() == Some(&0xA0) {
        let (_, rest) = read_der_tlv(tbs, 0xA0)?;
        tbs = rest;
    }
    // serialNumber (INTEGER 0x02)
    let (_, tbs) = read_der_tlv(tbs, 0x02)?;
    // signature (AlgorithmIdentifier SEQUENCE 0x30)
    let (_, tbs) = read_der_tlv(tbs, 0x30)?;
    // issuer (Name SEQUENCE 0x30)
    let (_, tbs) = read_der_tlv(tbs, 0x30)?;
    // validity (SEQUENCE { notBefore, notAfter })
    let (validity, _) = read_der_tlv(tbs, 0x30)?;

    // Skip notBefore (UTCTime 0x17 or GeneralizedTime 0x18)
    let (_, after_not_before) = read_der_any_tlv(validity)?;
    // Read notAfter
    let (tag, not_after_bytes, _) = read_der_any_tlv_with_tag(after_not_before)?;
    let time_str = std::str::from_utf8(not_after_bytes).ok()?;
    match tag {
        0x17 => parse_utc_time_ms(time_str),
        0x18 => parse_generalized_time_ms(time_str),
        _ => None,
    }
}

fn read_der_tlv(input: &[u8], expected_tag: u8) -> Option<(&[u8], &[u8])> {
    let (tag, body, rest) = read_der_any_tlv_with_tag(input)?;
    (tag == expected_tag).then_some((body, rest))
}

fn read_der_any_tlv(input: &[u8]) -> Option<(&[u8], &[u8])> {
    let (_tag, body, rest) = read_der_any_tlv_with_tag(input)?;
    Some((body, rest))
}

fn read_der_any_tlv_with_tag(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let tag = *input.first()?;
    let len_byte = *input.get(1)?;
    let (len, header_len) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), 2usize)
    } else {
        let num_octets = usize::from(len_byte & 0x7F);
        if num_octets == 0 || num_octets > 4 {
            return None;
        }
        let octets = input.get(2..2usize.checked_add(num_octets)?)?;
        let mut len = 0usize;
        for &b in octets {
            len = len.checked_shl(8)?.checked_add(usize::from(b))?;
        }
        (len, 2usize.checked_add(num_octets)?)
    };
    let end = header_len.checked_add(len)?;
    let body = input.get(header_len..end)?;
    let rest = input.get(end..)?;
    Some((tag, body, rest))
}

fn parse_utc_time_ms(s: &str) -> Option<u64> {
    // RFC 5280 UTCTime: YYMMDDHHMMSSZ (13 bytes)
    let bytes = s.as_bytes();
    if bytes.len() != 13 || bytes.get(12) != Some(&b'Z') {
        return None;
    }
    let yy = parse_2digits(bytes, 0)?;
    let year = if yy >= 50 {
        1900u64.checked_add(yy)?
    } else {
        2000u64.checked_add(yy)?
    };
    let month = parse_2digits(bytes, 2)?;
    let day = parse_2digits(bytes, 4)?;
    let hour = parse_2digits(bytes, 6)?;
    let minute = parse_2digits(bytes, 8)?;
    let second = parse_2digits(bytes, 10)?;
    ymdhms_to_epoch_ms(year, month, day, hour, minute, second)
}

fn parse_generalized_time_ms(s: &str) -> Option<u64> {
    // RFC 5280 GeneralizedTime: YYYYMMDDHHMMSSZ (15 bytes)
    let bytes = s.as_bytes();
    if bytes.len() != 15 || bytes.get(14) != Some(&b'Z') {
        return None;
    }
    let year = parse_4digits(bytes, 0)?;
    let month = parse_2digits(bytes, 4)?;
    let day = parse_2digits(bytes, 6)?;
    let hour = parse_2digits(bytes, 8)?;
    let minute = parse_2digits(bytes, 10)?;
    let second = parse_2digits(bytes, 12)?;
    ymdhms_to_epoch_ms(year, month, day, hour, minute, second)
}

fn parse_2digits(bytes: &[u8], offset: usize) -> Option<u64> {
    let a = *bytes.get(offset)?;
    let b = *bytes.get(offset.checked_add(1)?)?;
    if !a.is_ascii_digit() || !b.is_ascii_digit() {
        return None;
    }
    let d1 = u64::from(a.checked_sub(b'0')?);
    let d2 = u64::from(b.checked_sub(b'0')?);
    d1.checked_mul(10)?.checked_add(d2)
}

fn parse_4digits(bytes: &[u8], offset: usize) -> Option<u64> {
    let hi = parse_2digits(bytes, offset)?;
    let lo = parse_2digits(bytes, offset.checked_add(2)?)?;
    hi.checked_mul(100)?.checked_add(lo)
}

fn ymdhms_to_epoch_ms(
    year: u64,
    month: u64,
    day: u64,
    hour: u64,
    minute: u64,
    second: u64,
) -> Option<u64> {
    if year < 1970 || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    // Howard Hinnant's days_from_civil algorithm (for dates >= 1970-01-01).
    let y = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = y / 400;
    let yoe = y % 400;
    let m_adj = if month > 2 {
        month.checked_sub(3)?
    } else {
        month.checked_add(9)?
    };
    let doy = m_adj.checked_mul(153)?.checked_add(2)? / 5;
    let doy = doy.checked_add(day.checked_sub(1)?)?;
    let doe = yoe
        .checked_mul(365)?
        .checked_add(yoe / 4)?
        .checked_sub(yoe / 100)?
        .checked_add(doy)?;
    let days_since_zero = era.checked_mul(146_097)?.checked_add(doe)?;
    let days_since_epoch = days_since_zero.checked_sub(719_468)?;
    let secs = days_since_epoch
        .checked_mul(86_400)?
        .checked_add(hour.checked_mul(3_600)?)?
        .checked_add(minute.checked_mul(60)?)?
        .checked_add(second)?;
    secs.checked_mul(1_000)
}

fn civil_from_days(days_since_epoch: u64) -> (u64, u64, u64) {
    let z = days_since_epoch.saturating_add(719_468);
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = doe
        .saturating_sub(doe / 1460)
        .saturating_add(doe / 36524)
        .saturating_sub(doe / 146_096)
        / 365;
    let y = yoe.saturating_add(era.saturating_mul(400));
    let doy = doe.saturating_sub(
        yoe.saturating_mul(365)
            .saturating_add(yoe / 4)
            .saturating_sub(yoe / 100),
    );
    let mp = doy.saturating_mul(5).saturating_add(2) / 153;
    let d = doy
        .saturating_sub(mp.saturating_mul(153).saturating_add(2) / 5)
        .saturating_add(1);
    let m = if mp < 10 {
        mp.saturating_add(3)
    } else {
        mp.saturating_sub(9)
    };
    let year = if m <= 2 { y.saturating_add(1) } else { y };
    (year, m, d)
}
