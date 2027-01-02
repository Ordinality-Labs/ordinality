//! Append-only sibling journal persistence and crash-safe replay for
//! [`super::store::BillingStore`].

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use super::{BillingError, IssuedLicenseRecord};

/// Incremental mutation event persisted as a single compact JSON line.
#[derive(Debug, Clone)]
pub(super) enum JournalRecord {
    PilotIssuance {
        next_seq: u64,
        now_ms: u64,
        record: IssuedLicenseRecord,
    },
    StripeIssuance {
        next_seq: u64,
        event_id: String,
        stripe_customer_id: Option<String>,
        stripe_subscription_id: Option<String>,
        subscription_status: String,
        record: IssuedLicenseRecord,
    },
    SubscriptionStatus {
        event_id: String,
        tenant_id_hex: String,
        stripe_customer_id: Option<String>,
        stripe_subscription_id: Option<String>,
        subscription_status: String,
    },
    SessionRevoked {
        tenant_id_hex: String,
        session_version: u64,
    },
}

/// Result of replaying an existing sibling journal file.
#[derive(Debug, Default)]
pub(super) struct ReplayedJournal {
    pub(super) records: Vec<JournalRecord>,
    pub(super) entries: usize,
    pub(super) bytes: u64,
}

/// Returns the sibling journal path for a billing state snapshot file.
pub(super) fn journal_path_for(state_file: &Path) -> PathBuf {
    let mut os = state_file.as_os_str().to_os_string();
    os.push(".journal");
    PathBuf::from(os)
}

/// Serializes a single [`JournalRecord`] into a compact JSON line terminated by `\n`.
pub(super) fn encode_journal_line(record: &JournalRecord) -> Result<Vec<u8>, BillingError> {
    let val = match record {
        JournalRecord::PilotIssuance {
            next_seq,
            now_ms,
            record,
        } => json!({
            "type": "pilot_issuance",
            "next_seq": next_seq,
            "now_ms": now_ms,
            "record": license_to_json(record),
        }),
        JournalRecord::StripeIssuance {
            next_seq,
            event_id,
            stripe_customer_id,
            stripe_subscription_id,
            subscription_status,
            record,
        } => json!({
            "type": "stripe_issuance",
            "next_seq": next_seq,
            "event_id": event_id,
            "stripe_customer_id": stripe_customer_id,
            "stripe_subscription_id": stripe_subscription_id,
            "subscription_status": subscription_status,
            "record": license_to_json(record),
        }),
        JournalRecord::SubscriptionStatus {
            event_id,
            tenant_id_hex,
            stripe_customer_id,
            stripe_subscription_id,
            subscription_status,
        } => json!({
            "type": "subscription_status",
            "event_id": event_id,
            "tenant_id_hex": tenant_id_hex,
            "stripe_customer_id": stripe_customer_id,
            "stripe_subscription_id": stripe_subscription_id,
            "subscription_status": subscription_status,
        }),
        JournalRecord::SessionRevoked {
            tenant_id_hex,
            session_version,
        } => json!({
            "type": "session_revoked",
            "tenant_id_hex": tenant_id_hex,
            "session_version": session_version,
        }),
    };
    let mut bytes = serde_json::to_vec(&val)
        .map_err(|err| BillingError::Upstream(format!("encode billing journal record: {err}")))?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// Appends an encoded journal line to `path` with `0o600` permissions on Unix
/// and durably flushes it with `file.sync_all()`.
pub(super) fn append_journal_line(path: &Path, line: &[u8]) -> Result<(), BillingError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)
            .map_err(|err| BillingError::Upstream(format!("create journal directory: {err}")))?;
    }
    let mut file = open_journal_append(path)?;
    ensure_regular_journal_file(&file)?;
    ensure_private_mode(path)?;
    file.write_all(line)
        .map_err(|err| BillingError::Upstream(format!("append billing journal: {err}")))?;
    file.sync_all()
        .map_err(|err| BillingError::Upstream(format!("sync billing journal: {err}")))?;
    Ok(())
}

/// Truncates `path` to 0 bytes after an atomic snapshot compaction completes.
pub(super) fn truncate_journal(path: &Path) -> Result<(), BillingError> {
    let file = open_journal_truncate(path)?;
    ensure_regular_journal_file(&file)?;
    ensure_private_mode(path)?;
    file.sync_all()
        .map_err(|err| BillingError::Upstream(format!("sync truncated billing journal: {err}")))?;
    Ok(())
}

/// Replays all complete records from `path`, ignoring a truncated trailing line
/// left behind by an unclean shutdown and repairing the file tail if needed.
pub(super) fn replay_journal(path: &Path) -> Result<ReplayedJournal, BillingError> {
    let raw = fs::read(path)
        .map_err(|err| BillingError::Upstream(format!("read billing journal: {err}")))?;
    if raw.is_empty() {
        return Ok(ReplayedJournal::default());
    }

    let mut records = Vec::new();
    let mut valid_offset: usize = 0;
    let mut offset: usize = 0;
    let mut truncated_tail = false;

    while offset < raw.len() {
        let remaining = &raw[offset..];
        let (line_bytes, next_offset, has_newline) =
            if let Some(nl_pos) = remaining.iter().position(|&b| b == b'\n') {
                (&remaining[..nl_pos], offset + nl_pos + 1, true)
            } else {
                (remaining, raw.len(), false)
            };

        let trimmed = trim_ascii_whitespace(line_bytes);
        if trimmed.is_empty() {
            if has_newline {
                valid_offset = next_offset;
            }
            offset = next_offset;
            continue;
        }

        let is_last_non_empty = raw[next_offset..]
            .iter()
            .all(|b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'));

        match parse_journal_line(trimmed) {
            Ok(rec) => {
                records.push(rec);
                if has_newline {
                    valid_offset = next_offset;
                } else {
                    // Valid JSON without trailing newline: normalize tail on next write.
                    truncated_tail = true;
                    valid_offset = next_offset;
                }
            }
            Err(_) if is_last_non_empty => {
                // Unclean shutdown left a truncated/partial trailing line; ignore it.
                truncated_tail = true;
                break;
            }
            Err(err) => {
                return Err(err);
            }
        }
        offset = next_offset;
    }

    if truncated_tail && valid_offset < raw.len() {
        repair_journal_tail(path, valid_offset as u64)?;
    } else if truncated_tail && !raw.ends_with(b"\n") {
        // Ensure a valid line without trailing newline ends with '\n' before future appends.
        append_journal_line(path, b"\n")?;
        valid_offset = raw.len() + 1;
    }

    let entries = records.len();
    Ok(ReplayedJournal {
        records,
        entries,
        bytes: valid_offset as u64,
    })
}

pub(super) fn license_to_json(l: &IssuedLicenseRecord) -> Value {
    json!({
        "license_id": l.license_id,
        "tenant_id_hex": l.tenant_id_hex,
        "billing_email": l.billing_email,
        "tier": l.tier,
        "max_seats": l.max_seats,
        "max_repos": l.max_repos,
        "issued_at_ms": l.issued_at_ms,
        "expires_at_ms": l.expires_at_ms,
        "source_event": l.source_event,
        "license_text": l.license_text,
    })
}

pub(super) fn license_from_json(item: &Value) -> Option<IssuedLicenseRecord> {
    let id = item.get("license_id").and_then(Value::as_str)?;
    let tenant = item.get("tenant_id_hex").and_then(Value::as_str)?;
    let email = item.get("billing_email").and_then(Value::as_str)?;
    let tier = item.get("tier").and_then(Value::as_str)?;
    let text = item.get("license_text").and_then(Value::as_str)?;
    Some(IssuedLicenseRecord {
        license_id: id.to_owned(),
        tenant_id_hex: tenant.to_owned(),
        billing_email: email.to_owned(),
        tier: tier.to_owned(),
        max_seats: item.get("max_seats").and_then(Value::as_u64).unwrap_or(1),
        max_repos: item.get("max_repos").and_then(Value::as_u64).unwrap_or(1),
        issued_at_ms: item
            .get("issued_at_ms")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        expires_at_ms: item
            .get("expires_at_ms")
            .and_then(Value::as_u64)
            .unwrap_or(0),
        source_event: item
            .get("source_event")
            .and_then(Value::as_str)
            .unwrap_or("unknown")
            .to_owned(),
        license_text: text.to_owned(),
    })
}

fn parse_journal_line(line: &[u8]) -> Result<JournalRecord, BillingError> {
    let val: Value = serde_json::from_slice(line)
        .map_err(|err| BillingError::Upstream(format!("parse billing journal record: {err}")))?;
    let kind = val.get("type").and_then(Value::as_str).ok_or_else(|| {
        BillingError::Upstream("billing journal record missing `type`".to_owned())
    })?;
    let next_seq = val.get("next_seq").and_then(Value::as_u64).unwrap_or(0);
    match kind {
        "pilot_issuance" => {
            let record = val
                .get("record")
                .and_then(license_from_json)
                .ok_or_else(|| {
                    BillingError::Upstream(
                        "billing journal record missing valid `record`".to_owned(),
                    )
                })?;
            let now_ms = val
                .get("now_ms")
                .and_then(Value::as_u64)
                .unwrap_or(record.issued_at_ms);
            Ok(JournalRecord::PilotIssuance {
                next_seq,
                now_ms,
                record,
            })
        }
        "stripe_issuance" => {
            let record = val
                .get("record")
                .and_then(license_from_json)
                .ok_or_else(|| {
                    BillingError::Upstream(
                        "billing journal record missing valid `record`".to_owned(),
                    )
                })?;
            let event_id = val
                .get("event_id")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    BillingError::Upstream(
                        "stripe_issuance journal record missing `event_id`".to_owned(),
                    )
                })?
                .to_owned();
            let stripe_customer_id = val
                .get("stripe_customer_id")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let stripe_subscription_id = val
                .get("stripe_subscription_id")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let subscription_status = val
                .get("subscription_status")
                .and_then(Value::as_str)
                .unwrap_or("active")
                .to_owned();
            Ok(JournalRecord::StripeIssuance {
                next_seq,
                event_id,
                stripe_customer_id,
                stripe_subscription_id,
                subscription_status,
                record,
            })
        }
        "subscription_status" => {
            let event_id = val
                .get("event_id")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    BillingError::Upstream(
                        "subscription_status journal record missing `event_id`".to_owned(),
                    )
                })?
                .to_owned();
            let tenant_id_hex = val
                .get("tenant_id_hex")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    BillingError::Upstream(
                        "subscription_status journal record missing `tenant_id_hex`".to_owned(),
                    )
                })?
                .to_owned();
            let stripe_customer_id = val
                .get("stripe_customer_id")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let stripe_subscription_id = val
                .get("stripe_subscription_id")
                .and_then(Value::as_str)
                .map(ToOwned::to_owned);
            let subscription_status = val
                .get("subscription_status")
                .and_then(Value::as_str)
                .unwrap_or("active")
                .to_owned();
            Ok(JournalRecord::SubscriptionStatus {
                event_id,
                tenant_id_hex,
                stripe_customer_id,
                stripe_subscription_id,
                subscription_status,
            })
        }
        "session_revoked" => {
            let tenant_id_hex = val
                .get("tenant_id_hex")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    BillingError::Upstream(
                        "session_revoked journal record missing `tenant_id_hex`".to_owned(),
                    )
                })?
                .to_owned();
            let session_version = val
                .get("session_version")
                .and_then(Value::as_u64)
                .ok_or_else(|| {
                    BillingError::Upstream(
                        "session_revoked journal record missing `session_version`".to_owned(),
                    )
                })?;
            Ok(JournalRecord::SessionRevoked {
                tenant_id_hex,
                session_version,
            })
        }
        other => Err(BillingError::Upstream(format!(
            "unknown billing journal record type `{other}`"
        ))),
    }
}

fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if matches!(first, b' ' | b'\t' | b'\r' | b'\n') {
            bytes = rest;
        } else {
            break;
        }
    }
    while let Some((&last, rest)) = bytes.split_last() {
        if matches!(last, b' ' | b'\t' | b'\r' | b'\n') {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn open_journal_append(path: &Path) -> Result<File, BillingError> {
    let mut opts = OpenOptions::new();
    opts.create(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
        .map_err(|err| BillingError::Upstream(format!("open billing journal: {err}")))
}

fn open_journal_truncate(path: &Path) -> Result<File, BillingError> {
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)
        .map_err(|err| BillingError::Upstream(format!("truncate billing journal: {err}")))
}

fn repair_journal_tail(path: &Path, valid_len: u64) -> Result<(), BillingError> {
    let file = OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|err| BillingError::Upstream(format!("open billing journal for repair: {err}")))?;
    ensure_regular_journal_file(&file)?;
    file.set_len(valid_len)
        .map_err(|err| BillingError::Upstream(format!("truncate billing journal tail: {err}")))?;
    ensure_private_mode(path)?;
    file.sync_all()
        .map_err(|err| BillingError::Upstream(format!("sync repaired billing journal: {err}")))?;
    Ok(())
}

fn ensure_regular_journal_file(file: &File) -> Result<(), BillingError> {
    let meta = file
        .metadata()
        .map_err(|err| BillingError::Upstream(format!("stat billing journal: {err}")))?;
    if !meta.is_file() {
        return Err(BillingError::Upstream(
            "billing journal path must be a regular file".to_owned(),
        ));
    }
    Ok(())
}

fn ensure_private_mode(path: &Path) -> Result<(), BillingError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))
            .map_err(|err| BillingError::Upstream(format!("chmod billing journal: {err}")))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}
