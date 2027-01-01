//! Redacted local hosted state section for `ord bugreport`.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use pqvcs_cli_core::hosted_state::{format_utc_ms, LocalHostedState};

use super::redact::redact_text;
use crate::json::{JsonObject, JsonSink};

#[derive(Debug, Clone)]
pub(super) struct HostedDiagnostic {
    pin_present: bool,
    pin_valid: bool,
    transport_present: bool,
    transport_valid: bool,
    credentials_present: bool,
    credentials_valid: bool,
    credentials_permissions_ok: bool,
    identity: Option<String>,
    expires_at_ms: Option<u64>,
    expired: Option<bool>,
}

impl HostedDiagnostic {
    pub(super) fn from_state(
        state: &LocalHostedState,
        extra_paths: &[PathBuf],
        key_dir: Option<&Path>,
    ) -> Self {
        Self {
            pin_present: state.pin.present,
            pin_valid: state.pin.valid,
            transport_present: state.transport.present,
            transport_valid: state.transport.valid,
            credentials_present: state.credentials.present,
            credentials_valid: state.credentials.valid,
            credentials_permissions_ok: state.credentials.permissions_ok,
            identity: state
                .credentials
                .identity
                .as_deref()
                .map(|id| redact_text(id, extra_paths, key_dir)),
            expires_at_ms: state.credentials.expires_at_ms,
            expired: state.credentials.expired,
        }
    }

    pub(super) fn write_json<S: JsonSink>(&self, obj: &mut JsonObject<'_, S>) {
        obj.field_bool("pin_present", self.pin_present);
        obj.field_bool("pin_valid", self.pin_valid);
        obj.field_bool("transport_present", self.transport_present);
        obj.field_bool("transport_valid", self.transport_valid);
        obj.field_bool("credentials_present", self.credentials_present);
        obj.field_bool("credentials_valid", self.credentials_valid);
        obj.field_bool(
            "credentials_permissions_ok",
            self.credentials_permissions_ok,
        );
        obj.field_opt_str("identity", self.identity.as_deref());
        obj.field_opt_u64("expires_at_ms", self.expires_at_ms);
        match self.expired {
            Some(val) => obj.field_bool("expired", val),
            None => obj.field_null("expired"),
        }
    }

    pub(super) fn write_markdown(&self, out: &mut String) {
        let _ = writeln!(out, "## Hosted State (Redacted, Local-Only)");
        let _ = writeln!(
            out,
            "- Enrollment pin: {} (valid={})",
            if self.pin_present {
                "present"
            } else {
                "absent"
            },
            self.pin_valid
        );
        let _ = writeln!(
            out,
            "- Transport profile: {} (valid={})",
            if self.transport_present {
                "present"
            } else {
                "absent"
            },
            self.transport_valid
        );
        let _ = writeln!(
            out,
            "- Credentials: {} (valid={}, permissions_ok={})",
            if self.credentials_present {
                "present"
            } else {
                "absent"
            },
            self.credentials_valid,
            self.credentials_permissions_ok
        );
        if let Some(id) = &self.identity {
            let _ = writeln!(out, "- Identity: {id}");
        }
        if let Some(exp_ms) = self.expires_at_ms {
            let _ = writeln!(out, "- Credentials expires: {}", format_utc_ms(exp_ms));
        }
        if let Some(expired) = self.expired {
            let _ = writeln!(out, "- Credentials expired: {expired}");
        }
        let _ = writeln!(out);
    }
}
