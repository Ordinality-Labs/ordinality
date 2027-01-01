//! Strictly local, read-only hosted state diagnostics for `ord doctor` and
//! `ord bugreport`.
//!
//! Inspects `.ord/hosted-enrollment` (or `.ord/hosted-pin`),
//! `.ord/hosted-transport`, and `.ord/hosted-credentials.conf` without making
//! any network calls or exposing secret credential fields.

use pqvcs_cli_core::hosted_state::{
    current_time_ms, format_utc_ms, inspect_local_hosted_state, HostedPinSummary,
    HostedTransportSummary, LocalHostedState,
};

use super::{CheckStatus, DoctorCheck};
use crate::display::escape;
use crate::repo::Repo;

/// Collects strictly local, read-only hosted diagnostics for `repo`.
pub(super) fn collect_hosted_checks(repo: &Repo) -> (Vec<DoctorCheck>, LocalHostedState) {
    let state = inspect_local_hosted_state(repo.dir(), current_time_ms());
    let mut checks = Vec::new();
    if !state.has_any_hosted_state() {
        return (checks, state);
    }

    // 1. Enrollment pin check.
    let pin: &HostedPinSummary = &state.pin;
    if pin.present {
        let fname = state.pin.filename.unwrap_or("hosted-enrollment");
        if state.pin.valid {
            checks.push(DoctorCheck {
                name: "hosted_enrollment",
                status: CheckStatus::Ok,
                message: format!("local enrollment pin `.ord/{fname}` is present and valid"),
            });
        } else {
            let reason = state
                .pin
                .error
                .as_deref()
                .unwrap_or("invalid enrollment pin");
            checks.push(DoctorCheck {
                name: "hosted_enrollment",
                status: CheckStatus::Error,
                message: format!(
                    "local enrollment pin `.ord/{fname}` is invalid: {}",
                    escape(reason.as_bytes())
                ),
            });
        }
    } else {
        checks.push(DoctorCheck {
            name: "hosted_enrollment",
            status: CheckStatus::Info,
            message: "no hosted enrollment pin present (stale hosted transport or credentials exist); run 'ord hosted logout' to clean up".to_owned(),
        });
    }

    // 2. Transport profile check.
    let transport: &HostedTransportSummary = &state.transport;
    if transport.present {
        if state.transport.valid {
            let endpoint = state.transport.endpoint.as_deref().unwrap_or("<unknown>");
            let svc = state
                .transport
                .service_identity
                .as_deref()
                .unwrap_or("<unknown>");
            checks.push(DoctorCheck {
                name: "hosted_transport",
                status: CheckStatus::Ok,
                message: format!(
                    "transport profile `.ord/hosted-transport` valid (endpoint={}, service_identity={})",
                    escape(endpoint.as_bytes()),
                    escape(svc.as_bytes()),
                ),
            });
        } else {
            let reason = state
                .transport
                .error
                .as_deref()
                .unwrap_or("invalid transport profile");
            checks.push(DoctorCheck {
                name: "hosted_transport",
                status: CheckStatus::Error,
                message: format!(
                    "transport profile `.ord/hosted-transport` is invalid: {}",
                    escape(reason.as_bytes())
                ),
            });
        }
    } else if state.pin.present {
        checks.push(DoctorCheck {
            name: "hosted_transport",
            status: CheckStatus::Info,
            message: "no `.ord/hosted-transport` profile configured (offline enrollment pin only)"
                .to_owned(),
        });
    }

    // 3. Credentials presence, permissions, and expiry check.
    if !state.credentials.present {
        checks.push(DoctorCheck {
            name: "hosted_credentials",
            status: CheckStatus::Info,
            message: "no local hosted credentials file present".to_owned(),
        });
    } else if !state.credentials.valid {
        let reason = state
            .credentials
            .error
            .as_deref()
            .unwrap_or("invalid credentials file");
        checks.push(DoctorCheck {
            name: "hosted_credentials",
            status: CheckStatus::Error,
            message: format!(
                "local hosted credentials invalid: {}",
                escape(reason.as_bytes())
            ),
        });
    } else if !state.credentials.permissions_ok || state.credentials.expired == Some(true) {
        let mut issues = Vec::new();
        if !state.credentials.permissions_ok {
            let warn = state
                .credentials
                .permissions_warning
                .as_deref()
                .unwrap_or("credentials file permissions are too permissive (chmod 600)");
            issues.push(escape(warn.as_bytes()));
        }
        if state.credentials.expired == Some(true) {
            let id = state.credentials.identity.as_deref().unwrap_or("<unknown>");
            let exp = state
                .credentials
                .expires_at_ms
                .map(format_utc_ms)
                .unwrap_or_else(|| "unknown".to_owned());
            issues.push(format!(
                "hosted credentials for {} expired at {exp}; re-authenticate with the pinned appliance or run 'ord hosted logout'",
                escape(id.as_bytes())
            ));
        }
        checks.push(DoctorCheck {
            name: "hosted_credentials",
            status: CheckStatus::Warn,
            message: issues.join("; "),
        });
    } else {
        let id = state.credentials.identity.as_deref().unwrap_or("<unknown>");
        let expiry_note = match state.credentials.expires_at_ms {
            Some(ms) => format!(" (expires {})", format_utc_ms(ms)),
            None => String::new(),
        };
        checks.push(DoctorCheck {
            name: "hosted_credentials",
            status: CheckStatus::Ok,
            message: format!(
                "hosted credentials valid for {}{expiry_note}",
                escape(id.as_bytes())
            ),
        });
    }

    (checks, state)
}
