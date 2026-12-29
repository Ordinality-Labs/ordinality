//! In-process Prometheus metrics exposition and cached deep readiness checks
//! for the self-hosted appliance HTTPS server and native SIEM forwarder.

use std::fmt::Write as _;
use std::net::{TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use super::iam::{load_iam_state, load_service_config_json};
use super::iam_helpers::decode_fixed_hex;
use super::iam_license::load_and_authorize_appliance_license;
use super::jwks_cache::parse_host_port;

pub(super) const DEFAULT_READYZ_CACHE_TTL: Duration = Duration::from_secs(2);
pub(super) const DEFAULT_SIEM_MAX_LAG_BYTES: u64 = 10 * 1024 * 1024;
const POSTGRES_PROBE_TIMEOUT: Duration = Duration::from_secs(1);

/// Shared atomic telemetry updated by the background SIEM push forwarder.
#[derive(Debug, Default)]
pub(super) struct SiemMetrics {
    delivered_records: AtomicU64,
    retryable_errors: AtomicU64,
    dead_letter_records: AtomicU64,
    byte_lag: AtomicU64,
    running: AtomicBool,
    last_error: Mutex<Option<String>>,
}

impl SiemMetrics {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn inc_delivered(&self, count: u64) {
        self.delivered_records.fetch_add(count, Ordering::Relaxed);
    }

    pub(super) fn inc_retryable_errors(&self) {
        self.retryable_errors.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn inc_dead_letter(&self) {
        self.dead_letter_records.fetch_add(1, Ordering::Relaxed);
    }

    pub(super) fn set_byte_lag(&self, bytes: u64) {
        self.byte_lag.store(bytes, Ordering::Relaxed);
    }

    pub(super) fn set_running(&self, running: bool) {
        self.running.store(running, Ordering::SeqCst);
    }

    pub(super) fn set_last_error(&self, err: Option<String>) {
        if let Ok(mut guard) = self.last_error.lock() {
            *guard = err;
        }
    }

    pub(super) fn delivered_records(&self) -> u64 {
        self.delivered_records.load(Ordering::Relaxed)
    }

    pub(super) fn retryable_errors(&self) -> u64 {
        self.retryable_errors.load(Ordering::Relaxed)
    }

    pub(super) fn dead_letter_records(&self) -> u64 {
        self.dead_letter_records.load(Ordering::Relaxed)
    }

    pub(super) fn byte_lag(&self) -> u64 {
        self.byte_lag.load(Ordering::Relaxed)
    }

    pub(super) fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    pub(super) fn last_error(&self) -> Option<String> {
        self.last_error.lock().ok().and_then(|g| g.clone())
    }
}

const ROUTES: [&str; 7] = [
    "healthz",
    "readyz",
    "metrics",
    "oidc_exchange",
    "admin",
    "scim",
    "other",
];
const STATUS_CLASSES: [&str; 3] = ["2xx", "4xx", "5xx"];

/// Low-cardinality HTTP request outcome counters for `OidcExchangeServer`.
#[derive(Debug, Default)]
pub(super) struct HttpMetrics {
    counts: [[AtomicU64; 3]; 7],
}

impl HttpMetrics {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn record(&self, path: &str, status: u16) {
        let route_idx = match path {
            "/healthz" => 0,
            "/readyz" => 1,
            "/metrics" => 2,
            "/v1/oidc/exchange" => 3,
            p if p.starts_with("/v1/admin/") => 4,
            p if p.starts_with("/scim/v2/") => 5,
            _ => 6,
        };
        let class_idx = if (200..300).contains(&status) {
            0
        } else if (400..500).contains(&status) {
            1
        } else {
            2
        };
        self.counts[route_idx][class_idx].fetch_add(1, Ordering::Relaxed);
    }
}

/// Renders Prometheus exposition text format (`text/plain; version=0.0.4`).
pub(super) fn render_prometheus_metrics(http: &HttpMetrics, siem: Option<&SiemMetrics>) -> String {
    let mut out = String::with_capacity(1024);

    let (delivered, retryable, dead_letter, byte_lag, up) = match siem {
        Some(m) => (
            m.delivered_records(),
            m.retryable_errors(),
            m.dead_letter_records(),
            m.byte_lag(),
            u8::from(m.is_running()),
        ),
        None => (0, 0, 0, 0, 0),
    };

    let _ = writeln!(
        out,
        "# HELP ordinality_siem_delivered_records_total Total audit records delivered by the native SIEM forwarder."
    );
    let _ = writeln!(
        out,
        "# TYPE ordinality_siem_delivered_records_total counter"
    );
    let _ = writeln!(out, "ordinality_siem_delivered_records_total {delivered}");

    let _ = writeln!(
        out,
        "# HELP ordinality_siem_retryable_errors_total Total retryable SIEM delivery errors encountered."
    );
    let _ = writeln!(out, "# TYPE ordinality_siem_retryable_errors_total counter");
    let _ = writeln!(out, "ordinality_siem_retryable_errors_total {retryable}");

    let _ = writeln!(
        out,
        "# HELP ordinality_siem_dead_letter_records_total Total audit records routed to the local SIEM dead-letter queue."
    );
    let _ = writeln!(
        out,
        "# TYPE ordinality_siem_dead_letter_records_total counter"
    );
    let _ = writeln!(
        out,
        "ordinality_siem_dead_letter_records_total {dead_letter}"
    );

    let _ = writeln!(
        out,
        "# HELP ordinality_siem_byte_lag_bytes Unsent byte lag between the audit log and the durable SIEM forwarder offset."
    );
    let _ = writeln!(out, "# TYPE ordinality_siem_byte_lag_bytes gauge");
    let _ = writeln!(out, "ordinality_siem_byte_lag_bytes {byte_lag}");

    let _ = writeln!(
        out,
        "# HELP ordinality_siem_forwarder_up Whether the background SIEM forwarder thread is currently running (1 = up, 0 = down)."
    );
    let _ = writeln!(out, "# TYPE ordinality_siem_forwarder_up gauge");
    let _ = writeln!(out, "ordinality_siem_forwarder_up {up}");

    let _ = writeln!(
        out,
        "# HELP ordinality_http_requests_total Total HTTP requests handled by the appliance HTTPS server."
    );
    let _ = writeln!(out, "# TYPE ordinality_http_requests_total counter");
    for (r_idx, route) in ROUTES.iter().enumerate() {
        for (c_idx, status_class) in STATUS_CLASSES.iter().enumerate() {
            let val = http.counts[r_idx][c_idx].load(Ordering::Relaxed);
            let _ = writeln!(
                out,
                "ordinality_http_requests_total{{route=\"{route}\",status_class=\"{status_class}\"}} {val}"
            );
        }
    }

    out
}

#[derive(Debug, Clone)]
struct CachedDeepChecks {
    checked_at: Instant,
    license_ok: bool,
    license_detail: Value,
    postgres_ok: bool,
    postgres_detail: Value,
}

/// Evaluates `/readyz` health across offline license validity, configured
/// PostgreSQL reachability, and SIEM forwarder liveness/lag with short-TTL
/// caching of expensive checks to prevent probe storms.
pub(super) struct ReadinessChecker {
    appliance_dir: PathBuf,
    postgres_url_override: Option<String>,
    siem_metrics: Option<Arc<SiemMetrics>>,
    siem_max_lag_bytes: u64,
    cache_ttl: Duration,
    cached: Mutex<Option<CachedDeepChecks>>,
}

impl ReadinessChecker {
    pub(super) fn new(
        appliance_dir: PathBuf,
        postgres_url_override: Option<String>,
        siem_metrics: Option<Arc<SiemMetrics>>,
        siem_max_lag_bytes: u64,
        cache_ttl: Duration,
    ) -> Self {
        Self {
            appliance_dir,
            postgres_url_override,
            siem_metrics,
            siem_max_lag_bytes,
            cache_ttl,
            cached: Mutex::new(None),
        }
    }

    pub(super) fn check(&self) -> (bool, Value) {
        let deep = self.get_or_refresh_deep_checks();
        let (siem_ok, siem_detail) = self.check_siem_forwarder();
        let ready = deep.license_ok && deep.postgres_ok && siem_ok;
        let body = json!({
            "status": if ready { "ready" } else { "not_ready" },
            "checks": {
                "license": deep.license_detail,
                "siem_forwarder": siem_detail,
                "postgres": deep.postgres_detail,
            }
        });
        (ready, body)
    }

    fn get_or_refresh_deep_checks(&self) -> CachedDeepChecks {
        let now = Instant::now();
        if !self.cache_ttl.is_zero()
            && let Ok(guard) = self.cached.lock()
            && let Some(entry) = guard.as_ref()
            && now.saturating_duration_since(entry.checked_at) < self.cache_ttl
        {
            return entry.clone();
        }

        let (license_ok, license_detail) = check_license(&self.appliance_dir);
        let (postgres_ok, postgres_detail) =
            check_postgres(&self.appliance_dir, self.postgres_url_override.as_deref());
        let fresh = CachedDeepChecks {
            checked_at: Instant::now(),
            license_ok,
            license_detail,
            postgres_ok,
            postgres_detail,
        };
        if !self.cache_ttl.is_zero()
            && let Ok(mut guard) = self.cached.lock()
        {
            *guard = Some(fresh.clone());
        }
        fresh
    }

    fn check_siem_forwarder(&self) -> (bool, Value) {
        let Some(metrics) = &self.siem_metrics else {
            return (true, json!({"status": "disabled"}));
        };
        let running = metrics.is_running();
        let byte_lag = metrics.byte_lag();
        let lag_ok = byte_lag <= self.siem_max_lag_bytes;
        let ok = running && lag_ok;
        let status = if !running {
            "down"
        } else if !lag_ok {
            "lag_exceeded"
        } else {
            "ok"
        };
        let mut detail = json!({
            "status": status,
            "running": running,
            "byte_lag_bytes": byte_lag,
            "max_lag_bytes": self.siem_max_lag_bytes,
        });
        if let Some(err) = metrics.last_error()
            && let Some(obj) = detail.as_object_mut()
        {
            obj.insert("last_error".to_owned(), Value::String(err));
        }
        (ok, detail)
    }
}

fn check_license(appliance_dir: &Path) -> (bool, Value) {
    let tenant_id = match resolve_tenant_id(appliance_dir) {
        Ok(id) => id,
        Err(err) => {
            return (false, json!({"status": "error", "error": err}));
        }
    };
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    match load_and_authorize_appliance_license(appliance_dir, tenant_id, now_ms) {
        Ok(_) => (true, json!({"status": "ok"})),
        Err(err) => (false, json!({"status": "error", "error": err.to_string()})),
    }
}

fn resolve_tenant_id(appliance_dir: &Path) -> Result<[u8; 16], String> {
    if let Ok(state) = load_iam_state(appliance_dir) {
        return decode_fixed_hex::<16>(&state.team_id_hex, "team_id_hex");
    }
    let svc_cfg = load_service_config_json(appliance_dir)?;
    let hex_str = svc_cfg
        .get("admission")
        .and_then(|a| a.get("tenantIdHex"))
        .and_then(Value::as_str)
        .ok_or_else(|| "missing tenantIdHex in service-config.json".to_owned())?;
    decode_fixed_hex::<16>(hex_str, "tenantIdHex")
}

fn check_postgres(appliance_dir: &Path, override_url: Option<&str>) -> (bool, Value) {
    let url = if let Some(u) = override_url {
        let trimmed = u.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed.to_owned())
        }
    } else {
        let env_name = load_service_config_json(appliance_dir)
            .ok()
            .and_then(|cfg| {
                cfg.get("postgres")
                    .and_then(|p| p.get("connectionEnv"))
                    .and_then(Value::as_str)
                    .map(ToOwned::to_owned)
            })
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "PQVCS_POSTGRES_URL".to_owned());
        std::env::var(&env_name)
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };

    let Some(pg_url) = url else {
        return (true, json!({"status": "unconfigured"}));
    };

    let (host, port) = match parse_postgres_host_port(&pg_url) {
        Ok(hp) => hp,
        Err(err) => {
            return (false, json!({"status": "error", "error": err}));
        }
    };

    let Ok(addrs) = format!("{host}:{port}").to_socket_addrs() else {
        return (
            false,
            json!({"status": "unreachable", "error": "failed to resolve PostgreSQL host"}),
        );
    };
    let addrs: Vec<_> = addrs.collect();
    if addrs.is_empty() {
        return (
            false,
            json!({"status": "unreachable", "error": "no address resolved for PostgreSQL host"}),
        );
    }
    for addr in &addrs {
        if TcpStream::connect_timeout(addr, POSTGRES_PROBE_TIMEOUT).is_ok() {
            return (true, json!({"status": "ok"}));
        }
    }
    (
        false,
        json!({"status": "unreachable", "error": "PostgreSQL TCP connect failed"}),
    )
}

fn parse_postgres_host_port(url: &str) -> Result<(String, u16), String> {
    let rest = url
        .trim()
        .strip_prefix("postgres://")
        .or_else(|| url.trim().strip_prefix("postgresql://"))
        .ok_or_else(|| "PostgreSQL URL must use postgres:// or postgresql://".to_owned())?;
    let authority = rest.split(['/', '?']).next().unwrap_or("");
    let host_port = match authority.rsplit_once('@') {
        Some((_, hp)) => hp,
        None => authority,
    };
    if host_port.is_empty() {
        return Err("PostgreSQL URL is missing host".to_owned());
    }
    // parse_host_port defaults to 443 when port is omitted, so check if an explicit port exists.
    let has_port = if host_port.starts_with('[') {
        host_port.contains("]:")
    } else {
        host_port.contains(':')
    };
    let (host, parsed_port) = parse_host_port(host_port)?;
    let port = if has_port { parsed_port } else { 5432 };
    Ok((host.to_owned(), port))
}
