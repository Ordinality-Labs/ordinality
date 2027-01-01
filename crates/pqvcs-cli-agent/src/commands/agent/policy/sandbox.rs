//! Validation and formatting for `ord agent` OS sandbox, network, path,
//! and environment allowlist guardrails.

use std::fmt::Write as _;

use pqvcs_cli_core::agent_policy::{PolicySource, ResolvedSandboxPolicy};
use pqvcs_cli_core::prefs::{
    validate_env_var_name, validate_network_host_entry, validate_sandbox_path_entry,
};

use crate::display::escape;
use crate::error::CliError;
use crate::json::{JsonObject, JsonSink};
use crate::term::Style;

/// Validates CLI-supplied sandbox allowlist flags before mutating repository state.
pub(super) fn validate_sandbox_cli_args(
    allow_host: &[String],
    allow_read: &[String],
    allow_write: &[String],
    allow_env: &[String],
) -> Result<(), CliError> {
    for host in allow_host {
        validate_network_host_entry("--allow-host", host)?;
    }
    for path in allow_read {
        validate_sandbox_path_entry("--allow-read", path)?;
    }
    for path in allow_write {
        validate_sandbox_path_entry("--allow-write", path)?;
    }
    for var in allow_env {
        validate_env_var_name("--allow-env", var)?;
    }
    Ok(())
}

/// Writes sandbox, network, path, and environment allowlist fields to `ord agent policy --json`.
pub(super) fn write_sandbox_policy_json<S: JsonSink>(
    obj: &mut JsonObject<'_, S>,
    sb: &ResolvedSandboxPolicy,
) {
    let sandbox_backend = crate::sandbox::describe_sandbox_backend(sb.sandbox, sb.network);
    obj.field_str("sandbox", sb.sandbox.as_str());
    obj.field_str("sandbox_source", &sb.sandbox_source.label());
    obj.field_str("sandbox_backend", sandbox_backend);
    obj.field_str("network", sb.network.as_str());
    obj.field_str("network_source", &sb.network_source.label());
    obj.field_array("network_allowlist", |arr| {
        for host in &sb.network_allowlist {
            arr.str(host);
        }
    });
    obj.field_str(
        "network_allowlist_source",
        &sb.network_allowlist_source.label(),
    );
    obj.field_array("allow_read", |arr| {
        for path in &sb.allow_read {
            let esc = crate::display::escape_cow(path.as_bytes());
            arr.str(&esc);
        }
    });
    obj.field_str("allow_read_source", &sb.allow_read_source.label());
    obj.field_array("allow_write", |arr| {
        for path in &sb.allow_write {
            let esc = crate::display::escape_cow(path.as_bytes());
            arr.str(&esc);
        }
    });
    obj.field_str("allow_write_source", &sb.allow_write_source.label());
    obj.field_array("allow_env", |arr| {
        for var in &sb.allow_env {
            arr.str(var);
        }
    });
    obj.field_str("allow_env_source", &sb.allow_env_source.label());
}

/// Writes sandbox, network, path, and environment allowlist lines to `ord agent policy` text output.
pub(super) fn write_sandbox_policy_text(
    out: &mut String,
    sb: &ResolvedSandboxPolicy,
    style: Style,
) {
    let sandbox_backend = crate::sandbox::describe_sandbox_backend(sb.sandbox, sb.network);
    let _ = writeln!(
        out,
        "{}    {}  {}",
        style.header("sandbox:"),
        sb.sandbox.as_str(),
        style.dim(&format!("({})", sb.sandbox_source.label())),
    );
    let _ = writeln!(
        out,
        "{}  {}",
        style.header("sandbox_backend:"),
        sandbox_backend,
    );
    let _ = writeln!(
        out,
        "{}    {}  {}",
        style.header("network:"),
        sb.network.as_str(),
        style.dim(&format!("({})", sb.network_source.label())),
    );
    write_list_line(
        out,
        "network_allowlist:",
        &sb.network_allowlist,
        &sb.network_allowlist_source,
        style,
    );
    write_list_line(
        out,
        "allow_read:",
        &sb.allow_read,
        &sb.allow_read_source,
        style,
    );
    write_list_line(
        out,
        "allow_write:",
        &sb.allow_write,
        &sb.allow_write_source,
        style,
    );
    write_list_line(
        out,
        "allow_env:",
        &sb.allow_env,
        &sb.allow_env_source,
        style,
    );
}

fn write_list_line(
    out: &mut String,
    label: &str,
    items: &[String],
    source: &PolicySource,
    style: Style,
) {
    let rendered = if items.is_empty() {
        style.dim("(none)")
    } else {
        items
            .iter()
            .map(|item| escape(item.as_bytes()))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let _ = writeln!(
        out,
        "{}  {rendered}  {}",
        style.header(label),
        style.dim(&format!("({})", source.label())),
    );
}
