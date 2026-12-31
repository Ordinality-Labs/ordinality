//! Message formatting helpers for [`super::CliError`].

use std::time::Duration;

pub(super) fn format_locked(
    waited: Duration,
    holder_pid: Option<u32>,
    holder_command: Option<&str>,
    holder_timestamp: Option<u64>,
) -> String {
    let waited_text = if waited < Duration::from_secs(1) {
        format!("{}ms", waited.as_millis())
    } else {
        format!("{:.1}s", waited.as_secs_f64())
    };
    let mut holder_parts = Vec::new();
    if let Some(pid) = holder_pid {
        holder_parts.push(format!("pid {pid}"));
    }
    if let Some(cmd) = holder_command.filter(|c| !c.is_empty()) {
        holder_parts.push(format!(
            "command '{}'",
            crate::display::escape(cmd.as_bytes())
        ));
    }
    if let Some(ts) = holder_timestamp {
        holder_parts.push(format!("since unix {ts}"));
    }
    if holder_parts.is_empty() {
        format!("the repository is locked by another ord process (waited {waited_text})")
    } else {
        format!(
            "the repository is locked by another ord process (waited {waited_text}; held by {})",
            holder_parts.join(", ")
        )
    }
}
