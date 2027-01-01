//! Scoped in-process forge CLI command interception helpers for `cli_pr*`
//! integration tests.

pub use pqvcs_cli_rehearse::forge::test_hook::{
    current_stdin, ForgeCommandGuard, ForgeCommandOutput,
};

/// Installs `handler` as the active thread-local forge CLI command interceptor
/// until the returned [`ForgeCommandGuard`] is dropped.
///
/// The interceptor runs at the external CLI invocation layer (`gh`, `glab`,
/// `az`, `tea`), so every test still exercises real adapter argv construction,
/// input validation, JSON/TSV parsing, and error formatting without spawning a
/// shell subprocess.
pub fn mock_forge_commands<F>(handler: F) -> ForgeCommandGuard
where
    F: Fn(&str, &[String]) -> ForgeCommandOutput + Send + Sync + 'static,
{
    ForgeCommandGuard::install(handler)
}

/// Returns the value following `flag` in `args` (supporting both `["--flag", "val"]`
/// and `"--flag=val"` forms).
pub fn arg_value<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        if arg == flag {
            return iter.next().map(String::as_str);
        }
        if let Some(rest) = arg.strip_prefix(flag)
            && let Some(val) = rest.strip_prefix('=')
        {
            return Some(val);
        }
    }
    None
}

/// Returns whether `flag` appears in `args`.
pub fn has_flag(args: &[String], flag: &str) -> bool {
    args.iter().any(|a| a == flag)
}

/// Escapes `s` for embedding inside a JSON string literal (without surrounding quotes).
pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}
