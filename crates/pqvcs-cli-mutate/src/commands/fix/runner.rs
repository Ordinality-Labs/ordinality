//! Stdin-to-stdout formatter process execution and in-memory content-addressed
//! caching for `ord fix`.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::Write as _;
use std::path::Path;
use std::process::Stdio;

use pqvcs_cli_core::prefs::FixToolConfig;
use pqvcs_kernel::hash::HashAlgorithm;

/// Key uniquely identifying a formatter invocation's configuration and input.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    tool_name: String,
    argv: Vec<String>,
    input_digest: Vec<u8>,
}

/// Outcome of a single formatter invocation on a file blob.
#[derive(Debug, Clone)]
pub(super) enum ToolRunOutcome {
    /// Formatter succeeded and returned the formatted bytes.
    Success(Vec<u8>),
    /// Formatter failed (non-zero exit or spawn/I/O error); leave file unchanged.
    Failed {
        exit_code: Option<i32>,
        stderr: String,
    },
}

/// In-memory content-addressed cache of formatter outputs across revisions.
#[derive(Debug, Default)]
pub(super) struct FormatterCache {
    entries: HashMap<CacheKey, ToolRunOutcome>,
    pub(super) cache_hits: u64,
    pub(super) tool_invocations: u64,
}

impl FormatterCache {
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// Runs `tool` against `input` (from `path` in `work_dir`), returning a
    /// cached result when the same tool configuration and input digest have
    /// already been formatted.
    pub(super) fn run_tool(
        &mut self,
        tool: &FixToolConfig,
        path: &str,
        input: &[u8],
        hash_alg: HashAlgorithm,
        work_dir: &Path,
    ) -> ToolRunOutcome {
        let argv = expand_tool_argv(&tool.command, path);
        let input_digest = hash_alg.digest(input);
        let key = CacheKey {
            tool_name: tool.name.clone(),
            argv: argv.clone(),
            input_digest,
        };
        if let Some(cached) = self.entries.get(&key) {
            self.cache_hits = self.cache_hits.saturating_add(1);
            return cached.clone();
        }
        self.tool_invocations = self.tool_invocations.saturating_add(1);
        let outcome = execute_pipe_tool(&argv, input, work_dir);
        self.entries.insert(key, outcome.clone());
        outcome
    }
}

/// Expands optional `$path` / `{path}` placeholders in tool arguments (never
/// the executable token `command[0]`).
pub(super) fn expand_tool_argv(command: &[String], path: &str) -> Vec<String> {
    let Some((program, args)) = command.split_first() else {
        return Vec::new();
    };
    let mut argv = Vec::with_capacity(command.len());
    argv.push(program.clone());
    for arg in args {
        argv.push(expand_tool_arg(arg, path));
    }
    argv
}

/// Expands `$path` and `{path}` in a single left-to-right pass, prefixing `./`
/// when a leading-hyphen path is substituted at the start of an argument.
fn expand_tool_arg(arg: &str, path: &str) -> String {
    if !arg.contains("$path") && !arg.contains("{path}") {
        return arg.to_owned();
    }

    let mut out = String::with_capacity(arg.len());
    let mut rest = arg;
    let mut at_start = true;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("$path") {
            if at_start && path.starts_with('-') {
                out.push_str("./");
            }
            out.push_str(path);
            rest = after;
            at_start = false;
        } else if let Some(after) = rest.strip_prefix("{path}") {
            if at_start && path.starts_with('-') {
                out.push_str("./");
            }
            out.push_str(path);
            rest = after;
            at_start = false;
        } else if let Some(ch) = rest.chars().next() {
            out.push(ch);
            rest = &rest[ch.len_utf8()..];
            at_start = false;
        }
    }
    out
}

/// Executes a formatter as a stdin-to-stdout pipe process without invoking a
/// shell, writing `input` on a scoped thread to avoid pipe deadlocks.
fn execute_pipe_tool(argv: &[String], input: &[u8], work_dir: &Path) -> ToolRunOutcome {
    let Some((program, args)) = argv.split_first() else {
        return ToolRunOutcome::Failed {
            exit_code: None,
            stderr: "formatter command is empty".to_owned(),
        };
    };

    let mut command =
        match pqvcs_cli_core::executable::command_for_script(OsStr::new(program), Some(work_dir)) {
            Ok(command) => command,
            Err(err) => {
                return ToolRunOutcome::Failed {
                    exit_code: None,
                    stderr: format!("failed to spawn '{program}': {err}"),
                };
            }
        };

    let mut child = match command
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(err) => {
            return ToolRunOutcome::Failed {
                exit_code: None,
                stderr: format!("failed to spawn '{program}': {err}"),
            };
        }
    };

    let stdin = child.stdin.take();
    let (write_res, output_res) = std::thread::scope(|s| {
        let writer = s.spawn(move || {
            if let Some(mut stdin) = stdin {
                // Ignore BrokenPipe if the formatter exited early before reading all stdin.
                if let Err(err) = stdin.write_all(input)
                    && err.kind() != std::io::ErrorKind::BrokenPipe
                {
                    return Err(err);
                }
            }
            Ok(())
        });
        let output = child.wait_with_output();
        let write_result = writer.join().unwrap_or_else(|_| {
            Err(std::io::Error::other(
                "formatter stdin writer thread panicked",
            ))
        });
        (write_result, output)
    });

    let output = match output_res {
        Ok(out) => out,
        Err(err) => {
            return ToolRunOutcome::Failed {
                exit_code: None,
                stderr: format!("failed waiting for '{program}': {err}"),
            };
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
        return ToolRunOutcome::Failed {
            exit_code: output.status.code(),
            stderr,
        };
    }

    if let Err(err) = write_res {
        return ToolRunOutcome::Failed {
            exit_code: None,
            stderr: format!("failed writing stdin to '{program}': {err}"),
        };
    }

    ToolRunOutcome::Success(output.stdout)
}
