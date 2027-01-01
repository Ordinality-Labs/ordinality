//! Stdin-to-stdout formatter process execution and in-memory content-addressed
//! caching for `ord fix`.

use std::collections::HashMap;
use std::ffi::OsStr;
use std::io::Write as _;
use std::num::NonZeroUsize;
use std::path::Path;
use std::process::Stdio;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};

use pqvcs_cli_core::prefs::FixToolConfig;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::EntryKind;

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

#[derive(Debug)]
enum CacheEntry {
    InFlight,
    Ready(ToolRunOutcome),
}

#[derive(Debug, Default)]
struct CacheState {
    entries: HashMap<CacheKey, CacheEntry>,
    cache_hits: u64,
    tool_invocations: u64,
}

/// Thread-safe in-memory content-addressed cache of formatter outputs across
/// revisions with single-flight deduplication for concurrent workers.
#[derive(Debug, Default)]
pub(super) struct FormatterCache {
    state: Mutex<CacheState>,
    ready: Condvar,
}

/// Removes an `InFlight` key and wakes waiting threads if a worker panics while
/// executing a formatter subprocess.
struct InFlightGuard<'a> {
    cache: &'a FormatterCache,
    key: Option<CacheKey>,
}

impl Drop for InFlightGuard<'_> {
    fn drop(&mut self) {
        if let Some(key) = self.key.take() {
            let mut state = self.cache.lock_state();
            if matches!(state.entries.get(&key), Some(CacheEntry::InFlight)) {
                state.entries.remove(&key);
            }
            self.cache.ready.notify_all();
        }
    }
}

impl FormatterCache {
    pub(super) fn new() -> Self {
        Self::default()
    }

    pub(super) fn cache_hits(&self) -> u64 {
        self.lock_state().cache_hits
    }

    pub(super) fn tool_invocations(&self) -> u64 {
        self.lock_state().tool_invocations
    }

    fn lock_state(&self) -> MutexGuard<'_, CacheState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn wait_ready<'a>(&self, guard: MutexGuard<'a, CacheState>) -> MutexGuard<'a, CacheState> {
        self.ready
            .wait(guard)
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `tool` against `input` (from `path` in `work_dir`), returning a
    /// cached result when the same tool configuration and input digest have
    /// already been formatted or are concurrently in flight.
    pub(super) fn run_tool(
        &self,
        tool: &FixToolConfig,
        path: &str,
        input: &[u8],
        hash_alg: HashAlgorithm,
        work_dir: &Path,
    ) -> ToolRunOutcome {
        self.run_tool_with(tool, path, input, hash_alg, work_dir, execute_pipe_tool)
    }

    pub(super) fn run_tool_with<F>(
        &self,
        tool: &FixToolConfig,
        path: &str,
        input: &[u8],
        hash_alg: HashAlgorithm,
        work_dir: &Path,
        executor: F,
    ) -> ToolRunOutcome
    where
        F: FnOnce(&[String], &[u8], &Path) -> ToolRunOutcome,
    {
        let argv = expand_tool_argv(&tool.command, path);
        let input_digest = hash_alg.digest(input);
        let key = CacheKey {
            tool_name: tool.name.clone(),
            argv: argv.clone(),
            input_digest,
        };

        let mut state = self.lock_state();
        loop {
            match state.entries.get(&key) {
                Some(CacheEntry::Ready(outcome)) => {
                    let outcome = outcome.clone();
                    state.cache_hits = state.cache_hits.saturating_add(1);
                    return outcome;
                }
                Some(CacheEntry::InFlight) => {
                    state = self.wait_ready(state);
                }
                None => {
                    state.entries.insert(key.clone(), CacheEntry::InFlight);
                    state.tool_invocations = state.tool_invocations.saturating_add(1);
                    break;
                }
            }
        }
        drop(state);

        let mut guard = InFlightGuard {
            cache: self,
            key: Some(key),
        };
        let outcome = executor(&argv, input, work_dir);

        let mut state = self.lock_state();
        if let Some(key) = guard.key.take() {
            state
                .entries
                .insert(key, CacheEntry::Ready(outcome.clone()));
        }
        self.ready.notify_all();
        outcome
    }
}

/// Prepared per-file work item ready for parallel formatter execution.
#[derive(Debug)]
pub(super) struct FileFormatWork<'a> {
    pub(super) path: String,
    pub(super) kind: EntryKind,
    pub(super) was_rebase_conflict: bool,
    pub(super) orig_bytes: Vec<u8>,
    pub(super) matched_tools: Vec<&'a FixToolConfig>,
}

/// One formatter error captured while formatting a file in a worker thread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct FileToolError {
    pub(super) tool: String,
    pub(super) exit_code: Option<i32>,
    pub(super) stderr: String,
}

/// Completed per-file formatting outcome to apply in original candidate order.
#[derive(Debug)]
pub(super) struct FileFormatResult {
    pub(super) path: Vec<u8>,
    pub(super) kind: EntryKind,
    pub(super) was_rebase_conflict: bool,
    pub(super) final_bytes: Option<Vec<u8>>,
    pub(super) applied_tools: Vec<String>,
    pub(super) errors: Vec<FileToolError>,
}

/// Runs each file's matched formatter pipeline sequentially within the file
/// while dispatching independent files across a bounded thread pool.
pub(super) fn format_files_in_pool(
    work_items: &[FileFormatWork<'_>],
    fmt_cache: &FormatterCache,
    hash_alg: HashAlgorithm,
    work_dir: &Path,
) -> Vec<FileFormatResult> {
    let max_workers = std::thread::available_parallelism()
        .map(NonZeroUsize::get)
        .unwrap_or(1);
    format_files_with_worker_limit(work_items, fmt_cache, hash_alg, work_dir, max_workers)
}

/// Formats `work_items` with at most `max_workers` scoped threads, running
/// inline without spawning threads when one file or one worker is configured.
pub(super) fn format_files_with_worker_limit(
    work_items: &[FileFormatWork<'_>],
    fmt_cache: &FormatterCache,
    hash_alg: HashAlgorithm,
    work_dir: &Path,
    max_workers: usize,
) -> Vec<FileFormatResult> {
    let worker_count = work_items.len().min(max_workers.max(1));
    if worker_count <= 1 {
        return work_items
            .iter()
            .map(|item| format_single_file(item, fmt_cache, hash_alg, work_dir))
            .collect();
    }

    let env_snapshot = crate::env::snapshot_overrides();
    let next_idx = AtomicUsize::new(0);
    let slots: Vec<Mutex<Option<FileFormatResult>>> =
        (0..work_items.len()).map(|_| Mutex::new(None)).collect();

    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            let env_snapshot = &env_snapshot;
            let next_idx = &next_idx;
            let slots = &slots;
            scope.spawn(move || {
                env_snapshot.apply_scoped(|| loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some(item) = work_items.get(idx) else {
                        break;
                    };
                    let result = format_single_file(item, fmt_cache, hash_alg, work_dir);
                    if let Some(slot) = slots.get(idx) {
                        *slot.lock().unwrap_or_else(PoisonError::into_inner) = Some(result);
                    }
                });
            });
        }
    });

    slots
        .into_iter()
        .filter_map(|slot| slot.into_inner().unwrap_or_else(PoisonError::into_inner))
        .collect()
}

fn format_single_file(
    item: &FileFormatWork<'_>,
    fmt_cache: &FormatterCache,
    hash_alg: HashAlgorithm,
    work_dir: &Path,
) -> FileFormatResult {
    let mut current_bytes = item.orig_bytes.clone();
    let mut applied_tools = Vec::new();
    let mut errors = Vec::new();

    for tool in &item.matched_tools {
        match fmt_cache.run_tool(tool, &item.path, &current_bytes, hash_alg, work_dir) {
            ToolRunOutcome::Success(out_bytes) => {
                if out_bytes != current_bytes {
                    current_bytes = out_bytes;
                    applied_tools.push(tool.name.clone());
                }
            }
            ToolRunOutcome::Failed { exit_code, stderr } => {
                errors.push(FileToolError {
                    tool: tool.name.clone(),
                    exit_code,
                    stderr,
                });
            }
        }
    }

    let final_bytes =
        (current_bytes != item.orig_bytes || item.was_rebase_conflict).then_some(current_bytes);

    FileFormatResult {
        path: item.path.as_bytes().to_vec(),
        kind: item.kind,
        was_rebase_conflict: item.was_rebase_conflict,
        final_bytes,
        applied_tools,
        errors,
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
