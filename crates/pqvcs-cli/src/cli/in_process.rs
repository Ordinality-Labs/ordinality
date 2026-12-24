//! In-process CLI execution with captured stdout/stderr sinks.

use std::ffi::{OsStr, OsString};
use std::path::Path;

use clap::error::ErrorKind;
use clap::CommandFactory;

use super::{
    dispatch, expand_cli_aliases_from, finish_exit_code, help_topic_text, json_command,
    match_fast_path, run_fast_path, run_with_sinks, Cli, Command,
};
use crate::commands::proof_show::ProofCommand;
use crate::commands::{OutputBuffer, RunContext};

/// Captured result of executing the `ord` CLI in-process via [`run_in_process`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InProcessOutput {
    /// Process-equivalent exit code (0 success, 1 failure, 2 usage error, etc.).
    pub exit_code: i32,
    /// Captured standard output bytes.
    pub stdout: Vec<u8>,
    /// Captured standard error bytes.
    pub stderr: Vec<u8>,
}

/// Parses `args` (excluding `argv[0]`) and executes the `ord` CLI in-process
/// starting from `caller_cwd`, capturing stdout and stderr without mutating
/// the process working directory or process-wide environment.
pub fn run_in_process<I, S>(caller_cwd: &Path, args: I) -> InProcessOutput
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    crate::ensure_dead_run_closer_registered();
    let stdout_buf = OutputBuffer::new();
    let stderr_buf = OutputBuffer::new();
    let _stderr_guard = pqvcs_cli_core::stderr::bind(stderr_buf.shared_buffer());
    let base_ctx = match RunContext::resolve_from(caller_cwd, &[], None) {
        Ok(ctx) => ctx.with_output_buffers(stdout_buf.clone(), stderr_buf.clone()),
        Err(e) => {
            let msg = format!("{}\n", e.diagnostic().render_terminal());
            return InProcessOutput {
                exit_code: 1,
                stdout: Vec::new(),
                stderr: msg.into_bytes(),
            };
        }
    };

    let mut raw_args: Vec<OsString> = vec![OsString::from("ord")];
    raw_args.extend(args.into_iter().map(|a| a.as_ref().to_os_string()));

    if let Some(rest) = raw_args.get(1..) {
        if let Some(topic_text) = help_topic_text(rest) {
            let _ = base_ctx.write_stdout(topic_text);
            return InProcessOutput {
                exit_code: 0,
                stdout: stdout_buf.take_bytes(),
                stderr: stderr_buf.take_bytes(),
            };
        }
        if let Some(fast) = match_fast_path(rest) {
            let (result, json_cmd) = run_fast_path(fast, &base_ctx);
            let code = finish_exit_code(result, json_cmd, false, &base_ctx);
            return InProcessOutput {
                exit_code: i32::from(code),
                stdout: stdout_buf.take_bytes(),
                stderr: stderr_buf.take_bytes(),
            };
        }
    }

    let expanded_args = match expand_cli_aliases_from(Some(caller_cwd), raw_args) {
        Ok(args) => args,
        Err(e) => {
            base_ctx.write_stderr_line(&e.diagnostic().render_terminal());
            return InProcessOutput {
                exit_code: 1,
                stdout: stdout_buf.take_bytes(),
                stderr: stderr_buf.take_bytes(),
            };
        }
    };

    let cli = match dispatch::parse_cli_from(&expanded_args) {
        Ok(cli) => cli,
        Err(err) => {
            let exit_code = err.exit_code();
            let rendered = err.to_string();
            if exit_code == 0 {
                let _ = base_ctx.write_stdout(&rendered);
            } else {
                base_ctx.write_stderr(&rendered);
            }
            return InProcessOutput {
                exit_code,
                stdout: stdout_buf.take_bytes(),
                stderr: stderr_buf.take_bytes(),
            };
        }
    };

    let is_proof_verify = matches!(&cli.command, Command::Proof(ProofCommand::Verify(_)));
    let json_cmd = json_command(&cli.command);
    if cli.global.quiet && json_cmd.is_some() {
        let mut cmd = Cli::command();
        let err = cmd.error(
            ErrorKind::ArgumentConflict,
            "--json can't be combined with --quiet",
        );
        base_ctx.write_stderr(&err.to_string());
        return InProcessOutput {
            exit_code: err.exit_code(),
            stdout: stdout_buf.take_bytes(),
            stderr: stderr_buf.take_bytes(),
        };
    }
    let result = run_with_sinks(
        &cli,
        Some(caller_cwd),
        Some((stdout_buf.clone(), stderr_buf.clone())),
    );
    let code = finish_exit_code(result, json_cmd, is_proof_verify, &base_ctx);
    InProcessOutput {
        exit_code: i32::from(code),
        stdout: stdout_buf.take_bytes(),
        stderr: stderr_buf.take_bytes(),
    }
}
