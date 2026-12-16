#![forbid(unsafe_code)]

pub mod cli;
pub mod config;
pub mod process;
pub mod redact;
pub mod telemetry;

use std::process::ExitCode;

use cli::Cli;
use process::CaptureLimits;
use telemetry::OutputStream;

/// Executes the wrapper command selected on the command line.
pub fn execute(cli: Cli) -> ExitCode {
    let Cli {
        command,
        command_name,
        release,
        environment,
        traces_sample_rate,
        capture_args,
        no_output_capture,
        output_tail_bytes,
        max_output_log_lines,
    } = cli;

    if command.is_empty() {
        eprintln!("ord-sentry-sidecar: a command is required after --");
        return ExitCode::from(2);
    }

    let sentry_release = std::env::var("SENTRY_RELEASE").ok();
    let ord_release = std::env::var("ORD_RELEASE").ok();
    let sentry_environment = std::env::var("SENTRY_ENVIRONMENT").ok();
    let sentry_rate = std::env::var("SENTRY_TRACES_SAMPLE_RATE").ok();

    let release = config::resolve_release(
        release.as_deref(),
        sentry_release.as_deref(),
        ord_release.as_deref(),
    );
    let environment =
        config::resolve_environment(environment.as_deref(), sentry_environment.as_deref());
    let (sample_rate, invalid_env_rate) =
        config::resolve_sample_rate(traces_sample_rate, sentry_rate.as_deref());
    if invalid_env_rate {
        eprintln!("ord-sentry-sidecar: ignoring invalid SENTRY_TRACES_SAMPLE_RATE");
    }

    let sentry_guard = match config::resolve_dsn(std::env::var("SENTRY_DSN").ok()) {
        config::DsnResolution::Disabled => None,
        config::DsnResolution::Invalid(message) => {
            eprintln!("ord-sentry-sidecar: ignoring invalid SENTRY_DSN ({message})");
            None
        }
        config::DsnResolution::Enabled(dsn) => telemetry::init(&telemetry::TelemetrySettings {
            dsn,
            release,
            environment,
            traces_sample_rate: sample_rate,
        }),
    };
    let telemetry_enabled = sentry_guard
        .as_ref()
        .is_some_and(sentry::ClientInitGuard::is_enabled);

    let metadata = telemetry::CommandMetadata::new(&command, command_name.as_deref(), capture_args);
    let transaction = telemetry::start_transaction(&metadata);
    if telemetry_enabled {
        telemetry::bind_scope(&metadata, &transaction);
    }
    telemetry::capture_started(&metadata);

    let capture_limits = CaptureLimits {
        tail_bytes: if no_output_capture {
            0
        } else {
            output_tail_bytes
        },
        line_limit: if no_output_capture {
            0
        } else {
            max_output_log_lines
        },
        line_bytes: process::MAX_CAPTURED_LINE_BYTES,
    };

    let exit_code = match process::run_command(&command, capture_limits) {
        Ok(run) => {
            let forwarded_stdout = if no_output_capture {
                0
            } else {
                telemetry::forward_output_lines(&run.stdout, OutputStream::Stdout)
            };
            let forwarded_stderr = if no_output_capture {
                0
            } else {
                telemetry::forward_output_lines(&run.stderr, OutputStream::Stderr)
            };

            telemetry::set_transaction_outcome(&transaction, &run);
            telemetry::capture_finished(&metadata, &run, forwarded_stdout, forwarded_stderr);
            if !run.succeeded() {
                telemetry::capture_command_failure(&metadata, &run);
            }
            transaction.finish();
            ExitCode::from(run.exit_code)
        }
        Err(error) => {
            telemetry::set_transaction_spawn_failure(&transaction);
            telemetry::capture_spawn_failure(&metadata, &error);
            transaction.finish();
            ExitCode::from(127)
        }
    };

    drop(sentry_guard);
    exit_code
}
