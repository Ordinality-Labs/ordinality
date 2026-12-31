//! Unit tests for `ORD_TEST_PROGRESS_DELAY_MS` initial-delay override.

use std::time::{Duration, Instant};

use super::progress::{
    resolve_initial_delay, ProgressReporter, DEFAULT_INITIAL_DELAY, DEFAULT_MIN_INTERVAL,
    PROGRESS_DELAY_ENV,
};
use crate::console::VtEnableResult;
use crate::env::EnvGuard;
use crate::run_context::{OutputBuffer, RunContext};
use crate::term::Presentation;

fn buffered_context(presentation: Presentation) -> (RunContext, OutputBuffer, OutputBuffer) {
    let stdout = OutputBuffer::new();
    let stderr = OutputBuffer::new();
    let ctx = RunContext::without_directory(presentation)
        .with_output_buffers(stdout.clone(), stderr.clone());
    (ctx, stdout, stderr)
}

#[test]
fn resolve_initial_delay_supports_zero_and_falls_back_to_default() {
    assert_eq!(resolve_initial_delay(None), DEFAULT_INITIAL_DELAY);
    assert_eq!(resolve_initial_delay(Some("")), DEFAULT_INITIAL_DELAY);
    assert_eq!(resolve_initial_delay(Some("abc")), DEFAULT_INITIAL_DELAY);
    assert_eq!(resolve_initial_delay(Some("-1")), DEFAULT_INITIAL_DELAY);
    assert_eq!(resolve_initial_delay(Some("0")), Duration::ZERO);
    assert_eq!(resolve_initial_delay(Some("25")), Duration::from_millis(25));
}

#[test]
fn progress_delay_env_zero_renders_immediately() {
    let mut env = EnvGuard::new();
    env.set(PROGRESS_DELAY_ENV, "0");
    env.set("NO_COLOR", "1");

    let (ctx, _stdout, stderr) = buffered_context(Presentation::plain());
    let start = Instant::now();
    let initial_delay = resolve_initial_delay(crate::env::var(PROGRESS_DELAY_ENV).ok().as_deref());
    assert_eq!(initial_delay, Duration::ZERO);

    let mut reporter = ProgressReporter::with_hooks(
        &ctx,
        true,
        || VtEnableResult::Enabled,
        start,
        initial_delay,
        DEFAULT_MIN_INTERVAL,
    );
    reporter.phase_at("querying forge...", None, start);
    reporter.finish();
    let out = String::from_utf8(stderr.take_bytes()).unwrap();
    assert_eq!(out, "ord: querying forge... (0ms)\n");
}
