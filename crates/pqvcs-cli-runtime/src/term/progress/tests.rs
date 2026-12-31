use super::{
    format_elapsed, Duration, Instant, ProgressReporter, RunContext, VtEnableResult,
    ANSI_CLEAR_LINE, DEFAULT_INITIAL_DELAY, DEFAULT_MIN_INTERVAL,
};
use crate::env::EnvGuard;
use crate::run_context::OutputBuffer;
use crate::term::{Presentation, Verbosity};

fn buffered_context(presentation: Presentation) -> (RunContext, OutputBuffer, OutputBuffer) {
    let stdout = OutputBuffer::new();
    let stderr = OutputBuffer::new();
    let ctx = RunContext::without_directory(presentation)
        .with_output_buffers(stdout.clone(), stderr.clone());
    (ctx, stdout, stderr)
}

#[test]
fn format_elapsed_covers_milliseconds_seconds_minutes_hours_and_max() {
    assert_eq!(format_elapsed(Duration::from_millis(0)), "0ms");
    assert_eq!(format_elapsed(Duration::from_millis(240)), "240ms");
    assert_eq!(format_elapsed(Duration::from_millis(999)), "999ms");
    assert_eq!(format_elapsed(Duration::from_millis(1_000)), "1.0s");
    assert_eq!(format_elapsed(Duration::from_millis(1_450)), "1.4s");
    assert_eq!(format_elapsed(Duration::from_millis(59_999)), "59.9s");
    assert_eq!(format_elapsed(Duration::from_secs(60)), "1m 0s");
    assert_eq!(format_elapsed(Duration::from_secs(72)), "1m 12s");
    assert_eq!(format_elapsed(Duration::from_secs(3_599)), "59m 59s");
    assert_eq!(format_elapsed(Duration::from_secs(3_600)), "1h 0m 0s");
    assert_eq!(format_elapsed(Duration::from_secs(3_723)), "1h 2m 3s");
    // Checked arithmetic must never panic on Duration::MAX.
    let max_str = format_elapsed(Duration::MAX);
    assert!(max_str.contains('h') && max_str.contains('m') && max_str.ends_with('s'));
}

#[test]
fn gating_suppresses_non_tty_quiet_and_json() {
    let mut env = EnvGuard::new();
    env.remove("NO_COLOR");
    env.remove("TERM");

    let start = Instant::now();
    let later = start + Duration::from_secs(1);

    // Buffered RunContext reports stderr_is_terminal() == false by default.
    let (ctx, _stdout, stderr) = buffered_context(Presentation::plain());
    assert!(!ctx.stderr_is_terminal());
    let mut reporter = ProgressReporter::new(&ctx);
    assert!(!reporter.is_enabled());
    reporter.phase_at("verifying objects...", Some((10, Some(20))), later);
    reporter.finish();
    assert!(stderr.take_bytes().is_empty());

    // --quiet suppresses progress even when stderr is a TTY.
    let quiet_pres = Presentation {
        verbosity: Verbosity::Quiet,
        ..Presentation::plain()
    };
    let (ctx_quiet, _stdout, stderr_quiet) = buffered_context(quiet_pres);
    let mut reporter_quiet = ProgressReporter::with_hooks(
        &ctx_quiet,
        true,
        || VtEnableResult::Enabled,
        start,
        DEFAULT_INITIAL_DELAY,
        DEFAULT_MIN_INTERVAL,
    );
    assert!(!reporter_quiet.is_enabled());
    reporter_quiet.phase_at("verifying objects...", None, later);
    reporter_quiet.finish();
    assert!(stderr_quiet.take_bytes().is_empty());

    // --json suppresses progress even when stderr is a TTY.
    let (ctx_json, _stdout, stderr_json) = buffered_context(Presentation::json());
    let mut reporter_json = ProgressReporter::with_hooks(
        &ctx_json,
        true,
        || VtEnableResult::Enabled,
        start,
        DEFAULT_INITIAL_DELAY,
        DEFAULT_MIN_INTERVAL,
    );
    assert!(!reporter_json.is_enabled());
    reporter_json.phase_at("verifying objects...", None, later);
    reporter_json.finish();
    assert!(stderr_json.take_bytes().is_empty());
}

#[test]
fn ansi_tty_respects_delay_throttle_counts_and_clears_on_finish() {
    let mut env = EnvGuard::new();
    env.remove("NO_COLOR");
    env.remove("TERM");

    let (ctx, _stdout, stderr) = buffered_context(Presentation::plain());
    let start = Instant::now();
    let mut reporter = ProgressReporter::with_hooks(
        &ctx,
        true,
        || VtEnableResult::Enabled,
        start,
        Duration::from_millis(150),
        Duration::from_millis(80),
    );
    assert!(reporter.is_enabled());

    // Before initial delay: zero bytes emitted.
    reporter.phase_at(
        "scanning objects...",
        None,
        start + Duration::from_millis(50),
    );
    reporter.set_count_at(5, Some(100), start + Duration::from_millis(100));
    assert!(stderr.take_bytes().is_empty());

    // At/after initial delay: count update renders in place with ANSI clear.
    reporter.set_count_at(10, Some(100), start + Duration::from_millis(200));
    let first = String::from_utf8(stderr.take_bytes()).unwrap();
    assert_eq!(first, "\r\x1b[2Kord: scanning objects... (10/100, 200ms)");

    // Within throttle interval (200ms + 40ms < 280ms): suppressed.
    reporter.set_count_at(15, Some(100), start + Duration::from_millis(240));
    assert!(stderr.take_bytes().is_empty());

    // Past throttle interval: renders updated count.
    reporter.set_count_at(50, Some(100), start + Duration::from_millis(300));
    let second = String::from_utf8(stderr.take_bytes()).unwrap();
    assert_eq!(second, "\r\x1b[2Kord: scanning objects... (50/100, 300ms)");

    // Phase transition renders immediately even within throttle interval.
    reporter.phase_at(
        "packing objects...",
        None,
        start + Duration::from_millis(320),
    );
    let third = String::from_utf8(stderr.take_bytes()).unwrap();
    assert_eq!(third, "\r\x1b[2Kord: packing objects... (320ms)");

    // Finish clears the active transient line cleanly.
    reporter.finish();
    let cleared = String::from_utf8(stderr.take_bytes()).unwrap();
    assert_eq!(cleared, "\r\x1b[2K");
}

#[test]
fn drop_clears_active_line_on_early_return_and_clear_is_idempotent() {
    let mut env = EnvGuard::new();
    env.remove("NO_COLOR");
    env.remove("TERM");

    let (ctx, _stdout, stderr) = buffered_context(Presentation::plain());
    let start = Instant::now();
    {
        let mut reporter = ProgressReporter::with_hooks(
            &ctx,
            true,
            || VtEnableResult::Enabled,
            start,
            Duration::from_millis(150),
            Duration::from_millis(80),
        );
        reporter.phase_at(
            "verifying signatures...",
            None,
            start + Duration::from_millis(200),
        );
        let rendered = String::from_utf8(stderr.take_bytes()).unwrap();
        assert_eq!(rendered, "\r\x1b[2Kord: verifying signatures... (200ms)");

        // Explicit clear before emitting a warning, then another clear is a no-op.
        reporter.clear();
        assert_eq!(String::from_utf8(stderr.take_bytes()).unwrap(), "\r\x1b[2K");
        reporter.clear();
        assert!(stderr.take_bytes().is_empty());

        // Render a second phase and let Drop clear it without calling finish().
        reporter.phase_at(
            "verifying objects...",
            Some((3, None)),
            start + Duration::from_millis(1_400),
        );
        let rendered2 = String::from_utf8(stderr.take_bytes()).unwrap();
        assert_eq!(rendered2, "\r\x1b[2Kord: verifying objects... (3, 1.4s)");
    }
    assert_eq!(String::from_utf8(stderr.take_bytes()).unwrap(), "\r\x1b[2K");
}

#[test]
fn no_color_term_dumb_and_vt_failure_fall_back_to_plain_non_ansi_lines() {
    let mut env = EnvGuard::new();
    let start = Instant::now();

    // 1. NO_COLOR=1 -> Plain milestone lines with zero 0x1b bytes.
    env.set("NO_COLOR", "1");
    env.remove("TERM");
    let (ctx, _stdout, stderr) = buffered_context(Presentation::plain());
    let mut reporter = ProgressReporter::with_hooks(
        &ctx,
        true,
        || VtEnableResult::Enabled,
        start,
        Duration::from_millis(150),
        Duration::from_millis(80),
    );
    reporter.phase_at(
        "verifying objects...",
        Some((1, Some(10))),
        start + Duration::from_millis(200),
    );
    // Repeated count updates in the same phase do not spam dumb/plain terminals.
    reporter.set_count_at(5, Some(10), start + Duration::from_millis(500));
    reporter.phase_at(
        "verifying git bridge...",
        None,
        start + Duration::from_millis(1_200),
    );
    reporter.finish();
    let out = String::from_utf8(stderr.take_bytes()).unwrap();
    assert!(
        !out.contains('\x1b'),
        "NO_COLOR must not emit ANSI escapes: {out:?}"
    );
    assert!(
        !out.contains('\r'),
        "Plain fallback must not emit CR overwrites: {out:?}"
    );
    assert_eq!(
        out,
        "ord: verifying objects... (1/10, 200ms)\nord: verifying git bridge... (1.2s)\n"
    );

    // 2. Empty NO_COLOR does NOT disable ANSI.
    env.set("NO_COLOR", "");
    let (ctx_empty_nc, _stdout, stderr_empty_nc) = buffered_context(Presentation::plain());
    let mut reporter_empty_nc = ProgressReporter::with_hooks(
        &ctx_empty_nc,
        true,
        || VtEnableResult::Enabled,
        start,
        Duration::from_millis(150),
        Duration::from_millis(80),
    );
    reporter_empty_nc.phase_at("packing...", None, start + Duration::from_millis(200));
    reporter_empty_nc.finish();
    let out_empty_nc = String::from_utf8(stderr_empty_nc.take_bytes()).unwrap();
    assert!(out_empty_nc.contains("\r\x1b[2K"));

    // 3. TERM=dumb -> Plain fallback with zero 0x1b bytes.
    env.remove("NO_COLOR");
    env.set("TERM", "dumb");
    let (ctx_dumb, _stdout, stderr_dumb) = buffered_context(Presentation::plain());
    let mut reporter_dumb = ProgressReporter::with_hooks(
        &ctx_dumb,
        true,
        || VtEnableResult::Enabled,
        start,
        Duration::from_millis(150),
        Duration::from_millis(80),
    );
    reporter_dumb.phase_at("syncing...", None, start + Duration::from_millis(250));
    reporter_dumb.finish();
    let out_dumb = String::from_utf8(stderr_dumb.take_bytes()).unwrap();
    assert!(!out_dumb.contains('\x1b'));
    assert_eq!(out_dumb, "ord: syncing... (250ms)\n");

    // 4. Win32 stderr VT enablement failure -> Plain fallback with zero 0x1b bytes.
    env.remove("TERM");
    let (ctx_vt_fail, _stdout, stderr_vt_fail) = buffered_context(Presentation::plain());
    let mut reporter_vt_fail = ProgressReporter::with_hooks(
        &ctx_vt_fail,
        true,
        || VtEnableResult::Failed,
        start,
        Duration::from_millis(150),
        Duration::from_millis(80),
    );
    reporter_vt_fail.phase_at(
        "pulling policy...",
        None,
        start + Duration::from_millis(300),
    );
    reporter_vt_fail.finish();
    let out_vt_fail = String::from_utf8(stderr_vt_fail.take_bytes()).unwrap();
    assert!(!out_vt_fail.contains('\x1b'));
    assert_eq!(out_vt_fail, "ord: pulling policy... (300ms)\n");
}

#[test]
fn phase_labels_escape_untrusted_control_sequences() {
    let mut env = EnvGuard::new();
    env.remove("NO_COLOR");
    env.remove("TERM");

    let (ctx, _stdout, stderr) = buffered_context(Presentation::plain());
    let start = Instant::now();
    let mut reporter = ProgressReporter::with_hooks(
        &ctx,
        true,
        || VtEnableResult::Enabled,
        start,
        Duration::from_millis(150),
        Duration::from_millis(80),
    );
    reporter.phase_at(
        "branch \x1b[31mred\nline",
        None,
        start + Duration::from_millis(200),
    );
    let rendered = String::from_utf8(stderr.take_bytes()).unwrap();
    // Only the leading ANSI_CLEAR_LINE escape is present; the injected ESC and newline are escaped.
    let body = rendered.strip_prefix(ANSI_CLEAR_LINE).unwrap();
    assert!(
        !body.contains('\x1b'),
        "injected ESC must be escaped: {body:?}"
    );
    assert!(
        !body.contains('\n'),
        "injected newline must be escaped: {body:?}"
    );
    reporter.finish();
}
