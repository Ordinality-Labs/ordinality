use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::sync::{Arc, Mutex};

use super::{
    io, is_closed_stdout, BatchOut, OutputFormat, OutputMode, StreamColor, TestWriter, Write,
    BATCH_FLUSH_THRESHOLD,
};
use crate::style::ColorChoice;

#[derive(Default)]
struct RecordingWriter {
    chunks: Vec<Vec<u8>>,
    fail_with: Option<io::ErrorKind>,
}

impl RecordingWriter {
    fn combined(&self) -> String {
        let bytes: Vec<u8> = self.chunks.iter().flatten().copied().collect();
        String::from_utf8(bytes).expect("recorded output should be utf-8")
    }
}

struct SharedWriter(Arc<Mutex<RecordingWriter>>);

impl Write for SharedWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let mut guard = self.0.lock().expect("recording writer mutex poisoned");
        if let Some(kind) = guard.fail_with {
            return Err(io::Error::new(kind, "simulated write failure"));
        }
        guard.chunks.push(buf.to_vec());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn make_batch_out(fail_with: Option<io::ErrorKind>) -> (BatchOut, Arc<Mutex<RecordingWriter>>) {
    let state = Arc::new(Mutex::new(RecordingWriter {
        chunks: Vec::new(),
        fail_with,
    }));
    let writer = TestWriter(Arc::new(Mutex::new(Box::new(SharedWriter(Arc::clone(
        &state,
    ))))));
    (BatchOut::with_writer(writer), state)
}

#[test]
fn batch_out_coalesces_lines_and_flushes_on_finish() {
    let (mut out, state) = make_batch_out(None);
    out.line(format_args!("alpha {}", 1));
    out.line(format_args!("beta {}", 2));
    out.line(format_args!("gamma {}", 3));

    // Below 8 KiB threshold, nothing has been written yet.
    assert!(state.lock().unwrap().chunks.is_empty());

    out.finish().expect("finish should succeed");
    let guard = state.lock().unwrap();
    assert_eq!(guard.chunks.len(), 1);
    assert_eq!(guard.combined(), "alpha 1\nbeta 2\ngamma 3\n");
}

#[test]
fn batch_out_flushes_when_reaching_threshold() {
    let (mut out, state) = make_batch_out(None);
    let payload = "x".repeat(4096);
    out.line(format_args!("{payload}"));
    assert!(state.lock().unwrap().chunks.is_empty());

    out.line(format_args!("{payload}"));
    // 2 * (4096 + 1) >= 8192 triggers an automatic flush.
    assert_eq!(state.lock().unwrap().chunks.len(), 1);

    out.line(format_args!("tail"));
    out.finish().expect("finish should succeed");
    let guard = state.lock().unwrap();
    assert_eq!(guard.chunks.len(), 2);
    assert_eq!(guard.combined(), format!("{payload}\n{payload}\ntail\n"));
}

#[test]
fn batch_out_drop_flushes_partial_batch_without_finish() {
    let (mut out, state) = make_batch_out(None);
    out.line(format_args!("verified a.bin"));
    out.line(format_args!("verified b.bin"));
    assert!(state.lock().unwrap().chunks.is_empty());

    drop(out);
    let guard = state.lock().unwrap();
    assert_eq!(guard.chunks.len(), 1);
    assert_eq!(guard.combined(), "verified a.bin\nverified b.bin\n");
}

#[test]
fn batch_out_preserves_broken_pipe_and_stops_writing() {
    let (mut out, state) = make_batch_out(Some(io::ErrorKind::BrokenPipe));
    let large = "y".repeat(BATCH_FLUSH_THRESHOLD);
    out.line(format_args!("{large}"));
    // Subsequent lines after the first failed flush are ignored.
    out.line(format_args!("ignored after broken pipe"));

    let err = out.finish().expect_err("expected BrokenPipe error");
    assert!(is_closed_stdout(&err));
    assert!(state.lock().unwrap().chunks.is_empty());
}

#[test]
fn output_mode_resolve_defers_auto_and_disables_quiet_stdout() {
    let auto_human = OutputMode::resolve(false, false, ColorChoice::Auto);
    assert_eq!(auto_human.format(), OutputFormat::Human);
    assert_eq!(auto_human.stdout_color, StreamColor::Auto);
    assert_eq!(auto_human.stderr_color, StreamColor::Auto);

    let auto_quiet = OutputMode::resolve(false, true, ColorChoice::Auto);
    assert_eq!(auto_quiet.format(), OutputFormat::Quiet);
    assert_eq!(auto_quiet.stdout_color, StreamColor::Disabled);
    assert_eq!(auto_quiet.stderr_color, StreamColor::Auto);
    assert!(!auto_quiet.stdout_style().is_enabled());

    assert_eq!(
        OutputMode::resolve(true, false, ColorChoice::Always),
        OutputMode::JSON
    );
    assert_eq!(
        OutputMode::resolve(false, false, ColorChoice::Always),
        OutputMode::human(true, true)
    );
    assert_eq!(
        OutputMode::resolve(false, false, ColorChoice::Never),
        OutputMode::HUMAN
    );
    assert_eq!(
        OutputMode::resolve(false, true, ColorChoice::Always),
        OutputMode::quiet(true)
    );
    assert_eq!(
        OutputMode::resolve(false, true, ColorChoice::Never),
        OutputMode::QUIET
    );
}

#[test]
fn resolve_with_env_and_tty_skips_stdout_probe_in_quiet_mode() {
    let env_counts: RefCell<BTreeMap<String, usize>> = RefCell::new(BTreeMap::new());
    let mut stdout_probed = false;
    let mut stderr_probed = false;

    let mode = OutputMode::resolve_with_env_and_tty(
        false,
        true,
        ColorChoice::Auto,
        |name| {
            *env_counts.borrow_mut().entry(name.to_owned()).or_insert(0) += 1;
            None
        },
        || {
            stdout_probed = true;
            true
        },
        || {
            stderr_probed = true;
            true
        },
    );

    assert_eq!(mode, OutputMode::quiet(true));
    assert!(!mode.stdout_style().is_enabled());
    assert!(mode.stderr_style().is_enabled());
    assert!(!stdout_probed, "quiet mode must not probe stdout TTY");
    assert!(stderr_probed, "quiet mode should probe stderr TTY");
    for (var, count) in env_counts.borrow().iter() {
        assert_eq!(*count, 1, "expected single env lookup for {var}");
    }
}

#[test]
fn resolve_with_env_and_tty_skips_probes_when_flags_or_env_decide() {
    for (json, quiet, choice, pairs, expected) in [
        (true, false, ColorChoice::Auto, &[][..], OutputMode::JSON),
        (false, false, ColorChoice::Never, &[][..], OutputMode::HUMAN),
        (
            false,
            false,
            ColorChoice::Always,
            &[][..],
            OutputMode::human(true, true),
        ),
        (
            false,
            false,
            ColorChoice::Auto,
            &[("NO_COLOR", "1")][..],
            OutputMode::HUMAN,
        ),
        (
            false,
            true,
            ColorChoice::Auto,
            &[("CLICOLOR_FORCE", "1")][..],
            OutputMode::quiet(true),
        ),
    ] {
        let mut stdout_probed = false;
        let mut stderr_probed = false;
        let mode = OutputMode::resolve_with_env_and_tty(
            json,
            quiet,
            choice,
            |key| {
                pairs
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, v)| OsString::from(v))
            },
            || {
                stdout_probed = true;
                true
            },
            || {
                stderr_probed = true;
                true
            },
        );
        assert_eq!(mode, expected);
        assert!(!stdout_probed);
        assert!(!stderr_probed);
    }
}
