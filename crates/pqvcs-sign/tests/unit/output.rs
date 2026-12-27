#[cfg(debug_assertions)]
use std::io::{self, Write};
#[cfg(debug_assertions)]
use std::sync::{Arc, Mutex};

#[cfg(debug_assertions)]
use pqvcs_sign::output::{is_closed_stdout, BatchOut, TestWriter, BATCH_FLUSH_THRESHOLD};

#[cfg(debug_assertions)]
#[derive(Default)]
struct RecordingWriter {
    chunks: Vec<Vec<u8>>,
    fail_with: Option<io::ErrorKind>,
}

#[cfg(debug_assertions)]
impl RecordingWriter {
    fn combined(&self) -> String {
        let bytes: Vec<u8> = self.chunks.iter().flatten().copied().collect();
        String::from_utf8(bytes).expect("recorded output should be utf-8")
    }
}

#[cfg(debug_assertions)]
struct SharedWriter(Arc<Mutex<RecordingWriter>>);

#[cfg(debug_assertions)]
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

#[cfg(debug_assertions)]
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

#[cfg(debug_assertions)]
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

#[cfg(debug_assertions)]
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

#[cfg(debug_assertions)]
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

#[cfg(debug_assertions)]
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
