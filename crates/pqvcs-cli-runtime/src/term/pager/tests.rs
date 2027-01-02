use super::*;

#[test]
fn paged_writer_streams_to_buffer_and_respects_quiet() {
    let buf = OutputBuffer::new();
    let mut writer = PagedWriter::buffered(buf.clone());
    assert!(writer.write_chunk("line 1\n").unwrap());
    assert!(writer.write_chunk("").unwrap());
    assert!(writer.write_chunk("line 2\n").unwrap());
    writer.finish().unwrap();
    assert_eq!(
        String::from_utf8(buf.take_bytes()).unwrap(),
        "line 1\nline 2\n"
    );

    let mut quiet = PagedWriter::quiet();
    assert!(!quiet.write_chunk("ignored\n").unwrap());
    quiet.finish().unwrap();
}

#[cfg(unix)]
#[test]
fn paged_writer_handles_early_pager_exit_as_clean_broken_pipe() {
    let presentation = Presentation {
        pager: true,
        ..Presentation::plain()
    };
    // `true` exits immediately without reading stdin, triggering BrokenPipe
    // once the pipe buffer fills or closes.
    let mut writer = PagedWriter::stdout_or_pager(presentation, Some("true"));
    let chunk = "x".repeat(4096);
    let mut stopped = false;
    for _ in 0..256 {
        if !writer.write_chunk(&chunk).unwrap() {
            stopped = true;
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(1));
    }
    assert!(stopped, "expected BrokenPipe to stop streaming cleanly");
    writer.finish().unwrap();
}

#[test]
fn paged_writer_does_not_spawn_pager_when_no_chunks_written() {
    let presentation = Presentation {
        pager: true,
        ..Presentation::plain()
    };
    let writer = PagedWriter::stdout_or_pager(presentation, Some("/nonexistent-ord-pager-binary"));
    assert!(matches!(writer.target, PagedTarget::PendingPager { .. }));
    writer.finish().unwrap();
}

#[test]
fn paged_writer_defers_pager_resolution_until_first_non_empty_write() {
    let presentation = Presentation {
        pager: true,
        ..Presentation::plain()
    };

    // Even when resolution would return None (`configured_pager = "never"`),
    // construction defers resolution and empty writes do not trigger it.
    let mut env = crate::env::EnvGuard::new();
    env.remove("ORD_PAGER");
    env.remove("PAGER");
    let mut writer = PagedWriter::stdout_or_pager(presentation, Some("never"));
    assert!(matches!(
        writer.target,
        PagedTarget::PendingPager {
            configured_pager: Some(ref pager)
        } if pager == "never"
    ));
    writer.write_str("").unwrap();
    assert!(writer.write_chunk("").unwrap());
    assert!(matches!(writer.target, PagedTarget::PendingPager { .. }));

    // First non-empty write triggers resolution and falls back cleanly to
    // direct stdout when resolution returns None.
    writer.write_str("hello\n").unwrap();
    assert!(matches!(
        writer.target,
        PagedTarget::DirectStdoutUnbuffered { written: true }
    ));
    writer.finish().unwrap();

    // Mutating ORD_PAGER after construction (before the first non-empty write)
    // is observed on the first non-empty write, proving resolution is deferred.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let dir = crate::ops::test_support::TestDir::new();
        let capture = dir.0.join("deferred-pager-out.txt");
        let pager = dir.0.join("capture-pager");
        std::fs::write(
            &pager,
            format!("#!/bin/sh\ncat > \"{}\"\n", capture.display()),
        )
        .unwrap();
        std::fs::set_permissions(&pager, std::fs::Permissions::from_mode(0o755)).unwrap();

        env.set("ORD_PAGER", "");
        let mut deferred = PagedWriter::stdout_or_pager(presentation, None);
        assert!(matches!(deferred.target, PagedTarget::PendingPager { .. }));
        deferred.write_str("").unwrap();
        assert!(matches!(deferred.target, PagedTarget::PendingPager { .. }));

        env.set("ORD_PAGER", pager.as_os_str());
        deferred.write_str("deferred-output\n").unwrap();
        assert!(matches!(deferred.target, PagedTarget::Pager { .. }));
        deferred.finish().unwrap();
        assert_eq!(
            std::fs::read_to_string(&capture).unwrap(),
            "deferred-output\n"
        );
    }
}

#[test]
fn paged_writer_avoids_bufwriter_allocation_for_unpaged_and_single_write() {
    let mut writer = PagedWriter::stdout_or_pager(Presentation::plain(), None);
    assert!(matches!(
        writer.target,
        PagedTarget::DirectStdoutUnbuffered { written: false }
    ));

    // Empty write leaves writer untouched and unallocated.
    writer.write_str("").unwrap();
    assert!(matches!(
        writer.target,
        PagedTarget::DirectStdoutUnbuffered { written: false }
    ));

    // write_chunk flushes directly without promoting to a 64 KiB BufWriter.
    assert!(writer.write_chunk("chunk 1\n").unwrap());
    assert!(matches!(
        writer.target,
        PagedTarget::DirectStdoutUnbuffered { written: false }
    ));

    // First write_str stays unbuffered for single-write callers.
    writer.write_str("first\n").unwrap();
    assert!(matches!(
        writer.target,
        PagedTarget::DirectStdoutUnbuffered { written: true }
    ));

    // Second write_str promotes to the 64 KiB BufWriter for multi-chunk streaming.
    writer.write_str("second\n").unwrap();
    assert!(matches!(writer.target, PagedTarget::DirectStdout(_)));

    writer.finish().unwrap();
}

#[test]
fn print_direct_to_writes_complete_output_and_handles_broken_pipe() {
    struct FailingWriter {
        write_err: Option<io::ErrorKind>,
        flush_err: Option<io::ErrorKind>,
    }

    impl Write for FailingWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if let Some(kind) = self.write_err {
                return Err(io::Error::new(kind, "injected write error"));
            }
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            if let Some(kind) = self.flush_err {
                return Err(io::Error::new(kind, "injected flush error"));
            }
            Ok(())
        }
    }

    let mut out = Vec::new();
    print_direct_to(&mut out, "hello\nworld\n").unwrap();
    assert_eq!(out, b"hello\nworld\n");

    let mut broken_write = FailingWriter {
        write_err: Some(io::ErrorKind::BrokenPipe),
        flush_err: None,
    };
    print_direct_to(&mut broken_write, "ignored on broken pipe\n").unwrap();

    let mut broken_flush = FailingWriter {
        write_err: None,
        flush_err: Some(io::ErrorKind::BrokenPipe),
    };
    print_direct_to(&mut broken_flush, "ignored on broken flush\n").unwrap();

    let mut real_err = FailingWriter {
        write_err: Some(io::ErrorKind::PermissionDenied),
        flush_err: None,
    };
    let err = print_direct_to(&mut real_err, "should fail\n").unwrap_err();
    match err {
        CliError::Io { path, source } => {
            assert_eq!(path, PathBuf::from("standard output"));
            assert_eq!(source.kind(), io::ErrorKind::PermissionDenied);
        }
        other => panic!("expected CliError::Io, got {other:?}"),
    }
}
