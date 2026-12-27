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
