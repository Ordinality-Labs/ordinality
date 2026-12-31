use std::time::{Duration, Instant};

use super::{ChunkedDecoder, ChunkedError, ChunkedStep};

#[test]
fn decodes_empty_and_multi_chunk_bodies_with_extensions_and_trailers() {
    let mut empty = ChunkedDecoder::new(0, 16);
    assert_eq!(
        empty.push(b"0\r\n\r\n"),
        Ok(ChunkedStep::Complete {
            consumed: 5,
            trailing_bytes: 0,
        })
    );
    assert!(empty.is_complete());
    assert!(!empty.has_trailing_bytes());
    assert_eq!(empty.finish(), Ok(Vec::new()));

    let wire = b"4;ext=foo;bar=\"baz\"\r\nRust\r\nA \r\n0123456789\r\n0;final=1\r\nX-Checksum: abc\r\nX-Trace: 42\r\n\r\n";
    let mut decoder = ChunkedDecoder::new(64, 256);
    assert_eq!(
        decoder.push(wire),
        Ok(ChunkedStep::Complete {
            consumed: wire.len(),
            trailing_bytes: 0,
        })
    );
    assert_eq!(decoder.decoded_len(), 14);
    assert_eq!(decoder.wire_bytes(), wire.len());
    assert!(!decoder.has_trailing_bytes());
    assert_eq!(decoder.finish(), Ok(b"Rust0123456789".to_vec()));
}

#[test]
fn handles_one_byte_split_reads_across_every_framing_boundary() {
    let wire = b"5;ext=1\r\nHello\r\n6\r\n World\r\n0;last=yes\r\nX-One: 1\r\nX-Two: 2\r\n\r\n";
    let mut decoder = ChunkedDecoder::new(64, 256);

    for (idx, byte) in wire.iter().enumerate() {
        let step = decoder
            .push(std::slice::from_ref(byte))
            .expect("valid byte");
        if idx + 1 < wire.len() {
            assert_eq!(step, ChunkedStep::NeedMore);
        } else {
            assert_eq!(
                step,
                ChunkedStep::Complete {
                    consumed: 1,
                    trailing_bytes: 0,
                }
            );
        }
    }
    assert!(decoder.is_complete());
    assert!(!decoder.has_trailing_bytes());
    assert_eq!(decoder.finish(), Ok(b"Hello World".to_vec()));
}

#[test]
fn reports_trailing_pipelined_bytes_after_final_terminator() {
    let wire = b"3\r\nabc\r\n0\r\n\r\nHTTP/1.1 200 OK\r\n";
    let mut decoder = ChunkedDecoder::new(64, 256);
    assert_eq!(
        decoder.push(wire),
        Ok(ChunkedStep::Complete {
            consumed: 13,
            trailing_bytes: wire.len() - 13,
        })
    );
    assert!(decoder.has_trailing_bytes());
    assert_eq!(decoder.finish(), Ok(b"abc".to_vec()));
}

#[test]
fn rejects_truncated_streams_at_every_state() {
    let cases: &[&[u8]] = &[
        b"",
        b"4",
        b"4\r",
        b"4\r\nab",
        b"4\r\nabcd",
        b"4\r\nabcd\r",
        b"4\r\nabcd\r\n",
        b"4\r\nabcd\r\n0",
        b"4\r\nabcd\r\n0\r\n",
        b"4\r\nabcd\r\n0\r\nX-Trailer: 1\r\n",
        b"4\r\nabcd\r\n0\r\nX-Trailer: 1\r\n\r",
    ];
    for case in cases {
        let mut decoder = ChunkedDecoder::new(64, 256);
        assert_eq!(
            decoder.push(case),
            Ok(ChunkedStep::NeedMore),
            "case {case:?} should need more data"
        );
        assert_eq!(
            decoder.finish(),
            Err(ChunkedError::Truncated),
            "case {case:?} should fail with Truncated"
        );
    }
}

#[test]
fn rejects_malformed_size_headers_hex_and_chunk_terminators() {
    let mut bad_utf8 = ChunkedDecoder::new(64, 256);
    assert_eq!(
        bad_utf8.push(b"\xff\xfe\r\n"),
        Err(ChunkedError::InvalidSizeHeader)
    );

    let mut empty_hex = ChunkedDecoder::new(64, 256);
    assert_eq!(empty_hex.push(b"\r\n"), Err(ChunkedError::EmptyChunkSize));

    let mut empty_before_ext = ChunkedDecoder::new(64, 256);
    assert_eq!(
        empty_before_ext.push(b";ext=1\r\n"),
        Err(ChunkedError::EmptyChunkSize)
    );

    for invalid in [
        b"xyz\r\n".as_slice(),
        b"+4\r\n",
        b"-4\r\n",
        b"4\r\r\n",
        b"ffffffffffffffffffffffff\r\n",
    ] {
        let mut decoder = ChunkedDecoder::new(64, 256);
        assert_eq!(
            decoder.push(invalid),
            Err(ChunkedError::InvalidHexLength),
            "input {invalid:?} should be rejected as InvalidHexLength"
        );
    }

    let mut bad_cr = ChunkedDecoder::new(64, 256);
    assert_eq!(
        bad_cr.push(b"4\r\nabcdXX"),
        Err(ChunkedError::MalformedFraming)
    );

    let mut bad_lf = ChunkedDecoder::new(64, 256);
    assert_eq!(
        bad_lf.push(b"4\r\nabcd\rX"),
        Err(ChunkedError::MalformedFraming)
    );
}

#[test]
fn enforces_max_bytes_and_total_wire_budget_incrementally() {
    let mut exact_body = ChunkedDecoder::new(4, 64);
    assert_eq!(
        exact_body.push(b"4\r\nabcd\r\n0\r\n\r\n"),
        Ok(ChunkedStep::Complete {
            consumed: 14,
            trailing_bytes: 0,
        })
    );
    assert_eq!(exact_body.finish(), Ok(b"abcd".to_vec()));

    let mut over_body = ChunkedDecoder::new(4, 64);
    assert_eq!(over_body.push(b"3\r\nabc\r\n"), Ok(ChunkedStep::NeedMore));
    assert_eq!(
        over_body.push(b"2\r\nde\r\n"),
        Err(ChunkedError::BodyTooLarge)
    );

    let mut exact_wire = ChunkedDecoder::new(64, 5);
    assert_eq!(
        exact_wire.push(b"0\r\n\r\n"),
        Ok(ChunkedStep::Complete {
            consumed: 5,
            trailing_bytes: 0,
        })
    );

    let mut over_wire = ChunkedDecoder::new(64, 4);
    assert_eq!(
        over_wire.push(b"0\r\n\r\n"),
        Err(ChunkedError::WireBudgetExceeded)
    );

    // Oversized chunk extension without CRLF must fail immediately once wire budget is exceeded.
    let mut long_ext = ChunkedDecoder::new(64, 32);
    assert_eq!(long_ext.push(b"1;"), Ok(ChunkedStep::NeedMore));
    assert_eq!(
        long_ext.push(&[b'a'; 31]),
        Err(ChunkedError::WireBudgetExceeded)
    );

    // Oversized trailer headers must also respect total_budget.
    let mut long_trailer = ChunkedDecoder::new(64, 24);
    assert_eq!(long_trailer.push(b"0\r\n"), Ok(ChunkedStep::NeedMore));
    assert_eq!(
        long_trailer.push(b"X-Trailer-Header: 1234567890\r\n\r\n"),
        Err(ChunkedError::WireBudgetExceeded)
    );
}

#[test]
fn decodes_16_mib_in_4_kib_reads_in_linear_time() {
    const TOTAL_BODY_BYTES: usize = 16 * 1024 * 1024;
    const CHUNK_PAYLOAD_BYTES: usize = 4096;
    const READ_SLICE_BYTES: usize = 4096;

    let mut wire =
        Vec::with_capacity(TOTAL_BODY_BYTES + (TOTAL_BODY_BYTES / CHUNK_PAYLOAD_BYTES) * 16);
    let mut payload_chunk = [0u8; CHUNK_PAYLOAD_BYTES];
    let mut produced = 0usize;
    let mut chunk_idx = 0u8;
    while produced < TOTAL_BODY_BYTES {
        let len = CHUNK_PAYLOAD_BYTES.min(TOTAL_BODY_BYTES - produced);
        payload_chunk[..len].fill(chunk_idx);
        wire.extend_from_slice(format!("{len:x}\r\n").as_bytes());
        wire.extend_from_slice(&payload_chunk[..len]);
        wire.extend_from_slice(b"\r\n");
        produced += len;
        chunk_idx = chunk_idx.wrapping_add(1);
    }
    wire.extend_from_slice(b"0\r\n\r\n");

    let mut decoder = ChunkedDecoder::new(TOTAL_BODY_BYTES, wire.len());
    let start = Instant::now();
    let mut completed = false;
    for slice in wire.chunks(READ_SLICE_BYTES) {
        match decoder.push(slice).expect("16 MiB chunked decode") {
            ChunkedStep::NeedMore => {}
            ChunkedStep::Complete { trailing_bytes, .. } => {
                assert_eq!(trailing_bytes, 0);
                completed = true;
            }
        }
    }
    let elapsed = start.elapsed();

    assert!(completed, "expected chunked stream to complete");
    assert!(
        elapsed < Duration::from_secs(5),
        "16 MiB incremental chunked decode took {elapsed:?}, expected linear O(N) runtime well under 5s"
    );
    let body = decoder.finish().expect("finish 16 MiB body");
    assert_eq!(body.len(), TOTAL_BODY_BYTES);
    assert_eq!(body[0], 0);
    assert_eq!(body[CHUNK_PAYLOAD_BYTES], 1);
    assert_eq!(body[TOTAL_BODY_BYTES - 1], chunk_idx.wrapping_sub(1));
}
