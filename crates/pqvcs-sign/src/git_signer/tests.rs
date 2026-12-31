use std::sync::{Arc, Mutex};

use super::{armor_signature, dearmor_signature, read_input_bytes, StatusSink, PGP_BEGIN, PGP_END};
use crate::error::ToolError;

#[test]
fn armor_and_dearmor_round_trip() {
    let raw = vec![0x42u8; 256];
    let armored = armor_signature(&raw);
    assert!(armored.starts_with(PGP_BEGIN));
    assert!(armored.trim_end().ends_with(PGP_END));
    let decoded = dearmor_signature(&armored).unwrap();
    assert_eq!(decoded, raw);
}

#[test]
fn dearmor_rejects_missing_block() {
    assert!(dearmor_signature("not a signature").is_err());
}

#[test]
fn status_sink_batches_lines_in_order_and_flushes_once() {
    let chunks = Arc::new(Mutex::new(Vec::new()));
    let mut sink = StatusSink::with_recorder(Arc::clone(&chunks));
    sink.write_line("[GNUPG:] NEWSIG");
    sink.write_line("[GNUPG:] GOODSIG 0123456789ABCDEF alice");
    sink.write_line("[GNUPG:] VALIDSIG 0123456789ABCDEF 2026-01-01 0 0 4 0 22 10 00");
    sink.write_line("[GNUPG:] TRUST_ULTIMATE 0 pgp");

    assert!(chunks.lock().unwrap().is_empty());

    sink.flush();
    drop(sink);

    let recorded = chunks.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(
        String::from_utf8(recorded[0].clone()).unwrap(),
        "[GNUPG:] NEWSIG\n\
         [GNUPG:] GOODSIG 0123456789ABCDEF alice\n\
         [GNUPG:] VALIDSIG 0123456789ABCDEF 2026-01-01 0 0 4 0 22 10 00\n\
         [GNUPG:] TRUST_ULTIMATE 0 pgp\n"
    );
}

#[test]
fn status_sink_drop_flushes_on_early_return() {
    let chunks = Arc::new(Mutex::new(Vec::new()));
    {
        let mut sink = StatusSink::with_recorder(Arc::clone(&chunks));
        sink.write_line("[GNUPG:] NEWSIG");
        sink.write_line("[GNUPG:] BADSIG 0000000000000000 pqvcs-sign");
        assert!(chunks.lock().unwrap().is_empty());
    }
    let recorded = chunks.lock().unwrap();
    assert_eq!(recorded.len(), 1);
    assert_eq!(
        String::from_utf8(recorded[0].clone()).unwrap(),
        "[GNUPG:] NEWSIG\n[GNUPG:] BADSIG 0000000000000000 pqvcs-sign\n"
    );
}

#[test]
fn status_sink_none_discards_without_buffering() {
    let mut sink = StatusSink::open(None).unwrap();
    sink.write_line("[GNUPG:] NEWSIG");
    assert!(sink.buf.is_empty());
    sink.flush();
}

#[test]
fn read_input_bytes_handles_empty_exact_oversized_and_preallocates_sig_sized_file() {
    let dir = std::env::temp_dir().join(format!(
        "pqvcs-git-signer-read-input-test-{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&dir).unwrap();

    // Empty file succeeds with 0 cap.
    let empty_path = dir.join("empty.txt");
    std::fs::write(&empty_path, b"").unwrap();
    let empty = read_input_bytes(Some(&empty_path), 0).unwrap();
    assert!(empty.is_empty());

    // Exact-limit 10,666-byte signature file succeeds with exact len + 1 capacity
    // (10,667 bytes — fails if metadata preallocation is removed, which would grow
    // exponentially to 16,384 bytes).
    let sig_path = dir.join("commit.sig");
    let sig_payload = vec![b'S'; 10_666];
    std::fs::write(&sig_path, &sig_payload).unwrap();
    let bytes = read_input_bytes(Some(&sig_path), 10_666).unwrap();
    assert_eq!(bytes, sig_payload);
    assert_eq!(
        bytes.capacity(),
        sig_payload.len() + 1,
        "expected exact len + 1 preallocation without exponential Vec growth"
    );

    // Oversized by 1 byte returns ToolError::GitSigner with the size-limit message.
    let err = read_input_bytes(Some(&sig_path), 10_665).unwrap_err();
    match err {
        ToolError::GitSigner(msg) => {
            assert!(
                msg.contains("input exceeds maximum size of 10665 bytes"),
                "unexpected error message: {msg}"
            );
        }
        other => panic!("expected ToolError::GitSigner, got {other:?}"),
    }

    let _ = std::fs::remove_dir_all(&dir);
}
