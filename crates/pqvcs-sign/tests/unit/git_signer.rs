#[cfg(debug_assertions)]
use std::sync::{Arc, Mutex};

use pqvcs_sign::git_signer::{armor_signature, dearmor_signature, PGP_BEGIN, PGP_END};
#[cfg(debug_assertions)]
use pqvcs_sign::git_signer::StatusSink;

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

#[cfg(debug_assertions)]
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

#[cfg(debug_assertions)]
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

#[cfg(debug_assertions)]
#[test]
fn status_sink_none_discards_without_buffering() {
    let mut sink = StatusSink::open(None).unwrap();
    sink.write_line("[GNUPG:] NEWSIG");
    assert!(sink.is_buffer_empty());
    sink.flush();
}
