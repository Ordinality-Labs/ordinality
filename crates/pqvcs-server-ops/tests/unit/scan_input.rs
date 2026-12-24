use pqvcs_server_ops::scan_input::{
    covering_window, detect_coverage, logical_input, plan_windows, reconstruct, Coverage,
    ScanInputError, ScanInputErrorKind, Window, MAX_LOGICAL_BYTES,
};

fn to_u64(n: usize) -> u64 {
    u64::try_from(n).unwrap()
}

fn scan_err(kind: ScanInputErrorKind, position: u64) -> ScanInputError {
    ScanInputError { kind, position }
}

#[test]
fn reconstruct_joins_chunks_and_bounds_total() {
    assert_eq!(reconstruct(&[b"ab", b"", b"cd"]), Ok(b"abcd".to_vec()));
    let big = vec![0u8; MAX_LOGICAL_BYTES];
    let err = reconstruct(&[&big, b"x"]).unwrap_err();
    assert_eq!(err.kind, ScanInputErrorKind::TooLarge);
    assert_eq!(err.position, to_u64(MAX_LOGICAL_BYTES + 1));
}

#[test]
fn coverage_is_declared_by_bom_utf8_or_binary() {
    assert_eq!(detect_coverage(b"hello"), Coverage::Utf8);
    assert_eq!(detect_coverage(&[0xff, 0xfe, b'a', 0]), Coverage::Utf16Le);
    assert_eq!(detect_coverage(&[0xfe, 0xff, 0, b'a']), Coverage::Utf16Be);
    assert_eq!(detect_coverage(b"a\0b"), Coverage::Binary);
    assert_eq!(detect_coverage(&[0xc3, 0x28]), Coverage::Binary);
}

#[test]
fn utf16_is_transcoded_and_malformed_utf16_is_refused() {
    let le = [0xff, 0xfe, b'k', 0, b'e', 0, 0x3d, 0xd8, 0x00, 0xde];
    let input = logical_input(&le).unwrap();
    assert_eq!(input.coverage(), Coverage::Utf16Le);
    assert_eq!(input.bytes(), "ke\u{1f600}".as_bytes());
    let be = [0xfe, 0xff, 0, b'k'];
    assert_eq!(logical_input(&be).unwrap().bytes(), b"k");

    let odd = [0xff, 0xfe, b'k'];
    assert_eq!(
        logical_input(&odd).unwrap_err(),
        scan_err(ScanInputErrorKind::Utf16OddLength, 3)
    );
    // Lone high surrogate after one good unit: byte offset 4.
    let lone = [0xff, 0xfe, b'k', 0, 0x3d, 0xd8];
    assert_eq!(
        logical_input(&lone).unwrap_err(),
        scan_err(ScanInputErrorKind::Utf16Unpaired, 4)
    );
}

#[test]
fn binary_is_scanned_raw() {
    let raw = [0u8, 1, 2, 0xff];
    let input = logical_input(&raw).unwrap();
    assert_eq!(input.coverage(), Coverage::Binary);
    assert_eq!(input.bytes(), &raw);
}

#[test]
fn debug_shows_no_bytes() {
    let input = logical_input(b"AKIASECRETSECRETSECRET").unwrap();
    let text = format!("{input:?}");
    assert!(!text.contains("SECRET"));
    assert!(text.contains("len"));
}

#[test]
fn plan_refuses_bad_parameters() {
    let k = |r: Result<Vec<Window>, ScanInputError>| r.unwrap_err();
    assert_eq!(
        k(plan_windows(10, 0, 0)).kind,
        ScanInputErrorKind::EmptyWindow
    );
    assert_eq!(
        k(plan_windows(10, 8192, 4097)),
        scan_err(ScanInputErrorKind::OverlapTooLarge, 4097)
    );
    assert_eq!(
        k(plan_windows(10, 4, 4)),
        scan_err(ScanInputErrorKind::OverlapNotBelowWindow, 4)
    );
    assert_eq!(
        k(plan_windows(MAX_LOGICAL_BYTES, 2, 1)).kind,
        ScanInputErrorKind::TooManyWindows
    );
    assert_eq!(plan_windows(0, 4, 1), Ok(Vec::new()));
}

#[test]
fn plan_overlaps_by_exactly_the_overlap() {
    let w = plan_windows(10, 4, 1).unwrap();
    let starts: Vec<_> = w.iter().map(|x| (x.start, x.end)).collect();
    assert_eq!(starts, [(0, 4), (3, 7), (6, 10)]);
}

/// Exhaustive split-boundary oracle: every span of at most `overlap` bytes
/// lies wholly inside a window; one byte longer is refused by position.
#[test]
fn boundary_oracle_covers_every_span_within_overlap() {
    for len in 0usize..40 {
        for window in 2usize..9 {
            for overlap in 0u64..to_u64(window) {
                let plan = plan_windows(len, window, overlap).unwrap();
                let max = usize::try_from(overlap).unwrap();
                for span in 0..=max.min(len) {
                    for start in 0..=len.saturating_sub(span) {
                        if span == 0 && start == len {
                            continue;
                        }
                        let idx =
                            covering_window(&plan, overlap, start, span).unwrap_or_else(|e| {
                                panic!("{len}/{window}/{overlap}/{start}/{span}: {e}")
                            });
                        let w = plan[idx];
                        assert!(w.start <= start && start + span <= w.end);
                    }
                }
                assert_eq!(
                    covering_window(&plan, overlap, 0, max + 1),
                    Err(scan_err(ScanInputErrorKind::SpanExceedsOverlap, overlap))
                );
            }
        }
    }
}

#[test]
fn oracle_reports_out_of_range_span_position() {
    let plan = plan_windows(10, 4, 1).unwrap();
    assert_eq!(
        covering_window(&plan, 1, 10, 1),
        Err(scan_err(ScanInputErrorKind::SpanOutOfRange, 10))
    );
}
