use pqvcs_server_foundation::time::TimeIntervalMs;

use pqvcs_server_ops_core::bound_time::{
    bracket, check_batch_stamps, check_no_rollback, seconds_to_ms, widen, BoundTimeError,
    Containment, Window, WindowRule,
};

fn iv(l: u64, u: u64) -> TimeIntervalMs {
    TimeIntervalMs::new(l, u).unwrap()
}
fn v2() -> Window {
    Window::new(Some(100), Some(200), WindowRule::HalfOpenV2).unwrap()
}
fn legacy() -> Window {
    Window::new(Some(100), Some(200), WindowRule::LegacyInclusive).unwrap()
}

// V01-V20 containment cases: (name, window, L, U, expected).
#[test]
fn v01_to_v20_containment_cases() {
    use Containment::{After, Before, Contained, Indeterminate};
    let cases: [(&str, Window, u64, u64, Containment); 20] = [
        ("V01 v2 inside", v2(), 120, 150, Contained),
        ("V02 v2 L==a", v2(), 100, 150, Contained),
        ("V03 v2 U==b-1", v2(), 150, 199, Contained),
        ("V04 v2 U==b overlaps", v2(), 150, 200, Indeterminate),
        ("V05 v2 L==b after", v2(), 200, 210, After),
        ("V06 v2 U<a before", v2(), 10, 99, Before),
        ("V07 v2 U==a overlaps", v2(), 50, 100, Indeterminate),
        ("V08 v2 straddles start", v2(), 90, 120, Indeterminate),
        ("V09 v2 straddles end", v2(), 190, 210, Indeterminate),
        ("V10 v2 covers window", v2(), 50, 250, Indeterminate),
        ("V11 v2 point inside", v2(), 150, 150, Contained),
        ("V12 v2 point at b", v2(), 200, 200, After),
        ("V13 legacy inside", legacy(), 120, 150, Contained),
        ("V14 legacy U==b ok", legacy(), 150, 200, Contained),
        ("V15 legacy L==b ok", legacy(), 200, 200, Contained),
        ("V16 legacy L>b after", legacy(), 201, 210, After),
        (
            "V17 legacy straddles end",
            legacy(),
            190,
            201,
            Indeterminate,
        ),
        ("V18 legacy U<a before", legacy(), 10, 99, Before),
        ("V19 legacy L==a", legacy(), 100, 100, Contained),
        (
            "V20 legacy straddles start",
            legacy(),
            90,
            100,
            Indeterminate,
        ),
    ];
    for (name, w, l, u, want) in cases {
        assert_eq!(w.classify(iv(l, u)), want, "{name}");
    }
}

#[test]
fn require_maps_outcomes_to_errors() {
    assert_eq!(v2().require(iv(120, 150)), Ok(()));
    assert_eq!(
        v2().require(iv(150, 200)),
        Err(BoundTimeError::TimeIndeterminate)
    );
    assert_eq!(v2().require(iv(250, 260)), Err(BoundTimeError::AfterWindow));
    assert_eq!(v2().require(iv(1, 2)), Err(BoundTimeError::BeforeWindow));
}

#[test]
fn window_fails_closed_on_missing_or_reversed() {
    let r = WindowRule::HalfOpenV2;
    assert_eq!(
        Window::new(None, Some(5), r),
        Err(BoundTimeError::MissingBound)
    );
    assert_eq!(
        Window::new(Some(5), None, r),
        Err(BoundTimeError::MissingBound)
    );
    assert_eq!(
        Window::new(Some(5), Some(5), r),
        Err(BoundTimeError::ReversedBound)
    );
    assert_eq!(
        Window::new(Some(6), Some(5), r),
        Err(BoundTimeError::ReversedBound)
    );
    assert!(Window::new(Some(5), Some(5), WindowRule::LegacyInclusive).is_ok());
}

#[test]
fn bracket_and_rollback() {
    assert_eq!(bracket(5, 5).unwrap(), iv(5, 5));
    assert_eq!(bracket(6, 5), Err(BoundTimeError::Rollback));
    assert_eq!(check_no_rollback(10, 10), Ok(()));
    assert_eq!(check_no_rollback(10, 9), Err(BoundTimeError::Rollback));
}

#[test]
fn checked_conversion_and_widen() {
    assert_eq!(seconds_to_ms(2), Ok(2000));
    assert_eq!(seconds_to_ms(u64::MAX), Err(BoundTimeError::Overflow));
    assert_eq!(widen(iv(5, 10), 7).unwrap(), iv(0, 17));
    assert_eq!(widen(iv(5, u64::MAX), 1), Err(BoundTimeError::Overflow));
}

#[test]
fn batch_stamps_ordered_and_bracketed() {
    assert_eq!(
        check_batch_stamps(10, &[10, 12, 12, 20], 20).unwrap(),
        iv(10, 20)
    );
    assert_eq!(
        check_batch_stamps(10, &[9], 20),
        Err(BoundTimeError::Rollback)
    );
    assert_eq!(
        check_batch_stamps(10, &[15, 14], 20),
        Err(BoundTimeError::Rollback)
    );
    assert_eq!(
        check_batch_stamps(10, &[21], 20),
        Err(BoundTimeError::OutsideBracket)
    );
    assert_eq!(
        check_batch_stamps(10, &[], 9),
        Err(BoundTimeError::Rollback)
    );
}
