use crate::error::CliError;
use crate::op_resolve::resolve_op_or_latest;
use crate::ops::OpIndex;

#[test]
fn resolve_op_or_latest_at_returns_unknown_operation_on_empty_log() {
    let f = crate::ops::test_support::fixture();
    let err = resolve_op_or_latest(&f.idx, "@").unwrap_err();
    assert!(matches!(err, CliError::UnknownOperation(ref s) if s == "@"));
}

#[test]
fn resolve_op_or_latest_at_stays_lazy_on_checkpointed_index() {
    let mut f = crate::ops::test_support::fixture();
    crate::ops::test_support::init(&mut f);
    let expected = f.idx.ops().last().unwrap().clone();

    let (ro, _) = OpIndex::open_read_only(&f.repo).unwrap();
    assert!(!ro.is_full_index_loaded());
    let resolved = resolve_op_or_latest(&ro, "@").unwrap();
    assert_eq!(resolved, expected);
    assert!(
        !ro.is_full_index_loaded(),
        "resolve_op_or_latest(\"@\") must not hydrate full OpIndex"
    );
}
