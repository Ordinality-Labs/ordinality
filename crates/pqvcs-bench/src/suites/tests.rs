use super::*;

#[test]
fn resolve_all_and_empty_return_every_suite_in_canonical_order() {
    assert_eq!(Suite::resolve(&[]), Suite::ALL.to_vec());
    assert_eq!(Suite::resolve(&[SuiteArg::All]), Suite::ALL.to_vec());
    assert_eq!(
        Suite::resolve(&[SuiteArg::Read, SuiteArg::All]),
        Suite::ALL.to_vec()
    );
}

#[test]
fn resolve_deduplicates_and_orders_canonically() {
    let resolved = Suite::resolve(&[
        SuiteArg::Crc32c,
        SuiteArg::Read,
        SuiteArg::Crc32c,
        SuiteArg::Packfile,
        SuiteArg::FsBatch,
    ]);
    assert_eq!(
        resolved,
        vec![Suite::Read, Suite::Packfile, Suite::FsBatch, Suite::Crc32c]
    );
}

#[test]
fn labels_match_cli_names() {
    let labels: Vec<&str> = Suite::ALL.iter().map(|s| s.label()).collect();
    assert_eq!(
        labels,
        vec![
            "action-log",
            "chunking",
            "read",
            "packfile",
            "fs-batch",
            "crc32c"
        ]
    );
}
