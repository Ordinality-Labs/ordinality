use std::fs;
use std::os::unix::fs::PermissionsExt;

use super::create_prestaged_temp;
use crate::wc::test_support::{root, setup};

#[test]
fn create_prestaged_temp_sets_expected_permissions_for_regular_and_executable_files() {
    let f = setup();
    let abs = root(&f).join("target.sh");
    let mut seq = 1u64;

    let regular =
        create_prestaged_temp(&abs, b"plain-data\n", false, "testnonce", &mut seq).unwrap();
    assert_eq!(fs::read(&regular).unwrap(), b"plain-data\n");
    let regular_mode = fs::metadata(&regular).unwrap().permissions().mode();
    assert_eq!(
        regular_mode & 0o111,
        0,
        "non-executable prestaged temp must not have execute bits set: {regular_mode:#o}"
    );

    let executable =
        create_prestaged_temp(&abs, b"#!/bin/sh\n", true, "testnonce", &mut seq).unwrap();
    assert_eq!(fs::read(&executable).unwrap(), b"#!/bin/sh\n");
    let exec_mode = fs::metadata(&executable).unwrap().permissions().mode();
    assert_ne!(
        exec_mode & 0o100,
        0,
        "executable prestaged temp must have owner execute bit set: {exec_mode:#o}"
    );
    assert_eq!(
        exec_mode & 0o111,
        (exec_mode & 0o444) >> 2,
        "executable prestaged temp must mirror read bits onto execute bits: {exec_mode:#o}"
    );
}
