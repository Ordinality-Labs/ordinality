use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;

use pqvcs_cli_test_support::ok_output as ok;

use super::{setup_pair_with_shared_base, trust_alice_on_bob};

#[test]
fn v2_multi_object_bundle_round_trip_with_shared_blobs_and_nested_dirs() {
    let (alice, bob) = setup_pair_with_shared_base("bundle-v2-multi-obj");
    ok(alice.run_in_process(["branch", "create", "multi", "-r", "main"]));
    ok(alice.run_in_process(["switch", "multi"]));
    for commit in 0..3 {
        let dir = alice.work().join(format!("dir-{commit}/sub"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("shared.txt"), "identical blob content\n").unwrap();
        fs::write(dir.join("unique.txt"), format!("unique-{commit}\n")).unwrap();
        ok(alice.run_in_process(["save", "-m", &format!("commit {commit}")]));
    }
    let bp = alice.dir().join("multi.ordb");
    let bp = bp.to_str().unwrap();
    ok(alice.run_in_process(["bundle", "create", "main..multi", "-o", bp]));
    trust_alice_on_bob(&alice, &bob);
    ok(bob.run_in_process(["bundle", "import", bp]));
    ok(bob.run_in_process(["switch", "multi"]));
    let shared = fs::read_to_string(bob.work().join("dir-2/sub/shared.txt")).unwrap();
    let unique = fs::read_to_string(bob.work().join("dir-2/sub/unique.txt")).unwrap();
    assert_eq!(
        (shared.as_str(), unique.as_str()),
        ("identical blob content\n", "unique-2\n")
    );
    ok(bob.run_in_process(["verify"]));
}
