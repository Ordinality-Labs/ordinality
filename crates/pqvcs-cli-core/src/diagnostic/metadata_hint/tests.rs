use std::path::Path;

use super::corrupt_local_metadata_hint;

#[test]
fn rebase_state_hint_mentions_doctor_repair_and_force_abort() {
    let hint = corrupt_local_metadata_hint(Path::new("/tmp/repo/.ord/rebase-state"));
    assert!(hint.contains("ord doctor"), "{hint}");
    assert!(hint.contains("ord verify --repair"), "{hint}");
    assert!(hint.contains("ord rebase --abort --force"), "{hint}");
}
