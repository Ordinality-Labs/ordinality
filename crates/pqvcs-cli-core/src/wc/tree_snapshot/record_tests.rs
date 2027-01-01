use std::collections::BTreeMap;

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::EntryKind;

use super::TreeAttrSummary;
use crate::wc::state::{reason, Entry, FlatEntries, PathState, WcRecord, WcRecords};

fn oid(tag: u8) -> ObjectId {
    ObjectId::from_digest(HashAlgorithm::Sha384, &[tag; 48]).unwrap()
}

fn file(tag: u8) -> Entry {
    Entry {
        kind: EntryKind::File,
        target: oid(tag),
    }
}

#[test]
fn tree_attr_summary_from_wc_records_and_delta_matches_flat_entries() {
    let synced = |kind: EntryKind, tag: u8| WcRecord {
        state: PathState::Normal(Entry {
            kind,
            target: oid(tag),
        }),
        size: 1,
        mtime_ns: 1,
        fingerprint: None,
    };
    let mut records = WcRecords::new();
    records.insert(b".gitattributes".to_vec(), synced(EntryKind::File, 1));
    records.insert(b"!foo/.gitattributes".to_vec(), synced(EntryKind::File, 2));
    records.insert(b"a-b/.gitattributes".to_vec(), synced(EntryKind::File, 3));
    records.insert(b"a/.gitattributes".to_vec(), synced(EntryKind::File, 4));
    records.insert(b"a/b/.gitattributes".to_vec(), synced(EntryKind::File, 5));
    records.insert(
        b"a/sym/.gitattributes".to_vec(),
        synced(EntryKind::Symlink, 6),
    );
    records.insert(b"d00/sub/file.txt".to_vec(), synced(EntryKind::File, 7));
    records.insert(b"d00/zfile.txt".to_vec(), synced(EntryKind::File, 8));
    records.insert(
        b"pending_removed.txt".to_vec(),
        WcRecord {
            state: PathState::Pending {
                wanted: None,
                disk: oid(90),
                reason: reason::IN_USE.to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );

    let mut flat = FlatEntries::from_wc_records(&records);
    assert_eq!(
        TreeAttrSummary::from_wc_records(&records).unwrap(),
        TreeAttrSummary::from_flat_entries(&flat).unwrap()
    );

    // Apply a mixed delta: update .gitattributes, delete a-b/.gitattributes,
    // add a new nested .gitattributes, and add a deeper file.
    let mut delta: BTreeMap<Vec<u8>, Option<Entry>> = BTreeMap::new();
    delta.insert(b"a/.gitattributes".to_vec(), Some(file(40)));
    delta.insert(b"a-b/.gitattributes".to_vec(), None);
    delta.insert(b"b/c/d/.gitattributes".to_vec(), Some(file(50)));
    delta.insert(b"d00/!first.txt".to_vec(), Some(file(51)));
    delta.insert(b"nonexistent_del.txt".to_vec(), None);

    let streamed = TreeAttrSummary::from_wc_records_with_delta(&records, Some(&delta)).unwrap();
    flat.apply_entry_delta(&delta);
    let from_flat = TreeAttrSummary::from_flat_entries(&flat).unwrap();
    assert_eq!(streamed, from_flat);

    // Directory entry in delta is rejected.
    let mut bad_delta = BTreeMap::new();
    bad_delta.insert(
        b"empty_dir".to_vec(),
        Some(Entry {
            kind: EntryKind::Directory,
            target: oid(99),
        }),
    );
    assert!(TreeAttrSummary::from_wc_records_with_delta(&records, Some(&bad_delta)).is_err());
}
