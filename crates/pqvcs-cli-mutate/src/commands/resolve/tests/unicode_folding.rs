use super::*;
use crate::wc::portable::{NameFolding, Normalization};
use pqvcs_kernel::store::MemoryStore;

#[test]
fn resolve_conflict_path_handles_unicode_normalization_and_ambiguity() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let dummy = Entry {
        kind: EntryKind::Conflict,
        target: ObjectId::of_encoded(HashAlgorithm::Sha384, b"conflict"),
    };
    let nfc = "Dir/Caf\u{00e9}.txt".as_bytes();
    let nfd = "Dir/Cafe\u{0301}.txt".as_bytes();
    let nfd_upper = "DIR/CAFE\u{0301}.TXT".as_bytes();
    let mut single = BTreeMap::new();
    single.insert(nfc.to_vec(), dummy.clone());
    let single_root = build_tree(&store, &single).unwrap();
    let mut cache = TreeCache::new(&store);

    assert!(matches!(
        resolve_conflict_path_in_tree(&mut cache, &single_root, nfd, NameFolding::default()),
        Err(CliError::NotConflicted { .. })
    ));
    for norm in [Normalization::Canonical, Normalization::Hfs] {
        let cs = NameFolding {
            case: false,
            normalization: norm,
        };
        let ci = NameFolding {
            case: true,
            normalization: norm,
        };
        assert_eq!(
            resolve_conflict_path_in_tree(&mut cache, &single_root, nfd, cs)
                .unwrap()
                .0,
            nfc
        );
        assert_eq!(
            resolve_conflict_path_in_tree(&mut cache, &single_root, nfd, ci)
                .unwrap()
                .0,
            nfc
        );
        assert!(matches!(
            resolve_conflict_path_in_tree(&mut cache, &single_root, nfd_upper, cs),
            Err(CliError::NotConflicted { .. })
        ));
        assert_eq!(
            resolve_conflict_path_in_tree(&mut cache, &single_root, nfd_upper, ci)
                .unwrap()
                .0,
            nfc
        );
    }

    // Colliding NFC/NFD siblings: exact wins, non-exact equivalent returns AmbiguousPath.
    let nfc_a = "\u{00c5}.txt".as_bytes();
    let nfd_a = "A\u{030a}.txt".as_bytes();
    let angstrom = "\u{212b}.txt".as_bytes();
    let mut colliding = BTreeMap::new();
    colliding.insert(nfc_a.to_vec(), dummy.clone());
    colliding.insert(nfd_a.to_vec(), dummy);
    let colliding_root = build_tree(&store, &colliding).unwrap();

    let canon_cs = NameFolding {
        case: false,
        normalization: Normalization::Canonical,
    };
    let hfs_ci = NameFolding {
        case: true,
        normalization: Normalization::Hfs,
    };
    assert_eq!(
        resolve_conflict_path_in_tree(&mut cache, &colliding_root, nfc_a, canon_cs)
            .unwrap()
            .0,
        nfc_a
    );
    assert_eq!(
        resolve_conflict_path_in_tree(&mut cache, &colliding_root, nfd_a, canon_cs)
            .unwrap()
            .0,
        nfd_a
    );
    assert!(matches!(
        resolve_conflict_path_in_tree(&mut cache, &colliding_root, angstrom, canon_cs),
        Err(CliError::AmbiguousPath(_))
    ));
    assert!(matches!(
        resolve_conflict_path_in_tree(&mut cache, &colliding_root, angstrom, hfs_ci),
        Err(CliError::NotConflicted { .. })
    ));
    assert!(matches!(
        resolve_conflict_path_in_tree(
            &mut cache,
            &colliding_root,
            "a\u{030a}.txt".as_bytes(),
            hfs_ci
        ),
        Err(CliError::AmbiguousPath(_))
    ));
}
