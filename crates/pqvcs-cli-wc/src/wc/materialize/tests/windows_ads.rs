#[cfg(windows)]
use std::collections::BTreeMap;

use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::EntryKind;
#[cfg(windows)]
use pqvcs_kernel::store::MemoryStore;
use pqvcs_kernel::store::ObjectStore;

#[cfg(windows)]
use super::tree_from_entries;
use super::{
    empty_tree, file_entry, make_temp_dir, materialize_tree_diff, materialize_tree_full,
    validate_path_for_platform,
};
use crate::wc::portable::NameFolding;
use crate::wc::state::Entry;
#[cfg(windows)]
use crate::wc::tree::build_tree;

struct RawObjectStore {
    alg: HashAlgorithm,
    objects: std::cell::RefCell<std::collections::HashMap<ObjectId, Vec<u8>>>,
}

impl RawObjectStore {
    fn new(alg: HashAlgorithm) -> Self {
        Self {
            alg,
            objects: std::cell::RefCell::new(std::collections::HashMap::new()),
        }
    }
}

impl ObjectStore for RawObjectStore {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, pqvcs_kernel::KernelError> {
        let id = ObjectId::of_encoded(self.alg, encoded);
        self.objects
            .borrow_mut()
            .entry(id.clone())
            .or_insert_with(|| encoded.to_vec());
        Ok(id)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, pqvcs_kernel::KernelError> {
        self.objects
            .borrow()
            .get(id)
            .cloned()
            .ok_or_else(|| pqvcs_kernel::KernelError::NotFound(id.clone()))
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, pqvcs_kernel::KernelError> {
        Ok(self.objects.borrow().contains_key(id))
    }
}

fn raw_tree_with_path(store: &dyn ObjectStore, path: &[u8], entry: Entry) -> ObjectId {
    use pqvcs_kernel::encoding::{DomainTag, Encoder};

    let mut current_kind = entry.kind;
    let mut current_target = entry.target;
    for comp in path.split(|&b| b == b'/').rev() {
        let mut e = Encoder::new(DomainTag::TREE);
        e.list(
            &[(comp, current_kind, current_target)],
            |e, (name, kind, target)| {
                e.bytes(name);
                e.u64(kind.code());
                target.encode_into(e);
            },
        );
        let bytes = e.finish().unwrap();
        current_target = store.put(&bytes).unwrap();
        current_kind = EntryKind::Directory;
    }
    current_target
}

#[test]
fn materialize_rejects_raw_repository_alias_ads_trees() {
    let store = RawObjectStore::new(HashAlgorithm::Sha384);
    let empty = empty_tree(&store);

    let root_bad = raw_tree_with_path(&store, b".git:$DATA", file_entry(&store, b"x"));
    let full_dir = make_temp_dir("raw-ads-full");
    assert!(
        materialize_tree_full(&store, full_dir.path(), &root_bad, NameFolding::default()).is_err()
    );

    let diff_dir = make_temp_dir("raw-ads-diff");
    assert!(materialize_tree_diff(
        &store,
        diff_dir.path(),
        &empty,
        &root_bad,
        NameFolding::default(),
    )
    .is_err());

    assert!(validate_path_for_platform(b".git:$DATA", true, false).is_err());
    assert!(validate_path_for_platform(b"sub/.git:$DATA", true, false).is_err());
}

#[cfg(windows)]
#[test]
fn materialize_rejects_windows_device_and_ads_names() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty = empty_tree(&store);

    // `.git:$DATA`-style ADS aliases of repository metadata never reach the
    // materializer: the kernel refuses to build such trees at all.
    for alias_path in [b".git:$DATA".as_slice(), b"sub/.git:$DATA"] {
        let mut flat: BTreeMap<Vec<u8>, Entry> = BTreeMap::new();
        flat.insert(alias_path.to_vec(), file_entry(&store, b"x"));
        assert!(
            build_tree(&store, &flat).is_err(),
            "kernel must reject repository-alias ADS path {:?}",
            String::from_utf8_lossy(alias_path)
        );
    }

    // Device names and non-alias NTFS ADS names are valid kernel trees, so the
    // materializer's Windows path check is what must reject them.
    for bad_path in [
        b"CON".as_slice(),
        b"sub/CON",
        b"file:$DATA",
        b"file:stream",
        b"sub/file:$DATA",
        b"sub/file:stream",
    ] {
        let bad_tree = tree_from_entries(&store, &[(bad_path, file_entry(&store, b"x"))]);

        let full_dir = make_temp_dir("win-full");
        assert!(
            materialize_tree_full(&store, full_dir.path(), &bad_tree, NameFolding::default())
                .is_err()
        );

        let diff_dir = make_temp_dir("win-diff");
        assert!(materialize_tree_diff(
            &store,
            diff_dir.path(),
            &empty,
            &bad_tree,
            NameFolding::default(),
        )
        .is_err());
    }

    // Repository-alias ADS names are rejected by kernel Tree::new / Tree::decode;
    // verify raw root trees with `.git:$DATA` are still rejected without panicking.
    let raw_store = RawObjectStore::new(HashAlgorithm::Sha384);
    let raw_empty = empty_tree(&raw_store);
    let raw_bad = raw_tree_with_path(&raw_store, b".git:$DATA", file_entry(&raw_store, b"x"));

    let full_dir = make_temp_dir("win-raw-full");
    assert!(materialize_tree_full(
        &raw_store,
        full_dir.path(),
        &raw_bad,
        NameFolding::default()
    )
    .is_err());

    let diff_dir = make_temp_dir("win-raw-diff");
    assert!(materialize_tree_diff(
        &raw_store,
        diff_dir.path(),
        &raw_empty,
        &raw_bad,
        NameFolding::default(),
    )
    .is_err());
}
