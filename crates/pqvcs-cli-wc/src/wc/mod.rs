//! The working copy: scanning, ignore rules, portability, the WC_State cache,
//! checkout, overlay, tree merge, and conflict files (Requirements 8, 9, 10).

pub mod checkout;
pub mod overlay;
pub mod scan;
pub mod tree_merge;

pub use pqvcs_cli_core::wc::{
    build_tree, conflict, file_kind, ignore, merge, myers, portable, state, tree, GitWcRules,
    MAX_EXCLUDE_FILE_BYTES, MAX_GIT_CONFIG_BYTES, RESCUE_DESCRIPTION,
};

#[doc(hidden)]
#[allow(
    dead_code,
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::panic
)]
pub mod test_support {
    //! Shared working-copy test fixtures for `pqvcs-cli-wc` tests.

    use std::fs;
    use std::path::{Path, PathBuf};

    use pqvcs_cli_core::ops::record;
    use pqvcs_cli_core::ops::test_support::{fixture, init, Fixture};
    use pqvcs_kernel::chunk::{store_file, ChunkerParams};
    use pqvcs_kernel::encoding::Canonical;
    use pqvcs_kernel::hash::ObjectId;
    use pqvcs_kernel::history::{Change, ChangeId, EntryKind, View};
    use pqvcs_kernel::record::op_type;
    use pqvcs_kernel::store::ObjectStore;

    use crate::wc::checkout::{self, CheckoutReport};
    use crate::wc::scan::{snapshot_with, SnapshotReport};
    use crate::wc::state::Entry;

    pub fn setup() -> Fixture {
        let mut f = fixture();
        init(&mut f);
        f
    }

    pub fn root(f: &Fixture) -> PathBuf {
        f.repo.root().to_path_buf()
    }

    pub fn write(f: &Fixture, path: &str, bytes: &[u8]) {
        let p = root(f).join(path);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, bytes).unwrap();
    }

    pub fn read(f: &Fixture, path: &str) -> Option<Vec<u8>> {
        fs::read(root(f).join(path)).ok()
    }

    pub fn snap_report(f: &mut Fixture) -> SnapshotReport {
        snapshot_with(&f.repo, &mut f.idx, &f.device, &[]).unwrap()
    }

    pub fn snap_changed(f: &mut Fixture) -> bool {
        snap_report(f).op.is_some()
    }

    pub fn blob(f: &Fixture, bytes: &[u8]) -> ObjectId {
        store_file(
            f.repo.store(),
            f.repo.config().hash,
            bytes,
            &ChunkerParams::default(),
        )
        .unwrap()
    }

    pub fn file(f: &Fixture, bytes: &[u8]) -> Entry {
        Entry {
            kind: EntryKind::File,
            target: blob(f, bytes),
        }
    }

    pub fn current_tree(f: &Fixture) -> ObjectId {
        let store = f.repo.store();
        let view = View::decode(&store.get(f.idx.current_view().unwrap()).unwrap()).unwrap();
        Change::decode(&store.get(&view.working_copy).unwrap())
            .unwrap()
            .tree
    }

    pub fn record_restore(f: &mut Fixture, to: &ObjectId) -> ObjectId {
        let from = current_tree(f);
        checkout::begin(&f.repo, &from, to).unwrap();
        let store = f.repo.store();
        let view = View::decode(&store.get(f.idx.current_view().unwrap()).unwrap()).unwrap();
        let change = Change {
            id: ChangeId::random().unwrap(),
            parents: vec![],
            predecessors: vec![view.working_copy.clone()],
            tree: to.clone(),
            description: vec![],
            time: 0,
        };
        let rev = store.put(&change.encode().unwrap()).unwrap();
        let v = View::new(rev.clone(), vec![]).unwrap();
        record(
            &f.repo,
            &mut f.idx,
            &f.device,
            op_type::RESTORE,
            &v,
            &[rev],
            None,
        )
        .unwrap();
        from
    }

    pub fn assert_no_temp_files(dir: &Path) {
        for e in fs::read_dir(dir).unwrap() {
            let e = e.unwrap();
            let name = e.file_name().to_string_lossy().into_owned();
            assert!(!name.contains(".ord-tmp-"), "temporary file left: {name}");
            let ft = e.file_type().unwrap();
            if ft.is_dir() && !ft.is_symlink() && name != ".ord" {
                assert_no_temp_files(&e.path());
            }
        }
    }

    pub fn go(f: &mut Fixture, to: &ObjectId) -> CheckoutReport {
        let from = record_restore(f, to);
        let report = checkout::checkout(&f.repo, &mut f.idx, &f.device, &from, to).unwrap();
        assert!(!checkout::marker_path(&f.repo).exists());
        assert_no_temp_files(&root(f));
        report
    }
}
