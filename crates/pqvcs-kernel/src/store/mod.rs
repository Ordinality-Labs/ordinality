//! Immutable, content-addressed object storage (Requirement 3).
//!
//! One interface, [`ObjectStore`], with an in-memory and a filesystem
//! implementation (Requirement 3.7). Neither has a delete, update or overwrite
//! operation (Requirement 3.6).

mod fs;
mod memory;
mod pack;

pub use fs::{CleanupStats, FsStore, FsStoreBatch};
pub use memory::MemoryStore;
pub use pack::PackSummary;

use crate::error::KernelError;
use crate::hash::ObjectId;

/// An immutable object store.
pub trait ObjectStore {
    /// Stores canonical object bytes and returns their Object_ID (Requirement 3.1).
    ///
    /// The bytes must decode as a known object kind (blob, chunk or file
    /// manifest). Storing an object that is already present returns the same
    /// Object_ID and leaves the stored bytes unchanged (Requirement 3.3).
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError>;

    /// Returns the stored bytes for `id` after checking they hash to `id`.
    ///
    /// [`KernelError::Integrity`] if they don't (Requirement 3.4), and
    /// [`KernelError::NotFound`] if `id` is not stored (Requirement 3.5).
    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError>;

    /// Whether an object with this Object_ID is stored. Does not verify it.
    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError>;
}

/// Returns `bytes` if they hash to `id`, otherwise [`KernelError::Integrity`].
fn verified(id: &ObjectId, bytes: Vec<u8>) -> Result<Vec<u8>, KernelError> {
    if id.alg().digest(&bytes) == id.digest() {
        Ok(bytes)
    } else {
        Err(KernelError::Integrity(id.clone()))
    }
}

#[cfg(test)]
pub(crate) mod test_dir {
    use std::path::{Path, PathBuf};

    /// A fresh directory under the system temp dir, removed on drop.
    pub(crate) struct TestDir(PathBuf);

    impl TestDir {
        pub(crate) fn new(name: &str) -> Self {
            for _ in 0..1_000 {
                let mut r = [0u8; 8];
                aws_lc_rs::rand::fill(&mut r).unwrap();
                let p = std::env::temp_dir().join(format!("pqvcs-{name}-{}", hex::encode(r)));
                match std::fs::create_dir(&p) {
                    Ok(()) => return Self(p),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(e) => panic!("create {}: {e}", p.display()),
                }
            }
            panic!("could not create a uniquely named temporary directory after 1,000 attempts")
        }

        pub(crate) fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_dir::TestDir;
    use super::*;
    use crate::encoding::Canonical;
    use crate::hash::HashAlgorithm;
    use crate::object::{Blob, Chunk};

    fn random_id(alg: HashAlgorithm) -> ObjectId {
        let mut d = vec![0u8; alg.len()];
        aws_lc_rs::rand::fill(&mut d).unwrap();
        ObjectId::from_digest(alg, &d).unwrap()
    }

    fn each_backend(test: impl Fn(&dyn ObjectStore, HashAlgorithm)) {
        for alg in HashAlgorithm::ALL {
            test(&MemoryStore::new(alg), alg);
            let dir = TestDir::new("store");
            test(&FsStore::new(dir.path(), alg), alg);
        }
    }

    #[test]
    fn random_absent_id_is_not_found() {
        each_backend(|store, alg| {
            let id = random_id(alg);
            assert!(matches!(store.get(&id), Err(KernelError::NotFound(ref i)) if *i == id));
            assert!(!store.contains(&id).unwrap());
        });
    }

    #[test]
    fn put_get_and_put_again() {
        each_backend(|store, alg| {
            let blob = Blob {
                content: b"hello".to_vec(),
            }
            .encode()
            .unwrap();
            let id = store.put(&blob).unwrap();
            assert_eq!(id, ObjectId::of_encoded(alg, &blob));
            assert!(store.contains(&id).unwrap());
            assert_eq!(store.get(&id).unwrap(), blob);
            assert_eq!(store.put(&blob).unwrap(), id);
            assert_eq!(store.get(&id).unwrap(), blob);
        });
    }

    #[test]
    fn put_rejects_bytes_that_are_not_an_object() {
        each_backend(|store, _| {
            assert!(matches!(
                store.put(b"not an object"),
                Err(KernelError::Decode(_))
            ));
            let mut bad = Chunk { content: vec![1] }.encode().unwrap();
            bad.push(0);
            assert!(matches!(store.put(&bad), Err(KernelError::Decode(_))));
        });
    }

    #[test]
    fn fs_layout_and_no_temp_files_left() {
        let dir = TestDir::new("store-layout");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let blob = Blob { content: vec![] }.encode().unwrap();
        let id = store.put(&blob).unwrap();
        let hex = hex::encode(id.digest());
        let expected = dir
            .path()
            .join("objects")
            .join("sha384")
            .join(&hex[..2])
            .join(&hex[2..]);
        assert_eq!(store.object_path(&id), expected);
        assert_eq!(std::fs::read(&expected).unwrap(), blob);
        let names: Vec<_> = std::fs::read_dir(expected.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, [std::ffi::OsString::from(&hex[2..])]);
    }

    #[test]
    fn fs_corruption_is_an_integrity_error_and_put_does_not_rewrite() {
        let dir = TestDir::new("store-corrupt");
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let blob = Blob {
            content: b"abc".to_vec(),
        }
        .encode()
        .unwrap();
        let id = store.put(&blob).unwrap();
        let path = store.object_path(&id);
        let mut corrupt = blob.clone();
        *corrupt.last_mut().unwrap() ^= 1;
        std::fs::write(&path, &corrupt).unwrap();
        assert!(matches!(store.get(&id), Err(KernelError::Integrity(ref i)) if *i == id));
        // The store never overwrites an existing object file.
        store.put(&blob).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), corrupt);
    }
}
