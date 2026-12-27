#![allow(unused_imports)]
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Tree, TreeEntry};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::KernelError;
use std::cell::Cell;
use std::collections::HashMap;

pub(super) struct CountingStore<'a> {
    inner: &'a dyn ObjectStore,
    gets: std::cell::RefCell<Vec<ObjectId>>,
    puts: std::cell::RefCell<Vec<ObjectId>>,
}

impl<'a> CountingStore<'a> {
    pub(super) fn new(inner: &'a dyn ObjectStore) -> Self {
        Self {
            inner,
            gets: std::cell::RefCell::new(Vec::new()),
            puts: std::cell::RefCell::new(Vec::new()),
        }
    }

    pub(super) fn read_ids(&self) -> Vec<ObjectId> {
        self.gets.borrow().clone()
    }

    pub(super) fn put_ids(&self) -> Vec<ObjectId> {
        self.puts.borrow().clone()
    }
}

impl ObjectStore for CountingStore<'_> {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        let id = self.inner.put(encoded)?;
        self.puts.borrow_mut().push(id.clone());
        Ok(id)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        self.gets.borrow_mut().push(id.clone());
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }
}

pub(super) fn put_tree(store: &MemoryStore, entries: Vec<TreeEntry>) -> ObjectId {
    let tree = Tree::new(entries).unwrap();
    store.put(&tree.encode().unwrap()).unwrap()
}
