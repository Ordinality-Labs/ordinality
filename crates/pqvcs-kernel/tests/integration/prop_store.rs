//! Property tests for [`MemoryStore`] (design.md Property 6).
//!
//! Filesystem-backed `FsStore` / `FsStoreBatch` property tests live in
//! `crates/pqvcs-kernel-store/tests/integration/prop_store.rs`.

use crate::reference;
use crate::spec_records::alg_name;
use crate::strategies;

use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use proptest::prelude::{
    prop, prop_assert, prop_assert_eq, prop_oneof, proptest, ProptestConfig, Strategy,
};
use strategies::{blob, chunk, file_manifest, hash_algorithm, Record};

/// Canonical bytes of any object kind a store accepts.
fn object_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        blob().prop_map(Record::Blob),
        chunk().prop_map(Record::Chunk),
        file_manifest().prop_map(Record::Manifest),
    ]
    .prop_map(|r| r.encode())
}

/// A sequence of objects in which some are stored more than once.
fn object_sequence() -> impl Strategy<Value = Vec<Vec<u8>>> {
    prop::collection::vec(object_bytes(), 1..8).prop_flat_map(|objs| {
        let n = objs.len();
        prop::collection::vec(0..n, 0..8).prop_map(move |repeats| {
            let mut seq = objs.clone();
            seq.extend(repeats.into_iter().map(|i| objs[i].clone()));
            seq
        })
    })
}

/// Stores `seq` in order and returns what `put` returned for each item.
fn put_all(store: &dyn ObjectStore, seq: &[Vec<u8>]) -> Vec<String> {
    seq.iter()
        .map(|o| store.put(o).expect("valid object").render())
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(crate::cases::cases(100)))]

    // Feature: m1-trust-kernel, Property 6: Store round trip and idempotence on MemoryStore
    #[test]
    fn prop_6_store_round_trip_and_idempotence(seq in object_sequence(), alg in hash_algorithm()) {
        let mem = MemoryStore::new(alg);
        let mem_ids = put_all(&mem, &seq);

        for (bytes, rendered) in seq.iter().zip(&mem_ids) {
            let id = mem.put(bytes).unwrap();
            prop_assert_eq!(&id.render(), rendered);
            let got = mem.get(&id).unwrap();
            prop_assert_eq!(&got, bytes);
            // Hashes to its ID, by the reference computation.
            prop_assert_eq!(
                reference::hash::object_id_text(alg_name(alg), &got),
                rendered.clone()
            );
            prop_assert!(mem.contains(&id).unwrap());
        }
    }
}
