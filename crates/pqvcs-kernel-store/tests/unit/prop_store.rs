//! Property tests for [`FsStore`] and [`FsStoreBatch`] (design.md Properties 6 and 7).

use crate::reference;
use crate::test_dir::TestDir;

use pqvcs_kernel::chunk::{ChunkerParams, CHUNKER_ID};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::{Blob, Chunk, FileManifest};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::KernelError;
use pqvcs_kernel_store::FsStore;
use proptest::prelude::{
    any, prop, prop_assert, prop_assert_eq, prop_assert_ne, prop_oneof, proptest, Just,
    ProptestConfig, Strategy,
};

fn hash_algorithm() -> impl Strategy<Value = HashAlgorithm> {
    prop_oneof![Just(HashAlgorithm::Sha384), Just(HashAlgorithm::Sha512)]
}

fn alg_name(alg: HashAlgorithm) -> &'static str {
    match alg {
        HashAlgorithm::Sha384 => "sha384",
        HashAlgorithm::Sha512 => "sha512",
    }
}

fn object_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop_oneof![
        prop::collection::vec(any::<u8>(), 0..128)
            .prop_map(|content| Blob { content }.encode().unwrap()),
        prop::collection::vec(any::<u8>(), 0..128)
            .prop_map(|content| Chunk { content }.encode().unwrap()),
        (hash_algorithm(), prop::collection::vec(any::<u8>(), 1..64)).prop_map(|(alg, data)| {
            let len = data.len() as u64;
            let chunk_bytes = Chunk { content: data }.encode().unwrap();
            let id = ObjectId::of_encoded(alg, &chunk_bytes);
            FileManifest {
                chunker_id: CHUNKER_ID.into(),
                params: ChunkerParams::default(),
                total_length: len,
                chunks: vec![(id, len)],
            }
            .encode()
            .unwrap()
        }),
    ]
}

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

fn put_all(store: &dyn ObjectStore, seq: &[Vec<u8>]) -> Vec<String> {
    seq.iter()
        .map(|o| store.put(o).expect("valid object").render())
        .collect()
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(crate::cases::cases(100)))]

    // Feature: m1-trust-kernel, Property 6: Store round trip and idempotence on both backends
    #[test]
    fn prop_6_store_round_trip_and_idempotence(seq in object_sequence(), alg in hash_algorithm()) {
        let dir = TestDir::new("prop6");
        let mem = MemoryStore::new(alg);
        let fs = FsStore::new(dir.path(), alg);

        let mem_ids = put_all(&mem, &seq);
        let fs_ids = put_all(&fs, &seq);
        prop_assert_eq!(&mem_ids, &fs_ids);

        for store in [&mem as &dyn ObjectStore, &fs] {
            for (bytes, rendered) in seq.iter().zip(&mem_ids) {
                let id = store.put(bytes).unwrap();
                prop_assert_eq!(&id.render(), rendered);
                let got = store.get(&id).unwrap();
                prop_assert_eq!(&got, bytes);
                prop_assert_eq!(
                    reference::hash::object_id_text(alg_name(alg), &got),
                    rendered.clone()
                );
                prop_assert!(store.contains(&id).unwrap());
            }
        }

        // Storing again changed nothing on disk and still round-trips identically.
        for bytes in &seq {
            let id = ObjectId::of_encoded(alg, bytes);
            let before = std::fs::read(fs.object_path(&id)).unwrap();
            let id_again = fs.put(bytes).unwrap();
            prop_assert_eq!(&id_again, &id);
            prop_assert_eq!(&std::fs::read(fs.object_path(&id)).unwrap(), &before);
            prop_assert_eq!(&fs.get(&id).unwrap(), bytes);
        }

        // Batched FsStore writes match single-object puts and round-trip cleanly.
        let batch_dir = TestDir::new("prop6-batch");
        let batch_fs = FsStore::new(batch_dir.path(), alg);
        let batch = batch_fs.batch();
        let batch_ids = put_all(&batch, &seq);
        batch.finish().unwrap();
        prop_assert_eq!(&batch_ids, &mem_ids);
        for (bytes, rendered) in seq.iter().zip(&mem_ids) {
            let id = batch_fs.put(bytes).unwrap();
            prop_assert_eq!(&id.render(), rendered);
            prop_assert_eq!(&batch_fs.get(&id).unwrap(), bytes);
        }
    }

    // Feature: m1-trust-kernel, Property 7: Corruption is detected on read
    #[test]
    fn prop_7_corruption_is_detected_on_read(
        bytes in object_bytes(),
        alg in hash_algorithm(),
        change in corruption(),
    ) {
        let dir = TestDir::new("prop7");
        let fs = FsStore::new(dir.path(), alg);
        let id = fs.put(&bytes).unwrap();
        let corrupted = change.apply(&bytes);
        prop_assert_ne!(&corrupted, &bytes);
        std::fs::write(fs.object_path(&id), &corrupted).unwrap();

        match fs.get(&id) {
            Err(KernelError::Integrity(bad)) => prop_assert_eq!(bad, id),
            other => prop_assert!(false, "expected an integrity error, got {:?}", other.map(|b| b.len())),
        }
    }
}

#[derive(Debug, Clone)]
enum Corruption {
    Flip(prop::sample::Index, u8),
    Truncate(prop::sample::Index),
    Extend(Vec<u8>),
}

impl Corruption {
    fn apply(&self, bytes: &[u8]) -> Vec<u8> {
        let mut out = bytes.to_vec();
        match self {
            Self::Flip(at, mask) => out[at.index(bytes.len())] ^= mask,
            Self::Truncate(at) => out.truncate(at.index(bytes.len())),
            Self::Extend(extra) => out.extend_from_slice(extra),
        }
        out
    }
}

fn corruption() -> impl Strategy<Value = Corruption> {
    prop_oneof![
        (any::<prop::sample::Index>(), 1u8..=255).prop_map(|(i, m)| Corruption::Flip(i, m)),
        any::<prop::sample::Index>().prop_map(Corruption::Truncate),
        prop::collection::vec(any::<u8>(), 1..64).prop_map(Corruption::Extend),
    ]
}
