//! Golden vectors for self-describing loose-object framing (`\0ORDLO\x01`,
//! `vectors/objects/loose-framing.txt`).
//!
//! Every vector is verified against BOTH:
//! - the independent reference decoder in `tests/integration/reference/loose.rs`
//!   (written directly from `docs/format-spec/02-objects.md` Section 2.8 without
//!   calling `pqvcs_kernel`), and
//! - the production `pqvcs_kernel_store` filesystem store (`FsStore`).

use std::collections::BTreeSet;
use std::fs;

use pqvcs_kernel::error::KernelError;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel_store::FsStore;

use crate::reference::hash::digest_by_name;
use crate::reference::loose::{
    self as ref_loose, LooseDecodeError, LOOSE_COMP_ZSTD, LOOSE_HEADER_LEN, LOOSE_MAGIC,
};
use crate::test_dir::TestDir;
use crate::vector_file::{parse, Case};

const LOOSE_FRAMING: &str = include_str!("../../../pqvcs-kernel/vectors/objects/loose-framing.txt");

fn verify_positive_case(case: &Case) -> String {
    let mode = std::str::from_utf8(case.one("mode"))
        .unwrap_or_else(|e| panic!("{}: mode must be UTF-8: {e}", case.id));
    let disk = case.one("disk");
    let canonical = case.one("canonical");
    let sha384 = case.one("sha384");
    let sha512 = case.one("sha512");

    // 1. Reference hash digests match canonical bytes.
    assert_eq!(
        digest_by_name("sha384", canonical).as_slice(),
        sha384,
        "{}: sha384 digest mismatch",
        case.id
    );
    assert_eq!(
        digest_by_name("sha512", canonical).as_slice(),
        sha512,
        "{}: sha512 digest mismatch",
        case.id
    );

    // 2. Independent reference decoder.
    let decoded = ref_loose::decode_loose_bytes(disk)
        .unwrap_or_else(|e| panic!("{}: reference decode_loose_bytes failed: {e:?}", case.id));
    assert_eq!(
        decoded.as_slice(),
        canonical,
        "{}: reference decoded bytes",
        case.id
    );
    assert_eq!(
        ref_loose::decode_and_verify("sha384", sha384, disk)
            .unwrap_or_else(|e| panic!("{}: reference sha384 verify failed: {e:?}", case.id))
            .as_slice(),
        canonical
    );
    assert_eq!(
        ref_loose::decode_and_verify("sha512", sha512, disk)
            .unwrap_or_else(|e| panic!("{}: reference sha512 verify failed: {e:?}", case.id))
            .as_slice(),
        canonical
    );

    // Post-decode hash check must reject a wrong expected digest.
    let mut bad_digest = sha384.to_vec();
    if let Some(first) = bad_digest.first_mut() {
        *first ^= 0xFF;
    }
    assert_eq!(
        ref_loose::decode_and_verify("sha384", &bad_digest, disk),
        Err(LooseDecodeError::HashMismatch),
        "{}: reference must reject mismatched digest",
        case.id
    );

    // 3. Production FsStore reads the exact vector disk bytes for both SHA-384 and SHA-512.
    for (alg, digest, suffix) in [
        (HashAlgorithm::Sha384, sha384, "sha384"),
        (HashAlgorithm::Sha512, sha512, "sha512"),
    ] {
        let dir = TestDir::new(&format!("golden-loose-{}-{suffix}", case.id));
        let store = FsStore::new(dir.path(), alg);
        let id = ObjectId::from_digest(alg, digest).unwrap();
        let path = store.object_path(&id);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, disk).unwrap();
        assert_eq!(
            store.get(&id).unwrap().as_slice(),
            canonical,
            "{}: FsStore::get ({suffix})",
            case.id
        );
    }

    // 4. Production FsStore::put roundtrip checks.
    if mode == "zstd" {
        let dir = TestDir::new(&format!("golden-loose-put-{}", case.id));
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let id = store.put(canonical).unwrap();
        assert_eq!(id.digest(), sha384, "{}: FsStore::put id", case.id);
        let written = fs::read(store.object_path(&id)).unwrap();
        assert_eq!(
            written.get(..7),
            Some(LOOSE_MAGIC.as_slice()),
            "{}: FsStore::put must write \\0ORDLO\\x01 magic",
            case.id
        );
        assert_eq!(
            written.get(7),
            Some(&LOOSE_COMP_ZSTD),
            "{}: FsStore::put must use Zstd codec",
            case.id
        );
        assert!(
            written.len() >= LOOSE_HEADER_LEN && written.len() < canonical.len(),
            "{}: FsStore::put compressed size must be strictly smaller than canonical",
            case.id
        );
        let roundtripped =
            ref_loose::decode_and_verify("sha384", sha384, &written).unwrap_or_else(|e| {
                panic!(
                    "{}: reference failed on FsStore::put output: {e:?}",
                    case.id
                )
            });
        assert_eq!(roundtripped.as_slice(), canonical);
    } else if case.id == "raw-tiny-blob" {
        let dir = TestDir::new(&format!("golden-loose-put-{}", case.id));
        let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
        let id = store.put(canonical).unwrap();
        let written = fs::read(store.object_path(&id)).unwrap();
        assert_eq!(
            written.as_slice(),
            canonical,
            "{}: tiny blob must be stored raw verbatim",
            case.id
        );
    }

    mode.to_owned()
}

fn verify_negative_case(case: &Case) -> String {
    let disk = case.one("disk");
    let expected_sha384 = case.one("expected_sha384");
    let expected_err = std::str::from_utf8(case.one("error"))
        .unwrap_or_else(|e| panic!("{}: error must be UTF-8: {e}", case.id));

    // 1. Independent reference decoder must reject with the expected error.
    let err = ref_loose::decode_and_verify("sha384", expected_sha384, disk).expect_err(&format!(
        "{}: reference decoder must reject malformed loose file",
        case.id
    ));
    assert_eq!(
        err.as_str(),
        expected_err,
        "{}: reference error mismatch (got {err:?})",
        case.id
    );

    // 2. Production FsStore::get must reject with KernelError::Integrity(id).
    let dir = TestDir::new(&format!("golden-loose-neg-{}", case.id));
    let store = FsStore::new(dir.path(), HashAlgorithm::Sha384);
    let id = ObjectId::from_digest(HashAlgorithm::Sha384, expected_sha384).unwrap();
    let path = store.object_path(&id);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, disk).unwrap();
    let store_err = store.get(&id).expect_err(&format!(
        "{}: FsStore::get must reject malformed loose file",
        case.id
    ));
    assert!(
        matches!(store_err, KernelError::Integrity(ref bad) if *bad == id),
        "{}: FsStore::get must return KernelError::Integrity, got {store_err:?}",
        case.id
    );

    expected_err.to_owned()
}

#[test]
fn loose_framing_golden_vectors() {
    let cases = parse(LOOSE_FRAMING);
    let mut positive_modes = BTreeSet::new();
    let mut negative_errors = BTreeSet::new();
    let mut positive_count = 0usize;
    let mut negative_count = 0usize;

    for case in &cases {
        if case.all("error").is_empty() {
            positive_count = positive_count.saturating_add(1);
            positive_modes.insert(verify_positive_case(case));
        } else {
            negative_count = negative_count.saturating_add(1);
            negative_errors.insert(verify_negative_case(case));
        }
    }

    assert!(
        positive_count >= 4,
        "expected at least 4 positive loose-framing vectors"
    );
    assert!(
        negative_count >= 10,
        "expected at least 10 negative loose-framing vectors"
    );

    for required_mode in ["raw", "zstd", "lz4"] {
        assert!(
            positive_modes.contains(required_mode),
            "missing positive loose-framing vector for mode `{required_mode}`"
        );
    }
    for required_err in [
        "truncated-header",
        "bad-magic",
        "unknown-codec",
        "length-exceeds-max",
        "empty-payload",
        "decompress-failed",
        "length-mismatch",
        "hash-mismatch",
    ] {
        assert!(
            negative_errors.contains(required_err),
            "missing negative loose-framing vector for error `{required_err}`"
        );
    }
}
