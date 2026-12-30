//! Shared helpers for golden vector tests and vector writers.
//!
//! Exposed through `tests/integration/support/mod.rs` alongside `crate::reference`
//! and `crate::vector_file`.

use pqvcs_kernel::crypto::{KeyId, Profile, SigAlgorithm};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::object::ObjectKind;
use pqvcs_kernel::record::SignedHeader;

use crate::reference::encoding::{object_id, Field};
use crate::reference::hash::{digest_by_name, lower_hex};
use crate::reference::history as spec_history;
use crate::vector_file::Case;

fn ascii(b: &[u8]) -> &str {
    std::str::from_utf8(b).unwrap()
}

/// The Object_IDs listed under `<prefix>_alg` and `<prefix>_digest`; an empty
/// algorithm stands for an absent Object_ID.
pub fn ids(case: &Case, prefix: &str) -> Vec<Option<ObjectId>> {
    let algs = case.all(&format!("{prefix}_alg"));
    let digests = case.all(&format!("{prefix}_digest"));
    assert_eq!(algs.len(), digests.len(), "{}: {prefix}", case.id);
    algs.iter()
        .zip(&digests)
        .map(|(a, d)| {
            (!a.is_empty())
                .then(|| ObjectId::from_digest(HashAlgorithm::from_name(a).unwrap(), d).unwrap())
        })
        .collect()
}

/// The same Object_IDs in the reference encoder's vocabulary.
pub fn spec_ids(case: &Case, prefix: &str) -> Vec<Vec<Field>> {
    case.all(&format!("{prefix}_alg"))
        .into_iter()
        .zip(case.all(&format!("{prefix}_digest")))
        .map(|(a, d)| {
            if a.is_empty() {
                spec_history::absent_id()
            } else {
                object_id(ascii(a), d)
            }
        })
        .collect()
}

pub fn one_spec_id(case: &Case, prefix: &str) -> Vec<Field> {
    let mut all = spec_ids(case, prefix);
    assert_eq!(all.len(), 1, "{}: {prefix}", case.id);
    all.remove(0)
}

/// Checks the reference encoding and the reference IDs against the case.
pub fn check_reference(case: &Case, reference: &[u8]) {
    assert_eq!(
        lower_hex(reference),
        lower_hex(case.one("encoding")),
        "{}: reference encoding",
        case.id
    );
    for key in ["sha384", "sha512"] {
        if case.all(key).len() == 1 {
            assert_eq!(digest_by_name(key, reference), case.one(key), "{}", case.id);
        }
    }
}

/// Checks an object's encoding and both Object_IDs against the case.
pub fn check_encoding<T: Canonical + PartialEq + std::fmt::Debug>(case: &Case, value: &T) {
    let encoding = case.one("encoding");
    assert_eq!(
        hex::encode(value.encode().unwrap()),
        hex::encode(encoding),
        "{}: encoding",
        case.id
    );
    assert_eq!(&T::decode(encoding).unwrap(), value, "{}: decode", case.id);
    for (alg, key) in [
        (HashAlgorithm::Sha384, "sha384"),
        (HashAlgorithm::Sha512, "sha512"),
    ] {
        assert_eq!(
            ObjectId::of(alg, value).unwrap().digest(),
            case.one(key),
            "{}: {key}",
            case.id
        );
    }
}

/// Checks that `check_object` classifies the case's encoding as `kind`.
pub fn check_object_kind(case: &Case, kind: ObjectKind) {
    assert_eq!(
        pqvcs_kernel::object::check_object(case.one("encoding")),
        Ok(kind),
        "{}: object kind",
        case.id
    );
}

pub fn header(case: &Case) -> SignedHeader {
    SignedHeader {
        profile: Profile::from_id(case.one("profile_id")).unwrap(),
        alg: SigAlgorithm::from_id(case.one("alg_id")).unwrap(),
        component_key_ids: case
            .all("header_key_id")
            .into_iter()
            .map(|b| KeyId::from_slice(b).unwrap())
            .collect(),
    }
}

pub fn spec_header(case: &Case) -> Vec<Field> {
    vec![
        Field::Bytes(case.one("profile_id").to_vec()),
        Field::Bytes(case.one("alg_id").to_vec()),
        Field::List(
            case.all("header_key_id")
                .into_iter()
                .map(|id| vec![Field::Bytes(id.to_vec())])
                .collect(),
        ),
    ]
}

/// Builds one vector file.
pub struct Out(String);

impl Out {
    pub fn new(header: &str) -> Self {
        let mut s = String::new();
        for line in header.lines() {
            s.push_str(&format!("# {line}\n").replace("# \n", "#\n"));
        }
        Self(s)
    }

    pub fn case(&mut self, id: &str, comment: &str) {
        self.0.push_str(&format!("\ntcId = {id}\n"));
        for line in comment.lines() {
            self.0.push_str(&format!("# {line}\n"));
        }
    }

    pub fn kv(&mut self, key: &str, value: &[u8]) {
        let hex = lower_hex(value);
        if hex.is_empty() {
            self.0.push_str(&format!("{key} =\n"));
        } else {
            self.0.push_str(&format!("{key} = {hex}\n"));
        }
    }

    pub fn id(&mut self, prefix: &str, id: &Option<(&str, Vec<u8>)>) {
        match id {
            Some((alg, digest)) => {
                self.kv(&format!("{prefix}_alg"), alg.as_bytes());
                self.kv(&format!("{prefix}_digest"), digest);
            }
            None => {
                self.kv(&format!("{prefix}_alg"), b"");
                self.kv(&format!("{prefix}_digest"), b"");
            }
        }
    }

    pub fn ids_of(&mut self, encoding: &[u8]) {
        self.kv("encoding", encoding);
        self.kv("sha384", &digest_by_name("sha384", encoding));
        self.kv("sha512", &digest_by_name("sha512", encoding));
    }

    pub fn write(self, subdir: &str, name: &str) {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(subdir)
            .join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, self.0).unwrap();
    }
}
