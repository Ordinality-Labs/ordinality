use pqvcs_kernel::crypto::Profile;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

use super::format::{decode_container, encode_container_version, BundlePayload, BundleVersion};

struct VectorCase {
    id: String,
    fields: Vec<(String, Vec<u8>)>,
}

impl VectorCase {
    fn one(&self, key: &str) -> &[u8] {
        let mut it = self.fields.iter().filter(|(k, _)| k == key);
        let v = it
            .next()
            .unwrap_or_else(|| panic!("{}: missing key `{key}`", self.id));
        assert!(it.next().is_none(), "{}: duplicate key `{key}`", self.id);
        &v.1
    }

    fn opt(&self, key: &str) -> Option<&[u8]> {
        let mut it = self.fields.iter().filter(|(k, _)| k == key);
        let v = it.next()?;
        assert!(it.next().is_none(), "{}: duplicate key `{key}`", self.id);
        Some(&v.1)
    }

    fn all(&self, key: &str) -> Vec<&[u8]> {
        self.fields
            .iter()
            .filter(|(k, _)| k == key)
            .map(|(_, v)| v.as_slice())
            .collect()
    }
}

fn parse_vector_file(text: &str) -> Vec<VectorCase> {
    let mut cases: Vec<VectorCase> = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (k, v) = line.split_once('=').expect("expected `key = value` line");
        let (k, v) = (k.trim(), v.trim());
        if k == "tcId" {
            cases.push(VectorCase {
                id: v.to_owned(),
                fields: Vec::new(),
            });
        } else {
            let case = cases.last_mut().expect("tcId must precede fields");
            case.fields
                .push((k.to_owned(), hex::decode(v).expect("valid lowercase hex")));
        }
    }
    assert!(!cases.is_empty(), "vector file contained zero cases");
    cases
}

fn repo_root() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn load_bundle_vectors(file: &str) -> Vec<VectorCase> {
    let path = repo_root()
        .join("crates/pqvcs-kernel/vectors/bundle")
        .join(file);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    parse_vector_file(&text)
}

fn decode_oid_pair(id: &str, field: &str, alg_bytes: &[u8], digest: &[u8]) -> ObjectId {
    let alg = HashAlgorithm::from_name(alg_bytes)
        .unwrap_or_else(|| panic!("{id}: invalid hash algorithm in {field}"));
    ObjectId::from_digest(alg, digest).unwrap_or_else(|e| panic!("{id}: invalid {field} oid: {e}"))
}

fn decode_oid_list(case: &VectorCase, prefix: &str) -> Vec<ObjectId> {
    let algs = case.all(&format!("{prefix}_alg"));
    let digests = case.all(&format!("{prefix}_digest"));
    assert_eq!(
        algs.len(),
        digests.len(),
        "{}: mismatched {prefix}_alg/{prefix}_digest counts",
        case.id
    );
    algs.into_iter()
        .zip(digests)
        .map(|(a, d)| decode_oid_pair(&case.id, prefix, a, d))
        .collect()
}

fn decode_ref_list(case: &VectorCase, prefix: &str) -> Vec<(Vec<u8>, ObjectId)> {
    let names = case.all(&format!("{prefix}_name"));
    let algs = case.all(&format!("{prefix}_alg"));
    let digests = case.all(&format!("{prefix}_digest"));
    assert_eq!(
        names.len(),
        algs.len(),
        "{}: mismatched {prefix}_name/{prefix}_alg counts",
        case.id
    );
    assert_eq!(
        names.len(),
        digests.len(),
        "{}: mismatched {prefix}_name/{prefix}_digest counts",
        case.id
    );
    names
        .into_iter()
        .zip(algs.into_iter().zip(digests))
        .map(|(n, (a, d))| (n.to_vec(), decode_oid_pair(&case.id, prefix, a, d)))
        .collect()
}

fn payload_from_vector_case(case: &VectorCase) -> BundlePayload {
    let hash_alg = HashAlgorithm::from_name(case.one("hash_alg"))
        .unwrap_or_else(|| panic!("{}: invalid hash_alg", case.id));
    let profile = Profile::from_id(case.one("profile"))
        .unwrap_or_else(|| panic!("{}: invalid profile", case.id));
    let source_repo: [u8; 16] = case
        .one("source_repo")
        .try_into()
        .unwrap_or_else(|_| panic!("{}: source_repo must be 16 bytes", case.id));
    let revset = std::str::from_utf8(case.one("revset"))
        .unwrap_or_else(|e| panic!("{}: revset not UTF-8: {e}", case.id))
        .to_owned();

    let obj_algs = case.all("object_alg");
    let obj_digests = case.all("object_digest");
    let obj_bytes = case.all("object_bytes");
    assert_eq!(obj_algs.len(), obj_digests.len());
    assert_eq!(obj_algs.len(), obj_bytes.len());
    let objects = obj_algs
        .into_iter()
        .zip(obj_digests)
        .zip(obj_bytes)
        .map(|((a, d), raw)| (decode_oid_pair(&case.id, "object", a, d), raw.to_vec()))
        .collect();

    let del_runs = case.all("delegation_run_id");
    let del_bytes = case.all("delegation_bytes");
    assert_eq!(del_runs.len(), del_bytes.len());
    let delegations = del_runs
        .into_iter()
        .zip(del_bytes)
        .map(|(run, raw)| {
            let run_id: [u8; 16] = run
                .try_into()
                .unwrap_or_else(|_| panic!("{}: delegation_run_id must be 16 bytes", case.id));
            (run_id, raw.to_vec())
        })
        .collect();

    BundlePayload {
        hash_alg,
        profile,
        source_repo,
        revset,
        bases: decode_oid_list(case, "base"),
        tips: decode_oid_list(case, "tip"),
        revisions: decode_oid_list(case, "revision"),
        objects,
        operations: case
            .all("operation")
            .into_iter()
            .map(ToOwned::to_owned)
            .collect(),
        signers: case
            .all("signer")
            .into_iter()
            .map(ToOwned::to_owned)
            .collect(),
        delegations,
        branches: decode_ref_list(case, "branch"),
        tags: decode_ref_list(case, "tag"),
        tag_objects: decode_ref_list(case, "tag_object"),
    }
}

fn verify_bundle_vector_file(file: &str, version: BundleVersion) {
    let cases = load_bundle_vectors(file);
    let mut positive = 0usize;
    let mut negative = 0usize;

    for case in &cases {
        if let Some(err_bytes) = case.opt("error") {
            let expected_err = std::str::from_utf8(err_bytes)
                .unwrap_or_else(|e| panic!("{file} {}: error not UTF-8: {e}", case.id));
            let container = case.one("container");
            let err = decode_container(container).unwrap_err();
            assert!(
                err.to_string().contains(expected_err),
                "{file} {}: expected error containing `{expected_err}`, got `{err}`",
                case.id
            );
            negative += 1;
        } else {
            let payload = payload_from_vector_case(case);
            let encoded_payload = payload
                .encode_version(version)
                .unwrap_or_else(|e| panic!("{file} {}: encode_version failed: {e}", case.id));
            let expected_payload = case.one("payload");
            assert_eq!(
                hex::encode(&encoded_payload),
                hex::encode(expected_payload),
                "{file} {}: payload encoding mismatch",
                case.id
            );

            let sig_file = case.one("signature_file");
            let encoded_container = encode_container_version(version, &encoded_payload, sig_file)
                .unwrap_or_else(|e| {
                    panic!("{file} {}: encode_container_version failed: {e}", case.id)
                });
            let expected_container = case.one("container");
            assert_eq!(
                hex::encode(&encoded_container),
                hex::encode(expected_container),
                "{file} {}: container encoding mismatch",
                case.id
            );

            let decoded = decode_container(expected_container)
                .unwrap_or_else(|e| panic!("{file} {}: decode_container failed: {e}", case.id));
            assert_eq!(decoded.version, version, "{file} {}: version", case.id);
            assert_eq!(decoded.payload, payload, "{file} {}: payload", case.id);
            assert_eq!(
                decoded.payload_bytes, expected_payload,
                "{file} {}: payload_bytes",
                case.id
            );
            assert_eq!(
                decoded.signature_file_bytes, sig_file,
                "{file} {}: signature_file_bytes",
                case.id
            );

            let actual_sha384 = HashAlgorithm::Sha384.digest(&encoded_payload);
            assert_eq!(
                hex::encode(&actual_sha384),
                hex::encode(case.one("payload_sha384")),
                "{file} {}: payload_sha384 mismatch",
                case.id
            );
            positive += 1;
        }
    }

    assert!(
        positive >= 2,
        "{file}: expected at least 2 positive cases, found {positive}"
    );
    assert!(
        negative >= 4,
        "{file}: expected at least 4 negative cases, found {negative}"
    );
}

#[test]
fn golden_bundle_v1_vectors_round_trip_and_reject_invalid() {
    verify_bundle_vector_file("bundle-v1.txt", BundleVersion::V1);
}

#[test]
fn golden_bundle_v2_vectors_round_trip_and_reject_invalid() {
    verify_bundle_vector_file("bundle-v2.txt", BundleVersion::V2);
}

fn resolve_vector_field<'a>(file: &str, case: &'a VectorCase, spec: &str) -> &'a [u8] {
    if let Some((name, rest)) = spec.split_once('[') {
        let idx_str = rest
            .strip_suffix(']')
            .unwrap_or_else(|| panic!("{file} {}: malformed indexed field `{spec}`", case.id));
        let idx: usize = idx_str
            .parse()
            .unwrap_or_else(|e| panic!("{file} {}: bad index in `{spec}`: {e}", case.id));
        let all = case.all(name);
        all.get(idx).copied().unwrap_or_else(|| {
            panic!(
                "{file} {}: field `{name}[{idx}]` out of range (len {})",
                case.id,
                all.len()
            )
        })
    } else {
        case.one(spec)
    }
}

#[test]
fn every_bundle_doc_worked_example_matches_its_vector() {
    use std::collections::BTreeSet;

    let doc = std::fs::read_to_string(repo_root().join("docs/format-spec/bundle.md"))
        .expect("read docs/format-spec/bundle.md");
    let mut lines = doc.lines();
    let mut seen_files = BTreeSet::new();
    let mut blocks = 0usize;

    while let Some(line) = lines.next() {
        let Some(info) = line.strip_prefix("```") else {
            continue;
        };
        let words: Vec<&str> = info.split_whitespace().collect();
        let (kind, file, tc_id, field, contains) = match words.as_slice() {
            [kind @ ("hex" | "text"), file, tc_id, field] => (*kind, *file, *tc_id, *field, false),
            ["hex", file, tc_id, field, "contains"] => ("hex", *file, *tc_id, *field, true),
            ["hex", ..] => {
                panic!("docs/format-spec/bundle.md has malformed hex block header: ```{info}");
            }
            _ => {
                if !info.is_empty() {
                    for l in lines.by_ref() {
                        if l == "```" {
                            break;
                        }
                    }
                }
                continue;
            }
        };

        let cases = load_bundle_vectors(file);
        let case = cases
            .iter()
            .find(|c| c.id == tc_id)
            .unwrap_or_else(|| panic!("{file} has no tcId `{tc_id}`"));
        let expected = resolve_vector_field(file, case, field);
        let body: Vec<&str> = lines.by_ref().take_while(|l| *l != "```").collect();

        let actual: Vec<u8> = if kind == "text" {
            assert_eq!(
                body.len(),
                1,
                "{file} {tc_id} {field}: expected one line of text"
            );
            body[0].as_bytes().to_vec()
        } else {
            let mut bytes = Vec::new();
            for l in &body {
                let items = l.split_once(';').map_or(*l, |(items, _)| items);
                for item in items.split_whitespace() {
                    match item.strip_prefix('{').and_then(|i| i.strip_suffix('}')) {
                        Some(reference) => {
                            bytes.extend_from_slice(resolve_vector_field(file, case, reference));
                        }
                        None => {
                            bytes.extend(hex::decode(item).unwrap_or_else(|e| {
                                panic!("{file} {tc_id} {field}: invalid hex `{item}`: {e}")
                            }));
                        }
                    }
                }
            }
            bytes
        };

        if contains {
            assert!(
                !actual.is_empty()
                    && expected
                        .windows(actual.len())
                        .any(|w| w == actual.as_slice()),
                "{file} {tc_id} {field}: worked example bytes not found in vector field"
            );
        } else {
            assert_eq!(
                hex::encode(&actual),
                hex::encode(expected),
                "{file} {tc_id} {field}: worked example differs from vector"
            );
        }

        seen_files.insert(file.to_owned());
        blocks += 1;
    }

    assert!(
        blocks >= 6,
        "expected at least 6 checked worked examples in docs/format-spec/bundle.md, found {blocks}"
    );

    let all_files: BTreeSet<String> =
        std::fs::read_dir(repo_root().join("crates/pqvcs-kernel/vectors/bundle"))
            .expect("read crates/pqvcs-kernel/vectors/bundle")
            .map(|e| e.expect("dir entry").file_name().into_string().unwrap())
            .filter(|n| n.ends_with(".txt"))
            .collect();
    assert_eq!(
        seen_files, all_files,
        "docs/format-spec/bundle.md must cover every .txt file in crates/pqvcs-kernel/vectors/bundle/"
    );
}
