use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_foundation::rec_codec::{HashAlg, TypedId};
use pqvcs_server_identity::endorsement::{Package, Role};
use pqvcs_server_ops::redacted::{CapsuleItem, CapsuleVariant};
use pqvcs_wire::capsule::{Capsule, Id as CapsuleId, Manifest};

// Feature: m4-server-core, Property AT-13/AT-C18: proof preimage dictionary
// positive vectors, single-field negatives, empty-vs-unset encoding and census.
use pqvcs_server_proofs::proof_preimage::{
    decode_dictionary, decode_section12_body, decode_section6_body, encode_section12_body,
    encode_section6_body, encoded_typed_id, verify_capsule, verify_dictionary, ClosurePayload,
    DependencyCensus, InputRef, PreimageError, PreimageErrorKind, PreimageForm, PreimageItem,
    ProofPreimageDictionary,
};
use pqvcs_wire::capsule::{Section, SubjectKind};
use pqvcs_wire_test_support::rec_codec as e;

fn fake_hash(alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
    let width = alg.width();
    let mut out = vec![0u8; width];
    for (index, byte) in bytes.iter().enumerate() {
        let slot = index % width;
        out[slot] = out[slot].wrapping_add(*byte ^ (index as u8));
    }
    if let Some(first) = out.first_mut() {
        *first ^= bytes.len() as u8;
    }
    Some(out)
}

fn hasher(alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
    fake_hash(alg, bytes)
}

fn tid(payload: &[u8]) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: fake_hash(HashAlg::Sha384, payload).unwrap(),
    }
}

fn fill_id(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    }
}

fn cid(id: &TypedId) -> CapsuleId {
    (id.alg.name().to_vec(), id.digest.clone())
}

fn enc_id(id: &TypedId) -> Vec<u8> {
    [e::b(id.alg.name()), e::b(&id.digest)].concat()
}

fn package(role: Role, fill: u8) -> Package {
    Package {
        role,
        signer: Digest48::from_array([fill; 48]),
        sig_alg: b"ML-DSA-87".to_vec(),
        sig: vec![fill, 0x5a],
    }
}

fn package_wire(package: &Package) -> Vec<u8> {
    [
        e::u(package.role.code()),
        e::b(package.signer.as_bytes()),
        e::b(&package.sig_alg),
        e::b(&package.sig),
    ]
    .concat()
}

fn packages_wire(packages: &[Package]) -> Vec<u8> {
    let mut out = (packages.len() as u32).to_be_bytes().to_vec();
    for package in packages {
        out.extend(package_wire(package));
    }
    out
}

fn item_wire(
    seq: u64,
    form: u64,
    subject: &TypedId,
    payload: &[u8],
    envelope: &[u8],
    packages: &[Package],
    evidence: &[TypedId],
) -> Vec<u8> {
    let evidence_wire: Vec<Vec<u8>> = evidence.iter().map(enc_id).collect();
    [
        e::u(seq),
        e::u(form),
        enc_id(subject),
        e::b(payload),
        e::b(envelope),
        packages_wire(packages),
        e::list(&evidence_wire),
    ]
    .concat()
}

struct Fixture {
    items: Vec<PreimageItem>,
    objects: Vec<CapsuleItem>,
    manifest: Manifest,
    census: DependencyCensus,
}

fn fixture() -> Fixture {
    let evidence_payload = b"evidence-preimage".to_vec();
    let evidence_subject = tid(&evidence_payload);
    let object_bytes = b"canonical-cas-object".to_vec();
    let object_id = tid(&object_bytes);
    let closure = ClosurePayload {
        objects: vec![object_id.clone()],
        decision_tuple: b"decision".to_vec(),
        time_material: Vec::new(),
        policy_payload: b"policy".to_vec(),
    };
    let closure_payload = closure.encode().unwrap();
    let closure_subject = tid(&closure_payload);

    let projected_payload = b"projected-subject".to_vec();
    let projected_subject = tid(&projected_payload);
    let projected = PreimageItem {
        seq: 7,
        form: PreimageForm::ProjectedEntry,
        subject: projected_subject,
        payload: projected_payload,
        envelope: b"exact-envelope".to_vec(),
        packages: vec![package(Role::OriginalSubject, 1)],
        evidence: vec![evidence_subject.clone()],
    };
    let evidence = PreimageItem {
        seq: 7,
        form: PreimageForm::Evidence,
        subject: evidence_subject,
        payload: evidence_payload,
        envelope: Vec::new(),
        packages: Vec::new(),
        evidence: Vec::new(),
    };
    let closure_item = PreimageItem {
        seq: 7,
        form: PreimageForm::PbClosure,
        subject: closure_subject,
        payload: closure_payload,
        envelope: Vec::new(),
        packages: Vec::new(),
        evidence: Vec::new(),
    };
    let sidecar_payload = b"journal-sidecar".to_vec();
    let sidecar = PreimageItem {
        seq: 8,
        form: PreimageForm::JournalSidecar,
        subject: tid(&sidecar_payload),
        payload: sidecar_payload,
        envelope: Vec::new(),
        packages: vec![package(Role::Proposer, 2)],
        evidence: Vec::new(),
    };
    let receipt_payload = b"non-target-receipt".to_vec();
    let receipt = PreimageItem {
        seq: 9,
        form: PreimageForm::NonTargetReceipt,
        subject: tid(&receipt_payload),
        payload: receipt_payload,
        envelope: Vec::new(),
        packages: vec![package(Role::OriginalSubject, 4)],
        evidence: Vec::new(),
    };
    let items = vec![projected, evidence, closure_item, sidecar, receipt];
    let objects = vec![CapsuleItem {
        original: object_id,
        variant: CapsuleVariant::CasBytes(object_bytes),
    }];
    let statement = fill_id(0x51);
    let manifest = Manifest {
        subject_kind: SubjectKind::Artifact,
        domain: [0xd0; 16],
        repo: [0xa0; 16],
        subject: cid(&fill_id(0x10)),
        result: cid(&fill_id(0x11)),
        seq: 41,
        index: 6,
        objects: objects.iter().map(|item| cid(&item.original)).collect(),
        statements: vec![cid(&statement)],
    };
    let mut census = DependencyCensus::default();
    for item in &items {
        match item.form {
            PreimageForm::ProjectedEntry => {
                census.projected_entries.insert(item.key());
            }
            PreimageForm::JournalSidecar => {
                census.journal_sidecars.insert(item.key());
            }
            PreimageForm::NonTargetReceipt => {
                census.non_target_receipts.insert(item.key());
            }
            PreimageForm::PbClosure => {
                census.closures.insert(item.key());
            }
            PreimageForm::Evidence => {}
        }
    }
    census.statements.insert(statement);
    Fixture {
        items,
        objects,
        manifest,
        census,
    }
}

fn dictionary(f: &Fixture) -> ProofPreimageDictionary {
    ProofPreimageDictionary {
        preimages: f.items.clone(),
        objects: f.objects.clone(),
    }
}

fn verify_err(
    dictionary: &ProofPreimageDictionary,
    manifest: &Manifest,
    census: &DependencyCensus,
) -> PreimageError {
    verify_dictionary(dictionary, manifest, census, &hasher).expect_err("must refuse")
}

#[test]
fn positive_vectors_roundtrip_and_verify_complete_census() {
    let f = fixture();
    let body6 = encode_section6_body(&f.items).unwrap();
    let decoded6 = decode_section6_body(&body6).unwrap();
    assert_eq!(decoded6, f.items);
    assert_eq!(encode_section6_body(&decoded6).unwrap(), body6);

    let body12 = encode_section12_body(&f.objects).unwrap();
    let decoded12 = decode_section12_body(&body12).unwrap();
    assert_eq!(decoded12, f.objects);
    assert_eq!(encode_section12_body(&decoded12).unwrap(), body12);

    let decoded = decode_dictionary(&body6, &body12).unwrap();
    verify_dictionary(&decoded, &f.manifest, &f.census, &hasher).unwrap();
}

#[test]
fn positive_capsule_sections_decode_and_verify() {
    let f = fixture();
    let raw6: Vec<Vec<u8>> = f.items.iter().map(|item| item.encode().unwrap()).collect();
    let raw12: Vec<Vec<u8>> = f
        .objects
        .iter()
        .map(|item| item.encode().unwrap())
        .collect();
    let refs6: Vec<&[u8]> = raw6.iter().map(Vec::as_slice).collect();
    let refs12: Vec<&[u8]> = raw12.iter().map(Vec::as_slice).collect();
    let sections: Vec<Section<'_>> = (1..=12u64)
        .map(|kind| Section {
            kind,
            items: match kind {
                6 => refs6.clone(),
                12 => refs12.clone(),
                _ => Vec::new(),
            },
        })
        .collect();
    let capsule = Capsule {
        manifest_bytes: b"",
        manifest: f.manifest.clone(),
        manifest_hash: [0x77; 48],
        manifest_hash_at: 0,
        sections,
    };
    let verified = verify_capsule(&capsule, &f.census, &hasher).unwrap();
    assert_eq!(verified.preimages, f.items);
    assert_eq!(verified.objects, f.objects);
}

#[test]
fn single_field_mutations_are_refused() {
    let payload = b"subject";
    let subject = tid(payload);
    let good = item_wire(
        7,
        2,
        &subject,
        payload,
        b"",
        &[package(Role::Proposer, 2)],
        &[],
    );

    let mut bad_form = good.clone();
    bad_form[15] = 9;
    assert_eq!(
        PreimageItem::decode(&bad_form).unwrap_err().kind,
        PreimageErrorKind::InvalidValue
    );

    let mut trailing = good.clone();
    trailing.push(0);
    assert_eq!(
        PreimageItem::decode(&trailing).unwrap_err().kind,
        PreimageErrorKind::TrailingBytes
    );

    let nonempty_envelope = item_wire(7, 2, &subject, payload, b"x", &[], &[]);
    assert_eq!(
        PreimageItem::decode(&nonempty_envelope).unwrap_err().kind,
        PreimageErrorKind::InvalidValue
    );

    let evidence_in_form3 = item_wire(7, 3, &subject, payload, b"", &[], &[fill_id(1)]);
    assert_eq!(
        PreimageItem::decode(&evidence_in_form3).unwrap_err().kind,
        PreimageErrorKind::InvalidValue
    );

    let wrong_receipt_role = item_wire(
        7,
        4,
        &subject,
        payload,
        b"",
        &[package(Role::Proposer, 2)],
        &[],
    );
    assert_eq!(
        PreimageItem::decode(&wrong_receipt_role).unwrap_err().kind,
        PreimageErrorKind::InvalidValue
    );

    let unsorted_evidence = item_wire(
        7,
        1,
        &subject,
        payload,
        b"env",
        &[],
        &[fill_id(2), fill_id(1)],
    );
    assert_eq!(
        PreimageItem::decode(&unsorted_evidence).unwrap_err().kind,
        PreimageErrorKind::InvalidValue
    );

    let unsorted_packages = item_wire(
        7,
        1,
        &subject,
        payload,
        b"env",
        &[
            package(Role::Proposer, 2),
            package(Role::OriginalSubject, 1),
        ],
        &[],
    );
    assert_eq!(
        PreimageItem::decode(&unsorted_packages).unwrap_err().kind,
        PreimageErrorKind::InvalidValue
    );
}

#[test]
fn explicit_empty_fields_are_not_unset_or_omitted_bytes() {
    let payload = b"x";
    let subject = tid(payload);
    let bytes = item_wire(1, 2, &subject, payload, b"", &[], &[]);
    let decoded = PreimageItem::decode(&bytes).unwrap();
    assert!(decoded.envelope.is_empty());
    assert!(decoded.packages.is_empty());
    assert!(decoded.evidence.is_empty());

    // Offset 83 is the four-byte explicit empty envelope length in this vector.
    assert_eq!(&bytes[83..87], &[0, 0, 0, 0]);
    let mut omitted = bytes.clone();
    omitted.drain(83..87);
    assert!(PreimageItem::decode(&omitted).is_err());
    assert_ne!(omitted.len(), bytes.len());

    let closure = ClosurePayload {
        objects: Vec::new(),
        decision_tuple: b"decision".to_vec(),
        time_material: Vec::new(),
        policy_payload: Vec::new(),
    };
    let closure_bytes = closure.encode().unwrap();
    let closure_subject = tid(&closure_bytes);
    let form5 = item_wire(2, 5, &closure_subject, &closure_bytes, b"", &[], &[]);
    let decoded = PreimageItem::decode(&form5).unwrap();
    let closure = ClosurePayload::decode(&decoded.payload).unwrap();
    assert!(closure.time_material.is_empty());
    assert!(closure.policy_payload.is_empty());
}

#[test]
fn missing_dependencies_are_incomplete_or_registry_incomplete() {
    let f = fixture();

    let without_object_bytes = ProofPreimageDictionary {
        preimages: f.items.clone(),
        objects: Vec::new(),
    };
    let err = verify_err(&without_object_bytes, &f.manifest, &f.census);
    assert_eq!(err.kind, PreimageErrorKind::Incomplete);
    assert!(matches!(err.reference, Some(InputRef::Object(_))));

    let without_evidence = ProofPreimageDictionary {
        preimages: f
            .items
            .iter()
            .filter(|item| item.form != PreimageForm::Evidence)
            .cloned()
            .collect(),
        objects: f.objects.clone(),
    };
    let err = verify_err(&without_evidence, &f.manifest, &f.census);
    assert_eq!(err.kind, PreimageErrorKind::Incomplete);
    assert!(matches!(err.reference, Some(InputRef::Preimage(_))));

    let mut missing_registry = f.manifest.clone();
    missing_registry.objects.clear();
    let err = verify_err(&dictionary(&f), &missing_registry, &f.census);
    assert_eq!(err.kind, PreimageErrorKind::RegistryIncomplete);
    assert!(matches!(err.reference, Some(InputRef::Object(_))));
}

#[test]
fn orphan_objects_preimages_and_manifest_entries_are_unused_input() {
    let f = fixture();

    let orphan_bytes = b"orphan-object".to_vec();
    let orphan = CapsuleItem {
        original: tid(&orphan_bytes),
        variant: CapsuleVariant::CasBytes(orphan_bytes),
    };
    let mut objects = f.objects.clone();
    objects.push(orphan);
    objects.sort_by_key(|item| encoded_typed_id(&item.original).unwrap());
    let with_orphan_object = ProofPreimageDictionary {
        preimages: f.items.clone(),
        objects,
    };
    let err = verify_err(&with_orphan_object, &f.manifest, &f.census);
    assert_eq!(err.kind, PreimageErrorKind::UnusedInput);
    assert!(matches!(err.reference, Some(InputRef::Object(_))));

    let orphan_payload = b"orphan-evidence".to_vec();
    let orphan_preimage = PreimageItem {
        seq: 7,
        form: PreimageForm::Evidence,
        subject: tid(&orphan_payload),
        payload: orphan_payload,
        envelope: Vec::new(),
        packages: Vec::new(),
        evidence: Vec::new(),
    };
    let mut preimages = f.items.clone();
    preimages.push(orphan_preimage);
    preimages.sort_by_key(|item| item_sort_key(item).unwrap());
    let with_orphan_preimage = ProofPreimageDictionary {
        preimages,
        objects: f.objects.clone(),
    };
    let err = verify_err(&with_orphan_preimage, &f.manifest, &f.census);
    assert_eq!(err.kind, PreimageErrorKind::UnusedInput);
    assert!(matches!(err.reference, Some(InputRef::Preimage(_))));

    let mut extra_manifest = f.manifest.clone();
    extra_manifest.objects.push(cid(&fill_id(0x7f)));
    let err = verify_err(&dictionary(&f), &extra_manifest, &f.census);
    assert_eq!(err.kind, PreimageErrorKind::UnusedInput);
}

#[test]
fn raw_hash_mismatch_is_scope_mismatch() {
    let f = fixture();
    let wrong = CapsuleItem {
        original: fill_id(0x99),
        variant: CapsuleVariant::CasBytes(b"different bytes".to_vec()),
    };
    let bad = ProofPreimageDictionary {
        preimages: f.items.clone(),
        objects: vec![wrong],
    };
    let err = verify_err(&bad, &f.manifest, &f.census);
    assert_eq!(err.kind, PreimageErrorKind::ScopeMismatch);
}

#[test]
fn redacted_marker_section12_item_roundtrips() {
    let original = fill_id(0x44);
    let marker_payload = [
        pqvcs_server_ops::redacted::TAG.to_vec(),
        e::sh_strict(),
        e::ctx(3),
        enc_id(&original),
        e::u(42),
        enc_id(&fill_id(7)),
        enc_id(&fill_id(8)),
        e::u(9),
        e::u(1),
        e::u(0),
        e::b(b"eu-west-1"),
    ]
    .concat();
    let item = CapsuleItem {
        original,
        variant: CapsuleVariant::Marker {
            marker: marker_payload,
            sig_alg: b"ML-DSA-87".to_vec(),
            sig: b"sig".to_vec(),
            original_jseq: 42,
            auth_jseq: 43,
            last_status_jseq: 44,
        },
    };
    let body = encode_section12_body(std::slice::from_ref(&item)).unwrap();
    assert_eq!(decode_section12_body(&body).unwrap(), vec![item]);
}

#[test]
fn duplicate_preimage_keys_are_invalid() {
    let f = fixture();
    let mut items = f.items.clone();
    items.push(items[0].clone());
    assert_eq!(
        encode_section6_body(&items).unwrap_err().kind,
        PreimageErrorKind::InvalidValue
    );
}

fn item_sort_key(item: &PreimageItem) -> Result<(u64, u64, Vec<u8>), PreimageError> {
    Ok((item.seq, item.form.code(), encoded_typed_id(&item.subject)?))
}
