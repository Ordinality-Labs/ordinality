use pqvcs_server_error::error::StorageFailure;
use pqvcs_server_foundation::storage::PublishReceipt;

use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::storage::FenceToken;
use pqvcs_server_foundation::wire::{WireError, WireErrorKind};
use pqvcs_server_proofs_change::offline_bundle::{
    emit_local_proof_artifact, export_change_proof_bundle, export_offline_bundle,
    prepare_local_proof_artifact, read_change_proof_bundle, read_offline_capsule, sha384,
    stream_capsule_item, stream_encode_capsule, LocalProofArtifactSpool, OfflineBundleBudget,
    OfflineBundleBytes, OfflineBundleChunkSink, OfflineBundleError, OfflineBundleExportSpool,
    OfflineBundleInput, OfflineBundleSectionInput, OfflineCapsuleIndex, SliceBundleBytes,
    DEFAULT_OFFLINE_BUNDLE_CHUNK_BYTES,
};
use pqvcs_wire::capsule::{self, SubjectKind, TAG};
use pqvcs_wire_test_support::wire as e;

fn id(alg: &[u8], fill: u8) -> Vec<u8> {
    let mut out = e::b(alg);
    out.extend(e::b(&vec![fill; if alg == b"sha384" { 48 } else { 64 }]));
    out
}

fn manifest(subject_kind: u64) -> Vec<u8> {
    let mut out = e::u(subject_kind);
    out.extend(e::d(0xd0));
    out.extend(e::d(0xa0));
    out.extend(id(b"sha384", 0x10));
    out.extend(id(b"sha384", 0x11));
    out.extend(e::u(41));
    out.extend(e::u(6));
    out.extend(e::list(&[id(b"sha384", 1), id(b"sha384", 2)]));
    out.extend(e::list(&[id(b"sha384", 3)]));
    out
}

fn section_input<'a>(kind: u64, items: Vec<&'a [u8]>) -> OfflineBundleSectionInput<'a> {
    OfflineBundleSectionInput { kind, items }
}

fn input_for<'a>(
    manifest_bytes: &'a [u8],
    artifact: bool,
    strict_items: Vec<&'a [u8]>,
    profile: Profile,
) -> OfflineBundleInput<'a> {
    let mut sections = Vec::new();
    for kind in 1..=12u64 {
        let items = match kind {
            1 if artifact => Vec::new(),
            1 => vec![&b"receipt"[..]],
            6 => vec![&b"preimage-a"[..], &b"preimage-b"[..]],
            11 => strict_items.clone(),
            12 => vec![&b"raw-ref"[..]],
            _ => Vec::new(),
        };
        sections.push(section_input(kind, items));
    }
    OfflineBundleInput {
        manifest_bytes,
        sections,
        profile,
    }
}

fn encoded(input: &OfflineBundleInput<'_>) -> Vec<u8> {
    #[derive(Debug)]
    struct VecSink(Vec<u8>);
    impl OfflineBundleChunkSink for VecSink {
        fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), StorageFailure> {
            self.0.extend_from_slice(bytes);
            Ok(())
        }
    }
    let mut sink = VecSink(Vec::new());
    stream_encode_capsule(&mut sink, input, &OfflineBundleBudget::default()).expect("encode");
    sink.0
}

fn wire_err(result: Result<OfflineCapsuleIndex, OfflineBundleError>) -> WireError {
    match result.expect_err("must refuse") {
        OfflineBundleError::Wire(error) => error,
        other => panic!("unexpected error: {other:?}"),
    }
}

#[derive(Debug, Default)]
struct MemorySpool {
    staged: Vec<u8>,
    published: Option<Vec<u8>>,
    preexisting: Option<Vec<u8>>,
    events: Vec<&'static str>,
    fail_write_call: Option<usize>,
    write_calls: usize,
    corrupt_after_sync: bool,
    corrupt_published: bool,
    trailing_published_byte: Option<u8>,
    discarded: bool,
    max_read_chunk: Option<usize>,
    target_path: Option<pqvcs_server_foundation::storage::StoragePath>,
    temporary_path: Option<pqvcs_server_foundation::storage::StoragePath>,
}

impl MemorySpool {
    fn read_slice(
        bytes: &[u8],
        offset: u64,
        buf: &mut [u8],
        max_read_chunk: Option<usize>,
    ) -> Result<usize, StorageFailure> {
        let offset = usize::try_from(offset).map_err(|_| StorageFailure::OutOfRange)?;
        if offset >= bytes.len() {
            return Err(StorageFailure::OutOfRange);
        }
        let mut count = bytes.len().saturating_sub(offset).min(buf.len());
        if let Some(limit) = max_read_chunk {
            count = count.min(limit);
        }
        let end = offset
            .checked_add(count)
            .ok_or(StorageFailure::BoundsExceeded)?;
        let Some(src) = bytes.get(offset..end) else {
            return Err(StorageFailure::OutOfRange);
        };
        let Some(dst) = buf.get_mut(..count) else {
            return Err(StorageFailure::Corrupted);
        };
        dst.copy_from_slice(src);
        Ok(count)
    }
}

impl OfflineBundleChunkSink for MemorySpool {
    fn write_chunk(&mut self, bytes: &[u8]) -> Result<(), StorageFailure> {
        self.write_calls = self.write_calls.saturating_add(1);
        if self.fail_write_call == Some(self.write_calls) {
            return Err(StorageFailure::Busy);
        }
        if self.events.is_empty() {
            self.events.push("write");
        }
        self.staged.extend_from_slice(bytes);
        Ok(())
    }
}

impl OfflineBundleExportSpool for MemorySpool {
    fn sync_data(&mut self) -> Result<(), StorageFailure> {
        self.events.push("sync-data");
        if self.corrupt_after_sync
            && let Some(byte) = self.staged.last_mut()
        {
            *byte = byte.wrapping_add(1);
        }
        Ok(())
    }

    fn staged_len(&mut self) -> Result<u64, StorageFailure> {
        u64::try_from(self.staged.len()).map_err(|_| StorageFailure::BoundsExceeded)
    }

    fn read_staged_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, StorageFailure> {
        Self::read_slice(&self.staged, offset, buf, self.max_read_chunk)
    }

    fn publish_no_replace(&mut self) -> Result<PublishReceipt, StorageFailure> {
        if self.preexisting.is_some() || self.published.is_some() {
            return Err(StorageFailure::AlreadyExists);
        }
        self.events.push("publish");
        let mut published = self.staged.clone();
        if self.corrupt_published
            && let Some(byte) = published.last_mut()
        {
            *byte = byte.wrapping_add(1);
        }
        if let Some(trailing) = self.trailing_published_byte {
            published.push(trailing);
        }
        self.published = Some(published);
        Ok(PublishReceipt {
            generation: 7,
            fence: FenceToken::new(19),
        })
    }

    fn sync_parent(&mut self) -> Result<(), StorageFailure> {
        self.events.push("sync-parent");
        Ok(())
    }

    fn read_published_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<usize, StorageFailure> {
        let bytes = self.published.as_ref().ok_or(StorageFailure::NotFound)?;
        Self::read_slice(bytes, offset, buf, self.max_read_chunk)
    }

    fn discard_staged(&mut self) -> Result<(), StorageFailure> {
        self.discarded = true;
        self.staged.clear();
        Ok(())
    }
}

impl LocalProofArtifactSpool for MemorySpool {
    fn target_path(&self) -> &pqvcs_server_foundation::storage::StoragePath {
        self.target_path.as_ref().expect("local target path")
    }

    fn temporary_path(&self) -> &pqvcs_server_foundation::storage::StoragePath {
        self.temporary_path.as_ref().expect("local temporary path")
    }
}

fn proof_field_mut(
    envelope: &mut pqvcs_server_proofs_change::change_proof::ProofEnvelope,
    kind: pqvcs_server_proofs_change::change_proof::RecordKind,
    id: u64,
) -> &mut pqvcs_server_proofs_change::change_proof::PccValue {
    &mut envelope
        .records
        .iter_mut()
        .find(|record| record.kind == kind)
        .expect("record")
        .fields
        .iter_mut()
        .find(|field| field.id == id)
        .expect("field")
        .value
}

// Recompute only the outer transport projection. Inner mutations must survive
// the outer checksum so each test actually reaches the capsule reader.
fn reader_fixture_bytes(
    mut envelope: pqvcs_server_proofs_change::change_proof::ProofEnvelope,
) -> Vec<u8> {
    use pqvcs_server_proofs_change::change_proof::{decode, encode, PccValue, RecordKind};
    let provisional = encode(&envelope).expect("encode");
    let digest = decode(&provisional).expect("decode").transport_digest;
    *proof_field_mut(&mut envelope, RecordKind::Result, 6) = PccValue::Bytes(digest.to_vec());
    encode(&envelope).expect("encode")
}

fn section_wire(kind: u64, items: &[&[u8]]) -> Vec<u8> {
    let items: Vec<Vec<u8>> = items.iter().map(|item| e::b(item)).collect();
    let mut out = e::u(kind);
    out.extend(e::b(&e::list(&items)));
    out
}

fn raw_capsule(kind: u64, manifest: &[u8], sections: &[Vec<u8>]) -> Vec<u8> {
    let mut out = capsule::TAG.to_vec();
    out.extend(e::u(kind));
    out.extend(e::b(manifest));
    let hash = sha384(manifest);
    out.extend(e::b(&hash));
    out.extend(e::list(sections));
    out
}

fn raw_sections() -> Vec<Vec<u8>> {
    (1..=12u64)
        .map(|kind| {
            if kind == 1 {
                section_wire(kind, &[b"receipt"])
            } else {
                section_wire(kind, &[])
            }
        })
        .collect()
}

mod part_1;
mod part_2;

#[test]
fn validate_and_export_proof_bundle_avoid_redundant_decodes_and_preserve_envelope_digest() {
    let bytes = crate::change_proof::positive_bytes();
    let expected_full_digest = sha384(&bytes);
    let decoded = pqvcs_wire_proofs::change_proof::decode(&bytes).expect("decode fixture");
    assert_ne!(
        expected_full_digest, decoded.transport_digest,
        "full envelope_digest must remain distinct from prefix transport_digest"
    );

    let env_before = pqvcs_wire_proofs::change_proof::change_proof_envelope_decode_count();
    let offline_cap_before = pqvcs_wire_proofs::offline_bundle::offline_capsule_read_count();
    let cap_before = pqvcs_wire::capsule::capsule_decode_count();

    let artifact = prepare_local_proof_artifact(&bytes, 0).expect("prepare local proof artifact");
    assert_eq!(artifact.proof_digest, expected_full_digest);
    assert_eq!(
        pqvcs_wire_proofs::change_proof::change_proof_envelope_decode_count() - env_before,
        1,
        "validate_proof_bundle must decode the envelope once"
    );
    assert_eq!(
        pqvcs_wire_proofs::offline_bundle::offline_capsule_read_count() - offline_cap_before,
        0,
        "validate_proof_bundle must not run a redundant read_offline_capsule decode"
    );
    assert_eq!(
        pqvcs_wire::capsule::capsule_decode_count() - cap_before,
        1,
        "validate_proof_bundle must decode the capsule once inside evaluate_decoded"
    );

    let durable = crate::change_proof::positive_durable_acceptance();
    let mut spool = MemorySpool::default();
    let env_before = pqvcs_wire_proofs::change_proof::change_proof_envelope_decode_count();
    let offline_cap_before = pqvcs_wire_proofs::offline_bundle::offline_capsule_read_count();
    let cap_before = pqvcs_wire::capsule::capsule_decode_count();

    let receipt = export_change_proof_bundle(&mut spool, &bytes, Profile::Strict, &durable)
        .expect("export change proof bundle");
    assert_eq!(receipt.envelope_digest, expected_full_digest);
    assert_eq!(
        pqvcs_wire_proofs::change_proof::change_proof_envelope_decode_count() - env_before,
        1
    );
    assert_eq!(
        pqvcs_wire_proofs::offline_bundle::offline_capsule_read_count() - offline_cap_before,
        0
    );
    assert_eq!(pqvcs_wire::capsule::capsule_decode_count() - cap_before, 1);
}
