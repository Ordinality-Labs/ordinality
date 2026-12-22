//! Export parity verification for free HTTP and offline kind-2 proof bundles.
//!
//! Task 5.19 closes the status-only gap left by task 5.18.  The HTTP response
//! body is independently reread with the same capsule reader used for a local
//! offline bundle.  The two verified reads must agree on byte length, manifest
//! hash, whole-bundle transport digest, every section item digest, and the
//! structural closure facts extracted from sections 6 and 12.  A returned HTTP
//! status or receipt is checked only after those byte-backed facts agree.
//!
//! This module does not turn a redacted commitment into raw-content assurance,
//! and it does not reimplement the section verifier composition owned by the
//! proof-verification tasks.  It establishes the transport-visible closure and
//! exact equality evidence needed to prove that the HTTP convenience export is
//! byte-for-byte the free offline export, including after an interrupted
//! transfer is retried.

use std::fmt;

use aws_lc_rs::digest;

use crate::http_export::HttpExportReceipt;
use pqvcs_server_error::error::ErrorClass;
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_proofs::offline_bundle::{
    read_offline_capsule, stream_capsule_item, OfflineBundleBudget, OfflineBundleBytes,
    OfflineBundleChunkSink, OfflineBundleError, OfflineCapsuleIndex,
};
use pqvcs_server_proofs::proof_preimage::{
    encoded_typed_id, OccurrenceKey, PreimageForm, PreimageItem,
};
use pqvcs_wire::capsule::Id;

/// One independently hashed capsule section.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportSectionDigest {
    /// Capsule section type.
    pub kind: u64,
    /// Exact encoded section-body length.
    pub body_len: u64,
    /// SHA-384 of each item payload in wire order. These are comparison
    /// digests only; they are not proof trust anchors.
    pub item_digests: Vec<[u8; 48]>,
}

/// Object role established by structural closure verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExportObjectRole {
    /// Variant 1 raw bytes hashed exactly to the manifest object ID.
    RawContent,
    /// Variant 2 marker bytes are closed only to their declared original ID.
    /// This is not raw-content assurance and not global-erasure assurance.
    RedactedCommitment,
}

/// One object-closure fact extracted from section 12.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportObjectClosureFact {
    /// Manifest object ID closed by this section-12 item.
    pub original: Id,
    /// Role verified for the item.
    pub role: ExportObjectRole,
    /// Exact item content length (the `B(content)` payload length).
    pub content_len: u64,
}

/// Structural proof-closure facts used for parity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportClosureFacts {
    /// Number of canonically ordered section-6 preimage items.
    pub preimage_items: usize,
    /// Exact distinct section-6 occurrence keys in canonical order. The key
    /// carries the native payload hash rather than a transport-only digest.
    pub preimage_occurrences: Vec<OccurrenceKey>,
    /// Number of distinct section-6 form-5 closure preimages.
    pub closure_preimages: usize,
    /// Number of section-12 object items.
    pub object_items: usize,
    /// Number of section-12 raw objects whose native hash matched the manifest ID.
    pub raw_objects: usize,
    /// Number of section-12 redacted commitments. These are never counted as raw content.
    pub redacted_commitments: usize,
    /// Per-object closure facts in manifest/canonical section-12 order.
    pub objects: Vec<ExportObjectClosureFact>,
}

/// A proof capsule independently reread and hashed by this module.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedExportCapsule {
    /// Exact encoded capsule length.
    pub byte_len: u64,
    /// SHA-384 transport digest over all encoded capsule bytes.
    pub bundle_digest: [u8; 48],
    /// Verified SHA-384 over the exact manifest bytes.
    pub manifest_hash: [u8; 48],
    /// Hash-preserving section index.
    pub sections: Vec<ExportSectionDigest>,
    /// Structural closure facts from sections 6 and 12.
    pub closure: ExportClosureFacts,
}

/// Successful parity evidence shared by the HTTP and offline exports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExportParityReport {
    /// Common encoded capsule length.
    pub byte_len: u64,
    /// Common whole-capsule transport digest.
    pub bundle_digest: [u8; 48],
    /// Common verified manifest digest.
    pub manifest_hash: [u8; 48],
    /// Number of capsule sections; always twelve for a valid kind-2 capsule.
    pub section_count: usize,
    /// Total number of item payloads compared by digest.
    pub item_count: usize,
    /// Common closure facts.
    pub closure: ExportClosureFacts,
}

/// Why export parity verification failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExportParityError {
    /// One standalone byte object failed independent capsule verification.
    Read(OfflineBundleError),
    /// The offline byte object failed independent capsule verification.
    OfflineRead(OfflineBundleError),
    /// The HTTP byte object failed independent capsule verification.
    HttpRead(OfflineBundleError),
    /// A proof-preimage item was malformed or not canonically ordered.
    ClosurePreimage(pqvcs_server_proofs::proof_preimage::PreimageError),
    /// Structural object closure failed at a stable field or predicate.
    ObjectClosure {
        /// Stable field or predicate name.
        field: &'static str,
    },
    /// The two independently verified capsules disagree.
    ParityMismatch {
        /// Stable field or predicate name.
        field: &'static str,
    },
    /// The HTTP status does not indicate a successful export after byte parity passed.
    HttpStatus {
        /// Returned status.
        status: u16,
    },
    /// The returned transport receipt disagrees with independently verified bytes.
    ReceiptMismatch {
        /// Stable field or predicate name.
        field: &'static str,
    },
    /// Bytes represented as an interrupted transfer already form a complete capsule.
    InterruptedTransferAccepted,
    /// Caller-supplied parity input is structurally invalid.
    InvalidInput(&'static str),
}

impl ExportParityError {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Read(error) | Self::OfflineRead(error) | Self::HttpRead(error) => error.code(),
            Self::ClosurePreimage(error) => error.code(),
            Self::ObjectClosure { .. } => "ERR_EXPORT_PARITY_OBJECT_CLOSURE",
            Self::ParityMismatch { .. } => "ERR_EXPORT_PARITY_MISMATCH",
            Self::HttpStatus { .. } => "ERR_EXPORT_PARITY_HTTP_STATUS",
            Self::ReceiptMismatch { .. } => "ERR_EXPORT_PARITY_RECEIPT_MISMATCH",
            Self::InterruptedTransferAccepted => "ERR_EXPORT_PARITY_INTERRUPTION_COMPLETE",
            Self::InvalidInput(_) => "ERR_EXPORT_PARITY_INVALID_INPUT",
        }
    }

    /// Broad canonical error class.
    pub fn class(&self) -> ErrorClass {
        match self {
            Self::Read(error) | Self::OfflineRead(error) | Self::HttpRead(error) => match error {
                OfflineBundleError::Storage(_) => ErrorClass::Storage,
                OfflineBundleError::ResourceLimit { .. } => ErrorClass::ResourceExhausted,
                _ => ErrorClass::InvalidInput,
            },
            Self::ClosurePreimage(_) | Self::ObjectClosure { .. } => ErrorClass::InvalidInput,
            Self::ParityMismatch { .. } | Self::ReceiptMismatch { .. } => ErrorClass::Conflict,
            Self::HttpStatus { .. } => ErrorClass::Conflict,
            Self::InterruptedTransferAccepted | Self::InvalidInput(_) => ErrorClass::InvalidInput,
        }
    }
}

impl fmt::Display for ExportParityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for ExportParityError {}

#[derive(Debug)]
struct AnalyzedItem {
    digest: [u8; 48],
    preimage: Option<PreimageItem>,
    object: Option<Section12Item>,
}

struct ItemAnalysisSink {
    item_digest: digest::Context,
    preimage_bytes: Option<Vec<u8>>,
    object_parser: Option<Section12StreamParser>,
    parse_error: Option<ExportParityError>,
}

impl fmt::Debug for ItemAnalysisSink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ItemAnalysisSink")
            .field("preimage_len", &self.preimage_bytes.as_ref().map(Vec::len))
            .field("object_parser", &self.object_parser)
            .field("parse_error", &self.parse_error)
            .finish_non_exhaustive()
    }
}

impl ItemAnalysisSink {
    fn new(section: u64) -> Self {
        Self {
            item_digest: digest::Context::new(&digest::SHA384),
            preimage_bytes: (section == 6).then(Vec::new),
            object_parser: (section == 12).then(Section12StreamParser::new),
            parse_error: None,
        }
    }

    fn finish(mut self) -> Result<AnalyzedItem, ExportParityError> {
        if let Some(error) = self.parse_error.take() {
            return Err(error);
        }
        let digest = self.item_digest.finish();
        let mut item_digest = [0u8; 48];
        item_digest.copy_from_slice(digest.as_ref());
        let preimage = self
            .preimage_bytes
            .as_deref()
            .map(PreimageItem::decode)
            .transpose()
            .map_err(ExportParityError::ClosurePreimage)?;
        let object = self
            .object_parser
            .take()
            .map(Section12StreamParser::finish)
            .transpose()?;
        Ok(AnalyzedItem {
            digest: item_digest,
            preimage,
            object,
        })
    }
}

impl OfflineBundleChunkSink for ItemAnalysisSink {
    fn write_chunk(
        &mut self,
        bytes: &[u8],
    ) -> Result<(), pqvcs_server_error::error::StorageFailure> {
        self.item_digest.update(bytes);
        if let Some(preimage) = &mut self.preimage_bytes {
            preimage.extend_from_slice(bytes);
        }
        if let Some(parser) = &mut self.object_parser {
            if let Err(error) = parser.feed(bytes) {
                self.parse_error = Some(error);
                return Err(pqvcs_server_error::error::StorageFailure::Corrupted);
            }
        }
        Ok(())
    }
}

fn analyze_item<R: OfflineBundleBytes + ?Sized>(
    bytes: &mut R,
    index: &OfflineCapsuleIndex,
    section: u64,
    item: usize,
    read_error: fn(OfflineBundleError) -> ExportParityError,
) -> Result<AnalyzedItem, ExportParityError> {
    let mut sink = ItemAnalysisSink::new(section);
    let stream_result = stream_capsule_item(bytes, index, section, item, &mut sink, 8_192);
    if sink.parse_error.is_some() {
        return sink.finish();
    }
    stream_result.map_err(read_error)?;
    sink.finish()
}

fn native_alg(id: &Id) -> Option<HashAlg> {
    HashAlg::from_name(&id.0).filter(|alg| id.1.len() == alg.width())
}

fn validate_manifest_native_ids(index: &OfflineCapsuleIndex) -> Result<(), ExportParityError> {
    let manifest = &index.manifest;
    let mut ids = vec![&manifest.subject, &manifest.result];
    ids.extend(manifest.objects.iter());
    ids.extend(manifest.statements.iter());
    if ids.into_iter().all(|id| native_alg(id).is_some()) {
        Ok(())
    } else {
        Err(ExportParityError::ObjectClosure {
            field: "manifest.nativeId",
        })
    }
}

fn preimage_key(item: &PreimageItem) -> Result<(u64, u64, Vec<u8>), ExportParityError> {
    let encoded = encoded_typed_id(&item.subject).map_err(ExportParityError::ClosurePreimage)?;
    Ok((item.seq, item.form.code(), encoded))
}

fn verify_preimage_closure(items: &[PreimageItem]) -> Result<usize, ExportParityError> {
    let mut previous = None;
    let mut closures = 0usize;
    for item in items {
        let key = preimage_key(item)?;
        if previous.as_ref().is_some_and(|prior| *prior >= key) {
            return Err(ExportParityError::ObjectClosure {
                field: "section6.canonicalOrder",
            });
        }
        previous = Some(key);
        if item.form == PreimageForm::PbClosure {
            closures = closures.saturating_add(1);
        }
    }
    Ok(closures)
}

#[derive(Debug)]
struct Section12Item {
    original: Id,
    variant: u64,
    content_len: u64,
    raw_digest: Option<Vec<u8>>,
}

/// Incremental parser for `ID(original)||U(variant)||B(content)`. Raw content
/// is hashed as it streams past; only the small fixed-size header is retained.
struct Section12StreamParser {
    header: Vec<u8>,
    parsed: Option<Section12Item>,
    content_remaining: u64,
    content_digest: Option<digest::Context>,
}

impl fmt::Debug for Section12StreamParser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Section12StreamParser")
            .field("header_len", &self.header.len())
            .field("parsed", &self.parsed)
            .field("content_remaining", &self.content_remaining)
            .finish_non_exhaustive()
    }
}

fn closure_slice<'a>(
    bytes: &'a [u8],
    start: usize,
    len: usize,
    field: &'static str,
) -> Result<&'a [u8], ExportParityError> {
    let end = start
        .checked_add(len)
        .ok_or(ExportParityError::ObjectClosure { field })?;
    bytes
        .get(start..end)
        .ok_or(ExportParityError::ObjectClosure { field })
}

impl Section12StreamParser {
    fn new() -> Self {
        Self {
            header: Vec::with_capacity(90),
            parsed: None,
            content_remaining: 0,
            content_digest: None,
        }
    }

    fn u32_at(&self, offset: usize, field: &'static str) -> Result<u32, ExportParityError> {
        let bytes = closure_slice(&self.header, offset, 4, field)?;
        Ok(u32::from_be_bytes(
            bytes
                .try_into()
                .map_err(|_| ExportParityError::ObjectClosure { field })?,
        ))
    }

    fn closure_error<T>(field: &'static str) -> Result<T, ExportParityError> {
        Err(ExportParityError::ObjectClosure { field })
    }

    fn required_header_len(&self) -> Result<usize, ExportParityError> {
        if self.header.len() < 4 {
            return Ok(4);
        }
        if self.u32_at(0, "section12.algorithmLength")? != 6 {
            return Self::closure_error("section12.algorithmLength");
        }
        if self.header.len() < 10 {
            return Ok(10);
        }
        let alg = HashAlg::from_name(closure_slice(&self.header, 4, 6, "section12.nativeId")?)
            .ok_or(ExportParityError::ObjectClosure {
                field: "section12.nativeId",
            })?;
        if self.header.len() < 14 {
            return Ok(14);
        }
        if usize::try_from(self.u32_at(10, "section12.digestLength")?).unwrap_or(usize::MAX)
            != alg.width()
        {
            return Self::closure_error("section12.digestLength");
        }
        14usize
            .checked_add(alg.width())
            .and_then(|value| value.checked_add(12))
            .ok_or(ExportParityError::ObjectClosure {
                field: "section12.headerLength",
            })
    }

    fn parse_header(&mut self) -> Result<(), ExportParityError> {
        let alg = HashAlg::from_name(closure_slice(&self.header, 4, 6, "section12.nativeId")?)
            .ok_or(ExportParityError::ObjectClosure {
                field: "section12.nativeId",
            })?;
        let digest_end =
            14usize
                .checked_add(alg.width())
                .ok_or(ExportParityError::ObjectClosure {
                    field: "section12.headerLength",
                })?;
        let digest_bytes =
            closure_slice(&self.header, 14, alg.width(), "section12.digest")?.to_vec();
        let variant_bytes = closure_slice(&self.header, digest_end, 8, "section12.variant")?;
        let variant = u64::from_be_bytes(variant_bytes.try_into().map_err(|_| {
            ExportParityError::ObjectClosure {
                field: "section12.variant",
            }
        })?);
        let content_len_offset =
            digest_end
                .checked_add(8)
                .ok_or(ExportParityError::ObjectClosure {
                    field: "section12.contentLength",
                })?;
        let content_len = u64::from(self.u32_at(content_len_offset, "section12.contentLength")?);
        if !matches!(variant, 1 | 2) {
            return Self::closure_error("section12.variant");
        }
        self.content_remaining = content_len;
        self.content_digest = (variant == 1).then(|| {
            let algorithm = match alg {
                HashAlg::Sha384 => &digest::SHA384,
                HashAlg::Sha512 => &digest::SHA512,
            };
            digest::Context::new(algorithm)
        });
        self.parsed = Some(Section12Item {
            original: (alg.name().to_vec(), digest_bytes),
            variant,
            content_len,
            raw_digest: None,
        });
        Ok(())
    }

    fn feed(&mut self, mut bytes: &[u8]) -> Result<(), ExportParityError> {
        while self.parsed.is_none() && !bytes.is_empty() {
            let needed = self.required_header_len()?;
            let take = needed.saturating_sub(self.header.len()).min(bytes.len());
            let head = bytes.get(..take).ok_or(ExportParityError::ObjectClosure {
                field: "section12.headerLength",
            })?;
            self.header.extend_from_slice(head);
            bytes = bytes.get(take..).ok_or(ExportParityError::ObjectClosure {
                field: "section12.headerLength",
            })?;
            if self.header.len() == needed && needed > 14 {
                self.parse_header()?;
            }
        }
        if bytes.is_empty() {
            return Ok(());
        }
        if self.content_remaining == 0 {
            return Self::closure_error("section12.trailingBytes");
        }
        let take = usize::try_from(self.content_remaining)
            .unwrap_or(usize::MAX)
            .min(bytes.len());
        if let Some(context) = &mut self.content_digest {
            let content = bytes.get(..take).ok_or(ExportParityError::ObjectClosure {
                field: "section12.contentLength",
            })?;
            context.update(content);
        }
        self.content_remaining = self
            .content_remaining
            .checked_sub(u64::try_from(take).map_err(|_| ExportParityError::InvalidInput("usize"))?)
            .ok_or(ExportParityError::ObjectClosure {
                field: "section12.contentLength",
            })?;
        if take != bytes.len() {
            return Self::closure_error("section12.trailingBytes");
        }
        Ok(())
    }

    fn finish(mut self) -> Result<Section12Item, ExportParityError> {
        let mut item = self.parsed.take().ok_or(ExportParityError::ObjectClosure {
            field: "section12.truncated",
        })?;
        if self.content_remaining != 0 {
            return Self::closure_error("section12.truncated");
        }
        match item.variant {
            1 if item.content_len == 0 => return Self::closure_error("section12.rawEmpty"),
            2 if item.content_len == 0 => return Self::closure_error("section12.markerEmpty"),
            _ => {}
        }
        if let Some(context) = self.content_digest.take() {
            item.raw_digest = Some(context.finish().as_ref().to_vec());
        }
        Ok(item)
    }
}

fn verify_object_closure(
    manifest_objects: &[Id],
    items: &[Section12Item],
) -> Result<ExportClosureFacts, ExportParityError> {
    if manifest_objects.len() != items.len() {
        return Err(ExportParityError::ObjectClosure {
            field: "section12.objectCount",
        });
    }
    let mut facts = Vec::with_capacity(items.len());
    let mut raw_objects = 0usize;
    let mut redacted_commitments = 0usize;
    for (expected, item) in manifest_objects.iter().zip(items) {
        if item.original != *expected {
            return Err(ExportParityError::ObjectClosure {
                field: "section12.objectOrder",
            });
        }
        native_alg(expected).ok_or(ExportParityError::ObjectClosure {
            field: "section12.nativeId",
        })?;
        let role = match item.variant {
            1 => {
                if item.raw_digest.as_deref() != Some(expected.1.as_slice()) {
                    return Err(ExportParityError::ObjectClosure {
                        field: "section12.rawObjectHash",
                    });
                }
                raw_objects = raw_objects.saturating_add(1);
                ExportObjectRole::RawContent
            }
            2 => {
                redacted_commitments = redacted_commitments.saturating_add(1);
                ExportObjectRole::RedactedCommitment
            }
            _ => {
                return Err(ExportParityError::ObjectClosure {
                    field: "section12.variant",
                })
            }
        };
        facts.push(ExportObjectClosureFact {
            original: expected.clone(),
            role,
            content_len: item.content_len,
        });
    }
    Ok(ExportClosureFacts {
        preimage_items: 0,
        preimage_occurrences: Vec::new(),
        closure_preimages: 0,
        object_items: items.len(),
        raw_objects,
        redacted_commitments,
        objects: facts,
    })
}

/// Independently rereads one capsule and extracts the hash and closure facts
/// that must be identical between offline and HTTP exports.
///
/// The read scans to the final byte through [`read_offline_capsule`]; item
/// payloads are then reread by location and hashed.  Section-6 preimages must
/// decode and be canonically ordered.  Section 12 must close the manifest's
/// object registry exactly, and every raw object must hash to its declared ID.
/// Redacted markers are closure commitments only.
pub fn verify_export_capsule<R: OfflineBundleBytes + ?Sized>(
    bytes: &mut R,
    profile: Profile,
    budget: &OfflineBundleBudget,
) -> Result<VerifiedExportCapsule, ExportParityError> {
    let index = read_offline_capsule(bytes, profile, budget).map_err(ExportParityError::Read)?;
    verify_indexed_export_capsule(bytes, &index, ExportParityError::Read)
}

fn verify_indexed_export_capsule<R: OfflineBundleBytes + ?Sized>(
    bytes: &mut R,
    index: &OfflineCapsuleIndex,
    read_error: fn(OfflineBundleError) -> ExportParityError,
) -> Result<VerifiedExportCapsule, ExportParityError> {
    validate_manifest_native_ids(index)?;
    let mut sections = Vec::with_capacity(index.sections.len());
    let mut preimages = Vec::new();
    let mut objects = Vec::new();
    for section in &index.sections {
        let mut item_digests = Vec::with_capacity(section.items.len());
        for item_index in 0..section.items.len() {
            let item = analyze_item(bytes, index, section.kind, item_index, read_error)?;
            item_digests.push(item.digest);
            if let Some(preimage) = item.preimage {
                preimages.push(preimage);
            }
            if let Some(object) = item.object {
                objects.push(object);
            }
        }
        sections.push(ExportSectionDigest {
            kind: section.kind,
            body_len: section.body_len,
            item_digests,
        });
    }
    let closure_preimages = verify_preimage_closure(&preimages)?;
    let mut closure = verify_object_closure(&index.manifest.objects, &objects)?;
    closure.preimage_items = preimages.len();
    closure.preimage_occurrences = preimages.iter().map(PreimageItem::key).collect();
    closure.closure_preimages = closure_preimages;
    Ok(VerifiedExportCapsule {
        byte_len: index.byte_len,
        bundle_digest: index.bundle_digest,
        manifest_hash: index.manifest_hash,
        sections,
        closure,
    })
}

fn mismatch(field: &'static str) -> ExportParityError {
    ExportParityError::ParityMismatch { field }
}

/// Compares two independently verified exports.  Equality is byte-backed: the
/// whole-capsule digest, manifest digest, section/item digest vectors and
/// closure facts must all agree.
pub fn compare_verified_exports(
    offline: &VerifiedExportCapsule,
    http: &VerifiedExportCapsule,
) -> Result<ExportParityReport, ExportParityError> {
    if offline.byte_len != http.byte_len {
        return Err(mismatch("byteLen"));
    }
    if offline.bundle_digest != http.bundle_digest {
        return Err(mismatch("bundleDigest"));
    }
    if offline.manifest_hash != http.manifest_hash {
        return Err(mismatch("manifestHash"));
    }
    if offline.sections.len() != http.sections.len() {
        return Err(mismatch("sectionCount"));
    }
    let mut item_count = 0usize;
    for (offline_section, http_section) in offline.sections.iter().zip(&http.sections) {
        if offline_section.kind != http_section.kind {
            return Err(mismatch("sectionKind"));
        }
        if offline_section.body_len != http_section.body_len {
            return Err(mismatch("sectionBodyLen"));
        }
        if offline_section.item_digests.len() != http_section.item_digests.len() {
            return Err(mismatch("sectionItemCount"));
        }
        for (offline_item, http_item) in offline_section
            .item_digests
            .iter()
            .zip(&http_section.item_digests)
        {
            if offline_item != http_item {
                return Err(mismatch("sectionItemDigest"));
            }
        }
        item_count = item_count.saturating_add(offline_section.item_digests.len());
    }
    if offline.closure != http.closure {
        return Err(mismatch("closure"));
    }
    Ok(ExportParityReport {
        byte_len: offline.byte_len,
        bundle_digest: offline.bundle_digest,
        manifest_hash: offline.manifest_hash,
        section_count: offline.sections.len(),
        item_count,
        closure: offline.closure.clone(),
    })
}

fn verify_one<R: OfflineBundleBytes + ?Sized>(
    bytes: &mut R,
    profile: Profile,
    budget: &OfflineBundleBudget,
) -> Result<VerifiedExportCapsule, ExportParityError> {
    let index =
        read_offline_capsule(bytes, profile, budget).map_err(ExportParityError::HttpRead)?;
    verify_indexed_export_capsule(bytes, &index, ExportParityError::HttpRead)
}

fn verify_offline<R: OfflineBundleBytes + ?Sized>(
    bytes: &mut R,
    profile: Profile,
    budget: &OfflineBundleBudget,
) -> Result<VerifiedExportCapsule, ExportParityError> {
    let index =
        read_offline_capsule(bytes, profile, budget).map_err(ExportParityError::OfflineRead)?;
    verify_indexed_export_capsule(bytes, &index, ExportParityError::OfflineRead)
}

/// Verifies byte-for-byte parity between a free offline bundle and one HTTP
/// export response body.
///
/// Both bodies are read to their authenticated closing byte before status or
/// receipt metadata is considered.  A `200` status cannot make a truncated,
/// substituted or semantically unclosed body successful; conversely matching
/// bytes do not excuse a wrong HTTP status or a false transport receipt.
pub fn verify_http_offline_parity<O, H>(
    offline: &mut O,
    http: &mut H,
    http_status: u16,
    http_receipt: Option<&HttpExportReceipt>,
    profile: Profile,
    budget: &OfflineBundleBudget,
) -> Result<ExportParityReport, ExportParityError>
where
    O: OfflineBundleBytes + ?Sized,
    H: OfflineBundleBytes + ?Sized,
{
    let offline_verified = verify_offline(offline, profile, budget)?;
    let http_verified = verify_one(http, profile, budget)?;
    let report = compare_verified_exports(&offline_verified, &http_verified)?;
    if http_status != 200 {
        return Err(ExportParityError::HttpStatus {
            status: http_status,
        });
    }
    if let Some(receipt) = http_receipt {
        if receipt.byte_len != report.byte_len {
            return Err(ExportParityError::ReceiptMismatch { field: "byteLen" });
        }
        if receipt.bundle_digest != report.bundle_digest {
            return Err(ExportParityError::ReceiptMismatch {
                field: "bundleDigest",
            });
        }
        if receipt.manifest_hash != report.manifest_hash {
            return Err(ExportParityError::ReceiptMismatch {
                field: "manifestHash",
            });
        }
    }
    Ok(report)
}

fn http_storage_error(failure: pqvcs_server_error::error::StorageFailure) -> ExportParityError {
    ExportParityError::HttpRead(OfflineBundleError::Storage(failure))
}

fn read_exact_at<R: OfflineBundleBytes + ?Sized>(
    bytes: &mut R,
    mut offset: u64,
    out: &mut [u8],
) -> Result<(), ExportParityError> {
    let mut filled = 0usize;
    while filled < out.len() {
        let Some(slot) = out.get_mut(filled..) else {
            return Err(http_storage_error(
                pqvcs_server_error::error::StorageFailure::Corrupted,
            ));
        };
        let count = bytes.read_at(offset, slot).map_err(http_storage_error)?;
        if count == 0 || count > slot.len() {
            return Err(http_storage_error(
                pqvcs_server_error::error::StorageFailure::Corrupted,
            ));
        }
        filled = filled.checked_add(count).ok_or(http_storage_error(
            pqvcs_server_error::error::StorageFailure::BoundsExceeded,
        ))?;
        offset = offset
            .checked_add(u64::try_from(count).map_err(|_| {
                http_storage_error(pqvcs_server_error::error::StorageFailure::BoundsExceeded)
            })?)
            .ok_or(http_storage_error(
                pqvcs_server_error::error::StorageFailure::BoundsExceeded,
            ))?;
    }
    Ok(())
}

/// Verifies that the bytes captured before interruption are an exact prefix
/// of the retried response. Without this pin, arbitrary garbage could be
/// presented as interruption evidence alongside an unrelated successful retry.
fn verify_retry_prefix<I, R>(interrupted: &mut I, retry: &mut R) -> Result<(), ExportParityError>
where
    I: OfflineBundleBytes + ?Sized,
    R: OfflineBundleBytes + ?Sized,
{
    let interrupted_len = interrupted.byte_len().map_err(http_storage_error)?;
    let retry_len = retry.byte_len().map_err(http_storage_error)?;
    if interrupted_len > retry_len {
        return Err(mismatch("retryPrefixLen"));
    }
    let mut offset = 0u64;
    let mut interrupted_buf = [0u8; 8_192];
    let mut retry_buf = [0u8; 8_192];
    while offset < interrupted_len {
        let remaining = interrupted_len
            .checked_sub(offset)
            .ok_or(http_storage_error(
                pqvcs_server_error::error::StorageFailure::Corrupted,
            ))?;
        let wanted = usize::try_from(remaining.min(8_192)).map_err(|_| {
            http_storage_error(pqvcs_server_error::error::StorageFailure::BoundsExceeded)
        })?;
        let Some(interrupted_slot) = interrupted_buf.get_mut(..wanted) else {
            return Err(http_storage_error(
                pqvcs_server_error::error::StorageFailure::Corrupted,
            ));
        };
        let Some(retry_slot) = retry_buf.get_mut(..wanted) else {
            return Err(http_storage_error(
                pqvcs_server_error::error::StorageFailure::Corrupted,
            ));
        };
        read_exact_at(interrupted, offset, interrupted_slot)?;
        read_exact_at(retry, offset, retry_slot)?;
        if interrupted_slot != retry_slot {
            return Err(mismatch("retryPrefix"));
        }
        offset = offset
            .checked_add(u64::try_from(wanted).map_err(|_| {
                http_storage_error(pqvcs_server_error::error::StorageFailure::BoundsExceeded)
            })?)
            .ok_or(http_storage_error(
                pqvcs_server_error::error::StorageFailure::BoundsExceeded,
            ))?;
    }
    Ok(())
}

/// Verifies that bytes captured from an interrupted HTTP transfer are not a
/// successful capsule, then verifies the exact retried response against the
/// free offline bundle.
///
/// The interrupted bytes must first be an exact prefix of the retried bytes.
/// This binds the interruption evidence to the same response instead of
/// accepting unrelated garbage next to a later successful retry.  If the
/// interrupted bytes already form a complete capsule this function refuses:
/// the input was not evidence of interruption-and-retry.  Their precise
/// truncation or corruption error is transport evidence for the caller and
/// need not be identical across systems.  The retry must then pass full
/// offline parity, including digest, closure, status and optional receipt
/// checks.
pub fn verify_interrupted_http_retry_parity<O, I, R>(
    offline: &mut O,
    interrupted: &mut I,
    retry: &mut R,
    retry_status: u16,
    retry_receipt: Option<&HttpExportReceipt>,
    profile: Profile,
    budget: &OfflineBundleBudget,
) -> Result<ExportParityReport, ExportParityError>
where
    O: OfflineBundleBytes + ?Sized,
    I: OfflineBundleBytes + ?Sized,
    R: OfflineBundleBytes + ?Sized,
{
    verify_retry_prefix(interrupted, retry)?;
    if verify_one(interrupted, profile, budget).is_ok() {
        return Err(ExportParityError::InterruptedTransferAccepted);
    }
    verify_http_offline_parity(offline, retry, retry_status, retry_receipt, profile, budget)
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_server_proofs::offline_bundle::{
        stream_encode_capsule, OfflineBundleInput, OfflineBundleSectionInput, SliceBundleBytes,
    };
    use pqvcs_wire_test_support::wire as e;

    #[derive(Debug)]
    struct VecSink(Vec<u8>);

    impl OfflineBundleChunkSink for VecSink {
        fn write_chunk(
            &mut self,
            bytes: &[u8],
        ) -> Result<(), pqvcs_server_error::error::StorageFailure> {
            self.0.extend_from_slice(bytes);
            Ok(())
        }
    }

    fn encoded_id(fill: u8) -> Vec<u8> {
        let mut out = e::b(b"sha384");
        out.extend(e::b(&[fill; 48]));
        out
    }

    fn manifest(objects: &[Vec<u8>]) -> Vec<u8> {
        let mut out = e::u(1);
        out.extend(e::d(0xd0));
        out.extend(e::d(0xa0));
        out.extend(encoded_id(0x10));
        out.extend(encoded_id(0x11));
        out.extend(e::u(41));
        out.extend(e::u(6));
        out.extend(e::list(objects));
        out.extend(e::list(&[]));
        out
    }

    fn input_for<'a>(manifest: &'a [u8], section12: Vec<&'a [u8]>) -> OfflineBundleInput<'a> {
        OfflineBundleInput {
            manifest_bytes: manifest,
            sections: (1..=12u64)
                .map(|kind| OfflineBundleSectionInput {
                    kind,
                    items: match kind {
                        1 => vec![&b"receipt"[..]],
                        12 => section12.clone(),
                        _ => Vec::new(),
                    },
                })
                .collect(),
            profile: Profile::Default,
        }
    }

    fn encoded(input: &OfflineBundleInput<'_>) -> Vec<u8> {
        let mut sink = VecSink(Vec::new());
        stream_encode_capsule(&mut sink, input, &OfflineBundleBudget::default()).expect("encode");
        sink.0
    }

    #[test]
    fn verifier_rejects_unclosed_or_wrong_raw_object() {
        let wrong_id = {
            let mut out = e::b(b"sha384");
            out.extend(e::b(&[9; 48]));
            out
        };
        let manifest = manifest(&[wrong_id]);
        let item = {
            let mut out = e::b(b"sha384");
            out.extend(e::b(&[9; 48]));
            out.extend(e::u(1));
            out.extend(e::b(b"not the right bytes"));
            out
        };
        let input = input_for(&manifest, vec![&item]);
        let bytes = encoded(&input);
        let mut slice = SliceBundleBytes::new(&bytes);
        let index = read_offline_capsule(
            &mut slice,
            Profile::Default,
            &OfflineBundleBudget::default(),
        )
        .expect("framing reads");
        let mut slice = SliceBundleBytes::new(&bytes);
        let error = verify_indexed_export_capsule(&mut slice, &index, ExportParityError::Read)
            .expect_err("raw object hash mismatch");
        assert_eq!(
            error,
            ExportParityError::ObjectClosure {
                field: "section12.rawObjectHash"
            }
        );
    }

    fn section12_item(alg: &[u8], digest_bytes: &[u8], variant: u64, content: &[u8]) -> Vec<u8> {
        let mut out = e::b(alg);
        out.extend(e::b(digest_bytes));
        out.extend(e::u(variant));
        out.extend(e::b(content));
        out
    }

    #[test]
    fn section12_stream_parser_hashes_sha512_content_across_single_byte_chunks() {
        let content: Vec<u8> = (0..257u32).map(|n| (n % 251) as u8).collect();
        let digest = digest::digest(&digest::SHA512, &content);
        let item = section12_item(b"sha512", digest.as_ref(), 1, &content);
        let mut parser = Section12StreamParser::new();
        for byte in item.chunks(1) {
            parser.feed(byte).expect("one-byte chunk feeds");
        }
        let parsed = parser.finish().expect("complete item");
        assert_eq!(parsed.content_len, u64::try_from(content.len()).unwrap());
        assert_eq!(parsed.raw_digest.as_deref(), Some(digest.as_ref()));
    }

    #[test]
    fn section12_stream_parser_rejects_truncation_and_trailing_bytes() {
        let content = b"content";
        let digest = digest::digest(&digest::SHA384, content);
        let item = section12_item(b"sha384", digest.as_ref(), 1, content);

        let mut truncated = Section12StreamParser::new();
        truncated
            .feed(&item[..item.len() - 1])
            .expect("prefix feeds");
        let error = truncated.finish().expect_err("truncated content");
        assert_eq!(
            error,
            ExportParityError::ObjectClosure {
                field: "section12.truncated"
            }
        );

        let mut trailing = Section12StreamParser::new();
        trailing.feed(&item).expect("complete item feeds");
        let error = trailing.feed(&[0]).expect_err("trailing byte");
        assert_eq!(
            error,
            ExportParityError::ObjectClosure {
                field: "section12.trailingBytes"
            }
        );
    }

    #[test]
    fn redacted_marker_closes_commitment_without_raw_content_assurance() {
        let object_id = {
            let mut out = e::b(b"sha384");
            out.extend(e::b(&[0x55; 48]));
            out
        };
        let manifest = manifest(&[object_id]);
        let item = section12_item(b"sha384", &[0x55; 48], 2, b"marker package");
        let input = input_for(&manifest, vec![&item]);
        let bytes = encoded(&input);
        let mut slice = SliceBundleBytes::new(&bytes);
        let verified = verify_export_capsule(
            &mut slice,
            Profile::Default,
            &OfflineBundleBudget::default(),
        )
        .expect("marker closure is structurally valid");
        assert_eq!(verified.closure.raw_objects, 0);
        assert_eq!(verified.closure.redacted_commitments, 1);
        assert_eq!(
            verified.closure.objects[0].role,
            ExportObjectRole::RedactedCommitment
        );
    }

    fn closure_preimage(seq: u64, fill: u8) -> Vec<u8> {
        let payload = pqvcs_server_proofs::proof_preimage::ClosurePayload {
            objects: Vec::new(),
            decision_tuple: b"decision".to_vec(),
            time_material: Vec::new(),
            policy_payload: b"policy".to_vec(),
        }
        .encode()
        .expect("closure payload");
        PreimageItem {
            seq,
            form: PreimageForm::PbClosure,
            subject: pqvcs_server_foundation::rec_codec::TypedId {
                alg: HashAlg::Sha384,
                digest: vec![fill; 48],
            },
            payload,
            envelope: Vec::new(),
            packages: Vec::new(),
            evidence: Vec::new(),
        }
        .encode()
        .expect("preimage")
    }

    #[test]
    fn section6_preimages_must_be_distinct_and_canonically_ordered() {
        let manifest = manifest(&[]);
        let first = closure_preimage(2, 0x70);
        let second = closure_preimage(1, 0x71);
        let mut input = input_for(&manifest, Vec::new());
        for section in &mut input.sections {
            if section.kind == 6 {
                section.items = vec![&first, &second];
            }
        }
        let bytes = encoded(&input);
        let mut slice = SliceBundleBytes::new(&bytes);
        let error = verify_export_capsule(
            &mut slice,
            Profile::Default,
            &OfflineBundleBudget::default(),
        )
        .expect_err("out-of-order occurrences refuse");
        assert_eq!(
            error,
            ExportParityError::ObjectClosure {
                field: "section6.canonicalOrder"
            }
        );
    }
}
