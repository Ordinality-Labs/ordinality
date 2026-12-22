//! Free HTTP streaming export of kind-2 proof capsules (task 5.18).
//!
//! This module is the sans-I/O boundary between an already authenticated
//! `http-request/v1` export request and the task-4.11 offline capsule encoder.
//! It performs no socket, filesystem, authentication or retry I/O. Request
//! authentication must already have verified the detached signature and
//! redeemed the request nonce. This boundary then binds the exact request-body
//! bytes to the signed body digest, decodes the route-local export selector,
//! validates the server-selected scope, and only then returns an
//! [`HttpExportPermit`]. The permit has no public constructor and is required
//! by [`HttpExportSource::scoped_export`], so an implementation of this
//! boundary cannot probe export existence before authorization without
//! bypassing the type boundary.
//!
//! The HTTP path is a convenience transport for the same canonical kind-2
//! capsule bytes produced by the free offline export. It is not a substitute
//! for that offline path: `offline_bundle::export_offline_bundle` remains a
//! local spool operation with no host, ticket, payment or network dependency.
//! This module intentionally reuses `stream_encode_capsule` rather than
//! implementing a second capsule framing.
//!
//! Completion is transport metadata supplied by the server-side proof
//! assembler. An ordinary writer may receive only evidence explicitly labelled
//! [`ProofCompletion::Incomplete`]; a complete export requires full domain-
//! audit entitlement. Semantic comparison of capsule closure and proof hashes
//! is task 5.19 and is deliberately outside this module.

use std::fmt;

use aws_lc_rs::digest;

use pqvcs_server_error::error::{ErrorClass, StorageFailure};
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::wire::{
    profile_from_id, profile_id, Reader, WireError, WireErrorKind,
};
use pqvcs_server_identity::http_request::{HashAlgorithm, HttpRequest, Method};
use pqvcs_server_proofs::offline_bundle::{
    stream_encode_capsule, OfflineBundleChunkSink, OfflineBundleError, OfflineBundleInput,
};
use pqvcs_server_proofs::proof_composition::ProofCompletion;
use pqvcs_wire::capsule::{decode_manifest, Id, SubjectKind};

/// Canonical signed route for the free streaming export endpoint.
///
/// HTTP request authentication has no GET discriminant in the M4 wire table;
/// the signed export request therefore uses POST even though it is read-only
/// with respect to server state.
pub const HTTP_EXPORT_ROUTE: &[u8] = b"/api/v1/proofs/export";
/// Required signed method for [`HTTP_EXPORT_ROUTE`].
pub const HTTP_EXPORT_METHOD: Method = Method::Post;
/// Conservative upper bound for the fixed-shape export selector body.
pub const MAX_HTTP_EXPORT_BODY_BYTES: usize = 512;

const SUBJECT_KIND_LAND: u64 = 1;
const SUBJECT_KIND_ARTIFACT: u64 = 2;

fn put_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn put_b(out: &mut Vec<u8>, bytes: &[u8], field: &'static str) -> Result<(), HttpExportError> {
    let len = u32::try_from(bytes.len()).map_err(|_| HttpExportError::malformed(field, 0))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

fn put_id(out: &mut Vec<u8>, id: &Id, field: &'static str) -> Result<(), HttpExportError> {
    put_b(out, &id.0, field)?;
    put_b(out, &id.1, field)
}

fn body_digest(algorithm: HashAlgorithm, body: &[u8]) -> Vec<u8> {
    let algorithm = match algorithm {
        HashAlgorithm::Sha384 => &digest::SHA384,
        HashAlgorithm::Sha512 => &digest::SHA512,
    };
    digest::digest(algorithm, body).as_ref().to_vec()
}

fn id_width(id: &Id) -> Option<usize> {
    match id.0.as_slice() {
        b"sha384" if id.1.len() == 48 => Some(48),
        b"sha512" if id.1.len() == 64 => Some(64),
        _ => None,
    }
}

/// Exact export selector carried as the signed entity body of the export
/// request.
///
/// The body grammar is local to [`HTTP_EXPORT_ROUTE`] and is domain-separated
/// by the enclosing signed `http-request/v1` record rather than by a new
/// top-level wire-record tag:
///
/// `U(subjectKind) || D(repository) || ID(subject) || ID(result) ||
/// U(seq) || U(index) || B(profile)`
///
/// The selector intentionally pins every manifest identity field. A server
/// proof assembler cannot answer the authorized request with a capsule for a
/// neighboring subject, result, position, repository or verification profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpExportSelector {
    /// Land or artifact subject kind.
    pub subject_kind: SubjectKind,
    /// Raw repository identifier. It must equal the repository in CTX.
    pub repo: [u8; 16],
    /// Entry ID for a land or statement ID for an artifact.
    pub subject: Id,
    /// Result-tree ID for a land or artifact-object ID for an artifact.
    pub result: Id,
    /// Journal sequence being exported.
    pub seq: u64,
    /// Repository-log index being exported.
    pub index: u64,
    /// Verification profile requested for the capsule.
    pub profile: Profile,
}

impl HttpExportSelector {
    /// Encodes the exact canonical selector body signed by the enclosing
    /// `http-request/v1` record.
    pub fn encode(&self) -> Result<Vec<u8>, HttpExportError> {
        self.validated()?;
        let mut out = Vec::new();
        let kind = match self.subject_kind {
            SubjectKind::Land => SUBJECT_KIND_LAND,
            SubjectKind::Artifact => SUBJECT_KIND_ARTIFACT,
        };
        put_u64(&mut out, kind);
        put_b(&mut out, &self.repo, "repository")?;
        put_id(&mut out, &self.subject, "subject")?;
        put_id(&mut out, &self.result, "result")?;
        put_u64(&mut out, self.seq);
        put_u64(&mut out, self.index);
        put_b(&mut out, profile_id(self.profile), "profile")?;
        if out.len() > MAX_HTTP_EXPORT_BODY_BYTES {
            return Err(HttpExportError::malformed("body", out.len()));
        }
        Ok(out)
    }

    /// Decodes one exact canonical selector body. Every byte must be consumed.
    pub fn decode(bytes: &[u8]) -> Result<Self, WireError> {
        let mut reader = Reader::new(bytes);
        let kind = reader.u("subjectKind")?;
        let subject_kind = match kind {
            SUBJECT_KIND_LAND => SubjectKind::Land,
            SUBJECT_KIND_ARTIFACT => SubjectKind::Artifact,
            _ => return Err(reader.bad(WireErrorKind::InvalidValue, "subjectKind")),
        };
        let repo = reader.d("repository")?;
        let subject = reader.id("subject")?;
        let result = reader.id("result")?;
        if subject.0 != result.0 {
            return Err(reader.bad(WireErrorKind::InvalidValue, "result"));
        }
        let seq = reader.u("seq")?;
        let index = reader.u("index")?;
        let profile_id = reader.b("profile")?;
        let profile = profile_from_id(profile_id)
            .ok_or_else(|| reader.bad(WireErrorKind::InvalidValue, "profile"))?;
        reader.finish()?;
        Ok(Self {
            subject_kind,
            repo,
            subject,
            result,
            seq,
            index,
            profile,
        })
    }

    /// Validates structural invariants that do not depend on server scope.
    fn validated(&self) -> Result<(), HttpExportError> {
        if id_width(&self.subject).is_none() {
            return Err(HttpExportError::malformed("subject", 0));
        }
        if id_width(&self.result).is_none() {
            return Err(HttpExportError::malformed("result", 0));
        }
        if self.subject.0 != self.result.0 {
            return Err(HttpExportError::malformed("resultAlgorithm", 0));
        }
        Ok(())
    }
}

/// Server-selected authority scope for the export route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct HttpExportScope {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Domain journal.
    pub journal: [u8; 16],
    /// Repository containing the exported subject. Export is never a domain-wide operation.
    pub repo: [u8; 16],
    /// Target log.
    pub target_log: [u8; 16],
    /// Signed policy epoch active for the route.
    pub policy_epoch: u64,
}

/// Authorization outcome for the authenticated principal.
///
/// Like proof serving, this enum is a server-established fact, not a client
/// assertion. The task-5.18 boundary consumes the outcome so ordering and
/// completion labelling are enforceable in the sans-I/O core; derivation of the
/// outcome from policy, privacy closure and roster state belongs to the route
/// composition that calls this module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HttpExportEntitlement {
    /// Principal may audit the complete domain evidence needed by the capsule.
    FullDomainAudit,
    /// Principal may receive only its permitted evidence and an incomplete label.
    OrdinaryWriter,
}

/// Input to export authorization.
#[derive(Debug)]
pub struct HttpExportAuthorizationInput<'a> {
    /// Authenticated request. Authentication and nonce redemption have already happened.
    pub request: &'a HttpRequest,
    /// Exact HTTP entity bytes whose digest is pinned by `request.body`.
    pub body: &'a [u8],
    /// Server-selected scope for the route.
    pub scope: HttpExportScope,
    /// Authorization outcome for the authenticated principal. `None` is denied.
    pub entitlement: Option<HttpExportEntitlement>,
}

/// Why a free HTTP export was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpExportError {
    /// Export selector or authorization input is malformed; position is exact
    /// where it is backed by a body byte and zero for a structural invariant.
    MalformedInput {
        /// Stable field or predicate name.
        field: &'static str,
        /// Exact byte position when meaningful.
        position: usize,
    },
    /// Canonical selector decoding failed.
    SelectorWire(WireError),
    /// The signed method is not POST.
    MethodMismatch,
    /// The signed route is not the export route.
    RouteMismatch,
    /// The supplied entity does not hash to the signed body ID.
    BodyDigestMismatch,
    /// The signed context, server scope and selector disagree.
    ScopeMismatch {
        /// Stable scope field name.
        field: &'static str,
    },
    /// The principal has no export entitlement. This outcome deliberately
    /// carries no existence or neighboring-scope information.
    Concealed,
    /// An ordinary writer cannot receive a complete export.
    CompletionNotAuthorized,
    /// No export evidence exists for an authorized request.
    ExportUnavailable,
    /// Server evidence does not match the exact authorized selector or is not
    /// internally valid. This is a server-side evidence failure, not a client
    /// malformed-input outcome.
    InvalidEvidence {
        /// Stable field or predicate name.
        field: &'static str,
    },
    /// Canonical manifest bytes in server evidence are malformed.
    EvidenceWire(WireError),
    /// The local streaming encoder or response sink failed.
    Bundle(OfflineBundleError),
    /// The evidence source failed after authorization.
    Storage(StorageFailure),
}

impl HttpExportError {
    fn malformed(field: &'static str, position: usize) -> Self {
        Self::MalformedInput { field, position }
    }

    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedInput { .. } => "ERR_HTTP_EXPORT_MALFORMED_INPUT",
            Self::SelectorWire(error) => error.kind.code(),
            Self::MethodMismatch => "ERR_HTTP_EXPORT_METHOD_MISMATCH",
            Self::RouteMismatch => "ERR_HTTP_EXPORT_ROUTE_MISMATCH",
            Self::BodyDigestMismatch => "ERR_HTTP_EXPORT_BODY_DIGEST_MISMATCH",
            Self::ScopeMismatch { .. } => "ERR_HTTP_EXPORT_SCOPE_MISMATCH",
            Self::Concealed => "ERR_CONCEALMENT_ACL_CONCEALED",
            Self::CompletionNotAuthorized => "ERR_HTTP_EXPORT_COMPLETION_NOT_AUTHORIZED",
            Self::ExportUnavailable => "ERR_HTTP_EXPORT_UNAVAILABLE",
            Self::InvalidEvidence { .. } => "ERR_HTTP_EXPORT_INVALID_EVIDENCE",
            Self::EvidenceWire(error) => error.kind.code(),
            Self::Bundle(error) => error.code(),
            Self::Storage(failure) => failure.code(),
        }
    }

    /// Broad canonical error class.
    pub fn class(&self) -> ErrorClass {
        match self {
            Self::MalformedInput { .. } | Self::SelectorWire(_) | Self::BodyDigestMismatch => {
                ErrorClass::InvalidInput
            }
            Self::MethodMismatch | Self::RouteMismatch => ErrorClass::InvalidInput,
            Self::ScopeMismatch { .. } | Self::Concealed | Self::CompletionNotAuthorized => {
                ErrorClass::Authorization
            }
            Self::ExportUnavailable => ErrorClass::Conflict,
            Self::InvalidEvidence { .. } | Self::EvidenceWire(_) => ErrorClass::Internal,
            Self::Bundle(OfflineBundleError::ResourceLimit { .. }) => ErrorClass::ResourceExhausted,
            Self::Bundle(OfflineBundleError::Storage(_)) | Self::Storage(_) => ErrorClass::Storage,
            Self::Bundle(_) => ErrorClass::Internal,
        }
    }

    /// Adapter HTTP status mapping for this boundary.
    pub fn http_status(&self) -> u16 {
        match self {
            Self::MalformedInput { .. } | Self::SelectorWire(_) | Self::BodyDigestMismatch => 400,
            Self::MethodMismatch => 405,
            Self::RouteMismatch | Self::ExportUnavailable => 404,
            Self::ScopeMismatch { .. } | Self::Concealed | Self::CompletionNotAuthorized => 403,
            Self::InvalidEvidence { .. } | Self::EvidenceWire(_) => 500,
            Self::Bundle(OfflineBundleError::ResourceLimit { .. }) => 413,
            Self::Bundle(OfflineBundleError::Storage(failure)) | Self::Storage(failure) => {
                match failure {
                    StorageFailure::Busy | StorageFailure::Timeout => 503,
                    _ => 500,
                }
            }
            Self::Bundle(_) => 500,
        }
    }
}

impl fmt::Display for HttpExportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for HttpExportError {}

impl From<OfflineBundleError> for HttpExportError {
    fn from(error: OfflineBundleError) -> Self {
        Self::Bundle(error)
    }
}

impl From<StorageFailure> for HttpExportError {
    fn from(failure: StorageFailure) -> Self {
        Self::Storage(failure)
    }
}

/// Proof that method, exact signed entity, export selector, scope and
/// principal entitlement were validated before any evidence-existence probe.
///
/// The type has no public constructor and is neither `Copy` nor `Clone`. The
/// only successful construction path is [`authorize_http_export`].
#[derive(Debug, PartialEq, Eq)]
pub struct HttpExportPermit {
    selector: HttpExportSelector,
    scope: HttpExportScope,
    entitlement: HttpExportEntitlement,
}

impl HttpExportPermit {
    /// Exact export selector authorized by this permit.
    pub const fn selector(&self) -> &HttpExportSelector {
        &self.selector
    }

    /// Exact server-selected authority scope.
    pub const fn scope(&self) -> HttpExportScope {
        self.scope
    }

    /// Export entitlement established before probing.
    pub const fn entitlement(&self) -> HttpExportEntitlement {
        self.entitlement
    }
}

/// Authorizes a scoped HTTP export stream before export existence is probed.
///
/// The order is deliberate: body length and digest, canonical selector decode,
/// method/route pins, CTX/scope pins, selector/repository pin and entitlement
/// are all evaluated before a permit exists. No storage, proof index or export
/// object can be consulted by this function.
pub fn authorize_http_export(
    input: &HttpExportAuthorizationInput<'_>,
) -> Result<HttpExportPermit, HttpExportError> {
    if input.body.len() > MAX_HTTP_EXPORT_BODY_BYTES {
        return Err(HttpExportError::malformed(
            "body",
            MAX_HTTP_EXPORT_BODY_BYTES,
        ));
    }
    let digest = body_digest(input.request.body.algorithm, input.body);
    if digest != input.request.body.digest {
        return Err(HttpExportError::BodyDigestMismatch);
    }
    let selector = HttpExportSelector::decode(input.body).map_err(HttpExportError::SelectorWire)?;
    selector.validated()?;

    if input.request.method != HTTP_EXPORT_METHOD {
        return Err(HttpExportError::MethodMismatch);
    }
    if input.request.route != HTTP_EXPORT_ROUTE {
        return Err(HttpExportError::RouteMismatch);
    }
    if input.request.ctx.domain != input.scope.domain {
        return Err(HttpExportError::ScopeMismatch { field: "domain" });
    }
    if input.request.ctx.journal != input.scope.journal {
        return Err(HttpExportError::ScopeMismatch { field: "journal" });
    }
    if input.request.ctx.repo != Some(input.scope.repo) {
        return Err(HttpExportError::ScopeMismatch { field: "repo" });
    }
    if input.request.ctx.target_log != input.scope.target_log {
        return Err(HttpExportError::ScopeMismatch { field: "targetLog" });
    }
    if input.request.ctx.policy_epoch != input.scope.policy_epoch {
        return Err(HttpExportError::ScopeMismatch {
            field: "policyEpoch",
        });
    }
    if selector.repo != input.scope.repo {
        return Err(HttpExportError::ScopeMismatch {
            field: "selectorRepo",
        });
    }
    let entitlement = input.entitlement.ok_or(HttpExportError::Concealed)?;
    Ok(HttpExportPermit {
        selector,
        scope: input.scope,
        entitlement,
    })
}

/// Server proof assembly or export store. The permit reference is the only
/// authorization witness exposed to this probe.
///
/// Implementations may look up or assemble evidence when called. Absence must
/// be reported as [`HttpExportError::ExportUnavailable`] rather than as an
/// empty capsule. The returned completion label must be the server proof
/// assembler's honest completion outcome; ordinary writers are prevented from
/// receiving `Complete` by this boundary.
pub trait HttpExportSource: fmt::Debug {
    /// Probes or assembles evidence for the exact permit scope.
    fn scoped_export<'a>(
        &'a mut self,
        permit: &HttpExportPermit,
    ) -> Result<HttpExportEvidence<'a>, HttpExportError>;
}

/// Evidence returned by an authorized export probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpExportEvidence<'a> {
    /// Capsule input in the same form accepted by the free offline encoder.
    pub bundle: OfflineBundleInput<'a>,
    /// Honest completion label produced by proof assembly.
    pub completion: ProofCompletion,
}

/// Successful streaming-export receipt. The digest is transport integrity
/// evidence over the exact capsule bytes, not a semantic proof verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpExportReceipt {
    /// Total streamed capsule length.
    pub byte_len: u64,
    /// SHA-384 over the complete encoded capsule.
    pub bundle_digest: [u8; 48],
    /// SHA-384 over the exact manifest bytes.
    pub manifest_hash: [u8; 48],
    /// Completion label that must be exposed with the HTTP response.
    pub completion: ProofCompletion,
    /// Entitlement under which the stream was authorized.
    pub entitlement: HttpExportEntitlement,
}

fn validate_evidence(
    permit: &HttpExportPermit,
    evidence: &HttpExportEvidence<'_>,
) -> Result<(), HttpExportError> {
    let selector = permit.selector();
    if evidence.bundle.profile != selector.profile {
        return Err(HttpExportError::InvalidEvidence { field: "profile" });
    }
    let manifest = decode_manifest(evidence.bundle.manifest_bytes, 0)
        .map_err(HttpExportError::EvidenceWire)?;
    if manifest.subject_kind != selector.subject_kind {
        return Err(HttpExportError::InvalidEvidence {
            field: "subjectKind",
        });
    }
    if manifest.domain != permit.scope.domain {
        return Err(HttpExportError::InvalidEvidence { field: "domain" });
    }
    if manifest.repo != selector.repo {
        return Err(HttpExportError::InvalidEvidence { field: "repo" });
    }
    if manifest.subject != selector.subject {
        return Err(HttpExportError::InvalidEvidence { field: "subject" });
    }
    if manifest.result != selector.result {
        return Err(HttpExportError::InvalidEvidence { field: "result" });
    }
    if manifest.seq != selector.seq {
        return Err(HttpExportError::InvalidEvidence { field: "seq" });
    }
    if manifest.index != selector.index {
        return Err(HttpExportError::InvalidEvidence { field: "index" });
    }
    if permit.entitlement() == HttpExportEntitlement::OrdinaryWriter
        && evidence.completion == ProofCompletion::Complete
    {
        return Err(HttpExportError::CompletionNotAuthorized);
    }
    Ok(())
}

/// Authorizes and streams one free HTTP export.
///
/// `source.scoped_export` is called only after authorization succeeds. The
/// evidence is checked against the exact selector before the first response
/// byte is written. Output uses `stream_encode_capsule`, so HTTP transport
/// cannot diverge in framing from the free offline encoder. A sink failure is
/// propagated without retry or fabrication of success; retry/parity evidence is
/// task 5.19.
pub fn stream_http_export<S, O>(
    authorization: &HttpExportAuthorizationInput<'_>,
    source: &mut S,
    sink: &mut O,
    budget: &pqvcs_server_proofs::offline_bundle::OfflineBundleBudget,
) -> Result<HttpExportReceipt, HttpExportError>
where
    S: HttpExportSource + ?Sized,
    O: OfflineBundleChunkSink + ?Sized,
{
    let permit = authorize_http_export(authorization)?;
    let evidence = source.scoped_export(&permit)?;
    validate_evidence(&permit, &evidence)?;
    let encoding = stream_encode_capsule(sink, &evidence.bundle, budget)?;
    Ok(HttpExportReceipt {
        byte_len: encoding.byte_len,
        bundle_digest: encoding.bundle_digest,
        manifest_hash: encoding.manifest_hash,
        completion: evidence.completion,
        entitlement: permit.entitlement(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_server_foundation::config::Profile;
    use pqvcs_server_identity::http_request::{BodyId, Ctx, SignatureAlgorithm, SignedHeader};

    fn id(fill: u8) -> Id {
        (b"sha384".to_vec(), vec![fill; 48])
    }

    fn selector() -> HttpExportSelector {
        HttpExportSelector {
            subject_kind: SubjectKind::Land,
            repo: [0xa0; 16],
            subject: id(0x10),
            result: id(0x11),
            seq: 41,
            index: 6,
            profile: Profile::Default,
        }
    }

    fn request_for(body: &[u8]) -> HttpRequest {
        let digest = body_digest(HashAlgorithm::Sha384, body);
        HttpRequest {
            signed_header: SignedHeader {
                profile: Profile::Default,
                algorithm: SignatureAlgorithm::CompositeMlDsa87EcdsaP384,
                key_ids: vec![[1; 48], [2; 48]],
            },
            ctx: Ctx {
                domain: [0xd0; 16],
                journal: [0xd1; 16],
                repo: Some([0xa0; 16]),
                target_log: [0xd2; 16],
                policy_epoch: 7,
            },
            method: Method::Post,
            route: HTTP_EXPORT_ROUTE.to_vec(),
            body: BodyId {
                algorithm: HashAlgorithm::Sha384,
                digest,
            },
            token: [3; 16],
            nonce: [4; 16],
            expires_ms: 100,
        }
    }

    fn scope() -> HttpExportScope {
        HttpExportScope {
            domain: [0xd0; 16],
            journal: [0xd1; 16],
            repo: [0xa0; 16],
            target_log: [0xd2; 16],
            policy_epoch: 7,
        }
    }

    #[test]
    fn selector_roundtrips_exactly() {
        let selector = selector();
        let bytes = selector.encode().expect("selector encodes");
        assert!(bytes.len() <= MAX_HTTP_EXPORT_BODY_BYTES);
        assert_eq!(HttpExportSelector::decode(&bytes), Ok(selector));
    }

    #[test]
    fn selector_rejects_trailing_bytes_and_unknown_profile() {
        let bytes = selector().encode().expect("selector encodes");
        let mut trailing = bytes.clone();
        trailing.push(0);
        let error = HttpExportSelector::decode(&trailing).expect_err("trailing byte");
        assert_eq!(error.kind, WireErrorKind::TrailingBytes);
        assert_eq!(error.field, "trailing");
        assert_eq!(error.offset, bytes.len());

        let profile_pos = bytes
            .len()
            .saturating_sub(profile_id(Profile::Default).len());
        let mut unknown = bytes;
        if let Some(byte) = unknown.get_mut(profile_pos) {
            *byte = b'X';
        }
        let error = HttpExportSelector::decode(&unknown).expect_err("unknown profile");
        assert_eq!(error.kind, WireErrorKind::InvalidValue);
        assert_eq!(error.field, "profile");
        assert_eq!(error.offset, profile_pos);
    }

    #[test]
    fn authorization_binds_digest_context_route_and_method() {
        let body = selector().encode().expect("selector encodes");
        let request = request_for(&body);
        let input = HttpExportAuthorizationInput {
            request: &request,
            body: &body,
            scope: scope(),
            entitlement: Some(HttpExportEntitlement::FullDomainAudit),
        };
        let permit = authorize_http_export(&input).expect("permit");
        assert_eq!(permit.selector().seq, 41);

        let mut wrong_body = body.clone();
        if let Some(byte) = wrong_body.get_mut(0) {
            *byte = byte.wrapping_add(1);
        }
        let input = HttpExportAuthorizationInput {
            body: &wrong_body,
            ..input
        };
        assert_eq!(
            authorize_http_export(&input),
            Err(HttpExportError::BodyDigestMismatch)
        );
    }

    #[test]
    fn sha512_and_strict_selectors_roundtrip() {
        let mut sha512 = selector();
        sha512.subject = (b"sha512".to_vec(), vec![0x51; 64]);
        sha512.result = (b"sha512".to_vec(), vec![0x52; 64]);
        let bytes = sha512.encode().expect("sha512 selector encodes");
        assert_eq!(HttpExportSelector::decode(&bytes), Ok(sha512));

        let mut strict = selector();
        strict.profile = Profile::Strict;
        let bytes = strict.encode().expect("strict selector encodes");
        assert_eq!(HttpExportSelector::decode(&bytes), Ok(strict));
    }

    #[test]
    fn selector_encode_rejects_bad_digest_width_or_algorithm_mismatch() {
        let mut short = selector();
        short.subject.1.pop();
        assert!(matches!(
            short.encode(),
            Err(HttpExportError::MalformedInput {
                field: "subject",
                ..
            })
        ));

        let mut mixed = selector();
        mixed.result = (b"sha512".to_vec(), vec![0x52; 64]);
        assert!(matches!(
            mixed.encode(),
            Err(HttpExportError::MalformedInput {
                field: "resultAlgorithm",
                ..
            })
        ));
    }

    #[test]
    fn authorization_rejects_oversize_body_before_decoding() {
        let body = vec![0u8; MAX_HTTP_EXPORT_BODY_BYTES.saturating_add(1)];
        let request = request_for(&body);
        let input = HttpExportAuthorizationInput {
            request: &request,
            body: &body,
            scope: scope(),
            entitlement: Some(HttpExportEntitlement::FullDomainAudit),
        };
        assert!(matches!(
            authorize_http_export(&input),
            Err(HttpExportError::MalformedInput { field: "body", .. })
        ));
    }

    #[test]
    fn denied_authorization_is_uniform_and_probe_free_by_construction() {
        let body = selector().encode().expect("selector encodes");
        let request = request_for(&body);
        let input = HttpExportAuthorizationInput {
            request: &request,
            body: &body,
            scope: scope(),
            entitlement: None,
        };
        let error = authorize_http_export(&input).expect_err("denied");
        assert_eq!(error, HttpExportError::Concealed);
        assert_eq!(error.http_status(), 403);
    }

    #[test]
    fn authorization_reports_exact_scope_mismatch_field() {
        let body = selector().encode().expect("selector encodes");
        let mut request = request_for(&body);
        request.ctx.policy_epoch = request.ctx.policy_epoch.saturating_add(1);
        let input = HttpExportAuthorizationInput {
            request: &request,
            body: &body,
            scope: scope(),
            entitlement: Some(HttpExportEntitlement::FullDomainAudit),
        };
        assert_eq!(
            authorize_http_export(&input),
            Err(HttpExportError::ScopeMismatch {
                field: "policyEpoch"
            })
        );
    }
}
