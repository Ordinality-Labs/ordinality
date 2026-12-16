//! Task 4.10 landing/status routing integration with task-3.7 stored outcomes.
//! Feature: m4-server-core, AT-08 / AT-C08, requirements 14.3 / 14.7.

use std::collections::VecDeque;

use aws_lc_rs::digest;
use pqvcs_server_core::bounded_proof_harness::{merkle_root_oracle, HarnessLimits};
use pqvcs_server_core::config::Profile;
use pqvcs_server_core::delivery_predicate::VerifiedFinalityCursor;
use pqvcs_server_core::envelope_v2::NativeHash;
use pqvcs_server_core::group_boundary::{crc32c, Descriptor, StorageRole, Tuple};
use pqvcs_server_core::group_install::{
    GroupInstallInput, GroupInstaller, GroupPaths, JournalRootVerifier,
};
use pqvcs_server_core::http_request::{
    BodyId, Ctx, HashAlgorithm, HttpRequest, Method, SignatureAlgorithm, SignedHeader,
};
use pqvcs_server_core::landing_status_routing::{
    encode_status_body, encode_submit_body, map_status_lane_error, route_authenticated_lookup,
    route_authenticated_submit, AdmissionProbe, BoundedWait, InstalledLanding, LandingAttemptRef,
    LandingRouteInput, LandingRouteOutcome, LandingRoutingError, LandingStatusBody,
    LandingStatusKind, LandingStatusLane, LandingSubmitBody, LANDING_STATUS_MEDIA_TYPE,
    LANDING_STATUS_ROUTE, LANDING_SUBMIT_ROUTE,
};
use pqvcs_server_core::log_bootstrap::{LogBootstrap, LogBootstrapPaths};
use pqvcs_server_core::proof_preimage::NativeHasher;
use pqvcs_server_core::rec_codec::HashAlg;
use pqvcs_server_core::{
    CasStore, Digest48, IdempotentStatusError, IdempotentStatusIndex, ObjectHasher, RequestIndex,
    RequestIntent, RequestScope, RequestToken, StoragePath,
};
use pqvcs_server_sim::{SimFs, SimStorageFs};

/// TEST-ONLY non-cryptographic fold hasher. It is deterministic for boundary
/// tests, not collision resistant, and must never be production evidence.
#[derive(Debug, Clone, Copy, Default)]
struct FoldHasher;

impl ObjectHasher for FoldHasher {
    fn digest(&self, bytes: &[u8]) -> Digest48 {
        let mut out = [0u8; 48];
        for (index, byte) in bytes.iter().enumerate() {
            let lane = index % 48;
            let mixer = u8::try_from(index % 251)
                .unwrap_or(0)
                .rotate_left((index % 8) as u32);
            if let Some(cell) = out.get_mut(lane) {
                *cell = cell.wrapping_add(byte.wrapping_add(mixer));
            }
        }
        for (index, byte) in (bytes.len() as u64).to_be_bytes().iter().enumerate() {
            if let Some(cell) = out.get_mut(index) {
                *cell = cell.wrapping_add(*byte);
            }
        }
        Digest48::from_array(out)
    }
}

fn path(text: &str) -> StoragePath {
    StoragePath::parse(text.as_bytes()).expect("valid test path")
}

fn paths() -> GroupPaths {
    GroupPaths::new(
        path("authority/test/journal.log"),
        path("authority/test/hwm.bin"),
        path("authority/test/descriptors"),
        path("authority/test/quarantine"),
    )
    .expect("valid group paths")
}

fn bootstrap_fs(role: StorageRole) -> SimFs {
    let boot_paths =
        LogBootstrapPaths::new(&path("authority/test"), &path("staging/test-bootstrap"))
            .expect("bootstrap paths");
    let mut boot = LogBootstrap::new(SimFs::new(), boot_paths, role, NativeHash::Sha384);
    boot.install_empty().expect("install empty log");
    boot.into_storage()
}

#[derive(Default)]
struct Rfc9162Roots {
    leaves: Vec<Vec<u8>>,
}

impl NativeHasher for Rfc9162Roots {
    fn hash(&self, alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
        let algorithm = match alg {
            HashAlg::Sha384 => &digest::SHA384,
            HashAlg::Sha512 => &digest::SHA512,
        };
        Some(digest::digest(algorithm, bytes).as_ref().to_vec())
    }
}

impl JournalRootVerifier for Rfc9162Roots {
    fn reset(&mut self) {
        self.leaves.clear();
    }

    fn add_frame(&mut self, _position: u64, payload: &[u8]) {
        self.leaves.push(payload.to_vec());
    }

    fn root(&self) -> Option<Vec<u8>> {
        let limits = HarnessLimits {
            max_input_bytes: 1_048_568,
            max_tree_leaves: 1_000_000,
            max_proof_nodes: 64,
            max_cases: 1,
            max_artifact_bytes: 1024,
        };
        merkle_root_oracle(
            self,
            HashAlg::Sha384,
            &self.leaves,
            self.leaves.len() as u64,
            &limits,
        )
        .ok()
    }
}

fn root_of(payloads: &[&[u8]]) -> Vec<u8> {
    let mut verifier = Rfc9162Roots::default();
    verifier.reset();
    for (position, payload) in payloads.iter().enumerate() {
        verifier.add_frame(position as u64, payload);
    }
    verifier.root().expect("test root")
}

fn frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    out.extend_from_slice(payload);
    out.extend_from_slice(&crc32c(payload).to_be_bytes());
    out
}

fn group_input(role: StorageRole, payloads: &[&[u8]]) -> GroupInstallInput {
    assert!(!payloads.is_empty());
    let mut frame_bytes = Vec::new();
    for payload in payloads {
        frame_bytes.extend_from_slice(&frame(payload));
    }
    let new = Tuple {
        count: payloads.len() as u64,
        end: role
            .header_len()
            .checked_add(frame_bytes.len() as u64)
            .expect("small test journal"),
        root: root_of(payloads),
    };
    GroupInstallInput::new(
        Descriptor {
            old: Tuple {
                count: 0,
                end: role.header_len(),
                root: vec![0; 48],
            },
            new,
            deny_generation: 1,
        },
        frame_bytes,
        1,
    )
}

fn make_installer(fs: SimFs, role: StorageRole) -> GroupInstaller<SimFs, Rfc9162Roots> {
    GroupInstaller::new(
        fs,
        paths(),
        role,
        NativeHash::Sha384,
        Rfc9162Roots::default(),
    )
}

fn installed_group(role: StorageRole) -> (GroupInstaller<SimFs, Rfc9162Roots>, GroupInstallInput) {
    let input = group_input(role, &[b"genesis payload", b"first land payload"]);
    let mut installer = make_installer(bootstrap_fs(role), role);
    installer.install(&input).expect("install test group");
    (installer, input)
}

fn status_index(storage: SimStorageFs) -> IdempotentStatusIndex<SimStorageFs, FoldHasher> {
    IdempotentStatusIndex::new(RequestIndex::new(CasStore::new(storage, FoldHasher)))
}

fn scope(fill: u8) -> RequestScope {
    RequestScope::new(
        [fill; 16],
        [fill.wrapping_add(1); 16],
        [fill.wrapping_add(2); 16],
    )
}

fn covering_cursor(scope: RequestScope, tuple: &Tuple) -> VerifiedFinalityCursor {
    VerifiedFinalityCursor {
        domain: *scope.domain(),
        repo_log: *scope.repo_log(),
        publication_size: 2,
        publication_root: [4; 32],
        note_digest: [5; 32],
        cut_size: tuple.count,
        cut_root: pqvcs_server_core::rec_codec::TypedId {
            alg: HashAlg::Sha384,
            digest: tuple.root.clone(),
        },
    }
}

fn http_request(scope: RequestScope, route: &[u8], body: &[u8]) -> HttpRequest {
    HttpRequest {
        signed_header: SignedHeader {
            profile: Profile::Strict,
            algorithm: SignatureAlgorithm::MlDsa87,
            key_ids: vec![[7; 48]],
        },
        ctx: Ctx {
            domain: *scope.domain(),
            journal: [9; 16],
            repo: Some(*scope.repo_id()),
            target_log: *scope.repo_log(),
            policy_epoch: 4,
        },
        method: Method::Post,
        route: route.to_vec(),
        body: BodyId {
            algorithm: HashAlgorithm::Sha384,
            digest: digest::digest(&digest::SHA384, body).as_ref().to_vec(),
        },
        token: [5; 16],
        nonce: [6; 16],
        expires_ms: 10_000,
    }
}

fn submit_wire(token: u64, canonical: &[u8], signed: &[u8]) -> (LandingSubmitBody, Vec<u8>) {
    let body = LandingSubmitBody::new(
        RequestToken::from_u64(token),
        canonical.to_vec(),
        signed.to_vec(),
    )
    .expect("valid submit body");
    let encoded = encode_submit_body(&body).expect("encode submit");
    (body, encoded)
}

fn status_wire(token: u64, canonical: &[u8]) -> (LandingStatusBody, Vec<u8>) {
    let body = LandingStatusBody::new(RequestToken::from_u64(token), canonical.to_vec())
        .expect("valid status body");
    let encoded = encode_status_body(&body).expect("encode status");
    (body, encoded)
}

fn route_input<'a>(
    request: &'a HttpRequest,
    entity: &'a [u8],
    role: StorageRole,
    disconnected: bool,
) -> LandingRouteInput<'a> {
    LandingRouteInput {
        request,
        entity_body: entity,
        role,
        wait: BoundedWait::none(),
        disconnected,
    }
}

struct RealStatusLane<'a> {
    index: &'a mut IdempotentStatusIndex<SimStorageFs, FoldHasher>,
    installer: &'a mut GroupInstaller<SimFs, Rfc9162Roots>,
}

fn status_lane_error(error: IdempotentStatusError) -> LandingRoutingError {
    let code = error.code();
    match error {
        IdempotentStatusError::Index(domain) => map_status_lane_error(&domain),
        _ => LandingRoutingError::StatusLane(code),
    }
}

impl LandingStatusLane for RealStatusLane<'_> {
    fn lookup_stored(
        &mut self,
        scope: RequestScope,
        token: RequestToken,
        canonical_payload: &[u8],
    ) -> Result<Option<pqvcs_server_core::StoredStatusOutcome>, LandingRoutingError> {
        self.index
            .lookup_outcome(self.installer, scope, token, canonical_payload)
            .map_err(status_lane_error)
    }

    fn finish_stored(
        &mut self,
        intent: &RequestIntent,
        completion: &InstalledLanding,
    ) -> Result<pqvcs_server_core::StoredStatusOutcome, LandingRoutingError> {
        self.index
            .finish_outcome(
                self.installer,
                intent,
                completion.group(),
                completion.response_bytes(),
            )
            .map(|outcome| outcome.stored().clone())
            .map_err(status_lane_error)
    }
}

struct ScriptedAdmission {
    probes: VecDeque<AdmissionProbe>,
    finality: Option<VerifiedFinalityCursor>,
    begin_calls: usize,
    poll_calls: usize,
}

impl ScriptedAdmission {
    fn new(probe: AdmissionProbe, finality: Option<VerifiedFinalityCursor>) -> Self {
        Self {
            probes: VecDeque::from(vec![probe]),
            finality,
            begin_calls: 0,
            poll_calls: 0,
        }
    }

    fn next_probe(&mut self) -> AdmissionProbe {
        self.probes.pop_front().unwrap_or(AdmissionProbe::Pending)
    }
}

impl pqvcs_server_core::landing_status_routing::LandingAdmissionLane for ScriptedAdmission {
    fn begin_or_repeat(
        &mut self,
        _intent: &RequestIntent,
    ) -> Result<AdmissionProbe, LandingRoutingError> {
        self.begin_calls = self.begin_calls.saturating_add(1);
        Ok(self.next_probe())
    }

    fn poll(&mut self, _attempt: LandingAttemptRef) -> Result<AdmissionProbe, LandingRoutingError> {
        self.poll_calls = self.poll_calls.saturating_add(1);
        Ok(self.next_probe())
    }

    fn verified_finality(
        &mut self,
        _attempt: LandingAttemptRef,
    ) -> Result<Option<VerifiedFinalityCursor>, LandingRoutingError> {
        Ok(self.finality.clone())
    }
}

// Feature: m4-server-core, Property AT-08: disconnect then exact retry returns first stored bytes
#[test]
fn at08_positive_disconnect_retry_does_not_reexecute_or_manufacture_second_receipt() {
    let role = StorageRole::A;
    let (mut installer, group) = installed_group(role);
    let mut status = status_index(SimStorageFs::new());
    let scope = scope(61);
    let token = 301;
    let canonical = b"canonical land payload for disconnect";
    let (_, encoded) = submit_wire(token, canonical, b"canonical|first-signature");
    let request = http_request(scope, LANDING_SUBMIT_ROUTE, &encoded);
    let exact_response = b"first-exact-internal-response".to_vec();
    let cursor = covering_cursor(scope, &group.descriptor().new);
    let completion = InstalledLanding::new(group.clone(), exact_response.clone())
        .expect("valid installed completion");
    let mut admission = ScriptedAdmission::new(
        AdmissionProbe::Completed(Box::new(completion)),
        Some(cursor.clone()),
    );

    let disconnected = {
        let mut lane = RealStatusLane {
            index: &mut status,
            installer: &mut installer,
        };
        let mut clock = || 0u64;
        route_authenticated_submit(
            route_input(&request, &encoded, role, true),
            &mut admission,
            &mut lane,
            &mut clock,
        )
        .expect("disconnected submit")
    };
    assert!(matches!(
        disconnected,
        LandingRouteOutcome::Disconnected { .. }
    ));
    assert_eq!(admission.begin_calls, 1);

    let replayed = {
        let mut lane = RealStatusLane {
            index: &mut status,
            installer: &mut installer,
        };
        let mut clock = || 0u64;
        route_authenticated_submit(
            route_input(&request, &encoded, role, false),
            &mut admission,
            &mut lane,
            &mut clock,
        )
        .expect("exact retry")
    };
    assert_eq!(admission.begin_calls, 1);
    let LandingRouteOutcome::Respond(response) = replayed else {
        panic!("exact retry must respond");
    };
    assert_eq!(response.http_status(), 200);
    assert_eq!(response.media_type(), LANDING_STATUS_MEDIA_TYPE);
    assert_eq!(
        response.body().status(),
        LandingStatusKind::WitnessFinalized
    );
    assert_eq!(
        response.body().promise_bytes(),
        Some(exact_response.as_slice())
    );
    assert_eq!(response.body().exposed_prefix(), Some(&cursor));
    assert_eq!(response.body().land_head(), Some(&group.descriptor().new));
}

// Feature: m4-server-core, Property AT-08: native-B exposes promise only after covering finality
#[test]
fn at08_positive_native_b_pending_then_final_lookup_has_exact_media_and_prefix() {
    let role = StorageRole::B;
    let (mut installer, group) = installed_group(role);
    let mut status = status_index(SimStorageFs::new());
    let scope = scope(71);
    let token = 302;
    let canonical = b"canonical land payload for native B";
    let (_, submit_encoded) = submit_wire(token, canonical, b"canonical|signature-B");
    let submit_request = http_request(scope, LANDING_SUBMIT_ROUTE, &submit_encoded);
    let exact_response = b"native-b-exact-response".to_vec();
    let completion = InstalledLanding::new(group.clone(), exact_response.clone())
        .expect("valid installed completion");
    let mut admission =
        ScriptedAdmission::new(AdmissionProbe::Completed(Box::new(completion)), None);

    let pending = {
        let mut lane = RealStatusLane {
            index: &mut status,
            installer: &mut installer,
        };
        let mut clock = || 0u64;
        route_authenticated_submit(
            route_input(&submit_request, &submit_encoded, role, false),
            &mut admission,
            &mut lane,
            &mut clock,
        )
        .expect("native-B pending submit")
    };
    let LandingRouteOutcome::Respond(pending_response) = pending else {
        panic!("native-B submit must produce pending response");
    };
    assert_eq!(pending_response.http_status(), 202);
    assert_eq!(pending_response.media_type(), LANDING_STATUS_MEDIA_TYPE);
    assert_eq!(pending_response.body().status(), LandingStatusKind::Pending);
    assert_eq!(pending_response.body().promise_bytes(), None);
    assert_eq!(pending_response.body().land_head(), None);
    assert_eq!(pending_response.body().exposed_prefix(), None);

    let cursor = covering_cursor(scope, &group.descriptor().new);
    admission.finality = Some(cursor.clone());
    let (_, lookup_encoded) = status_wire(token, canonical);
    let lookup_request = http_request(scope, LANDING_STATUS_ROUTE, &lookup_encoded);
    let final_lookup = {
        let mut lane = RealStatusLane {
            index: &mut status,
            installer: &mut installer,
        };
        let mut clock = || 0u64;
        route_authenticated_lookup(
            route_input(&lookup_request, &lookup_encoded, role, false),
            &mut admission,
            &mut lane,
            &mut clock,
        )
        .expect("final native-B lookup")
    };
    let LandingRouteOutcome::Respond(final_response) = final_lookup else {
        panic!("final lookup must respond");
    };
    assert_eq!(final_response.http_status(), 200);
    assert_eq!(final_response.media_type(), LANDING_STATUS_MEDIA_TYPE);
    assert_eq!(
        final_response.body().status(),
        LandingStatusKind::WitnessFinalized
    );
    assert_eq!(
        final_response.body().promise_bytes(),
        Some(exact_response.as_slice())
    );
    assert_eq!(final_response.body().exposed_prefix(), Some(&cursor));

    let repeat_lookup = {
        let mut lane = RealStatusLane {
            index: &mut status,
            installer: &mut installer,
        };
        let mut clock = || 0u64;
        route_authenticated_lookup(
            route_input(&lookup_request, &lookup_encoded, role, false),
            &mut admission,
            &mut lane,
            &mut clock,
        )
        .expect("repeat final lookup")
    };
    assert_eq!(repeat_lookup, LandingRouteOutcome::Respond(final_response));
}

// Feature: m4-server-core, Property AT-C08: lookup completion without stored outcome stays pending
#[test]
fn at08_atc08_negative_lookup_never_manufactures_receipt_outside_status_lane() {
    let role = StorageRole::A;
    let (mut installer, group) = installed_group(role);
    let mut status = status_index(SimStorageFs::new());
    let scope = scope(81);
    let token = 303;
    let canonical = b"canonical lookup-only payload";
    let completion = InstalledLanding::new(group.clone(), b"uncached-candidate".to_vec())
        .expect("valid completion");
    let mut admission =
        ScriptedAdmission::new(AdmissionProbe::Completed(Box::new(completion)), None);
    let (_, lookup_encoded) = status_wire(token, canonical);
    let lookup_request = http_request(scope, LANDING_STATUS_ROUTE, &lookup_encoded);

    let outcome = {
        let mut lane = RealStatusLane {
            index: &mut status,
            installer: &mut installer,
        };
        let mut clock = || 0u64;
        route_authenticated_lookup(
            route_input(&lookup_request, &lookup_encoded, role, false),
            &mut admission,
            &mut lane,
            &mut clock,
        )
        .expect("lookup pending")
    };
    let LandingRouteOutcome::Respond(response) = outcome else {
        panic!("lookup must respond");
    };
    assert_eq!(response.http_status(), 202);
    assert_eq!(response.body().status(), LandingStatusKind::Pending);
    assert_eq!(response.body().promise_bytes(), None);
    assert_eq!(admission.begin_calls, 0);

    let absent = status
        .lookup_outcome(
            &mut installer,
            scope,
            RequestToken::from_u64(token),
            canonical,
        )
        .expect("read-only lookup state");
    assert!(absent.is_none());
}

// Feature: m4-server-core, Property AT-C08: token payload mismatch is 422 and durable bytes unchanged
#[test]
fn at08_atc08_negative_token_payload_mutant_is_422_with_unchanged_durable_state() {
    let role = StorageRole::A;
    let (mut installer, group) = installed_group(role);
    let mut status = status_index(SimStorageFs::new());
    let scope = scope(91);
    let token = 304;
    let canonical = b"original canonical payload";
    let original_intent = RequestIntent::new(
        scope,
        RequestToken::from_u64(token),
        canonical.to_vec(),
        b"original signed intent".to_vec(),
    )
    .expect("original intent");
    let original_response = b"original durable response".to_vec();
    let stored = status
        .finish_outcome(&mut installer, &original_intent, &group, &original_response)
        .expect("store original outcome")
        .stored()
        .clone();
    let original_record_digest = stored.record_digest();

    let (_, lookup_encoded) = status_wire(token, b"different canonical payload");
    let lookup_request = http_request(scope, LANDING_STATUS_ROUTE, &lookup_encoded);
    let completion =
        InstalledLanding::new(group.clone(), b"replacement".to_vec()).expect("valid completion");
    let mut admission =
        ScriptedAdmission::new(AdmissionProbe::Completed(Box::new(completion)), None);
    let error = {
        let mut lane = RealStatusLane {
            index: &mut status,
            installer: &mut installer,
        };
        let mut clock = || 0u64;
        route_authenticated_lookup(
            route_input(&lookup_request, &lookup_encoded, role, false),
            &mut admission,
            &mut lane,
            &mut clock,
        )
        .expect_err("different payload for reused token")
    };
    assert_eq!(error, LandingRoutingError::TokenPayloadMismatch);
    assert_eq!(error.http_status(), 422);

    let unchanged = status
        .lookup_outcome(
            &mut installer,
            scope,
            RequestToken::from_u64(token),
            canonical,
        )
        .expect("original outcome remains readable")
        .expect("original outcome exists");
    assert_eq!(unchanged.record_digest(), original_record_digest);
    assert_eq!(unchanged.response_bytes(), original_response.as_slice());
}
