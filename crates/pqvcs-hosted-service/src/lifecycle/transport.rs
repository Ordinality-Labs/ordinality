use pqvcs_hosted_store::HostedStateStore;
use pqvcs_server_foundation::rec_codec::{put_b, put_n, put_u64, Reader};
use pqvcs_server_hosted_runtime::hosted_archive::{ArchivePreviewItem, ProofSetInput};
use pqvcs_server_hosted_runtime::hosted_scope::{
    HostOutcome, HostedCaller, HostedRequestId, HostedScopeService,
};
use pqvcs_wire::hosted_enrollment::HostedScope;

use crate::lifecycle::{
    encode_archive_receipt, encode_cancel_receipt, encode_deletion_report, encode_export_artifact,
    malformed, ExpectedArchiveInventory, LifecycleError, LifecycleWorker,
};

/// Canonical bytes of archive intake input used as the scoped logical intent.
pub fn canonical_input_bytes(input: &ProofSetInput) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    out.extend_from_slice(b"pqvcs/lifecycle-archive-input/v1\0");
    input
        .scope
        .encode(&mut out)
        .map_err(|_| malformed("archive scope"))?;
    put_b(&mut out, &input.target).map_err(|_| malformed("archive target"))?;
    put_b(&mut out, input.proof_name.as_bytes()).map_err(|_| malformed("proof name"))?;
    put_b(&mut out, &input.proof_bytes).map_err(|_| malformed("proof bytes"))?;
    put_n(&mut out, input.objects.len()).map_err(|_| malformed("object count"))?;
    for object in &input.objects {
        put_b(&mut out, object.name.as_bytes()).map_err(|_| malformed("object name"))?;
        put_u64(&mut out, object.kind.code());
        put_u64(&mut out, object.class.code());
        put_b(&mut out, &object.object_id).map_err(|_| malformed("object id"))?;
        put_b(&mut out, &object.bytes).map_err(|_| malformed("object bytes"))?;
        put_u64(&mut out, u64::from(object.in_declared_closure));
    }
    put_u64(&mut out, u64::from(input.evaluation_time_ms.is_some()));
    put_u64(&mut out, input.evaluation_time_ms.unwrap_or(0));
    put_n(&mut out, input.object_roots.len()).map_err(|_| malformed("object roots"))?;
    for root in &input.object_roots {
        put_b(&mut out, root.as_bytes()).map_err(|_| malformed("object root"))?;
    }
    Ok(out)
}

pub(super) fn canonical_export_input(
    scope: &HostedScope,
    proof_ids: &[[u8; 48]],
) -> Result<Vec<u8>, LifecycleError> {
    let mut out = canonical_scope_input(scope)?;
    put_n(&mut out, proof_ids.len()).map_err(|_| malformed("selected proof count"))?;
    for proof_id in proof_ids {
        put_b(&mut out, proof_id).map_err(|_| malformed("selected proof id"))?;
    }
    Ok(out)
}

pub(super) fn canonical_scope_input(scope: &HostedScope) -> Result<Vec<u8>, LifecycleError> {
    let mut out = Vec::new();
    out.extend_from_slice(b"pqvcs/lifecycle-scope-input/v1\0");
    scope.encode(&mut out).map_err(|_| malformed("scope"))?;
    Ok(out)
}

/// Encodes an archive transport payload including the exact expected inventory.
pub fn encode_archive_payload(
    input: &ProofSetInput,
    expected: &ExpectedArchiveInventory,
) -> Result<Vec<u8>, LifecycleError> {
    let mut out = canonical_input_bytes(input)?;
    put_n(&mut out, expected.objects.len()).map_err(|_| malformed("inventory object count"))?;
    for object in &expected.objects {
        put_b(&mut out, object.name.as_bytes()).map_err(|_| malformed("inventory name"))?;
        put_u64(&mut out, object.kind.code());
        put_u64(&mut out, object.class.code());
        put_b(&mut out, &object.object_id).map_err(|_| malformed("inventory id"))?;
        put_u64(&mut out, u64::from(object.in_declared_closure));
        put_u64(&mut out, object.byte_len);
    }
    put_u64(&mut out, expected.aggregate_bytes);
    Ok(out)
}

fn reader_u64(reader: &mut Reader<'_>, what: &'static str) -> Result<u64, LifecycleError> {
    reader.u64().map_err(|_| malformed(what))
}

fn reader_count(
    reader: &mut Reader<'_>,
    maximum: usize,
    what: &'static str,
) -> Result<usize, LifecycleError> {
    let count =
        usize::try_from(reader.n().map_err(|_| malformed(what))?).map_err(|_| malformed(what))?;
    if count > maximum {
        return Err(malformed(what));
    }
    Ok(count)
}

fn reader_bytes<'a>(
    reader: &mut Reader<'a>,
    maximum: usize,
    what: &'static str,
) -> Result<&'a [u8], LifecycleError> {
    reader
        .b_max(maximum)
        .map_err(|_| malformed(what))
        .map(|span| span.bytes)
}

fn utf8(bytes: &[u8], what: &'static str) -> Result<String, LifecycleError> {
    std::str::from_utf8(bytes)
        .map_err(|_| malformed(what))
        .map(str::to_owned)
}

/// Decodes the canonical archive transport payload emitted by [`encode_archive_payload`].
pub fn decode_archive_payload(
    bytes: &[u8],
) -> Result<(ProofSetInput, ExpectedArchiveInventory), LifecycleError> {
    let mut reader = Reader::new(bytes);
    reader
        .tag(b"pqvcs/lifecycle-archive-input/v1\0")
        .map_err(|_| malformed("archive payload tag"))?;
    let scope = HostedScope::decode(&mut reader).map_err(|_| malformed("archive scope"))?;
    let target = reader_bytes(&mut reader, 4096, "archive target")?.to_vec();
    let proof_name = utf8(reader_bytes(&mut reader, 1024, "proof name")?, "proof name")?;
    let proof_bytes = reader_bytes(&mut reader, 16_777_216, "proof bytes")?.to_vec();
    let object_count = reader_count(&mut reader, 2048, "archive object count")?;
    let mut objects = Vec::new();
    for _ in 0..object_count {
        let name = utf8(
            reader_bytes(&mut reader, 1024, "object name")?,
            "object name",
        )?;
        let kind_code = reader_u64(&mut reader, "object kind")?;
        let kind =
            pqvcs_server_hosted_runtime::hosted_archive::ArchiveObjectKind::from_code(kind_code)
                .ok_or(malformed("object kind"))?;
        let class_at = reader.pos();
        let class = pqvcs_wire::hosted_enrollment::EvidenceClass::from_code(
            reader_u64(&mut reader, "object class")?,
            class_at,
        )
        .map_err(|_| malformed("object class"))?;
        let object_id: [u8; 48] = reader_bytes(&mut reader, 48, "object id")?
            .try_into()
            .map_err(|_| malformed("object id"))?;
        let bytes = reader_bytes(&mut reader, 16_777_216, "object bytes")?.to_vec();
        let closure = match reader_u64(&mut reader, "object closure flag")? {
            0 => false,
            1 => true,
            _ => return Err(malformed("object closure flag")),
        };
        objects.push(
            pqvcs_server_hosted_runtime::hosted_archive::ArchiveObjectInput {
                name,
                kind,
                class,
                object_id,
                bytes,
                in_declared_closure: closure,
            },
        );
    }
    let evaluation_time_ms = match reader_u64(&mut reader, "evaluation time flag")? {
        0 => None,
        1 => Some(reader_u64(&mut reader, "evaluation time")?),
        _ => return Err(malformed("evaluation time flag")),
    };
    if evaluation_time_ms.is_none() {
        let zero = reader_u64(&mut reader, "evaluation time")?;
        if zero != 0 {
            return Err(malformed("evaluation time"));
        }
    }
    let root_count = reader_count(&mut reader, 512, "object roots")?;
    let mut object_roots = Vec::new();
    for _ in 0..root_count {
        object_roots.push(utf8(
            reader_bytes(&mut reader, 1024, "object root")?,
            "object root",
        )?);
    }
    let inventory_count = reader_count(&mut reader, 2048, "inventory count")?;
    let mut inventory = Vec::new();
    for _ in 0..inventory_count {
        let name = utf8(
            reader_bytes(&mut reader, 1024, "inventory name")?,
            "inventory name",
        )?;
        let kind = pqvcs_server_hosted_runtime::hosted_archive::ArchiveObjectKind::from_code(
            reader_u64(&mut reader, "inventory kind")?,
        )
        .ok_or(malformed("inventory kind"))?;
        let class_at = reader.pos();
        let class = pqvcs_wire::hosted_enrollment::EvidenceClass::from_code(
            reader_u64(&mut reader, "inventory class")?,
            class_at,
        )
        .map_err(|_| malformed("inventory class"))?;
        let object_id: [u8; 48] = reader_bytes(&mut reader, 48, "inventory object id")?
            .try_into()
            .map_err(|_| malformed("inventory object id"))?;
        let closure = match reader_u64(&mut reader, "inventory closure flag")? {
            0 => false,
            1 => true,
            _ => return Err(malformed("inventory closure flag")),
        };
        let byte_len = reader_u64(&mut reader, "inventory byte length")?;
        inventory.push(ArchivePreviewItem {
            name,
            kind,
            class,
            object_id,
            byte_len,
            in_declared_closure: closure,
        });
    }
    let aggregate_bytes = reader_u64(&mut reader, "inventory aggregate")?;
    reader
        .finish()
        .map_err(|_| malformed("archive payload trailing bytes"))?;
    Ok((
        ProofSetInput {
            scope,
            target,
            proof_name,
            proof_bytes,
            objects,
            evaluation_time_ms,
            object_roots,
        },
        ExpectedArchiveInventory {
            objects: inventory,
            aggregate_bytes,
        },
    ))
}

/// Decodes an export transport payload.
pub fn decode_export_payload(bytes: &[u8]) -> Result<Vec<[u8; 48]>, LifecycleError> {
    let mut reader = Reader::new(bytes);
    let count = reader_count(&mut reader, 32, "proof id count")?;
    let mut ids = Vec::new();
    for _ in 0..count {
        ids.push(reader.k().map_err(|_| malformed("proof id"))?);
    }
    reader
        .finish()
        .map_err(|_| malformed("export payload trailing bytes"))?;
    Ok(ids)
}

fn outcome_response<T>(
    request_id: Vec<u8>,
    outcome: HostOutcome<T>,
    encode: &dyn Fn(&T) -> Result<Vec<u8>, LifecycleError>,
) -> Result<pqvcs_hosted_net::HostedResponse, pqvcs_hosted_net::TransportError> {
    let token = outcome.token().to_owned();
    let result = match outcome {
        HostOutcome::Accepted(ref value) | HostOutcome::InertRetry(ref value) => encode(value)
            .map_err(|error| pqvcs_hosted_net::TransportError::Rejected(error.to_string()))?,
        _ => Vec::new(),
    };
    pqvcs_hosted_net::HostedResponse::new(request_id, token, result)
}

/// Authenticated transport adapter for the durable lifecycle worker.
pub struct LifecycleTransportHandler<S> {
    worker: std::sync::Mutex<LifecycleWorker<S>>,
    scopes: std::sync::Mutex<HostedScopeService>,
    scope_map: std::collections::BTreeMap<pqvcs_hosted_net::HostedScope, HostedScope>,
    callers: std::collections::BTreeMap<String, HostedCaller>,
}

impl<S> LifecycleTransportHandler<S> {
    /// Creates an adapter with authenticated transport-identity to caller bindings.
    pub fn new(
        worker: LifecycleWorker<S>,
        scopes: HostedScopeService,
        callers: std::collections::BTreeMap<String, HostedCaller>,
    ) -> Self {
        Self {
            worker: std::sync::Mutex::new(worker),
            scopes: std::sync::Mutex::new(scopes),
            scope_map: std::collections::BTreeMap::new(),
            callers,
        }
    }

    /// Registers an exact enrolled scope for transport lookup.
    pub fn register_scope(&mut self, scope: HostedScope) -> Result<(), LifecycleError> {
        let target = String::from_utf8(scope.target.clone())
            .map_err(|_| malformed("transport target utf8"))?;
        let net = pqvcs_hosted_net::HostedScope::new(
            scope.team_id,
            scope.repository.repository_id,
            scope.authority_journal_id,
            scope.target_log_id,
            target,
        )
        .map_err(|_| malformed("transport scope"))?;
        self.scope_map.insert(net, scope);
        Ok(())
    }

    fn now_ms() -> Result<u64, pqvcs_hosted_net::TransportError> {
        let duration = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| {
                pqvcs_hosted_net::TransportError::Rejected("system clock before epoch".into())
            })?;
        u64::try_from(duration.as_millis())
            .map_err(|_| pqvcs_hosted_net::TransportError::Rejected("system clock overflow".into()))
    }
}

impl<S> pqvcs_hosted_net::ServiceHandler for LifecycleTransportHandler<S>
where
    S: HostedStateStore
        + pqvcs_server_hosted_runtime::hosted_archive::HostedArchiveStore
        + Send
        + 'static,
{
    fn handle(
        &self,
        _role: pqvcs_hosted_net::PeerRole,
        _request: pqvcs_hosted_net::HostedRequest,
    ) -> Result<pqvcs_hosted_net::HostedResponse, pqvcs_hosted_net::TransportError> {
        Err(pqvcs_hosted_net::TransportError::Rejected(
            "authenticated identity required".into(),
        ))
    }

    fn handle_authenticated(
        &self,
        role: pqvcs_hosted_net::PeerRole,
        identity: &str,
        request: pqvcs_hosted_net::HostedRequest,
    ) -> Result<pqvcs_hosted_net::HostedResponse, pqvcs_hosted_net::TransportError> {
        let caller = *self
            .callers
            .get(identity)
            .ok_or(pqvcs_hosted_net::TransportError::ScopeDenied)?;
        let scope = self
            .scope_map
            .get(&request.scope)
            .cloned()
            .ok_or(pqvcs_hosted_net::TransportError::ScopeDenied)?;
        let request_id = HostedRequestId::new(request.request_id.clone())
            .map_err(|_| pqvcs_hosted_net::TransportError::MalformedFrame("requestID"))?;
        let now = Self::now_ms()?;
        let mut worker = self.worker.lock().map_err(|_| {
            pqvcs_hosted_net::TransportError::Rejected("worker lock poisoned".into())
        })?;
        let scopes = self.scopes.lock().map_err(|_| {
            pqvcs_hosted_net::TransportError::Rejected("scope lock poisoned".into())
        })?;
        match request.operation.as_str() {
            "archive" => {
                let (input, expected) =
                    decode_archive_payload(&request.payload).map_err(|error| {
                        pqvcs_hosted_net::TransportError::Rejected(error.to_string())
                    })?;
                if input.scope != scope {
                    return pqvcs_hosted_net::HostedResponse::new(
                        request.request_id,
                        "host-deny-scope",
                        Vec::new(),
                    );
                }
                let outcome = worker
                    .retain_proof_set(caller, &request_id, &input, now, &scopes, &expected)
                    .map_err(|error| {
                        pqvcs_hosted_net::TransportError::Rejected(error.to_string())
                    })?;
                outcome_response(request.request_id, outcome, &encode_archive_receipt)
            }
            "export" => {
                let ids = decode_export_payload(&request.payload).map_err(|error| {
                    pqvcs_hosted_net::TransportError::Rejected(error.to_string())
                })?;
                let outcome = worker
                    .create_export(caller, &request_id, &scope, &ids, now, &scopes)
                    .map_err(|error| {
                        pqvcs_hosted_net::TransportError::Rejected(error.to_string())
                    })?;
                outcome_response(request.request_id, outcome, &encode_export_artifact)
            }
            "download" => {
                let export_id = HostedRequestId::new(request.payload.clone()).map_err(|_| {
                    pqvcs_hosted_net::TransportError::MalformedFrame("export requestID")
                })?;
                let outcome = worker
                    .download_export(caller, &scope, &export_id, now, &scopes)
                    .map_err(|error| {
                        pqvcs_hosted_net::TransportError::Rejected(error.to_string())
                    })?;
                outcome_response(request.request_id, outcome, &encode_export_artifact)
            }
            "cancel" => {
                let outcome = worker
                    .cancel_exports(caller, &request_id, &scope, now, &scopes)
                    .map_err(|error| {
                        pqvcs_hosted_net::TransportError::Rejected(error.to_string())
                    })?;
                outcome_response(request.request_id, outcome, &encode_cancel_receipt)
            }
            "purge" => {
                if role != pqvcs_hosted_net::PeerRole::Operator {
                    return Err(pqvcs_hosted_net::TransportError::ScopeDenied);
                }
                let outcome = worker
                    .run_purge(&request_id, &scope, now)
                    .map_err(|error| {
                        pqvcs_hosted_net::TransportError::Rejected(error.to_string())
                    })?;
                outcome_response(request.request_id, outcome, &encode_deletion_report)
            }
            _ => Err(pqvcs_hosted_net::TransportError::UnknownFrame),
        }
    }
}
