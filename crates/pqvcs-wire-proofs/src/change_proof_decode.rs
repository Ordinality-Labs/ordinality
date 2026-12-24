//! Binary payload decoders for Proof-Carrying Change cryptographic verification.

use crate::change_proof::{refusal, PccRefusal, RefusalCode, PCC_MAX_FRAMED_ITEMS, PCC_MAX_PATHS};
use pqvcs_wire::rec_codec::{HashAlg, Reader, RecordError, RecordErrorKind, SignedHeader, TypedId};

const STORED_RECORD_TAG: &[u8] = b"pqvcs/storedrecord/v1\0";
const DELEGATION_V1_TAG: &[u8] = b"pqvcs/delegation/v1\0";
const ACTION_V1_TAG: &[u8] = b"pqvcs/action/v1\0";
const AGENT_CHANGE_WARRANT_TAG: &[u8] = b"pqvcs/agent-change-warrant/v1\0";
const MAX_CRYPTO_PAYLOAD_BYTES: usize = 4 * 1024 * 1024;

fn read_optional_bytes<'a>(
    reader: &mut Reader<'a>,
    max: usize,
) -> Result<Option<&'a [u8]>, RecordError> {
    let bytes = reader.b_max(max)?.bytes;
    if bytes.is_empty() {
        Ok(None)
    } else {
        Ok(Some(bytes))
    }
}

fn read_optional_typed_id(reader: &mut Reader<'_>) -> Result<Option<TypedId>, RecordError> {
    let name_span = reader.b_max(32)?;
    if name_span.bytes.is_empty() {
        return Ok(None);
    }
    let alg = HashAlg::from_name(name_span.bytes)
        .ok_or_else(|| RecordError::new(RecordErrorKind::InvalidValue, name_span.start))?;
    let digest = reader.b_exact(alg.width())?.bytes.to_vec();
    Ok(Some(TypedId { alg, digest }))
}

pub(crate) struct DecodedWarrantPayload {
    pub(crate) header: SignedHeader,
    pub(crate) warrant_id: Vec<u8>,
    pub(crate) nonce: Vec<u8>,
    pub(crate) repository: Vec<u8>,
    pub(crate) branch_or_target: Vec<u8>,
    pub(crate) run: Vec<u8>,
    pub(crate) delegation: Vec<u8>,
    pub(crate) agent_key: [u8; 48],
    pub(crate) delegator_key: [u8; 48],
    pub(crate) action_code: u64,
    pub(crate) paths: Vec<Vec<u8>>,
    pub(crate) previous_revision: TypedId,
    pub(crate) previous_tree: TypedId,
    pub(crate) proposal: TypedId,
    pub(crate) policy_digest: TypedId,
    pub(crate) policy_epoch: u64,
    pub(crate) not_before: u64,
    pub(crate) expiry: u64,
    pub(crate) maximum_one_use_window: u64,
    pub(crate) use_key: TypedId,
}

pub(crate) fn decode_warrant_payload(bytes: &[u8]) -> Result<DecodedWarrantPayload, RecordError> {
    let mut reader = Reader::new(bytes);
    reader.tag(AGENT_CHANGE_WARRANT_TAG)?;
    let header = reader.signed_header()?;
    let warrant_id = reader.b_max(64)?.bytes.to_vec();
    let nonce = reader.b_max(64)?.bytes.to_vec();
    let repository = reader.b_exact(16)?.bytes.to_vec();
    let branch_or_target = reader.b_max(4_096)?.bytes.to_vec();
    let run = reader.b_max(64)?.bytes.to_vec();
    let delegation = reader.b_max(64)?.bytes.to_vec();
    let agent_key = reader.k()?;
    let delegator_key = reader.k()?;
    let action_code = reader.u64()?;
    let path_count = reader.count(4)?;
    if path_count > PCC_MAX_PATHS {
        return Err(reader.error_here(RecordErrorKind::Malformed));
    }
    let mut paths = Vec::with_capacity(path_count);
    for _ in 0..path_count {
        paths.push(reader.b_max(4_096)?.bytes.to_vec());
    }
    let previous_revision = reader.id()?;
    let previous_tree = reader.id()?;
    let proposal = reader.id()?;
    let policy_digest = reader.id()?;
    let policy_epoch = reader.u64()?;
    let not_before = reader.u64()?;
    let expiry = reader.u64()?;
    let maximum_one_use_window = reader.u64()?;
    let use_key = reader.id()?;
    reader.finish()?;
    Ok(DecodedWarrantPayload {
        header,
        warrant_id,
        nonce,
        repository,
        branch_or_target,
        run,
        delegation,
        agent_key,
        delegator_key,
        action_code,
        paths,
        previous_revision,
        previous_tree,
        proposal,
        policy_digest,
        policy_epoch,
        not_before,
        expiry,
        maximum_one_use_window,
        use_key,
    })
}

pub(crate) struct DecodedStoredRecord<'a> {
    pub(crate) payload: &'a [u8],
    pub(crate) sig_alg: &'a [u8],
    pub(crate) sig_bytes: &'a [u8],
}

pub(crate) fn decode_stored_record(bytes: &[u8]) -> Result<DecodedStoredRecord<'_>, RecordError> {
    let mut reader = Reader::new(bytes);
    reader.tag(STORED_RECORD_TAG)?;
    let payload = reader.b_max(MAX_CRYPTO_PAYLOAD_BYTES)?.bytes;
    let sig_alg = reader.b_max(128)?.bytes;
    let sig_bytes = reader.b_max(65_536)?.bytes;
    reader.finish()?;
    Ok(DecodedStoredRecord {
        payload,
        sig_alg,
        sig_bytes,
    })
}

pub(crate) struct DecodedDelegationScope {
    pub(crate) repository: Vec<u8>,
    pub(crate) actions: Vec<u64>,
}

pub(crate) struct DecodedDelegationPayload {
    pub(crate) header: SignedHeader,
    pub(crate) delegator: [u8; 48],
    pub(crate) agent_alg: Vec<u8>,
    pub(crate) agent_public_key: Vec<u8>,
    pub(crate) agent_run: Vec<u8>,
    pub(crate) scopes: Vec<DecodedDelegationScope>,
    pub(crate) not_before: u64,
    pub(crate) expiry: u64,
}

pub(crate) fn decode_delegation_v1_payload(
    bytes: &[u8],
) -> Result<DecodedDelegationPayload, RecordError> {
    let mut reader = Reader::new(bytes);
    reader.tag(DELEGATION_V1_TAG)?;
    let header = reader.signed_header()?;
    let delegator = reader.k()?;
    let agent_alg = reader.b_max(128)?.bytes.to_vec();
    let agent_public_key = reader.b_max(65_536)?.bytes.to_vec();
    let _workload = reader.b_max(4_096)?.bytes;
    let agent_run = reader.b_max(4_096)?.bytes.to_vec();
    let scope_count = reader.count(12)?;
    if scope_count > PCC_MAX_FRAMED_ITEMS {
        return Err(reader.error_here(RecordErrorKind::Malformed));
    }
    let mut scopes = Vec::with_capacity(scope_count);
    for _ in 0..scope_count {
        let repository = reader.b_max(64)?.bytes.to_vec();
        let pattern_count = reader.count(4)?;
        if pattern_count > PCC_MAX_PATHS {
            return Err(reader.error_here(RecordErrorKind::Malformed));
        }
        for _ in 0..pattern_count {
            let _ = reader.b_max(4_096)?;
        }
        let action_count = reader.count(8)?;
        if action_count > 64 {
            return Err(reader.error_here(RecordErrorKind::Malformed));
        }
        let mut actions = Vec::with_capacity(action_count);
        for _ in 0..action_count {
            actions.push(reader.u64()?);
        }
        scopes.push(DecodedDelegationScope {
            repository,
            actions,
        });
    }
    let not_before = reader.u64()?;
    let expiry = reader.u64()?;
    reader.finish()?;
    Ok(DecodedDelegationPayload {
        header,
        delegator,
        agent_alg,
        agent_public_key,
        agent_run,
        scopes,
        not_before,
        expiry,
    })
}

pub(crate) struct DecodedActionPayload {
    pub(crate) header: SignedHeader,
    pub(crate) action_type: u64,
    pub(crate) actor: [u8; 48],
    pub(crate) delegation: Option<Vec<u8>>,
    pub(crate) agent_run: Option<Vec<u8>>,
    pub(crate) repository: Vec<u8>,
    pub(crate) paths: Vec<Vec<u8>>,
    pub(crate) inputs: Vec<Vec<u8>>,
    pub(crate) outputs: Vec<Vec<u8>>,
}

pub(crate) fn decode_action_v1_payload(bytes: &[u8]) -> Result<DecodedActionPayload, RecordError> {
    let mut reader = Reader::new(bytes);
    reader.tag(ACTION_V1_TAG)?;
    let header = reader.signed_header()?;
    let action_type = reader.u64()?;
    let actor = reader.k()?;
    let _device = reader.b_max(4_096)?.bytes;
    let delegation = read_optional_bytes(&mut reader, 64)?.map(<[u8]>::to_vec);
    let agent_run = read_optional_bytes(&mut reader, 4_096)?.map(<[u8]>::to_vec);
    if delegation.is_some() != agent_run.is_some() {
        return Err(reader.error_here(RecordErrorKind::InvalidValue));
    }
    let repository = reader.b_max(64)?.bytes.to_vec();
    let path_count = reader.count(4)?;
    if path_count > PCC_MAX_PATHS {
        return Err(reader.error_here(RecordErrorKind::Malformed));
    }
    let mut paths = Vec::with_capacity(path_count);
    for _ in 0..path_count {
        paths.push(reader.b_max(4_096)?.bytes.to_vec());
    }
    let _base_index = reader.u64()?;
    let _base_entry = read_optional_bytes(&mut reader, 64)?;
    let inputs = reader
        .id_list(false)?
        .into_iter()
        .map(|id| id.digest)
        .collect();
    let outputs = reader
        .id_list(false)?
        .into_iter()
        .map(|id| id.digest)
        .collect();
    let _intent = read_optional_typed_id(&mut reader)?;
    let _client_time = reader.u64()?;
    reader.finish()?;
    Ok(DecodedActionPayload {
        header,
        action_type,
        actor,
        delegation,
        agent_run,
        repository,
        paths,
        inputs,
        outputs,
    })
}

pub(crate) fn copy_key_id48(
    bytes: &[u8],
    code: RefusalCode,
    field: &'static str,
) -> Result<[u8; 48], PccRefusal> {
    let mut out = [0u8; 48];
    if bytes.len() != 48 {
        return Err(refusal(code, field));
    }
    out.copy_from_slice(bytes);
    Ok(out)
}
