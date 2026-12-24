//! Local operation records (`pqvcs/localop/v1`, Requirements 12.1, 12.2, 12.5).
//!
//! Fields after the signed header, in the Requirement 12.1 order:
//!
//! | # | Field | Encoding |
//! | --- | --- | --- |
//! | 1 | operation type | u64 (codes are defined by M2) |
//! | 2 | repository ID | bytes |
//! | 3 | signer Key_ID | bytes (48): a device key, or an agent key for agent runs |
//! | 4 | delegation Entry_ID | bytes, absent for people |
//! | 5 | agent run ID | bytes, absent for people; present exactly when field 4 is (Requirement 12.7) |
//! | 6 | previous operation hash | bytes |
//! | 7 | input Object_IDs | list<(bytes alg, bytes digest)> |
//! | 8 | output Object_IDs | list<(bytes alg, bytes digest)> |
//! | 9 | client time | u64 |
//!
//! **Chain links use payloads only (Requirements 12.2, 12.5, 8.6).** The
//! previous operation hash is `H(previous record's signed payload)`, never a
//! hash that covers its signature, and the all-zero hash for a signer's first
//! operation. Re-signing or malleating an earlier record therefore never
//! breaks the chain. [`previous_operation_hash`] computes it.

use crate::crypto::KeyId;
use crate::encoding::{Decoder, DomainTag, Encoder};
use crate::error::DecodeError;
use crate::hash::{HashAlgorithm, ObjectId};
use crate::record::action::{
    check_agent_fields, decode_key_id, decode_object_ids, encode_agent_fields,
};
use crate::record::{Signable, SignedRecord};

/// A signed record of one device-local operation (Requirement 12.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalOperationRecord {
    /// The operation type. M1 fixes only the field; M2 defines the codes.
    pub operation_type: u64,
    /// The repository ID.
    pub repository: Vec<u8>,
    /// The signer's Key_ID: a device key, or an agent key for agent runs.
    pub signer: KeyId,
    /// The delegation's Entry_ID, for agent runs (non-empty when present).
    pub delegation: Option<Vec<u8>>,
    /// The agent run ID, for agent runs (non-empty when present).
    pub agent_run: Option<Vec<u8>>,
    /// `H(previous record's signed payload)`, or the zero hash for the first
    /// operation; see [`previous_operation_hash`].
    pub previous: Vec<u8>,
    /// Input Object_IDs.
    pub inputs: Vec<ObjectId>,
    /// Output Object_IDs.
    pub outputs: Vec<ObjectId>,
    /// Client time in milliseconds since the Unix epoch.
    pub client_time: u64,
}

impl Signable for LocalOperationRecord {
    const TAG: DomainTag = DomainTag::LOCAL_OP;

    fn encode_fields(&self, e: &mut Encoder) {
        e.u64(self.operation_type);
        e.bytes(&self.repository);
        e.bytes(self.signer.as_bytes());
        encode_agent_fields(e, self.delegation.as_deref(), self.agent_run.as_deref());
        e.bytes(&self.previous);
        e.list(&self.inputs, |e, id| id.encode_into(e));
        e.list(&self.outputs, |e, id| id.encode_into(e));
        e.u64(self.client_time);
    }

    fn decode_fields(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let operation_type = d.u64()?;
        let repository = d.bytes()?.to_vec();
        let signer = decode_key_id(d, "signer key id")?;
        let delegation = d.optional()?.map(<[u8]>::to_vec);
        let agent_run = d.optional()?.map(<[u8]>::to_vec);
        check_agent_fields(delegation.as_deref(), agent_run.as_deref())?;
        Ok(Self {
            operation_type,
            repository,
            signer,
            delegation,
            agent_run,
            previous: d.bytes()?.to_vec(),
            inputs: decode_object_ids(d)?,
            outputs: decode_object_ids(d)?,
            client_time: d.u64()?,
        })
    }
}

/// The Operation type codes M2 defines (M2 Requirement 5.2; M2 design.md,
/// Data Models, "Operation"), plus M3's Git bridge codes. The record itself is
/// unchanged; these are the values of its operation type field.
pub mod op_type {
    /// 1: `ord init`.
    pub const INIT: u64 = 1;
    /// 2: a snapshot of the working copy.
    pub const SNAPSHOT: u64 = 2;
    /// 3: `ord save`.
    pub const SAVE: u64 = 3;
    /// 4: `ord undo`.
    pub const UNDO: u64 = 4;
    /// 5: `ord restore`.
    pub const RESTORE: u64 = 5;
    /// 6: an agent run's start.
    pub const RUN_START: u64 = 6;
    /// 7: an agent run's end.
    pub const RUN_END: u64 = 7;
    /// 8: `ord undo --run`.
    pub const UNDO_RUN: u64 = 8;
    /// 9: a rescue of unrecorded disk content before checkout.
    pub const RESCUE: u64 = 9;
    /// 10: a run closed after its `ord agent` wrapper died.
    pub const RUN_CLOSED: u64 = 10;
    /// 11: a Git import.
    pub const GIT_IMPORT: u64 = 11;
    /// 12: a Git export.
    pub const GIT_EXPORT: u64 = 12;
    /// 13: `ord rebase`.
    pub const REBASE: u64 = 13;
    /// 14: `ord merge`.
    pub const MERGE: u64 = 14;
    /// 15: `ord duplicate`.
    pub const DUPLICATE: u64 = 15;
    /// 16: `ord tag`.
    pub const TAG: u64 = 16;
    /// 17: `ord op restore`.
    pub const OP_RESTORE: u64 = 17;
    /// 18: `ord undo --op <OP> --selective`.
    pub const UNDO_SELECTIVE: u64 = 18;
    /// 19: `ord workspace`.
    pub const WORKSPACE: u64 = 19;
    /// 20: `ord branch`.
    pub const BRANCH: u64 = 20;
    /// 21: `ord switch`.
    pub const SWITCH: u64 = 21;
    /// 22: `ord stash push`.
    pub const STASH_PUSH: u64 = 22;
    /// 23: `ord stash pop`.
    pub const STASH_POP: u64 = 23;
    /// 24: `ord stash drop`.
    pub const STASH_DROP: u64 = 24;
}

/// The Op_ID of `op`: `alg` applied to its signed payload only, written as an
/// Object_ID of `alg` (M2 Requirements 5.4, 5.7). It equals
/// [`previous_operation_hash`] of the same record, so a chain link and an
/// undo reference to the same Operation are the same value.
pub fn op_id(op: &SignedRecord<LocalOperationRecord>, alg: HashAlgorithm) -> ObjectId {
    ObjectId::of_encoded(alg, &op.payload)
}

/// The previous operation hash for the record that follows `previous`:
/// `alg` applied to `previous`'s signed payload, excluding its signature
/// (Requirement 12.5), or the all-zero hash of `alg`'s length when there is
/// no previous operation (Requirement 12.2).
pub fn previous_operation_hash(
    previous: Option<&SignedRecord<LocalOperationRecord>>,
    alg: HashAlgorithm,
) -> Vec<u8> {
    match previous {
        Some(p) => alg.digest(&p.payload),
        None => alg.zero(),
    }
}

#[cfg(test)]
mod backend_tests {
    use super::*;
    use crate::crypto::{KeyPair, Profile, SigAlgorithm};
    use crate::encoding::Canonical;
    use crate::record::{Payload, SignedHeader};

    fn op(signer: KeyId, previous: Vec<u8>, n: u64) -> LocalOperationRecord {
        LocalOperationRecord {
            operation_type: n,
            repository: b"acme/widgets".to_vec(),
            signer,
            delegation: None,
            agent_run: None,
            previous,
            inputs: vec![],
            outputs: vec![ObjectId::of_encoded(HashAlgorithm::Sha384, b"o")],
            client_time: n,
        }
    }

    #[test]
    fn round_trips() {
        let mut r = op(KeyId([3; 48]), vec![0; 48], 1);
        r.delegation = Some(vec![4; 48]);
        r.agent_run = Some(b"run".to_vec());
        r.inputs = vec![ObjectId::of_encoded(HashAlgorithm::Sha512, b"i")];
        let p = Payload {
            header: SignedHeader {
                profile: Profile::Strict,
                alg: SigAlgorithm::MlDsa87,
                component_key_ids: vec![KeyId([2; 48])],
            },
            record: r,
        };
        assert_eq!(
            Payload::<LocalOperationRecord>::decode(&p.encode().unwrap()).unwrap(),
            p
        );
    }

    #[test]
    fn delegation_and_agent_run_appear_together_and_non_empty() {
        let key = KeyPair::generate(Profile::Default).unwrap();
        for (delegation, agent_run) in [
            (Some(vec![4; 48]), None),
            (None, Some(b"run".to_vec())),
            (Some(vec![]), Some(b"run".to_vec())),
            (Some(vec![4; 48]), Some(vec![])),
            (Some(vec![]), Some(vec![])),
        ] {
            let mut r = op(key.key_id(), vec![0; 48], 1);
            r.delegation = delegation;
            r.agent_run = agent_run;
            let p = Payload {
                header: SignedHeader {
                    profile: Profile::Strict,
                    alg: SigAlgorithm::MlDsa87,
                    component_key_ids: vec![KeyId([2; 48])],
                },
                record: r.clone(),
            };
            assert!(matches!(
                p.encode(),
                Err(crate::error::KernelError::InvalidParams(_))
            ));
            assert!(matches!(
                SignedRecord::sign(&r, &key, Profile::Default),
                Err(crate::error::KernelError::InvalidParams(_))
            ));
        }

        // Raw bytes with mismatched delegation/agent_run are also rejected on decode.
        for (delegation, agent_run) in [
            (Some(vec![4; 48].as_slice()), None),
            (None, Some(b"run".as_slice())),
        ] {
            let r = op(KeyId([3; 48]), vec![0; 48], 1);
            let header = SignedHeader {
                profile: Profile::Strict,
                alg: SigAlgorithm::MlDsa87,
                component_key_ids: vec![KeyId([2; 48])],
            };
            let mut e = Encoder::new(DomainTag::LOCAL_OP);
            header.encode_into(&mut e);
            e.u64(r.operation_type);
            e.bytes(&r.repository);
            e.bytes(r.signer.as_bytes());
            e.optional(delegation);
            e.optional(agent_run);
            e.bytes(&r.previous);
            e.list(&r.inputs, |e, id| id.encode_into(e));
            e.list(&r.outputs, |e, id| id.encode_into(e));
            e.u64(r.client_time);
            assert_eq!(
                Payload::<LocalOperationRecord>::decode(&e.finish().unwrap()),
                Err(DecodeError::InvalidValue { field: "agent run" })
            );
        }
    }

    #[test]
    fn first_operation_links_to_the_zero_hash() {
        for alg in HashAlgorithm::ALL {
            let h = previous_operation_hash(None, alg);
            assert_eq!(h, vec![0; alg.len()]);
        }
    }

    #[test]
    fn chain_links_hash_the_payload_and_ignore_the_signature() {
        let key = KeyPair::generate(Profile::Default).unwrap();
        for alg in HashAlgorithm::ALL {
            let first = op(key.key_id(), previous_operation_hash(None, alg), 1);
            let a = SignedRecord::sign(&first, &key, Profile::Default).unwrap();
            let b = SignedRecord::sign(&first, &key, Profile::Default).unwrap();
            assert_ne!(a.signature, b.signature);
            let link = previous_operation_hash(Some(&a), alg);
            assert_eq!(link, alg.digest(&a.payload));
            assert_eq!(link, a.entry_id(alg));
            // A fresh signature on the same payload gives the same link.
            assert_eq!(previous_operation_hash(Some(&b), alg), link);
            let second = op(key.key_id(), link.clone(), 2);
            let s = SignedRecord::sign(&second, &key, Profile::Default).unwrap();
            assert_eq!(s.decode_record().unwrap().previous, link);
        }
    }
}
