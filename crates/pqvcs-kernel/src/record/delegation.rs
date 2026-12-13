//! Delegation records (`pqvcs/delegation/v1`, Requirements 11.4, 11.5).
//!
//! Fields after the signed header, in the Requirement 11.4 order: delegator
//! Key_ID (bytes, 48), agent public key (Typed_Public_Key: algorithm ID bytes,
//! then key bytes), workload ID (bytes), agent run
//! ID (bytes), scopes (list of: repository ID bytes, path patterns
//! list<bytes>, permitted action types list<u64>), not-before (u64), expiry (u64).
//!
//! The agent key is rebuilt with the binding it names and must belong to the
//! signed header's profile (Requirements 5.9, 5.10). Its Key_ID is checked
//! against the acting record's actor Key_ID when an agent action is appended.
//!
//! Otherwise decoding checks structure and action type codes only. Coverage, the 7-day
//! limit and the delegator's signature are checked by the delegation checks
//! (task 11.2).

use crate::crypto::{KeyId, PublicKey};
use crate::encoding::{Decoder, DomainTag, Encoder};
use crate::error::DecodeError;
use crate::record::action::{decode_byte_list, decode_key_id, ActionType};
use crate::record::{Signable, SignedHeader};

/// One scope a delegation grants (Requirement 11.5).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct DelegationScope {
    /// The repository ID.
    pub repository: Vec<u8>,
    /// Path patterns (`**` segments, `*` within a segment).
    pub patterns: Vec<Vec<u8>>,
    /// The action types the agent may perform.
    pub actions: Vec<ActionType>,
}

/// A grant from a person's device key to an agent key (Requirement 11.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DelegationRecord {
    /// The delegator's device Key_ID.
    pub delegator: KeyId,
    /// The agent's public key, with the algorithm it is bound to.
    pub agent_public_key: PublicKey,
    /// The workload ID.
    pub workload: Vec<u8>,
    /// The agent run ID.
    pub agent_run: Vec<u8>,
    /// The scopes granted.
    pub scopes: Vec<DelegationScope>,
    /// Start of the window, in milliseconds since the Unix epoch.
    pub not_before: u64,
    /// End of the window, in milliseconds since the Unix epoch.
    pub expiry: u64,
}

/// Smallest encoded scope: an empty repository ID and two empty lists.
const MIN_SCOPE_LEN: usize = 3 * Decoder::MIN_BYTES_LEN;

impl Signable for DelegationRecord {
    const TAG: DomainTag = DomainTag::DELEGATION;

    fn encode_fields(&self, e: &mut Encoder) {
        e.bytes(self.delegator.as_bytes());
        self.agent_public_key.encode_typed_into(e);
        e.bytes(&self.workload);
        e.bytes(&self.agent_run);
        e.list(&self.scopes, |e, s| {
            e.bytes(&s.repository);
            e.list(&s.patterns, |e, p| e.bytes(p));
            e.list(&s.actions, |e, a| e.u64(a.code()));
        });
        e.u64(self.not_before);
        e.u64(self.expiry);
    }

    fn decode_fields(d: &mut Decoder<'_>) -> Result<Self, DecodeError> {
        let delegator = decode_key_id(d, "delegator key id")?;
        let agent_public_key = PublicKey::decode_typed_from(d)?;
        let workload = d.bytes()?.to_vec();
        let agent_run = d.bytes()?.to_vec();
        let scopes = d.list(MIN_SCOPE_LEN, |d| {
            let repository = d.bytes()?.to_vec();
            let patterns = decode_byte_list(d)?;
            let actions = d.list(Decoder::MIN_U64_LEN, |d| {
                ActionType::from_code(d.u64()?).ok_or(DecodeError::InvalidValue {
                    field: "permitted action type",
                })
            })?;
            Ok(DelegationScope {
                repository,
                patterns,
                actions,
            })
        })?;
        let not_before = d.u64()?;
        let expiry = d.u64()?;
        Ok(Self {
            delegator,
            agent_public_key,
            workload,
            agent_run,
            scopes,
            not_before,
            expiry,
        })
    }

    fn check_header(&self, header: &SignedHeader) -> Result<(), DecodeError> {
        if self.agent_public_key.profile() == header.profile {
            Ok(())
        } else {
            Err(DecodeError::InvalidValue {
                field: "public key profile",
            })
        }
    }
}

#[cfg(test)]
mod backend_tests {
    use super::*;
    use crate::crypto::{Profile, SigAlgorithm};
    use crate::encoding::Canonical;
    use crate::record::{Payload, SignedHeader};

    fn header() -> SignedHeader {
        SignedHeader {
            profile: Profile::Strict,
            alg: SigAlgorithm::MlDsa87,
            component_key_ids: vec![KeyId([2; 48])],
        }
    }

    #[test]
    fn round_trips_with_several_scopes() {
        let p = Payload {
            header: header(),
            record: DelegationRecord {
                delegator: KeyId([1; 48]),
                agent_public_key: PublicKey::strict(&[9; 2592]).unwrap(),
                workload: b"ci".to_vec(),
                agent_run: b"run-7".to_vec(),
                scopes: vec![
                    DelegationScope {
                        repository: b"acme/widgets".to_vec(),
                        patterns: vec![b"src/**".to_vec(), b"docs/*.md".to_vec()],
                        actions: vec![ActionType::Land, ActionType::Review],
                    },
                    DelegationScope {
                        repository: b"acme/other".to_vec(),
                        patterns: vec![],
                        actions: vec![],
                    },
                ],
                not_before: 10,
                expiry: 20,
            },
        };
        assert_eq!(
            Payload::<DelegationRecord>::decode(&p.encode().unwrap()).unwrap(),
            p
        );
    }

    #[test]
    fn unknown_action_type_in_a_scope_is_rejected() {
        let mut e = Encoder::new(DomainTag::DELEGATION);
        header().encode_into(&mut e);
        e.bytes(&[1; 48]);
        PublicKey::strict(&[9; 2592])
            .unwrap()
            .encode_typed_into(&mut e);
        e.bytes(b"ci");
        e.bytes(b"run");
        e.list(&[()], |e, ()| {
            e.bytes(b"repo");
            e.list::<Vec<u8>>(&[], |_, _| {});
            e.list(&[11u64], |e, v| e.u64(*v));
        });
        e.u64(1);
        e.u64(2);
        assert_eq!(
            Payload::<DelegationRecord>::decode(&e.finish().unwrap()),
            Err(DecodeError::InvalidValue {
                field: "permitted action type"
            })
        );
    }

    #[test]
    fn agent_key_is_typed_and_belongs_to_the_profile() {
        let ecdsa = crate::crypto::keys::test_ecdsa_point(9);
        let composite =
            PublicKey::composite(SigAlgorithm::InterimMlDsa87EcdsaP384, &[9; 2592], &ecdsa)
                .unwrap();
        let record = |agent_public_key| DelegationRecord {
            delegator: KeyId([1; 48]),
            agent_public_key,
            workload: b"ci".to_vec(),
            agent_run: b"run".to_vec(),
            scopes: vec![],
            not_before: 0,
            expiry: 1,
        };
        // A composite agent key in a strict delegation is rejected.
        let p = Payload {
            header: header(),
            record: record(composite.clone()),
        };
        assert_eq!(
            Payload::<DelegationRecord>::decode(&p.encode().unwrap()),
            Err(DecodeError::InvalidValue {
                field: "public key profile"
            })
        );
        // In a default-profile delegation it round trips with its binding.
        let p = Payload {
            header: SignedHeader {
                profile: Profile::Default,
                alg: SigAlgorithm::InterimMlDsa87EcdsaP384,
                component_key_ids: vec![KeyId([2; 48]), KeyId([3; 48])],
            },
            record: record(composite),
        };
        let back = Payload::<DelegationRecord>::decode(&p.encode().unwrap()).unwrap();
        assert_eq!(back, p);
        assert_eq!(
            back.record.agent_public_key.alg(),
            SigAlgorithm::InterimMlDsa87EcdsaP384
        );
        // An unknown algorithm ID or a wrong-length key is rejected.
        for (alg, key, field) in [
            (&b"RSA"[..], vec![9u8; 2592], "public key algorithm"),
            (SigAlgorithm::MlDsa87.id(), vec![9u8; 2591], "public key"),
        ] {
            let mut e = Encoder::new(DomainTag::DELEGATION);
            header().encode_into(&mut e);
            e.bytes(&[1; 48]);
            e.bytes(alg);
            e.bytes(&key);
            e.bytes(b"ci");
            e.bytes(b"run");
            e.list::<()>(&[], |_, _| {});
            e.u64(0);
            e.u64(1);
            assert_eq!(
                Payload::<DelegationRecord>::decode(&e.finish().unwrap()),
                Err(DecodeError::InvalidValue { field })
            );
        }
    }
}
