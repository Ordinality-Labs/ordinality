//! Shared unit-test builders for `pqvcs-kernel`.

#![allow(dead_code)]

use pqvcs_kernel::crypto::{KeyId, KeyPair, Profile, SigAlgorithm};
use pqvcs_kernel::record::{
    ApprovalRecord, ApproverRole, IdentityChange, IdentityRecord, SignedHeader,
};

pub(crate) fn identity_rec(
    account: &[u8],
    subject: &KeyPair,
    change: IdentityChange,
) -> IdentityRecord {
    IdentityRecord {
        account: account.to_vec(),
        subject: subject.key_id(),
        change,
        client_time: 0,
    }
}

pub(crate) fn approval(entry_id: &[u8], role: ApproverRole) -> ApprovalRecord {
    ApprovalRecord {
        approved: entry_id.to_vec(),
        role,
        client_time: 0,
    }
}

pub(crate) fn strict_header() -> SignedHeader {
    SignedHeader {
        profile: Profile::Strict,
        alg: SigAlgorithm::MlDsa87,
        component_key_ids: vec![KeyId([2; 48])],
    }
}

pub(crate) fn test_ecdsa_point(n: u8) -> Vec<u8> {
    use aws_lc_rs::signature::{EcdsaKeyPair, KeyPair as _, ECDSA_P384_SHA384_ASN1_SIGNING};
    assert_ne!(n, 0);
    let mut der = vec![0x30, 0x3e, 0x02, 0x01, 0x01, 0x04, 0x30];
    der.extend_from_slice(&[0; 47]);
    der.push(n);
    der.extend_from_slice(&[0xa0, 0x07, 0x06, 0x05, 0x2b, 0x81, 0x04, 0x00, 0x22]);
    EcdsaKeyPair::from_private_key_der(&ECDSA_P384_SHA384_ASN1_SIGNING, &der)
        .unwrap()
        .public_key()
        .as_ref()
        .to_vec()
}
