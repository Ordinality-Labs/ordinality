use pqvcs_server_error::error::{DomainError, RefusalReason, StorageFailure};
use pqvcs_server_foundation::seams::{Entropy, EntropyError};
use pqvcs_server_identity::http_request::{BodyId, Ctx, Method, SignedHeader, CTX_ID_LEN};
use pqvcs_server_ops::cas::ObjectHasher;
use std::collections::BTreeSet;

use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::seams::{AdapterKind, SeamAdapter};
use pqvcs_server_governance::request_auth::{
    decode_nonce_entry, encode_nonce_entry, encode_nonce_scope, nonce_entry_path, valid_binding,
    ChallengeBinding, NonceKey, NonceRecord, RequestAuth, RequestAuthError, SessionBinding,
    MAX_CHALLENGE_LIFETIME_MS, MAX_LIVE_CHALLENGES, MAX_NONCE_ENTRY_BYTES,
    REQUEST_AUTH_INTERNAL_STATUS, REQUEST_AUTH_UNAUTHORIZED_STATUS,
    REQUEST_AUTH_UNAVAILABLE_STATUS,
};
use pqvcs_server_identity::http_request::{HashAlgorithm, SignatureAlgorithm};

struct TestEntropy(u64);

impl SeamAdapter for TestEntropy {
    const ADAPTER_KIND: AdapterKind = AdapterKind::Simulation;
}

impl Entropy for TestEntropy {
    fn fill(&mut self, dst: &mut [u8]) -> Result<(), EntropyError> {
        for byte in dst {
            self.0 = self.0.wrapping_mul(33).wrapping_add(1);
            *byte = self.0.to_be_bytes()[0];
        }
        Ok(())
    }
}

fn session(value: u64) -> SessionBinding {
    SessionBinding::from_array((value as u128).to_be_bytes())
}

fn signer(fill: u8) -> SignedHeader {
    SignedHeader {
        profile: Profile::Strict,
        algorithm: pqvcs_server_identity::http_request::SignatureAlgorithm::MlDsa87,
        key_ids: vec![[fill; 48]],
    }
}

fn ctx() -> Ctx {
    Ctx {
        domain: [1; 16],
        journal: [2; 16],
        repo: Some([3; 16]),
        target_log: [4; 16],
        policy_epoch: 7,
    }
}

fn body() -> BodyId {
    BodyId {
        algorithm: HashAlgorithm::Sha384,
        digest: vec![6; 48],
    }
}

fn binding() -> ChallengeBinding {
    ChallengeBinding::new(
        ctx(),
        session(9),
        signer(0x11),
        Method::Post,
        b"/v1/repos/change".to_vec(),
        body(),
    )
    .expect("valid binding")
}

#[test]
fn nonce_scope_is_exact_and_changes_with_principal_or_epoch() {
    let header = signer(0x11);
    let first = encode_nonce_scope(&header, &ctx()).expect("scope");
    assert_eq!(first, encode_nonce_scope(&header, &ctx()).expect("scope"));

    let other_header = signer(0x12);
    assert_ne!(
        first,
        encode_nonce_scope(&other_header, &ctx()).expect("scope")
    );
    let mut other_ctx = ctx();
    other_ctx.policy_epoch = 8;
    assert_ne!(
        first,
        encode_nonce_scope(&header, &other_ctx).expect("scope")
    );
    let mut domain_ctx = ctx();
    domain_ctx.repo = None;
    assert_ne!(
        first,
        encode_nonce_scope(&header, &domain_ctx).expect("scope")
    );
}

#[test]
fn challenge_state_has_a_bounded_count_and_lifetime() {
    let mut issuer = RequestAuth::new((), ());
    let mut entropy = TestEntropy(8);
    assert_eq!(
        issuer.mint_challenge(binding(), MAX_CHALLENGE_LIFETIME_MS + 2, 1, &mut entropy,),
        Err(RequestAuthError::ChallengeExpired)
    );
    for _ in 0..MAX_LIVE_CHALLENGES {
        issuer
            .mint_challenge(binding(), 2, 1, &mut entropy)
            .expect("challenge within issuer budget");
    }
    assert_eq!(
        issuer.mint_challenge(binding(), 2, 1, &mut entropy),
        Err(RequestAuthError::ChallengeBudgetExceeded)
    );
}

#[derive(Debug, Clone, Copy, Default)]
struct TestFoldHasher;

impl ObjectHasher for TestFoldHasher {
    fn digest(&self, bytes: &[u8]) -> pqvcs_server_foundation::id::Digest48 {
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
        pqvcs_server_foundation::id::Digest48::from_array(out)
    }
}

#[test]
fn nonce_entry_roundtrip_is_exact_and_malformed_bytes_fail_closed() {
    let scope = encode_nonce_scope(&signer(0x11), &ctx()).expect("scope");
    let mut nonce = <[u8; CTX_ID_LEN]>::default();
    TestEntropy(8).fill(&mut nonce).expect("entropy");
    let key = NonceKey {
        scope: scope.clone(),
        nonce,
    };
    let record = NonceRecord {
        expires_ms: 2_000,
        redemption_id: [9; CTX_ID_LEN],
    };
    let encoded = encode_nonce_entry(&key, &record).expect("entry");
    assert!(encoded.len() <= MAX_NONCE_ENTRY_BYTES);
    assert_eq!(decode_nonce_entry(&encoded), Ok((key.clone(), record)));

    assert_eq!(
        decode_nonce_entry(b""),
        Err(RequestAuthError::NonceStoreCorrupted)
    );
    let mut wrong_tag = encoded.clone();
    wrong_tag[0] ^= 0xff;
    assert_eq!(
        decode_nonce_entry(&wrong_tag),
        Err(RequestAuthError::NonceStoreCorrupted)
    );
    let mut truncated = encoded.clone();
    truncated.pop();
    assert_eq!(
        decode_nonce_entry(&truncated),
        Err(RequestAuthError::NonceStoreCorrupted)
    );
    let mut trailing = encoded.clone();
    trailing.push(0);
    assert_eq!(
        decode_nonce_entry(&trailing),
        Err(RequestAuthError::NonceStoreCorrupted)
    );
    let mut oversized = encoded;
    oversized.resize(MAX_NONCE_ENTRY_BYTES + 1, 0);
    assert_eq!(
        decode_nonce_entry(&oversized),
        Err(RequestAuthError::NonceStoreCorrupted)
    );
    let empty_scope = NonceKey {
        scope: Vec::new(),
        nonce,
    };
    assert_eq!(
        encode_nonce_entry(&empty_scope, &record),
        Err(RequestAuthError::NonceStoreCorrupted)
    );
}

#[test]
fn nonce_entry_path_isolates_scopes_and_nonces_with_digest48_hex() {
    let scope_a = encode_nonce_scope(&signer(0x11), &ctx()).expect("scope a");
    let scope_b = encode_nonce_scope(&signer(0x12), &ctx()).expect("scope b");
    let mut ctx_next_epoch = ctx();
    ctx_next_epoch.policy_epoch = 8;
    let scope_epoch = encode_nonce_scope(&signer(0x11), &ctx_next_epoch).expect("scope epoch");

    let key_a = NonceKey {
        scope: scope_a.clone(),
        nonce: [1; CTX_ID_LEN],
    };
    let key_other_nonce = NonceKey {
        scope: scope_a,
        nonce: [2; CTX_ID_LEN],
    };
    let key_other_signer = NonceKey {
        scope: scope_b,
        nonce: [1; CTX_ID_LEN],
    };
    let key_other_epoch = NonceKey {
        scope: scope_epoch,
        nonce: [1; CTX_ID_LEN],
    };

    let path_a = nonce_entry_path(&TestFoldHasher, &key_a).expect("path a");
    assert_eq!(
        path_a,
        nonce_entry_path(&TestFoldHasher, &key_a).expect("deterministic path")
    );
    let path_bytes = path_a.as_bytes();
    assert!(path_bytes.starts_with(b"request-auth/nonce/"));
    let hex_suffix = &path_bytes[b"request-auth/nonce/".len()..];
    assert_eq!(hex_suffix.len(), 96);
    assert!(hex_suffix
        .iter()
        .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')));

    assert_ne!(
        path_a,
        nonce_entry_path(&TestFoldHasher, &key_other_nonce).expect("other nonce")
    );
    assert_ne!(
        path_a,
        nonce_entry_path(&TestFoldHasher, &key_other_signer).expect("other signer")
    );
    assert_ne!(
        path_a,
        nonce_entry_path(&TestFoldHasher, &key_other_epoch).expect("other epoch")
    );
}

#[test]
fn binding_validation_refuses_bad_route_body_and_signed_header_shape() {
    let good = binding();
    assert!(valid_binding(&good));

    let mut bad_route = good.clone();
    bad_route.route = b"/v1/./change".to_vec();
    assert!(!valid_binding(&bad_route));
    assert_eq!(
        ChallengeBinding::new(
            ctx(),
            session(9),
            signer(0x11),
            Method::Post,
            bad_route.route.clone(),
            body(),
        ),
        Err(DomainError::refused(RefusalReason::MalformedInput))
    );

    let mut bad_body = good.clone();
    bad_body.body.digest.pop();
    assert!(!valid_binding(&bad_body));

    let mut bad_header = good.clone();
    bad_header.signer.key_ids.push([0x12; 48]);
    assert!(!valid_binding(&bad_header));

    let mut wrong_profile = good;
    wrong_profile.signer.algorithm = SignatureAlgorithm::CompositeMlDsa87EcdsaP384;
    assert!(!valid_binding(&wrong_profile));
}

#[test]
fn minting_sweeps_expired_challenges_and_refuses_already_expired_ones() {
    let mut issuer = RequestAuth::new((), ());
    let mut entropy = TestEntropy(4_200);
    issuer
        .mint_challenge(binding(), 2_000, 1_000, &mut entropy)
        .expect("first challenge");
    issuer
        .mint_challenge(binding(), 3_000, 1_000, &mut entropy)
        .expect("second challenge");
    assert_eq!(issuer.challenges.len(), 2);
    assert_eq!(
        issuer
            .challenge_expiry
            .values()
            .map(BTreeSet::len)
            .sum::<usize>(),
        2
    );

    issuer
        .mint_challenge(binding(), 4_000, 2_000, &mut entropy)
        .expect("minting sweeps expired challenges");
    assert_eq!(issuer.challenges.len(), 2);
    assert_eq!(
        issuer
            .challenge_expiry
            .values()
            .map(BTreeSet::len)
            .sum::<usize>(),
        2
    );
    assert!(issuer
        .challenges
        .values()
        .all(|state| state.expires_ms() > 2_000));
    assert_eq!(
        issuer.mint_challenge(binding(), 2_000, 2_000, &mut entropy),
        Err(RequestAuthError::ChallengeExpired)
    );
}

#[test]
fn authentication_error_statuses_are_stable() {
    assert_eq!(
        RequestAuthError::UnknownChallenge.http_status(),
        REQUEST_AUTH_UNAUTHORIZED_STATUS
    );
    assert!(RequestAuthError::NonceReused.is_unauthorized());
    assert_eq!(
        RequestAuthError::NonceReused.code(),
        "ERR_AUTH_NONCE_REUSED"
    );
    assert_eq!(
        RequestAuthError::Storage(StorageFailure::NotFound).http_status(),
        REQUEST_AUTH_UNAVAILABLE_STATUS
    );
    assert_eq!(
        RequestAuthError::NonceStoreCorrupted.http_status(),
        REQUEST_AUTH_INTERNAL_STATUS
    );
}

#[test]
fn session_binding_requires_exact_width() {
    assert_eq!(
        SessionBinding::from_slice(b"short"),
        Err(DomainError::refused(RefusalReason::MalformedInput))
    );
    let session = session(4);
    assert_eq!(session.as_bytes()[15], 4);
    assert_eq!(SessionBinding::from_slice(session.as_bytes()), Ok(session));
}
