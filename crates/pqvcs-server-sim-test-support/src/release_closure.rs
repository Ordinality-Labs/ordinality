//! Shared release-closure and artifact-signing fixtures for `pqvcs-server-sim` tests.

use std::sync::LazyLock;

use aws_lc_rs::digest::{digest, SHA384};
use aws_lc_rs::signature::{
    KeyPair as _, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_87, ML_DSA_87_SIGNING,
};
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::id::{Digest48, SignRequestId};
use pqvcs_server_foundation::rec_codec::{
    put_b, put_id, put_id_list, put_n, put_u64, Ctx, HashAlg, TypedId,
};
use pqvcs_server_foundation::wire::ALG_COMPOSITE_RFC;
use pqvcs_server_hosted::artifact_ingest::PURPOSE_ARTIFACT;
use pqvcs_server_hosted::release_monotonicity::{
    promotion_signing_input, ReleaseKeyFacts, ReleasePrestate, ReleaseSignatureVerifier,
};
use pqvcs_server_hosted::root_operation_recovery::RootOperationOutcome;
use pqvcs_server_identity::certificate_lifecycle::RootPin;
use pqvcs_server_identity::endorsement::{Package, Role};
use pqvcs_server_identity::lineage_stop::LineageStatus;
use pqvcs_server_identity::rootdigest_v2::{self, RootPurpose};
use pqvcs_server_identity::sign::{
    Remaining, RootKeyType, SignPurpose, VerifiedPackage, VerifiedPackageParts,
};
use pqvcs_server_ops::release_manifest::{ReleaseManifest, TAG};

pub const ALG: &[u8] = b"ML-DSA-87";
pub const SIG_LEN: usize = 4_627;

/// Public `TEST_ONLY_*` ML-DSA-87 seed for release-closure test fixtures.
/// Zero security value — never use outside tests.
pub const TEST_ONLY_RELEASE_KEY_SEED: [u8; 32] = [0x41; 32];

#[derive(Clone)]
pub struct ReleaseKey {
    pub pair: PqdsaKeyPair,
    pub public: Vec<u8>,
    pub typed_id: [u8; 48],
    pub signer: [u8; 48],
}

static DEFAULT_RELEASE_KEY: LazyLock<ReleaseKey> =
    LazyLock::new(|| ReleaseKey::from_seed(&TEST_ONLY_RELEASE_KEY_SEED));

impl ReleaseKey {
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let pair = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, seed).unwrap();
        let public = pair.public_key().as_ref().to_vec();
        let (typed_id, components) =
            pqvcs_server_identity::certificate_lifecycle::typed_key_ids(ALG, &public).unwrap();
        Self {
            pair,
            public,
            typed_id,
            signer: components.first().copied().unwrap(),
        }
    }

    pub fn new() -> Self {
        DEFAULT_RELEASE_KEY.clone()
    }

    pub fn sign(&self, input: &[u8]) -> Vec<u8> {
        let mut signature = vec![0; SIG_LEN];
        self.pair.sign(input, &mut signature).unwrap();
        signature
    }
}

pub fn expected_root_signature(public: &[u8], digest48: &[u8; 48], q: Option<u32>) -> Vec<u8> {
    let mut input = b"release-root-test-v1\0".to_vec();
    input.extend_from_slice(public);
    input.extend_from_slice(digest48);
    input.extend_from_slice(&q.unwrap_or(u32::MAX).to_be_bytes());
    digest(&SHA384, &input).as_ref().to_vec()
}

pub struct ReleaseVerifier;

impl ReleaseSignatureVerifier for ReleaseVerifier {
    fn verify_release_key_signature(
        &self,
        algorithm: &[u8],
        public_key: &[u8],
        input: &[u8],
        signature: &[u8],
    ) -> bool {
        algorithm == ALG
            && UnparsedPublicKey::new(&ML_DSA_87, public_key)
                .verify(input, signature)
                .is_ok()
    }

    fn verify_release_root_signature(
        &self,
        root_algorithm: &[u8],
        root_public_key: &[u8],
        digest48: &[u8; 48],
        signature: &[u8],
        q: Option<u32>,
    ) -> bool {
        root_algorithm == ALG_COMPOSITE_RFC
            && signature == expected_root_signature(root_public_key, digest48, q)
    }
}

pub fn ctx() -> Ctx {
    Ctx {
        domain: [1; 16],
        journal: [2; 16],
        repo: Some([3; 16]),
        target_log: [4; 16],
        policy_epoch: 7,
    }
}

pub fn root_pin() -> RootPin {
    // Composite public-key shape: ML-DSA-87 bytes followed by an uncompressed
    // P-384 point marker. The verifier seam remains external; the pin itself is
    // still the validated certificate-lifecycle type.
    let mut public = vec![0x52; 2_689];
    *public.get_mut(2_592).unwrap() = 4;
    RootPin::new(
        [1; 16],
        Profile::Default,
        ALG_COMPOSITE_RFC.to_vec(),
        public,
    )
    .unwrap()
}

pub fn prestate() -> ReleasePrestate {
    ReleasePrestate {
        profile: Profile::Strict,
        native_hash: HashAlg::Sha384,
        ctx: ctx(),
        account: [7; 16],
        lineage: [8; 16],
        parent: [5; 48],
        prior_policy: [6; 48],
        acceptance_upper_ms: 1_000,
        log_issuance_root: [0x99; 48],
        independent_approvals_required: 1,
        capability_enabled: true,
    }
}

pub fn key_facts(key: &ReleaseKey) -> ReleaseKeyFacts {
    ReleaseKeyFacts {
        typed_key_id: key.typed_id,
        algorithm: ALG.to_vec(),
        public_key: key.public.clone(),
        account: [7; 16],
        lineage: [8; 16],
        status: LineageStatus::Active,
        purposes: PURPOSE_ARTIFACT,
        not_after_ms: 2_000,
    }
}

pub fn manifest_bytes(
    key: &ReleaseKey,
    channel: &[u8],
    seq: u64,
    previous: Option<&TypedId>,
) -> Vec<u8> {
    let mut out = TAG.to_vec();
    put_b(&mut out, b"pqvcs-profile-strict-v1").unwrap();
    put_b(&mut out, ALG).unwrap();
    put_n(&mut out, 1).unwrap();
    put_b(&mut out, &key.signer).unwrap();
    ctx().encode(&mut out).unwrap();
    put_b(&mut out, channel).unwrap();
    put_u64(&mut out, seq);
    match previous {
        None => put_b(&mut out, &[]).unwrap(),
        Some(previous) => {
            let mut inner = Vec::new();
            put_id(&mut inner, previous).unwrap();
            put_b(&mut out, &inner).unwrap();
        }
    }
    put_b(&mut out, &[9; 16]).unwrap();
    put_id(&mut out, &TypedId::sha384_filled(10)).unwrap();
    put_b(&mut out, &[]).unwrap();
    put_id_list(&mut out, &[TypedId::sha384_filled(11)]).unwrap();
    put_n(&mut out, 1).unwrap();
    put_b(&mut out, b"a.tar").unwrap();
    put_id(&mut out, &TypedId::sha384_filled(12)).unwrap();
    out
}

pub fn root_parts(root: &RootPin, manifest: &[u8]) -> (Vec<u8>, [u8; 48], Vec<u8>) {
    let rootdigest = rootdigest_v2::encode(RootPurpose::ReleaseManifest, manifest).unwrap();
    let digest_vec = digest(&SHA384, &rootdigest).as_ref().to_vec();
    let mut digest48 = [0; 48];
    digest48.copy_from_slice(&digest_vec);
    let signature = expected_root_signature(&root.public_key, &digest48, None);
    let mut package = Vec::new();
    put_b(&mut package, manifest).unwrap();
    put_b(&mut package, &root.algorithm).unwrap();
    put_b(&mut package, &[]).unwrap();
    put_b(&mut package, &signature).unwrap();
    (package, digest48, signature)
}

pub struct ReleaseProof {
    pub promotion: Package,
    pub root_package: Vec<u8>,
    pub root_operation: RootOperationOutcome,
}

pub fn proof(
    key: &ReleaseKey,
    prestate: &ReleasePrestate,
    root: &RootPin,
    manifest: &[u8],
) -> ReleaseProof {
    let decoded = ReleaseManifest::decode(manifest).unwrap();
    let input =
        promotion_signing_input(&decoded, manifest, &prestate.parent, &prestate.prior_policy)
            .unwrap();
    let promotion = Package {
        role: Role::ScopedArtifactPromotion,
        signer: Digest48::from_array(key.signer),
        sig_alg: ALG.to_vec(),
        sig: key.sign(&input),
    };
    let (root_package, digest48, signature) = root_parts(root, manifest);
    let verified = VerifiedPackage::new(VerifiedPackageParts {
        request_id: SignRequestId::from_u64(44),
        purpose: SignPurpose::ReleaseManifest,
        digest48: Digest48::from_array(digest48),
        key_type: RootKeyType::Composite,
        signature,
        verification_key: root.public_key.clone(),
        one_time_index: None,
        remaining: Remaining::Unlimited,
    })
    .unwrap();
    ReleaseProof {
        promotion,
        root_package,
        root_operation: RootOperationOutcome::Success(Box::new(verified)),
    }
}

pub struct ReleaseFixture {
    pub key: ReleaseKey,
    pub prestate: ReleasePrestate,
    pub root: RootPin,
    pub facts: ReleaseKeyFacts,
    pub manifest: Vec<u8>,
    pub proof: ReleaseProof,
}

pub fn fixture() -> ReleaseFixture {
    let key = ReleaseKey::new();
    let prestate = prestate();
    let root = root_pin();
    let facts = key_facts(&key);
    let manifest = manifest_bytes(&key, b"stable", 1, None);
    let proof = proof(&key, &prestate, &root, &manifest);
    ReleaseFixture {
        key,
        prestate,
        root,
        facts,
        manifest,
        proof,
    }
}

pub fn package(role: Role, signer: [u8; 48], signature: Vec<u8>) -> Package {
    Package {
        role,
        signer: Digest48::from_array(signer),
        sig_alg: ALG.to_vec(),
        sig: signature,
    }
}
