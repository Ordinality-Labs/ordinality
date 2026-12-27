use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_foundation::rec_codec::{put_b, HashAlg, Reader, RecordError, TypedId};
use pqvcs_server_foundation::wire::{ALG_COMPOSITE_RFC, ALG_STRICT, PROFILE_DEFAULT_ID};
use pqvcs_server_identity::authority_event;
use pqvcs_server_identity::logkeycert_v2::{
    KIND_IDENTITY, KIND_JOURNAL, TAG as CERT_TAG, USAGE_CHECKPOINT,
};
use pqvcs_server_proofs_custody::external_pin::{proof_items, LegacyPin, PinFile};
use pqvcs_server_proofs_custody::genesis_container::GenesisContainer;
use pqvcs_wire::policy::{Policy, Rule, Voter};
use pqvcs_wire_test_support::wire as e;

const DEFAULT: &[u8] = b"pqvcs-profile-default-v1";
const DOMAIN: u8 = 0xd0;
const PROPOSER_KEY: u8 = 0x41;
const ORIGIN: &[u8] = b"example.org/log";

pub(crate) fn hasher(bytes: &[u8]) -> Digest48 {
    let mut a = [0u8; 48];
    for (i, b) in bytes.iter().enumerate() {
        a[i % 48] ^= b.wrapping_add(i as u8);
    }
    a[47] ^= bytes.len() as u8;
    Digest48::from_array(a)
}

fn hash(bytes: &[u8]) -> [u8; 48] {
    hasher(bytes).to_array()
}

pub(crate) fn composite(pq: u8, trad: u8) -> Vec<u8> {
    let mut public = [vec![pq; 2592], vec![trad; 97]].concat();
    public[2592] = 4;
    [e::b(ALG_COMPOSITE_RFC), e::b(&public)].concat()
}

fn strict(fill: u8) -> Vec<u8> {
    [e::b(ALG_STRICT), e::b(&vec![fill; 2592])].concat()
}

#[derive(Clone)]
pub(crate) struct Rec(pub(crate) Vec<(&'static str, Vec<u8>)>);
impl Rec {
    fn bytes(&self) -> Vec<u8> {
        self.0.iter().flat_map(|(_, v)| v.clone()).collect()
    }
    fn with(&self, name: &str, value: Vec<u8>) -> Rec {
        let mut out = self.clone();
        out.0.iter_mut().find(|(n, _)| *n == name).unwrap().1 = value;
        out
    }
}

fn cert(kind_mask: u64, domain: u8, key: u8) -> Vec<u8> {
    let payload = [
        CERT_TAG.to_vec(),
        e::d(domain),
        e::u(2),
        e::b(b""),
        e::u(kind_mask),
        e::b(DEFAULT),
        e::k(0x61),
        e::b(DEFAULT),
        e::u(USAGE_CHECKPOINT),
        e::b(b"sha384"),
        e::k(key),
        e::b(ALG_COMPOSITE_RFC),
        e::b(&vec![key; 2689]),
        e::u(1_000),
        e::u(2_000),
        e::u(0),
        e::b(b""),
        e::u(0),
    ]
    .concat();
    [
        e::b(&payload),
        e::b(ALG_COMPOSITE_RFC),
        e::b(b""),
        e::b(&[0x77; 64]),
    ]
    .concat()
}

fn cert_id(package: &[u8]) -> Vec<u8> {
    let payload = Reader::new(package).b().unwrap().bytes;
    e::b(hasher(payload).as_bytes())
}

fn operator(id: u8, notes: &[&[u8]], strict_pk: Vec<u8>, monitor: Vec<u8>) -> Vec<u8> {
    let notes: Vec<Vec<u8>> = notes.iter().map(|n| e::b(n)).collect();
    [e::d(id), e::list(&notes), e::b(&strict_pk), e::b(&monitor)].concat()
}

fn roster(origin: &[u8]) -> Vec<u8> {
    let ops = vec![
        operator(1, &[b"n1+aa"], strict(0x81), composite(0x91, 0x91)),
        operator(2, &[b"n2+bb"], strict(0x82), composite(0x92, 0x92)),
        operator(3, &[b"n3+cc"], strict(0x83), composite(0x93, 0x93)),
        operator(4, &[b"n4+dd"], strict(0x84), composite(0x94, 0x94)),
    ];
    [
        e::d(0x50),
        e::b(origin),
        e::u(0),
        e::u(1),
        e::u(3),
        e::list(&ops),
    ]
    .concat()
}

fn admin_keys() -> [Vec<u8>; 2] {
    [composite(0x21, 0x21), composite(0x22, 0x22)]
}

fn policy(voters: Vec<Voter>, threshold: u64, wait: bool, domain: u8, key: u8) -> Vec<u8> {
    Policy {
        domain: [domain; 16],
        repo: None,
        epoch: 0,
        previous: Vec::new(),
        proposer_account: [0x40; 16],
        proposer_key: [key; 48],
        update_threshold: threshold,
        voters,
        e5_human: 1,
        e5_agent: 2,
        wait_enabled: wait,
        max_requests: 8,
        request_lifetime_ms: 3_600_000,
        rules: vec![Rule::Merge {
            pattern: b"**".to_vec(),
            mode: 1,
        }],
    }
    .encode()
    .unwrap()
}

fn managed_policy() -> Vec<u8> {
    let voters = admin_keys()
        .into_iter()
        .zip([1u8, 2])
        .map(|(k, a)| Voter {
            account: [a; 16],
            typed_pk: k,
            role: 1,
        })
        .collect();
    policy(voters, 2, false, DOMAIN, PROPOSER_KEY)
}

fn recovery_managed() -> Vec<u8> {
    let admins: Vec<Vec<u8>> = admin_keys()
        .iter()
        .zip([1u8, 2])
        .map(|(k, a)| [e::d(a), e::b(k)].concat())
        .collect();
    [
        e::u(2),
        e::u(2),
        e::u(1),
        e::list(&admins),
        e::b(b""),
        e::b(b""),
    ]
    .concat()
}

pub(crate) struct Fx {
    pub(crate) g: Rec,
    pub(crate) root: Vec<u8>,
    pub(crate) certs: Vec<Vec<u8>>,
    pub(crate) pkgs: Vec<Vec<u8>>,
    pub(crate) legacy: Vec<Vec<u8>>,
}

fn pkg(role: u64, signer: u8, alg: &[u8]) -> Vec<u8> {
    [e::u(role), e::k(signer), e::b(alg), e::b(&[0x55; 32])].concat()
}

fn genesis_rec(certs: &[Vec<u8>]) -> Rec {
    let mut ids: Vec<Vec<u8>> = certs.iter().map(|c| cert_id(c)).collect();
    ids.sort();
    ids.dedup();
    let public = [vec![0x41u8; 2592], vec![0x42u8; 97]].concat();
    let proposer = [e::b(ALG_COMPOSITE_RFC), e::b(&public)].concat();
    Rec(vec![
        ("tag", authority_event::TAG.to_vec()),
        ("type", e::u(0)),
        ("domain", e::d(DOMAIN)),
        ("seq", e::u(0)),
        ("prev", e::b(b"")),
        ("journalLog", e::d(0x01)),
        ("identityLog", e::d(0x02)),
        ("logProfile", e::b(DEFAULT)),
        ("nativeHash", e::b(b"sha384")),
        ("rootProfile", e::b(DEFAULT)),
        ("rootAlgorithm", e::b(ALG_COMPOSITE_RFC)),
        ("rootKeyBytes", e::b(&[0x60; 60])),
        ("rootKeyID", e::k(0x61)),
        ("regionTag", e::b(b"us-east-1")),
        ("recoveryPolicy", e::b(&recovery_managed())),
        ("initialRepoPolicy", e::b(&managed_policy())),
        ("bootstrapCerts", e::list(&ids)),
        ("publicationOrigin", e::b(ORIGIN)),
        (
            "witnessPolicyDigest",
            e::b(hasher(&roster(ORIGIN)).as_bytes()),
        ),
        ("minAuthWriteVersion", e::u(2)),
        ("legacyCuts", e::list(&[])),
        ("closedAtMs", e::u(1_700_000_000_000)),
        ("initialOwner", e::d(0x40)),
        ("proposerKey", e::k(PROPOSER_KEY)),
        ("proposerTypedPK", e::b(&proposer)),
        ("rosterEpoch", e::u(0)),
        ("roster", e::b(&roster(ORIGIN))),
        ("storageRole", e::u(1)),
    ])
}

pub(crate) fn fixture() -> Fx {
    let certs = vec![cert(KIND_IDENTITY | KIND_JOURNAL, DOMAIN, 0x30)];
    Fx {
        g: genesis_rec(&certs),
        root: [e::b(ALG_COMPOSITE_RFC), e::b(b""), e::b(&[0x66; 64])].concat(),
        certs,
        pkgs: vec![
            pkg(2, PROPOSER_KEY, ALG_COMPOSITE_RFC),
            pkg(3, 0x71, ALG_STRICT),
            pkg(3, 0x72, ALG_STRICT),
            pkg(4, PROPOSER_KEY, ALG_COMPOSITE_RFC),
        ],
        legacy: Vec::new(),
    }
}

impl Fx {
    pub(crate) fn bytes(&self) -> Vec<u8> {
        let mut certs = self.certs.clone();
        certs.sort();
        [
            e::b(&self.g.bytes()),
            e::b(&self.root),
            e::list(&certs.iter().map(|c| e::b(c)).collect::<Vec<_>>()),
            e::list(&self.pkgs),
            e::list(&self.legacy.iter().map(|l| e::b(l)).collect::<Vec<_>>()),
        ]
        .concat()
    }
    pub(crate) fn decode(&self) -> Result<GenesisContainer, RecordError> {
        GenesisContainer::decode(&self.bytes(), &ProfileSet::all(), &hasher)
    }
    #[allow(dead_code)]
    pub(crate) fn with_g(mut self, name: &str, value: Vec<u8>) -> Self {
        self.g = self.g.with(name, value);
        self
    }
}

pub(crate) fn pin_for(f: &Fx) -> PinFile {
    let c = f.decode().unwrap();
    let g = c.body().unwrap();
    let legacy = c
        .legacy_proofs
        .iter()
        .zip(&g.legacy_cuts)
        .map(|(proof, cut)| {
            let items = proof_items(proof).unwrap();
            LegacyPin {
                kind: cut.kind,
                log: cut.log,
                config: hash(items[0]),
                checkpoint: hash(items[1]),
                cert: hash(items[2]),
                policy: hash(items[3]),
            }
        })
        .collect();
    let mut typed = Vec::new();
    put_b(&mut typed, &g.proposer_alg).unwrap();
    put_b(&mut typed, &g.proposer_public).unwrap();
    PinFile {
        domain: c.event.domain,
        genesis: TypedId {
            alg: HashAlg::Sha384,
            digest: hash(&c.genesis).to_vec(),
        },
        root_profile: PROFILE_DEFAULT_ID.to_vec(),
        root_alg: g.root_algorithm.clone(),
        root_public: g.root_key_bytes.clone(),
        root_id: g.root_key_id,
        native_hash: g.native_hash.clone(),
        region: g.region_tag.clone(),
        owner: g.initial_owner,
        owner_typed_pk: typed,
        recovery: hash(&c.recovery_bytes().unwrap()),
        policy: hash(&g.initial_repo_policy),
        origin: g.publication_origin.clone(),
        roster: hash(&c.roster_bytes().unwrap()),
        publisher_note_key: b"pub+zz".to_vec(),
        write_floor: 2,
        storage_role: 1,
        legacy,
    }
}
