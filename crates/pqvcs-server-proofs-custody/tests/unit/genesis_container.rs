use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{Reader, RecordError, RecordErrorKind};
use pqvcs_server_foundation::wire::{ALG_COMPOSITE_RFC, ALG_STRICT};
use pqvcs_server_identity::authority_event::{self};
use pqvcs_server_identity::logkeycert_v2::{KIND_IDENTITY, KIND_JOURNAL};

use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_identity::logkeycert_v2::{TAG as CERT_TAG, USAGE_CHECKPOINT};
use pqvcs_server_proofs_custody::genesis_container::GenesisContainer;
use pqvcs_wire::policy::{Policy, Rule, Voter};
use pqvcs_wire_test_support::wire as e;

// Feature: m4-server-core, Property AT-A-GEN: genesis container positive and single-field negatives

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
pub(crate) fn composite(pq: u8, trad: u8) -> Vec<u8> {
    let mut public = [vec![pq; 2592], vec![trad; 97]].concat();
    // Keep the uncompressed P-384 point marker valid for Key_ID derivation.
    public[2592] = 4;
    [e::b(ALG_COMPOSITE_RFC), e::b(&public)].concat()
}
pub(crate) fn strict(fill: u8) -> Vec<u8> {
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
    // proposer public = pq(2592) || trad(97) so the ML-DSA and ECDSA parts differ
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
    pub(crate) fn with_g(mut self, name: &str, value: Vec<u8>) -> Self {
        self.g = self.g.with(name, value);
        self
    }
    /// Offset of the cert list count, the root-package end and so on.
    fn lists_at(&self) -> (usize, usize, usize) {
        let certs = 4 + self.g.bytes().len() + 4 + self.root.len();
        let mut sorted = self.certs.clone();
        sorted.sort();
        let pkgs = certs + 4 + sorted.iter().map(|c| 4 + c.len()).sum::<usize>();
        let legacy = pkgs + 4 + self.pkgs.iter().map(Vec::len).sum::<usize>();
        (certs, pkgs, legacy)
    }
}
fn refused(f: &Fx) -> RecordError {
    f.decode().unwrap_err()
}
fn err(kind: RecordErrorKind, offset: usize) -> RecordError {
    RecordError::new(kind, offset)
}

#[test]
fn managed_container_roundtrips() {
    let f = fixture();
    let c = f.decode().unwrap();
    assert_eq!(c.encode().unwrap(), f.bytes());
    assert_eq!(c.packages.len(), 4);
    assert_eq!(c.cert_packages.len(), 1);
    assert_eq!(c.body().unwrap().initial_owner, [0x40; 16]);
    let again = GenesisContainer::decode(&c.encode().unwrap(), &ProfileSet::all(), &hasher);
    assert_eq!(again.unwrap(), c);
}

#[test]
fn personal_container_with_notice_needs_roles_5_6_and_11() {
    let recovery = composite(0x23, 0x23);
    let notice = composite(0x24, 0x24);
    let personal = [
        e::u(1),
        e::u(0),
        e::u(0),
        e::list(&[]),
        e::b(&recovery),
        e::b(&notice),
    ]
    .concat();
    let voter = Voter {
        account: [3; 16],
        typed_pk: recovery,
        role: 2,
    };
    let f = fixture().with_g("recoveryPolicy", e::b(&personal)).with_g(
        "initialRepoPolicy",
        e::b(&policy(vec![voter], 1, true, DOMAIN, PROPOSER_KEY)),
    );
    let mut f = f;
    f.pkgs = vec![
        pkg(2, PROPOSER_KEY, ALG_COMPOSITE_RFC),
        pkg(4, PROPOSER_KEY, ALG_COMPOSITE_RFC),
        pkg(5, 0x73, ALG_STRICT),
        pkg(6, 0x73, ALG_STRICT),
        pkg(11, 0x74, ALG_STRICT),
    ];
    f.decode().unwrap();
    // drop the notice PoP: Incomplete at the package list count
    let mut missing = fixture_personal(&f);
    missing.pkgs.pop();
    assert_eq!(
        refused(&missing),
        err(RecordErrorKind::Incomplete, missing.lists_at().1)
    );
}
fn fixture_personal(f: &Fx) -> Fx {
    Fx {
        g: f.g.clone(),
        root: f.root.clone(),
        certs: f.certs.clone(),
        pkgs: f.pkgs.clone(),
        legacy: f.legacy.clone(),
    }
}

#[test]
fn omitted_required_detached_object_is_refused() {
    let mut f = fixture();
    f.certs.clear();
    assert_eq!(
        refused(&f),
        err(RecordErrorKind::Incomplete, f.lists_at().0)
    );
    let mut f = fixture();
    f.pkgs.remove(1); // one of the two role-3 admin packages
    assert_eq!(
        refused(&f),
        err(RecordErrorKind::Incomplete, f.lists_at().1)
    );
    let mut f = fixture();
    f.pkgs.retain(|p| p.get(7) != Some(&4)); // no owner PoP (role 4)
    assert_eq!(
        refused(&f),
        err(RecordErrorKind::Incomplete, f.lists_at().1)
    );
    // the journal kind is not covered by any certificate
    let certs = vec![cert(KIND_IDENTITY, DOMAIN, 0x30)];
    let mut f = fixture();
    f.g = genesis_rec(&certs);
    f.certs = certs;
    assert_eq!(
        refused(&f),
        err(RecordErrorKind::Incomplete, f.lists_at().0)
    );
    // the root package is missing entirely
    let mut bytes = fixture().bytes();
    bytes.truncate(4 + fixture().g.bytes().len());
    assert_eq!(
        GenesisContainer::decode(&bytes, &ProfileSet::all(), &hasher)
            .unwrap_err()
            .kind,
        RecordErrorKind::Truncated
    );
}

#[test]
fn duplicate_zero_and_duplicate_objects_are_refused() {
    let f = fixture();
    let mut doubled = f.bytes();
    let genesis_again = e::b(&f.g.bytes());
    let end = doubled.len();
    doubled.extend(genesis_again);
    assert_eq!(
        GenesisContainer::decode(&doubled, &ProfileSet::all(), &hasher).unwrap_err(),
        err(RecordErrorKind::TrailingBytes, end)
    );
    // a second genesis seq: not zero
    let f = fixture().with_g("seq", e::u(1));
    assert_eq!(refused(&f).kind, RecordErrorKind::InvalidValue);
    // duplicate certificate package
    let mut f = fixture();
    f.certs.push(f.certs[0].clone());
    assert_eq!(refused(&f).kind, RecordErrorKind::InvalidValue);
    // duplicate role package
    let mut f = fixture();
    let dup = f.pkgs[1].clone();
    f.pkgs.insert(2, dup);
    assert_eq!(refused(&f).kind, RecordErrorKind::InvalidValue);
    // surplus package of a role this mode does not take
    let mut f = fixture();
    f.pkgs.push(pkg(5, 0x75, ALG_STRICT));
    assert_eq!(refused(&f).kind, RecordErrorKind::InvalidValue);
}

#[test]
fn certificates_must_belong_to_this_genesis() {
    let mut f = fixture();
    f.certs.push(cert(KIND_IDENTITY, DOMAIN, 0x31));
    let at = f.lists_at().0 + 4;
    let sorted = {
        let mut s = f.certs.clone();
        s.sort();
        s
    };
    let extra = sorted
        .iter()
        .position(|c| *c == f.certs[1])
        .expect("extra cert");
    let offset = at
        + sorted
            .iter()
            .take(extra)
            .map(|c| 4 + c.len())
            .sum::<usize>()
        + 4;
    assert_eq!(refused(&f), err(RecordErrorKind::ScopeMismatch, offset));
    // a certificate for another domain, listed by the genesis
    let certs = vec![cert(KIND_IDENTITY | KIND_JOURNAL, 0xee, 0x30)];
    let mut f = fixture();
    f.g = genesis_rec(&certs);
    f.certs = certs;
    assert_eq!(refused(&f).kind, RecordErrorKind::ScopeMismatch);
}

#[test]
fn template_and_recovery_roster_must_agree() {
    let voters = |threshold, domain, key| {
        let v = admin_keys()
            .into_iter()
            .zip([1u8, 2])
            .map(|(k, a)| Voter {
                account: [a; 16],
                typed_pk: k,
                role: 1,
            })
            .collect();
        e::b(&policy(v, threshold, false, domain, key))
    };
    for (what, bytes) in [
        ("domain", voters(2, 0xee, PROPOSER_KEY)),
        ("proposer key", voters(2, DOMAIN, 0x99)),
    ] {
        let f = fixture().with_g("initialRepoPolicy", bytes);
        assert_eq!(
            refused(&f),
            err(RecordErrorKind::ScopeMismatch, 4),
            "{what}"
        );
    }
    // a voter that is not a recovery admin
    let other = vec![
        Voter {
            account: [1; 16],
            typed_pk: composite(0x21, 0x21),
            role: 1,
        },
        Voter {
            account: [2; 16],
            typed_pk: composite(0x29, 0x29),
            role: 1,
        },
    ];
    let f = fixture().with_g(
        "initialRepoPolicy",
        e::b(&policy(other, 2, false, DOMAIN, PROPOSER_KEY)),
    );
    assert_eq!(refused(&f), err(RecordErrorKind::InvalidValue, 4));
    // waiting enabled without a notice key
    let f = fixture().with_g(
        "initialRepoPolicy",
        e::b(&{
            let v = admin_keys()
                .into_iter()
                .zip([1u8, 2])
                .map(|(k, a)| Voter {
                    account: [a; 16],
                    typed_pk: k,
                    role: 1,
                })
                .collect();
            policy(v, 2, true, DOMAIN, PROPOSER_KEY)
        }),
    );
    assert_eq!(refused(&f), err(RecordErrorKind::InvalidValue, 4));
}

#[test]
fn witness_policy_digest_must_hash_the_roster() {
    let f = fixture().with_g("witnessPolicyDigest", e::k(0x30));
    assert_eq!(refused(&f), err(RecordErrorKind::ScopeMismatch, 4));
}

#[test]
fn roster_origin_and_key_disjointness() {
    let f = fixture().with_g("publicationOrigin", e::b(b"example.org/other"));
    assert_eq!(refused(&f), err(RecordErrorKind::ScopeMismatch, 4));
    // roster monitor key reuses a recovery admin's ML-DSA component
    let ops = vec![
        operator(1, &[b"n1+aa"], strict(0x81), composite(0x21, 0x91)),
        operator(2, &[b"n2+bb"], strict(0x82), composite(0x92, 0x92)),
        operator(3, &[b"n3+cc"], strict(0x83), composite(0x93, 0x93)),
    ];
    let reused = [
        e::d(0x50),
        e::b(ORIGIN),
        e::u(0),
        e::u(0),
        e::u(2),
        e::list(&ops),
    ]
    .concat();
    let f = fixture().with_g("roster", e::b(&reused));
    assert_eq!(refused(&f), err(RecordErrorKind::InvalidValue, 4));
}

#[test]
fn role_packages_are_bound_to_the_right_signers() {
    // owner PoP signed by a stranger
    let mut f = fixture();
    f.pkgs[3] = pkg(4, 0x99, ALG_COMPOSITE_RFC);
    f.pkgs.sort();
    assert_eq!(refused(&f).kind, RecordErrorKind::ScopeMismatch);
    // an admin package signed by the proposer key
    let mut f = fixture();
    f.pkgs[1] = pkg(3, PROPOSER_KEY, ALG_COMPOSITE_RFC);
    assert_eq!(refused(&f).kind, RecordErrorKind::InvalidValue);
    // unknown signature algorithm
    let mut f = fixture();
    f.pkgs[1] = pkg(3, 0x71, b"RSA");
    assert_eq!(refused(&f).kind, RecordErrorKind::InvalidValue);
    // packages out of order
    let mut f = fixture();
    f.pkgs.swap(1, 2);
    assert_eq!(refused(&f).kind, RecordErrorKind::InvalidValue);
}

#[test]
fn legacy_proofs_match_the_cuts() {
    let cut = [
        e::u(1),
        e::d(5),
        e::u(10),
        e::id384(0x11),
        e::k(0x12),
        e::k(0x13),
        e::k(0x14),
    ]
    .concat();
    let mut f = fixture().with_g("legacyCuts", e::list(&[cut]));
    assert_eq!(
        refused(&f),
        err(RecordErrorKind::Incomplete, f.lists_at().2)
    );
    f.legacy = vec![[e::u(2), e::d(5), e::b(b"old")].concat()];
    assert_eq!(refused(&f).kind, RecordErrorKind::ScopeMismatch);
    f.legacy = vec![[e::u(1), e::d(5), e::b(b"old")].concat()];
    f.decode().unwrap();
    // a proof with no cut
    let mut f = fixture();
    f.legacy = vec![[e::u(1), e::d(5)].concat()];
    assert_eq!(
        refused(&f),
        err(RecordErrorKind::InvalidValue, f.lists_at().2)
    );
}

#[test]
fn root_package_must_match_the_genesis_root() {
    let mut f = fixture();
    f.root = [e::b(b"other-alg"), e::b(b""), e::b(&[0x66; 64])].concat();
    assert_eq!(refused(&f).kind, RecordErrorKind::ScopeMismatch);
    let mut f = fixture();
    f.root = [e::b(ALG_COMPOSITE_RFC), e::b(b""), e::b(b"")].concat();
    assert_eq!(refused(&f).kind, RecordErrorKind::InvalidValue);
}
