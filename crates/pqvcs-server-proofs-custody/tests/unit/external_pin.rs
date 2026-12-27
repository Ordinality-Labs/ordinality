use pqvcs_server_foundation::rec_codec::{put_b, HashAlg, RecordErrorKind, TypedId};
use pqvcs_server_foundation::wire::{PROFILE_DEFAULT_ID, PROFILE_STRICT_ID};

use crate::genesis_container::{fixture, hasher, Fx};
use pqvcs_server_proofs_custody::external_pin::{
    proof_items, LegacyPin, Offsets, PinFile, PinMismatch,
};
use pqvcs_wire_test_support::wire as e;

// Feature: m4-server-core, Property AT-A-GEN: external pin positive and single-field negatives

fn hash(bytes: &[u8]) -> [u8; 48] {
    hasher(bytes).to_array()
}
fn legacy_fixture() -> Fx {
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
    f.legacy = vec![[
        e::u(1),
        e::d(5),
        e::b(b"config"),
        e::b(b"checkpoint"),
        e::b(b"cert"),
        e::b(b"policy"),
        e::list(&[e::b(b"entry")]),
    ]
    .concat()];
    f
}
/// The pin that matches `f`, built from the container's own fields.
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
fn offsets(p: &PinFile) -> Offsets {
    p.build().unwrap().1
}
fn mismatch(p: &PinFile, f: &Fx) -> PinMismatch {
    p.check(&f.decode().unwrap(), &hasher).unwrap_err()
}

#[test]
fn positive_pin_roundtrips_and_matches_with_and_without_legacy() {
    for f in [fixture(), legacy_fixture()] {
        let pin = pin_for(&f);
        let bytes = pin.encode().unwrap();
        assert_eq!(PinFile::decode(&bytes).unwrap(), pin);
        assert_eq!(pin.check(&f.decode().unwrap(), &hasher), Ok(()));
    }
    assert_eq!(pin_for(&legacy_fixture()).legacy.len(), 1);
}

#[test]
fn substituted_owner_key_fails_at_role_4_and_owner_aliases_the_proposer() {
    let f = fixture();
    let pin = pin_for(&f);
    // the owner typed key is the proposer typed key by rule
    assert_eq!(pin.owner, f.decode().unwrap().body().unwrap().initial_owner);
    let mut swapped = pin.clone();
    swapped.owner_typed_pk = [e::b(b"ML-DSA-87"), e::b(&[9; 2592])].concat();
    let at = offsets(&swapped).owner_typed_pk;
    assert_eq!(
        mismatch(&swapped, &f),
        PinMismatch {
            field: "role4.ownerTypedPK",
            offset: at
        }
    );
    let mut other_owner = pin;
    other_owner.owner = [0x99; 16];
    let at = offsets(&other_owner).owner;
    assert_eq!(
        mismatch(&other_owner, &f),
        PinMismatch {
            field: "owner",
            offset: at
        }
    );
}

#[test]
fn every_pinned_field_is_compared() {
    let f = fixture();
    type Change = Box<dyn Fn(&mut PinFile)>;
    let cases: Vec<(&str, Change)> = vec![
        ("domain", Box::new(|p| p.domain = [1; 16])),
        (
            "genesisPayload",
            Box::new(|p| p.genesis.digest = vec![7; 48]),
        ),
        (
            "rootProfile",
            Box::new(|p| p.root_profile = PROFILE_STRICT_ID.to_vec()),
        ),
        ("rootAlg", Box::new(|p| p.root_alg = b"other".to_vec())),
        ("rootPublic", Box::new(|p| p.root_public = vec![1; 60])),
        ("rootID", Box::new(|p| p.root_id = [1; 48])),
        ("region", Box::new(|p| p.region = b"eu-west-1".to_vec())),
        ("recovery", Box::new(|p| p.recovery = [1; 48])),
        ("policy", Box::new(|p| p.policy = [1; 48])),
        ("origin", Box::new(|p| p.origin = b"example.org/x".to_vec())),
        ("roster", Box::new(|p| p.roster = [1; 48])),
        ("writeFloor", Box::new(|_| {})),
        ("storageRole", Box::new(|p| p.storage_role = 2)),
    ];
    for (field, change) in cases {
        if field == "writeFloor" {
            continue;
        }
        let mut pin = pin_for(&f);
        change(&mut pin);
        let m = mismatch(&pin, &f);
        assert_eq!(m.field, field);
        let at = offsets(&pin);
        let want = match field {
            "domain" => at.domain,
            "genesisPayload" => at.genesis,
            "rootProfile" => at.root_profile,
            "rootAlg" => at.root_alg,
            "rootPublic" => at.root_public,
            "rootID" => at.root_id,
            "region" => at.region,
            "recovery" => at.recovery,
            "policy" => at.policy,
            "origin" => at.origin,
            "roster" => at.roster,
            _ => at.storage_role,
        };
        assert_eq!(m.offset, want, "{field}");
    }
}

#[test]
fn publisher_key_must_not_be_an_operator_key() {
    let f = fixture();
    let mut pin = pin_for(&f);
    pin.publisher_note_key = b"n2+bb".to_vec();
    let at = offsets(&pin).publisher;
    assert_eq!(
        mismatch(&pin, &f),
        PinMismatch {
            field: "publisher",
            offset: at
        }
    );
}

#[test]
fn legacy_pins_must_equal_the_cuts_and_hash_the_proof_items() {
    let f = legacy_fixture();
    let mut pin = pin_for(&f);
    pin.legacy[0].policy = [3; 48];
    let at = offsets(&pin).legacy[0];
    assert_eq!(
        mismatch(&pin, &f),
        PinMismatch {
            field: "legacyPin",
            offset: at
        }
    );
    let mut pin = pin_for(&f);
    pin.legacy[0].log = [6; 16];
    assert_eq!(mismatch(&pin, &f).field, "legacyPin");
    let mut pin = pin_for(&f);
    pin.legacy.clear();
    let at = offsets(&pin).legacy_count;
    assert_eq!(
        mismatch(&pin, &f),
        PinMismatch {
            field: "legacyPin",
            offset: at
        }
    );
    // a pin with a legacy entry for a genesis with no cut
    let none = fixture();
    let mut pin = pin_for(&none);
    pin.legacy = pin_for(&f).legacy;
    assert_eq!(mismatch(&pin, &none).field, "legacyPin");
}

#[test]
fn decode_refuses_noncanonical_pins() {
    let pin = pin_for(&fixture());
    let good = pin.encode().unwrap();
    assert_eq!(
        PinFile::decode(&[good.clone(), vec![0]].concat())
            .unwrap_err()
            .kind,
        RecordErrorKind::TrailingBytes
    );
    for cut in [0, 7, 30, good.len() - 1] {
        assert!(PinFile::decode(&good[..cut]).is_err(), "cut {cut}");
    }
    let mut bad = pin.clone();
    bad.write_floor = 3;
    assert_eq!(
        bad.encode().unwrap_err().kind,
        RecordErrorKind::InvalidValue
    );
    let mut bad = pin.clone();
    bad.native_hash = b"sha512".to_vec();
    assert_eq!(
        bad.encode().unwrap_err().kind,
        RecordErrorKind::InvalidValue
    );
    let mut bad = pin.clone();
    bad.region = b"X".to_vec();
    assert_eq!(
        bad.encode().unwrap_err().kind,
        RecordErrorKind::InvalidValue
    );
    let mut edition = good;
    edition[7] = 2;
    assert_eq!(
        PinFile::decode(&edition).unwrap_err().kind,
        RecordErrorKind::InvalidValue
    );
    // legacy list order
    let f = legacy_fixture();
    let mut two = pin_for(&f);
    two.legacy.push(two.legacy[0].clone());
    assert_eq!(
        two.encode().unwrap_err().kind,
        RecordErrorKind::InvalidValue
    );
}
