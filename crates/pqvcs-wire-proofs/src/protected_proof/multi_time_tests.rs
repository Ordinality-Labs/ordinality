use std::collections::BTreeMap;

use super::tests::build_signed_fixture;
use super::{replay_witness_evidence, replay_witness_evidence_with_lookup, AwsLcWitnessVerifiers};
use crate::change_proof::ObjectLookup;

#[test]
fn borrowed_object_lookup_matches_owned_witness_replay() {
    for strict in [false, true] {
        let fixture = build_signed_fixture(strict);
        let verifier = AwsLcWitnessVerifiers::new(&fixture.anchors);
        let context = verifier.context();

        let borrowed_fixed: BTreeMap<[u8; 48], &[u8]> = fixture
            .objects
            .iter()
            .map(|(k, v)| {
                let id: [u8; 48] = k.as_slice().try_into().expect("48-byte digest");
                (id, v.as_slice())
            })
            .collect();
        let borrowed_slices: BTreeMap<&[u8], &[u8]> = fixture
            .objects
            .iter()
            .map(|(k, v)| (k.as_slice(), v.as_slice()))
            .collect();

        for desc in &fixture.descriptors {
            let owned = replay_witness_evidence(desc, &fixture.objects, strict, &context)
                .expect("owned witness replay");
            let from_fixed = replay_witness_evidence_with_lookup(
                desc,
                &borrowed_fixed as &dyn ObjectLookup,
                strict,
                &context,
            )
            .expect("borrowed [u8; 48] witness replay");
            let from_slices = replay_witness_evidence_with_lookup(
                desc,
                &borrowed_slices as &dyn ObjectLookup,
                strict,
                &context,
            )
            .expect("borrowed &[u8] witness replay");

            assert_eq!(from_fixed, owned);
            assert_eq!(from_slices, owned);
        }
    }
}
