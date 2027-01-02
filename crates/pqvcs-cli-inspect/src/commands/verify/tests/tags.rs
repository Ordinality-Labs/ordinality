use super::super::SignerKeys;
use super::{init_test_repo, object, KeyPair, Profile, Verify, Walk};
use pqvcs_kernel::tag::Tag;

fn signed_tag(kp: &KeyPair, target_n: u8, msg: &str) -> Tag {
    Tag::sign(
        object(target_n),
        b"Tagger <tagger@example.com>".to_vec(),
        1_700_000_000_000 + u64::from(target_n),
        msg.as_bytes().to_vec(),
        None,
        kp,
    )
    .unwrap()
}

#[test]
fn check_tags_batch_verifies_valid_multi_signer_tags() {
    let (_dir, repo) = init_test_repo("verify-tags-valid");
    let kp_a = KeyPair::generate(Profile::Default).unwrap();
    let kp_b = KeyPair::generate(Profile::Strict).unwrap();

    let mut keys = SignerKeys::default();
    keys.keys.insert(kp_a.key_id(), kp_a.public().clone());
    keys.keys.insert(kp_b.key_id(), kp_b.public().clone());

    let mut walk = Walk::new(&repo);
    for i in 0u8..6 {
        let kp = if i % 2 == 0 { &kp_a } else { &kp_b };
        let tag_id = object(10 + i);
        let tag = signed_tag(kp, 50 + i, &format!("v1.0.{i}"));
        walk.tags.push((usize::from(i), tag_id.clone()));
        walk.tag_records.insert(tag_id, tag);
    }

    let mut verify = Verify::new(&repo);
    verify.check_tags(&walk, &keys);
    assert!(
        verify.first.is_none(),
        "unexpected failure: {:?}",
        verify.first
    );
}

#[test]
fn check_tags_preserves_same_position_tie_breaking_and_wording() {
    let (_dir, repo) = init_test_repo("verify-tags-tie-break");
    let known_kp = KeyPair::generate(Profile::Default).unwrap();
    let unknown_kp = KeyPair::generate(Profile::Default).unwrap();
    let rejected_kp = KeyPair::generate(Profile::Default).unwrap();

    let mut keys = SignerKeys::default();
    keys.keys
        .insert(known_kp.key_id(), known_kp.public().clone());
    keys.rejected
        .insert(rejected_kp.key_id(), "bad key file".to_owned());

    let mut bad_sig_tag = signed_tag(&known_kp, 1, "tampered");
    bad_sig_tag.message = b"modified".to_vec();
    let bad_sig_id = object(100);

    let unknown_tag = signed_tag(&unknown_kp, 2, "unknown");
    let unknown_id = object(101);

    let rejected_tag = signed_tag(&rejected_kp, 3, "rejected");
    let rejected_id = object(102);

    // Case 1: at the same pos, invalid signature appears before unknown key -> invalid signature wins.
    let mut walk = Walk::new(&repo);
    walk.tags.push((5, bad_sig_id.clone()));
    walk.tags.push((5, unknown_id.clone()));
    walk.tag_records
        .insert(bad_sig_id.clone(), bad_sig_tag.clone());
    walk.tag_records
        .insert(unknown_id.clone(), unknown_tag.clone());

    let mut verify = Verify::new(&repo);
    verify.check_tags(&walk, &keys);
    let (pos, reason) = verify.first.expect("expected failure");
    assert_eq!(pos, 5);
    assert!(
        reason.starts_with(&format!(
            "tag {} has invalid signature: ",
            bad_sig_id.render()
        )),
        "unexpected reason: {reason}"
    );

    // Case 2: at the same pos, unknown key appears before invalid signature -> unknown key wins.
    let mut walk = Walk::new(&repo);
    walk.tags.push((5, unknown_id.clone()));
    walk.tags.push((5, bad_sig_id.clone()));
    walk.tag_records
        .insert(bad_sig_id.clone(), bad_sig_tag.clone());
    walk.tag_records.insert(unknown_id.clone(), unknown_tag);

    let mut verify = Verify::new(&repo);
    verify.check_tags(&walk, &keys);
    let (pos, reason) = verify.first.expect("expected failure");
    assert_eq!(pos, 5);
    assert_eq!(
        reason,
        format!(
            "tag {} signed by unknown key {}",
            unknown_id.render(),
            hex::encode(unknown_kp.key_id().as_bytes())
        )
    );

    // Case 3: earlier pos invalid signature beats later pos rejected key (even if listed second).
    let mut walk = Walk::new(&repo);
    walk.tags.push((8, rejected_id.clone()));
    walk.tags.push((3, bad_sig_id.clone()));
    walk.tag_records
        .insert(rejected_id.clone(), rejected_tag.clone());
    walk.tag_records.insert(bad_sig_id.clone(), bad_sig_tag);

    let mut verify = Verify::new(&repo);
    verify.check_tags(&walk, &keys);
    let (pos, reason) = verify.first.expect("expected failure");
    assert_eq!(pos, 3);
    assert!(
        reason.starts_with(&format!(
            "tag {} has invalid signature: ",
            bad_sig_id.render()
        )),
        "unexpected reason: {reason}"
    );

    // Case 4: rejected key wording is preserved when it is the earliest failure.
    let mut walk = Walk::new(&repo);
    walk.tags.push((2, rejected_id.clone()));
    walk.tag_records.insert(rejected_id.clone(), rejected_tag);

    let mut verify = Verify::new(&repo);
    verify.check_tags(&walk, &keys);
    let (pos, reason) = verify.first.expect("expected failure");
    assert_eq!(pos, 2);
    assert_eq!(
        reason,
        format!(
            "tag {} signed by rejected key {}: bad key file",
            rejected_id.render(),
            hex::encode(rejected_kp.key_id().as_bytes())
        )
    );
}

#[test]
fn check_tags_parallel_batch_reports_earliest_position_among_multiple_invalid_tags() {
    let (_dir, repo) = init_test_repo("verify-tags-parallel-multi-invalid");
    let kp_a = KeyPair::generate(Profile::Default).unwrap();
    let kp_b = KeyPair::generate(Profile::Strict).unwrap();

    let mut keys = SignerKeys::default();
    keys.keys.insert(kp_a.key_id(), kp_a.public().clone());
    keys.keys.insert(kp_b.key_id(), kp_b.public().clone());

    // Build 20 tags (> VERIFY_INLINE_THRESHOLD) with invalid signatures at
    // positions 17, 6, and 12, inserted out of position order.
    let mut walk = Walk::new(&repo);
    let mut earliest_bad_id = None;
    let positions: [usize; 20] = [
        19, 17, 15, 13, 12, 10, 8, 6, 4, 2, 18, 16, 14, 11, 9, 7, 5, 3, 1, 0,
    ];
    for (idx, pos) in positions.into_iter().enumerate() {
        let i = u8::try_from(idx).unwrap();
        let kp = if idx % 2 == 0 { &kp_a } else { &kp_b };
        let tag_id = object(120 + i);
        let mut tag = signed_tag(kp, 150 + i, &format!("v2.0.{pos}"));
        if matches!(pos, 17 | 6 | 12) {
            tag.message = format!("tampered-{pos}").into_bytes();
            if pos == 6 {
                earliest_bad_id = Some(tag_id.clone());
            }
        }
        walk.tags.push((pos, tag_id.clone()));
        walk.tag_records.insert(tag_id, tag);
    }

    let mut verify = Verify::new(&repo);
    verify.check_tags(&walk, &keys);
    let (pos, reason) = verify.first.expect("expected earliest invalid tag failure");
    let expected_id = earliest_bad_id.expect("earliest bad tag id recorded");
    assert_eq!(pos, 6);
    assert!(
        reason.starts_with(&format!(
            "tag {} has invalid signature: ",
            expected_id.render()
        )),
        "unexpected reason: {reason}"
    );
}
