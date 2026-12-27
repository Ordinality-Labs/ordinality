use std::collections::BTreeSet;

// Feature: m4-server-core, AT-C13: metadata admission refuses exactly.
use pqvcs_server_identity::metadata_admission::{
    admit, Candidate, IssuedWorkload, MetadataError, Origin, PathChange, PreState, Reason, Use,
    MAX_PATH_BYTES,
};

const DOMAIN: [u8; 16] = [1; 16];
const REPO: [u8; 16] = [2; 16];
const DEVICE: [u8; 16] = [7; 16];

fn attempt() -> Vec<u8> {
    b"attempt:0123456789abcdef0123456789abcdef".to_vec()
}

fn pre() -> PreState {
    PreState {
        region: b"eu".to_vec(),
        issued_workloads: vec![IssuedWorkload {
            domain: DOMAIN,
            repo: REPO,
            run_id: b"run1".to_vec(),
            workload_id: attempt(),
        }],
        issued_devices: BTreeSet::from([DEVICE]),
        legacy_only_paths: BTreeSet::from([b"old:name.".to_vec()]),
        existing_paths: vec![b"src/Lib.rs".to_vec()],
    }
}

fn good() -> Candidate {
    Candidate {
        origin: Origin::V2,
        usage: Use::NewAuthority,
        region: b"eu".to_vec(),
        domain: DOMAIN,
        repo: REPO,
        run_id: b"run1".to_vec(),
        workload_id: attempt(),
        device_id: Some(DEVICE),
        device_label_present: false,
        changes: vec![
            PathChange::Add(b"src/main.rs".to_vec()),
            PathChange::Modify(b"weird\\name".to_vec()),
            PathChange::Rename {
                from: b"a.txt".to_vec(),
                to: b"b.txt".to_vec(),
            },
            PathChange::Delete(b"old:name.".to_vec()),
        ],
        path_patterns: vec![b"src/**".to_vec(), b"docs/*.md".to_vec()],
    }
}

fn refuse(candidate: &Candidate) -> MetadataError {
    admit(candidate, &pre()).expect_err("must refuse")
}

#[test]
fn positive_candidate_is_admitted() {
    assert_eq!(admit(&good(), &pre()), Ok(()));
}

#[test]
fn local_agent_needs_no_issue() {
    let mut c = good();
    c.workload_id = b"local:agent".to_vec();
    assert_eq!(admit(&c, &pre()), Ok(()));
}

#[test]
fn workload_grammar_and_binding() {
    let cases: [(&[u8], Reason); 3] = [
        (
            b"attempt:0123456789ABCDEF0123456789abcdef",
            Reason::WorkloadGrammar,
        ),
        (
            b"attempt:00000000000000000000000000000000",
            Reason::WorkloadNotIssued,
        ),
        (
            b"attempt:ffffffffffffffffffffffffffffffff",
            Reason::WorkloadNotIssued,
        ),
    ];
    for (id, reason) in cases {
        let mut c = good();
        c.workload_id = id.to_vec();
        assert_eq!(refuse(&c), MetadataError::new(reason, "workloadID", 0));
    }
    let mut other_run = good();
    other_run.run_id = b"run2".to_vec();
    assert_eq!(refuse(&other_run).reason, Reason::WorkloadNotIssued);
    let mut other_repo = good();
    other_repo.repo = [9; 16];
    assert_eq!(refuse(&other_repo).reason, Reason::WorkloadNotIssued);
}

#[test]
fn device_id_and_signed_label() {
    let mut label = good();
    label.device_label_present = true;
    assert_eq!(refuse(&label).reason, Reason::SignedLabel);
    let mut zero = good();
    zero.device_id = Some([0; 16]);
    assert_eq!(refuse(&zero).reason, Reason::DeviceId);
    let mut foreign = good();
    foreign.device_id = Some([8; 16]);
    assert_eq!(refuse(&foreign).reason, Reason::DeviceId);
}

#[test]
fn rename_checks_both_endpoints_with_index() {
    let mut c = good();
    c.changes = vec![
        PathChange::Modify(b"x".to_vec()),
        PathChange::Rename {
            from: b"a.txt".to_vec(),
            to: b"src/CON.txt".to_vec(),
        },
    ];
    assert_eq!(
        refuse(&c),
        MetadataError::new(Reason::Path, "change.renameTo", 1)
    );
    c.changes = vec![PathChange::Rename {
        from: b"bad\\from".to_vec(),
        to: b"ok".to_vec(),
    }];
    assert_eq!(
        refuse(&c),
        MetadataError::new(Reason::Path, "change.renameFrom", 0)
    );
}

#[test]
fn path_rules_reject_each_bad_name() {
    for bad in [
        &b""[..],
        b".",
        b"..",
        b"a/",
        b"/a",
        b"a//b",
        b"dir/.git/x",
        b"x/.ORD",
        b"a\\b",
        b"a\0b",
        b"trail.",
        b"trail ",
        b"dir/space /file",
        ".g\u{131}t".as_bytes(),
        b"GIT~1",
        b"ORD~1",
        ".g\u{200c}it".as_bytes(),
        ".o\u{feff}rd".as_bytes(),
        ".g\u{200c}\u{131}t".as_bytes(),
        b".g\x01it",
        b"nul.txt",
        b"COM0",
        b"LPT0",
        "COM\u{b9}".as_bytes(),
        "LPT\u{b2}".as_bytes(),
        "COM\u{b3}".as_bytes(),
        b"Com9",
        b"lpt1.log",
        b".git:$DATA",
        b".ord:$DATA",
        b".git :$DATA",
        b".ord.:stream",
        b"GIT~1:$DATA",
        ".g\u{131}t:$DATA".as_bytes(),
        b"CON:$DATA",
        b"NUL:stream",
        b"CON .txt",
        b"COM1 .txt",
        b"COM0 .log",
        "LPT\u{b9} .txt".as_bytes(),
    ] {
        let mut c = good();
        c.changes = vec![PathChange::Add(bad.to_vec())];
        assert_eq!(refuse(&c).reason, Reason::Path, "{bad:?}");
    }
    let mut benign_colon = good();
    benign_colon.changes = vec![PathChange::Add(b"2026-12-25T12:00.log".to_vec())];
    assert_eq!(admit(&benign_colon, &pre()), Ok(()));
    let mut long = good();
    long.changes = vec![PathChange::Add(vec![b'a'; MAX_PATH_BYTES + 1])];
    assert_eq!(refuse(&long).reason, Reason::Path);
    let mut edge = good();
    edge.changes = vec![PathChange::Add(vec![b'a'; MAX_PATH_BYTES])];
    assert_eq!(admit(&edge, &pre()), Ok(()));
    let mut com0 = good();
    com0.changes = vec![PathChange::Add(b"com0".to_vec())];
    assert_eq!(refuse(&com0).reason, Reason::Path);
}

#[test]
fn collisions_with_existing_and_within_candidate() {
    let mut c = good();
    c.changes = vec![PathChange::Add(b"src/lib.rs".to_vec())];
    assert_eq!(refuse(&c).reason, Reason::PathCollision);
    c.changes = vec![
        PathChange::Add(b"n/A".to_vec()),
        PathChange::Add(b"n/a".to_vec()),
    ];
    assert_eq!(
        refuse(&c),
        MetadataError::new(Reason::PathCollision, "change.add", 1)
    );
}

#[test]
fn legacy_paths_may_be_removed_never_reintroduced() {
    let mut c = good();
    c.changes = vec![PathChange::Rename {
        from: b"old:name.".to_vec(),
        to: b"fresh".to_vec(),
    }];
    assert_eq!(admit(&c, &pre()), Ok(()));
    c.changes = vec![PathChange::Add(b"old:name.".to_vec())];
    assert_eq!(refuse(&c).reason, Reason::LegacyReintroduced);
    c.changes = vec![PathChange::Delete(b"other.".to_vec())];
    assert_eq!(refuse(&c).reason, Reason::Path);
}

#[test]
fn patterns_allow_only_whole_segment_double_star() {
    for bad in [&b"a**"[..], b"**b/x", b"src/**.rs", b"", b"a\\b", b"x/.git"] {
        let mut c = good();
        c.path_patterns = vec![b"ok".to_vec(), bad.to_vec()];
        assert_eq!(
            refuse(&c),
            MetadataError::new(Reason::PathPattern, "scope.pathPattern", 1),
            "{bad:?}"
        );
    }
    let mut plain = good();
    plain.changes = vec![PathChange::Add(b"a/**/b".to_vec())];
    assert_eq!(refuse(&plain).reason, Reason::Path);
}

#[test]
fn wrong_region_and_legacy_authority() {
    let mut region = good();
    region.region = b"us".to_vec();
    assert_eq!(
        refuse(&region),
        MetadataError::new(Reason::WrongRegion, "region", 0)
    );
    assert_eq!(Reason::WrongRegion.code(), "ERR_REGION_MISMATCH");
    let mut legacy = good();
    legacy.origin = Origin::LegacyV1;
    assert_eq!(refuse(&legacy).reason, Reason::LegacyLocalGrant);
    legacy.usage = Use::ReadOnly;
    legacy.workload_id = b"raw label".to_vec();
    legacy.region = b"zz".to_vec();
    assert_eq!(admit(&legacy, &pre()), Ok(()));
}

#[test]
fn refusal_is_pure_and_names_no_input_bytes() {
    let before = pre();
    let mut c = good();
    c.changes = vec![PathChange::Add(b"secret@mail.com/CON".to_vec())];
    let error = admit(&c, &before).expect_err("refused");
    assert_eq!(before, pre());
    assert_eq!(
        error.to_string(),
        "ERR_METADATA_PRIVACY in change.add at item 0"
    );
}
