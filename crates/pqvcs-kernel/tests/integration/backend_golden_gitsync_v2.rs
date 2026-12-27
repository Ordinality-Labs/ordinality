//! Golden vectors for `pqvcs/gitsync/v2` objects (`vectors/git/sync-records-v2.txt`).

use pqvcs_kernel_test_support::vector_file::{parse, Case};

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::git::{GitId, GitSyncRecord, HeadState, ObjectFormat};
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};

const GIT_SYNC_V2: &str = include_str!("../../vectors/git/sync-records-v2.txt");

fn parse_u64(bytes: &[u8]) -> u64 {
    u64::from_be_bytes(bytes.try_into().expect("8-byte big-endian u64"))
}

fn parse_head(format: ObjectFormat, kind: u64, value: &[u8]) -> HeadState {
    match kind {
        1 => HeadState::Attached(value.to_vec()),
        2 => HeadState::Detached(GitId::new(format, value).unwrap()),
        3 => HeadState::Unborn(value.to_vec()),
        other => panic!("unexpected head kind {other}"),
    }
}

fn present_ids(case: &Case, prefix: &str) -> Vec<ObjectId> {
    let algs = case.all(&format!("{prefix}_alg"));
    let digests = case.all(&format!("{prefix}_digest"));
    assert_eq!(algs.len(), digests.len(), "{}: {prefix}", case.id);
    algs.iter()
        .zip(&digests)
        .map(|(a, d)| ObjectId::from_digest(HashAlgorithm::from_name(a).unwrap(), d).unwrap())
        .collect()
}

#[test]
fn gitsync_v2_vectors() {
    let cases = parse(GIT_SYNC_V2);
    assert_eq!(cases.len(), 2);
    for case in &cases {
        let format = ObjectFormat::from_code(parse_u64(case.one("format"))).unwrap();
        let head = parse_head(
            format,
            parse_u64(case.one("head_kind")),
            case.one("head_value"),
        );
        let ref_names = case.all("ref_name");
        let ref_ids = case.all("ref_id");
        assert_eq!(ref_names.len(), ref_ids.len(), "{}: refs", case.id);
        let refs = ref_names
            .iter()
            .zip(&ref_ids)
            .map(|(n, id)| (n.to_vec(), GitId::new(format, id).unwrap()))
            .collect();
        let commits = present_ids(case, "commit");
        let revisions = present_ids(case, "revision");
        let ws_names = case.all("workspace_name");
        let ws_kinds = case.all("workspace_head_kind");
        let ws_vals = case.all("workspace_head_value");
        assert_eq!(ws_names.len(), ws_kinds.len(), "{}: ws_kinds", case.id);
        assert_eq!(ws_names.len(), ws_vals.len(), "{}: ws_vals", case.id);
        let ws_heads = ws_names
            .iter()
            .zip(ws_kinds.iter().zip(&ws_vals))
            .map(|(n, (k, v))| (n.to_vec(), parse_head(format, parse_u64(k), v)))
            .collect();

        let sync =
            GitSyncRecord::new_with_workspaces(format, head, refs, commits, revisions, ws_heads)
                .unwrap();
        let enc = sync.encode().unwrap();
        assert_eq!(
            hex::encode(&enc),
            hex::encode(case.one("encoding")),
            "{}: encoding",
            case.id
        );
        assert_eq!(
            HashAlgorithm::Sha384.digest(&enc),
            case.one("sha384"),
            "{}: sha384",
            case.id
        );
        assert_eq!(
            HashAlgorithm::Sha512.digest(&enc),
            case.one("sha512"),
            "{}: sha512",
            case.id
        );
        assert_eq!(
            GitSyncRecord::decode(&enc).unwrap(),
            sync,
            "{}: decode",
            case.id
        );
    }
}
