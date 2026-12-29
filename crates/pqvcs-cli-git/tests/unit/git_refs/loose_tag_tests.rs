use std::fs;
use std::process::Command;

use pqvcs_kernel::git::{GitId, ObjectFormat};

use super::{
    case_folding, commit_file, files_state, find_git, git_ok, init_scratch, isolate, output_text,
    ref_get, test_config, Scratch,
};
use super::{
    parse_git_id, read_files_state, read_files_state_with_mapping, read_state_fallback, FastRead,
    Mapping, RefStorage,
};

#[test]
fn loose_annotated_tag_chains_peel_within_limit_and_fall_back_past_limit() {
    let scratch = init_scratch("loose-annotated-tag-chains");
    let head = commit_file(&scratch, "a", "first");

    // Create a 3-deep chain: t3 -> t2 -> t1 -> head
    git_ok(&scratch, &["tag", "-a", "t1", "-m", "level 1"]);
    git_ok(&scratch, &["tag", "-a", "t2", "-m", "level 2", "t1"]);
    git_ok(&scratch, &["tag", "-a", "t3", "-m", "level 3", "t2"]);

    let t3_oid = parse_git_id(
        ObjectFormat::Sha1,
        output_text(&git_ok(&scratch, &["rev-parse", "refs/tags/t3"])).as_bytes(),
    )
    .unwrap();

    let fast = files_state(&scratch);
    assert_eq!(ref_get(&fast.refs, b"refs/tags/t3"), Some(&head));
    assert_eq!(ref_get(&fast.raw_tag_oids, b"refs/tags/t3"), Some(&t3_oid));
    assert_eq!(fast.raw_ref_oid(b"refs/tags/t3"), Some(&t3_oid));

    if let Some(git) = find_git(&scratch) {
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        let fallback = read_state_fallback(&scratch.git_dir(), &cfg, &git).unwrap();
        assert_eq!(fast.head, fallback.head);
        assert_eq!(fast.refs, fallback.refs);
        assert_eq!(fast.raw_tag_oids, fallback.raw_tag_oids);
    }

    // Extend the chain to depth 9 (exceeding MAX_TAG_PEEL_DEPTH = 8).
    let mut prev = "t3".to_string();
    for level in 4..=9 {
        let name = format!("t{level}");
        git_ok(
            &scratch,
            &["tag", "-a", &name, "-m", &format!("level {level}"), &prev],
        );
        prev = name;
    }
    let res =
        read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, case_folding(false)).unwrap();
    assert!(
        matches!(res, FastRead::Fallback),
        "tag chain exceeding peel depth limit must fall back, got {res:?}"
    );
}

#[test]
fn loose_annotated_tag_overrides_packed_tags_and_case_collisions() {
    let scratch = init_scratch("loose-annotated-overrides-packed");
    let first = commit_file(&scratch, "a", "first");
    let second = commit_file(&scratch, "b", "second");
    let first_hex = hex::encode(first.bytes());
    let second_hex = hex::encode(second.bytes());

    // Start with one packed lightweight tag and one packed annotated tag.
    git_ok(&scratch, &["tag", "light-to-ann", &first_hex]);
    git_ok(
        &scratch,
        &["tag", "-a", "ann-to-ann", "-m", "old ann", &first_hex],
    );
    git_ok(
        &scratch,
        &["tag", "-a", "CaseTag", "-m", "upper", &first_hex],
    );
    git_ok(&scratch, &["pack-refs", "--all"]);

    // Override both with loose annotated tags pointing to `second`.
    git_ok(
        &scratch,
        &[
            "tag",
            "-f",
            "-a",
            "light-to-ann",
            "-m",
            "new ann over light",
            &second_hex,
        ],
    );
    git_ok(
        &scratch,
        &[
            "tag",
            "-f",
            "-a",
            "ann-to-ann",
            "-m",
            "new ann over ann",
            &second_hex,
        ],
    );

    let light_to_ann_oid = parse_git_id(
        ObjectFormat::Sha1,
        output_text(&git_ok(&scratch, &["rev-parse", "refs/tags/light-to-ann"])).as_bytes(),
    )
    .unwrap();
    let ann_to_ann_oid = parse_git_id(
        ObjectFormat::Sha1,
        output_text(&git_ok(&scratch, &["rev-parse", "refs/tags/ann-to-ann"])).as_bytes(),
    )
    .unwrap();

    let fast = files_state(&scratch);
    assert_eq!(
        ref_get(&fast.refs, b"refs/tags/light-to-ann"),
        Some(&second)
    );
    assert_eq!(
        ref_get(&fast.raw_tag_oids, b"refs/tags/light-to-ann"),
        Some(&light_to_ann_oid)
    );
    assert_eq!(ref_get(&fast.refs, b"refs/tags/ann-to-ann"), Some(&second));
    assert_eq!(
        ref_get(&fast.raw_tag_oids, b"refs/tags/ann-to-ann"),
        Some(&ann_to_ann_oid)
    );

    if let Some(git) = find_git(&scratch) {
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        let fallback = read_state_fallback(&scratch.git_dir(), &cfg, &git).unwrap();
        assert_eq!(fast.head, fallback.head);
        assert_eq!(fast.refs, fallback.refs);
        assert_eq!(fast.raw_tag_oids, fallback.raw_tag_oids);
    }

    // Write a lowercase loose annotated tag colliding with packed `CaseTag` under ignorecase=true.
    let lower_tag_oid = {
        git_ok(
            &scratch,
            &["tag", "-a", "casetag", "-m", "lower", &second_hex],
        );
        parse_git_id(
            ObjectFormat::Sha1,
            output_text(&git_ok(&scratch, &["rev-parse", "refs/tags/casetag"])).as_bytes(),
        )
        .unwrap()
    };
    let FastRead::State(folded_state) =
        read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, case_folding(true)).unwrap()
    else {
        panic!("expected FastRead::State with ignorecase=true");
    };
    assert_eq!(ref_get(&folded_state.refs, b"refs/tags/CaseTag"), None);
    assert_eq!(
        ref_get(&folded_state.raw_tag_oids, b"refs/tags/CaseTag"),
        None
    );
    assert_eq!(
        ref_get(&folded_state.refs, b"refs/tags/casetag"),
        Some(&second)
    );
    assert_eq!(
        ref_get(&folded_state.raw_tag_oids, b"refs/tags/casetag"),
        Some(&lower_tag_oid)
    );
}

#[test]
fn loose_annotated_tag_to_packed_commit_uses_mapping_or_falls_back() {
    let scratch = init_scratch("loose-ann-tag-packed-commit");
    let first = commit_file(&scratch, "a", "first");
    let _second = commit_file(&scratch, "b", "second");
    let first_hex = hex::encode(first.bytes());

    // Pack all objects so `first` is packed and not a branch tip.
    git_ok(&scratch, &["repack", "-a", "-d", "-q"]);
    let loose_commit = scratch
        .git_dir()
        .join("objects")
        .join(&first_hex[..2])
        .join(&first_hex[2..]);
    assert!(
        !loose_commit.exists(),
        "expected packed commit without loose copy"
    );

    // Create a loose annotated tag targeting the packed commit `first`.
    git_ok(
        &scratch,
        &["tag", "-a", "v1.0", "-m", "annotated packed", &first_hex],
    );
    let tag_oid = parse_git_id(
        ObjectFormat::Sha1,
        output_text(&git_ok(&scratch, &["rev-parse", "refs/tags/v1.0"])).as_bytes(),
    )
    .unwrap();

    // Without Mapping, the unmapped packed commit target stays on the fast path via PackStore.
    let git_dir = scratch.git_dir();
    let without_mapping = read_files_state_with_mapping(
        &git_dir,
        &git_dir,
        ObjectFormat::Sha1,
        case_folding(false),
        None,
        None,
    )
    .unwrap();
    let FastRead::State(without_mapping_state) = without_mapping else {
        panic!("loose annotated tag to unmapped packed commit must stay on fast path, got {without_mapping:?}");
    };
    assert_eq!(
        ref_get(&without_mapping_state.refs, b"refs/tags/v1.0"),
        Some(&first)
    );
    assert_eq!(
        ref_get(&without_mapping_state.raw_tag_oids, b"refs/tags/v1.0"),
        Some(&tag_oid)
    );

    // With Mapping knowing `first`, the fast path also succeeds and records `raw_tag_oids`.
    let mut mapping = Mapping::empty();
    let rev =
        pqvcs_kernel::hash::ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"rev");
    let record_id =
        pqvcs_kernel::hash::ObjectId::of_encoded(pqvcs_kernel::hash::HashAlgorithm::Sha384, b"rec");
    let commit_rec = pqvcs_kernel::git::GitCommitRecord::new(
        first.clone(),
        b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\nauthor A <a@b> 0 +0000\ncommitter A <a@b> 0 +0000\n\nfirst\n".to_vec(),
        rev,
        pqvcs_kernel::git::Origin::Observed,
        vec![],
    )
    .unwrap();
    mapping.add_commit(&record_id, &commit_rec);

    let with_mapping = read_files_state_with_mapping(
        &git_dir,
        &git_dir,
        ObjectFormat::Sha1,
        case_folding(false),
        Some(&mapping),
        None,
    )
    .unwrap();
    let FastRead::State(state) = with_mapping else {
        panic!("expected FastRead::State when packed commit is in Mapping");
    };
    assert_eq!(ref_get(&state.refs, b"refs/tags/v1.0"), Some(&first));
    assert_eq!(
        ref_get(&state.raw_tag_oids, b"refs/tags/v1.0"),
        Some(&tag_oid)
    );

    // Repack the tag object itself while keeping refs/tags/v1.0 loose: stays on fast path.
    git_ok(&scratch, &["repack", "-a", "-d", "-q"]);
    assert!(scratch.git_dir().join("refs/tags/v1.0").is_file());
    let packed_tag_obj = read_files_state_with_mapping(
        &git_dir,
        &git_dir,
        ObjectFormat::Sha1,
        case_folding(false),
        None,
        None,
    )
    .unwrap();
    let FastRead::State(packed_state) = packed_tag_obj else {
        panic!("loose ref to packed tag object must stay on fast path, got {packed_tag_obj:?}");
    };
    assert_eq!(ref_get(&packed_state.refs, b"refs/tags/v1.0"), Some(&first));
    assert_eq!(
        ref_get(&packed_state.raw_tag_oids, b"refs/tags/v1.0"),
        Some(&tag_oid)
    );
    if let Some(git) = find_git(&scratch) {
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        let fallback = read_state_fallback(&git_dir, &cfg, &git).unwrap();
        assert_eq!(packed_state.head, fallback.head);
        assert_eq!(packed_state.refs, fallback.refs);
        assert_eq!(packed_state.raw_tag_oids, fallback.raw_tag_oids);
    }
}

#[test]
fn loose_annotated_non_commit_cyclic_and_malformed_tags_fall_back() {
    // 1. Loose annotated tag targeting a blob
    {
        let scratch = init_scratch("loose-ann-blob-tag");
        commit_file(&scratch, "a", "first");
        let blob_hex = output_text(&git_ok(&scratch, &["rev-parse", "HEAD:a"]));
        git_ok(
            &scratch,
            &["tag", "-a", "blob-ann", "-m", "annotated blob", &blob_hex],
        );
        let res =
            read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, case_folding(false)).unwrap();
        assert!(
            matches!(res, FastRead::Fallback),
            "loose annotated blob tag must fall back, got {res:?}"
        );
    }

    // 2. Loose annotated tag targeting a tree
    {
        let scratch = init_scratch("loose-ann-tree-tag");
        commit_file(&scratch, "a", "first");
        let tree_hex = output_text(&git_ok(&scratch, &["rev-parse", "HEAD^{tree}"]));
        git_ok(
            &scratch,
            &["tag", "-a", "tree-ann", "-m", "annotated tree", &tree_hex],
        );
        let res =
            read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, case_folding(false)).unwrap();
        assert!(
            matches!(res, FastRead::Fallback),
            "loose annotated tree tag must fall back, got {res:?}"
        );
    }

    // 3. Cyclic loose tag objects (A -> B -> A) and malformed tag headers
    {
        let scratch = init_scratch("loose-ann-cycle-and-malformed");
        commit_file(&scratch, "a", "first");
        let objects_dir = scratch.git_dir().join("objects");
        let writer =
            pqvcs_cli_git::git::objects::LooseWriter::new(objects_dir.clone(), ObjectFormat::Sha1);

        // Write a malformed tag (missing `type` line) and point a loose ref at it.
        let malformed = writer
            .write(
                pqvcs_kernel::git::GitObjectType::Tag,
                b"object 0000000000000000000000000000000000000001\nnotype commit\n",
            )
            .unwrap();
        writer.flush().unwrap();
        fs::write(
            scratch.git_dir().join("refs/tags/malformed"),
            format!("{}\n", hex::encode(malformed.bytes())),
        )
        .unwrap();
        let res =
            read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, case_folding(false)).unwrap();
        assert!(
            matches!(res, FastRead::Fallback),
            "malformed loose tag header must fall back, got {res:?}"
        );
        fs::remove_file(scratch.git_dir().join("refs/tags/malformed")).unwrap();

        // Construct a synthetic self-referential cycle at a fixed loose object path.
        let id_a = GitId::new(ObjectFormat::Sha1, &[0x11; 20]).unwrap();
        let id_b = GitId::new(ObjectFormat::Sha1, &[0x22; 20]).unwrap();
        let write_at = |id: &GitId, target: &GitId| {
            let body = format!(
                "object {}\ntype tag\ntag cyc\ntagger T <t@e> 0 +0000\n\ncyc\n",
                hex::encode(target.bytes())
            );
            let tmp_id = writer
                .write(pqvcs_kernel::git::GitObjectType::Tag, body.as_bytes())
                .unwrap();
            writer.flush().unwrap();
            let tmp_hex = hex::encode(tmp_id.bytes());
            let src = objects_dir.join(&tmp_hex[..2]).join(&tmp_hex[2..]);
            let dst_hex = hex::encode(id.bytes());
            let dst_dir = objects_dir.join(&dst_hex[..2]);
            fs::create_dir_all(&dst_dir).unwrap();
            fs::copy(&src, dst_dir.join(&dst_hex[2..])).unwrap();
        };
        write_at(&id_a, &id_b);
        write_at(&id_b, &id_a);
        fs::write(
            scratch.git_dir().join("refs/tags/cycle"),
            format!("{}\n", hex::encode(id_a.bytes())),
        )
        .unwrap();
        let res =
            read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, case_folding(false)).unwrap();
        assert!(
            matches!(res, FastRead::Fallback),
            "cyclic loose tag chain must fall back, got {res:?}"
        );
    }
}

#[test]
fn loose_annotated_tag_sha256_uses_fast_path() {
    let scratch = Scratch::new("loose-ann-sha256");
    let sha256_dir = scratch.work.clone();
    let mut init_cmd = Command::new("git");
    isolate(&mut init_cmd, &scratch);
    let init = init_cmd
        .current_dir(&sha256_dir)
        .args(["init", "--object-format=sha256", "-b", "main", "-q"])
        .output()
        .unwrap();
    if !init.status.success() {
        // Older Git without SHA-256 support; skip gracefully.
        return;
    }
    for args in [
        &["config", "user.name", "Test"][..],
        &["config", "user.email", "test@example.invalid"][..],
        &["config", "commit.gpgsign", "false"][..],
        &["config", "tag.gpgsign", "false"][..],
    ] {
        git_ok(&scratch, args);
    }
    fs::write(sha256_dir.join("a"), "hello\n").unwrap();
    git_ok(&scratch, &["add", "a"]);
    git_ok(&scratch, &["commit", "-m", "first", "-q"]);
    git_ok(&scratch, &["tag", "-a", "v1.0", "-m", "sha256 annotated"]);

    let head = parse_git_id(
        ObjectFormat::Sha256,
        output_text(&git_ok(&scratch, &["rev-parse", "HEAD"])).as_bytes(),
    )
    .unwrap();
    let tag_oid = parse_git_id(
        ObjectFormat::Sha256,
        output_text(&git_ok(&scratch, &["rev-parse", "refs/tags/v1.0"])).as_bytes(),
    )
    .unwrap();

    let res = read_files_state(
        &scratch.git_dir(),
        ObjectFormat::Sha256,
        case_folding(false),
    )
    .unwrap();
    let FastRead::State(fast) = res else {
        panic!("SHA-256 loose annotated tag must stay on fast path, got {res:?}");
    };
    assert_eq!(ref_get(&fast.refs, b"refs/tags/v1.0"), Some(&head));
    assert_eq!(
        ref_get(&fast.raw_tag_oids, b"refs/tags/v1.0"),
        Some(&tag_oid)
    );

    // Repack objects so both tag and commit are packed in SHA-256 format.
    git_ok(&scratch, &["repack", "-a", "-d", "-q"]);
    let packed_res = read_files_state(
        &scratch.git_dir(),
        ObjectFormat::Sha256,
        case_folding(false),
    )
    .unwrap();
    let FastRead::State(packed_fast) = packed_res else {
        panic!("SHA-256 packed annotated tag must stay on fast path, got {packed_res:?}");
    };
    assert_eq!(ref_get(&packed_fast.refs, b"refs/tags/v1.0"), Some(&head));
    assert_eq!(
        ref_get(&packed_fast.raw_tag_oids, b"refs/tags/v1.0"),
        Some(&tag_oid)
    );
}

#[test]
fn packed_annotated_tag_chains_and_mixed_chains_peel_within_limit_and_fall_back_past_limit() {
    let scratch = init_scratch("packed-annotated-tag-chains");
    let first = commit_file(&scratch, "a", "first");
    let _second = commit_file(&scratch, "b", "second");
    let first_hex = hex::encode(first.bytes());

    // Create a 3-deep annotated tag chain targeting the non-tip commit `first`,
    // then repack all objects while keeping refs loose.
    git_ok(&scratch, &["tag", "-a", "t1", "-m", "level 1", &first_hex]);
    git_ok(&scratch, &["tag", "-a", "t2", "-m", "level 2", "t1"]);
    git_ok(&scratch, &["tag", "-a", "t3", "-m", "level 3", "t2"]);
    git_ok(&scratch, &["repack", "-a", "-d", "-q"]);

    let t3_oid = parse_git_id(
        ObjectFormat::Sha1,
        output_text(&git_ok(&scratch, &["rev-parse", "refs/tags/t3"])).as_bytes(),
    )
    .unwrap();

    let fast = files_state(&scratch);
    assert_eq!(ref_get(&fast.refs, b"refs/tags/t3"), Some(&first));
    assert_eq!(ref_get(&fast.raw_tag_oids, b"refs/tags/t3"), Some(&t3_oid));
    if let Some(git) = find_git(&scratch) {
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        let fallback = read_state_fallback(&scratch.git_dir(), &cfg, &git).unwrap();
        assert_eq!(fast.head, fallback.head);
        assert_eq!(fast.refs, fallback.refs);
        assert_eq!(fast.raw_tag_oids, fallback.raw_tag_oids);
    }

    // Add a loose tag on top of the packed chain (mixed loose -> packed -> packed -> packed).
    git_ok(&scratch, &["tag", "-a", "t4", "-m", "level 4 loose", "t3"]);
    let t4_oid = parse_git_id(
        ObjectFormat::Sha1,
        output_text(&git_ok(&scratch, &["rev-parse", "refs/tags/t4"])).as_bytes(),
    )
    .unwrap();
    let mixed = files_state(&scratch);
    assert_eq!(ref_get(&mixed.refs, b"refs/tags/t4"), Some(&first));
    assert_eq!(ref_get(&mixed.raw_tag_oids, b"refs/tags/t4"), Some(&t4_oid));
    if let Some(git) = find_git(&scratch) {
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        let fallback = read_state_fallback(&scratch.git_dir(), &cfg, &git).unwrap();
        assert_eq!(mixed.head, fallback.head);
        assert_eq!(mixed.refs, fallback.refs);
        assert_eq!(mixed.raw_tag_oids, fallback.raw_tag_oids);
    }

    // Extend to depth 9 and repack: must fall back past MAX_TAG_PEEL_DEPTH (8).
    let mut prev = "t4".to_string();
    for level in 5..=9 {
        let name = format!("t{level}");
        git_ok(
            &scratch,
            &["tag", "-a", &name, "-m", &format!("level {level}"), &prev],
        );
        prev = name;
    }
    git_ok(&scratch, &["repack", "-a", "-d", "-q"]);
    let res =
        read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, case_folding(false)).unwrap();
    assert!(
        matches!(res, FastRead::Fallback),
        "packed tag chain exceeding peel depth limit must fall back, got {res:?}"
    );
}

#[test]
fn packed_non_commit_tags_fall_back() {
    // 1. Packed annotated tag targeting a blob
    {
        let scratch = init_scratch("packed-ann-blob-tag");
        commit_file(&scratch, "a", "first");
        let blob_hex = output_text(&git_ok(&scratch, &["rev-parse", "HEAD:a"]));
        git_ok(
            &scratch,
            &["tag", "-a", "blob-ann", "-m", "annotated blob", &blob_hex],
        );
        git_ok(&scratch, &["repack", "-a", "-d", "-q"]);
        let res =
            read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, case_folding(false)).unwrap();
        assert!(
            matches!(res, FastRead::Fallback),
            "packed annotated blob tag must fall back, got {res:?}"
        );
        git_ok(&scratch, &["pack-refs", "--all"]);
        let res_packed_ref =
            read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, case_folding(false)).unwrap();
        assert!(
            matches!(res_packed_ref, FastRead::Fallback),
            "packed-ref annotated blob tag must fall back, got {res_packed_ref:?}"
        );
    }

    // 2. Packed annotated tag targeting a tree
    {
        let scratch = init_scratch("packed-ann-tree-tag");
        commit_file(&scratch, "a", "first");
        let tree_hex = output_text(&git_ok(&scratch, &["rev-parse", "HEAD^{tree}"]));
        git_ok(
            &scratch,
            &["tag", "-a", "tree-ann", "-m", "annotated tree", &tree_hex],
        );
        git_ok(&scratch, &["repack", "-a", "-d", "-q"]);
        let res =
            read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, case_folding(false)).unwrap();
        assert!(
            matches!(res, FastRead::Fallback),
            "packed annotated tree tag must fall back, got {res:?}"
        );
    }

    // 3. Packed lightweight tag targeting a blob
    {
        let scratch = init_scratch("packed-light-blob-tag");
        commit_file(&scratch, "a", "first");
        let blob_hex = output_text(&git_ok(&scratch, &["rev-parse", "HEAD:a"]));
        git_ok(&scratch, &["tag", "blob-light", &blob_hex]);
        git_ok(&scratch, &["repack", "-a", "-d", "-q"]);
        let res =
            read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, case_folding(false)).unwrap();
        assert!(
            matches!(res, FastRead::Fallback),
            "packed lightweight blob tag must fall back, got {res:?}"
        );
    }
}

#[test]
fn packed_tags_with_alternates_or_corrupt_idx_fall_back() {
    let scratch = init_scratch("packed-tag-alternates-corrupt-idx");
    let first = commit_file(&scratch, "a", "first");
    let _second = commit_file(&scratch, "b", "second");
    let first_hex = hex::encode(first.bytes());

    git_ok(
        &scratch,
        &["tag", "-a", "v1.0", "-m", "packed tag", &first_hex],
    );
    git_ok(&scratch, &["repack", "-a", "-d", "-q"]);

    let git_dir = scratch.git_dir();
    let fast = read_files_state(&git_dir, ObjectFormat::Sha1, case_folding(false)).unwrap();
    assert!(
        matches!(fast, FastRead::State(_)),
        "packed tag should stay on fast path before alternates/corruption, got {fast:?}"
    );

    // Adding objects/info/alternates must preserve FastRead::Fallback.
    let info_dir = git_dir.join("objects/info");
    fs::create_dir_all(&info_dir).unwrap();
    let alternates = info_dir.join("alternates");
    fs::write(&alternates, "/nonexistent/alt/objects\n").unwrap();
    let with_alt = read_files_state(&git_dir, ObjectFormat::Sha1, case_folding(false)).unwrap();
    assert!(
        matches!(with_alt, FastRead::Fallback),
        "alternates must force FastRead::Fallback, got {with_alt:?}"
    );
    fs::remove_file(&alternates).unwrap();

    // Corrupting a .idx file must preserve FastRead::Fallback.
    let pack_dir = git_dir.join("objects/pack");
    fs::write(pack_dir.join("pack-corrupt.idx"), b"corrupt-idx").unwrap();
    let with_corrupt_idx =
        read_files_state(&git_dir, ObjectFormat::Sha1, case_folding(false)).unwrap();
    assert!(
        matches!(with_corrupt_idx, FastRead::Fallback),
        "corrupt .idx must force FastRead::Fallback, got {with_corrupt_idx:?}"
    );
}

#[test]
fn read_state_verifies_packed_tags_without_spawning_git() {
    use pqvcs_cli_git::git::binary::test_support::{EnvGuard, TestDir};
    use pqvcs_cli_git::git::binary::Git;
    use pqvcs_cli_git::git::refs::read_state;

    let scratch = init_scratch("packed-tags-zero-git-spawn");
    let first = commit_file(&scratch, "a", "first");
    let _second = commit_file(&scratch, "b", "second");
    let first_hex = hex::encode(first.bytes());

    git_ok(
        &scratch,
        &["tag", "-a", "ann-loose-ref", "-m", "ann loose", &first_hex],
    );
    git_ok(
        &scratch,
        &[
            "tag",
            "-a",
            "ann-packed-ref",
            "-m",
            "ann packed",
            &first_hex,
        ],
    );
    git_ok(&scratch, &["tag", "light-packed", &first_hex]);
    git_ok(&scratch, &["pack-refs", "--all"]);
    // Re-create ann-loose-ref as a loose ref pointing to its packed tag object.
    let ann_loose_oid = parse_git_id(
        ObjectFormat::Sha1,
        output_text(&git_ok(&scratch, &["rev-parse", "refs/tags/ann-loose-ref"])).as_bytes(),
    )
    .unwrap();
    let ann_packed_oid = parse_git_id(
        ObjectFormat::Sha1,
        output_text(&git_ok(
            &scratch,
            &["rev-parse", "refs/tags/ann-packed-ref"],
        ))
        .as_bytes(),
    )
    .unwrap();
    git_ok(&scratch, &["repack", "-a", "-d", "-q"]);
    let loose_tag_ref = scratch.git_dir().join("refs/tags/ann-loose-ref");
    fs::create_dir_all(loose_tag_ref.parent().unwrap()).unwrap();
    fs::write(
        &loose_tag_ref,
        format!("{}\n", hex::encode(ann_loose_oid.bytes())),
    )
    .unwrap();

    let git_dir = scratch.git_dir();
    let bin_dir = TestDir::new_executable("refs-packed-tags-zero-spawn");
    let log_path = bin_dir.path().join("git-spawns.log");
    let wrapper = super::logging_git_wrapper(bin_dir.path(), &log_path);
    let mut env = EnvGuard::new();
    env.set("ORD_GIT", &wrapper);

    let git = Git::find(&scratch.work).unwrap();
    let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);

    fs::write(&log_path, "").unwrap();
    let state = read_state(&git_dir, &cfg, &git).unwrap();
    let logged = fs::read_to_string(&log_path).unwrap();
    assert!(
        logged.is_empty(),
        "read_state with packed tags must not spawn git for-each-ref; got:\n{logged}"
    );
    assert_eq!(
        ref_get(&state.refs, b"refs/tags/ann-loose-ref"),
        Some(&first)
    );
    assert_eq!(
        ref_get(&state.raw_tag_oids, b"refs/tags/ann-loose-ref"),
        Some(&ann_loose_oid)
    );
    assert_eq!(
        ref_get(&state.refs, b"refs/tags/ann-packed-ref"),
        Some(&first)
    );
    assert_eq!(
        ref_get(&state.raw_tag_oids, b"refs/tags/ann-packed-ref"),
        Some(&ann_packed_oid)
    );
    assert_eq!(
        ref_get(&state.refs, b"refs/tags/light-packed"),
        Some(&first)
    );
    assert_eq!(
        ref_get(&state.raw_tag_oids, b"refs/tags/light-packed"),
        None
    );
}
