use std::fs;
use std::process::Command;

use pqvcs_kernel::git::{GitId, ObjectFormat};

use super::{
    commit_file, files_state, find_git, git_ok, init_scratch, isolate, output_text, ref_get,
    test_config, Scratch,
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
    let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false).unwrap();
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
        read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, true).unwrap()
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

    // Without Mapping, the unmapped packed commit target must fall back cleanly.
    let git_dir = scratch.git_dir();
    let without_mapping =
        read_files_state_with_mapping(&git_dir, &git_dir, ObjectFormat::Sha1, false, None, None)
            .unwrap();
    assert!(
        matches!(without_mapping, FastRead::Fallback),
        "loose annotated tag to unmapped packed commit must fall back, got {without_mapping:?}"
    );

    // With Mapping knowing `first`, the fast path succeeds and records `raw_tag_oids`.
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
        false,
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

    // Repack the tag object itself while keeping refs/tags/v1.0 loose: must fall back.
    git_ok(&scratch, &["repack", "-a", "-d", "-q"]);
    assert!(scratch.git_dir().join("refs/tags/v1.0").is_file());
    let packed_tag_obj = read_files_state_with_mapping(
        &git_dir,
        &git_dir,
        ObjectFormat::Sha1,
        false,
        Some(&mapping),
        None,
    )
    .unwrap();
    assert!(
        matches!(packed_tag_obj, FastRead::Fallback),
        "loose ref to packed tag object must fall back, got {packed_tag_obj:?}"
    );
}

#[test]
fn loose_annotated_non_commit_cyclic_and_malformed_tags_fall_back() {
    // 1. Loose annotated and lightweight tags targeting a blob stay on the fast path and are omitted
    {
        let scratch = init_scratch("loose-ann-blob-tag");
        commit_file(&scratch, "a", "first");
        let blob_hex = output_text(&git_ok(&scratch, &["rev-parse", "HEAD:a"]));
        git_ok(
            &scratch,
            &["tag", "-a", "blob-ann", "-m", "annotated blob", &blob_hex],
        );
        git_ok(&scratch, &["tag", "blob-light", &blob_hex]);
        let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false).unwrap();
        let FastRead::State(fast) = res else {
            panic!("loose blob tags must stay on fast path, got {res:?}");
        };
        assert_eq!(ref_get(&fast.refs, b"refs/tags/blob-ann"), None);
        assert_eq!(ref_get(&fast.raw_tag_oids, b"refs/tags/blob-ann"), None);
        assert_eq!(ref_get(&fast.refs, b"refs/tags/blob-light"), None);
        assert_eq!(ref_get(&fast.raw_tag_oids, b"refs/tags/blob-light"), None);
        if let Some(git) = find_git(&scratch) {
            let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
            let fallback = read_state_fallback(&scratch.git_dir(), &cfg, &git).unwrap();
            assert_eq!(fast.head, fallback.head);
            assert_eq!(fast.refs, fallback.refs);
            assert_eq!(fast.raw_tag_oids, fallback.raw_tag_oids);
        }
    }

    // 2. Loose annotated, nested annotated, and lightweight tags targeting a tree stay on the fast path and are omitted
    {
        let scratch = init_scratch("loose-ann-tree-tag");
        commit_file(&scratch, "a", "first");
        let tree_hex = output_text(&git_ok(&scratch, &["rev-parse", "HEAD^{tree}"]));
        git_ok(
            &scratch,
            &["tag", "-a", "tree-ann", "-m", "annotated tree", &tree_hex],
        );
        git_ok(
            &scratch,
            &[
                "tag",
                "-a",
                "tree-ann-nested",
                "-m",
                "nested annotated tree",
                "tree-ann",
            ],
        );
        git_ok(&scratch, &["tag", "tree-light", &tree_hex]);
        let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false).unwrap();
        let FastRead::State(fast) = res else {
            panic!("loose tree tags must stay on fast path, got {res:?}");
        };
        assert_eq!(ref_get(&fast.refs, b"refs/tags/tree-ann"), None);
        assert_eq!(ref_get(&fast.raw_tag_oids, b"refs/tags/tree-ann"), None);
        assert_eq!(ref_get(&fast.refs, b"refs/tags/tree-ann-nested"), None);
        assert_eq!(
            ref_get(&fast.raw_tag_oids, b"refs/tags/tree-ann-nested"),
            None
        );
        assert_eq!(ref_get(&fast.refs, b"refs/tags/tree-light"), None);
        assert_eq!(ref_get(&fast.raw_tag_oids, b"refs/tags/tree-light"), None);
        if let Some(git) = find_git(&scratch) {
            let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
            let fallback = read_state_fallback(&scratch.git_dir(), &cfg, &git).unwrap();
            assert_eq!(fast.head, fallback.head);
            assert_eq!(fast.refs, fallback.refs);
            assert_eq!(fast.raw_tag_oids, fallback.raw_tag_oids);
        }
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
        let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false).unwrap();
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
        let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, false).unwrap();
        assert!(
            matches!(res, FastRead::Fallback),
            "cyclic loose tag chain must fall back, got {res:?}"
        );
    }
}

#[test]
fn loose_non_commit_tag_shadows_packed_commit_tag_and_case_collisions() {
    let scratch = init_scratch("loose-non-commit-shadows-packed");
    let head = commit_file(&scratch, "a", "first");
    let head_hex = hex::encode(head.bytes());
    let blob_hex = output_text(&git_ok(&scratch, &["rev-parse", "HEAD:a"]));
    let tree_hex = output_text(&git_ok(&scratch, &["rev-parse", "HEAD^{tree}"]));

    // Create packed lightweight and annotated commit tags, plus a mixed-case tag for ignorecase.
    git_ok(&scratch, &["tag", "light-shadow", &head_hex]);
    git_ok(
        &scratch,
        &["tag", "-a", "ann-shadow", "-m", "packed ann", &head_hex],
    );
    git_ok(
        &scratch,
        &["tag", "-a", "CaseShadow", "-m", "packed upper", &head_hex],
    );
    git_ok(&scratch, &["pack-refs", "--all"]);

    // Shadow the packed commit tags with loose non-commit tags (lightweight blob & annotated tree).
    git_ok(&scratch, &["tag", "-f", "light-shadow", &blob_hex]);
    git_ok(
        &scratch,
        &[
            "tag",
            "-f",
            "-a",
            "ann-shadow",
            "-m",
            "loose ann tree",
            &tree_hex,
        ],
    );

    let fast = files_state(&scratch);
    assert_eq!(ref_get(&fast.refs, b"refs/tags/light-shadow"), None);
    assert_eq!(ref_get(&fast.raw_tag_oids, b"refs/tags/light-shadow"), None);
    assert_eq!(ref_get(&fast.refs, b"refs/tags/ann-shadow"), None);
    assert_eq!(ref_get(&fast.raw_tag_oids, b"refs/tags/ann-shadow"), None);
    assert_eq!(ref_get(&fast.refs, b"refs/tags/CaseShadow"), Some(&head));

    if let Some(git) = find_git(&scratch) {
        let cfg = test_config(ObjectFormat::Sha1, RefStorage::Files);
        let fallback = read_state_fallback(&scratch.git_dir(), &cfg, &git).unwrap();
        assert_eq!(fast.head, fallback.head);
        assert_eq!(fast.refs, fallback.refs);
        assert_eq!(fast.raw_tag_oids, fallback.raw_tag_oids);
    }

    // Add a lowercase loose non-commit tag colliding with packed `CaseShadow` under ignorecase=true.
    git_ok(&scratch, &["tag", "caseshadow", &blob_hex]);
    let FastRead::State(folded_state) =
        read_files_state(&scratch.git_dir(), ObjectFormat::Sha1, true).unwrap()
    else {
        panic!("expected FastRead::State with ignorecase=true");
    };
    assert_eq!(ref_get(&folded_state.refs, b"refs/tags/CaseShadow"), None);
    assert_eq!(
        ref_get(&folded_state.raw_tag_oids, b"refs/tags/CaseShadow"),
        None
    );
    assert_eq!(ref_get(&folded_state.refs, b"refs/tags/caseshadow"), None);
    assert_eq!(
        ref_get(&folded_state.raw_tag_oids, b"refs/tags/caseshadow"),
        None
    );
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

    let res = read_files_state(&scratch.git_dir(), ObjectFormat::Sha256, false).unwrap();
    let FastRead::State(fast) = res else {
        panic!("SHA-256 loose annotated tag must stay on fast path, got {res:?}");
    };
    assert_eq!(ref_get(&fast.refs, b"refs/tags/v1.0"), Some(&head));
    assert_eq!(
        ref_get(&fast.raw_tag_oids, b"refs/tags/v1.0"),
        Some(&tag_oid)
    );
}
