use super::{
    blob, entry, git_hex, op_type, record, store, tree, EntryKind, ExportReport, GitId, ObjectId,
    Scratch, Tree, View, MAIN_REF,
};

fn file_rev(s: &Scratch, tag: u8, bytes: &[u8], parent: Option<&ObjectId>) -> ObjectId {
    let repo = &s.fixture.repo;
    let t = tree(
        repo,
        vec![entry(b"f.txt", EntryKind::File, blob(repo, bytes))],
    );
    let parents = parent.cloned().into_iter().collect::<Vec<_>>();
    s.revision(tag, &t, &parents)
}

fn exported_git(report: &ExportReport, rev: &ObjectId) -> GitId {
    report
        .commits
        .iter()
        .find(|c| &c.revision == rev)
        .unwrap()
        .git
        .clone()
}

fn save_with_tags(
    s: &mut Scratch,
    tip: &ObjectId,
    branches: &[(&[u8], &ObjectId)],
    tags: &[(&[u8], &ObjectId)],
    tag_objects: &[(&[u8], &ObjectId)],
) -> View {
    let empty = store(&s.fixture.repo, &Tree::empty()).unwrap();
    let wc = s.revision(99, &empty, std::slice::from_ref(tip));
    let to_vec = |items: &[(&[u8], &ObjectId)]| {
        items
            .iter()
            .map(|(n, id)| (n.to_vec(), (*id).clone()))
            .collect()
    };
    let view = View::new_with_tag_objects(
        wc.clone(),
        to_vec(branches),
        to_vec(tags),
        vec![],
        to_vec(tag_objects),
    )
    .unwrap();
    let f = &mut s.fixture;
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SAVE,
        &view,
        &[tip.clone(), wc],
        None,
    )
    .unwrap();
    view
}

#[test]
fn export_skips_object_probes_for_unchanged_packed_loose_and_annotated_tags() {
    use pqvcs_cli_git::git::objects::pack::take_pack_read_stats;
    use pqvcs_cli_git::git::objects::{take_cat_file_check_starts, take_cat_file_starts};

    let mut s = Scratch::new();
    let tag_count = 16_usize;
    let tag_specs: Vec<(Vec<u8>, ObjectId)> = (0..tag_count)
        .map(|i| {
            let rev = file_rev(&s, (i + 1) as u8, format!("t{i}\n").as_bytes(), None);
            (format!("t{i:02}").into_bytes(), rev)
        })
        .collect();
    let main1 = file_rev(&s, 40, b"v1\n", None);
    let tag_refs: Vec<(&[u8], &ObjectId)> =
        tag_specs.iter().map(|(n, id)| (n.as_slice(), id)).collect();
    let view1 = save_with_tags(&mut s, &main1, &[(b"main", &main1)], &tag_refs, &[]);
    let report1 = s.plan();
    s.remember_export(&view1, &report1);
    s.git(&["gc", "--prune=now", "--quiet"]);

    // Packed mode: changing only `main` must not probe the 16 unchanged packed tags.
    let main2 = file_rev(&s, 41, b"v2\n", Some(&main1));
    let view2 = save_with_tags(&mut s, &main2, &[(b"main", &main2)], &tag_refs, &[]);
    let _ = (
        take_pack_read_stats(),
        take_cat_file_starts(),
        take_cat_file_check_starts(),
    );
    let report2 = s.plan();
    let pack_stats = take_pack_read_stats();
    assert_eq!((report2.commits.len(), report2.updates.len()), (1, 1));
    assert_eq!(report2.updates[0].name, MAIN_REF);
    assert_eq!(
        (take_cat_file_starts(), take_cat_file_check_starts()),
        (0, 0)
    );
    assert!(
        pack_stats.pack_seeks < tag_count,
        "unchanged packed tags must not be probed: got {} pack seeks for {tag_count} tags",
        pack_stats.pack_seeks
    );
    s.remember_export(&view2, &report2);

    // Loose mode + peeled annotated tag: unchanged loose and annotated tags must not be probed.
    let loose_rev = file_rev(&s, 42, b"loose\n", None);
    let annot_rev = file_rev(&s, 43, b"annot\n", None);
    let mut all_tags = tag_refs;
    all_tags.push((b"loose-tag", &loose_rev));
    all_tags.push((b"annot-tag", &annot_rev));
    let view3 = save_with_tags(&mut s, &main2, &[(b"main", &main2)], &all_tags, &[]);
    let report3 = s.plan();
    s.remember_export(&view3, &report3);
    let annot_git = exported_git(&report3, &annot_rev);
    let annot_hex = git_hex(&annot_git);
    s.git(&[
        "tag",
        "-f",
        "-a",
        "annot-tag",
        "-m",
        "annotated",
        &annot_hex,
    ]);
    let annot_body = s.git(&["cat-file", "tag", "annot-tag"]);
    let annot_obj = store(
        &s.fixture.repo,
        &pqvcs_kernel::tag::Tag {
            target: annot_rev.clone(),
            tagger: b"Test <t@example.com>".to_vec(),
            time: 0,
            message: b"annotated\n".to_vec(),
            signature: None,
            git_tag_body: Some(annot_body),
        },
    )
    .unwrap();
    s.remove_object(&exported_git(&report3, &loose_rev));
    s.remove_object(&annot_git);

    let main3 = file_rev(&s, 44, b"v3\n", Some(&main2));
    save_with_tags(
        &mut s,
        &main3,
        &[(b"main", &main3)],
        &all_tags,
        &[(b"annot-tag", &annot_obj)],
    );
    let report4 = s.plan();
    assert_eq!((report4.commits.len(), report4.updates.len()), (1, 1));
    assert_eq!(report4.commits[0].revision, main3);
    assert_eq!(report4.updates[0].name, MAIN_REF);
    assert!(report4.warnings.is_empty());
}

#[test]
fn export_resolves_shared_refs_pruned_wc_parents_and_ignorecase_collisions() {
    let mut s = Scratch::new();
    let shared = file_rev(&s, 50, b"shared\n", None);
    let main = file_rev(&s, 51, b"main\n", None);
    let view1 = s.save(&main, &[(b"a-unchanged", &shared), (b"main", &main)]);
    let report1 = s.plan();
    s.remember_export(&view1, &report1);

    // Shared revision between an earlier unchanged branch and a new branch must still be resolved.
    s.remove_object(&exported_git(&report1, &shared));
    let view2 = s.save(
        &main,
        &[
            (b"a-unchanged", &shared),
            (b"main", &main),
            (b"z-new", &shared),
        ],
    );
    let report2 = s.plan();
    assert_eq!((report2.commits.len(), report2.updates.len()), (1, 1));
    assert_eq!(report2.commits[0].revision, shared);
    assert_eq!(report2.updates[0].name, b"refs/heads/z-new");
    s.remember_export(&view2, &report2);
    assert!(s.git(&["fsck", "--strict"]).is_empty());

    // Pruned working-copy parent commit must still be unconditionally resolved and restored.
    s.remove_object(&exported_git(&report1, &main));
    let report3 = s.plan();
    assert_eq!(report3.commits.len(), 1);
    assert_eq!(report3.commits[0].revision, main);
    assert!(report3.updates.is_empty() && report3.warnings.is_empty());

    // core.ignorecase=true must still filter a new case-colliding ref against an unchanged ref.
    s.git(&["config", "core.ignorecase", "true"]);
    s.save(
        &main,
        &[
            (b"Main", &main),
            (b"a-unchanged", &shared),
            (b"main", &main),
            (b"z-new", &shared),
        ],
    );
    let report4 = s.plan();
    assert!(report4.updates.is_empty());
    assert!(
        report4
            .warnings
            .iter()
            .any(|msg| msg.contains("refs/heads/Main")),
        "expected ignorecase collision warning for refs/heads/Main, got {:?}",
        report4.warnings
    );
}
