use std::collections::BTreeSet;
use std::fs;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::View;
use pqvcs_kernel::store::ObjectStore;

use super::super::{
    checkout_probe, current_flat, current_tree, file, go, root, setup, snap, state, tree_of, with,
    write, Ctx, Disk, PathState, TreeCache, WcFingerprint, WcState,
};

#[test]
fn windows_prepass_metadata_reused_for_done_pending_and_invalidated_on_non_regular() {
    let mut f = setup();

    // Part 1: Action::Done on untouched regular files reuses captured prepass metadata.
    write(&f, "done_a.txt", b"win-matching-a");
    write(&f, "done_b.txt", b"win-matching-b");
    let mut map1 = current_flat(&f);
    map1 = with(map1, "done_a.txt", Some(file(&f, b"win-matching-a")));
    map1 = with(map1, "done_b.txt", Some(file(&f, b"win-matching-b")));
    let to1 = tree_of(&f, &map1);

    checkout_probe::reset();
    let r1 = go(&mut f, &to1);
    let c1 = checkout_probe::counts();
    assert!(r1.written.is_empty(), "expected Action::Done: {r1:?}");
    assert_eq!(
        c1.windows_set_record_captured_hits, 2,
        "Action::Done regular files must reuse captured prepass metadata: {c1:?}"
    );
    assert_eq!(
        c1.windows_set_record_path_opens, 0,
        "Action::Done regular files must not reopen paths in set_record: {c1:?}"
    );
    let state1 = WcState::load(&f.repo).unwrap();
    for name in ["done_a.txt", "done_b.txt"] {
        let rec = state1.records.get(name.as_bytes()).unwrap();
        let on_disk =
            pqvcs_cli_core::windows_file_info::record_metadata_for_path(&root(&f).join(name))
                .unwrap();
        assert_eq!((rec.size, rec.mtime_ns, rec.fingerprint), on_disk);
        assert!(matches!(
            rec.fingerprint,
            Some(WcFingerprint::Windows { .. })
        ));
    }

    // Part 2: READ_ONLY pending regular file reuses captured prepass metadata.
    write(&f, "ro.txt", b"win-readonly-v1");
    assert!(snap(&mut f));
    let ro_path = root(&f).join("ro.txt");
    let mut perms = fs::metadata(&ro_path).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&ro_path, perms).unwrap();

    let mut map2 = current_flat(&f);
    map2 = with(map2, "ro.txt", Some(file(&f, b"win-readonly-v2")));
    let to2 = tree_of(&f, &map2);

    checkout_probe::reset();
    let r2 = go(&mut f, &to2);
    let c2 = checkout_probe::counts();
    let state2 = WcState::load(&f.repo).unwrap();
    let ro_on_disk = pqvcs_cli_core::windows_file_info::record_metadata_for_path(&ro_path).unwrap();
    let mut rw_perms = fs::metadata(&ro_path).unwrap().permissions();
    #[allow(clippy::permissions_set_readonly_false)]
    rw_perms.set_readonly(false);
    fs::set_permissions(&ro_path, rw_perms).unwrap();

    assert_eq!(r2.pending, vec![b"ro.txt".to_vec()]);
    assert_eq!(
        c2.windows_set_record_captured_hits, 1,
        "READ_ONLY pending regular file must reuse captured prepass metadata: {c2:?}"
    );
    assert_eq!(
        c2.windows_set_record_path_opens, 0,
        "READ_ONLY pending regular file must not reopen path in set_record: {c2:?}"
    );
    let ro_rec = state2.records.get(b"ro.txt".as_slice()).unwrap();
    assert!(matches!(
        &ro_rec.state,
        PathState::Pending { reason, .. } if reason == state::reason::READ_ONLY
    ));
    assert_eq!(
        (ro_rec.size, ro_rec.mtime_ns, ro_rec.fingerprint),
        ro_on_disk
    );

    // Part 3: Regular file replaced by a directory invalidates stale prepass_files.
    write(&f, "swap.txt", b"win-regular-before-swap");
    assert!(snap(&mut f));
    let swap_abs = root(&f).join("swap.txt");
    let old = WcState::load(&f.repo).unwrap();
    let tree = current_tree(&f);
    let view = View::decode(&f.repo.store().get(f.idx.current_view().unwrap()).unwrap()).unwrap();
    let cache = TreeCache::new(f.repo.store());
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        old,
        view.working_copy,
        &tree,
        &tree,
        BTreeSet::new(),
        cache,
        false,
        None,
    )
    .unwrap();

    let initial = ctx.inspect(b"swap.txt", true).unwrap();
    let Disk::File {
        content: Some(id), ..
    } = initial
    else {
        panic!("expected regular file with content");
    };
    ctx.known.insert(b"swap.txt".to_vec(), id);
    assert!(ctx.prepass_files.contains_key(b"swap.txt".as_slice()));

    fs::remove_file(&swap_abs).unwrap();
    fs::create_dir(&swap_abs).unwrap();

    let rechecked = ctx.inspect(b"swap.txt", true).unwrap();
    assert!(matches!(rechecked, Disk::Dir(_)));
    assert!(
        !ctx.prepass_files.contains_key(b"swap.txt".as_slice()),
        "re-inspecting a non-regular entry must invalidate stale prepass_files"
    );

    checkout_probe::reset();
    ctx.pending(b"swap.txt", None, state::reason::IN_USE);
    let c_swap = checkout_probe::counts();
    assert_eq!(c_swap.windows_set_record_captured_hits, 0);
    assert_eq!(c_swap.windows_set_record_path_opens, 1);
    let swap_rec = ctx.next_record(b"swap.txt").unwrap();
    assert_eq!(swap_rec.fingerprint, None);
}
