use super::*;

fn submodule(f: &Fixture) -> Entry {
    let git_id = GitId::new(ObjectFormat::Sha1, &[7; 20]).unwrap();
    let target = f
        .repo
        .store()
        .put(&GitLink { id: git_id }.encode().unwrap())
        .unwrap();
    Entry {
        kind: EntryKind::Submodule,
        target,
    }
}

#[test]
fn checkout_never_touches_a_submodule_path() {
    let mut f = setup();
    write(&f, "sub", b"the submodule checkout on disk");
    assert!(snap(&mut f));
    let sub = submodule(&f);
    let map = with(current_flat(&f), "sub", Some(sub.clone()));
    let map = with(map, "missing", Some(sub));
    let to = tree_of(&f, &map);
    let r = go(&mut f, &to);
    assert_eq!(read(&f, "sub").unwrap(), b"the submodule checkout on disk");
    assert!(!root(&f).join("missing").exists());
    assert!(r.rescues.is_empty(), "{r:?}");
    assert!(r.unmaterialized.is_empty(), "{r:?}");
    assert!(r.pending.is_empty(), "{r:?}");
    assert!(r.written.is_empty(), "{r:?}");
    assert!(r.removed.is_empty(), "{r:?}");
    assert!(r.left.is_empty(), "{r:?}");
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);
}

#[test]
fn a_submodule_target_of_the_wrong_kind_is_a_kind_mismatch() {
    let mut f = setup();
    write(&f, "bad", b"still the submodule checkout on disk");
    assert!(snap(&mut f));
    let bad = Entry {
        kind: EntryKind::Submodule,
        target: blob(&f, b"not a Git_Link"),
    };
    let to = tree_of(&f, &with(current_flat(&f), "bad", Some(bad)));
    let r = go(&mut f, &to);
    assert_eq!(
        read(&f, "bad").unwrap(),
        b"still the submodule checkout on disk"
    );
    assert_eq!(
        with_reasons(&f, &r.unmaterialized),
        vec![(b"bad".to_vec(), b"kind mismatch".to_vec())]
    );
    assert!(r.rescues.is_empty(), "{r:?}");
    assert!(r.removed.is_empty(), "{r:?}");
    assert!(!snap(&mut f));
    assert_eq!(current_tree(&f), to);
}
