use pqvcs_cli_engine::commands::file_blame::BlameOptions;
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, Tree, TreeEntry, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use crate::commands::file::annotate_with_listing_options;
use crate::commands::log::Listing;
use crate::display::{display_width, escape};
use crate::keys::Signer;
use crate::ops::record;
use crate::ops::test_support::{fixture, init};
use crate::term::Presentation;

fn put_blob(store: &impl ObjectStore, content: &[u8]) -> ObjectId {
    store_file(
        store,
        HashAlgorithm::Sha384,
        content,
        &ChunkerParams::default(),
    )
    .unwrap()
}

fn put_tree(store: &impl ObjectStore, entries: &[(&[u8], EntryKind, &ObjectId)]) -> ObjectId {
    let mut tree_entries: Vec<TreeEntry> = entries
        .iter()
        .map(|(name, kind, target)| TreeEntry {
            name: name.to_vec(),
            kind: *kind,
            target: (*target).clone(),
        })
        .collect();
    tree_entries.sort_by(|a, b| a.name.cmp(&b.name));
    let tree = Tree::new(tree_entries).unwrap();
    store.put(&tree.encode().unwrap()).unwrap()
}

fn put_change(
    store: &impl ObjectStore,
    id_byte: u8,
    parents: &[&ObjectId],
    tree: &ObjectId,
    time: u64,
) -> ObjectId {
    let change = Change {
        id: ChangeId([id_byte; 16]),
        parents: parents.iter().map(|p| (*p).clone()).collect(),
        predecessors: Vec::new(),
        tree: tree.clone(),
        description: format!("rev-{id_byte}").into_bytes(),
        time,
    };
    store.put(&change.encode().unwrap()).unwrap()
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && bytes.get(i + 1) == Some(&b'[') {
            i += 2;
            while i < bytes.len() && !bytes[i].is_ascii_alphabetic() {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
        } else {
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

#[test]
fn annotate_human_groups_runs_shows_escaped_rename_origins_and_preserves_ansi_parity() {
    let mut f = fixture();
    let root = init(&mut f);
    let bob = Signer::Device(KeyPair::generate(Profile::Default).unwrap());

    // r1: Alice creates a file whose path contains control bytes and non-UTF-8 bytes.
    let weird_dir = b"src".to_vec();
    let weird_file = b"old\x1b[31m\xff.rs".to_vec();
    let b1 = put_blob(f.repo.store(), b"line 1\nline 2\nline 3\nline 4\nline 5\n");
    let sub_t1 = put_tree(f.repo.store(), &[(&weird_file, EntryKind::File, &b1)]);
    let t1 = put_tree(
        f.repo.store(),
        &[(&weird_dir, EntryKind::Directory, &sub_t1)],
    );
    let r1 = put_change(f.repo.store(), 20, &[&root], &t1, 10_000);
    let v1 = View::new(r1.clone(), vec![(b"main".to_vec(), r1.clone())]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SNAPSHOT,
        &v1,
        std::slice::from_ref(&r1),
        None,
    )
    .unwrap();

    // r2: Bob renames the file to src/auth/session.rs and adds two lines.
    let b2 = put_blob(
        f.repo.store(),
        b"line 1\nline 2\nline 3\nline 4\nline 5\nbob line 6\nbob line 7\n",
    );
    let auth_t2 = put_tree(f.repo.store(), &[(b"session.rs", EntryKind::File, &b2)]);
    let src_t2 = put_tree(f.repo.store(), &[(b"auth", EntryKind::Directory, &auth_t2)]);
    let t2 = put_tree(f.repo.store(), &[(b"src", EntryKind::Directory, &src_t2)]);
    let r2 = put_change(f.repo.store(), 21, &[&r1], &t2, 20_000);
    let v2 = View::new(r2.clone(), vec![(b"main".to_vec(), r2.clone())]).unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &bob,
        op_type::SNAPSHOT,
        &v2,
        std::slice::from_ref(&r2),
        None,
    )
    .unwrap();

    let alice_key = f.device.key().key_id();
    let names = vec![b"src".to_vec(), b"auth".to_vec(), b"session.rs".to_vec()];
    let expected_escaped_origin = escape(b"src/old\x1b[31m\xff.rs");

    // 1. Default human output (plain): groups runs and displays escaped origin_path column.
    let mut plain_listing = Listing::open(&f.repo, &f.idx, |_| Some(alice_key)).unwrap();
    let plain = annotate_with_listing_options(
        &f.repo,
        &f.idx,
        &mut plain_listing,
        &names,
        None,
        None,
        false,
        BlameOptions {
            find_renames: Some(50),
            ..BlameOptions::default()
        },
    )
    .unwrap();
    assert!(
        !plain.contains('\x1b'),
        "plain output must escape raw ESC bytes:\n{plain}"
    );
    let plain_lines: Vec<&str> = plain.lines().collect();
    assert_eq!(plain_lines.len(), 7, "output:\n{plain}");

    // First line of Alice's run has metadata + escaped origin path.
    assert!(
        plain_lines[0].contains("you ")
            && plain_lines[0].contains(&expected_escaped_origin)
            && plain_lines[0].ends_with(" 1: line 1"),
        "line 1:\n{}",
        plain_lines[0]
    );
    // Continuation lines 2..=5 have a blank prefix (no repeated signer/origin/rev).
    for (idx, line) in plain_lines.iter().enumerate().take(5).skip(1) {
        let marker = format!(" {}: ", idx + 1);
        let pos = line
            .find(&marker)
            .unwrap_or_else(|| panic!("missing `{marker}` in `{line}`"));
        assert!(
            line[..pos].chars().all(|c| c == ' '),
            "continuation line {} must have blank prefix: `{line}`",
            idx + 1
        );
    }
    // First line of Bob's run has metadata and blank origin cell (origin == target_path).
    assert!(
        plain_lines[5].contains("other device ")
            && !plain_lines[5].contains(&expected_escaped_origin)
            && plain_lines[5].ends_with(" 6: bob line 6"),
        "line 6:\n{}",
        plain_lines[5]
    );
    // Line 7 is a continuation of Bob's run.
    let pos7 = plain_lines[6].find(" 7: ").expect("missing line 7");
    assert!(
        plain_lines[6][..pos7].chars().all(|c| c == ' '),
        "line 7 must have blank prefix: `{}`",
        plain_lines[6]
    );

    // All 7 lines must align their `N: ` separator to the exact same terminal column.
    let colon_cols: Vec<usize> = plain_lines
        .iter()
        .enumerate()
        .map(|(idx, line)| {
            let marker = format!(" {}: ", idx + 1);
            let pos = line.find(&marker).unwrap();
            display_width(&line[..pos])
        })
        .collect();
    assert!(
        colon_cols.windows(2).all(|w| w[0] == w[1]),
        "columns misaligned: {colon_cols:?}\n{plain}"
    );

    // 2. Colored human output must satisfy strip_ansi(colored) == plain and style origin_path.
    let colored_pres = Presentation {
        color: true,
        ..Presentation::plain()
    };
    let mut colored_listing =
        Listing::open_with_presentation(&f.repo, &f.idx, |_| Some(alice_key), colored_pres)
            .unwrap();
    let colored = annotate_with_listing_options(
        &f.repo,
        &f.idx,
        &mut colored_listing,
        &names,
        None,
        None,
        false,
        BlameOptions {
            find_renames: Some(50),
            ..BlameOptions::default()
        },
    )
    .unwrap();
    assert!(
        colored.contains('\x1b'),
        "colored output should contain ANSI escapes"
    );
    assert_eq!(strip_ansi(&colored), plain);

    // 3. --no-follow omits the origin column so column widths do not grow, and groups all 7 lines into one run.
    let no_follow = annotate_with_listing_options(
        &f.repo,
        &f.idx,
        &mut plain_listing,
        &names,
        None,
        None,
        false,
        BlameOptions {
            find_renames: None,
            ..BlameOptions::default()
        },
    )
    .unwrap();
    let nf_lines: Vec<&str> = no_follow.lines().collect();
    assert_eq!(nf_lines.len(), 7, "output:\n{no_follow}");
    assert!(
        !no_follow.contains(&expected_escaped_origin),
        "--no-follow must omit origin_path:\n{no_follow}"
    );
    assert!(
        nf_lines[0].contains("other device "),
        "line 1:\n{}",
        nf_lines[0]
    );
    let nf_col0 = display_width(&nf_lines[0][..nf_lines[0].find(" 1: ").unwrap()]);
    assert!(
        nf_col0 < colon_cols[0],
        "omitting origin column should keep prefix narrower ({nf_col0} < {})",
        colon_cols[0]
    );
    for (idx, line) in nf_lines.iter().enumerate().skip(1) {
        let marker = format!(" {}: ", idx + 1);
        let pos = line.find(&marker).unwrap();
        assert!(
            line[..pos].chars().all(|c| c == ' '),
            "continuation line {} must have blank prefix: `{line}`",
            idx + 1
        );
        assert_eq!(display_width(&line[..pos]), nf_col0);
    }
}
