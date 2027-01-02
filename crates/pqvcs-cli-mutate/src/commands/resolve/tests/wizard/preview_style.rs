use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::PathBuf;

use pqvcs_cli_core::wc::conflict::hunks as conflict_hunks;
use pqvcs_kernel::clock::Clock;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::store::ObjectStore;

use super::{
    build_tree, checkout, current_signer, make_text_conflict, op_type, record,
    resolve_interactive_in, setup_repo_with_conflicts, show_conflicts, side, store_bytes, Change,
    ChangeId, ConflictOrigin, Entry, EntryKind, LockMode, MultiConflict, OpIndex, Repo,
    SystemClock, Tree, View,
};
use crate::commands::resolve::preview_style::{style_preview, style_preview_for_path};
use crate::term::{strip_ansi, Presentation, Style};

#[test]
fn preview_style_for_path_highlights_rust_and_python_preserving_tinting_escaping_and_plain_parity()
{
    let style = Style::colored();

    // Rust conflict preview with keywords, strings, comments, plain identifiers, and escaped control bytes.
    let rs_plain = concat!(
        "@@ hunk 1 (lines 1-9) @@\n",
        "1 | // context comment\n",
        "2 | <<<<<<< ours\n",
        "3 | fn greet() -> &'static str { let msg = \"hi\\x1b[31m\"; msg }\n",
        "4 | ||||||| base\n",
        "5 | fn greet() -> &'static str { \"base\" }\n",
        "6 | =======\n",
        "7 | fn greet() -> &'static str { \"theirs\" } // theirs note\n",
        "8 | >>>>>>> theirs\n",
    );
    let rs_colored = style_preview_for_path(rs_plain, b"src/lib.rs", style);
    let rs_plain_out = style_preview_for_path(rs_plain, b"src/lib.rs", Style::plain());
    assert_eq!(rs_plain_out, rs_plain);
    assert!(!rs_plain_out.contains('\x1b'));
    assert_eq!(strip_ansi(&rs_colored), rs_plain);
    // Syntax tokens emitted for Rust keywords, strings, and comments.
    assert!(
        rs_colored.contains(&style.syntax_keyword("fn")),
        "{rs_colored}"
    );
    assert!(
        rs_colored.contains(&style.syntax_keyword("let")),
        "{rs_colored}"
    );
    assert!(
        rs_colored.contains(&style.syntax_string("\"hi\\x1b[31m\"")),
        "{rs_colored}"
    );
    assert!(
        rs_colored.contains(&style.syntax_comment("// context comment")),
        "{rs_colored}"
    );
    assert!(
        rs_colored.contains(&style.syntax_comment("// theirs note")),
        "{rs_colored}"
    );
    // Side tinting preserved on plain tokens in Current (added), Base (dim), and Other (timestamp).
    assert!(
        rs_colored.contains(&style.added(" greet() -> &'")),
        "{rs_colored}"
    );
    assert!(
        rs_colored.contains(&style.dim(" greet() -> &'")),
        "{rs_colored}"
    );
    assert!(
        rs_colored.contains(&style.timestamp(" greet() -> &'")),
        "{rs_colored}"
    );

    // Python conflict preview with keywords, strings, comments, and numbers.
    let py_plain = concat!(
        "@@ hunk 1 (lines 1-8) @@\n",
        "1 | <<<<<<< ours\n",
        "2 | def compute(val): return \"ours\" # keep ours\n",
        "3 | ||||||| base\n",
        "4 | def compute(val): return \"base\"\n",
        "5 | =======\n",
        "6 | def compute(val): return 42\n",
        "7 | >>>>>>> theirs\n",
    );
    let py_colored = style_preview_for_path(py_plain, b"scripts/app.py", style);
    let py_plain_out = style_preview_for_path(py_plain, b"scripts/app.py", Style::plain());
    assert_eq!(py_plain_out, py_plain);
    assert_eq!(strip_ansi(&py_colored), py_plain);
    assert!(
        py_colored.contains(&style.syntax_keyword("def")),
        "{py_colored}"
    );
    assert!(
        py_colored.contains(&style.syntax_keyword("return")),
        "{py_colored}"
    );
    assert!(
        py_colored.contains(&style.syntax_string("\"ours\"")),
        "{py_colored}"
    );
    assert!(
        py_colored.contains(&style.syntax_comment("# keep ours")),
        "{py_colored}"
    );
    assert!(
        py_colored.contains(&style.syntax_number("42")),
        "{py_colored}"
    );

    // Unknown extension falls back cleanly to monochrome side tinting.
    let unknown_colored = style_preview_for_path(rs_plain, b"notes.unknownext", style);
    let monochrome = style_preview(rs_plain, style);
    assert_eq!(unknown_colored, monochrome);
    assert_eq!(strip_ansi(&unknown_colored), rs_plain);

    // Binary preview fallback preserves warning style and strip_ansi parity.
    let bin_plain = "(binary: inline text preview unavailable)\n";
    let bin_colored = style_preview_for_path(bin_plain, b"image.rs", style);
    assert_eq!(strip_ansi(&bin_colored), bin_plain);
    assert!(bin_colored.contains(&style.warning("(binary: inline text preview unavailable)")));
}

#[test]
fn preview_call_sites_highlight_rust_and_fallback_for_unknown_and_binary() {
    let (work, _keys, _env, plain_ctx) = setup_repo_with_conflicts("preview-sites", vec![]);
    let repo = Repo::open(&work.path, LockMode::Write).unwrap();
    let rs_conflict = make_text_conflict(
        &repo,
        ConflictOrigin::Merge,
        b"fn alpha() -> usize {\n    let x = \"ours\";\n    x.len()\n}\n// mid1\n// mid2\n// mid3\nfn beta() -> usize {\n    1\n}\n",
        b"fn alpha() -> usize {\n    let x = \"base\";\n    x.len()\n}\n// mid1\n// mid2\n// mid3\nfn beta() -> usize {\n    0\n}\n",
        b"fn alpha() -> usize {\n    let x = \"theirs\";\n    x.len()\n}\n// mid1\n// mid2\n// mid3\nfn beta() -> usize {\n    2\n}\n",
    );
    let txt_conflict = make_text_conflict(
        &repo,
        ConflictOrigin::Merge,
        b"fn plain_ours\n",
        b"fn plain_base\n",
        b"fn plain_theirs\n",
    );
    let bin_conflict = MultiConflict {
        origin: ConflictOrigin::Merge,
        bases: vec![side(EntryKind::File, store_bytes(&repo, b"\x00base"))],
        adds: vec![
            side(EntryKind::File, store_bytes(&repo, b"\x00ours")),
            side(EntryKind::File, store_bytes(&repo, b"\x00theirs")),
        ],
    };

    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = crate::keys::device_key_store().unwrap();
    let signer = current_signer(&repo, &key_store, SystemClock.now()).unwrap();
    let mut flat = BTreeMap::new();
    flat.insert(
        b"src/main.rs".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: repo.store().put(&rs_conflict.encode().unwrap()).unwrap(),
        },
    );
    flat.insert(
        b"notes.txt".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: repo.store().put(&txt_conflict.encode().unwrap()).unwrap(),
        },
    );
    flat.insert(
        b"blob.bin".to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: repo.store().put(&bin_conflict.encode().unwrap()).unwrap(),
        },
    );
    let empty_tree = repo.store().put(&Tree::empty().encode().unwrap()).unwrap();
    let tree = build_tree(repo.store(), &flat).unwrap();
    let change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![],
        predecessors: vec![],
        tree: tree.clone(),
        description: vec![],
        time: SystemClock.now(),
    };
    let rev = repo.store().put(&change.encode().unwrap()).unwrap();
    let view = View::new(rev.clone(), vec![]).unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::RESTORE,
        &view,
        &[rev],
        None,
    )
    .unwrap();
    checkout::checkout(&repo, &mut idx, &signer, &empty_tree, &tree).unwrap();
    drop(repo);

    let style = Style::colored();
    let colored_ctx = plain_ctx.clone().with_presentation(Presentation {
        color: true,
        stderr_color: true,
        ..Presentation::plain()
    });

    // 1. Wizard preview (`p`) + hunk stepper raw mode (`h` then `q`) on Rust file.
    let mut in_colored = Cursor::new(b"p\nh\nq\n" as &[u8]);
    let mut out_colored = Vec::new();
    resolve_interactive_in(
        &colored_ctx,
        false,
        &[PathBuf::from("src/main.rs")],
        &mut in_colored,
        &mut out_colored,
        true,
    )
    .unwrap();
    let mut in_plain = Cursor::new(b"p\nh\nq\n" as &[u8]);
    let mut out_plain = Vec::new();
    resolve_interactive_in(
        &plain_ctx,
        false,
        &[PathBuf::from("src/main.rs")],
        &mut in_plain,
        &mut out_plain,
        true,
    )
    .unwrap();
    let colored_str = String::from_utf8(out_colored).unwrap();
    let plain_str = String::from_utf8(out_plain).unwrap();
    assert_eq!(strip_ansi(&colored_str), plain_str);
    assert!(!plain_str.contains('\x1b'));
    assert!(
        colored_str.contains(&style.syntax_keyword("let")),
        "expected Rust syntax keyword in wizard & hunk raw preview: {colored_str}"
    );
    assert!(
        colored_str.contains(&style.syntax_string("\"ours\"")),
        "expected Rust syntax string in wizard & hunk raw preview: {colored_str}"
    );

    // 2. Verify raw hunk preview directly for `.rs` vs `.txt`.
    let rs_disk = fs::read(work.path.join("src/main.rs")).unwrap();
    let rs_hunk_plain = conflict_hunks::format_bounded_hunk_preview(&rs_disk, 1, 3).unwrap();
    let rs_hunk_colored = style_preview_for_path(&rs_hunk_plain, b"src/main.rs", style);
    assert!(rs_hunk_colored.contains(&style.syntax_keyword("let")));
    assert_eq!(strip_ansi(&rs_hunk_colored), rs_hunk_plain);

    // 3. `show_conflicts` (`--show --all`) highlights `.rs` and falls back cleanly for `.txt` and binary.
    let mut show_plain_in = Cursor::new(b"p\ns\np\ns\n" as &[u8]);
    let mut show_plain_out = Vec::new();
    resolve_interactive_in(
        &colored_ctx,
        false,
        &[PathBuf::from("notes.txt"), PathBuf::from("blob.bin")],
        &mut show_plain_in,
        &mut show_plain_out,
        true,
    )
    .unwrap();
    let fallback_str = String::from_utf8(show_plain_out).unwrap();
    assert!(
        !fallback_str.contains(&style.syntax_keyword("fn")),
        "unknown .txt extension must not emit Rust keyword ANSI: {fallback_str}"
    );
    assert!(
        fallback_str.contains("binary conflict: inline text preview unavailable"),
        "{fallback_str}"
    );

    // Run `show_conflicts` directly for `--show --all` (ensuring no error with colored presentation).
    show_conflicts(&colored_ctx, None, true, &[], false).unwrap();
}
