use std::collections::BTreeMap;
use std::fs;
use std::io::Cursor;
use std::path::PathBuf;

use pqvcs_cli_runtime::OutputBuffer;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, ChangeId, ConflictOrigin, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::{make_text_conflict, setup_repo_with_conflicts};
use crate::commands::resolve::{
    load_working_copy, resolve, resolve_interactive_in, ConflictSideArg, ResolveArgs,
};
use crate::commands::RunContext;
use crate::keys::current_signer;
use crate::ops::{record, OpIndex};
use crate::repo::{LockMode, Repo};
use crate::wc::checkout;
use crate::wc::state::Entry;
use crate::wc::tree::build_tree;
use crate::wc::tree::TreeCache;

fn make_resolve_args(path: &str) -> ResolveArgs {
    ResolveArgs {
        revision: None,
        list: false,
        show: false,
        extract: None,
        side: None,
        take: None,
        hunk: None,
        mark_resolved: false,
        allow_markers: false,
        tool: None,
        cache_list: false,
        cache_clear: false,
        cache_export: None,
        cache_import: None,
        cache_keys: Vec::new(),
        overwrite: false,
        all: false,
        force: false,
        dry_run: false,
        paths: vec![PathBuf::from(path)],
    }
}

fn seed_conflict_file(
    work_path: &std::path::Path,
    filename: &[u8],
    ours: &[u8],
    base: &[u8],
    theirs: &[u8],
) {
    let repo = Repo::open(work_path, LockMode::Write).unwrap();
    let conflict = make_text_conflict(&repo, ConflictOrigin::Merge, ours, base, theirs);
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = crate::keys::device_key_store().unwrap();
    let signer = current_signer(&repo, &key_store, SystemClock.now()).unwrap();
    let cid = repo.store().put(&conflict.encode().unwrap()).unwrap();
    let mut flat = BTreeMap::new();
    flat.insert(
        filename.to_vec(),
        Entry {
            kind: EntryKind::Conflict,
            target: cid,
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
}

fn run_capture(
    base_ctx: &RunContext,
    args: &ResolveArgs,
    as_json: bool,
) -> Result<String, crate::error::CliError> {
    let stdout = OutputBuffer::default();
    let stderr = OutputBuffer::default();
    let ctx = base_ctx
        .clone()
        .with_json(as_json)
        .with_output_buffers(stdout.clone(), stderr);
    resolve(args, &ctx)?;
    Ok(String::from_utf8(stdout.take_bytes()).unwrap())
}

#[test]
fn resolve_take_hunk_preserves_other_hunks_manual_edits_and_supports_dry_run_and_json() {
    let (work, _keys, _env, ctx) = setup_repo_with_conflicts("take-hunk", vec![]);
    let base = b"header\nbase1\nmiddle1\nmiddle2\nmiddle3\nbase2\nfooter\n";
    let ours = b"header\nours1\nmiddle1\nmiddle2\nmiddle3\nours2\nfooter\n";
    let theirs = b"header\ntheirs1\nmiddle1\nmiddle2\nmiddle3\ntheirs2\nfooter\n";
    seed_conflict_file(&work.path, b"notes.txt", ours, base, theirs);

    // Add a manual edit between the two hunks.
    let initial = fs::read_to_string(work.path.join("notes.txt")).unwrap();
    let with_manual = initial.replace("middle2", "MANUAL_EDIT");
    fs::write(work.path.join("notes.txt"), &with_manual).unwrap();

    // 1. --show --json lists both hunks with line ranges and available_sides.
    let mut show_args = make_resolve_args("notes.txt");
    show_args.show = true;
    let show_json = run_capture(&ctx, &show_args, true).unwrap();
    assert!(
        show_json.contains("\"hunks\":[{\"index\":1,\"kind\":\"merge\""),
        "{show_json}"
    );
    assert!(
        show_json.contains("\"index\":2,\"kind\":\"merge\""),
        "{show_json}"
    );
    assert!(
        show_json.contains("\"available_sides\":[\"ours\",\"base\",\"theirs\"]"),
        "{show_json}"
    );

    // 2. --take ours --hunk 1 --dry-run does not modify disk.
    let mut dry_args = make_resolve_args("notes.txt");
    dry_args.take = Some(ConflictSideArg::Current);
    dry_args.hunk = Some(1);
    dry_args.dry_run = true;
    let dry_json = run_capture(&ctx, &dry_args, true).unwrap();
    assert!(dry_json.contains("\"dry_run\":true"), "{dry_json}");
    assert!(dry_json.contains("\"hunk\":1"), "{dry_json}");
    assert!(dry_json.contains("\"remaining_hunks\":1"), "{dry_json}");
    assert_eq!(
        fs::read_to_string(work.path.join("notes.txt")).unwrap(),
        with_manual
    );

    // 3. Apply --take ours --hunk 1: hunk 1 resolved, manual edit & hunk 2 untouched, conflict stays open.
    let mut take1 = make_resolve_args("notes.txt");
    take1.take = Some(ConflictSideArg::Current);
    take1.hunk = Some(1);
    let out1 = run_capture(&ctx, &take1, true).unwrap();
    assert!(out1.contains("\"remaining_hunks\":1"), "{out1}");
    assert!(out1.contains("\"conflict_open\":true"), "{out1}");
    assert!(out1.contains("\"ready_to_mark_resolved\":false"), "{out1}");

    let after1 = fs::read_to_string(work.path.join("notes.txt")).unwrap();
    assert!(after1.contains("ours1\n"), "{after1}");
    assert!(after1.contains("MANUAL_EDIT\n"), "{after1}");
    assert!(after1.contains("<<<<<<< ours\nours2\n"), "{after1}");

    // Conflict entry must remain open in .ord.
    {
        let repo = Repo::open(&work.path, LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let wc = load_working_copy(&repo, &idx).unwrap();
        let mut cache = TreeCache::new(repo.store());
        assert_eq!(
            cache
                .entry_at(&wc.change.tree, b"notes.txt")
                .unwrap()
                .map(|e| e.kind),
            Some(EntryKind::Conflict)
        );
    }

    // 4. Resolve remaining hunk (now hunk 1) with theirs.
    let mut take2 = make_resolve_args("notes.txt");
    take2.take = Some(ConflictSideArg::Before);
    take2.hunk = Some(1);
    let out2 = run_capture(&ctx, &take2, true).unwrap();
    assert!(out2.contains("\"remaining_hunks\":0"), "{out2}");
    assert!(out2.contains("\"ready_to_mark_resolved\":true"), "{out2}");

    let after2 = fs::read_to_string(work.path.join("notes.txt")).unwrap();
    assert_eq!(
        after2,
        "header\nours1\nmiddle1\nMANUAL_EDIT\nmiddle3\ntheirs2\nfooter\n"
    );

    // 5. Mark resolved succeeds cleanly now that all markers are cleared.
    let mut mark = make_resolve_args("notes.txt");
    mark.mark_resolved = true;
    run_capture(&ctx, &mark, false).unwrap();

    let repo = Repo::open(&work.path, LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let wc = load_working_copy(&repo, &idx).unwrap();
    let mut cache = TreeCache::new(repo.store());
    assert_eq!(
        cache
            .entry_at(&wc.change.tree, b"notes.txt")
            .unwrap()
            .map(|e| e.kind),
        Some(EntryKind::File)
    );
}

#[test]
fn resolve_take_hunk_rejects_non_wc_out_of_range_and_malformed_markers() {
    let (work, _keys, _env, ctx) = setup_repo_with_conflicts("take-hunk-errors", vec![]);
    let base = b"a\nbase\nb\n";
    let ours = b"a\nours\nb\n";
    let theirs = b"a\ntheirs\nb\n";
    seed_conflict_file(&work.path, b"notes.txt", ours, base, theirs);

    // Reject -r <rev> with --hunk.
    let mut rev_args = make_resolve_args("notes.txt");
    rev_args.revision = Some("@".to_owned());
    rev_args.take = Some(ConflictSideArg::Current);
    rev_args.hunk = Some(1);
    let err = run_capture(&ctx, &rev_args, false).unwrap_err();
    assert!(err.to_string().contains("working copy"), "{err}");

    // Reject out-of-range hunk index.
    let mut oor_args = make_resolve_args("notes.txt");
    oor_args.take = Some(ConflictSideArg::Current);
    oor_args.hunk = Some(2);
    let err = run_capture(&ctx, &oor_args, false).unwrap_err();
    assert!(err.to_string().contains("out of range"), "{err}");

    // Reject malformed markers on disk.
    fs::write(work.path.join("notes.txt"), b"<<<<<<< ours\nunclosed\n").unwrap();
    let mut bad_args = make_resolve_args("notes.txt");
    bad_args.take = Some(ConflictSideArg::Current);
    bad_args.hunk = Some(1);
    let err = run_capture(&ctx, &bad_args, false).unwrap_err();
    assert!(err.to_string().contains("malformed"), "{err}");
}

#[test]
fn interactive_wizard_steps_through_multi_hunk_file_and_marks_resolved() {
    let (work, _keys, _env, ctx) = setup_repo_with_conflicts("interactive-hunks", vec![]);
    let base = b"top\nbase1\nctx1\nctx2\nctx3\nbase2\nbottom\n";
    let ours = b"top\nours1\nctx1\nctx2\nctx3\nours2\nbottom\n";
    let theirs = b"top\ntheirs1\nctx1\nctx2\nctx3\ntheirs2\nbottom\n";
    seed_conflict_file(&work.path, b"notes.txt", ours, base, theirs);

    // h -> enter hunk stepper
    // o -> take ours for hunk 1
    // t -> take theirs for remaining hunk 1 (formerly hunk 2)
    // y -> mark file resolved when prompted
    let mut input = Cursor::new(b"h\no\nt\ny\n" as &[u8]);
    let mut output = Vec::new();
    resolve_interactive_in(&ctx, false, &[], &mut input, &mut output, true).unwrap();

    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("h=hunks"), "{text}");
    assert!(text.contains("@@ hunk 1/2"), "{text}");
    assert!(text.contains("resolved hunk 1 of notes.txt"), "{text}");
    assert!(text.contains("Mark file resolved?"), "{text}");
    assert!(text.contains("done: 1 resolved, 0 skipped"), "{text}");

    let final_disk = fs::read_to_string(work.path.join("notes.txt")).unwrap();
    assert_eq!(
        final_disk,
        "top\nours1\nctx1\nctx2\nctx3\ntheirs2\nbottom\n"
    );
}

#[cfg(unix)]
#[test]
fn interactive_hunk_stepper_rejects_symlinked_ancestor_and_leaf_symlink() {
    use std::os::unix::fs::symlink;

    let (work, _keys, _env, ctx) = setup_repo_with_conflicts("interactive-hunk-symlinks", vec![]);
    let base = b"top\nbase1\nctx1\nctx2\nctx3\nbase2\nbottom\n";
    let ours = b"top\nours1\nctx1\nctx2\nctx3\nours2\nbottom\n";
    let theirs = b"top\ntheirs1\nctx1\nctx2\nctx3\ntheirs2\nbottom\n";
    seed_conflict_file(&work.path, b"sub/notes.txt", ours, base, theirs);

    let external_payload = b"<<<<<<< ours\nours1\n||||||| base\nbase1\n=======\ntheirs1\n>>>>>>> theirs\nmid\n<<<<<<< ours\nours2\n||||||| base\nbase2\n=======\ntheirs2\n>>>>>>> theirs\n";
    let external_dir = work.path.parent().unwrap().join("interactive-external-dir");
    let _ = fs::remove_dir_all(&external_dir);
    fs::create_dir_all(&external_dir).unwrap();
    let external_file = external_dir.join("notes.txt");
    fs::write(&external_file, external_payload).unwrap();

    // 1. Symlinked ancestor must be rejected by interactive hunk inspection.
    fs::remove_dir_all(work.path.join("sub")).unwrap();
    symlink(&external_dir, work.path.join("sub")).unwrap();

    let mut input = Cursor::new(b"h\no\nq\n" as &[u8]);
    let mut output = Vec::new();
    let err = resolve_interactive_in(&ctx, false, &[], &mut input, &mut output, true).unwrap_err();
    assert!(err.to_string().contains("symlink"), "{err}");
    assert_eq!(fs::read(&external_file).unwrap(), external_payload);

    // 2. Leaf symlink under real directories must not offer hunk stepping and
    //    must leave the external target untouched.
    fs::remove_file(work.path.join("sub")).unwrap();
    fs::create_dir_all(work.path.join("sub")).unwrap();
    symlink(&external_file, work.path.join("sub/notes.txt")).unwrap();

    let mut input = Cursor::new(b"h\nq\n" as &[u8]);
    let mut output = Vec::new();
    resolve_interactive_in(&ctx, false, &[], &mut input, &mut output, true).unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(!text.contains("h=hunks"), "{text}");
    assert_eq!(fs::read(&external_file).unwrap(), external_payload);

    // 3. Direct hunk stepper invocation on a leaf symlink must fail without
    //    reading or overwriting the external target.
    let (rev_id, conflict_id, summary) = {
        let repo = Repo::open(&work.path, LockMode::Read).unwrap();
        let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
        let wc = load_working_copy(&repo, &idx).unwrap();
        let mut cache = TreeCache::new(repo.store());
        let entry = cache
            .entry_at(&wc.change.tree, b"sub/notes.txt")
            .unwrap()
            .unwrap();
        let conflict = crate::commands::resolve::load_conflict(&repo, &entry.target).unwrap();
        let summary = crate::wc::conflict::summarize_multi(repo.store(), &conflict).unwrap();
        (wc.rev_id, entry.target.clone(), summary)
    };
    let mut step_in = Cursor::new(b"o\nq\n" as &[u8]);
    let mut step_out = Vec::new();
    let step_err = crate::commands::resolve::interactive_hunk::run_hunk_stepper(
        &ctx,
        false,
        &rev_id,
        b"sub/notes.txt",
        &conflict_id,
        &summary,
        &mut step_in,
        &mut step_out,
    )
    .err()
    .expect("run_hunk_stepper must reject leaf symlink");
    assert!(
        step_err.to_string().contains("regular text files"),
        "{step_err}"
    );
    assert_eq!(fs::read(&external_file).unwrap(), external_payload);

    let _ = fs::remove_dir_all(&external_dir);
}

#[test]
fn resolve_take_both_hunk_and_interactive_stepper_produce_identical_bytes() {
    let base = b"header\r\nbase1\r\nmid1\r\nmid2\r\nmid3\r\nbase2\r\nfooter\r\n";
    let ours = b"header\r\nimport a;\r\nmid1\r\nmid2\r\nmid3\r\nours2\r\nfooter\r\n";
    let theirs = b"header\r\nimport b;\r\nmid1\r\nmid2\r\nmid3\r\ntheirs2\r\nfooter\r\n";

    let (work_cli, _k1, _e1, ctx_cli) = setup_repo_with_conflicts("both-cli", vec![]);
    seed_conflict_file(&work_cli.path, b"notes.txt", ours, base, theirs);

    // Whole-file `--take both` without `--hunk` must fail closed.
    let mut whole_args = make_resolve_args("notes.txt");
    whole_args.take = Some(ConflictSideArg::Both);
    let err = run_capture(&ctx_cli, &whole_args, false).unwrap_err();
    assert!(err.to_string().contains("--hunk"), "{err}");

    let mut cli_args = make_resolve_args("notes.txt");
    cli_args.take = Some(ConflictSideArg::Both);
    cli_args.hunk = Some(1);
    let cli_out = run_capture(&ctx_cli, &cli_args, false).unwrap();
    assert!(cli_out.contains("took both"), "{cli_out}");
    let cli_bytes = fs::read(work_cli.path.join("notes.txt")).unwrap();

    let (work_wiz, _k2, _e2, ctx_wiz) = setup_repo_with_conflicts("both-wiz", vec![]);
    seed_conflict_file(&work_wiz.path, b"notes.txt", ours, base, theirs);
    let mut input = Cursor::new(b"h\nk\nq\n" as &[u8]);
    let mut out = Vec::new();
    resolve_interactive_in(&ctx_wiz, false, &[], &mut input, &mut out, true).unwrap();
    let wiz_bytes = fs::read(work_wiz.path.join("notes.txt")).unwrap();

    assert_eq!(cli_bytes, wiz_bytes);
    let text = String::from_utf8(cli_bytes).unwrap();
    assert!(
        text.starts_with("header\r\nimport a;\r\nimport b;\r\nmid1\r\n"),
        "{text:?}"
    );
}

#[test]
fn interactive_hunk_stepper_prev_navigates_backward_with_wrap_around() {
    let (work, _keys, _env, ctx) = setup_repo_with_conflicts("hunk-prev", vec![]);
    let base = b"h\nb1\nc1\nc2\nc3\nb2\nc4\nc5\nc6\nb3\nf\n";
    let ours = b"h\no1\nc1\nc2\nc3\no2\nc4\nc5\nc6\no3\nf\n";
    let theirs = b"h\nt1\nc1\nc2\nc3\nt2\nc4\nc5\nc6\nt3\nf\n";
    seed_conflict_file(&work.path, b"notes.txt", ours, base, theirs);

    // h -> hunk 1/3
    // p -> wraps to hunk 3/3
    // prev -> steps back to hunk 2/3
    // k -> keep both on hunk 2/3 (2 hunks remain; current_hunk stays 2 -> now hunk 2/2)
    // p -> steps back to hunk 1/2
    // o -> take ours on hunk 1/2 (1 hunk remains -> hunk 1/1)
    // t -> take theirs on remaining hunk 1/1
    // y -> mark resolved
    let mut input = Cursor::new(b"h\np\nprev\nk\np\no\nt\ny\n" as &[u8]);
    let mut output = Vec::new();
    resolve_interactive_in(&ctx, false, &[], &mut input, &mut output, true).unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("@@ hunk 1/3"), "{text}");
    assert!(text.contains("@@ hunk 3/3"), "{text}");
    assert!(text.contains("@@ hunk 2/3"), "{text}");
    assert!(text.contains("p=prev"), "{text}");
    assert!(text.contains("k=both"), "{text}");
    assert!(text.contains("e=edit"), "{text}");

    let final_disk = fs::read_to_string(work.path.join("notes.txt")).unwrap();
    assert_eq!(final_disk, "h\no1\nc1\nc2\nc3\no2\nt2\nc4\nc5\nc6\nt3\nf\n");
}

#[test]
fn hunk_stepper_prompts_and_mark_resolved_preserve_strip_ansi_parity() {
    use crate::commands::resolve::interactive_hunk::{format_mark_resolved_prompt, hunk_prompt};
    use crate::term::{strip_ansi, Presentation, Style, TimeFormat};
    use pqvcs_cli_core::wc::conflict::hunks::parse_conflict_hunks;

    let sample = concat!(
        "<<<<<<< ours\n",
        "a\n",
        "||||||| base\n",
        "b\n",
        "=======\n",
        "c\n",
        ">>>>>>> theirs\n",
    );
    let hunks = parse_conflict_hunks(sample.as_bytes()).unwrap();
    let plain_p = hunk_prompt(&hunks[0], 2, ConflictOrigin::Merge, Style::plain());
    let colored_p = hunk_prompt(&hunks[0], 2, ConflictOrigin::Merge, Style::colored());
    assert!(!plain_p.contains('\x1b'), "{plain_p}");
    assert!(colored_p.contains("\x1b["), "{colored_p}");
    assert_eq!(strip_ansi(&colored_p), plain_p);

    let untrusted = b"dir/a\x1b[31m.txt";
    let plain_m = format_mark_resolved_prompt(untrusted, Style::plain());
    let colored_m = format_mark_resolved_prompt(untrusted, Style::colored());
    assert!(!plain_m.contains('\x1b'), "{plain_m}");
    assert!(plain_m.contains("\\x1b[31m"), "{plain_m}");
    assert!(colored_m.contains("\x1b["), "{colored_m}");
    assert_eq!(strip_ansi(&colored_m), plain_m);

    // Full colored vs plain hunk stepper parity.
    let base = b"top\nb1\nc1\nc2\nc3\nb2\nbot\n";
    let ours = b"top\no1\nc1\nc2\nc3\no2\nbot\n";
    let theirs = b"top\nt1\nc1\nc2\nc3\nt2\nbot\n";
    let (w1, _k1, _e1, plain_ctx) = setup_repo_with_conflicts("hunk-ansi-plain", vec![]);
    seed_conflict_file(&w1.path, b"notes.txt", ours, base, theirs);
    let mut out_plain = Vec::new();
    resolve_interactive_in(
        &plain_ctx,
        false,
        &[],
        &mut Cursor::new(b"h\nk\nt\ny\n" as &[u8]),
        &mut out_plain,
        true,
    )
    .unwrap();

    let (w2, _k2, _e2, base_colored_ctx) = setup_repo_with_conflicts("hunk-ansi-color", vec![]);
    seed_conflict_file(&w2.path, b"notes.txt", ours, base, theirs);
    let colored_ctx = base_colored_ctx.with_presentation(Presentation {
        color: true,
        stderr_color: true,
        pager: false,
        time: TimeFormat::Utc,
        json: false,
        verbosity: crate::term::Verbosity::Normal,
    });
    let mut out_colored = Vec::new();
    resolve_interactive_in(
        &colored_ctx,
        false,
        &[],
        &mut Cursor::new(b"h\nk\nt\ny\n" as &[u8]),
        &mut out_colored,
        true,
    )
    .unwrap();

    let plain_str = String::from_utf8(out_plain).unwrap();
    let colored_str = String::from_utf8(out_colored).unwrap();
    assert!(!plain_str.contains('\x1b'), "{plain_str}");
    assert!(colored_str.contains("\x1b["), "{colored_str}");
    assert_eq!(strip_ansi(&colored_str), plain_str);
}

#[cfg(unix)]
#[test]
fn interactive_hunk_stepper_edit_launches_editor_lock_free_and_offers_mark_resolved() {
    use std::os::unix::fs::PermissionsExt;

    let (work, _keys, mut env, ctx) = setup_repo_with_conflicts("hunk-edit", vec![]);
    let base = b"top\nb1\nc1\nc2\nc3\nb2\nbot\n";
    let ours = b"top\no1\nc1\nc2\nc3\no2\nbot\n";
    let theirs = b"top\nt1\nc1\nc2\nc3\nt2\nbot\n";
    seed_conflict_file(&work.path, b"notes.txt", ours, base, theirs);

    // Create an editor script that asserts `.ord/lock` can be exclusively locked
    // (proving no repository read or write lock is held) and resolves all markers.
    let editor_script = work.path.join("fake-editor.sh");
    let lock_path = work.path.join(".ord").join("lock");
    let script = format!(
        "#!/bin/sh\nset -e\n\
         python3 -c 'import fcntl, sys; f = open(sys.argv[1], \"r+\"); fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB); f.close()' '{}'\n\
         printf 'hand-edited\\n' > \"$1\"\n",
        lock_path.display()
    );
    fs::write(&editor_script, script).unwrap();
    fs::set_permissions(&editor_script, fs::Permissions::from_mode(0o755)).unwrap();
    env.remove("VISUAL");
    env.set("EDITOR", editor_script.as_os_str());

    let mut input = Cursor::new(b"h\ne\ny\n" as &[u8]);
    let mut output = Vec::new();
    resolve_interactive_in(&ctx, false, &[], &mut input, &mut output, true).unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(text.contains("Mark file resolved?"), "{text}");
    assert!(text.contains("done: 1 resolved, 0 skipped"), "{text}");
    assert_eq!(
        fs::read_to_string(work.path.join("notes.txt")).unwrap(),
        "hand-edited\n"
    );
}

#[test]
fn interactive_hunk_stepper_undo_after_single_bulk_and_final_hunk() {
    let (work, _keys, _env, ctx) = setup_repo_with_conflicts("hunk-undo-flow", vec![]);
    let base = b"top\nb1\nc1\nc2\nc3\nb2\nc4\nc5\nc6\nb3\nbot\n";
    let ours = b"top\no1\nc1\nc2\nc3\no2\nc4\nc5\nc6\no3\nbot\n";
    let theirs = b"top\nt1\nc1\nc2\nc3\nt2\nc4\nc5\nc6\nt3\nbot\n";
    seed_conflict_file(&work.path, b"notes.txt", ours, base, theirs);

    // u (empty), o+u (single), n + all t + u (bulk), p + rest o + u (final mark-resolved), all t + y.
    let mut input = Cursor::new(b"h\nu\no\nu\nn\nall t\nu\np\nrest o\nu\nall t\ny\n" as &[u8]);
    let mut output = Vec::new();
    resolve_interactive_in(&ctx, false, &[], &mut input, &mut output, true).unwrap();

    let text = String::from_utf8(output).unwrap();
    for needle in [
        "nothing to undo",
        "u=undo",
        "undid last change in notes.txt",
        "resolved 2 remaining hunks of notes.txt",
        "resolved 3 remaining hunks of notes.txt",
        "[y/n/u=undo]:",
        "done: 1 resolved, 0 skipped",
    ] {
        assert!(text.contains(needle), "missing {needle:?} in:\n{text}");
    }
    assert_eq!(
        fs::read_to_string(work.path.join("notes.txt")).unwrap(),
        "top\nt1\nc1\nc2\nc3\nt2\nc4\nc5\nc6\nt3\nbot\n"
    );
}

#[test]
fn interactive_hunk_stepper_diff_toggle_sanitizes_control_bytes_and_preserves_ansi_parity() {
    use crate::commands::resolve::interactive_hunk::{
        test_format_hunk_diff_preview, test_format_mark_resolved_prompt_with_undo,
    };
    use crate::term::{strip_ansi, Presentation, Style, TimeFormat};
    use pqvcs_cli_core::wc::conflict::hunks::parse_conflict_hunks;

    let base = b"top\nb1\nc1\nc2\nc3\nb2\nbot\n";
    let ours = b"top\n\x1b[31mours-red\x1b[0m\nc1\nc2\nc3\no2\nbot\n";
    let theirs = b"top\n\x1b[32mtheirs-green\x1b[0m\nc1\nc2\nc3\nt2\nbot\n";

    let (w1, _k1, _e1, plain_ctx) = setup_repo_with_conflicts("hunk-diff-plain", vec![]);
    seed_conflict_file(&w1.path, b"notes.txt", ours, base, theirs);
    let mut out_plain = Vec::new();
    resolve_interactive_in(
        &plain_ctx,
        false,
        &[],
        &mut Cursor::new(b"h\nd\ndiff\nq\n" as &[u8]),
        &mut out_plain,
        true,
    )
    .unwrap();

    let (w2, _k2, _e2, base_colored_ctx) = setup_repo_with_conflicts("hunk-diff-color", vec![]);
    seed_conflict_file(&w2.path, b"notes.txt", ours, base, theirs);
    let colored_ctx = base_colored_ctx.with_presentation(Presentation {
        color: true,
        stderr_color: true,
        pager: false,
        time: TimeFormat::Utc,
        json: false,
        verbosity: crate::term::Verbosity::Normal,
    });
    let mut out_colored = Vec::new();
    resolve_interactive_in(
        &colored_ctx,
        false,
        &[],
        &mut Cursor::new(b"h\nd\ndiff\nq\n" as &[u8]),
        &mut out_colored,
        true,
    )
    .unwrap();

    let plain_str = String::from_utf8(out_plain).unwrap();
    let colored_str = String::from_utf8(out_colored).unwrap();
    assert!(!plain_str.contains('\x1b'), "{plain_str}");
    for needle in [
        "d=diff",
        "d=raw",
        "[diff: ours -> theirs]",
        "--- ours",
        "+++ theirs",
        "-\\x1b[31mours-red\\x1b[0m",
        "+\\x1b[32mtheirs-green\\x1b[0m",
    ] {
        assert!(
            plain_str.contains(needle),
            "missing {needle:?} in:\n{plain_str}"
        );
    }
    assert!(colored_str.contains("\x1b["), "{colored_str}");
    assert_eq!(strip_ansi(&colored_str), plain_str);

    // StackedMulti (>2 sides) diffs side-1 vs side-2 and emits extra-sides note with ANSI parity.
    let stacked = "<<<<<<< conflict (3 sides)\n+++++++ side 1\nalpha\n+++++++ side 2\nbeta\n+++++++ side 3\ngamma\n>>>>>>> conflict ends\n";
    let shunks = parse_conflict_hunks(stacked.as_bytes()).unwrap();
    let s_plain = test_format_hunk_diff_preview(
        b"multi.txt",
        stacked.as_bytes(),
        &shunks[0],
        1,
        Style::plain(),
    );
    let s_color = test_format_hunk_diff_preview(
        b"multi.txt",
        stacked.as_bytes(),
        &shunks[0],
        1,
        Style::colored(),
    );
    assert!(
        s_plain.contains("[diff: side-1 -> side-2]")
            && s_plain.contains("-alpha")
            && s_plain.contains("+beta")
            && s_plain.contains("1 additional side not shown"),
        "{s_plain}"
    );
    assert!(!s_plain.contains('\x1b') && strip_ansi(&s_color) == s_plain);

    let m_plain =
        test_format_mark_resolved_prompt_with_undo(b"a\x1b[31m.txt", true, Style::plain());
    let m_color =
        test_format_mark_resolved_prompt_with_undo(b"a\x1b[31m.txt", true, Style::colored());
    assert!(
        m_plain.contains("[y/n/u=undo]:")
            && !m_plain.contains('\x1b')
            && strip_ansi(&m_color) == m_plain
    );
}

#[test]
fn interactive_hunk_stepper_bulk_fails_closed_on_missing_side_and_undo_stack_is_bounded() {
    use crate::commands::resolve::interactive_hunk::TestHunkUndoStack;

    let (work, _keys, _env, ctx) = setup_repo_with_conflicts("hunk-bulk-fail-closed", vec![]);
    let base = b"top\nb1\nc1\nc2\nc3\nb2\nbot\n";
    let ours = b"top\no1\nc1\nc2\nc3\no2\nbot\n";
    let theirs = b"top\nt1\nc1\nc2\nc3\nt2\nbot\n";
    seed_conflict_file(&work.path, b"notes.txt", ours, base, theirs);

    let mixed = "top\n<<<<<<< ours\no1\n||||||| base\nb1\n=======\nt1\n>>>>>>> theirs\nmid\n<<<<<<< ours\no2\n=======\nt2\n>>>>>>> theirs\nbot\n";
    fs::write(work.path.join("notes.txt"), mixed).unwrap();

    let mut output = Vec::new();
    resolve_interactive_in(
        &ctx,
        false,
        &[],
        &mut Cursor::new(b"h\nall b\nq\n" as &[u8]),
        &mut output,
        true,
    )
    .unwrap();
    let text = String::from_utf8(output).unwrap();
    assert!(
        text.contains("side 'base' is not available in hunk 2"),
        "{text}"
    );
    assert_eq!(
        fs::read_to_string(work.path.join("notes.txt")).unwrap(),
        mixed
    );

    let mut stack = TestHunkUndoStack::with_limits(3, 10);
    stack.push(b"1234".to_vec(), 1);
    stack.push(b"5678".to_vec(), 2);
    stack.push(b"abcd".to_vec(), 3); // 8 + 4 > 10 -> drops oldest ("1234")
    assert_eq!((stack.len(), stack.total_bytes()), (2, 8));
    assert_eq!(stack.pop().unwrap().bytes, b"abcd");
    assert_eq!(stack.pop().unwrap().bytes, b"5678");
    assert!(stack.is_empty());
    stack.push(b"1234".to_vec(), 1);
    stack.push(b"01234567890".to_vec(), 2); // exceeds max_bytes -> clears stack
    assert!(stack.is_empty() && stack.total_bytes() == 0);
}

#[cfg(unix)]
#[test]
fn interactive_hunk_stepper_keeps_prompting_lock_free_and_undo_rejects_symlinks() {
    use std::io::BufRead;
    use std::os::unix::fs::symlink;

    struct HookReader<F> {
        inner: Cursor<&'static [u8]>,
        reads: usize,
        on_read: F,
    }
    impl<F> std::io::Read for HookReader<F> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            self.inner.read(buf)
        }
    }
    impl<F: FnMut(usize)> BufRead for HookReader<F> {
        fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
            self.inner.fill_buf()
        }
        fn consume(&mut self, amt: usize) {
            self.inner.consume(amt);
        }
        fn read_line(&mut self, buf: &mut String) -> std::io::Result<usize> {
            self.reads += 1;
            (self.on_read)(self.reads);
            self.inner.read_line(buf)
        }
    }

    let (work, _keys, _env, ctx) = setup_repo_with_conflicts("hunk-lock-free-undo", vec![]);
    let base = b"top\nb1\nc1\nc2\nc3\nb2\nbot\n";
    let ours = b"top\no1\nc1\nc2\nc3\no2\nbot\n";
    let theirs = b"top\nt1\nc1\nc2\nc3\nt2\nbot\n";
    seed_conflict_file(&work.path, b"notes.txt", ours, base, theirs);

    let lock_path = work.path.join(".ord").join("lock");
    let mut reader = HookReader {
        inner: Cursor::new(b"h\nd\no\nu\nall t\nu\nall o\ny\n"),
        reads: 0,
        on_read: |_| {
            let f = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&lock_path)
                .unwrap();
            rustix::fs::flock(&f, rustix::fs::FlockOperation::NonBlockingLockExclusive)
                .expect("repository lock must not be held while prompting");
            rustix::fs::flock(&f, rustix::fs::FlockOperation::Unlock).unwrap();
        },
    };
    let mut output = Vec::new();
    resolve_interactive_in(&ctx, false, &[], &mut reader, &mut output, true).unwrap();
    assert!(reader.reads >= 8);
    assert_eq!(
        fs::read_to_string(work.path.join("notes.txt")).unwrap(),
        "top\no1\nc1\nc2\nc3\no2\nbot\n"
    );

    let (work2, _k2, _e2, ctx2) = setup_repo_with_conflicts("hunk-undo-symlink", vec![]);
    seed_conflict_file(&work2.path, b"notes.txt", ours, base, theirs);
    let external = work2.path.parent().unwrap().join("undo-symlink-target.txt");
    fs::write(&external, b"UNTOUCHED").unwrap();
    let target_file = work2.path.join("notes.txt");
    let mut swap_in = HookReader {
        inner: Cursor::new(b"h\no\nu\nq\n"),
        reads: 0,
        on_read: |n| {
            if n == 3 {
                fs::remove_file(&target_file).unwrap();
                symlink(&external, &target_file).unwrap();
            }
        },
    };
    let mut swap_out = Vec::new();
    resolve_interactive_in(&ctx2, false, &[], &mut swap_in, &mut swap_out, true).unwrap();
    assert!(String::from_utf8(swap_out)
        .unwrap()
        .contains("regular text files"));
    assert_eq!(fs::read(&external).unwrap(), b"UNTOUCHED");
    let _ = fs::remove_file(&external);
}
