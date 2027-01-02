//! Unit tests for `OrdClient` daily mutation argument construction and JSON envelope parsing.

use crate::client::{parse_envelope, read_bounded, SwitchOptions};
use crate::client_args::{
    build_branch_create_args, build_branch_delete_args, build_describe_args, build_log_args,
    build_op_log_args, build_op_restore_args, build_op_show_args, build_rebase_args,
    build_redo_args, build_resolve_mark_resolved_args, build_resolve_show_args,
    build_resolve_take_args, build_restore_args, build_save_args, build_show_stat_args,
    build_squash_args, build_switch_args, build_undo_args,
};
use crate::model::{
    BranchCreateData, BranchDeleteData, BranchListData, DescribeData, OpLogData, OpRestoreData,
    OpShowData, RebaseData, RedoOpData, ResolveApplyData, ResolveListData, ResolveShowData,
    RestoreData, SaveData, ShowStatData, SquashData, SwitchData, UndoOpData,
};

#[test]
fn builds_log_args_for_all_and_revset() {
    assert_eq!(build_log_args(None, 100), vec!["log", "--all", "-n", "100"]);
    assert_eq!(
        build_log_args(Some("  "), 50),
        vec!["log", "--all", "-n", "50"]
    );
    assert_eq!(
        build_log_args(Some("ancestors(@, 5)"), 25),
        vec!["log", "-r", "ancestors(@, 5)", "-n", "25"]
    );
}

#[test]
fn builds_save_and_describe_args() {
    assert_eq!(
        build_save_args("checkpoint", false),
        vec!["save", "-m", "checkpoint", "--non-interactive"]
    );
    assert_eq!(
        build_save_args("checkpoint", true),
        vec!["save", "-m", "checkpoint", "--non-interactive", "--dry-run"]
    );
    assert_eq!(
        build_describe_args(None, "updated", false),
        vec!["describe", "-m", "updated"]
    );
    assert_eq!(
        build_describe_args(Some("abc123"), "updated", true),
        vec!["describe", "-r", "abc123", "-m", "updated", "--dry-run"]
    );
}

#[test]
fn builds_branch_and_switch_args_with_option_terminator() {
    assert_eq!(
        build_branch_create_args("feature", None),
        vec!["branch", "create", "--", "feature"]
    );
    assert_eq!(
        build_branch_create_args("-weird", Some("rev1")),
        vec!["branch", "create", "-r", "rev1", "--", "-weird"]
    );
    assert_eq!(
        build_branch_delete_args("-weird"),
        vec!["branch", "delete", "--", "-weird"]
    );
    assert_eq!(
        build_switch_args(
            "main",
            SwitchOptions {
                create: false,
                detach: false,
                carry: true,
                discard: false,
                dry_run: true,
            }
        ),
        vec![
            "switch",
            "--non-interactive",
            "--carry",
            "--dry-run",
            "--",
            "main"
        ]
    );
    assert_eq!(
        build_switch_args(
            "feat",
            SwitchOptions {
                create: true,
                detach: false,
                carry: false,
                discard: true,
                dry_run: false,
            }
        ),
        vec![
            "switch",
            "--non-interactive",
            "-c",
            "--discard",
            "--",
            "feat"
        ]
    );
}

#[test]
fn builds_restore_resolve_squash_rebase_undo_redo_args() {
    assert_eq!(
        build_restore_args(Some("src/lib.rs"), None, &[], None, true),
        vec!["restore", "--dry-run", "--", "src/lib.rs"]
    );
    assert_eq!(
        build_restore_args(Some("--dash.txt"), Some("@-"), &[], None, false),
        vec!["restore", "--from", "@-", "--", "--dash.txt"]
    );
    assert_eq!(
        build_restore_args(None, None, &["a.txt:1,3".to_owned()], Some("tree123"), true),
        vec![
            "restore",
            "--hunk",
            "a.txt:1,3",
            "--expected-tree",
            "tree123",
            "--dry-run"
        ]
    );
    assert_eq!(
        build_resolve_show_args("conflict.txt"),
        vec!["resolve", "--show", "--", "conflict.txt"]
    );
    assert_eq!(
        build_resolve_show_args("--leading-dash.txt"),
        vec!["resolve", "--show", "--", "--leading-dash.txt"]
    );
    assert_eq!(
        build_resolve_take_args("conflict.txt", "current", None, false),
        vec!["resolve", "--take", "current", "--", "conflict.txt"]
    );
    assert_eq!(
        build_resolve_take_args("conflict.txt", "ours", Some(2), false),
        vec![
            "resolve",
            "--take",
            "ours",
            "--hunk",
            "2",
            "--",
            "conflict.txt"
        ]
    );
    assert_eq!(
        build_resolve_take_args("conflict.txt", "theirs", Some(1), true),
        vec![
            "resolve",
            "--take",
            "theirs",
            "--hunk",
            "1",
            "--dry-run",
            "--",
            "conflict.txt"
        ]
    );
    assert_eq!(
        build_resolve_mark_resolved_args("conflict.txt", true),
        vec![
            "resolve",
            "--mark-resolved",
            "--dry-run",
            "--",
            "conflict.txt"
        ]
    );
    assert_eq!(
        build_squash_args(
            Some("rev1"),
            Some("@-"),
            None,
            Some("combined"),
            &[],
            None,
            true
        ),
        vec![
            "squash",
            "--from",
            "rev1",
            "--into",
            "@-",
            "-m",
            "combined",
            "--dry-run"
        ]
    );
    assert_eq!(
        build_squash_args(
            None,
            None,
            Some("rev1"),
            None,
            &["src/lib.rs:2".to_owned()],
            Some("tree456"),
            false
        ),
        vec![
            "squash",
            "-r",
            "rev1",
            "--hunk",
            "src/lib.rs:2",
            "--expected-tree",
            "tree456"
        ]
    );
    assert_eq!(
        build_rebase_args("main", Some("rev2"), true),
        vec!["rebase", "-r", "rev2", "-d", "main", "--dry-run"]
    );
    assert_eq!(build_undo_args(true), vec!["undo", "--dry-run"]);
    assert_eq!(build_undo_args(false), vec!["undo"]);
    assert_eq!(build_redo_args(true), vec!["redo", "--dry-run"]);
    assert_eq!(build_redo_args(false), vec!["redo"]);
}

#[test]
fn builds_op_log_show_and_restore_args() {
    assert_eq!(build_op_log_args(100), vec!["op", "log", "-n", "100"]);
    assert_eq!(
        build_op_show_args("sha384:abcd1234"),
        vec!["op", "show", "--", "sha384:abcd1234"]
    );
    assert_eq!(
        build_op_restore_args("sha384:abcd1234", true),
        vec!["op", "restore", "--dry-run", "--", "sha384:abcd1234"]
    );
    assert_eq!(
        build_op_restore_args("-weird-op", false),
        vec!["op", "restore", "--yes", "--", "-weird-op"]
    );
    assert_eq!(
        build_show_stat_args("sha384:abcd1234"),
        vec!["show", "--stat", "--", "sha384:abcd1234"]
    );
    assert_eq!(
        build_show_stat_args("-rev-leading-dash"),
        vec!["show", "--stat", "--", "-rev-leading-dash"]
    );
}

#[test]
fn parses_show_stat_envelope() {
    let raw = r#"{"schema":"ordinality.cli.v1","command":"show","ok":true,"data":{"change_id":"chg_1234","revision":"rev_5678","parents":["rev_0000"],"time":"2027-01-01T00:00:00Z","time_ms":1798761600000,"signer":"alice","description":"feat: inline stat","from":"rev_0000","to":"rev_5678","files":[{"path":"src/new.rs","change":"added","binary":false,"insertions":12,"deletions":0},{"path":"src/moved.rs","change":"renamed","binary":false,"insertions":3,"deletions":1,"old_path":"src/old.rs"},{"path":"assets/logo.png","change":"modified","binary":true}],"summary":{"files":3,"insertions":15,"deletions":1}}}"#;
    let stat: ShowStatData = parse_envelope("show", raw, "", Some(0)).expect("show stat");
    assert_eq!(stat.change_id, "chg_1234");
    assert_eq!(stat.revision, "rev_5678");
    assert_eq!(stat.from.as_deref(), Some("rev_0000"));
    assert_eq!(stat.to, "rev_5678");
    assert_eq!(stat.summary.files, 3);
    assert_eq!(stat.summary.insertions, 15);
    assert_eq!(stat.summary.deletions, 1);
    assert_eq!(stat.files.len(), 3);
    assert_eq!(stat.files[0].path, "src/new.rs");
    assert_eq!(stat.files[0].change, "added");
    assert_eq!(stat.files[1].old_path.as_deref(), Some("src/old.rs"));
    assert!(stat.files[2].binary);
}

#[test]
fn parses_daily_mutation_envelopes() {
    let save_raw = r#"{"schema":"ordinality.cli.v1","command":"save","ok":true,"data":{"schema":"pqvcs/save/v1","dry_run":false,"op_id":"op1","change_id":"chg1","revision":"rev1","working_copy":"wc1","description":"msg","summary":{"added":1,"modified":0,"deleted":0},"added":["a.txt"],"modified":[],"deleted":[]}}"#;
    let save: SaveData = parse_envelope("save", save_raw, "", Some(0)).expect("save");
    assert_eq!(save.change_id, "chg1");
    assert_eq!(save.summary.added, 1);

    let desc_raw = r#"{"schema":"ordinality.cli.v1","command":"describe","ok":true,"data":{"schema":"pqvcs/describe/v1","dry_run":false,"op_id":"op2","change_prefix":"chg1","revision_prefix":"rev1","description":"new desc","replayed_descendants":2,"conflicts":[]}}"#;
    let desc: DescribeData = parse_envelope("describe", desc_raw, "", Some(0)).expect("describe");
    assert_eq!(desc.replayed_descendants, 2);

    let blist_raw = r#"{"schema":"ordinality.cli.v1","command":"branch list","ok":true,"data":{"head":{"state":"attached","branch":"main"},"branches":[{"name":"main","revision":"rev1","change_id":"chg1","active":true}]}}"#;
    let blist: BranchListData =
        parse_envelope("branch", blist_raw, "", Some(0)).expect("branch list");
    assert_eq!(blist.branches.len(), 1);
    assert!(blist.branches[0].active);

    let bcreate_raw = r#"{"schema":"ordinality.cli.v1","command":"branch create","ok":true,"data":{"name":"feat","revision":"rev1","change_id":"chg1","created":true,"previous_revision":null,"op_id":"op3"}}"#;
    let bcreate: BranchCreateData =
        parse_envelope("branch", bcreate_raw, "", Some(0)).expect("branch create");
    assert!(bcreate.created);

    let bdel_raw = r#"{"schema":"ordinality.cli.v1","command":"branch delete","ok":true,"data":{"name":"feat","previous_revision":"rev1","detached_head":false,"op_id":"op4"}}"#;
    let bdel: BranchDeleteData =
        parse_envelope("branch", bdel_raw, "", Some(0)).expect("branch delete");
    assert_eq!(bdel.name, "feat");

    let switch_raw = r#"{"schema":"ordinality.cli.v1","command":"switch","ok":true,"data":{"dry_run":true,"head":{"state":"attached","branch":"feat"},"created_branch":false,"revision":"rev1","change_id":"chg1","carried_edits":true,"conflicts":[],"paths":[{"path":"a.txt","action":"revert"}]}}"#;
    let sw: SwitchData = parse_envelope("switch", switch_raw, "", Some(0)).expect("switch");
    assert!(sw.dry_run);
    assert!(sw.carried_edits);
    assert_eq!(sw.paths.len(), 1);

    let restore_raw = r#"{"schema":"ordinality.cli.v1","command":"restore","ok":true,"data":{"schema":"pqvcs/restore/v1","dry_run":true,"from":"@-","paths":["a.txt"],"working_copy_changes":[{"action":"revert","path":"a.txt"}],"working_copy_summary":{"total":1,"revert":1,"remove":0,"restore":0}}}"#;
    let restore: RestoreData =
        parse_envelope("restore", restore_raw, "", Some(0)).expect("restore");
    assert_eq!(restore.working_copy_changes.len(), 1);

    let resolve_list_raw = r#"{"schema":"ordinality.cli.v1","command":"resolve","ok":true,"data":{"schema":"pqvcs/resolve/v1","mode":"list","revision":"rev1","is_working_copy":true,"conflicts":[{"path":"c.txt","kind":"text","origin":"merge","multi_sided":false,"modified_on_disk":true,"hunk_count":2,"sides":[{"role":"add","label":"ours","kind":"file","detail":"10 bytes"},{"role":"base","label":"base","kind":"file","detail":"8 bytes"},{"role":"add","label":"theirs","kind":"file","detail":"12 bytes"}]}]}}"#;
    let resolve_list: ResolveListData =
        parse_envelope("resolve", resolve_list_raw, "", Some(0)).expect("resolve list");
    assert_eq!(resolve_list.conflicts.len(), 1);
    assert!(resolve_list.conflicts[0].modified_on_disk);
    assert_eq!(resolve_list.conflicts[0].hunk_count, Some(2));
    assert_eq!(resolve_list.conflicts[0].sides.len(), 3);
    assert_eq!(
        resolve_list.conflicts[0].sides[0].display_summary(),
        "file (10 bytes)"
    );

    let resolve_show_raw = r#"{"schema":"ordinality.cli.v1","command":"resolve","ok":true,"data":{"schema":"pqvcs/resolve/v1","mode":"show","revision":"rev1","is_working_copy":true,"conflicts":[{"path":"c.txt","kind":"text","origin":"merge","multi_sided":false,"modified_on_disk":false,"hunk_count":1,"hunks":[{"index":1,"kind":"merge","start_line":1,"end_line":7,"available_sides":["ours","base","theirs"]}],"sides":[{"role":"add","label":"ours","kind":"file","detail":"10 bytes"},{"role":"base","label":"base","kind":"file","detail":null},{"role":"add","label":"theirs","kind":"file","detail":"12 bytes"}],"preview":"<<<<<<< ours\nhello\n||||||| base\nworld\n=======\nhi\n>>>>>>> theirs\n"}]}}"#;
    let resolve_show: ResolveShowData =
        parse_envelope("resolve", resolve_show_raw, "", Some(0)).expect("resolve show");
    assert_eq!(resolve_show.mode, "show");
    assert_eq!(resolve_show.conflicts.len(), 1);
    assert_eq!(resolve_show.conflicts[0].hunk_count, Some(1));
    assert_eq!(resolve_show.conflicts[0].hunks.len(), 1);
    assert_eq!(resolve_show.conflicts[0].hunks[0].index, 1);
    assert_eq!(resolve_show.conflicts[0].hunks[0].start_line, 1);
    assert_eq!(resolve_show.conflicts[0].hunks[0].end_line, 7);
    assert_eq!(
        resolve_show.conflicts[0].hunks[0].available_sides,
        vec!["ours", "base", "theirs"]
    );
    assert!(resolve_show.conflicts[0].preview.contains("<<<<<<< ours"));

    let resolve_raw = r#"{"schema":"ordinality.cli.v1","command":"resolve","ok":true,"data":{"schema":"pqvcs/resolve/v1","mode":"take","dry_run":false,"revision":"rev1","is_working_copy":true,"op_id":"op5","resolved_revision":"rev2","created_revisions":["rev2"],"resolved":[{"path":"c.txt","action":"take current"}]}}"#;
    let resolve: ResolveApplyData =
        parse_envelope("resolve", resolve_raw, "", Some(0)).expect("resolve");
    assert_eq!(resolve.resolved.len(), 1);
    assert_eq!(resolve.hunk, None);

    let resolve_hunk_raw = r#"{"schema":"ordinality.cli.v1","command":"resolve","ok":true,"data":{"schema":"pqvcs/resolve/v1","mode":"take","dry_run":false,"revision":"rev1","is_working_copy":true,"op_id":null,"resolved_revision":"rev1","created_revisions":[],"hunk":1,"remaining_hunks":0,"conflict_open":true,"ready_to_mark_resolved":true,"resolved":[{"path":"c.txt","action":"take ours (hunk 1)"}]}}"#;
    let resolve_hunk: ResolveApplyData =
        parse_envelope("resolve", resolve_hunk_raw, "", Some(0)).expect("resolve hunk");
    assert_eq!(resolve_hunk.mode, "take");
    assert_eq!(resolve_hunk.hunk, Some(1));
    assert_eq!(resolve_hunk.remaining_hunks, Some(0));
    assert!(resolve_hunk.ready_to_mark_resolved);

    let squash_raw = r#"{"schema":"ordinality.cli.v1","command":"squash","ok":true,"data":{"schema":"pqvcs/squash/v1","dry_run":true,"op_id":null,"source_change_prefix":"chg2","dest_change_prefix":"chg1","dest_revision_prefix":"rev2","conflicts":[]}}"#;
    let squash: SquashData = parse_envelope("squash", squash_raw, "", Some(0)).expect("squash");
    assert_eq!(squash.dest_change_prefix, "chg1");

    let rebase_raw = r#"{"schema":"ordinality.cli.v1","command":"rebase","ok":true,"data":{"schema":"pqvcs/rebase/v1","dry_run":true,"noop":false,"rebased_count":1,"conflicts":[{"revision":"rev3","paths":["c.txt"]}],"working_copy_changes":[],"working_copy_summary":{"total":0,"revert":0,"remove":0,"restore":0}}}"#;
    let rebase: RebaseData = parse_envelope("rebase", rebase_raw, "", Some(0)).expect("rebase");
    assert_eq!(rebase.rebased_count, 1);
    assert_eq!(rebase.conflicts.len(), 1);

    let undo_raw = r#"{"schema":"ordinality.cli.v1","command":"undo","ok":true,"data":{"schema":"pqvcs/undo/v1","mode":"op","dry_run":true,"target_op_id":"op5","target_op_type":"save","working_copy_changes":[{"action":"remove","path":"a.txt"}],"working_copy_summary":{"total":1,"revert":0,"remove":1,"restore":0}}}"#;
    let undo: UndoOpData = parse_envelope("undo", undo_raw, "", Some(0)).expect("undo");
    assert_eq!(undo.target_op_type, "save");

    let redo_raw = r#"{"schema":"ordinality.cli.v1","command":"redo","ok":true,"data":{"schema":"pqvcs/redo/v1","dry_run":true,"target_op_id":"op6","target_op_type":"undo","working_copy_changes":[],"working_copy_summary":{"total":0,"revert":0,"remove":0,"restore":0}}}"#;
    let redo: RedoOpData = parse_envelope("redo", redo_raw, "", Some(0)).expect("redo");
    assert_eq!(redo.target_op_type, "undo");
}

#[test]
fn parses_op_log_show_and_restore_envelopes() {
    let op_log_raw = r#"{"schema":"ordinality.cli.v1","command":"op log","ok":true,"data":{"operations":[{"op_id":"sha384:aaaa1111","position":3,"time":1700000000,"timestamp":"2026-01-01T00:00:00Z","op_type":"save","signer":"alice","signer_key_id":"key1","agent_run":null,"workload":"coder","input_view":"v1","output_view":"v2","second_input":null,"created":["rev1"],"undone":false,"git_sync":null}]}}"#;
    let op_log: OpLogData = parse_envelope("op", op_log_raw, "", Some(0)).expect("op log");
    assert_eq!(op_log.operations.len(), 1);
    assert_eq!(op_log.operations[0].op_id, "sha384:aaaa1111");
    assert_eq!(op_log.operations[0].workload.as_deref(), Some("coder"));

    let op_show_raw = r#"{"schema":"ordinality.cli.v1","command":"op show","ok":true,"data":{"op_id":"sha384:aaaa1111","position":3,"time":1700000000,"timestamp":"2026-01-01T00:00:00Z","op_type":"save","signer":"alice","signer_key_id":"key1","agent_run":null,"workload":null,"input_view":"v1","output_view":"v2","second_input":null,"created":["rev1"],"undone":false,"git_sync":null,"created_revisions":[{"change_id":"chg1","revision":"rev1","description":"add feature"}],"working_copy":{"before":"wc0","after":"wc1","changed":true},"branches":[{"name":"main","status":"moved","before":"rev0","after":"rev1"}]}}"#;
    let op_show: OpShowData = parse_envelope("op", op_show_raw, "", Some(0)).expect("op show");
    assert_eq!(op_show.entry.op_type, "save");
    assert_eq!(op_show.created_revisions.len(), 1);
    assert_eq!(op_show.created_revisions[0].description, "add feature");
    assert!(op_show.working_copy.changed);
    assert_eq!(op_show.branches.len(), 1);
    assert_eq!(op_show.branches[0].status, "moved");

    let op_restore_raw = r#"{"schema":"ordinality.cli.v1","command":"op restore","ok":true,"data":{"dry_run":true,"op_id":null,"target_op_id":"sha384:aaaa1111","target_op_type":"save","working_copy":"wc1","working_copy_changes":[{"action":"revert","path":"a.txt"}],"working_copy_summary":{"total":1,"revert":1,"remove":0,"restore":0},"branches":[{"name":"main","status":"moved","before":"rev2","after":"rev1"}]}}"#;
    let op_restore: OpRestoreData =
        parse_envelope("op", op_restore_raw, "", Some(0)).expect("op restore");
    assert!(op_restore.dry_run);
    assert_eq!(op_restore.target_op_id, "sha384:aaaa1111");
    assert_eq!(op_restore.working_copy_changes.len(), 1);
    assert_eq!(op_restore.branches.len(), 1);
}

#[test]
fn bounded_pipe_reader_enforces_limit() {
    let input = b"0123456789abcdef";
    let (ok_bytes, ok_trunc) = read_bounded(&input[..], 32).expect("read");
    assert_eq!(ok_bytes, input);
    assert!(!ok_trunc);

    let (trunc_bytes, truncated) = read_bounded(&input[..], 8).expect("read");
    assert_eq!(trunc_bytes, b"01234567");
    assert!(truncated);
}
