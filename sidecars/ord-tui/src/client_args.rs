//! Pure CLI argument builders for `ord --json` subprocess invocations.

use crate::client::SwitchOptions;

pub(crate) fn build_log_args(revset: Option<&str>, limit: usize) -> Vec<String> {
    let mut args = vec!["log".to_owned()];
    if let Some(expr) = revset.map(str::trim).filter(|s| !s.is_empty()) {
        args.push("-r".to_owned());
        args.push(expr.to_owned());
    } else {
        args.push("--all".to_owned());
    }
    args.push("-n".to_owned());
    args.push(limit.to_string());
    args
}

pub(crate) fn build_save_args(message: &str, dry_run: bool) -> Vec<String> {
    let mut args = vec![
        "save".to_owned(),
        "-m".to_owned(),
        message.to_owned(),
        "--non-interactive".to_owned(),
    ];
    if dry_run {
        args.push("--dry-run".to_owned());
    }
    args
}

pub(crate) fn build_describe_args(
    revision: Option<&str>,
    message: &str,
    dry_run: bool,
) -> Vec<String> {
    let mut args = vec!["describe".to_owned()];
    if let Some(rev) = revision {
        args.push("-r".to_owned());
        args.push(rev.to_owned());
    }
    args.push("-m".to_owned());
    args.push(message.to_owned());
    if dry_run {
        args.push("--dry-run".to_owned());
    }
    args
}

pub(crate) fn build_branch_create_args(name: &str, revision: Option<&str>) -> Vec<String> {
    let mut args = vec!["branch".to_owned(), "create".to_owned()];
    if let Some(rev) = revision {
        args.push("-r".to_owned());
        args.push(rev.to_owned());
    }
    args.push("--".to_owned());
    args.push(name.to_owned());
    args
}

pub(crate) fn build_branch_delete_args(name: &str) -> Vec<String> {
    vec![
        "branch".to_owned(),
        "delete".to_owned(),
        "--".to_owned(),
        name.to_owned(),
    ]
}

pub(crate) fn build_switch_args(target: &str, options: SwitchOptions) -> Vec<String> {
    let mut args = vec!["switch".to_owned(), "--non-interactive".to_owned()];
    if options.create {
        args.push("-c".to_owned());
    }
    if options.detach {
        args.push("--detach".to_owned());
    }
    if options.carry {
        args.push("--carry".to_owned());
    }
    if options.discard {
        args.push("--discard".to_owned());
    }
    if options.dry_run {
        args.push("--dry-run".to_owned());
    }
    args.push("--".to_owned());
    args.push(target.to_owned());
    args
}

pub(crate) fn build_restore_args(
    path: Option<&str>,
    from: Option<&str>,
    hunks: &[String],
    expected_tree: Option<&str>,
    dry_run: bool,
) -> Vec<String> {
    let mut args = vec!["restore".to_owned()];
    if let Some(rev) = from {
        args.push("--from".to_owned());
        args.push(rev.to_owned());
    }
    for hunk in hunks {
        args.push("--hunk".to_owned());
        args.push(hunk.clone());
    }
    if let Some(tree) = expected_tree.filter(|s| !s.is_empty()) {
        args.push("--expected-tree".to_owned());
        args.push(tree.to_owned());
    }
    if dry_run {
        args.push("--dry-run".to_owned());
    }
    if let Some(p) = path {
        args.push("--".to_owned());
        args.push(p.to_owned());
    }
    args
}

pub(crate) fn build_resolve_show_args(path: &str) -> Vec<String> {
    vec![
        "resolve".to_owned(),
        "--show".to_owned(),
        "--".to_owned(),
        path.to_owned(),
    ]
}

pub(crate) fn build_resolve_take_args(
    path: &str,
    side: &str,
    hunk: Option<usize>,
    dry_run: bool,
) -> Vec<String> {
    let mut args = vec!["resolve".to_owned(), "--take".to_owned(), side.to_owned()];
    if let Some(hunk_idx) = hunk {
        args.push("--hunk".to_owned());
        args.push(hunk_idx.to_string());
    }
    if dry_run {
        args.push("--dry-run".to_owned());
    }
    args.push("--".to_owned());
    args.push(path.to_owned());
    args
}

pub(crate) fn build_resolve_mark_resolved_args(path: &str, dry_run: bool) -> Vec<String> {
    let mut args = vec!["resolve".to_owned(), "--mark-resolved".to_owned()];
    if dry_run {
        args.push("--dry-run".to_owned());
    }
    args.push("--".to_owned());
    args.push(path.to_owned());
    args
}

pub(crate) fn build_squash_args(
    from: Option<&str>,
    into: Option<&str>,
    revision: Option<&str>,
    message: Option<&str>,
    hunks: &[String],
    expected_tree: Option<&str>,
    dry_run: bool,
) -> Vec<String> {
    let mut args = vec!["squash".to_owned()];
    if let Some(src) = from {
        args.push("--from".to_owned());
        args.push(src.to_owned());
    }
    if let Some(dst) = into {
        args.push("--into".to_owned());
        args.push(dst.to_owned());
    }
    if from.is_none()
        && into.is_none()
        && let Some(rev) = revision
    {
        args.push("-r".to_owned());
        args.push(rev.to_owned());
    }
    if let Some(msg) = message {
        args.push("-m".to_owned());
        args.push(msg.to_owned());
    }
    for hunk in hunks {
        args.push("--hunk".to_owned());
        args.push(hunk.clone());
    }
    if let Some(tree) = expected_tree.filter(|s| !s.is_empty()) {
        args.push("--expected-tree".to_owned());
        args.push(tree.to_owned());
    }
    if dry_run {
        args.push("--dry-run".to_owned());
    }
    args
}

pub(crate) fn build_rebase_args(
    destination: &str,
    revision: Option<&str>,
    dry_run: bool,
) -> Vec<String> {
    let mut args = vec!["rebase".to_owned()];
    if let Some(rev) = revision {
        args.push("-r".to_owned());
        args.push(rev.to_owned());
    }
    args.push("-d".to_owned());
    args.push(destination.to_owned());
    if dry_run {
        args.push("--dry-run".to_owned());
    }
    args
}

pub(crate) fn build_abandon_args(revision: &str, dry_run: bool) -> Vec<String> {
    let mut args = vec!["abandon".to_owned()];
    if dry_run {
        args.push("--dry-run".to_owned());
    }
    args.push("--".to_owned());
    args.push(revision.to_owned());
    args
}

pub(crate) fn build_undo_args(dry_run: bool) -> Vec<String> {
    let mut args = vec!["undo".to_owned()];
    if dry_run {
        args.push("--dry-run".to_owned());
    }
    args
}

pub(crate) fn build_redo_args(dry_run: bool) -> Vec<String> {
    let mut args = vec!["redo".to_owned()];
    if dry_run {
        args.push("--dry-run".to_owned());
    }
    args
}

pub(crate) fn build_op_log_args(limit: usize) -> Vec<String> {
    vec![
        "op".to_owned(),
        "log".to_owned(),
        "-n".to_owned(),
        limit.to_string(),
    ]
}

pub(crate) fn build_diff_args(revision: Option<&str>, path: Option<&str>) -> Vec<String> {
    let mut args = vec!["diff".to_owned()];
    if let Some(rev) = revision {
        args.push("-r".to_owned());
        args.push(rev.to_owned());
    }
    if let Some(p) = path {
        args.push("--".to_owned());
        args.push(p.to_owned());
    }
    args
}

pub(crate) fn build_diff_range_args(from: &str, to: &str, path: Option<&str>) -> Vec<String> {
    let mut args = vec![
        "diff".to_owned(),
        "--from".to_owned(),
        from.to_owned(),
        "--to".to_owned(),
        to.to_owned(),
    ];
    if let Some(p) = path {
        args.push("--".to_owned());
        args.push(p.to_owned());
    }
    args
}

pub(crate) fn build_op_show_args(op: &str) -> Vec<String> {
    vec![
        "op".to_owned(),
        "show".to_owned(),
        "--".to_owned(),
        op.to_owned(),
    ]
}

pub(crate) fn build_op_show_patch_args(op: &str) -> Vec<String> {
    vec![
        "op".to_owned(),
        "show".to_owned(),
        "--patch".to_owned(),
        "--".to_owned(),
        op.to_owned(),
    ]
}

pub(crate) fn build_op_diff_patch_args(from: &str, to: Option<&str>) -> Vec<String> {
    let mut args = vec![
        "op".to_owned(),
        "diff".to_owned(),
        "--patch".to_owned(),
        "--from".to_owned(),
        from.to_owned(),
    ];
    if let Some(end) = to {
        args.push("--to".to_owned());
        args.push(end.to_owned());
    }
    args
}

pub(crate) fn build_show_stat_args(revision: &str) -> Vec<String> {
    vec![
        "show".to_owned(),
        "--stat".to_owned(),
        "--".to_owned(),
        revision.to_owned(),
    ]
}

pub(crate) fn build_op_restore_args(op: &str, dry_run: bool) -> Vec<String> {
    let mut args = vec!["op".to_owned(), "restore".to_owned()];
    if dry_run {
        args.push("--dry-run".to_owned());
    } else {
        args.push("--yes".to_owned());
    }
    args.push("--".to_owned());
    args.push(op.to_owned());
    args
}
