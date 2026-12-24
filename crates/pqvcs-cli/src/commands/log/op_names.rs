//! Human-readable names for operation types shown in `ord log --ops`.

use pqvcs_kernel::record::op_type;

/// What an Operation type is called in listings.
pub(crate) fn type_name(t: u64) -> String {
    match t {
        op_type::INIT => "init",
        op_type::SNAPSHOT => "snapshot",
        op_type::SAVE => "save",
        op_type::UNDO => "undo",
        op_type::RESTORE => "restore",
        op_type::RUN_START => "run start",
        op_type::RUN_END => "run end",
        op_type::UNDO_RUN => "undo run",
        op_type::RESCUE => "rescue",
        op_type::RUN_CLOSED => "run closed",
        op_type::GIT_IMPORT => "git import",
        op_type::GIT_EXPORT => "git export",
        op_type::REBASE => "rebase",
        op_type::MERGE => "merge",
        op_type::DUPLICATE => "duplicate",
        op_type::TAG => "tag",
        op_type::OP_RESTORE => "op restore",
        op_type::UNDO_SELECTIVE => "undo selective",
        op_type::WORKSPACE => "workspace",
        op_type::BRANCH => "branch",
        op_type::SWITCH => "switch",
        op_type::STASH_PUSH => "stash push",
        op_type::STASH_POP => "stash pop",
        op_type::STASH_DROP => "stash drop",
        other => return format!("type {other}"),
    }
    .to_owned()
}
