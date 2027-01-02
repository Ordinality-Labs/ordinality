use std::io;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{EntryKind, Tree, TreeEntry};
use pqvcs_kernel::object::Blob;
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel_test_support::CountingStore;

use super::{confirm_tree_transition_with_terminal, TreeTransitionConfirm};
use crate::commands::RunContext;
use crate::error::CliError;
use crate::term::Presentation;

struct PanicReader;

impl io::Read for PanicReader {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        panic!("stdin must not be read when non-interactive or --yes");
    }
}

impl io::BufRead for PanicReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        panic!("stdin must not be read when non-interactive or --yes");
    }

    fn consume(&mut self, _amt: usize) {}
}

fn build_two_trees() -> (MemoryStore, ObjectId, ObjectId, ObjectId, ObjectId) {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let put_blob = |content: &[u8]| {
        store
            .put(
                &Blob {
                    content: content.to_vec(),
                }
                .encode()
                .unwrap(),
            )
            .unwrap()
    };
    let untouched_blob = put_blob(b"untouched\n");
    let untouched_dir = store
        .put(
            &Tree::new(vec![TreeEntry {
                name: b"keep.txt".to_vec(),
                kind: EntryKind::File,
                target: untouched_blob.clone(),
            }])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();

    let from_blob = put_blob(b"before\n");
    let to_blob = put_blob(b"after\n");

    let from_tree = store
        .put(
            &Tree::new(vec![
                TreeEntry {
                    name: b"a.txt".to_vec(),
                    kind: EntryKind::File,
                    target: from_blob,
                },
                TreeEntry {
                    name: b"sibling".to_vec(),
                    kind: EntryKind::Directory,
                    target: untouched_dir.clone(),
                },
            ])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();

    let to_tree = store
        .put(
            &Tree::new(vec![
                TreeEntry {
                    name: b"a.txt".to_vec(),
                    kind: EntryKind::File,
                    target: to_blob,
                },
                TreeEntry {
                    name: b"sibling".to_vec(),
                    kind: EntryKind::Directory,
                    target: untouched_dir.clone(),
                },
            ])
            .unwrap()
            .encode()
            .unwrap(),
        )
        .unwrap();

    (store, from_tree, to_tree, untouched_dir, untouched_blob)
}

fn sample_req<'a>(
    store: &'a dyn ObjectStore,
    from: &'a ObjectId,
    to: &'a ObjectId,
    yes: bool,
) -> TreeTransitionConfirm<'a> {
    TreeTransitionConfirm {
        store,
        header: "would restore operation abcdef12 (save)",
        from,
        to,
        branches: &[],
        show_branch_deltas: false,
        show_stat: false,
        show_patch: false,
        yes,
        prompt: "Restore this operation?",
        decline_message: "not restoring; no changes applied",
    }
}

#[test]
fn non_interactive_and_json_require_yes_without_reading_stdin() {
    let mut env = crate::env::EnvGuard::new();
    env.remove(pqvcs_cli_runtime::run_context::NON_INTERACTIVE_VAR);
    env.remove(pqvcs_cli_core::keys::AGENT_RUN_VAR);
    env.remove(pqvcs_cli_core::keys::AGENT_KEY_VAR);

    let (store, from, to, _, _) = build_two_trees();
    let req = sample_req(&store, &from, &to, false);
    let base_ctx = RunContext::without_directory(Presentation::plain());

    // 1. Non-TTY returns NeedsYes.
    let mut out = Vec::new();
    let err =
        confirm_tree_transition_with_terminal(&base_ctx, &req, false, &mut PanicReader, &mut out)
            .unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");
    assert!(out.is_empty());

    // 2. --json returns NeedsYes even when is_terminal = true.
    let err = confirm_tree_transition_with_terminal(
        &base_ctx.clone().with_json(true),
        &req,
        true,
        &mut PanicReader,
        &mut out,
    )
    .unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");
    assert!(out.is_empty());

    // 3. --non-interactive returns NeedsYes.
    let err = confirm_tree_transition_with_terminal(
        &base_ctx.clone().with_non_interactive(true),
        &req,
        true,
        &mut PanicReader,
        &mut out,
    )
    .unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");
    assert!(out.is_empty());

    // 4. ORD_NON_INTERACTIVE=1 returns NeedsYes.
    env.set(pqvcs_cli_runtime::run_context::NON_INTERACTIVE_VAR, "1");
    let err =
        confirm_tree_transition_with_terminal(&base_ctx, &req, true, &mut PanicReader, &mut out)
            .unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");
    env.remove(pqvcs_cli_runtime::run_context::NON_INTERACTIVE_VAR);

    // 5. Active agent run returns NeedsYes.
    let agent_ctx = base_ctx.clone().with_agent_credentials(
        pqvcs_cli_core::keys::AgentCredentials::from_str_pair("00112233", "secret-key"),
    );
    let err =
        confirm_tree_transition_with_terminal(&agent_ctx, &req, true, &mut PanicReader, &mut out)
            .unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");

    // 6. --yes bypasses all non-interactive guards without writing a preview.
    let yes_req = sample_req(&store, &from, &to, true);
    assert!(confirm_tree_transition_with_terminal(
        &base_ctx.with_json(true).with_non_interactive(true),
        &yes_req,
        false,
        &mut PanicReader,
        &mut out,
    )
    .unwrap());
    assert!(out.is_empty());
}

#[test]
fn interactive_loops_on_stat_and_diff_accepts_declines_and_skips_untouched_subtrees() {
    let mut env = crate::env::EnvGuard::new();
    env.remove(pqvcs_cli_runtime::run_context::NON_INTERACTIVE_VAR);
    env.remove(pqvcs_cli_core::keys::AGENT_RUN_VAR);
    env.remove(pqvcs_cli_core::keys::AGENT_KEY_VAR);

    let (inner, from, to, untouched_dir, untouched_blob) = build_two_trees();
    let store = CountingStore::new(&inner);
    let req = sample_req(&store, &from, &to, false);
    let ctx = RunContext::without_directory(Presentation::plain());

    // Inspect stat ('s'), inspect diff ('d'), then accept ('y').
    let mut input = io::Cursor::new(b"s\nd\ny\n".to_vec());
    let mut out = Vec::new();
    let accepted =
        confirm_tree_transition_with_terminal(&ctx, &req, true, &mut input, &mut out).unwrap();
    assert!(accepted);
    let text = String::from_utf8(out).unwrap();
    assert!(
        text.contains("would restore operation abcdef12 (save)"),
        "{text}"
    );
    assert!(text.contains("revert a.txt"), "{text}");
    assert!(text.contains("Restore this operation? [y/N/d/s]"), "{text}");
    assert!(
        text.contains("1 file changed, 1 insertion(+), 1 deletion(-)"),
        "{text}"
    );
    assert!(text.contains("-before"), "{text}");
    assert!(text.contains("+after"), "{text}");
    assert!(
        !store.get_ids().contains(&untouched_dir),
        "untouched sibling directory must never be decoded during preview or confirmation"
    );
    assert!(
        !store.get_ids().contains(&untouched_blob),
        "untouched sibling blob must never be read during preview or confirmation"
    );

    // Decline with 'n'.
    let mut input = io::Cursor::new(b"n\n".to_vec());
    let mut out = Vec::new();
    let declined =
        confirm_tree_transition_with_terminal(&ctx, &req, true, &mut input, &mut out).unwrap();
    assert!(!declined);
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("not restoring; no changes applied"), "{text}");

    // Decline on EOF.
    let mut input = io::Cursor::new(Vec::new());
    let mut out = Vec::new();
    let eof_declined =
        confirm_tree_transition_with_terminal(&ctx, &req, true, &mut input, &mut out).unwrap();
    assert!(!eof_declined);
    let text = String::from_utf8(out).unwrap();
    assert!(text.contains("not restoring; no changes applied"), "{text}");
}
