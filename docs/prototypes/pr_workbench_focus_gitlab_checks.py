"""Focused Playwright assertions for PR workbench focus preservation and GitLab parity."""

from __future__ import annotations

import json
import unittest
from typing import Any


def _parse_pr_output_envelope(tc: unittest.TestCase, raw: str, expected_cmd: str) -> dict[str, Any]:
    """Strip leading '$ ...' line if present and assert canonical ordinality.cli.v1 envelope."""
    text = raw.strip()
    if text.startswith("$ "):
        text = text.split("\n", 1)[1].strip()
    obj = json.loads(text)
    tc.assertEqual(obj.get("schema"), "ordinality.cli.v1", obj)
    tc.assertEqual(obj.get("command"), expected_cmd, obj)
    tc.assertIs(obj.get("ok"), True, obj)
    tc.assertIsInstance(obj.get("data"), dict, obj)
    return obj["data"]


def assert_gitlab_parity_and_comments_focus(tc: unittest.TestCase, page: Any) -> None:
    """Assert GitHub defaults, GitLab label/command/announcement parity, and --unresolved focus fallback."""
    tc.assertEqual((page.locator("#pr-list-heading").text_content() or "").strip(), "Pull Requests")
    tc.assertEqual((page.locator("#pr-actions-heading").text_content() or "").strip(), "PR Actions & Stack")
    tc.assertEqual((page.locator("#pr-create-stack-heading").text_content() or "").strip(), "CREATE STACKED PR")
    tc.assertEqual((page.locator("#pr-merge-btn").text_content() or "").strip(), "Merge PR")
    tc.assertEqual(
        (page.locator("#pr-approve-btn").text_content() or "").strip(),
        "Approve PR #1786",
    )
    tc.assertEqual(
        (page.locator("#pr-approve-btn").get_attribute("title") or "").strip(),
        "ord pr review 1786 --approve",
    )

    # Switch forge to GitLab while an inline composer is open; focus must stay on forge button.
    page.locator('#pr-diff-lines .pr-line-comment-btn[data-comment-idx="0"]').click()
    tc.assertEqual(page.evaluate("document.activeElement && document.activeElement.id"), "pr-inline-input-0")
    page.locator("#pr-forge-gitlab-btn").click()
    tc.assertEqual(
        page.evaluate("document.activeElement && document.activeElement.id"),
        "pr-forge-gitlab-btn",
        "Switching forge while inline composer is open must not steal focus",
    )
    tc.assertEqual(page.locator("#pr-forge-gitlab-btn").get_attribute("aria-pressed"), "true")
    tc.assertIn("MR !412", page.locator("#pr-detail-title").text_content() or "")
    tc.assertIn("ord pr list --forge gitlab", page.locator("#pr-cli-output-cmd").text_content() or "")
    list_data = _parse_pr_output_envelope(tc, page.locator("#pr-cli-output-pre").text_content() or "", "pr list")
    tc.assertEqual(list_data.get("forge"), "gitlab")
    tc.assertEqual(list_data.get("state"), "open")
    tc.assertEqual((page.locator("#pr-list-heading").text_content() or "").strip(), "Merge Requests")
    tc.assertEqual((page.locator("#pr-actions-heading").text_content() or "").strip(), "MR Actions & Stack")
    tc.assertEqual((page.locator("#pr-create-stack-heading").text_content() or "").strip(), "CREATE STACKED MR")
    tc.assertEqual((page.locator("#pr-merge-btn").text_content() or "").strip(), "Merge MR")
    tc.assertEqual(
        (page.locator("#pr-approve-btn").text_content() or "").strip(),
        "Approve MR !412",
    )
    tc.assertEqual(
        (page.locator("#pr-approve-btn").get_attribute("title") or "").strip(),
        "ord pr review 412 --approve --forge gitlab",
    )

    # Verify GitLab review comments announcements, post-comment CLI command, and --unresolved focus fallback.
    page.locator("#pr-comments-btn").click()
    page.wait_for_function(
        "() => (document.getElementById('ord-live-status')?.textContent || '').includes('MR !412')"
    )
    load_announcement = page.locator("#ord-live-status").text_content() or ""
    tc.assertIn("MR !412", load_announcement)
    tc.assertNotIn("#412", load_announcement)
    page.locator("#pr-comments-input").fill("Verify GitLab MR proof digest")
    page.locator("#pr-comments-submit-btn").click()
    tc.assertEqual(
        (page.locator("#pr-cli-output-cmd").text_content() or "").strip(),
        'ord pr review 412 --comment --body "Verify GitLab MR proof digest" --forge gitlab',
    )
    page.wait_for_function(
        "() => (document.getElementById('ord-live-status')?.textContent || '').includes('Posted review comment on MR !412.')"
    )
    post_announcement = page.locator("#ord-live-status").text_content() or ""
    tc.assertIn("Posted review comment on MR !412.", post_announcement)
    tc.assertNotIn("#412", post_announcement)

    page.locator("#pr-comments-unresolved-cb").check()
    resolve_btns = page.locator("#pr-comments-list [data-toggle-comment-resolve]")
    tc.assertEqual(resolve_btns.count(), 2)
    second_cid = resolve_btns.nth(1).get_attribute("data-toggle-comment-resolve")
    resolve_btns.first.click()
    tc.assertEqual(
        page.evaluate("document.activeElement && document.activeElement.getAttribute('data-toggle-comment-resolve')"),
        second_cid,
        "Resolving an unresolved comment under --unresolved must focus the next resolve button",
    )
    page.locator("#pr-comments-list [data-toggle-comment-resolve]").first.click()
    tc.assertEqual(page.locator("#pr-comments-list [data-toggle-comment-resolve]").count(), 0)
    tc.assertEqual(
        page.evaluate("document.activeElement && document.activeElement.id"),
        "pr-comments-input",
        "Resolving the last unresolved comment under --unresolved must focus #pr-comments-input",
    )
    page.locator("#pr-comments-btn").click()

    # Verify unknown pr subcommand error lists comments.
    page.evaluate("window.OrdPrWorkbench.executeCommand('ord pr unknown-sub')")
    unknown_out = page.locator("#pr-cli-output-pre").text_content() or ""
    tc.assertIn('unknown pr subcommand "unknown-sub"', unknown_out)
    tc.assertIn("comments", unknown_out)


def assert_repo_switch_inline_and_title_edit_focus(tc: unittest.TestCase, page: Any) -> None:
    """Assert focus stability across repo switch, inline diff comments, and title edits."""
    # Switch repository while edit form is open; focus must stay on #repo-selector.
    page.locator("#pr-edit-btn").click()
    tc.assertEqual(page.evaluate("document.activeElement && document.activeElement.id"), "pr-edit-title-input")
    page.locator("#repo-selector").focus()
    page.locator("#repo-selector").select_option("my-team/core-sdk@main")
    tc.assertEqual(
        page.evaluate("document.activeElement && document.activeElement.id"),
        "repo-selector",
        "Switching repository while edit form is open must not steal focus",
    )
    tc.assertEqual((page.locator("#pr-list-heading").text_content() or "").strip(), "Pull Requests")
    tc.assertEqual((page.locator("#pr-merge-btn").text_content() or "").strip(), "Merge PR")


def assert_inline_comment_focus_flows(tc: unittest.TestCase, page: Any) -> None:
    """Assert inline diff composer focus on open, toggle close, cancel, and submit."""
    comment_btn_3 = page.locator('#pr-diff-lines .pr-line-comment-btn[data-comment-idx="3"]')
    comment_btn_3.click()
    tc.assertEqual(page.evaluate("document.activeElement && document.activeElement.id"), "pr-inline-input-3")
    comment_btn_3.click()
    tc.assertEqual(
        page.evaluate("document.activeElement && document.activeElement.getAttribute('data-comment-idx')"),
        "3",
        "Toggling inline composer closed must keep focus on .pr-line-comment-btn[data-comment-idx='3']",
    )
    comment_btn_3.click()
    tc.assertEqual(page.evaluate("document.activeElement && document.activeElement.id"), "pr-inline-input-3")
    page.locator("#pr-diff-lines .pr-inline-cancel-btn").click()
    tc.assertEqual(
        page.evaluate("document.activeElement && document.activeElement.getAttribute('data-comment-idx')"),
        "3",
        "Canceling inline composer must return focus to .pr-line-comment-btn[data-comment-idx='3']",
    )
    comment_btn_3.click()
    page.locator("#pr-inline-input-3").fill("Verify slice bounds on empty chunk")
    page.locator(".pr-inline-submit-btn").click()
    tc.assertEqual(
        page.evaluate("document.activeElement && document.activeElement.getAttribute('data-comment-idx')"),
        "3",
        "Submitting inline composer must return focus to .pr-line-comment-btn[data-comment-idx='3']",
    )


def assert_title_edit_focus_flows(tc: unittest.TestCase, page: Any) -> None:
    """Assert title edit cancel and submit both return focus to #pr-edit-btn."""
    page.locator("#pr-edit-btn").click()
    tc.assertEqual(page.evaluate("document.activeElement && document.activeElement.id"), "pr-edit-title-input")
    page.locator("#pr-edit-cancel-btn").click()
    tc.assertEqual(
        page.evaluate("document.activeElement && document.activeElement.id"),
        "pr-edit-btn",
        "Canceling title edit must return focus to #pr-edit-btn",
    )
    page.locator("#pr-edit-btn").click()
    page.locator("#pr-edit-title-input").fill("Zero-copy proof stream parser v2")
    page.locator("#pr-edit-save-btn").click()
    tc.assertEqual(
        page.evaluate("document.activeElement && document.activeElement.id"),
        "pr-edit-btn",
        "Submitting title edit must return focus to #pr-edit-btn",
    )


def assert_thread_reply_and_resolve_cli_flows(tc: unittest.TestCase, page: Any) -> None:
    """Assert inline thread Reply, Resolve/Reopen, and CLI drawer replay for ord pr reply / resolve-thread."""
    page.locator("#repo-selector").select_option("my-team/app-repo@main")
    page.locator('.nav-tab[data-view="pr-workbench"]').click()
    page.wait_for_selector("#view-pr-workbench.is-active")
    page.locator("#pr-comments-btn").click()
    page.locator('[data-toggle-comment-reply="c-1786-1"]').click()
    page.locator("#pr-reply-input-c-1786-1").fill("Bounded leeway to 25s and re-verified receipt.")
    page.locator('[data-send-reply="c-1786-1"]').click()
    tc.assertIn(
        'ord pr reply 1786 --thread c-1786-1 --body "Bounded leeway to 25s and re-verified receipt." --dry-run',
        page.locator("#pr-cli-output-cmd").text_content() or "",
    )
    ui_reply_data = _parse_pr_output_envelope(tc, page.locator("#pr-cli-output-pre").text_content() or "", "pr reply")
    tc.assertEqual(ui_reply_data.get("thread_id"), "c-1786-1")
    tc.assertIs(ui_reply_data.get("dry_run"), True)
    tc.assertIsInstance(ui_reply_data.get("command"), list)
    tc.assertGreater(len(ui_reply_data["command"]), 0)
    for forbidden in ("body", "status", "replies_count"):
        tc.assertNotIn(forbidden, ui_reply_data)
    tc.assertIn(
        "Bounded leeway to 25s and re-verified receipt.",
        page.locator('[data-thread-replies="c-1786-1"]').text_content() or "",
    )
    page.locator('[data-toggle-comment-resolve="c-1786-1"]').click()
    tc.assertIn(
        "ord pr resolve-thread 1786 --thread c-1786-1 --dry-run",
        page.locator("#pr-cli-output-cmd").text_content() or "",
    )
    ui_resolve_data = _parse_pr_output_envelope(
        tc, page.locator("#pr-cli-output-pre").text_content() or "", "pr resolve-thread"
    )
    tc.assertIs(ui_resolve_data.get("resolved"), True)
    tc.assertIs(ui_resolve_data.get("dry_run"), True)
    tc.assertIsInstance(ui_resolve_data.get("command"), list)
    tc.assertNotIn("status", ui_resolve_data)
    tc.assertEqual(
        (page.locator('[data-toggle-comment-resolve="c-1786-1"]').text_content() or "").strip(),
        "Reopen",
    )
    page.locator('[data-toggle-comment-resolve="c-1786-1"]').click()
    tc.assertIn(
        "ord pr resolve-thread 1786 --thread c-1786-1 --undo --dry-run",
        page.locator("#pr-cli-output-cmd").text_content() or "",
    )
    tc.assertEqual(
        (page.locator('[data-toggle-comment-resolve="c-1786-1"]').text_content() or "").strip(),
        "Resolve",
    )
    page.locator("#cli-command-input").fill(
        'ord pr reply 1786 --thread c-1786-1 --body "CLI reply check" --dry-run'
    )
    page.locator("#cli-run-btn").click()
    cli_reply_out = page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
    cli_reply_data = _parse_pr_output_envelope(tc, cli_reply_out, "pr reply")
    tc.assertEqual(cli_reply_data.get("thread_id"), "c-1786-1")
    tc.assertIs(cli_reply_data.get("dry_run"), True)
    tc.assertIsInstance(cli_reply_data.get("command"), list)
    tc.assertGreater(len(cli_reply_data["command"]), 0)
    for forbidden in ("body", "status", "replies_count"):
        tc.assertNotIn(forbidden, cli_reply_data)
    tc.assertIn("CLI reply check", page.locator('[data-thread-replies="c-1786-1"]').text_content() or "")
    page.locator("#cli-command-input").fill('ord pr reply 1786 --thread c-1786-1 --body "Live reply check"')
    page.locator("#cli-run-btn").click()
    cli_live_reply = _parse_pr_output_envelope(
        tc, page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or "", "pr reply"
    )
    tc.assertIs(cli_live_reply.get("dry_run"), False)
    tc.assertNotIn("command", cli_live_reply)
    page.locator("#cli-command-input").fill("ord pr resolve-thread 1786 --thread c-1786-1 --dry-run")
    page.locator("#cli-run-btn").click()
    cli_resolve_out = page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
    cli_resolve_data = _parse_pr_output_envelope(tc, cli_resolve_out, "pr resolve-thread")
    tc.assertIs(cli_resolve_data.get("resolved"), True)
    tc.assertIs(cli_resolve_data.get("dry_run"), True)
    tc.assertIsInstance(cli_resolve_data.get("command"), list)
    tc.assertNotIn("status", cli_resolve_data)
    tc.assertEqual(
        (page.locator('[data-toggle-comment-resolve="c-1786-1"]').text_content() or "").strip(),
        "Reopen",
    )
    page.locator("#repo-selector").select_option("my-team/core-sdk@main")


def assert_typed_pr_envelope_schemas(tc: unittest.TestCase, page: Any) -> None:
    """Assert canonical Rust JSON schemas for pr list, create, check, sync, and checks in PR Workbench."""
    forbidden_top = ("cli", "count", "planned_requests", "stack_size", "verdict", "base", "objects_written")

    # 1. ord pr list
    page.evaluate("window.OrdPrWorkbench.executeCommand('ord pr list')")
    list_data = _parse_pr_output_envelope(tc, page.locator("#pr-cli-output-pre").text_content() or "", "pr list")
    for k in ("forge", "repo", "state", "requests"):
        tc.assertIn(k, list_data)
    for bad in forbidden_top:
        tc.assertNotIn(bad, list_data)
    tc.assertGreater(len(list_data["requests"]), 0)
    for k in ("number", "title", "state", "author", "base_ref", "head_ref", "head_oid", "url"):
        tc.assertIn(k, list_data["requests"][0])
    for bad in ("branch", "base", "stack", "proof_verified"):
        tc.assertNotIn(bad, list_data["requests"][0])

    # 2. ord pr create
    page.evaluate("window.OrdPrWorkbench.executeCommand('ord pr create --stack --draft --attach-proof')")
    create_data = _parse_pr_output_envelope(tc, page.locator("#pr-cli-output-pre").text_content() or "", "pr create")
    for k in ("forge", "repo", "dry_run", "stack", "pushed_branches", "requests", "warnings"):
        tc.assertIn(k, create_data)
    for bad in forbidden_top + ("attach_proof", "proof_bundle"):
        tc.assertNotIn(bad, create_data)
    tc.assertGreater(len(create_data["requests"]), 0)
    for k in ("action", "number", "head_ref", "base_ref", "title", "url", "draft", "reviewers", "proof_digest", "provenance_attached"):
        tc.assertIn(k, create_data["requests"][0])

    # 3. ord pr check
    page.evaluate("window.OrdPrWorkbench.executeCommand('ord pr check --stack')")
    check_data = _parse_pr_output_envelope(tc, page.locator("#pr-cli-output-pre").text_content() or "", "pr check")
    for k in ("status", "ready", "stack", "advisory_note", "verification", "warnings", "working_copy_conflicts", "reasons", "branches"):
        tc.assertIn(k, check_data)
    for bad in forbidden_top + ("repo", "read_only"):
        tc.assertNotIn(bad, check_data)
    tc.assertGreater(len(check_data["branches"]), 0)
    for k in ("head_ref", "base_ref", "status", "reasons", "branch_conflicts", "provenance", "rehearsal", "range_diff", "proof"):
        tc.assertIn(k, check_data["branches"][0])
    for bad in ("verdict", "branch", "rehearsal_clean", "proof_verified"):
        tc.assertNotIn(bad, check_data["branches"][0])

    # 4. ord pr sync
    page.evaluate("window.OrdPrWorkbench.executeCommand('ord pr sync --dry-run')")
    sync_data = _parse_pr_output_envelope(tc, page.locator("#pr-cli-output-pre").text_content() or "", "pr sync")
    for k in ("forge", "repo", "remote", "trunk", "dry_run", "push", "refresh_provenance", "stack_branches", "pruned_branches", "rebased_branches", "pushed_branches", "retargeted", "refreshed_descriptions"):
        tc.assertIn(k, sync_data)
    for bad in forbidden_top:
        tc.assertNotIn(bad, sync_data)

    # 5. ord pr checks
    page.evaluate("window.OrdPrWorkbench.executeCommand('ord pr checks 204')")
    checks_data = _parse_pr_output_envelope(tc, page.locator("#pr-cli-output-pre").text_content() or "", "pr checks")
    for k in ("forge", "repo", "number", "summary", "checks"):
        tc.assertIn(k, checks_data)
    for bad in forbidden_top + ("watched", "timed_out", "polls"):
        tc.assertNotIn(bad, checks_data)
    for k in ("summary", "total", "pass", "fail", "pending", "skipping", "cancel"):
        tc.assertIn(k, checks_data["summary"])
    tc.assertGreater(len(checks_data["checks"]), 0)
    for k in ("name", "state", "bucket", "url", "job_id", "run_id"):
        tc.assertIn(k, checks_data["checks"][0])