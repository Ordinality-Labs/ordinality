"""Focused Playwright assertions for PR workbench focus preservation and GitLab parity."""

from __future__ import annotations

import unittest
from typing import Any


def assert_gitlab_parity_and_comments_focus(tc: unittest.TestCase, page: Any) -> None:
    """Assert GitHub defaults, GitLab label/command/announcement parity, and --unresolved focus fallback."""
    tc.assertEqual((page.locator("#pr-list-heading").text_content() or "").strip(), "Pull Requests")
    tc.assertEqual((page.locator("#pr-actions-heading").text_content() or "").strip(), "PR Actions & Stack")
    tc.assertEqual((page.locator("#pr-create-stack-heading").text_content() or "").strip(), "CREATE STACKED PR")
    tc.assertEqual((page.locator("#pr-merge-btn").text_content() or "").strip(), "Merge PR")
    tc.assertEqual(
        (page.locator("#pr-approve-btn").text_content() or "").strip(),
        "Approve (ord pr review 1786 --approve)",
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
    tc.assertEqual((page.locator("#pr-list-heading").text_content() or "").strip(), "Merge Requests")
    tc.assertEqual((page.locator("#pr-actions-heading").text_content() or "").strip(), "MR Actions & Stack")
    tc.assertEqual((page.locator("#pr-create-stack-heading").text_content() or "").strip(), "CREATE STACKED MR")
    tc.assertEqual((page.locator("#pr-merge-btn").text_content() or "").strip(), "Merge MR")
    tc.assertEqual(
        (page.locator("#pr-approve-btn").text_content() or "").strip(),
        "Approve (ord pr review 412 --approve --forge gitlab)",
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
    tc.assertIn(
        "Bounded leeway to 25s and re-verified receipt.",
        page.locator('[data-thread-replies="c-1786-1"]').text_content() or "",
    )
    page.locator('[data-toggle-comment-resolve="c-1786-1"]').click()
    tc.assertIn(
        "ord pr resolve-thread 1786 --thread c-1786-1 --dry-run",
        page.locator("#pr-cli-output-cmd").text_content() or "",
    )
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
    tc.assertIn('"thread_id": "c-1786-1"', cli_reply_out)
    tc.assertIn('"status": "ok"', cli_reply_out)
    tc.assertIn("CLI reply check", page.locator('[data-thread-replies="c-1786-1"]').text_content() or "")
    page.locator("#cli-command-input").fill("ord pr resolve-thread 1786 --thread c-1786-1 --dry-run")
    page.locator("#cli-run-btn").click()
    cli_resolve_out = page.locator("#cli-log-entries .cli-entry .cli-entry-out").first.text_content() or ""
    tc.assertIn('"resolved": true', cli_resolve_out)
    tc.assertEqual(
        (page.locator('[data-toggle-comment-resolve="c-1786-1"]').text_content() or "").strip(),
        "Reopen",
    )
    page.locator("#repo-selector").select_option("my-team/core-sdk@main")
