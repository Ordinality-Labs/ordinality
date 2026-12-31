"""Offline unit tests for scripts/automation/github_api.py and script wrappers."""

from __future__ import annotations

import io
import json
import unittest
import urllib.error
from email.message import Message
from typing import Any
from unittest import mock

try:
    from scripts.automation import (
        github_api,
        ruleset_drift_issue,
        ruleset_sync,
        storefront_audit,
        storefront_sync,
    )
except ModuleNotFoundError:
    import github_api  # type: ignore[no-redef]
    import ruleset_drift_issue  # type: ignore[no-redef]
    import ruleset_sync  # type: ignore[no-redef]
    import storefront_audit  # type: ignore[no-redef]
    import storefront_sync  # type: ignore[no-redef]


class CustomApiError(RuntimeError):
    """Custom exception class for testing github_api error wrapping."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class _FakeResponse:
    def __init__(
        self,
        body: str,
        headers: dict[str, str] | None = None,
    ) -> None:
        self._body = body.encode("utf-8")
        self.headers = Message()
        for key, value in (headers or {}).items():
            self.headers[key] = value

    def read(self) -> bytes:
        return self._body

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


def _make_http_error(
    url: str,
    code: int,
    reason: str,
    body: str,
) -> urllib.error.HTTPError:
    return urllib.error.HTTPError(
        url,
        code,
        reason,
        hdrs=Message(),
        fp=io.BytesIO(body.encode("utf-8")),
    )


class ExtractNextLinkTests(unittest.TestCase):
    def test_extracts_next_link_from_lowercase_and_mixed_case_headers(self) -> None:
        link = (
            '<https://api.github.com/items?page=1>; rel="prev", '
            '<https://api.github.com/items?page=3>; rel="next", '
            '<https://api.github.com/items?page=5>; rel="last"'
        )
        self.assertEqual(
            github_api.extract_next_link({"link": link}),
            "https://api.github.com/items?page=3",
        )
        self.assertEqual(
            github_api.extract_next_link({"Link": link}),
            "https://api.github.com/items?page=3",
        )
        self.assertEqual(
            github_api.extract_next_link({"LINK": link}),
            "https://api.github.com/items?page=3",
        )

    def test_returns_none_when_no_next_relation_present(self) -> None:
        self.assertIsNone(github_api.extract_next_link({}))
        self.assertIsNone(
            github_api.extract_next_link(
                {"link": '<https://api.github.com/items?page=1>; rel="prev"'}
            )
        )


class GithubApiRequestTests(unittest.TestCase):
    def test_headers_optional_auth_payload_and_lowercase_response_headers(self) -> None:
        captured: list[tuple[Any, int]] = []

        def fake_urlopen(request: Any, timeout: int = 0) -> _FakeResponse:
            captured.append((request, timeout))
            return _FakeResponse(
                json.dumps({"ok": True}),
                headers={"X-RateLimit-Remaining": "4999", "ETag": '"abc"'},
            )

        with mock.patch.object(github_api.urllib.request, "urlopen", side_effect=fake_urlopen):
            data, resp_headers = github_api.github_api_request_with_headers(
                "POST",
                "https://api.github.com/repos/org/repo/issues",
                token="ghp_secret",
                user_agent="test-agent",
                payload={"title": "Hello"},
                timeout=15,
            )

        self.assertEqual(data, {"ok": True})
        self.assertEqual(
            resp_headers,
            {"x-ratelimit-remaining": "4999", "etag": '"abc"'},
        )
        req, timeout = captured[0]
        self.assertEqual(timeout, 15)
        self.assertEqual(req.get_method(), "POST")
        headers_lower = {k.lower(): v for k, v in req.header_items()}
        self.assertEqual(headers_lower["accept"], "application/vnd.github+json")
        self.assertEqual(headers_lower["x-github-api-version"], "2022-11-28")
        self.assertEqual(headers_lower["user-agent"], "test-agent")
        self.assertEqual(headers_lower["authorization"], "Bearer ghp_secret")
        self.assertEqual(headers_lower["content-type"], "application/json")
        self.assertEqual(json.loads(req.data.decode("utf-8")), {"title": "Hello"})

    def test_omits_authorization_and_content_type_when_unauthenticated_without_payload(
        self,
    ) -> None:
        captured: list[Any] = []

        def fake_urlopen(request: Any, timeout: int = 0) -> _FakeResponse:
            captured.append(request)
            return _FakeResponse("[]")

        with mock.patch.object(github_api.urllib.request, "urlopen", side_effect=fake_urlopen):
            body = github_api.github_api_request(
                "GET",
                "https://api.github.com/repos/org/repo",
                token=None,
                user_agent="test-anon",
            )

        self.assertEqual(body, [])
        headers_lower = {k.lower(): v for k, v in captured[0].header_items()}
        self.assertNotIn("authorization", headers_lower)
        self.assertNotIn("content-type", headers_lower)
        self.assertIsNone(captured[0].data)

    def test_empty_body_returns_configured_empty_response(self) -> None:
        with mock.patch.object(
            github_api.urllib.request,
            "urlopen",
            return_value=_FakeResponse("   \n\t "),
        ):
            self.assertIsNone(
                github_api.github_api_request(
                    "DELETE",
                    "https://api.github.com/repos/org/repo/git/refs/heads/old",
                    token="tok",
                    user_agent="test-agent",
                    empty_response=None,
                )
            )
            self.assertEqual(
                github_api.github_api_request(
                    "PATCH",
                    "https://api.github.com/repos/org/repo/issues/1",
                    token="tok",
                    user_agent="test-agent",
                    empty_response={},
                ),
                {},
            )

    def test_http_error_parses_json_message_and_plain_text_fallback(self) -> None:
        url = "https://api.github.com/repos/org/repo"

        # JSON with "message"
        with mock.patch.object(
            github_api.urllib.request,
            "urlopen",
            side_effect=_make_http_error(
                url, 404, "Not Found", json.dumps({"message": "Repository not found"})
            ),
        ):
            with self.assertRaises(CustomApiError) as ctx:
                github_api.github_api_request(
                    "GET",
                    url,
                    token="tok",
                    user_agent="test-agent",
                    error_cls=CustomApiError,
                )
        self.assertEqual(
            str(ctx.exception),
            f"GitHub API GET {url} failed with HTTP 404: Repository not found",
        )

        # JSON without "message" falls back to raw JSON body
        raw_json = json.dumps({"error": "rate_limited"})
        with mock.patch.object(
            github_api.urllib.request,
            "urlopen",
            side_effect=_make_http_error(url, 429, "Too Many Requests", raw_json),
        ):
            with self.assertRaises(CustomApiError) as ctx:
                github_api.github_api_request(
                    "GET",
                    url,
                    token="tok",
                    user_agent="test-agent",
                    error_cls=CustomApiError,
                )
        self.assertIn(raw_json, str(ctx.exception))

        # Plain text non-JSON falls back to exc.reason
        with mock.patch.object(
            github_api.urllib.request,
            "urlopen",
            side_effect=_make_http_error(url, 502, "Bad Gateway", "<html>502</html>"),
        ):
            with self.assertRaises(CustomApiError) as ctx:
                github_api.github_api_request(
                    "GET",
                    url,
                    token="tok",
                    user_agent="test-agent",
                    error_cls=CustomApiError,
                )
        self.assertEqual(
            str(ctx.exception),
            f"GitHub API GET {url} failed with HTTP 502: Bad Gateway",
        )

    def test_url_error_wraps_in_error_cls(self) -> None:
        url = "https://api.github.com/repos/org/repo"
        with mock.patch.object(
            github_api.urllib.request,
            "urlopen",
            side_effect=urllib.error.URLError("connection reset"),
        ):
            with self.assertRaises(CustomApiError) as ctx:
                github_api.github_api_request(
                    "GET",
                    url,
                    token="tok",
                    user_agent="test-agent",
                    error_cls=CustomApiError,
                )
        self.assertEqual(
            str(ctx.exception),
            f"GitHub API GET {url} network error: connection reset",
        )

    def test_custom_http_error_factory_receives_http_error_and_message(self) -> None:
        url = "https://api.github.com/repos/org/repo/pages"
        with mock.patch.object(
            github_api.urllib.request,
            "urlopen",
            side_effect=_make_http_error(
                url, 404, "Not Found", json.dumps({"message": "Not Found"})
            ),
        ):
            with self.assertRaises(CustomApiError) as ctx:
                github_api.github_api_request(
                    "GET",
                    url,
                    token="tok",
                    user_agent="test-agent",
                    error_cls=CustomApiError,
                    http_error_factory=lambda exc, msg: CustomApiError(
                        msg, status_code=exc.code
                    ),
                )
        self.assertEqual(ctx.exception.status_code, 404)
        self.assertIn("HTTP 404: Not Found", str(ctx.exception))


class GithubApiPaginationTests(unittest.TestCase):
    def test_follows_link_next_pages_and_respects_max_pages(self) -> None:
        responses = [
            _FakeResponse(
                json.dumps([{"id": 1}]),
                headers={"Link": '<https://api.github.com/items?page=2>; rel="next"'},
            ),
            _FakeResponse(
                json.dumps([{"id": 2}]),
                headers={"Link": '<https://api.github.com/items?page=3>; rel="next"'},
            ),
            _FakeResponse(json.dumps([{"id": 3}])),
        ]
        with mock.patch.object(
            github_api.urllib.request, "urlopen", side_effect=responses
        ) as mock_open:
            items = github_api.github_api_get_paginated(
                "https://api.github.com/items?page=1",
                token="tok",
                user_agent="test-agent",
                max_pages=2,
            )

        self.assertEqual(items, [{"id": 1}, {"id": 2}])
        self.assertEqual(mock_open.call_count, 2)

    def test_require_list_flag_controls_non_list_response_handling(self) -> None:
        with mock.patch.object(
            github_api.urllib.request,
            "urlopen",
            return_value=_FakeResponse(json.dumps({"not": "a list"})),
        ):
            self.assertEqual(
                github_api.github_api_get_paginated(
                    "https://api.github.com/items",
                    token="tok",
                    user_agent="test-agent",
                    require_list=False,
                    error_cls=CustomApiError,
                ),
                [],
            )

        with mock.patch.object(
            github_api.urllib.request,
            "urlopen",
            return_value=_FakeResponse(json.dumps({"not": "a list"})),
        ):
            with self.assertRaises(CustomApiError) as ctx:
                github_api.github_api_get_paginated(
                    "https://api.github.com/items",
                    token="tok",
                    user_agent="test-agent",
                    require_list=True,
                    error_cls=CustomApiError,
                )
        self.assertIn("Expected list response", str(ctx.exception))


class WrapperDelegationTests(unittest.TestCase):
    def test_ruleset_drift_issue_wrappers_preserve_empty_body_and_error_type(self) -> None:
        with mock.patch.object(
            github_api.urllib.request, "urlopen", return_value=_FakeResponse("")
        ):
            self.assertEqual(
                ruleset_drift_issue.github_api_request(
                    "PATCH",
                    "https://api.github.com/repos/org/repo/issues/1",
                    token="tok",
                ),
                {},
            )

        with mock.patch.object(
            github_api.urllib.request,
            "urlopen",
            side_effect=urllib.error.URLError("offline"),
        ):
            with self.assertRaises(ruleset_drift_issue.RulesetDriftIssueError):
                ruleset_drift_issue.github_api_get_paginated(
                    "https://api.github.com/repos/org/repo/issues",
                    token="tok",
                )

    def test_storefront_audit_paginated_uses_module_level_get_json_seam(self) -> None:
        pages = [
            ([{"name": "main"}], {"link": '<https://api.github.com/b?page=2>; rel="next"'}),
            ([{"name": "dev"}], {}),
        ]
        with mock.patch.object(
            storefront_audit, "github_api_get_json", side_effect=pages
        ) as mock_get:
            items = storefront_audit.github_api_get_paginated(
                "https://api.github.com/b?page=1",
                token=None,
            )

        self.assertEqual(items, [{"name": "main"}, {"name": "dev"}])
        self.assertEqual(mock_get.call_count, 2)

    def test_storefront_sync_preserves_none_empty_body_and_404_status_code(self) -> None:
        with mock.patch.object(
            github_api.urllib.request, "urlopen", return_value=_FakeResponse("")
        ):
            self.assertIsNone(
                storefront_sync.github_api_request(
                    "DELETE",
                    "https://api.github.com/repos/org/repo/git/refs/heads/old",
                    token="tok",
                )
            )

        pages_url = "https://api.github.com/repos/org/repo/pages"
        with mock.patch.object(
            github_api.urllib.request,
            "urlopen",
            side_effect=_make_http_error(
                pages_url, 404, "Not Found", json.dumps({"message": "Not Found"})
            ),
        ):
            self.assertIsNone(
                storefront_sync.fetch_pages_config(
                    "https://api.github.com",
                    "org/repo",
                    token="tok",
                )
            )

    def test_ruleset_sync_preserves_permission_hints_on_401_403_404_only(self) -> None:
        url = "https://api.github.com/repos/org/repo/rulesets/123"
        for code in (401, 403, 404):
            with mock.patch.object(
                github_api.urllib.request,
                "urlopen",
                side_effect=_make_http_error(
                    url, code, "Forbidden", json.dumps({"message": "Forbidden"})
                ),
            ):
                with self.assertRaises(ruleset_sync.RulesetApiError) as ctx:
                    ruleset_sync.github_ruleset_request(
                        "GET",
                        repo="org/repo",
                        ruleset_id=123,
                        token="tok",
                    )
            self.assertIn("administration: read", str(ctx.exception))

        with mock.patch.object(
            github_api.urllib.request,
            "urlopen",
            side_effect=_make_http_error(
                url, 403, "Forbidden", json.dumps({"message": "Forbidden"})
            ),
        ):
            with self.assertRaises(ruleset_sync.RulesetApiError) as ctx:
                ruleset_sync.github_ruleset_request(
                    "PUT",
                    repo="org/repo",
                    ruleset_id=123,
                    token="tok",
                    payload={"name": "main"},
                )
        self.assertIn("administration: write", str(ctx.exception))

        with mock.patch.object(
            github_api.urllib.request,
            "urlopen",
            side_effect=_make_http_error(
                url, 500, "Internal Server Error", json.dumps({"message": "Boom"})
            ),
        ):
            with self.assertRaises(ruleset_sync.RulesetApiError) as ctx:
                ruleset_sync.github_ruleset_request(
                    "GET",
                    repo="org/repo",
                    ruleset_id=123,
                    token="tok",
                )
        self.assertNotIn("administration:", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
