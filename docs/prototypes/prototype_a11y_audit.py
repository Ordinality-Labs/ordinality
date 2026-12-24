"""Icon ligature and brand wordmark accessibility audit helpers for Ordinality prototypes."""

from __future__ import annotations

from html.parser import HTMLParser
from pathlib import Path

PROTOTYPE_DIR = Path(__file__).resolve().parent

_VOID_HTML_TAGS = frozenset(
    {
        "area",
        "base",
        "br",
        "col",
        "embed",
        "hr",
        "img",
        "input",
        "link",
        "meta",
        "param",
        "source",
        "track",
        "wbr",
    }
)


class _IconAndWordmarkA11yParser(HTMLParser):
    """Detect unhidden Material Symbols ligatures and truncated 'rdinality' wordmarks."""

    def __init__(self, rel_name: str) -> None:
        super().__init__(convert_charrefs=True)
        self.rel_name = rel_name
        self.errors: list[str] = []
        self._stack: list[dict[str, object]] = []

    def _check_icon_tag(self, attr_map: dict[str, str], line_no: int) -> None:
        classes = set(attr_map.get("class", "").split())
        if "material-symbols-outlined" not in classes:
            return
        aria_hidden = attr_map.get("aria-hidden", "").strip().lower() == "true"
        semantic_img = (
            attr_map.get("role", "").strip().lower() == "img"
            and bool(attr_map.get("aria-label", "").strip())
        )
        if not aria_hidden and not semantic_img:
            self.errors.append(
                f"{self.rel_name}:{line_no}: decorative .material-symbols-outlined "
                'icon missing aria-hidden="true"'
            )

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        attr_map = {key.lower(): (value or "") for key, value in attrs}
        line_no = self.getpos()[0]
        self._check_icon_tag(attr_map, line_no)
        if tag_lower not in _VOID_HTML_TAGS:
            self._stack.append(
                {
                    "tag": tag_lower,
                    "line": line_no,
                    "attrs": attr_map,
                    "text_parts": [],
                    "has_sr_only_ordinality": False,
                    "rdinality_lines": [],
                }
            )

    def handle_startendtag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attr_map = {key.lower(): (value or "") for key, value in attrs}
        self._check_icon_tag(attr_map, self.getpos()[0])

    def handle_data(self, data: str) -> None:
        if self._stack:
            text_parts = self._stack[-1]["text_parts"]
            assert isinstance(text_parts, list)
            text_parts.append(data)

    def handle_endtag(self, tag: str) -> None:
        tag_lower = tag.lower()
        idx: int | None = None
        for i in range(len(self._stack) - 1, -1, -1):
            if self._stack[i]["tag"] == tag_lower:
                idx = i
                break
        if idx is None:
            return
        while len(self._stack) > idx:
            self._finalize_frame(self._stack.pop())

    def finish(self) -> None:
        while self._stack:
            self._finalize_frame(self._stack.pop())

    def _finalize_frame(self, frame: dict[str, object]) -> None:
        text_parts = frame["text_parts"]
        attrs = frame["attrs"]
        rdinality_lines = frame["rdinality_lines"]
        assert isinstance(text_parts, list)
        assert isinstance(attrs, dict)
        assert isinstance(rdinality_lines, list)

        text = "".join(text_parts).strip()
        classes = set(str(attrs.get("class", "")).split())
        parent = self._stack[-1] if self._stack else None

        if frame["tag"] == "span":
            if "sr-only" in classes and text == "Ordinality" and parent is not None:
                parent["has_sr_only_ordinality"] = True
            if text.lower() == "rdinality":
                line_no = frame["line"]
                if str(attrs.get("aria-hidden", "")).strip().lower() != "true":
                    self.errors.append(
                        f"{self.rel_name}:{line_no}: visual 'rdinality' span "
                        'missing aria-hidden="true"'
                    )
                if parent is not None:
                    parent_rd_lines = parent["rdinality_lines"]
                    assert isinstance(parent_rd_lines, list)
                    parent_rd_lines.append(line_no)
                else:
                    self.errors.append(
                        f"{self.rel_name}:{line_no}: 'rdinality' wordmark "
                        'missing <span class="sr-only">Ordinality</span>'
                    )

        if rdinality_lines and not frame["has_sr_only_ordinality"]:
            for rd_line in rdinality_lines:
                self.errors.append(
                    f"{self.rel_name}:{rd_line}: 'rdinality' wordmark "
                    'missing <span class="sr-only">Ordinality</span>'
                )


def audit_html_icon_and_wordmark_a11y(rel_name: str, text: str) -> list[str]:
    """Audit a single HTML document for unhidden icon ligatures and truncated wordmarks."""
    parser = _IconAndWordmarkA11yParser(rel_name)
    parser.feed(text)
    parser.close()
    parser.finish()
    return parser.errors


def audit_prototype_html_a11y(prototype_dir: Path = PROTOTYPE_DIR) -> list[str]:
    """Audit all prototype HTML files for icon ligature and brand wordmark accessibility."""
    errors: list[str] = []
    for html_path in sorted(prototype_dir.rglob("*.html")):
        rel_name = html_path.relative_to(prototype_dir).as_posix()
        text = html_path.read_text(encoding="utf-8")
        errors.extend(audit_html_icon_and_wordmark_a11y(rel_name, text))
    return errors
