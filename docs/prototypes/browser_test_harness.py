"""Shared stdlib-only HTTP server and layout assertion helpers for prototype browser tests."""

from __future__ import annotations

from collections.abc import Iterator
from contextlib import contextmanager
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading
from typing import Any

PROTOTYPES_DIR = Path(__file__).resolve().parent


class QuietHandler(SimpleHTTPRequestHandler):
    """HTTP request handler that suppresses per-request stderr logs."""

    def log_message(self, format: str, *args: object) -> None:
        return


@contextmanager
def serve_prototypes(
    directory: Path = PROTOTYPES_DIR,
    host: str = "127.0.0.1",
) -> Iterator[int]:
    """Serve static prototype files on an ephemeral local port with clean teardown."""
    handler = partial(QuietHandler, directory=str(directory))
    server = ThreadingHTTPServer((host, 0), handler)
    port = int(server.server_address[1])
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield port
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5.0)


def assert_no_horizontal_overflow(
    page: Any,
    label: str,
    *,
    max_overflow_px: int = 1,
) -> None:
    """Assert that document horizontal overflow does not exceed `max_overflow_px`."""
    metrics = page.evaluate(
        """() => {
            const doc = document.documentElement;
            return {
                scrollWidth: doc.scrollWidth,
                clientWidth: doc.clientWidth,
                docOverflow: doc.scrollWidth - doc.clientWidth,
            };
        }"""
    )
    assert metrics["docOverflow"] <= max_overflow_px, (
        f"{label}: document horizontal overflow exceeds {max_overflow_px}px: {metrics}"
    )
