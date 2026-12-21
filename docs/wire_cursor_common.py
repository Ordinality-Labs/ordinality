#!/usr/bin/env python3
"""Shared stdlib-only base wire cursor, offset error, and SHA-384 digest helpers.

This module contains only generic byte-cursor, error-offset, and SHA-384
primitives so domain readers (such as ``docs/m7/roster_transition_reader.py``
and ``docs/m8/independent_reader.py``) remain independent of wire-format
decoders and Rust implementations.
"""

from __future__ import annotations

import hashlib


class OffsetError(Exception):
    """Wire-format refusal carrying a kind, field name, and decisive byte offset."""

    def __init__(self, kind: str, field: str, offset: int):
        super().__init__(f"{kind} at {field} byte {offset}")
        self.kind = kind
        self.field = field
        self.offset = offset


class ByteCursor:
    """Base byte cursor tracking a buffer, current position, and base offset."""

    def __init__(self, data: bytes, base: int = 0):
        self.data = data
        self.pos = 0
        self.base = base


def sha384_digest(data: bytes) -> bytes:
    """Return the raw 48-byte SHA-384 digest of ``data``."""
    return hashlib.sha384(data).digest()
