#!/usr/bin/env python3
"""Shared append-only JSONL tailing helpers for S1 adapters (Phase B).

These are the exact primitives `s1_claude.py` proved out, lifted so the
JSONL-family adapters (codex, acp-run, copilot, grok, ...) share one
implementation instead of drifting copies:

- `iter_records` yields complete lines only — a record without its terminating
  newline is still being written and is picked up on the next pass, so a
  half-flushed line never gets hashed as if it were final;
- `parse_locator` reads the committed byte offset back out of a checkpoint's
  `<begin>:<end>#<n>` locator;
- `fingerprint_prefix` hashes the already-consumed prefix (capped) so a
  rewritten or truncated source is detected instead of silently re-read.

Adapters still own their own record mapping, source-uri derivation and
allow-lists; only the byte mechanics live here.
"""
from __future__ import annotations

import hashlib
import io
import os
import stat
from pathlib import Path
from typing import Iterator

FINGERPRINT_BYTES = 4096
_MAX_LINE_BYTES = 16 * 1024 * 1024


def _open_regular_rb(path: Path) -> io.BufferedReader:
    """Open a regular file for binary reading without blocking on FIFOs."""
    if not isinstance(path, (str, os.PathLike)):
        raise ValueError("path must be a string or PathLike")
    raw = os.fspath(path)
    if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
        raise ValueError("path must be a non-empty string without NUL bytes")
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(raw, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("path is not a regular file")
        return os.fdopen(fd, "rb")
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise


def iter_records(path: Path, start: int) -> Iterator[tuple[int, int, bytes]]:
    """Yield (start_offset, end_offset, raw_line) for complete records only.

    A line without a trailing newline is still being written; we stop there and
    pick it up on the next pass rather than ingesting a half record.
    """
    if not isinstance(start, int) or isinstance(start, bool) or start < 0:
        raise ValueError("start must be a non-negative integer")
    with _open_regular_rb(path) as handle:
        handle.seek(start)
        offset = start
        while True:
            line = handle.readline(_MAX_LINE_BYTES + 1)
            if not line:
                return
            if len(line) > _MAX_LINE_BYTES:
                raise ValueError(f"JSONL record exceeds {_MAX_LINE_BYTES} bytes")
            if not line.endswith(b"\n"):
                return  # incomplete tail; do not commit
            end = offset + len(line)
            if line.strip():
                yield offset, end, line
            offset = end


def parse_locator(locator: str | None) -> int:
    """Byte offset just past the last committed record, or 0."""
    if not isinstance(locator, str) or not locator:
        return 0
    if any(ord(c) < 32 or ord(c) == 127 for c in locator):
        return 0
    span = locator.split("#", 1)[0]
    begin_s, sep, end_s = span.partition(":")
    if sep != ":" or not (end_s.isascii() and end_s.isdigit()):
        return 0
    if begin_s and not (begin_s.isascii() and begin_s.isdigit()):
        return 0
    try:
        end = int(end_s)
        if begin_s and int(begin_s) > end:
            return 0
    except ValueError:
        return 0
    return end


def fingerprint_prefix(path: Path, upto: int) -> str:
    """Hash of the prefix we have already consumed, capped for cost.

    The invariant this protects is precise: *the bytes we already ingested must
    not have changed*. Hashing a fixed-size window instead would be wrong on a
    short file, where a normal append rewrites the window and every append
    would look like a truncation.

    `upto` is the committed byte offset, so verification recomputes over
    exactly the same span that produced the stored value. Once the file is
    longer than the cap the value stops moving and stays a cheap constant.
    """
    if not isinstance(upto, int) or isinstance(upto, bool):
        raise ValueError("upto must be an integer")
    window = min(upto, FINGERPRINT_BYTES)
    if window <= 0:
        return ""
    with _open_regular_rb(path) as handle:
        return hashlib.sha256(handle.read(window)).hexdigest()
