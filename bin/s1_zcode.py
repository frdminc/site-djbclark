#!/usr/bin/env python3
"""S1 adapter for zcode's opencode-shaped SQLite history database.

This deliberately reuses the OpenCode reader and its strict session/message/
part table and column allow-list. Only the source path and stable producer id
differ; credentials/configuration and rollout/artifact siblings are never read.
"""

from __future__ import annotations

import argparse
import json
import os
import sqlite3
import sys
from pathlib import Path
from typing import Any

_BIN_DIR = str(Path(__file__).resolve().parent)
if _BIN_DIR not in sys.path:
    sys.path.insert(0, _BIN_DIR)

from s1_evidence import EvidenceStore  # noqa: E402
from s1_opencode import sink as _sqlite_sink  # noqa: E402

PRODUCER = "zcode"


def _default_source_db() -> Path:
    try:
        return Path.home() / ".zcode" / "cli" / "db" / "db.sqlite"
    except RuntimeError:
        return Path(".zcode") / "cli" / "db" / "db.sqlite"


SOURCE_DB = _default_source_db()


def _clean_text(value: object) -> str:
    cleaned = "".join(
        " " if ord(ch) < 32 or ord(ch) == 127 else ch for ch in str(value)
    )
    return " ".join(cleaned.split())


def _validate_path_arg(value: object, label: str) -> Path:
    if not isinstance(value, (str, os.PathLike)):
        raise ValueError(f"{label} must be a path string or PathLike")
    try:
        raw = os.fspath(value)
    except TypeError as exc:
        raise ValueError(f"{label} must be a text path") from exc
    if not isinstance(raw, str):
        raise ValueError(f"{label} must be a text path, not {type(raw).__name__}")
    if not raw.strip():
        raise ValueError(f"{label} must not be empty or whitespace-only")
    if "\x00" in raw:
        raise ValueError(f"{label} must not contain NUL bytes")
    return Path(raw)


def _validate_limit(limit: object) -> int | None:
    if limit is None:
        return None
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
        raise ValueError("limit must be a non-negative integer")
    return limit


def sink(
    store: EvidenceStore, source_db: str | Path = SOURCE_DB, **kwargs: Any
) -> dict[str, int]:
    """Delegate to the shared SQLite reader with zcode's distinct identity."""
    source_path = _validate_path_arg(source_db, "source_db")
    if "limit" in kwargs:
        kwargs["limit"] = _validate_limit(kwargs["limit"])
    return _sqlite_sink(store, source_path, producer=PRODUCER, **kwargs)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Ingest zcode SQLite history into S1")
    parser.add_argument("--db", default=None, help="S1 database")
    parser.add_argument("--cas", default=None, help="S1 content-addressed store")
    parser.add_argument(
        "--source-db", default=str(SOURCE_DB), help="zcode history database"
    )
    sub = parser.add_subparsers(dest="command", required=True)
    command = sub.add_parser("sink", help="ingest allow-listed history rows, resuming")
    command.add_argument("--dry-run", action="store_true")
    command.add_argument("--limit", type=int, default=None)
    args = parser.parse_args(argv)

    try:
        source_path = _validate_path_arg(args.source_db, "--source-db")
        kwargs: dict[str, Any] = {}
        if args.db is not None:
            kwargs["db_path"] = _validate_path_arg(args.db, "--db")
        if args.cas is not None:
            kwargs["cas_root"] = _validate_path_arg(args.cas, "--cas")
        limit = _validate_limit(args.limit)
    except ValueError as exc:
        print(f"s1-zcode: {_clean_text(exc)}", file=sys.stderr)
        return 2

    store: EvidenceStore | None = None
    try:
        store = EvidenceStore(**kwargs)
        result = sink(store, source_path, dry_run=args.dry_run, limit=limit)
        print(
            json.dumps(
                {"dry_run": args.dry_run, **result}, indent=2, allow_nan=False
            )
        )
        return 1 if result.get("failed", 0) else 0
    except KeyboardInterrupt:
        return 130
    except (OSError, sqlite3.Error, ValueError) as exc:
        print(f"s1-zcode: {_clean_text(exc)}", file=sys.stderr)
        return 1
    finally:
        if store is not None:
            store.close()


if __name__ == "__main__":
    raise SystemExit(main())
