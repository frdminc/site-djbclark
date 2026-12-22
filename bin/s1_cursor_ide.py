#!/usr/bin/env python3
"""Read-only Cursor IDE ``state.vscdb`` adapter for S1.

The adapter scans only Cursor's global, profile and workspace
``globalStorage/state.vscdb`` files. It reads ``cursorDiskKV`` values only for
verified conversation/composer prefixes and reads ``ItemTable`` values only
for the exact chat-history keys in ``ITEM_CHAT_KEYS``. All other values,
including Cursor and extension credentials, are never selected. A workspace's
sibling ``workspace.json`` is captured as a separate small file event.

SQLite is opened with ``mode=ro`` (never ``immutable=1``), allowing live WAL
rows to be read without a checkpoint or source write. Every selected row is a
deterministic typed-JSON envelope; TEXT and BLOB values retain their storage
type and round-trip bytes, and the SHA-256 in the locator makes in-place edits
new append-only events. A digest is streamed per table for checkpointing. A separate file stamp
skips SQLite reads for unchanged databases and WALs outside the race window. JSON text fields are projected through a bounded generic walk;
protobuf-looking binary uses the schema-agnostic extractor shared with the
Antigravity adapter. Projection failures never discard the raw row.

Usage: ``s1_cursor_ide.py [--db PATH] [--cas PATH] scan [--kind KIND]``.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import signal
import sqlite3
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))

import s1_agy as agy
from s1_evidence import EvidenceStore, SourceMutated, now_iso

PRODUCER = "cursor-ide"
ADAPTER_VERSION = "cursor-ide-v1"
FORMAT = "s1-cursor-ide-row-v1"
DEFAULT_CHECKPOINT_EVERY = 100
SIGTERM_EXIT_CODE = 143
STORE_ROOT = Path.home() / "Library" / "Application Support" / "Cursor" / "User"
DEFAULT_ROOTS = {
    "global": STORE_ROOT / "globalStorage" / "state.vscdb",
    "profile": STORE_ROOT / "profiles",
    "workspace": STORE_ROOT / "workspaceStorage",
}
TABLES = ("cursorDiskKV", "ItemTable")
CURSOR_KV_PREFIXES = (
    "agentKv:blob:",
    "bubbleId:",
    "composerData:",
    "checkpointId:",
    "composerDraft:",
)
# Exact, observed chat history keys only. Do not broaden this to substring
# matches: ItemTable also contains auth, extension, workspace and app state.
ITEM_CHAT_KEYS = frozenset({"aiService.prompts", "aiService.generations"})
SENSITIVE_ITEM_NAME = re.compile(
    r"auth|token|secret|key|credential|account|email|login", re.IGNORECASE
)
HASH_NOISE = re.compile(r"^(?:[0-9a-f]{32,}|[0-9a-f-]{36})$", re.IGNORECASE)
B64_NOISE = re.compile(r"^[A-Za-z0-9_+/=-]{48,}$")
MAX_JSON_BYTES = 64 * 1024 * 1024
MAX_JSON_DEPTH = 16
MAX_JSON_NODES = 100_000
MAX_PROJECTION_CHARS = 12_000
MAX_TEXT_PER_VALUE = 12_000
KEY_QUERY_BATCH = 500
NOISE_FIELD = re.compile(
    r"(?:^|[_-])(sha(?:1|256)?|hash|base64|checksum)(?:$|[_-])", re.IGNORECASE
)


def _positive_int(raw: str) -> int:
    try:
        value = int(raw)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("must be a positive integer") from exc
    if value <= 0:
        raise argparse.ArgumentTypeError("must be a positive integer")
    return value


def _validate_checkpoint_every(value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError("checkpoint_every must be a positive integer")
    return value


def _should_stop(should_stop: Callable[[], bool] | None) -> bool:
    return bool(should_stop is not None and should_stop())


@dataclass(frozen=True)
class DatabaseSource:
    kind: str
    identifier: str
    db_path: Path
    workspace_json: Path | None = None

    @property
    def db_kind(self) -> str:
        return self.kind if self.kind == "global" else f"{self.kind}:{self.identifier}"

    @property
    def source_uri(self) -> str:
        return f"cursor-ide://{quote(self.db_kind, safe='-._:')}"


def discover_sources(
    roots: dict[str, Path] | None = None, kind: str | None = None
) -> list[DatabaseSource]:
    """Discover only the fixed global/profile/workspace database locations."""
    roots = DEFAULT_ROOTS if roots is None else roots
    selected = (kind,) if kind else ("global", "profile", "workspace")
    out: list[DatabaseSource] = []
    for source_kind in selected:
        root = roots[source_kind]
        if source_kind == "global":
            if root.exists() or root.is_symlink():
                out.append(DatabaseSource("global", "global", root))
            continue
        if root.is_symlink() or not root.is_dir():
            continue
        for directory in sorted(root.iterdir()):
            if (
                directory.is_symlink()
                or not directory.is_dir()
                or not re.fullmatch(r"[A-Za-z0-9_.-]+", directory.name)
            ):
                continue
            if source_kind == "profile":
                db_path = directory / "globalStorage" / "state.vscdb"
                workspace_json = None
            else:
                db_path = directory / "state.vscdb"
                workspace_json = directory / "workspace.json"
            if db_path.exists() or db_path.is_symlink():
                out.append(
                    DatabaseSource(source_kind, directory.name, db_path, workspace_json)
                )
    return out


def _readonly_connection(path: Path) -> sqlite3.Connection:
    """Open a source DB read-only while leaving SQLite's WAL behavior intact."""
    con = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=2)
    con.row_factory = sqlite3.Row
    try:
        con.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone()
    except sqlite3.Error:
        con.close()
        raise
    return con


def _checked_db_path(source: DatabaseSource) -> Path:
    """Refuse symlinks/sidecars and accept only a discovered state.vscdb."""
    path = source.db_path
    if (
        path.name != "state.vscdb"
        or path.is_symlink()
        or not path.is_file()
        or path.parent.is_symlink()
    ):
        raise PermissionError("state.vscdb is outside the Cursor IDE allow-list")
    for suffix in ("-wal", "-shm"):
        if path.with_name(path.name + suffix).is_symlink():
            raise PermissionError("SQLite sidecar is a symlink")
    try:
        resolved = path.resolve(strict=True)
        if source.kind == "global":
            expected = DEFAULT_ROOTS["global"].resolve(strict=True)
            if resolved != expected:
                raise PermissionError("global database resolved outside its fixed path")
        else:
            resolved.relative_to(path.parent.resolve(strict=True))
    except (OSError, ValueError) as exc:
        raise PermissionError(
            "database resolved outside its allow-listed root"
        ) from exc
    return path


def open_database_readonly(source: DatabaseSource) -> sqlite3.Connection:
    return _readonly_connection(_checked_db_path(source))


def _allowed_key(table: str, key: str) -> bool:
    if table == "cursorDiskKV":
        return key.startswith(CURSOR_KV_PREFIXES)
    if table == "ItemTable":
        return key in ITEM_CHAT_KEYS and not SENSITIVE_ITEM_NAME.search(key)
    return False


def _row_hash(key_bytes: bytes, value_type: str, value_bytes: bytes | None) -> str:
    """Hash exact key, SQLite storage class and value bytes using framed parts."""
    digest = hashlib.sha256(b"s1-cursor-ide-source-row-v1\0")
    for part in (key_bytes, value_type.encode("ascii"), value_bytes or b""):
        digest.update(len(part).to_bytes(8, "big"))
        digest.update(part)
    return digest.hexdigest()


def _tagged_value(value_type: str, raw: bytes | None) -> dict[str, Any]:
    if value_type == "null":
        return agy._tag_value(None)
    data = raw or b""
    if value_type == "blob":
        return agy._tag_value(data)
    if value_type == "text":
        try:
            return agy._tag_value(data.decode("utf-8"))
        except UnicodeDecodeError:
            return {
                "type": "text-bytes",
                "base64": base64.b64encode(data).decode("ascii"),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
    raise ValueError(f"unexpected SQLite value type {value_type!r}")


def _untagged_value(tagged: dict[str, Any]) -> Any:
    tag = tagged["type"]
    if tag == "null":
        return None
    if tag == "integer":
        return int(tagged["value"])
    if tag == "real":
        return float.fromhex(tagged["value"])
    if tag == "text":
        return str(tagged["value"])
    if tag in {"blob", "text-bytes"}:
        raw = base64.b64decode(tagged["base64"], validate=True)
        if hashlib.sha256(raw).hexdigest() != tagged["sha256"]:
            raise ValueError("Cursor row value hash mismatch")
        return raw
    raise ValueError(f"unknown Cursor SQLite value tag {tag!r}")


def encode_row(
    db_kind: str,
    table: str,
    key_bytes: bytes,
    value_type: str,
    value_bytes: bytes | None,
    search_text: str,
) -> bytes:
    """Encode the selected key/value pair in a deterministic agy-style envelope."""
    key = key_bytes.decode("utf-8")
    return agy._json_bytes(
        {
            "format": FORMAT,
            "database": db_kind,
            "table": table,
            "row": [
                ["key", agy._tag_value(key)],
                ["value", _tagged_value(value_type, value_bytes)],
            ],
            "_s1_search_text": search_text[:MAX_PROJECTION_CHARS],
        }
    )


def decode_row(raw: bytes) -> tuple[str, str, str, Any]:
    """Decode one row envelope; TEXT returns str, BLOB returns exact bytes."""
    envelope = json.loads(raw.decode("utf-8"))
    if envelope.get("format") != FORMAT:
        raise ValueError("unsupported Cursor IDE row encoding")
    values = {name: _untagged_value(value) for name, value in envelope["row"]}
    return (
        str(envelope["database"]),
        str(envelope["table"]),
        str(values["key"]),
        values["value"],
    )


def _json_projection(raw: bytes) -> tuple[bool, str]:
    if len(raw) > MAX_JSON_BYTES:
        return False, ""
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        return False, ""
    pieces: list[str] = []
    visited = 0
    projected_chars = 0

    def walk(node: Any, *, depth: int, field_name: str = "") -> None:
        nonlocal visited, projected_chars
        if (
            depth > MAX_JSON_DEPTH
            or visited >= MAX_JSON_NODES
            or projected_chars >= MAX_PROJECTION_CHARS
        ):
            return
        visited += 1
        if isinstance(node, dict):
            for name, child in node.items():
                name = str(name)
                if NOISE_FIELD.search(name):
                    continue
                walk(child, depth=depth + 1, field_name=name)
                if projected_chars >= MAX_PROJECTION_CHARS:
                    break
        elif isinstance(node, list):
            for child in node:
                walk(child, depth=depth + 1, field_name=field_name)
                if projected_chars >= MAX_PROJECTION_CHARS:
                    break
        elif isinstance(node, str):
            text = node.strip()
            if len(text) < 3 or HASH_NOISE.fullmatch(text):
                return
            if B64_NOISE.fullmatch(text) and (
                any(char.isdigit() for char in text) or "+" in text or "/" in text
            ):
                return
            if not any(char.isalpha() for char in text):
                return
            text = text[:MAX_TEXT_PER_VALUE]
            pieces.append(text)
            projected_chars += len(text)

    walk(value, depth=0)
    return True, "\n".join(pieces)[:MAX_PROJECTION_CHARS]


def extract_search_text(value_type: str, raw: bytes | None) -> tuple[str, str]:
    """Return (projection, extraction kind); never raises for source payloads."""
    if value_type == "null" or not raw:
        return "", "empty"
    data = raw
    try:
        parsed, text = _json_projection(data)
        if parsed:
            return text, "json"
        if value_type == "text":
            decoded = data.decode("utf-8")
            visible = sum(char.isprintable() or char in "\r\n\t" for char in decoded)
            if decoded and visible / len(decoded) >= 0.9:
                return decoded.strip()[:MAX_PROJECTION_CHARS], "text"
        protobuf_ok, strings = agy.extract_protobuf_text(data)
        if protobuf_ok:
            return "\n".join(strings)[:MAX_PROJECTION_CHARS], "protobuf"
        return "", "unparsed"
    except Exception:  # noqa: BLE001 - raw bytes must survive extraction failures
        return "", "unparsed"


def _table_checkpoint_uri(source: DatabaseSource, table: str) -> str:
    return f"{source.source_uri}#table={table}"


def _record_gap(
    store: EvidenceStore,
    uri: str,
    reason: str,
    *,
    from_locator: str | None = None,
    to_locator: str | None = None,
    dry_run: bool = False,
) -> int:
    if dry_run:
        return 0
    found = store.db.execute(
        "SELECT 1 FROM ingest_gap WHERE producer=? AND source_uri=? AND reason=? "
        "AND from_locator IS ? AND to_locator IS ? LIMIT 1",
        (PRODUCER, uri, reason, from_locator, to_locator),
    ).fetchone()
    if found:
        return 0
    store.record_gap(
        PRODUCER, uri, reason, from_locator=from_locator, to_locator=to_locator
    )
    return 1


def _put_event(
    store: EvidenceStore,
    source: DatabaseSource,
    locator: str,
    raw: bytes,
    *,
    event_type: str,
    batch: str,
    dry_run: bool,
    media_type: str = "application/json",
    content_encoding: str = "utf-8",
) -> bool:
    if dry_run:
        return False
    _, created = store.put_event(
        producer=PRODUCER,
        source_uri=source.source_uri,
        source_locator=locator,
        raw=raw,
        ts_utc=now_iso(),
        ts_source="ingest",
        role="system",
        event_type=event_type,
        origin="derived",
        producer_session_id=source.identifier,
        scope=PRODUCER,
        ingest_batch=batch,
        content_encoding=content_encoding,
        media_type=media_type,
        sensitivity="sensitive",
        producer_version=ADAPTER_VERSION,
    )
    return created


def _get_previous(
    store: EvidenceStore, source: DatabaseSource, table: str
) -> dict[str, Any]:
    checkpoint = store.checkpoint(PRODUCER, _table_checkpoint_uri(source, table))
    if checkpoint is None:
        return {}
    try:
        loaded = json.loads(checkpoint["source_fingerprint"])
    except (TypeError, ValueError):
        return {}
    return loaded if isinstance(loaded, dict) else {}


def _read_key_names(con: sqlite3.Connection, table: str) -> list[str]:
    """Read names only; the value query below is strictly key-allow-listed."""
    return [
        str(row[0]) for row in con.execute(f'SELECT key FROM "{table}" ORDER BY key')
    ]


def _selected_value_rows(con: sqlite3.Connection, table: str, names: list[str]):
    """Fetch allow-listed values in small IN-clause batches below SQLite limits."""
    for offset in range(0, len(names), KEY_QUERY_BATCH):
        chunk = names[offset : offset + KEY_QUERY_BATCH]
        placeholders = ",".join("?" for _ in chunk)
        yield from con.execute(
            f"SELECT CAST(key AS BLOB) AS key_bytes, typeof(value) AS value_type, "
            f'CAST(value AS BLOB) AS value_bytes FROM "{table}" '
            f"WHERE key IN ({placeholders}) ORDER BY key",
            chunk,
        )


def _scan_table(
    store: EvidenceStore,
    source: DatabaseSource,
    con: sqlite3.Connection,
    table: str,
    *,
    batch: str,
    dry_run: bool,
    result: dict[str, Any],
    checkpoint_every: int = DEFAULT_CHECKPOINT_EVERY,
    should_stop: Callable[[], bool] | None = None,
) -> bool:
    _validate_checkpoint_every(checkpoint_every)
    if _should_stop(should_stop):
        result["interrupted"] = True
        return True
    all_names = _read_key_names(con, table)
    names = [key for key in all_names if _allowed_key(table, key)]
    key_digest = hashlib.sha256(b"s1-cursor-ide-key-names-v1\0")
    for key in all_names:
        encoded_key = key.encode("utf-8")
        key_digest.update(len(encoded_key).to_bytes(8, "big"))
        key_digest.update(encoded_key)
    previous = {} if dry_run else _get_previous(store, source, table)
    existing = set()
    if not dry_run:
        existing = {
            str(row[0])
            for row in store.db.execute(
                "SELECT source_locator FROM event WHERE producer=? AND source_uri=?",
                (PRODUCER, source.source_uri),
            )
        }
    checkpoint_uri = _table_checkpoint_uri(source, table)
    digest = hashlib.sha256()
    max_key = ""
    row_count = 0
    committed_count = 0
    committed_max_key = ""
    last_row_hash = ""
    unsaved = 0
    table_incomplete = False
    interrupted = False

    def flush_partial_checkpoint() -> None:
        nonlocal unsaved
        if dry_run or table_incomplete or unsaved <= 0 or committed_count <= 0:
            return
        partial_fingerprint = json.dumps(
            {
                "count": committed_count,
                "key_count": len(all_names),
                "max_key": committed_max_key,
                "partial": True,
                "row_sha256": last_row_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        store.set_checkpoint(
            PRODUCER,
            checkpoint_uri,
            source_fingerprint=partial_fingerprint,
            committed_locator=f"partial={committed_count}/{len(names)};max={committed_max_key}",
            adapter_version=ADAPTER_VERSION,
        )
        unsaved = 0

    cursor = _selected_value_rows(con, table, names)
    try:
        for row in cursor:
            if _should_stop(should_stop):
                interrupted = True
                result["interrupted"] = True
                break
            key_bytes = bytes(row["key_bytes"])
            value_type = str(row["value_type"])
            value_bytes = (
                None if row["value_bytes"] is None else bytes(row["value_bytes"])
            )
            key = key_bytes.decode("utf-8")
            row_hash = _row_hash(key_bytes, value_type, value_bytes)
            digest.update(bytes.fromhex(row_hash))
            row_count += 1
            result["rows_read"] += 1
            max_key = quote(key, safe="")
            locator = (
                f"db={quote(source.db_kind, safe='-._:')}:table={table}:"
                f"key={quote(key, safe='')}:sha256:{row_hash}"
            )
            if locator in existing:
                result["skipped"] += 1
            else:
                try:
                    projection, extracted = extract_search_text(value_type, value_bytes)
                except Exception:  # noqa: BLE001 - capture raw row even on extractor bugs
                    projection, extracted = "", "unparsed"
                result["json_parsed"] += int(extracted == "json")
                result["protobuf_parsed"] += int(extracted == "protobuf")
                result["unparsed"] += int(extracted == "unparsed")
                raw = encode_row(
                    source.db_kind,
                    table,
                    key_bytes,
                    value_type,
                    value_bytes,
                    projection,
                )
                try:
                    created = _put_event(
                        store,
                        source,
                        locator,
                        raw,
                        event_type=f"{table}.row",
                        batch=batch,
                        dry_run=dry_run,
                    )
                except SourceMutated:
                    result["gaps"] += _record_gap(
                        store,
                        source.source_uri,
                        f"{table} event identity collision",
                        from_locator=locator,
                        dry_run=dry_run,
                    )
                    result["failed"] = 1
                    table_incomplete = True
                    continue
                if created:
                    result["created"] += 1
                elif not dry_run:
                    result["skipped"] += 1
            if not dry_run and not table_incomplete:
                committed_count = row_count
                committed_max_key = max_key
                last_row_hash = row_hash
                unsaved += 1
                if unsaved >= checkpoint_every:
                    flush_partial_checkpoint()
    finally:
        cursor.close()

    if interrupted:
        flush_partial_checkpoint()
        return True

    previous_dict = previous if isinstance(previous, dict) else {}
    old_key_count = int(
        previous_dict.get("key_count", previous_dict.get("count", 0)) or 0
    )
    if previous_dict and len(all_names) < old_key_count:
        result["gaps"] += _record_gap(
            store,
            source.source_uri,
            f"{table} keys shrank or were removed; retained events are not deleted",
            from_locator=f"keys={old_key_count};rows={previous_dict.get('count', 0)}",
            to_locator=f"keys={len(all_names)};rows={row_count}",
            dry_run=dry_run,
        )
    if not dry_run and not table_incomplete:
        fingerprint = json.dumps(
            {
                "count": row_count,
                "key_count": len(all_names),
                "key_sha256": key_digest.hexdigest(),
                "max_key": max_key,
                "sha256": digest.hexdigest(),
            },
            sort_keys=True,
            separators=(",", ":"),
        )
        checkpoint = store.checkpoint(PRODUCER, checkpoint_uri)
        if checkpoint is None or checkpoint["source_fingerprint"] != fingerprint:
            store.set_checkpoint(
                PRODUCER,
                checkpoint_uri,
                source_fingerprint=fingerprint,
                committed_locator=f"count={row_count};max={max_key}",
                adapter_version=ADAPTER_VERSION,
            )
    return False


def _scan_workspace_json(
    store: EvidenceStore,
    source: DatabaseSource,
    *,
    batch: str,
    dry_run: bool,
    result: dict[str, int],
) -> None:
    path = source.workspace_json
    if path is None:
        return
    locator_prefix = "file:workspace.json:sha256:"
    prior = False
    if not dry_run:
        prior = (
            store.db.execute(
                "SELECT 1 FROM event WHERE producer=? AND source_uri=? AND source_locator LIKE ? LIMIT 1",
                (PRODUCER, source.source_uri, locator_prefix + "%"),
            ).fetchone()
            is not None
        )
    if path.is_symlink() or not path.is_file():
        if prior:
            result["gaps"] += _record_gap(
                store,
                source.source_uri,
                "previously captured workspace.json is unavailable; retained events are not deleted",
                dry_run=dry_run,
            )
        return
    try:
        raw = path.read_bytes()
    except OSError:
        result["gaps"] += _record_gap(
            store,
            source.source_uri,
            "workspace.json unavailable",
            dry_run=dry_run,
        )
        return
    result["files_read"] += 1
    digest = hashlib.sha256(raw).hexdigest()
    locator = locator_prefix + digest
    if (
        not dry_run
        and store.db.execute(
            "SELECT 1 FROM event WHERE producer=? AND source_uri=? AND source_locator=? LIMIT 1",
            (PRODUCER, source.source_uri, locator),
        ).fetchone()
    ):
        result["skipped"] += 1
        return
    if _put_event(
        store,
        source,
        locator,
        raw,
        event_type="workspace_json",
        batch=batch,
        dry_run=dry_run,
        media_type="application/json",
    ):
        result["created"] += 1
    elif not dry_run:
        result["skipped"] += 1


def _scan_database(
    store: EvidenceStore,
    source: DatabaseSource,
    *,
    batch: str,
    dry_run: bool,
    scan_started_ns: int,
    result: dict[str, Any],
    checkpoint_every: int = DEFAULT_CHECKPOINT_EVERY,
    should_stop: Callable[[], bool] | None = None,
) -> None:
    _validate_checkpoint_every(checkpoint_every)
    con: sqlite3.Connection | None = None
    stamp = None
    try:
        if _should_stop(should_stop):
            result["interrupted"] = True
            return
        path = _checked_db_path(source)
        checkpoint_uri = source.source_uri + "#db"
        if not dry_run:
            stamp = agy.sqlite_source_stamp(path)
            previous = agy.load_stat_checkpoint(
                store, PRODUCER, checkpoint_uri, ADAPTER_VERSION
            )
            if agy.sqlite_checkpoint_matches(previous, stamp):
                return
        if _should_stop(should_stop):
            result["interrupted"] = True
            return
        con = open_database_readonly(source)
        present = {
            str(row[0])
            for row in con.execute("SELECT name FROM sqlite_master WHERE type='table'")
        }
        if any(table not in present for table in TABLES):
            raise sqlite3.DatabaseError("required Cursor key/value tables are absent")
        interrupted = False
        for table in TABLES:
            if _should_stop(should_stop):
                result["interrupted"] = True
                interrupted = True
                break
            if _scan_table(
                store,
                source,
                con,
                table,
                batch=batch,
                dry_run=dry_run,
                result=result,
                checkpoint_every=checkpoint_every,
                should_stop=should_stop,
            ):
                interrupted = True
                break
        if interrupted:
            result["interrupted"] = True
            return
        if not path.is_file():
            raise sqlite3.OperationalError("state.vscdb vanished mid-scan")
        # Take the final raw file stamp once SQLite releases its locks.
        con.close()
        con = None
        if (
            not dry_run
            and not result["failed"]
            and stamp is not None
            and stamp == agy.sqlite_source_stamp(path)
        ):
            agy.save_stat_checkpoint(
                store,
                PRODUCER,
                checkpoint_uri,
                ADAPTER_VERSION,
                {"db": [scan_started_ns, stamp]},
            )
    except (sqlite3.Error, OSError, UnicodeError, ValueError):
        result["gaps"] += _record_gap(
            store,
            source.source_uri,
            "Cursor state database unavailable, corrupt, locked, or schema-incompatible; retry next scan",
            dry_run=dry_run,
        )
        result["failed"] = 1
    finally:
        if con is not None:
            con.close()


def scan_source(
    store: EvidenceStore,
    source: DatabaseSource,
    *,
    batch: str,
    dry_run: bool = False,
    scan_started_ns: int | None = None,
    checkpoint_every: int = DEFAULT_CHECKPOINT_EVERY,
    should_stop: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    _validate_checkpoint_every(checkpoint_every)
    if scan_started_ns is None:
        scan_started_ns = time.time_ns()
    result: dict[str, Any] = {
        "sessions": 1,
        "rows_read": 0,
        "files_read": 0,
        "brain_files": 0,
        "created": 0,
        "skipped": 0,
        "unparsed": 0,
        "protobuf_parsed": 0,
        "gaps": 0,
        "failed": 0,
        "json_parsed": 0,
    }
    if _should_stop(should_stop):
        result["sessions"] = 0
        result["interrupted"] = True
        result["blobs_read"] = 0
        result["graph_raw"] = 0
        return result
    _scan_database(
        store,
        source,
        batch=batch,
        dry_run=dry_run,
        scan_started_ns=scan_started_ns,
        result=result,
        checkpoint_every=checkpoint_every,
        should_stop=should_stop,
    )
    if result.get("interrupted") or _should_stop(should_stop):
        result["interrupted"] = True
    else:
        _scan_workspace_json(store, source, batch=batch, dry_run=dry_run, result=result)
    result["blobs_read"] = result["rows_read"]
    result["graph_raw"] = result["protobuf_parsed"]
    return result


def scan(
    store: EvidenceStore,
    *,
    roots: dict[str, Path] | None = None,
    kind: str | None = None,
    batch: str | None = None,
    dry_run: bool = False,
    limit: int | None = None,
    checkpoint_every: int = DEFAULT_CHECKPOINT_EVERY,
    should_stop: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    _validate_checkpoint_every(checkpoint_every)
    scan_started_ns = time.time_ns()
    totals: dict[str, Any] = {
        "sessions": 0,
        "rows_read": 0,
        "blobs_read": 0,
        "files_read": 0,
        "brain_files": 0,
        "created": 0,
        "skipped": 0,
        "unparsed": 0,
        "protobuf_parsed": 0,
        "graph_raw": 0,
        "json_parsed": 0,
        "gaps": 0,
        "failed": 0,
    }
    if _should_stop(should_stop):
        totals["interrupted"] = True
        return totals
    sources = discover_sources(roots, kind)
    if limit is not None:
        sources = sources[: max(limit, 0)]
    batch = batch or f"{PRODUCER}:{now_iso()}"
    for source in sources:
        if _should_stop(should_stop):
            totals["interrupted"] = True
            break
        current = scan_source(
            store,
            source,
            batch=batch,
            dry_run=dry_run,
            scan_started_ns=scan_started_ns,
            checkpoint_every=checkpoint_every,
            should_stop=should_stop,
        )
        for key in totals:
            totals[key] += current.get(key, 0)
        if current.get("interrupted"):
            totals["interrupted"] = True
            break
    if limit is None and not dry_run and not totals.get("interrupted"):
        if _should_stop(should_stop):
            totals["interrupted"] = True
        else:
            selected_kinds = {kind} if kind else {"global", "profile", "workspace"}
            checkpoints = store.db.execute(
                "SELECT source_uri FROM ingest_checkpoint WHERE producer=? AND source_uri LIKE '%#table=%'",
                (PRODUCER,),
            ).fetchall()
            present = {source.source_uri for source in sources}
            seen: set[str] = set()
            for row in checkpoints:
                checkpoint_uri = str(row[0])
                base_uri = checkpoint_uri.split("#table=", 1)[0]
                if base_uri in present or base_uri in seen:
                    continue
                db_kind = base_uri.removeprefix("cursor-ide://").split(":", 1)[0]
                if db_kind not in selected_kinds:
                    continue
                seen.add(base_uri)
                missing_gap = _record_gap(
                    store,
                    base_uri,
                    "previously checkpointed Cursor state database is no longer present",
                )
                totals["gaps"] += missing_gap
                totals["failed"] = max(totals["failed"], missing_gap)
    return totals


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Ingest allow-listed Cursor IDE state.vscdb chat evidence into S1"
    )
    parser.add_argument("--db", default=None, help="S1 control database")
    parser.add_argument("--cas", default=None, help="S1 CAS root")
    sub = parser.add_subparsers(dest="command", required=True)
    command = sub.add_parser("scan", help="scan Cursor IDE key/value stores")
    command.add_argument("--dry-run", action="store_true")
    command.add_argument("--limit", type=int, default=None, help="limit databases")
    command.add_argument("--kind", choices=("global", "profile", "workspace"))
    command.add_argument(
        "--checkpoint-every",
        type=_positive_int,
        default=DEFAULT_CHECKPOINT_EVERY,
        help="flush a partial table checkpoint every N processed rows",
    )
    args = parser.parse_args(argv)
    kwargs: dict[str, Any] = {}
    if args.db:
        kwargs["db_path"] = args.db
    if args.cas:
        kwargs["cas_root"] = args.cas
    stop_requested = False

    def _handle_sigterm(_signum: int, _frame: Any) -> None:
        nonlocal stop_requested
        stop_requested = True

    previous_handler: Any = None
    handler_installed = False
    store: EvidenceStore | None = None
    try:
        if threading.current_thread() is threading.main_thread():
            previous_handler = signal.signal(signal.SIGTERM, _handle_sigterm)
            handler_installed = True
        try:
            store = EvidenceStore(**kwargs)
            result = scan(
                store,
                kind=args.kind,
                dry_run=args.dry_run,
                limit=args.limit,
                checkpoint_every=args.checkpoint_every,
                should_stop=lambda: stop_requested,
            )
            interrupted = bool(result.get("interrupted"))
            print(
                json.dumps({"dry_run": int(args.dry_run), **result}, sort_keys=True),
                flush=True,
            )
            return SIGTERM_EXIT_CODE if interrupted else (1 if result["failed"] else 0)
        finally:
            if store is not None:
                store.close()
    finally:
        if handler_installed:
            signal.signal(signal.SIGTERM, previous_handler)


if __name__ == "__main__":
    raise SystemExit(main())
