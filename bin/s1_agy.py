#!/usr/bin/env python3
"""Read-only Google Antigravity conversation adapter for S1.

Only direct ``conversations/<uuid>.db`` and ``conversations/<uuid>.meta``
children of the four configured stores are considered, plus allow-listed files
under the matching ``brain/<uuid>/`` directory. No directory-wide discovery is
performed outside those paths, and credentials are never opened.

SQLite is opened with ``mode=ro`` (never ``immutable=1``), so current WAL rows
remain visible without checkpointing or writing to the source. Every row in
the seven allow-listed tables becomes a revisioned event. Its raw bytes are a
deterministic UTF-8 JSON envelope: each source column is represented by a
type-tagged value, BLOB values use base64 plus their SHA-256, and
``_s1_search_text`` is a derived protobuf-string projection. Decoding the
``row`` member recovers all selected SQLite values exactly, including BLOB
bytes. Event locators include the SHA-256 of the canonical typed row, so an
in-place edit creates a new event and leaves the prior event intact.

The protobuf reader understands varint, length-delimited, fixed64 and fixed32
wire fields, with bounded depth, bytes, and field count. It is deliberately
schema-agnostic; extraction failures never block raw capture and are counted
as ``unparsed``. The S1 search index recognizes the explicit projection field
so base64 encodings and hashes are not indexed as conversation text.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import re
import sqlite3
import stat
import sys
import time
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import quote

sys.path.insert(0, str(Path(__file__).resolve().parent))

from s1_evidence import EvidenceStore, SourceMutated, now_iso

PRODUCER = "agy"
ADAPTER_VERSION = "agy-sqlite-1"
STORE_ROOTS = {
    "cli": Path.home() / ".gemini" / "antigravity-cli" / "conversations",
    "acp": Path.home() / ".gemini" / "antigravity-acp" / "conversations",
    "plain": Path.home() / ".gemini" / "antigravity" / "conversations",
    "ide": Path.home() / ".gemini" / "antigravity-ide" / "conversations",
}
SESSION_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)
TABLES = (
    "steps",
    "gen_metadata",
    "executor_metadata",
    "parent_references",
    "trajectory_meta",
    "trajectory_metadata_blob",
    "battle_mode_infos",
)
ALLOWED_BRAIN_EXTENSIONS = frozenset(
    {".md", ".json", ".txt", ".py", ".toml", ".yaml", ".yml", ".sh"}
)
RACY_WINDOW_NS = 2_000_000_000
DB_UNAVAILABLE = "conversation database unavailable, corrupt, or schema-incompatible; retry next scan"
EMPTY_DB_SCHEMA = "empty conversation database has no schema; retry next scan"
LEGACY_DB_GAP_CUTOFF = "2026-12-02T00:00:00Z"
MAX_BRAIN_FILE_BYTES = 4 * 1024 * 1024
MAX_PROTO_BYTES_PER_ROW = 1024 * 1024
MAX_PROTO_DEPTH = 6
MAX_PROTO_FIELDS = 10_000
MAX_PROJECTION_CHARS = 12_000
_NOISE_HEX = re.compile(r"^[0-9a-fA-F]{32,}$")
_NOISE_B64 = re.compile(r"^[A-Za-z0-9_+/=-]{40,}$")


@dataclass(frozen=True)
class Session:
    store_name: str
    session_id: str
    root: Path
    db_path: Path | None
    meta_path: Path | None

    @property
    def source_uri(self) -> str:
        return f"agy://{self.store_name}/{self.session_id}"

    @property
    def brain_root(self) -> Path:
        return self.root.parent / "brain" / self.session_id


def source_uri(store_name: str, session_id: str) -> str:
    """Stable source identity; identical UUIDs in separate stores stay distinct."""
    return f"agy://{store_name}/{session_id}"


def discover_sessions(roots: dict[str, Path] | None = None) -> list[Session]:
    """Discover only direct UUID-named DB/meta children in configured roots."""
    roots = STORE_ROOTS if roots is None else roots
    found: dict[tuple[str, str], dict[str, Path]] = {}
    for store_name, root in roots.items():
        if root.is_symlink() or not root.is_dir():
            continue
        for suffix in (".db", ".meta"):
            for path in sorted(root.glob(f"*{suffix}")):
                session_id = path.name[: -len(suffix)]
                if (
                    not SESSION_RE.fullmatch(session_id)
                    or path.is_symlink()
                    or not path.is_file()
                ):
                    continue
                fields = found.setdefault((store_name, session_id), {})
                fields[suffix] = path
    return [
        Session(
            store_name,
            session_id,
            roots[store_name],
            files.get(".db"),
            files.get(".meta"),
        )
        for (store_name, session_id), files in sorted(found.items())
    ]


def _readonly_connection(path: Path) -> sqlite3.Connection:
    """Open a source database read-only while honoring its live WAL."""
    con = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=2)
    con.row_factory = sqlite3.Row
    try:
        # Force SQLite to inspect the db/WAL now, before the caller starts a scan.
        con.execute("SELECT name FROM sqlite_master LIMIT 1").fetchone()
    except sqlite3.Error:
        con.close()
        raise
    return con


def _checked_db_path(session: Session) -> Path:
    path = session.db_path
    if (
        path is None
        or session.root.is_symlink()
        or path.parent != session.root
        or path.name != f"{session.session_id}.db"
        or path.is_symlink()
        or not path.is_file()
    ):
        raise PermissionError("database path is outside the Antigravity allow-list")
    try:
        path.resolve(strict=True).relative_to(session.root.resolve(strict=True))
    except (OSError, ValueError) as exc:
        raise PermissionError(
            "database resolved outside the Antigravity allow-list"
        ) from exc
    for suffix in ("-wal", "-shm"):
        if path.with_name(path.name + suffix).is_symlink():
            raise PermissionError("SQLite sidecar is a symlink")
    return path


def open_store_readonly(session: Session) -> sqlite3.Connection:
    return _readonly_connection(_checked_db_path(session))


def file_stamp(info: os.stat_result) -> list[int]:
    return [info.st_mtime_ns, info.st_size, info.st_ctime_ns, info.st_dev, info.st_ino]


def sqlite_source_stamp(path: Path) -> list | None:
    """Probe a validated SQLite path without opening a SQLite connection."""
    try:
        with os.fdopen(
            os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK),
            "rb",
            buffering=0,
        ) as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode):
                return None
            header = source.read(28)
        if len(header) != 28 or not header.startswith(b"SQLite format 3\x00"):
            return None
        wal = path.with_name(path.name + "-wal")
        try:
            wal_info = wal.stat(follow_symlinks=False)
        except FileNotFoundError:
            wal_stamp = None
        else:
            if not stat.S_ISREG(wal_info.st_mode):
                return None
            wal_stamp = file_stamp(wal_info)
        db_stamp = file_stamp(info)
        if db_stamp != file_stamp(path.stat(follow_symlinks=False)):
            return None
        return [db_stamp, int.from_bytes(header[24:28], "big"), wal_stamp]
    except OSError:
        return None


def load_stat_checkpoint(
    store: EvidenceStore, producer: str, uri: str, version: str
) -> dict:
    checkpoint = store.checkpoint(producer, uri)
    if checkpoint is not None and checkpoint["adapter_version"] == version:
        try:
            payload = json.loads(checkpoint["source_fingerprint"])
        except (TypeError, ValueError):
            return {}
        if isinstance(payload, dict):
            return payload
    return {}


def save_stat_checkpoint(
    store: EvidenceStore, producer: str, uri: str, version: str, payload: dict
) -> None:
    store.set_checkpoint(
        producer,
        uri,
        source_fingerprint=json.dumps(payload, separators=(",", ":")),
        committed_locator=None,
        adapter_version=version,
    )


def checkpoint_matches(previous: object, stamp: list, mtime_ns: int) -> bool:
    # Like Git's racily clean index, re-read when a file timestamp is close to
    # the start of the scan that recorded it, even if file metadata matches.
    return (
        isinstance(previous, list)
        and len(previous) == 2
        and isinstance(previous[0], int)
        and mtime_ns + RACY_WINDOW_NS < previous[0]
        and previous[1] == stamp
    )


def sqlite_checkpoint_matches(previous: dict, stamp: list | None) -> bool:
    if stamp is None:
        return False
    db, _, wal = stamp
    return checkpoint_matches(
        previous.get("db"), stamp, max(db[0], wal[0] if wal is not None else 0)
    )


def _column_names(con: sqlite3.Connection, table: str) -> list[str]:
    return [str(row[1]) for row in con.execute(f'PRAGMA table_info("{table}")')]


def _pk_names(con: sqlite3.Connection, table: str) -> list[str]:
    rows = list(con.execute(f'PRAGMA table_info("{table}")'))
    return [str(row[1]) for row in sorted(rows, key=lambda row: int(row[5])) if row[5]]


def _tag_value(value: Any) -> dict[str, Any]:
    if value is None:
        return {"type": "null"}
    if isinstance(value, bytes):
        return {
            "type": "blob",
            "base64": base64.b64encode(value).decode("ascii"),
            "sha256": hashlib.sha256(value).hexdigest(),
        }
    if isinstance(value, bool):
        return {"type": "integer", "value": int(value)}
    if isinstance(value, int):
        return {"type": "integer", "value": value}
    if isinstance(value, float):
        return {"type": "real", "value": value.hex()}
    if isinstance(value, str):
        return {"type": "text", "value": value}
    # sqlite3.Row normally produces only the above Python scalar types.
    raise TypeError(f"unsupported SQLite value type: {type(value).__name__}")


def _json_bytes(value: Any) -> bytes:
    return json.dumps(
        value, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")


def canonical_row_bytes(table: str, columns: list[str], row: sqlite3.Row) -> bytes:
    """Stable typed representation used to hash the source row."""
    return _json_bytes(
        {
            "format": "s1-agy-row-v1",
            "table": table,
            "columns": [[name, _tag_value(row[name])] for name in columns],
        }
    )


def encode_row(
    table: str,
    columns: list[str],
    row: sqlite3.Row,
    search_text: str,
) -> bytes:
    """Encode every source column plus a rebuildable, explicitly marked projection."""
    return _json_bytes(
        {
            "format": "s1-agy-row-v1",
            "table": table,
            "row": [[name, _tag_value(row[name])] for name in columns],
            "_s1_search_text": search_text[:MAX_PROJECTION_CHARS],
        }
    )


def decode_row(raw: bytes) -> tuple[str, dict[str, Any]]:
    """Decode the row values from an adapter envelope (used for verification)."""
    envelope = json.loads(raw.decode("utf-8"))
    if envelope.get("format") != "s1-agy-row-v1":
        raise ValueError("unsupported agy row encoding")
    decoded: dict[str, Any] = {}
    for name, tagged in envelope["row"]:
        kind = tagged["type"]
        if kind == "null":
            value = None
        elif kind == "integer":
            value = int(tagged["value"])
        elif kind == "real":
            value = float.fromhex(tagged["value"])
        elif kind == "text":
            value = str(tagged["value"])
        elif kind == "blob":
            value = base64.b64decode(tagged["base64"], validate=True)
            if hashlib.sha256(value).hexdigest() != tagged["sha256"]:
                raise ValueError(f"BLOB hash mismatch for {name}")
        else:
            raise ValueError(f"unknown SQLite value tag {kind!r}")
        decoded[name] = value
    return str(envelope["table"]), decoded


def _read_varint(raw: bytes, offset: int) -> tuple[int, int]:
    value = 0
    shift = 0
    for _ in range(10):
        if offset >= len(raw):
            raise ValueError("truncated protobuf varint")
        byte = raw[offset]
        offset += 1
        value |= (byte & 0x7F) << shift
        if byte < 0x80:
            return value, offset
        shift += 7
    raise ValueError("oversized protobuf varint")


def _useful_text(payload: bytes) -> str | None:
    if len(payload) < 3:
        return None
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        return None
    visible = sum(char.isprintable() or char in "\r\n\t" for char in text)
    if not text or visible / len(text) < 0.9:
        return None
    stripped = text.strip()
    if len(stripped) < 3 or _NOISE_HEX.fullmatch(stripped):
        return None
    if _NOISE_B64.fullmatch(stripped) and (
        any(c.isdigit() for c in stripped) or "+" in stripped or "/" in stripped
    ):
        return None
    return stripped


def _parse_message(
    raw: bytes, *, depth: int, field_budget: list[int]
) -> tuple[bool, list[str]]:
    if depth > MAX_PROTO_DEPTH or not raw:
        return False, []
    strings: list[str] = []
    offset = 0
    parsed_fields = 0
    try:
        while offset < len(raw):
            field_budget[0] -= 1
            parsed_fields += 1
            if field_budget[0] < 0 or parsed_fields > MAX_PROTO_FIELDS:
                return False, strings
            tag, offset = _read_varint(raw, offset)
            field_number, wire_type = tag >> 3, tag & 7
            if field_number == 0:
                return False, strings
            if wire_type == 0:
                _, offset = _read_varint(raw, offset)
            elif wire_type == 1:
                offset += 8
            elif wire_type == 2:
                length, offset = _read_varint(raw, offset)
                end = offset + length
                if end > len(raw):
                    return False, strings
                child = raw[offset:end]
                offset = end
                candidate = _useful_text(child)
                if candidate:
                    strings.append(candidate)
                if depth < MAX_PROTO_DEPTH and child:
                    nested_ok, nested_text = _parse_message(
                        child, depth=depth + 1, field_budget=field_budget
                    )
                    if nested_ok:
                        strings.extend(nested_text)
            elif wire_type == 5:
                offset += 4
            else:
                return False, strings
            if offset > len(raw):
                return False, strings
        return offset == len(raw) and parsed_fields > 0, strings
    except (IndexError, OverflowError, ValueError):
        return False, strings


def extract_protobuf_text(raw: bytes) -> tuple[bool, list[str]]:
    """Return (wire message parsed, useful UTF-8 fields); never raises."""
    try:
        if len(raw) > MAX_PROTO_BYTES_PER_ROW:
            return False, []
        return _parse_message(
            raw,
            depth=0,
            field_budget=[MAX_PROTO_FIELDS],
        )
    except Exception:  # noqa: BLE001 - extraction must never prevent raw capture
        return False, []


def looks_like_protobuf(raw: bytes) -> bool:
    return extract_protobuf_text(raw)[0]


def _row_projection(row: sqlite3.Row, columns: list[str]) -> tuple[str, bool, bool]:
    parts: list[str] = []
    parsed_any = False
    saw_blob = False
    for name in columns:
        value = row[name]
        if not isinstance(value, bytes) or not value:
            continue
        saw_blob = True
        parsed, strings = extract_protobuf_text(value)
        parsed_any = parsed_any or parsed
        for text in strings:
            if text not in parts:
                parts.append(text)
            if sum(map(len, parts)) >= MAX_PROJECTION_CHARS:
                break
        if sum(map(len, parts)) >= MAX_PROJECTION_CHARS:
            break
    return "\n".join(parts)[:MAX_PROJECTION_CHARS], parsed_any, saw_blob


def _primary_key(row: sqlite3.Row, pk_columns: list[str]) -> str:
    raw = _json_bytes([[name, _tag_value(row[name])] for name in pk_columns])
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _table_checkpoint_uri(session: Session, table: str) -> str:
    return f"{session.source_uri}#table={table}"


def _has_table_checkpoint(store: EvidenceStore, session: Session) -> bool:
    return (
        store.db.execute(
            "SELECT 1 FROM ingest_checkpoint WHERE producer=? AND source_uri LIKE ? LIMIT 1",
            (PRODUCER, session.source_uri + "#table=%"),
        ).fetchone()
        is not None
    )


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
    session: Session,
    locator: str,
    raw: bytes,
    *,
    event_type: str,
    batch: str,
    dry_run: bool,
    source_seq: int | None = None,
    media_type: str = "application/json",
    content_encoding: str = "utf-8",
) -> bool:
    if dry_run:
        return False
    event_id, created = store.put_event(
        producer=PRODUCER,
        source_uri=session.source_uri,
        source_locator=locator,
        raw=raw,
        ts_utc=now_iso(),
        ts_source="ingest",
        role="system",
        event_type=event_type,
        origin="derived",
        producer_session_id=session.session_id,
        source_seq=source_seq,
        scope=PRODUCER,
        ingest_batch=batch,
        content_encoding=content_encoding,
        media_type=media_type,
        sensitivity="sensitive",
    )
    store.assign_conversation(
        event_id,
        f"agy:{session.store_name}:{session.session_id}",
        assigned_by=ADAPTER_VERSION,
        confidence=1.0,
    )
    return created


def _ingest_metadata(
    store: EvidenceStore,
    session: Session,
    *,
    batch: str,
    dry_run: bool,
    scan_started_ns: int,
) -> dict[str, int]:
    result = {"files_read": 0, "created": 0, "skipped": 0, "gaps": 0}
    path = session.meta_path
    if path is None:
        return result
    if (
        session.root.is_symlink()
        or path.parent != session.root
        or path.name != f"{session.session_id}.meta"
    ):
        result["gaps"] += _record_gap(
            store,
            session.source_uri,
            "allow-listed session metadata unavailable",
            dry_run=dry_run,
        )
        return result
    checkpoint_uri = session.source_uri + "#meta"
    try:
        info = path.stat(follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode):
            raise PermissionError("session metadata is not a regular file")
        stamp = file_stamp(info)
        if not dry_run:
            previous = load_stat_checkpoint(
                store, PRODUCER, checkpoint_uri, ADAPTER_VERSION
            )
            if checkpoint_matches(previous.get("meta"), stamp, info.st_mtime_ns):
                result["skipped"] = 1
                return result
        with os.fdopen(
            os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
        ) as source:
            before = os.fstat(source.fileno())
            if not stat.S_ISREG(before.st_mode):
                raise PermissionError("session metadata is not a regular file")
            raw = source.read()
            after = os.fstat(source.fileno())
    except OSError:
        result["gaps"] += _record_gap(
            store,
            session.source_uri,
            "allow-listed session metadata unavailable",
            dry_run=dry_run,
        )
        return result
    result["files_read"] = 1
    digest = hashlib.sha256(raw).hexdigest()
    if _put_event(
        store,
        session,
        f"meta:{digest}",
        raw,
        event_type="session_meta",
        batch=batch,
        dry_run=dry_run,
    ):
        result["created"] += 1
    elif not dry_run:
        result["skipped"] += 1
    if not dry_run and stamp == file_stamp(before) == file_stamp(after):
        try:
            current_stamp = file_stamp(path.stat(follow_symlinks=False))
        except OSError:
            return result
        if current_stamp == stamp:
            save_stat_checkpoint(
                store,
                PRODUCER,
                checkpoint_uri,
                ADAPTER_VERSION,
                {"meta": [scan_started_ns, stamp]},
            )
    return result


_SENSITIVE_TERMS = ("token", "cred", "auth")
_SENSITIVE_NAMES = frozenset({"installation_id", "google_accounts.json"})


def _sensitive_part(part: str) -> bool:
    folded = part.casefold()
    return folded in _SENSITIVE_NAMES or any(term in folded for term in _SENSITIVE_TERMS)


def _sensitive_name(path: Path) -> bool:
    return any(_sensitive_part(part) for part in path.parts)


MAX_BRAIN_DEPTH = 64  # deeper trees are not walked and mark the walk incomplete
BRAIN_DEPTH_EXCEEDED = "allow-listed brain subtree exceeds depth cap"
_DIR_FLAGS = (
    os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
)


def _brain_walk(
    session: Session,
    *,
    truncated: list[str] | None = None,
) -> tuple[list[tuple[Path, tuple[str, ...], os.stat_result | None]], bool]:
    """Allow-listed brain files as ((path, relative parts, lstat or None), complete).

    ``complete`` is False when a directory could not be opened or listed, an
    entry's type could not be read, or a subtree reached ``MAX_BRAIN_DEPTH``, so
    the caller never treats a partial walk as a finished one. When ``truncated``
    is provided, relative paths of directories stopped by ``MAX_BRAIN_DEPTH``
    are appended to it in sorted order.

    Every directory is opened ``O_NOFOLLOW|O_DIRECTORY`` relative to its parent's
    descriptor and listed through that descriptor, so a directory swapped for a
    symlink during the walk is refused instead of followed, and nothing below
    the (non-symlink) brain root can resolve outside it. Directory entries
    carry the file type, so no per-file ``is_symlink``/``is_file``/``resolve``
    syscalls are needed. A sensitive directory name prunes its whole subtree,
    which matches checking every path part.
    """
    root = session.brain_root
    if root.is_symlink() or not root.is_dir():
        return [], True
    out: list[tuple[Path, tuple[str, ...], os.stat_result | None]] = []
    complete = True

    def visit(fd: int, parts: tuple[str, ...]) -> None:
        nonlocal complete
        if len(parts) >= MAX_BRAIN_DEPTH:
            complete = False
            if truncated is not None:
                truncated.append("/".join(parts))
            return
        try:
            with os.scandir(fd) as entries:
                listing = list(entries)
        except OSError:
            complete = False
            return
        for entry in listing:
            name = entry.name
            try:
                if entry.is_symlink() or _sensitive_part(name):
                    continue
                if entry.is_dir(follow_symlinks=False):
                    try:
                        child = os.open(name, _DIR_FLAGS, dir_fd=fd)
                    except OSError:
                        complete = False
                        continue
                    try:
                        visit(child, (*parts, name))
                    finally:
                        os.close(child)
                    continue
                if (
                    Path(name).suffix.lower() not in ALLOWED_BRAIN_EXTENSIONS
                    or not entry.is_file(follow_symlinks=False)
                ):
                    continue
            except OSError:
                complete = False
                continue
            try:
                info: os.stat_result | None = entry.stat(follow_symlinks=False)
            except OSError:
                info = None
            out.append((root.joinpath(*parts, name), (*parts, name), info))

    try:
        root_fd = os.open(root, _DIR_FLAGS)
    except OSError:
        return [], False
    try:
        visit(root_fd, ())
    finally:
        os.close(root_fd)
    out.sort(key=lambda item: item[1])
    if truncated is not None:
        truncated.sort()
    return out, complete


def _brain_entries(
    session: Session,
) -> list[tuple[Path, tuple[str, ...], os.stat_result | None]]:
    return _brain_walk(session)[0]


def _brain_files(session: Session) -> list[Path]:
    return [path for path, _, _ in _brain_entries(session)]


def _contained(path: Path, root: Path) -> bool:
    """True when ``path`` still resolves under ``root`` (no swapped ancestor)."""
    try:
        path.resolve(strict=True).relative_to(root.resolve(strict=True))
    except (OSError, ValueError):
        return False
    return True


def _read_brain_file(path: Path) -> bytes | None:
    with os.fdopen(
        os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb"
    ) as source:
        info = os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode):
            raise PermissionError("brain artifact is not a regular file")
        if info.st_size > MAX_BRAIN_FILE_BYTES:
            return None
        raw = source.read(MAX_BRAIN_FILE_BYTES + 1)
        return raw if len(raw) <= MAX_BRAIN_FILE_BYTES else None


BRAIN_REWALK_NS = 6 * 3600 * 1_000_000_000
_BRAIN_GATE_KEY = ""  # no relative path can be empty


def _brain_gate(session: Session) -> tuple[list, int] | None:
    """Cheap stamp of what normally changes while a conversation is live.

    Plain ``lstat`` of the DB, its WAL, the meta file and the brain root; no
    SQLite handle and no header read.
    """
    newest = 0
    stamps: list = []
    candidates = []
    if session.db_path is not None:
        candidates.append(session.db_path)
        candidates.append(session.db_path.with_name(session.db_path.name + "-wal"))
    candidates.append(session.meta_path)
    candidates.append(session.brain_root)
    for path in candidates:
        if path is None:
            stamps.append(None)
            continue
        try:
            info = path.stat(follow_symlinks=False)
        except FileNotFoundError:
            stamps.append(None)
            continue
        except OSError:
            return None
        newest = max(newest, info.st_mtime_ns)
        stamps.append(file_stamp(info))
    if stamps[-1] is None:
        return None
    return stamps, newest


def _ingest_brain(
    store: EvidenceStore,
    session: Session,
    *,
    batch: str,
    dry_run: bool,
    scan_started_ns: int,
) -> dict[str, int]:
    result = {"brain_files": 0, "created": 0, "skipped": 0, "gaps": 0}
    checkpoint_uri = session.source_uri + "#brain"
    previous = (
        {}
        if dry_run
        else load_stat_checkpoint(store, PRODUCER, checkpoint_uri, ADAPTER_VERSION)
    )
    gate = None if dry_run else _brain_gate(session)
    if gate is not None:
        recorded = previous.get(_BRAIN_GATE_KEY)
        if (
            isinstance(recorded, list)
            and len(recorded) == 2
            and isinstance(recorded[0], int)
            and 0 <= scan_started_ns - recorded[0] < BRAIN_REWALK_NS
            and checkpoint_matches(recorded, gate[0], gate[1])
        ):
            # Dormant session: DB, WAL, meta and brain root are unchanged since a
            # complete walk under BRAIN_REWALK_NS ago. Re-walk at most that late.
            result["skipped"] += 1
            return result
    current = {}
    truncated: list[str] = []
    entries, settled = _brain_walk(session, truncated=truncated)
    for relative in truncated:
        result["gaps"] += _record_gap(
            store,
            session.source_uri,
            BRAIN_DEPTH_EXCEEDED,
            from_locator=relative,
            dry_run=dry_run,
        )
    for path, parts, info in entries:
        relative = "/".join(parts)
        if info is None:
            result["gaps"] += _record_gap(
                store,
                session.source_uri,
                "allow-listed brain artifact unavailable",
                dry_run=dry_run,
            )
            settled = False
            continue
        if not stat.S_ISREG(info.st_mode):
            continue
        stamp = file_stamp(info)
        if info.st_size <= MAX_BRAIN_FILE_BYTES and checkpoint_matches(
            previous.get(relative), stamp, info.st_mtime_ns
        ):
            current[relative] = previous[relative]
            result["skipped"] += 1
            continue
        if info.st_mtime_ns + RACY_WINDOW_NS >= scan_started_ns:
            settled = False
        if not _contained(path, session.brain_root):
            result["gaps"] += _record_gap(
                store,
                session.source_uri,
                "allow-listed brain artifact unavailable",
                dry_run=dry_run,
            )
            settled = False
            continue
        try:
            raw = (
                _read_brain_file(path) if info.st_size <= MAX_BRAIN_FILE_BYTES else None
            )
        except OSError:
            result["gaps"] += _record_gap(
                store,
                session.source_uri,
                "allow-listed brain artifact unavailable",
                dry_run=dry_run,
            )
            settled = False
            continue
        if raw is None:
            result["gaps"] += _record_gap(
                store,
                session.source_uri,
                "allow-listed brain artifact exceeds size cap",
                from_locator=relative,
                dry_run=dry_run,
            )
            continue
        result["brain_files"] += 1
        digest = hashlib.sha256(raw).hexdigest()
        locator = f"brain:{quote(relative, safe='/')}:{digest}"
        if _put_event(
            store,
            session,
            locator,
            raw,
            event_type=f"brain_artifact{path.suffix.lower()}",
            batch=batch,
            dry_run=dry_run,
            media_type="text/plain",
        ):
            result["created"] += 1
        elif not dry_run:
            result["skipped"] += 1
        if not dry_run:
            try:
                after = file_stamp(path.stat(follow_symlinks=False))
            except OSError:
                settled = False
                continue
            if stamp == after:
                current[relative] = [scan_started_ns, stamp]
            else:
                settled = False
    if not dry_run:
        if settled and gate is not None:
            current[_BRAIN_GATE_KEY] = [scan_started_ns, gate[0]]
        if current != previous:
            save_stat_checkpoint(
                store, PRODUCER, checkpoint_uri, ADAPTER_VERSION, current
            )
    return result


def _as_int(value: Any) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


class EmptyConversationDatabase(sqlite3.DatabaseError):
    """A zero-byte source successfully opened as a SQLite database without schema."""


# Bound the transient buffer allocated by SQLite and copied by Python.
MAX_SNAPSHOT_BYTES = 512 * 1024 * 1024
ROW_CHECKPOINT_VERSION = 3


def _sqlite_snapshot(con: sqlite3.Connection) -> memoryview | None:
    """Get pager bytes from the same read transaction as the SQL queries."""
    if not hasattr(con, "serialize"):
        return None
    if not any(row[0] == "dbstat" for row in con.execute("PRAGMA module_list")):
        return None
    page_count = con.execute("PRAGMA page_count").fetchone()[0]
    page_size = con.execute("PRAGMA page_size").fetchone()[0]
    if page_count * page_size > MAX_SNAPSHOT_BYTES:
        return None
    return memoryview(con.serialize())


def _sqlite_varint(page: memoryview, offset: int) -> tuple[int, int]:
    value = 0
    for shift in (7,) * 8 + (8,):
        if offset >= len(page):
            raise sqlite3.DatabaseError("truncated SQLite table cell varint")
        byte = page[offset]
        offset += 1
        value = (value << shift) | (byte & ((1 << shift) - 1))
        if byte < 128 or shift == 8:
            return value, offset
    raise AssertionError("SQLite varint exceeds nine bytes")


def _leaf_cells(
    page: memoryview, offset: int, count: int
) -> tuple[list[tuple[str, str, int, int]], int]:
    """Read rowids and local record bytes from an ordinary table leaf."""
    if page[offset] != 0x0D:
        raise sqlite3.DatabaseError("invalid SQLite table leaf page")
    if offset + 8 + 2 * count > len(page):
        raise sqlite3.DatabaseError("invalid SQLite table leaf cell count")
    cells = []
    bytes_hashed = 0
    for pointer in range(offset + 8, offset + 8 + 2 * count, 2):
        cell = int.from_bytes(page[pointer : pointer + 2], "big")
        size, rowid_offset = _sqlite_varint(page, cell)
        rowid, start = _sqlite_varint(page, rowid_offset)
        if rowid >= 1 << 63:
            rowid -= 1 << 64
        # SQLite file format §1.6.2, table b-tree leaf cell payload.
        usable = len(page)
        local = size
        if size > usable - 35:
            minimum = ((usable - 12) * 32 // 255) - 23
            local = minimum + (size - minimum) % (usable - 4)
            if local > usable - 35:
                local = minimum
        end = start + local
        remaining = size - local
        if cell < offset + 8 + 2 * count or end + (4 if remaining else 0) > usable:
            raise sqlite3.DatabaseError("invalid SQLite table leaf cell payload")
        overflow = int.from_bytes(page[end : end + 4], "big") if remaining else 0
        local_hash = hashlib.sha256(page[start:end]).hexdigest()
        cells.append((str(rowid), local_hash, overflow, remaining))
        bytes_hashed += local
    return cells, bytes_hashed


def _table_page_proof(
    con: sqlite3.Connection, image: memoryview, table: str, previous: dict
) -> tuple[dict, int]:
    """Map rowids to local payload and overflow page digests."""
    page_size = int.from_bytes(image[16:18], "big")
    if page_size == 1:
        page_size = 65536
    reserved = image[20]
    usable = page_size - reserved
    old_leaves = previous.get("leaves", {})
    rows: dict[str, list[str]] = {}
    leaves = {}
    used_pages = set()
    bytes_hashed = 0

    def read_page(page_no: int) -> memoryview:
        start = (page_no - 1) * page_size
        if (
            start < 0
            or usable < 480
            or start + page_size > len(image)
            or page_no in used_pages
        ):
            raise sqlite3.DatabaseError("invalid or repeated SQLite table page")
        used_pages.add(page_no)
        return image[start : start + usable]

    for page_no, cell_count in con.execute(
        # A source table or view named dbstat must never supply the proof.
        "SELECT pageno,ncell FROM main.dbstat('main') WHERE name=? AND pagetype='leaf'",
        (table,),
    ):
        page = read_page(page_no)
        page_key = str(page_no)
        page_hash = hashlib.sha256(page).hexdigest()
        bytes_hashed += len(page)
        old = old_leaves.get(page_key)
        if old and old[0] == page_hash and len(old[1]) == cell_count:
            cells = old[1]
        else:
            cells, local_bytes = _leaf_cells(
                page, 100 if page_no == 1 else 0, cell_count
            )
            bytes_hashed += local_bytes
        leaves[page_key] = [page_hash, cells]
        for rowid, local, overflow, remaining in cells:
            if rowid in rows:
                raise sqlite3.DatabaseError("duplicate SQLite rowid in table pages")
            signature = [local]
            if remaining:
                digest = hashlib.sha256()
                while remaining:
                    page = read_page(overflow)
                    overflow = int.from_bytes(page[:4], "big")
                    payload = min(usable - 4, remaining)
                    digest.update(page[4 : 4 + payload])
                    bytes_hashed += payload
                    remaining -= payload
                signature.append(digest.hexdigest())
            if overflow:
                raise sqlite3.DatabaseError("unexpected SQLite overflow page tail")
            rows[rowid] = signature
    if len(rows) != con.execute(f'SELECT count(*) FROM "{table}"').fetchone()[0]:
        raise sqlite3.DatabaseError("SQLite table page proof disagrees with row count")
    return {
        "version": ROW_CHECKPOINT_VERSION,
        "leaves": leaves,
        "rows": rows,
    }, bytes_hashed


def _quoted(name: str) -> str:
    return '"' + name.replace('"', '""') + '"'


def _changed_sqlite_rows(
    con: sqlite3.Connection,
    table: str,
    columns: list[str],
    pk_columns: list[str],
    rowid_alias: str | None,
    changed: list[str] | None,
):
    selected = ",".join(map(_quoted, columns))
    if rowid_alias is not None:
        selected += f",{rowid_alias}"
    ordering = ",".join(map(_quoted, pk_columns))
    select = f'SELECT {selected} FROM "{table}"'
    if changed is None:
        yield from con.execute(f"{select} ORDER BY {ordering}")
        return
    for offset in range(0, len(changed), 500):
        keys = changed[offset : offset + 500]
        parameters = ",".join("?" for _ in keys)
        yield from con.execute(
            f"{select} WHERE {rowid_alias} IN ({parameters}) ORDER BY {ordering}",
            tuple(map(int, keys)),
        )


def _scan_database(
    store: EvidenceStore,
    session: Session,
    *,
    batch: str,
    dry_run: bool,
    scan_started_ns: int,
    result: dict[str, int],
) -> None:
    con: sqlite3.Connection | None = None
    row_iterator = None
    try:
        path = _checked_db_path(session)
        checkpoint_uri = session.source_uri + "#db"
        stamp = None
        if not dry_run:
            stamp = sqlite_source_stamp(path)
            previous_source = load_stat_checkpoint(
                store, PRODUCER, checkpoint_uri, ADAPTER_VERSION
            )
            if sqlite_checkpoint_matches(previous_source, stamp):
                return
        con = open_store_readonly(session)
        con.execute("BEGIN")
        schema = con.execute(
            "SELECT name,sql,type FROM sqlite_master WHERE type IN ('table','view')"
        ).fetchall()
        present = {name: sql for name, sql, kind in schema if kind == "table"}
        dbstat_shadowed = any(name.lower() == "dbstat" for name, _, _ in schema)
        missing = [table for table in TABLES if table not in present]
        if missing:
            if path.stat(follow_symlinks=False).st_size == 0:
                raise EmptyConversationDatabase
            raise sqlite3.DatabaseError("required Antigravity tables absent")
        image = (
            _sqlite_snapshot(con) if stamp is not None and not dbstat_shadowed else None
        )
        rowid_tables = (
            {
                row[1]
                for row in con.execute("PRAGMA table_list")
                if row[0] == "main" and row[2] == "table" and not row[4]
            }
            if image is not None
            else set()
        )
        schema_version = con.execute("PRAGMA schema_version").fetchone()[0]
        identity = stamp[0][3:] if stamp is not None else []
        for table in TABLES:
            columns = _column_names(con, table)
            pk_columns = _pk_names(con, table)
            if not columns or not pk_columns:
                raise sqlite3.DatabaseError(f"unsupported {table} identity schema")
            table_uri = _table_checkpoint_uri(session, table)
            checkpoint = None if dry_run else store.checkpoint(PRODUCER, table_uri)
            previous: dict[str, Any] = {}
            if checkpoint is not None:
                try:
                    value = json.loads(checkpoint["source_fingerprint"])
                    if isinstance(value, dict):
                        previous = value
                except (TypeError, ValueError):
                    pass
            old_schema = previous.get("schema")
            schema_changed = (
                isinstance(old_schema, str) and old_schema != present[table]
            )
            if schema_changed:
                change = _record_gap(
                    store,
                    session.source_uri,
                    f"{table} schema changed; evidence capture continued",
                    from_locator=hashlib.sha256(
                        previous["schema"].encode()
                    ).hexdigest(),
                    to_locator=hashlib.sha256(present[table].encode()).hexdigest(),
                    dry_run=dry_run,
                )
                result["gaps"] += change
                result["failed"] = max(result["failed"], change)
            column_names = (
                {
                    row[1].lower()
                    for row in con.execute(f'PRAGMA table_xinfo("{table}")')
                }
                if table in rowid_tables
                else set()
            )
            rowid_alias = next(
                (
                    name
                    for name in ("_rowid_", "rowid", "oid")
                    if name not in column_names
                ),
                None,
            )
            proof = previous.get("pages", {})
            old_row_keys = previous.get("row_keys", {})
            if not (
                identity
                and not schema_changed
                and identity == previous.get("identity")
                and schema_version == previous.get("schema_version")
                and isinstance(proof, dict)
                and proof.get("version") == ROW_CHECKPOINT_VERSION
                and isinstance(proof.get("rows"), dict)
                and isinstance(proof.get("leaves"), dict)
                and len(proof["rows"]) == previous.get("count")
                and isinstance(old_row_keys, dict)
                and old_row_keys.keys() == proof["rows"].keys()
            ):
                proof = {}
            current = {}
            changed = None
            row_keys: dict[str, str] = {}
            keys: Counter[str] = Counter()
            if image is not None and table in rowid_tables and rowid_alias is not None:
                current, bytes_hashed = _table_page_proof(con, image, table, proof)
                result["proof_bytes_hashed"] += bytes_hashed
                if proof:
                    changed = []
                    for key, value in current["rows"].items():
                        if proof["rows"].get(key) == value:
                            row_keys[key] = old_row_keys[key]
                        else:
                            changed.append(key)
                    result["skipped"] += len(row_keys)
            count = 0
            max_key = ""
            captured_all = True
            row_iterator = _changed_sqlite_rows(
                con,
                table,
                columns,
                pk_columns,
                rowid_alias if current else None,
                changed,
            )
            for row in row_iterator:
                count += 1
                result["rows_read"] += 1
                row_bytes = canonical_row_bytes(table, columns, row)
                row_hash = hashlib.sha256(row_bytes).hexdigest()
                primary_key = _primary_key(row, pk_columns)
                keys[primary_key] += 1
                if current:
                    row_keys[str(row[-1])] = primary_key
                max_key = primary_key
                locator = f"{table}:row:{primary_key}:sha256:{row_hash}"
                if (
                    store.db.execute(
                        "SELECT 1 FROM event WHERE producer=? AND source_uri=? AND source_locator=?",
                        (PRODUCER, session.source_uri, locator),
                    ).fetchone()
                    is not None
                ):
                    result["skipped"] += 1
                    continue
                try:
                    projection, parsed, saw_blob = _row_projection(row, columns)
                except Exception:  # noqa: BLE001 - retain the unparsed raw row
                    projection, parsed, saw_blob = "", False, True
                result["protobuf_parsed"] += int(parsed)
                result["unparsed"] += int(saw_blob and not parsed)
                raw = encode_row(table, columns, row, projection)
                sequence = (
                    _as_int(row[pk_columns[0]])
                    if isinstance(row[pk_columns[0]], int)
                    else None
                )
                try:
                    created = _put_event(
                        store,
                        session,
                        locator,
                        raw,
                        event_type=f"{table}.row",
                        batch=batch,
                        dry_run=dry_run,
                        source_seq=sequence,
                    )
                except SourceMutated:
                    result["gaps"] += _record_gap(
                        store,
                        session.source_uri,
                        f"{table} event identity collision",
                        from_locator=locator,
                        dry_run=dry_run,
                    )
                    result["failed"] = 1
                    captured_all = False
                    continue
                if created:
                    result["created"] += 1
                elif not dry_run:
                    result["skipped"] += 1

            row_iterator = None
            if current:
                expected = len(current["rows"]) if changed is None else len(changed)
                if count != expected:
                    raise sqlite3.DatabaseError(
                        f"{table} page proof disagrees with SQL"
                    )
            if changed is not None:
                count = len(current["rows"])
                keys = Counter(row_keys.values())
                pk = ",".join(map(_quoted, pk_columns))
                descending = ",".join(f"{_quoted(name)} DESC" for name in pk_columns)
                last = con.execute(
                    f'SELECT {pk} FROM "{table}" ORDER BY {descending} LIMIT 1'
                ).fetchone()
                max_key = _primary_key(last, pk_columns) if last is not None else ""
            old_count = _as_int(previous.get("count"))
            old_keys = previous.get("keys", [])
            removed_keys = (
                Counter(key for key in old_keys if isinstance(key, str)) - keys
                if isinstance(old_keys, list)
                else Counter()
            )
            if previous and (count < old_count or removed_keys):
                removed_digest = (
                    hashlib.sha256(
                        _json_bytes(sorted(removed_keys.items()))
                    ).hexdigest()
                    if removed_keys and count >= old_count
                    else ""
                )
                gap = _record_gap(
                    store,
                    session.source_uri,
                    f"{table} rows shrank or were removed; retained events are not deleted",
                    from_locator=(
                        f"count={old_count};max={previous.get('max_key', '')}"
                        + (f";removed={removed_digest}" if removed_digest else "")
                    ),
                    to_locator=f"count={count};max={max_key}",
                    dry_run=dry_run,
                )
                result["gaps"] += gap
                result["failed"] = max(result["failed"], gap)
            if not dry_run and captured_all:
                fingerprint = json.dumps(
                    {
                        "count": count,
                        "max_key": max_key,
                        "schema": present[table],
                        "schema_version": schema_version,
                        "identity": identity,
                        "keys": sorted(keys.elements()),
                        "pages": current,
                        "row_keys": row_keys,
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                )
                if (
                    checkpoint is None
                    or checkpoint["source_fingerprint"] != fingerprint
                ):
                    store.set_checkpoint(
                        PRODUCER,
                        table_uri,
                        source_fingerprint=fingerprint,
                        committed_locator=f"count={count};max={max_key}",
                        adapter_version=ADAPTER_VERSION,
                    )
        if not path.is_file():
            raise sqlite3.OperationalError("conversation database vanished mid-scan")
        # Closing any raw fd on the database can release SQLite’s POSIX locks.
        con.close()
        con = None
        if (
            not dry_run
            and not result["failed"]
            and stamp is not None
            and stamp == sqlite_source_stamp(path)
        ):
            save_stat_checkpoint(
                store,
                PRODUCER,
                checkpoint_uri,
                ADAPTER_VERSION,
                {"db": [scan_started_ns, stamp]},
            )
    except (sqlite3.Error, OSError) as exc:
        known_empty = False
        reason = DB_UNAVAILABLE
        if isinstance(exc, EmptyConversationDatabase):
            reason = EMPTY_DB_SCHEMA
            if not dry_run and not _has_table_checkpoint(store, session):
                # Legacy reports used a generic reason. Only grandfather old gaps
                # for sources whose database rows have never been captured.
                captured = store.db.execute(
                    "SELECT 1 FROM event WHERE producer=? AND source_uri=? "
                    "AND event_type LIKE '%.row' LIMIT 1",
                    (PRODUCER, session.source_uri),
                ).fetchone()
                known_empty = (
                    captured is None
                    and store.db.execute(
                        "SELECT 1 FROM ingest_gap WHERE producer=? AND source_uri=? "
                        "AND from_locator IS NULL AND to_locator IS NULL AND "
                        "(reason=? OR (reason=? AND detected_at < ?)) LIMIT 1",
                        (
                            PRODUCER,
                            session.source_uri,
                            EMPTY_DB_SCHEMA,
                            DB_UNAVAILABLE,
                            LEGACY_DB_GAP_CUTOFF,
                        ),
                    ).fetchone()
                    is not None
                )
        if not known_empty:
            result["gaps"] += _record_gap(
                store,
                session.source_uri,
                reason,
                dry_run=dry_run,
            )
            result["failed"] = 1
    finally:
        try:
            if row_iterator is not None:
                row_iterator.close()
        finally:
            if con is not None:
                con.close()


def scan_session(
    store: EvidenceStore,
    session: Session,
    *,
    batch: str,
    dry_run: bool = False,
    scan_started_ns: int | None = None,
) -> dict[str, int]:
    if scan_started_ns is None:
        scan_started_ns = time.time_ns()
    result = {
        "sessions": 1,
        "rows_read": 0,
        "proof_bytes_hashed": 0,
        "files_read": 0,
        "brain_files": 0,
        "created": 0,
        "skipped": 0,
        "unparsed": 0,
        "protobuf_parsed": 0,
        "gaps": 0,
        "failed": 0,
    }
    for key, value in _ingest_metadata(
        store, session, batch=batch, dry_run=dry_run, scan_started_ns=scan_started_ns
    ).items():
        result[key] = result.get(key, 0) + value

    if session.db_path is None:
        # ACP metadata-only sessions are legitimate unless this URI had prior rows.
        if _has_table_checkpoint(store, session):
            missing_gap = _record_gap(
                store,
                session.source_uri,
                "previously checkpointed conversation database is missing",
                dry_run=dry_run,
            )
            result["gaps"] += missing_gap
            result["failed"] = 1 if dry_run else missing_gap
    else:
        _scan_database(
            store,
            session,
            batch=batch,
            dry_run=dry_run,
            scan_started_ns=scan_started_ns,
            result=result,
        )

    for key, value in _ingest_brain(
        store, session, batch=batch, dry_run=dry_run, scan_started_ns=scan_started_ns
    ).items():
        result[key] = result.get(key, 0) + value
    return result


def scan(
    store: EvidenceStore,
    *,
    roots: dict[str, Path] | None = None,
    store_filter: str | None = None,
    batch: str | None = None,
    dry_run: bool = False,
    limit: int | None = None,
) -> dict[str, int]:
    """Scan the selected Antigravity stores using stat and SQLite page checkpoints."""
    scan_started_ns = time.time_ns()
    totals = {
        "sessions": 0,
        "rows_read": 0,
        "proof_bytes_hashed": 0,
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
    configured = STORE_ROOTS if roots is None else roots
    if store_filter is not None and store_filter not in configured:
        totals["failed"] = 1
        totals["gaps"] += _record_gap(
            store,
            f"{PRODUCER}://{store_filter}/unknown",
            "requested store is outside the allow-list",
            dry_run=dry_run,
        )
        return totals
    selected = (
        {name: path for name, path in configured.items() if name == store_filter}
        if store_filter
        else configured
    )
    sessions = discover_sessions(selected)
    if limit is not None:
        sessions = sessions[: max(0, limit)]
    batch = batch or f"{PRODUCER}:{now_iso()}"
    for session in sessions:
        current = scan_session(
            store,
            session,
            batch=batch,
            dry_run=dry_run,
            scan_started_ns=scan_started_ns,
        )
        for key in totals:
            totals[key] += current.get(key, 0)
    totals["blobs_read"] = totals["rows_read"]
    totals["graph_raw"] = totals["protobuf_parsed"]
    if limit is None and not dry_run:
        present_sources = {session.source_uri for session in sessions}
        prefixes = tuple(f"agy://{name}/" for name in selected)
        checkpoints = store.db.execute(
            "SELECT source_uri FROM ingest_checkpoint WHERE producer=? AND source_uri LIKE '%#table=%'",
            (PRODUCER,),
        ).fetchall()
        checked_missing: set[str] = set()
        for row in checkpoints:
            checkpoint_uri = str(row["source_uri"])
            base_uri = checkpoint_uri.split("#table=", 1)[0]
            if not base_uri.startswith(prefixes) or base_uri in present_sources:
                continue
            if base_uri in checked_missing:
                continue
            checked_missing.add(base_uri)
            missing_gap = _record_gap(
                store,
                base_uri,
                "previously checkpointed conversation database is no longer present",
            )
            totals["gaps"] += missing_gap
            totals["failed"] = max(totals["failed"], missing_gap)
    return totals


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Ingest Antigravity conversation evidence into S1"
    )
    parser.add_argument("--db", default=None, help="S1 control database")
    parser.add_argument("--cas", default=None, help="S1 CAS root")
    sub = parser.add_subparsers(dest="command", required=True)
    command = sub.add_parser("scan", help="ingest allow-listed Antigravity stores")
    command.add_argument("--dry-run", action="store_true")
    command.add_argument(
        "--limit", type=int, default=None, help="limit conversation UUIDs"
    )
    command.add_argument("--store", choices=tuple(STORE_ROOTS), default=None)
    args = parser.parse_args(argv)
    kwargs: dict[str, Any] = {}
    if args.db:
        kwargs["db_path"] = args.db
    if args.cas:
        kwargs["cas_root"] = args.cas
    store = EvidenceStore(**kwargs)
    try:
        result = scan(
            store,
            store_filter=args.store,
            dry_run=args.dry_run,
            limit=args.limit,
        )
        # The cycle runner extracts numeric JSON values and logs them as key=value.
        print(json.dumps({"dry_run": int(args.dry_run), **result}, sort_keys=True))
        return 1 if result["failed"] else 0
    finally:
        store.close()


if __name__ == "__main__":
    raise SystemExit(main())
