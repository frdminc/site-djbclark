#!/usr/bin/env python3
"""Hermes event sink for S1 (Phase B), with held read-only remote export/stream support.

Hermes keeps every message and tool event in `~/.hermes/state.db`. That
database stays authoritative and source-compatible — this adapter only reads
it, copying each row into S1 as evidence so the record survives independently
of Hermes's own retention, compaction, and pruning.

Identity invariant (Hermes bigmac -> vps-hub migration):
  Checkpoints and event uniqueness keys are `(producer, source_uri, source_locator)`,
  and `event_id` is derived from `source_uri`. The authoritative bigmac S1 store
  already holds the historical Hermes stream under `LEGACY_SOURCE_URI`
  (`file:///Users/djbclark/.hermes/state.db`). When ingesting post-cutover rows from
  `vps-hub` via the read-only remote export stream (`export` + `sink --remote-ssh`),
  preserve `LEGACY_SOURCE_URI` as the stable logical identity so the stream resumes
  cleanly from the existing checkpoint without creating a second checkpoint or
  duplicating the Hermes corpus.

Usage:
    s1_hermes.py sink                                  # local ingest, resuming
    s1_hermes.py sink --dry-run
    s1_hermes.py sink --limit 5000
    s1_hermes.py export --after-id 296825              # read-only framed NDJSON export
    s1_hermes.py sink --remote-ssh vps-hub             # ingest framed stream over SSH
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import shlex
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
from collections.abc import Callable
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable

sys.path.insert(0, str(Path(__file__).resolve().parent))

from s1_evidence import EvidenceStore, SourceMutated, now_iso  # noqa: E402

PRODUCER = "hermes"
ADAPTER_VERSION = "hermes-sink-1"
DEFAULT_CHECKPOINT_EVERY = 200
SIGTERM_EXIT_CODE = 128 + int(signal.SIGTERM)
STATE_DB = Path.home() / ".hermes" / "state.db"
LEGACY_SOURCE_URI = "file:///Users/djbclark/.hermes/state.db"
DEFAULT_REMOTE_EXPORT_CMD = "/home/djbclark/ops/site-public-djbclark/bin/s1_hermes.py"


def _non_negative_int(value: str) -> int:
    try:
        parsed = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(f"invalid int value: {value!r}") from exc
    if parsed < 0:
        raise argparse.ArgumentTypeError("must be >= 0")
    return parsed

# Content columns only. Anything Hermes rewrites in place is excluded — see the
# module docstring for why that is a correctness requirement, not tidiness.
CONTENT_COLUMNS = (
    "id", "session_id", "role", "content", "tool_call_id", "tool_calls",
    "tool_name", "timestamp", "token_count", "finish_reason", "reasoning",
    "reasoning_content", "reasoning_details", "codex_reasoning_items",
    "codex_message_items", "platform_message_id", "api_content",
)
MUTABLE_COLUMNS = ("observed", "active", "compacted", "effect_disposition",
                   "display_kind", "display_metadata")

ROLE_MAP = {
    "user": ("user", "human"),
    "assistant": ("assistant", "model"),
    "tool": ("tool", "tool"),
    "system": ("system", "system"),
    "session_meta": ("system", "system"),
}


class StreamProtocolError(RuntimeError):
    """Raised when a remote export stream is failed, truncated, corrupted, or invalid."""


def row_dict(row: sqlite3.Row | dict[str, Any]) -> dict[str, Any]:
    keys = row.keys()
    return {k: row[k] for k in CONTENT_COLUMNS if k in keys}


def row_bytes(row: sqlite3.Row | dict[str, Any]) -> bytes:
    """Canonical JSON for the content columns — the row's 'producer bytes'."""
    payload = row_dict(row)
    return json.dumps(payload, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def to_utc(ts: Any) -> tuple[str, str]:
    """Hermes stores epoch seconds as REAL; fall back honestly if absent."""
    try:
        dt = datetime.fromtimestamp(float(ts), timezone.utc)
        return dt.replace(microsecond=0).isoformat().replace("+00:00", "Z"), "producer"
    except (TypeError, ValueError, OverflowError, OSError):
        return now_iso(), "ingest"


def _validate_stream_payload(payload: Any) -> int:
    """Validate the fields the sink binds to the evidence store."""
    if not isinstance(payload, dict):
        raise StreamProtocolError("row frame missing object payload")
    row_id = payload.get("id")
    if type(row_id) is not int or not 1 <= row_id <= 2**63 - 1:
        raise StreamProtocolError("row id must be a positive SQLite integer")
    for field in ("session_id", "role"):
        if not isinstance(payload.get(field), str):
            raise StreamProtocolError(f"row {row_id} requires a text {field}")
    for field in ("tool_name", "tool_call_id"):
        if field not in payload or (
            payload[field] is not None and not isinstance(payload[field], str)
        ):
            raise StreamProtocolError(f"row {row_id} requires a text or null {field}")
    if payload.get("timestamp") is not None and type(payload["timestamp"]) not in (
        int, float, str,
    ):
        raise StreamProtocolError(f"row {row_id} has an invalid timestamp")
    return row_id


def _last_checkpoint_id(store: EvidenceStore, uri: str, *, strict: bool = False) -> int:
    checkpoint = store.checkpoint(PRODUCER, uri)
    if checkpoint is None or not checkpoint["committed_locator"]:
        return 0
    loc = str(checkpoint["committed_locator"])
    if not loc.startswith("messages:") or not loc[len("messages:"):].isdigit():
        if strict:
            raise StreamProtocolError(f"malformed committed_locator in checkpoint: {loc!r}")
        return 0
    return int(loc.split(":", 1)[1])


def export_rows(
    state_db: Path = STATE_DB,
    *,
    after_id: int = 0,
    include_boundary: bool = False,
    limit: int | None = None,
) -> list[str]:
    """Read local Hermes state.db strictly read-only and emit framed NDJSON lines + integrity trailer."""
    if not state_db.is_file():
        raise FileNotFoundError(f"Hermes state.db not found: {state_db}")
    con = sqlite3.connect(f"file:{state_db}?mode=ro", uri=True, timeout=10.0)
    con.row_factory = sqlite3.Row
    op = ">=" if include_boundary else ">"
    query = f"SELECT * FROM messages WHERE id {op} ? ORDER BY id"
    if limit is not None:
        query += f" LIMIT {int(limit)}"

    lines: list[str] = []
    digest = hashlib.sha256()
    count = 0
    max_id = after_id
    try:
        for row in con.execute(query, (int(after_id),)):
            payload = row_dict(row)
            raw = row_bytes(payload)
            digest.update(raw)
            digest.update(b"\n")
            rid = int(payload["id"])
            max_id = max(max_id, rid)
            count += 1
            lines.append(json.dumps({"type": "row", "id": rid, "payload": payload},
                                    sort_keys=True, separators=(",", ":"), ensure_ascii=False))
    finally:
        con.close()

    lines.append(json.dumps({
        "type": "end",
        "count": count,
        "after_id": int(after_id),
        "max_id": max_id,
        "sha256": digest.hexdigest(),
    }, sort_keys=True, separators=(",", ":")))
    return lines


def _ingest_one_row(
    store: EvidenceStore,
    uri: str,
    batch: str,
    row: sqlite3.Row | dict[str, Any],
    *,
    dry_run: bool,
    strict_mutation: bool = False,
) -> tuple[int, bool, bool]:
    """Ingest one canonical row. Returns (row_id, created, skipped)."""
    raw = row_bytes(row)
    rid = int(row["id"])
    role, origin = ROLE_MAP.get(str(row.get("role") if isinstance(row, dict) else row["role"]), ("unknown", "system"))
    ts_val = row.get("timestamp") if isinstance(row, dict) else row["timestamp"]
    ts_utc, ts_source = to_utc(ts_val)
    if dry_run:
        return rid, False, False
    try:
        event_id, was_created = store.put_event(
            producer=PRODUCER,
            source_uri=uri,
            source_locator=f"messages:{rid}",
            raw=raw,
            ts_utc=ts_utc,
            ts_source=ts_source,
            role=role,
            origin=origin,
            event_type=f"message.{row['role']}",
            tool_name=row["tool_name"],
            tool_call_id=row["tool_call_id"],
            producer_session_id=row["session_id"],
            source_seq=rid,
            scope="hermes",
            ingest_batch=batch,
            media_type="application/json",
        )
    except SourceMutated as exc:
        if strict_mutation:
            raise StreamProtocolError(f"committed row messages:{rid} mutated across remote boundary: {exc}") from exc
        store.record_gap(PRODUCER, uri, "content columns changed for a committed row",
                         from_locator=f"messages:{rid}")
        return rid, False, True
    if row["session_id"]:
        store.assign_conversation(event_id, f"{PRODUCER}:{row['session_id']}",
                                  assigned_by=ADAPTER_VERSION, confidence=1.0)
    return rid, bool(was_created), False


def sink_stream(
    store: EvidenceStore,
    lines: Iterable[str],
    *,
    source_uri: str = LEGACY_SOURCE_URI,
    allow_non_legacy_uri: bool = False,
    batch: str | None = None,
    dry_run: bool = False,
    require_boundary: bool = False,
    drained_checkpoint_id: int | None = None,
    activation: datetime | None = None,
) -> dict[str, Any]:
    """Validate an entire framed export stream BEFORE ingesting/advancing the checkpoint.

    Fails closed (raises StreamProtocolError, leaves checkpoint & store unchanged) on any
    truncated, corrupted, out-of-order, mismatched-checkpoint, mutated-boundary, or invalid stream.
    """
    if not allow_non_legacy_uri and source_uri != LEGACY_SOURCE_URI:
        raise StreamProtocolError(
            f"remote source_uri must preserve {LEGACY_SOURCE_URI!r} (got {source_uri!r}; refusing second corpus)"
        )
    last_id = _last_checkpoint_id(store, source_uri, strict=True)
    if drained_checkpoint_id is not None and last_id != drained_checkpoint_id:
        raise StreamProtocolError("current checkpoint differs from the drained source baseline")

    parsed_rows: list[dict[str, Any]] = []
    digest = hashlib.sha256()
    trailer: dict[str, Any] | None = None
    prev_id: int | None = None

    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        if trailer is not None:
            raise StreamProtocolError("unexpected trailing data after stream end frame")
        try:
            frame = json.loads(line)
        except ValueError as exc:
            raise StreamProtocolError(f"invalid JSON frame: {exc}") from exc
        if not isinstance(frame, dict) or "type" not in frame:
            raise StreamProtocolError("malformed frame missing type")
        ftype = frame["type"]
        if ftype == "row":
            payload = frame.get("payload")
            rid = _validate_stream_payload(payload)
            if type(frame.get("id")) is not int or frame["id"] != rid:
                raise StreamProtocolError(f"row {rid} does not match the frame id")
            if prev_id is not None and rid <= prev_id:
                raise StreamProtocolError(f"non-monotonic row id {rid} after {prev_id}")
            prev_id = rid
            try:
                digest.update(row_bytes(payload))
            except (ValueError, RecursionError) as exc:
                raise StreamProtocolError(f"row {rid} cannot be encoded as evidence") from exc
            digest.update(b"\n")
            parsed_rows.append(payload)
        elif ftype == "end":
            trailer = frame
        else:
            raise StreamProtocolError(f"unknown frame type: {ftype!r}")

    if trailer is None:
        raise StreamProtocolError("truncated stream: missing end frame")
    if type(trailer.get("count")) is not int or trailer["count"] != len(parsed_rows):
        raise StreamProtocolError(
            f"stream row count mismatch: trailer={trailer.get('count')} actual={len(parsed_rows)}"
        )
    if str(trailer.get("sha256", "")) != digest.hexdigest():
        raise StreamProtocolError("stream sha256 digest mismatch")
    if type(trailer.get("after_id")) is not int or trailer["after_id"] != last_id:
        raise StreamProtocolError(
            f"stream trailer after_id={trailer.get('after_id')!r} does not match checkpoint {last_id}"
        )
    expected_max = max((int(p["id"]) for p in parsed_rows), default=last_id)
    if type(trailer.get("max_id")) is not int or trailer["max_id"] != expected_max:
        raise StreamProtocolError(
            f"stream trailer max_id={trailer.get('max_id')!r} does not match observed {expected_max}"
        )
    if parsed_rows and int(parsed_rows[0]["id"]) < last_id:
        raise StreamProtocolError(
            f"stream first row id={parsed_rows[0]['id']} predates checkpoint {last_id}"
        )

    # N1: With require_boundary=True (--include-boundary), the stream MUST start at the
    # committed checkpoint id, match an existing S1 event, and pass exact raw_sha256 check!
    boundary_verified = False
    boundary_verified_count = 0
    expected_post_activation = set()
    if require_boundary:
        if last_id <= 0:
            raise StreamProtocolError("--include-boundary requires an existing committed checkpoint (last_id > 0)")
        if not parsed_rows:
            raise StreamProtocolError(f"--include-boundary stream is empty; expected boundary row messages:{last_id}")
        first_id = int(parsed_rows[0]["id"])
        if first_id != last_id:
            raise StreamProtocolError(
                f"--include-boundary requires first streamed row id == checkpoint {last_id} (got {first_id})"
            )

    # Verify existing rows before any writes, including rows left by a prior interrupted ingest.
    for payload in parsed_rows:
        rid = int(payload["id"])
        existing = store.db.execute(
            "SELECT raw_sha256 FROM event WHERE producer=? AND source_uri=? AND source_locator=?",
            (PRODUCER, source_uri, f"messages:{rid}"),
        ).fetchone()
        if existing is None:
            if require_boundary and rid == last_id:
                raise StreamProtocolError(
                    f"--include-boundary requires existing S1 event for messages:{last_id} (not found)"
                )
            if activation is not None and rid > last_id:
                utc, origin = to_utc(payload.get("timestamp"))
                if origin == "producer" and datetime.fromisoformat(utc.replace("Z", "+00:00")) >= activation:
                    expected_post_activation.add(rid)
            continue
        if existing["raw_sha256"] != hashlib.sha256(row_bytes(payload)).hexdigest():
            raise StreamProtocolError(
                f"row messages:{rid} raw hash mismatch (checkpoint preserved at messages:{last_id})"
            )
        if rid == last_id:
            boundary_verified_count += 1

    if require_boundary:
        if boundary_verified_count != 1:
            raise StreamProtocolError(
                f"--include-boundary requires exactly 1 verified boundary row for messages:{last_id} (got {boundary_verified_count})"
            )
        boundary_verified = True
    if drained_checkpoint_id is not None and not expected_post_activation:
        raise StreamProtocolError("receipt requires a new post-activation event after the verified checkpoint")

    batch = batch or f"hermes-sink-remote:{now_iso()}"
    created = skipped = 0
    boundary_created = False
    max_id = last_id
    post_activation_event_at = None

    for payload in parsed_rows:
        rid, was_created, was_skipped = _ingest_one_row(
            store, source_uri, batch, payload, dry_run=dry_run, strict_mutation=True,
        )
        if was_created:
            created += 1
            if rid == last_id:
                boundary_created = True
            if rid in expected_post_activation:
                post_activation_event_at = to_utc(payload.get("timestamp"))[0]
        if was_skipped:
            skipped += 1
        max_id = max(max_id, rid)

    if not dry_run and parsed_rows and max_id >= last_id:
        store.set_checkpoint(
            PRODUCER, source_uri,
            source_fingerprint=f"messages:max={max_id}",
            committed_locator=f"messages:{max_id}",
            adapter_version=ADAPTER_VERSION,
        )
    return {
        "read": len(parsed_rows),
        "created": created,
        "skipped": skipped,
        "from_id": last_id,
        "to_id": max_id,
        "source_uri": source_uri,
        "boundary_verified": boundary_verified,
        "boundary_created": boundary_created,
        "post_activation_event_at_utc": post_activation_event_at,
    }


def verify_bad_stream_preserved(
    store: EvidenceStore,
    *,
    source_uri: str = LEGACY_SOURCE_URI,
) -> bool:
    """Run a real negative truncated-stream probe against a temporary backup copy of the S1 store.

    Never mutates the live store. Returns True ONLY when a truncated stream raises
    StreamProtocolError AND leaves both checkpoint and event count unchanged on the copy.
    """
    with tempfile.TemporaryDirectory(prefix="s1-neg-probe-") as td:
        tmp_db = Path(td) / "s1.sqlite3"
        tmp_cas = Path(td) / "cas"
        dst = sqlite3.connect(str(tmp_db))
        try:
            store.db.backup(dst)
        finally:
            dst.close()
        probe = EvidenceStore(db_path=tmp_db, cas_root=tmp_cas)
        try:
            before_cp = probe.checkpoint(PRODUCER, source_uri)
            before_loc = before_cp["committed_locator"] if before_cp else None
            before_cnt = probe.db.execute(
                "SELECT COUNT(*) FROM event WHERE producer=? AND source_uri=?",
                (PRODUCER, source_uri),
            ).fetchone()[0]
            last_id = _last_checkpoint_id(probe, source_uri)
            truncated_payload = {
                "id": last_id + 1,
                "session_id": "neg-probe",
                "role": "user",
                "content": "truncated-probe",
                "timestamp": 1.0,
                "tool_name": None,
                "tool_call_id": None,
            }
            truncated_stream = [
                json.dumps({"type": "row", "id": last_id + 1, "payload": truncated_payload})
            ]
            raised = False
            try:
                sink_stream(probe, truncated_stream, source_uri=source_uri)
            except StreamProtocolError:
                raised = True
            after_cp = probe.checkpoint(PRODUCER, source_uri)
            after_loc = after_cp["committed_locator"] if after_cp else None
            after_cnt = probe.db.execute(
                "SELECT COUNT(*) FROM event WHERE producer=? AND source_uri=?",
                (PRODUCER, source_uri),
            ).fetchone()[0]
            return raised and after_loc == before_loc and after_cnt == before_cnt
        finally:
            probe.close()


def sink_remote_ssh(
    store: EvidenceStore,
    ssh_host: str,
    *,
    source_uri: str = LEGACY_SOURCE_URI,
    remote_cmd: str = DEFAULT_REMOTE_EXPORT_CMD,
    remote_state_db: str | None = None,
    batch: str | None = None,
    dry_run: bool = False,
    limit: int | None = None,
    include_boundary: bool = False,
    drained_checkpoint_id: int | None = None,
    activation: datetime | None = None,
    timeout_s: float = 120.0,
) -> dict[str, Any]:
    """Fetch a read-only framed NDJSON export over SSH and ingest into the local S1 store."""
    last_id = _last_checkpoint_id(store, source_uri)
    # N6: --state-db is a top-level s1_hermes.py option and MUST precede the `export` subcommand!
    remote_argv = [*shlex.split(remote_cmd)]
    if remote_state_db:
        remote_argv.extend(["--state-db", remote_state_db])
    remote_argv.extend(["export", "--after-id", str(last_id)])
    if include_boundary:
        remote_argv.append("--include-boundary")
    if limit is not None:
        remote_argv.extend(["--limit", str(int(limit))])

    remote_shell_cmd = shlex.join(remote_argv)
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=15", "--", ssh_host, remote_shell_cmd]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout_s, check=False)
    except (OSError, subprocess.SubprocessError) as exc:
        raise StreamProtocolError(f"remote SSH export failed: {exc}") from exc
    if proc.returncode != 0:
        raise StreamProtocolError(f"remote SSH export exited {proc.returncode}")
    return sink_stream(
        store,
        proc.stdout.splitlines(),
        source_uri=source_uri,
        batch=batch,
        dry_run=dry_run,
        require_boundary=include_boundary,
        drained_checkpoint_id=drained_checkpoint_id,
        activation=activation,
    )


def sink(
    store: EvidenceStore,
    state_db: Path = STATE_DB,
    *,
    source_uri: str | None = None,
    batch: str | None = None,
    dry_run: bool = False,
    limit: int | None = None,
    checkpoint_every: int = DEFAULT_CHECKPOINT_EVERY,
    should_stop: Callable[[], bool] | None = None,
) -> dict[str, Any]:
    if isinstance(checkpoint_every, bool) or checkpoint_every < 0:
        raise ValueError("checkpoint_every must be non-negative")
    if not state_db.exists():
        missing_result: dict[str, Any] = {
            "read": 0,
            "created": 0,
            "skipped": 0,
            "from_id": 0,
            "to_id": 0,
            "state_db_missing": True,
        }
        if should_stop is not None and should_stop():
            missing_result["interrupted"] = True
        return missing_result
    uri = source_uri or state_db.resolve().as_uri()
    batch = batch or f"hermes-sink:{now_iso()}"
    last_id = _last_checkpoint_id(store, uri)
    if should_stop is not None and should_stop():
        return {
            "read": 0,
            "created": 0,
            "skipped": 0,
            "from_id": last_id,
            "to_id": last_id,
            "source_uri": uri,
            "interrupted": True,
        }

    # Read-only: never hold a write lock on Hermes's live database.
    con = sqlite3.connect(f"file:{state_db}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    query = "SELECT * FROM messages WHERE id > ? ORDER BY id"
    if limit:
        query += f" LIMIT {int(limit)}"

    created = seen = skipped = 0
    max_id = last_id
    committed_max_id: int | None = None
    unsaved = 0
    interrupted = False

    def flush_checkpoint() -> None:
        nonlocal unsaved
        if not dry_run and unsaved > 0 and committed_max_id is not None:
            store.set_checkpoint(
                PRODUCER,
                uri,
                source_fingerprint=f"messages:max={committed_max_id}",
                committed_locator=f"messages:{committed_max_id}",
                adapter_version=ADAPTER_VERSION,
            )
            unsaved = 0

    try:
        if should_stop is not None and should_stop():
            interrupted = True
        else:
            for row in con.execute(query, (last_id,)):
                if should_stop is not None and should_stop():
                    interrupted = True
                    break
                seen += 1
                rid, was_created, was_skipped = _ingest_one_row(
                    store, uri, batch, row, dry_run=dry_run
                )
                if was_created:
                    created += 1
                if was_skipped:
                    skipped += 1
                elif not dry_run:
                    committed_max_id = (
                        rid
                        if committed_max_id is None
                        else max(committed_max_id, rid)
                    )
                    unsaved += 1
                    if checkpoint_every > 0 and unsaved >= checkpoint_every:
                        flush_checkpoint()
                max_id = max(max_id, rid)
    finally:
        con.close()

    flush_checkpoint()
    result: dict[str, Any] = {
        "read": seen,
        "created": created,
        "skipped": skipped,
        "from_id": last_id,
        "to_id": max_id,
        "source_uri": uri,
    }
    if interrupted:
        result["interrupted"] = True
    return result


def build_s1_boundary_receipt(
    store: EvidenceStore,
    *,
    run_id: str,
    host: str | None = None,
    source_uri: str = LEGACY_SOURCE_URI,
    result: dict[str, Any],
    cutover_started_at_utc: str,
    bad_stream_preserved: bool,
) -> dict[str, Any]:
    """Emit a canonically sealed S1 boundary receipt directly from the live S1 store."""
    if not run_id or not run_id.strip():
        raise ValueError("non-empty run_id required for S1 boundary receipt")
    pre_id = result["from_id"]
    post_id = _last_checkpoint_id(store, source_uri, strict=True)
    if (
        result["boundary_verified"] is not True
        or result["boundary_created"] is not False
        or result["created"] <= 0
        or result["post_activation_event_at_utc"] is None
        or post_id != result["to_id"]
        or post_id <= pre_id
    ):
        raise StreamProtocolError("receipt requires a verified replay and committed checkpoint advancement")
    row = store.db.execute(
        "SELECT COUNT(DISTINCT source_uri) FROM ingest_checkpoint WHERE producer = ?",
        (PRODUCER,),
    ).fetchone()
    uri_count = int(row[0]) if row and row[0] is not None else 0
    body = {
        "schema_version": 2,
        "run_id": run_id.strip(),
        "host": (host or socket.gethostname()).split(".")[0].lower(),
        "collected_at_utc": now_iso(),
        "source_uri": source_uri,
        "replay_created": result["boundary_created"],
        "replay_hash_match": result["boundary_verified"],
        "hermes_uri_count": uri_count,
        "bad_stream_preserved": bool(bad_stream_preserved),
        "pre_checkpoint_id": pre_id,
        "boundary_id": pre_id,
        "post_checkpoint_id": post_id,
        "created_events": result["created"],
        "cutover_started_at_utc": cutover_started_at_utc,
        "post_activation_event_at_utc": result["post_activation_event_at_utc"],
    }
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")
    body["receipt_sha256"] = hashlib.sha256(canonical).hexdigest()
    return body


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Ingest or export Hermes events for S1")
    parser.add_argument("--db", default=None, help="S1 database")
    parser.add_argument("--cas", default=None)
    parser.add_argument("--state-db", default=str(STATE_DB))
    sub = parser.add_subparsers(dest="command", required=True)

    s = sub.add_parser("sink", help="ingest new Hermes messages, resuming")
    s.add_argument("--dry-run", action="store_true")
    s.add_argument("--limit", type=int, default=None)
    s.add_argument(
        "--checkpoint-every",
        type=_non_negative_int,
        default=DEFAULT_CHECKPOINT_EVERY,
        help=(
            f"flush checkpoint every N committed rows "
            f"(default {DEFAULT_CHECKPOINT_EVERY}; 0 = end of scan only)"
        ),
    )
    s.add_argument("--source-uri", default=None, help="Logical source_uri (defaults to LEGACY_SOURCE_URI with --remote-ssh)")
    s.add_argument("--remote-ssh", default=None, help="Read-only SSH host running `s1_hermes.py export` (e.g. vps-hub)")
    s.add_argument("--remote-cmd", default=DEFAULT_REMOTE_EXPORT_CMD)
    s.add_argument("--remote-state-db", default=None)
    s.add_argument("--include-boundary", action="store_true")
    s.add_argument("--emit-receipt", type=Path, default=None, help="Write canonically sealed S1 boundary receipt JSON")
    s.add_argument("--run-id", default=None, help="Rollout run_id when emitting S1 boundary receipt")
    s.add_argument("--receipt-host", default=None, help="Host name recorded on S1 boundary receipt (defaults to local hostname)")
    s.add_argument("--drained-checkpoint-id", type=int, help="Checkpoint recorded in the sealed final source baseline")
    s.add_argument("--cutover-started-at-utc", help="Observed readiness timestamp from the sealed gateway evidence")

    e = sub.add_parser("export", help="read-only framed NDJSON export for remote S1 ingest")
    e.add_argument("--after-id", type=int, default=0)
    e.add_argument("--include-boundary", action="store_true")
    e.add_argument("--limit", type=int, default=None)

    args = parser.parse_args(argv)
    state_db = Path(args.state_db).expanduser()

    if args.command == "export":
        for line in export_rows(state_db, after_id=args.after_id,
                                include_boundary=args.include_boundary, limit=args.limit):
            print(line)
        return 0

    activation = None
    if args.emit_receipt is not None and (
        args.dry_run
        or not args.remote_ssh
        or not args.include_boundary
        or not (args.run_id or "").strip()
        or not args.drained_checkpoint_id
        or args.drained_checkpoint_id < 1
        or not args.cutover_started_at_utc
    ):
        parser.error("--emit-receipt requires a committed remote ingest, --include-boundary, --run-id, --drained-checkpoint-id and --cutover-started-at-utc")
    if args.emit_receipt is not None:
        try:
            activation = datetime.fromisoformat(args.cutover_started_at_utc.replace("Z", "+00:00"))
            if activation.utcoffset() != timezone.utc.utcoffset(None):
                raise ValueError("timestamp is not UTC")
        except ValueError:
            parser.error("--cutover-started-at-utc must be an ISO 8601 UTC timestamp")

    kwargs: dict[str, Any] = {}
    if args.db:
        kwargs["db_path"] = args.db
    if args.cas:
        kwargs["cas_root"] = args.cas
    stop_requested = False
    previous_sigterm: Any = None
    if not args.remote_ssh:

        def _on_term(_signum: int, _frame: Any) -> None:
            nonlocal stop_requested
            stop_requested = True

        previous_sigterm = signal.signal(signal.SIGTERM, _on_term)
    store: EvidenceStore | None = None
    try:
        store = EvidenceStore(**kwargs)
        if args.remote_ssh:
            eff_uri = args.source_uri or LEGACY_SOURCE_URI
            if args.emit_receipt is not None and (
                _last_checkpoint_id(store, eff_uri, strict=True) != args.drained_checkpoint_id
            ):
                raise StreamProtocolError("current checkpoint differs from the drained source baseline")
            neg_probe_ok = False
            if args.emit_receipt is not None:
                neg_probe_ok = verify_bad_stream_preserved(store, source_uri=eff_uri)
                if not neg_probe_ok:
                    raise StreamProtocolError("truncated stream did not preserve the scratch store")
            result = sink_remote_ssh(
                store,
                args.remote_ssh,
                source_uri=eff_uri,
                remote_cmd=args.remote_cmd,
                remote_state_db=args.remote_state_db,
                dry_run=args.dry_run,
                limit=args.limit,
                include_boundary=args.include_boundary,
                drained_checkpoint_id=args.drained_checkpoint_id if args.emit_receipt else None,
                activation=activation,
            )
            if args.emit_receipt is not None:
                receipt = build_s1_boundary_receipt(
                    store,
                    run_id=args.run_id,
                    host=args.receipt_host,
                    source_uri=eff_uri,
                    result=result,
                    cutover_started_at_utc=args.cutover_started_at_utc,
                    bad_stream_preserved=neg_probe_ok,
                )
                args.emit_receipt.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                os.chmod(args.emit_receipt, 0o600)
            print(json.dumps({"dry_run": args.dry_run, **result}, indent=2))
            return 0
        if not state_db.exists():
            print(f"s1_hermes: no state.db at {state_db}: skipped")
            return SIGTERM_EXIT_CODE if stop_requested else 0
        result = sink(
            store,
            state_db,
            source_uri=args.source_uri,
            dry_run=args.dry_run,
            limit=args.limit,
            checkpoint_every=args.checkpoint_every,
            should_stop=lambda: stop_requested,
        )
        interrupted = bool(result.get("interrupted") or stop_requested)
        if interrupted:
            result["interrupted"] = True
        print(json.dumps({"dry_run": args.dry_run, **result}, indent=2), flush=True)
        return SIGTERM_EXIT_CODE if interrupted else 0
    except StreamProtocolError as exc:
        print(f"s1_hermes: stream error (checkpoint preserved): {exc}", file=sys.stderr)
        return 2
    finally:
        try:
            if store is not None:
                store.close()
        finally:
            if previous_sigterm is not None:
                signal.signal(signal.SIGTERM, previous_sigterm)


if __name__ == "__main__":
    raise SystemExit(main())
