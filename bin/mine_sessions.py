#!/usr/bin/env python3
"""Mine durable knowledge out of the S1 session corpus.

S1 holds 448k events losslessly and indexes them, so the corpus is
*searchable* — but searching is not mining. Nothing reads those sessions and
produces knowledge, so everything learned mid-task and never written down is
still effectively lost.

Two modes, deliberately separate because they fail differently:

- **candidates** — cheap, local, no model. Finds passages where somebody was
  *corrected*: "actually", "turns out", "the real cause", "does not work".
  High precision, definitely incomplete. Judgeable in an afternoon.
- **distil** — sends those passages to a model and asks for durable facts,
  each attributed to the one excerpt it came from. That attribution is the
  model's claim, so `attribute()` checks it against the passage's text rather
  than recording it as given; an uncheckable citation is worth little more
  than none. Before 2026-08-24 every fact was stamped with all six of its
  batch's passage ids, which is not provenance and left the output
  unverifiable — `bin/verify_facts.py` and `docs/fact-verification.md` cover
  the check and what the first run of it found.

The prompt below is sharp on purpose. The earlier LLM extraction over the same
material produced a corpus that was **83% episodic** — session narration
("the agent retired the wrapper…") rather than knowledge you could act on
later. That is the failure mode to design against, so the prompt demands
present-tense facts that stay true after the session ends, and explicitly
rejects narration.

Runs against an idle pool by default (see `bin/route_agent.py`): antigravity
sits near 0% used while claude carries the load, and this is exactly the bulk
work it should absorb.

Usage:
    mine_sessions.py candidates --limit 200 > cands.json
    mine_sessions.py distil --input cands.json --out facts.json
    mine_sessions.py distil --input cands.json --dry-run
"""
from __future__ import annotations

import argparse
import json
import math
import numbers
import os
import re
import sqlite3
import stat
import subprocess
import sys
import tempfile
from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

_BIN_DIR = str(Path(__file__).resolve().parent)
if _BIN_DIR not in sys.path:
    sys.path.insert(0, _BIN_DIR)

from s1_evidence import EvidenceStore
from s1_search import SearchIndex
from verify_facts import literals

_MAX_PAYLOAD_BYTES = 2 * 1024 * 1024
_MAX_INPUT_BYTES = 32 * 1024 * 1024
_MAX_STDOUT_BYTES = 4 * 1024 * 1024
_MAX_JSON_DEPTH = 64
_MAX_TIMEOUT_S = 3600
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _has_control_chars(value: str) -> bool:
    return bool(_CONTROL_CHARS_RE.search(value))


def _clean_text(value: object) -> str:
    collapsed = re.sub(r"\s+", " ", str(value))
    stripped = _CONTROL_CHARS_RE.sub("", collapsed)
    return re.sub(r"\s+", " ", stripped).strip()


def _validate_int(value: object, label: str, *, minimum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError(f"{label} must be an integer >= {minimum}")
    if value < minimum:
        raise ValueError(f"{label} must be >= {minimum}")
    return value


def _validate_path_arg(value: object, label: str) -> Path:
    if not isinstance(value, (str, os.PathLike)):
        raise ValueError(f"{label} must be a path string")
    try:
        raw = os.fspath(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label} must be a valid path string") from exc
    if not isinstance(raw, str):
        raise ValueError(f"{label} must be a text path, not bytes")
    if not raw or not raw.strip():
        raise ValueError(f"{label} must not be empty")
    if "\x00" in raw:
        raise ValueError(f"{label} must not contain NUL bytes")
    if raw.lstrip().startswith("~"):
        raise ValueError(f"{label} must not use unexpanded '~'")
    return Path(raw)


def _validate_model(model: object) -> str:
    if not isinstance(model, str) or not model:
        raise ValueError("model must be a non-empty string")
    if model != model.strip() or any(ch.isspace() for ch in model):
        raise ValueError("model must not contain whitespace")
    if _has_control_chars(model):
        raise ValueError("model must not contain control characters")
    if model.startswith("-"):
        raise ValueError("model must not start with '-'")
    return model


def _validate_timeout(timeout: object) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, numbers.Real):
        raise ValueError("timeout must be a finite positive number")
    if isinstance(timeout, numbers.Integral):
        ival = int(timeout)
        if ival <= 0 or ival > _MAX_TIMEOUT_S:
            raise ValueError(f"timeout must be > 0 and <= {_MAX_TIMEOUT_S}")
        return ival
    try:
        value = float(timeout)
    except OverflowError as exc:
        raise ValueError("timeout must be a finite positive number") from exc
    if not math.isfinite(value) or value <= 0 or value > _MAX_TIMEOUT_S:
        raise ValueError(f"timeout must be > 0 and <= {_MAX_TIMEOUT_S}")
    return value


def _read_regular_text(path: Path, *, max_bytes: int, label: str) -> str:
    flags = os.O_RDONLY | _O_NONBLOCK | _O_CLOEXEC | _O_NOFOLLOW
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"{label} must be a regular file")
        if st.st_size > max_bytes:
            raise ValueError(f"{label} exceeds maximum size of {max_bytes} bytes")
        chunks: list[bytes] = []
        total = 0
        limit = max_bytes + 1
        while total < limit:
            chunk = os.read(fd, min(65536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            raise ValueError(f"{label} exceeds maximum size of {max_bytes} bytes")
    finally:
        os.close(fd)
    try:
        return b"".join(chunks).decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ValueError(f"{label} must be valid UTF-8") from exc


def _write_text_atomic(path: Path, text: str) -> None:
    tmp_path: str | None = None
    fd = -1
    try:
        fd, tmp_path = tempfile.mkstemp(
            prefix=f".{path.name}.",
            suffix=".tmp",
            dir=str(path.parent),
        )
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            fd = -1
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_path is not None:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass


def _normalize_batch(batch: object) -> list[dict[str, str]]:
    if (
        isinstance(batch, (str, bytes, bytearray, memoryview, Mapping))
        or not isinstance(batch, Iterable)
    ):
        raise ValueError("batch must be an iterable of passage mappings")
    normalized: list[dict[str, str]] = []
    for item in batch:
        if not isinstance(item, Mapping):
            continue
        event_id = item.get("event_id")
        passage = item.get("passage", "")
        if isinstance(event_id, str) and isinstance(passage, str):
            normalized.append({"event_id": event_id, "passage": passage})
    return normalized


MODEL = "gemini-3.1-pro-high"

# Share of a fact's literals that must appear in a passage for it to count as
# that fact's source. Matches the grounding threshold in verify_facts.py: one
# literal in common is what any two passages about the same tool will share.
LITERAL_SUPPORT = 0.34

# Phrases that reliably precede a correction — someone discovering the world
# is not as they assumed. Deliberately narrow: precision beats recall here,
# because the output has to be worth reading.
SIGNALS = (
    "actually it", "turns out", "the real cause", "root cause",
    "does not work", "doesn't work", "that was wrong", "i was wrong",
    "the mistake", "gotcha", "surprisingly", "contrary to",
    "the fix was", "the issue was", "no longer", "deprecated",
)

PROMPT = """You are extracting DURABLE OPERATIONAL KNOWLEDGE from excerpts of \
an engineer's AI-assistant sessions on their own machine.

Return ONLY a JSON array. Each element:
  {"fact": "...", "why_durable": "...", "confidence": "high"|"medium", \
"source": <excerpt number>}

"source" is the number of the single EXCERPT the fact came from. Every fact \
must come from exactly one excerpt; if you find yourself combining two, they \
are two facts or neither. Getting this number right matters as much as the \
fact itself — a fact whose source cannot be checked cannot be trusted later.

What qualifies — a fact that is still true next month and would change what \
someone does:
  - how a specific tool/service on this machine actually behaves, especially \
where it differs from its documentation
  - a non-obvious constraint, flag, path, or failure mode and its cause
  - a decision and the reason behind it

What does NOT qualify — reject these even though the text is full of them:
  - narration of what happened ("the agent ran X", "then we fixed Y")
  - anything true only during that session (task status, progress, plans)
  - restatements of common knowledge or generic best practice
  - speculation, or anything the excerpt does not actually establish

Write each fact in the present tense, self-contained, naming the concrete \
tool/path/flag. Someone reading it a month from now with no memory of the \
session must be able to act on it. If an excerpt yields nothing durable, \
return [] — that is a correct and expected answer, and far better than \
padding.

EXCERPTS:
"""


def gather(store: EvidenceStore, index: SearchIndex, *, limit: int,
           per_signal: int, window: int, producer: str | None) -> list[dict[str, Any]]:
    limit = _validate_int(limit, "limit", minimum=0)
    per_signal = _validate_int(per_signal, "per_signal", minimum=1)
    window = _validate_int(window, "window", minimum=0)
    if producer is not None and not isinstance(producer, str):
        raise ValueError("producer must be a string or None")
    if limit == 0:
        return []
    seen: set[str] = set()
    out: list[dict[str, Any]] = []
    for signal in SIGNALS:
        if len(out) >= limit:
            break
        try:
            hits = index.search(signal, mode="trigram", limit=per_signal)
        except (OSError, sqlite3.Error, LookupError, ValueError):
            continue
        for hit in hits:
            if len(out) >= limit:
                break
            eid = hit["event_id"]
            if eid in seen:
                continue
            if producer and hit["producer"] != producer:
                continue
            seen.add(eid)
            try:
                rows = index.neighbours(eid, window=window)
            except (OSError, sqlite3.Error, LookupError, ValueError):
                continue
            passage = []
            for row in rows:
                try:
                    raw = store.raw_for(row["event_id"])
                except (OSError, sqlite3.Error, LookupError, ValueError):
                    continue
                text = _readable(raw)
                if text:
                    passage.append(f"[{row['role']}] {text[:1200]}")
            if len(passage) < 2:          # a lone turn rarely carries the why
                continue
            out.append({
                "event_id": eid, "signal": signal,
                "producer": hit["producer"], "scope": hit["scope"],
                "ts": hit["ts_utc"], "passage": "\n".join(passage)[:6000],
            })
    return out


def _readable(raw: bytes) -> str:
    """Flatten a payload to its text, dropping JSON scaffolding."""
    if isinstance(raw, (bytes, bytearray)):
        data = bytes(raw[:_MAX_PAYLOAD_BYTES])
    elif isinstance(raw, memoryview):
        data = bytes(raw)[:_MAX_PAYLOAD_BYTES]
    else:
        return ""
    decoded = data.decode("utf-8", errors="replace")
    try:
        obj = json.loads(decoded)
    except (ValueError, RecursionError):
        return _clean_text(decoded)
    parts: list[str] = []

    def walk(node: Any, depth: int = 0) -> None:
        if depth > _MAX_JSON_DEPTH:
            return
        if isinstance(node, dict):
            for v in node.values():
                walk(v, depth + 1)
        elif isinstance(node, list):
            for v in node:
                walk(v, depth + 1)
        elif isinstance(node, str) and len(node) > 24:
            parts.append(node)
    walk(obj)
    return _clean_text(" ".join(parts))


def attribute(fact: dict[str, Any], batch: list[dict[str, Any]]) -> dict[str, Any]:
    """Pin a fact to the one passage it came from, and check that claim.

    The model states a source excerpt number, which is the only way to get
    fact-level provenance without one model call per passage. But a stated
    citation is itself a claim, and an uncorroborated one is how a batch id
    ends up masquerading as evidence. So the number is checked, not trusted:
    the fact's concrete literals (paths, flags, recipes, code spans) have to
    actually appear in the passage it names.

    When the model's pick has no literal support but another passage in the
    batch does, the best-corroborated passage wins and the disagreement is
    recorded. When nothing corroborates, `source` is left null rather than
    guessed — an honest gap beats a plausible wrong answer, because everything
    downstream treats a populated `source` as checkable.

    A fact with no literals at all cannot be corroborated either way. Its
    stated source is kept, but labelled `model-stated-unverifiable` rather than
    `model-stated`, because the two were arrived at differently and a reader
    who cannot tell them apart is being told a check happened that did not.
    """
    if not isinstance(fact, Mapping):
        raise ValueError("fact must be a mapping")
    batch_list = _normalize_batch(batch)
    raw_fact = fact.get("fact")
    fact_text = raw_fact if isinstance(raw_fact, str) else ""
    lits = literals(fact_text)
    flat = {v for values in lits.values() for v in values}

    def supports(item: dict[str, str]) -> float:
        if not flat:
            return 0.0
        low = item["passage"].lower()
        return sum(1 for v in flat if v.lower() in low) / len(flat)

    stated = fact.get("source")
    stated_int = (
        stated
        if isinstance(stated, int) and not isinstance(stated, bool)
        else None
    )
    picked = None
    if stated_int is not None and 1 <= stated_int <= len(batch_list):
        picked = batch_list[stated_int - 1]

    if picked is not None and not flat:
        method = "model-stated-unverifiable"
    elif picked is not None and supports(picked) >= LITERAL_SUPPORT:
        method = "model-stated"
    else:
        scored = sorted(batch_list, key=supports, reverse=True)
        best = scored[0] if scored else None
        if best is not None and supports(best) >= LITERAL_SUPPORT:
            method = "literal-corrected" if picked is not None else "literal-matched"
            picked = best
        else:
            method = "unattributed"
            picked = None

    return {
        "fact": fact_text,
        "why_durable": fact.get("why_durable", ""),
        "confidence": fact.get("confidence"),
        "source": picked["event_id"] if picked else None,
        "source_method": method,
        "source_stated": stated_int,
        # Kept for audit only. This is NOT provenance: it is every passage the
        # model saw in one call, which is exactly the batch-level "sources"
        # list that made the first run's facts uncheckable.
        "batch": [c["event_id"] for c in batch_list],
    }


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant not allowed: {token}")


def _parse_finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise ValueError(f"non-finite JSON number not allowed: {token}")
    return value


def distil(batch: list[dict[str, Any]], *, model: str, timeout: int) -> list[dict[str, Any]]:
    safe_model = _validate_model(model)
    safe_timeout = _validate_timeout(timeout)
    batch_list = _normalize_batch(batch)
    if not batch_list:
        return []
    numbered = "\n\n---\n\n".join(
        f"[EXCERPT {i}]\n{c['passage']}" for i, c in enumerate(batch_list, 1)
    )
    try:
        out = subprocess.run(
            ["agy", "-p", PROMPT + numbered, "--model", safe_model],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=safe_timeout,
            check=False,
        )
    except (subprocess.TimeoutExpired, OSError):
        return []
    if out.returncode != 0 or not isinstance(out.stdout, str):
        return []
    if (
        len(out.stdout) > _MAX_STDOUT_BYTES
        or len(out.stdout.encode("utf-8")) > _MAX_STDOUT_BYTES
    ):
        return []
    text = out.stdout.strip()
    start, end = text.find("["), text.rfind("]")
    if start < 0 or end <= start:
        return []
    try:
        facts = json.loads(
            text[start:end + 1],
            parse_constant=_reject_json_constant,
            parse_float=_parse_finite_float,
        )
    except (ValueError, RecursionError):
        return []
    if not isinstance(facts, list):
        return []
    return [
        attribute(f, batch_list)
        for f in facts
        if isinstance(f, dict) and isinstance(f.get("fact"), str) and f.get("fact")
    ]


def main(argv: list[str] | None = None) -> int:
    try:
        parser = argparse.ArgumentParser(description="Mine durable knowledge from S1 sessions")
        sub = parser.add_subparsers(dest="command", required=True)
        c = sub.add_parser("candidates", help="find correction passages (no model)")
        c.add_argument("--limit", type=int, default=200)
        c.add_argument("--per-signal", type=int, default=25)
        c.add_argument("--window", type=int, default=3)
        c.add_argument("--producer", default=None)
        d = sub.add_parser("distil", help="turn passages into durable facts")
        d.add_argument("--input", required=True)
        d.add_argument("--out", default=None)
        d.add_argument("--model", default=MODEL)
        d.add_argument("--batch", type=int, default=6)
        d.add_argument("--max-batches", type=int, default=None)
        d.add_argument("--timeout", type=int, default=600)
        d.add_argument("--dry-run", action="store_true")

        args = parser.parse_args(argv)
        if args.command == "candidates":
            try:
                limit = _validate_int(args.limit, "--limit", minimum=0)
                per_signal = _validate_int(args.per_signal, "--per-signal", minimum=1)
                window = _validate_int(args.window, "--window", minimum=0)
            except ValueError as exc:
                print(f"error: {_clean_text(exc)}", file=sys.stderr)
                return 2
            try:
                store = EvidenceStore()
                try:
                    index = SearchIndex(store)
                    found = gather(
                        store,
                        index,
                        limit=limit,
                        per_signal=per_signal,
                        window=window,
                        producer=args.producer,
                    )
                finally:
                    close = getattr(store, "close", None)
                    if callable(close):
                        close()
                print(json.dumps(found, indent=1, allow_nan=False))
                print(f"{len(found)} candidate passages", file=sys.stderr)
                return 0
            except (OSError, sqlite3.Error, ValueError) as exc:
                print(f"error: {_clean_text(exc)}", file=sys.stderr)
                return 1

        try:
            batch_size = _validate_int(args.batch, "--batch", minimum=1)
            max_batches = (
                None
                if args.max_batches is None
                else _validate_int(args.max_batches, "--max-batches", minimum=0)
            )
            safe_timeout = _validate_timeout(args.timeout)
            safe_model = _validate_model(args.model)
            input_path = _validate_path_arg(args.input, "--input")
            out_path = (
                _validate_path_arg(args.out, "--out")
                if args.out is not None
                else None
            )
        except ValueError as exc:
            print(f"error: {_clean_text(exc)}", file=sys.stderr)
            return 2

        try:
            raw_text = _read_regular_text(
                input_path, max_bytes=_MAX_INPUT_BYTES, label="--input"
            )
        except ValueError as exc:
            print(f"error: {_clean_text(exc)}", file=sys.stderr)
            return 2
        except OSError as exc:
            print(f"error: {_clean_text(exc)}", file=sys.stderr)
            return 1

        try:
            cands = json.loads(raw_text)
        except (ValueError, RecursionError) as exc:
            print(f"error: invalid JSON in --input: {_clean_text(exc)}", file=sys.stderr)
            return 2

        if not isinstance(cands, list):
            print("error: --input must contain a JSON array", file=sys.stderr)
            return 2
        for idx, item in enumerate(cands):
            if (
                not isinstance(item, dict)
                or not isinstance(item.get("passage"), str)
                or not isinstance(item.get("event_id"), str)
            ):
                print(
                    f"error: --input item {idx} must be an object with string 'event_id' and 'passage'",
                    file=sys.stderr,
                )
                return 2

        try:
            batches = [cands[i:i + batch_size] for i in range(0, len(cands), batch_size)]
            if max_batches is not None:
                batches = batches[:max_batches]
            if args.dry_run:
                print(json.dumps(
                    {"passages": len(cands), "batches": len(batches), "model": safe_model},
                    indent=2,
                    allow_nan=False,
                ))
                return 0

            facts: list[dict[str, Any]] = []
            for i, batch in enumerate(batches, 1):
                got = distil(batch, model=safe_model, timeout=safe_timeout)
                facts.extend(got)
                unattributed = sum(1 for f in got if f["source_method"] == "unattributed")
                note = f", {unattributed} unattributed" if unattributed else ""
                print(
                    f"  batch {i}/{len(batches)}: +{len(got)} facts{note} "
                    f"({len(facts)} total)",
                    file=sys.stderr,
                    flush=True,
                )
            payload = json.dumps(facts, indent=1, allow_nan=False)
            if out_path is not None:
                _write_text_atomic(out_path, payload)
                print(f"{len(facts)} facts -> {_clean_text(out_path)}", file=sys.stderr)
            else:
                print(payload)
            return 0
        except (OSError, sqlite3.Error, ValueError) as exc:
            print(f"error: {_clean_text(exc)}", file=sys.stderr)
            return 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
