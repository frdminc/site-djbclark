#!/usr/bin/env python3
"""Check model-mined facts against the evidence they came from, and against
the machine they describe.

`mine_sessions.py distil` asks a model to read session excerpts and emit
durable facts. Two things about its output cannot be taken at face value:

1. **Provenance may be batch-level rather than fact-level.** Facts mined
   before 2026-08-24 carry all six of their batch's passage ids under
   `sources`, so no fact can be checked against the passage it actually came
   from. `mine_sessions` now attributes each fact to a single `source` at mine
   time, but the older shape is still on disk and still read here.
2. **The model's self-reported `confidence` carries almost no signal.** In the
   first run 72 of 78 facts said "high". A field that is nearly constant
   cannot rank anything.

So this does not ask a model how sure it is. It asks two questions that have
checkable answers:

  **Grounding** — do the concrete literals in the fact (paths, flags,
  commands, env vars, quoted code) actually appear in its source passage? For
  older batch-provenance facts this also recovers the attribution, by finding
  which of the six candidates carries the claim.

  **Machine truth** — this corpus is unusual in a way that helps: the facts
  are about *this machine*, not the world. A fact naming `~/.hermes/config.yaml`
  or `just ops-memory-sync` can simply be re-probed. That turns "unverified"
  into "checked on <date>, and here is what was found".

Both stages are deterministic, cost nothing, and need no model or API key.
Stage three (`--entail`) sends only the facts that stage one pinned to a
cheap model to ask whether the passage really establishes the claim; it is
opt-in because it is the only part that spends anything.

A note on the vocabulary, which is deliberate. A passive "unverified" tag is
known to be an unreliable signal — models honour it anywhere between never and
most of the time, so it silently fails open. Every verdict here therefore says
what was *checked*, not how confident someone felt: `ungrounded` means the
sources do not contain the claim's subject, while `no-literals` means the fact
is too abstract for this check. Those are different, and collapsing them into
one word is how a knowledge base launders a guess into a fact.

Usage:
    verify_facts.py check facts.json                 # grounding + machine probe
    verify_facts.py check facts.json --json -o out.json
    verify_facts.py check facts.json --entail        # + model entailment
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from s1_evidence import EvidenceStore
from s1_search import SearchIndex, project

ENTAIL_MODEL = "gemini-3.1-pro-high"

# Must match the window mine_sessions.py used to build the passages.
NEIGHBOUR_WINDOW = 3

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_MAX_FACTS_BYTES = 32 * 1024 * 1024
_MAX_TIMEOUT_S = 86400.0
_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _has_ctrl(value: str) -> bool:
    return bool(_CTRL_RE.search(value))


def _sanitize_text(value: object, *, limit: int | None = None) -> str:
    if value is None:
        text = ""
    elif isinstance(value, str):
        text = value
    else:
        text = str(value)
    text = text.replace("\r", " ").replace("\n", " ").replace("\t", " ")
    text = _CTRL_RE.sub("", text)
    if limit is not None:
        text = text[:limit]
    return text


def _safe_home() -> Path | None:
    raw = os.environ.get("HOME", "")
    if _has_ctrl(raw):
        return None
    home = raw.strip()
    if not home:
        return None
    return Path(home)


def _expand_path(raw: str) -> Path:
    if not isinstance(raw, str):
        raise ValueError("path must be a string")
    if not raw or not raw.strip():
        raise ValueError("path must not be empty")
    if _has_ctrl(raw):
        raise ValueError("path contains control characters")
    seps = ("/",) if os.sep == "/" else ("/", os.sep)
    if raw.endswith(seps):
        raise ValueError("path must not have a trailing separator")
    if raw in (".", "..") or raw.endswith(("/.", "/..")):
        raise ValueError("path must not name '.' or '..'")
    if raw == "~" or raw.startswith("~/") or (
        os.sep != "/" and raw.startswith("~" + os.sep)
    ):
        if _safe_home() is None:
            raise ValueError("cannot expand '~' without a valid HOME")
        try:
            expanded = os.path.expanduser(raw)
        except (RuntimeError, ValueError, OSError) as exc:
            raise ValueError(f"cannot expand path: {exc}") from exc
    elif raw.startswith("~"):
        try:
            expanded = os.path.expanduser(raw)
        except (RuntimeError, ValueError, OSError) as exc:
            raise ValueError(f"cannot expand path: {exc}") from exc
        if expanded.startswith("~"):
            raise ValueError("cannot expand user home directory")
    else:
        expanded = raw
    if not expanded or not expanded.strip() or _has_ctrl(expanded):
        raise ValueError("expanded path is invalid")
    if expanded.endswith(seps) or expanded in (".", ".."):
        raise ValueError("expanded path must name a file")
    return Path(expanded)


def _read_regular_file_utf8(path: Path, *, max_bytes: int = _MAX_FACTS_BYTES) -> str:
    if max_bytes < 0:
        raise ValueError("max_bytes must be non-negative")
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    fd = os.open(os.fspath(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("path is not a regular file")
        if st.st_size > max_bytes:
            raise ValueError(f"file exceeds {max_bytes} byte limit")
        chunks: list[bytes] = []
        total = 0
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
            remaining -= len(chunk)
            if total > max_bytes:
                raise ValueError(f"file exceeds {max_bytes} byte limit")
    finally:
        os.close(fd)
    data = b"".join(chunks)
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError(f"file is not valid UTF-8: {exc}") from exc


def _write_json_atomic(path: Path, payload: object) -> None:
    parent = path.parent
    try:
        parent_st = os.stat(parent)
    except OSError as exc:
        raise OSError(f"output directory does not exist: {exc}") from exc
    if not stat.S_ISDIR(parent_st.st_mode):
        raise ValueError("output parent is not a directory")
    try:
        existing_st = os.lstat(path)
    except FileNotFoundError:
        existing_st = None
    if existing_st is not None:
        if stat.S_ISLNK(existing_st.st_mode):
            raise ValueError("output path must not be a symlink")
        if not stat.S_ISREG(existing_st.st_mode):
            raise ValueError("output path must be a regular file")

    encoded = json.dumps(payload, indent=1, allow_nan=False).encode("utf-8")
    fd, tmp_name = tempfile.mkstemp(
        prefix=".verify-facts.",
        suffix=".tmp",
        dir=os.fspath(parent),
    )
    tmp_path = Path(tmp_name)
    closed = False
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(encoded)
        written = 0
        while written < len(view):
            n = os.write(fd, view[written:])
            if n <= 0:
                raise OSError("short write to temporary output file")
            written += n
        os.fsync(fd)
        os.close(fd)
        closed = True
        try:
            after_st = os.lstat(path)
        except FileNotFoundError:
            after_st = None
        if after_st is not None:
            if stat.S_ISLNK(after_st.st_mode):
                raise ValueError("output path must not be a symlink")
            if not stat.S_ISREG(after_st.st_mode):
                raise ValueError("output path must be a regular file")
        os.replace(tmp_path, path)
    except BaseException:
        if not closed:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp_path.unlink()
        except OSError:
            pass
        raise


def _unique_json_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate JSON key: {key!r}")
        out[key] = value
    return out


def _reject_nonfinite(token: str) -> Any:
    raise ValueError(f"non-finite JSON constant: {token}")


def _parse_finite_float(raw: str) -> float:
    value = float(raw)
    if not math.isfinite(value):
        raise ValueError(f"non-finite JSON number: {raw}")
    return value


def _strict_json_loads(text: str) -> Any:
    if not isinstance(text, str):
        raise ValueError("JSON input must be a string")
    try:
        return json.loads(
            text,
            object_pairs_hook=_unique_json_pairs,
            parse_constant=_reject_nonfinite,
            parse_float=_parse_finite_float,
        )
    except (ValueError, RecursionError) as exc:
        raise ValueError(f"invalid JSON: {exc}") from exc


def _valid_model(model: object) -> bool:
    if not isinstance(model, str) or not model:
        return False
    if model.startswith("-"):
        return False
    return not (_has_ctrl(model) or any(ch.isspace() for ch in model))


def _finite_positive_number(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        num = float(value)
    except (OverflowError, ValueError):
        return None
    if not math.isfinite(num) or num <= 0:
        return None
    return num


def _validate_timeout(value: object) -> float | None:
    num = _finite_positive_number(value)
    if num is None or num > _MAX_TIMEOUT_S:
        return None
    return num


_HOME = _safe_home()

# Repos whose `just` recipes a fact might name. Order is irrelevant; a recipe
# found in any of them counts as real.
SEARCH_REPOS: tuple[Path, ...] = (
    (
        _HOME / "ops/site-public-djbclark",
        _HOME / "ops/stayturgid",
        _HOME / "ops/site-private-djbclark",
        _HOME / "src/aiuse",
        _HOME / "orca/projects/djbclark-ade",
        _HOME / "src/orca",
    )
    if _HOME is not None
    else ()
)

JUST_REPOS: tuple[Path, ...] = (
    (
        _HOME / "ops/site-public-djbclark",
        _HOME / "ops/stayturgid",
        _HOME / "ops/site-private-djbclark",
        _HOME / "src/aiuse",
    )
    if _HOME is not None
    else ()
)

# Literal kinds worth extracting. Each pattern captures something a fact can be
# wrong about in a way that a string search can detect.
PATTERNS: tuple[tuple[str, str], ...] = (
    # Anchored at a real boundary. Without the lookbehind these match from a
    # slash in the *middle* of a repo-relative path, so `src/main/foo.ts` was
    # extracted as `/main/foo.ts` — an absolute path that of course does not
    # exist, and the probe below then called a true fact contradicted.
    ("path", r"(?<![\w/~.-])(?:~|\.{1,2})?/(?:[\w.@-]+/)*[\w.@-]+\.[\w]{1,6}\b"),
    ("path", r"(?<![\w/~.-])~/[\w.@/-]+"),
    ("relpath", r"(?<![\w/~.-])(?:[\w.@-]+/){1,}[\w.@-]+\.[\w]{1,6}\b"),
    ("flag", r"(?<![\w-])--[a-z][a-z0-9-]{2,}"),
    ("envvar", r"\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+){1,}\b"),
    ("just", r"\bjust\s+([a-z][a-z0-9-]{2,})"),
    ("command", r"`([a-z][\w.-]*)\s"),
)

# Words that match the envvar shape but name concepts, not variables.
NOT_ENVVARS = {"README_MD", "JSON_RPC", "HTTP_GET", "AI_CLI", "MCP_SERVER"}


def utc_today() -> str:
    return datetime.now(timezone.utc).date().isoformat()


# -- stage 1: grounding ----------------------------------------------------

def literals(text: str) -> dict[str, set[str]]:
    """Concrete, checkable strings in a fact, grouped by kind.

    Backticked spans are harvested first and whole: a fact's code spans are
    exactly the part an author had to get right, so they are the highest-value
    thing to check, and the generic patterns below would shred them.
    """
    if not isinstance(text, str):
        return {}
    out: dict[str, set[str]] = {k: set() for k, _ in PATTERNS}
    out["code"] = set()
    for span in re.findall(r"`([^`]{2,80})`", text):
        out["code"].add(span.strip())
    for kind, pattern in PATTERNS:
        for m in re.finditer(pattern, text):
            # rstrip, not strip: trailing sentence punctuation should go, but
            # stripping both ends turns `../site-private/x.toml` into
            # `/site-private/x.toml` — a path that looks absolute, does not
            # exist, and made the probe below call a true fact contradicted.
            value = (m.group(1) if m.groups() else m.group(0)).rstrip(".,;:)")
            if len(value) < 3:
                continue
            if kind == "envvar" and (value in NOT_ENVVARS or value.isdigit()):
                continue
            out[kind].add(value)
    return {k: v for k, v in out.items() if v}


def passage_for(store: EvidenceStore, index: SearchIndex, prefix: str,
                *, window: int = NEIGHBOUR_WINDOW) -> tuple[str, str] | None:
    """Resolve a truncated event id to (full_id, the text the model was shown).

    mine_sessions stores only the first 14 characters of each event id, so the
    lookup has to be a prefix match. 14 hex characters is far too wide a space
    to collide across a corpus of this size, but the query is bounded at two
    rows so an ambiguous prefix is reported rather than silently taking one.

    The reconstruction must include the anchor's neighbours, not just the
    anchor. mine_sessions built each passage from `neighbours(eid, window=3)`
    precisely because a lone turn rarely carries the *why*, so the sentence a
    fact was drawn from is usually in an adjacent turn. Reading only the anchor
    scored almost every fact ungrounded on the first run here — a bug in this
    checker that looked exactly like mass fabrication in the corpus.
    """
    if not isinstance(prefix, str) or not prefix or _has_ctrl(prefix):
        return None
    escaped = prefix.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    rows = store.db.execute(
        "SELECT event_id FROM event WHERE event_id LIKE ? ESCAPE '\\' LIMIT 2",
        (escaped + "%",),
    ).fetchall()
    if len(rows) != 1:
        return None
    eid = rows[0]["event_id"]
    try:
        turns = index.neighbours(eid, window=window)
    except Exception:          # a missing or unindexed anchor is not fatal
        turns = []
    parts = []
    for row in turns or [{"event_id": eid}]:
        try:
            parts.append(project(store.raw_for(row["event_id"])))
        except Exception:
            continue
    if not parts:
        return None
    return eid, "\n".join(parts)


def candidate_sources(fact: dict[str, Any]) -> list[str]:
    """Event ids this fact might have come from, best provenance first.

    Two on-disk shapes exist. Facts mined after 2026-08-24 carry a single
    attributed `source`; before that, `mine_sessions` stamped every fact with
    all six of its batch's passage ids under `sources`, which is not provenance
    at all. `batch` is the same batch-level list under its honest name, kept
    for audit — falling back to it verifies far less than a `source` does, so
    it is used only when there is nothing better.
    """
    if not isinstance(fact, dict):
        return []
    source = fact.get("source")
    if isinstance(source, str) and source:
        return [source]
    for key in ("sources", "batch"):
        val = fact.get(key)
        if isinstance(val, (list, tuple)):
            items = [s for s in val if isinstance(s, str) and s]
            if items:
                return items
    return []


def ground(fact: dict[str, Any], store: EvidenceStore, index: SearchIndex,
           cache: dict[str, tuple[str, str] | None]) -> dict[str, Any]:
    """Pin a fact to whichever of its candidate passages actually supports it."""
    fact_text = fact.get("fact", "") if isinstance(fact, dict) else ""
    lits = literals(fact_text) if isinstance(fact_text, str) else {}
    flat = {v for values in lits.values() for v in values}
    if not flat:
        return {"grounding": "no-literals", "literals": {}, "best_source": None,
                "matched": [], "match_rate": None}

    best: tuple[float, str, list[str]] | None = None
    for prefix in candidate_sources(fact):
        if prefix not in cache:
            cache[prefix] = passage_for(store, index, prefix)
        resolved = cache[prefix]
        if not resolved:
            continue
        eid, text = resolved
        low = text.lower()
        hit = sorted(v for v in flat if v.lower() in low)
        rate = len(hit) / len(flat)
        if best is None or rate > best[0]:
            best = (rate, eid, hit)

    if best is None:
        return {"grounding": "sources-unreadable", "literals": _plain(lits),
                "best_source": None, "matched": [], "match_rate": None}

    rate, eid, hit = best
    # One literal in common is what any two passages about the same tool will
    # share; it does not show the passage carries this claim. Requiring a third
    # of them, or two absolute, is the line between "mentions the subject" and
    # "is about the subject".
    grounding = "grounded" if (rate >= 0.34 or len(hit) >= 2) else "ungrounded"
    return {"grounding": grounding, "literals": _plain(lits), "best_source": eid,
            "matched": hit, "match_rate": round(rate, 2)}


def _plain(lits: dict[str, set[str]]) -> dict[str, list[str]]:
    return {k: sorted(v) for k, v in lits.items()}


def _safe_exists(path: Path) -> bool:
    try:
        return path.exists()
    except (OSError, ValueError, RuntimeError):
        return False


def _safe_which(name: str) -> bool:
    try:
        return shutil.which(name) is not None
    except (OSError, ValueError, RuntimeError):
        return False


# -- stage 2: machine probe ------------------------------------------------

def just_recipes() -> set[str]:
    """Every recipe name across the repos a fact might refer to."""
    found: set[str] = set()
    if not _safe_which("just"):
        return found
    for repo in JUST_REPOS:
        try:
            has_justfile = (repo / "justfile").exists() or (repo / "Justfile").exists()
        except OSError:
            continue
        if not has_justfile:
            continue
        try:
            proc = subprocess.run(
                ["just", "--list"],
                cwd=repo,
                stdin=subprocess.DEVNULL,
                capture_output=True,
                encoding="utf-8",
                errors="replace",
                timeout=60,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if type(proc.returncode) is not int or proc.returncode != 0:
            continue
        out = proc.stdout or ""
        for line in out.splitlines()[1:]:
            parts = line.strip().split(" ")
            name = parts[0] if parts else ""
            if name and not name.startswith("#"):
                found.add(name)
    return found


def probe(fact: dict[str, Any], verdict: dict[str, Any],
          recipes: set[str]) -> dict[str, Any]:
    """Re-check a fact's literals against the machine as it is today.

    Only existence is ever reported. Several of these paths are credential
    surfaces (`~/.hermes/.env` among them); whether a file is there is a fact
    worth keeping, and its contents are not this script's business.
    """
    raw_lits = verdict.get("literals") if isinstance(verdict, dict) else None
    lits = raw_lits if isinstance(raw_lits, dict) else {}
    checks: list[dict[str, Any]] = []

    raw_paths = lits.get("path")
    if isinstance(raw_paths, (list, tuple, set)):
        for raw in raw_paths:
            if not isinstance(raw, str) or "\x00" in raw:
                continue
            if not raw.startswith(("~", "/")):
                continue
            if raw.startswith("~"):
                if _safe_home() is None:
                    checks.append({"kind": "path", "value": raw, "present": False})
                    continue
                try:
                    expanded = os.path.expanduser(raw)
                except (OSError, ValueError, RuntimeError):
                    checks.append({"kind": "path", "value": raw, "present": False})
                    continue
                if expanded.startswith("~") or "\x00" in expanded:
                    checks.append({"kind": "path", "value": raw, "present": False})
                    continue
            else:
                expanded = raw
            checks.append({"kind": "path", "value": raw,
                           "present": _safe_exists(Path(expanded))})

    # A repo-relative path has no meaning without knowing the repo, so try each
    # one a fact could plausibly mean and accept a hit anywhere.
    raw_relpaths = lits.get("relpath")
    if isinstance(raw_relpaths, (list, tuple, set)):
        for raw in raw_relpaths:
            if not isinstance(raw, str) or "\x00" in raw:
                continue
            checks.append({"kind": "repo-path", "value": raw,
                           "present": any(_safe_exists(r / raw) for r in SEARCH_REPOS)})
    if isinstance(raw_paths, (list, tuple, set)):
        for raw in raw_paths:
            if not isinstance(raw, str) or "\x00" in raw:
                continue
            if raw.startswith("."):       # `../sibling/x` — resolve per candidate repo
                checks.append({"kind": "repo-path", "value": raw,
                               "present": any(_safe_exists(r / raw) for r in SEARCH_REPOS)})

    raw_just = lits.get("just")
    if isinstance(raw_just, (list, tuple, set)):
        for name in raw_just:
            if not isinstance(name, str) or "\x00" in name:
                continue
            checks.append({"kind": "just-recipe", "value": name,
                           "present": name in recipes})

    raw_cmds = lits.get("command")
    if isinstance(raw_cmds, (list, tuple, set)):
        for name in raw_cmds:
            if not isinstance(name, str) or "\x00" in name:
                continue
            checks.append({"kind": "command", "value": name,
                           "present": _safe_which(name)})

    # The verdict rests only on checks that mean one thing. A command miss is
    # ambiguous (subcommand vs binary); so is a repo-relative miss, because
    # SEARCH_REPOS is a guess at which repo a fact meant and cannot be
    # complete. Both are recorded and shown, neither condemns a fact alone.
    decisive = [c for c in checks if c["kind"] not in ("command", "repo-path")]
    if not decisive:
        return {"machine": "not-probeable", "checks": checks}
    missing = [c for c in decisive if not c["present"]]
    if not missing:
        return {"machine": "confirmed", "checks": checks}
    if len(missing) == len(decisive):
        return {"machine": "contradicted", "checks": checks}
    return {"machine": "partial", "checks": checks}


# -- stage 3: entailment (opt-in, costs tokens) ----------------------------

ENTAIL_PROMPT = """Does the PASSAGE below actually establish the CLAIM?

Answer with ONLY a JSON object: {"entailed": true|false, "why": "<one short \
sentence>"}

Say true only if the passage contains evidence for the claim. Say false if the \
passage is merely about the same topic, if the claim generalises beyond what \
the passage shows, or if the claim is not discussed at all. Being unable to \
confirm is a false, not a true.

CLAIM:
%s

PASSAGE:
%s
"""


def entail(claim: str, passage: str, *, model: str,
           timeout: float) -> dict[str, Any]:
    if not isinstance(claim, str) or not isinstance(passage, str):
        return {"entailed": None, "why": "invalid entailment input"}
    if "\x00" in claim or "\x00" in passage:
        return {"entailed": None, "why": "invalid claim or passage"}
    if not _valid_model(model):
        return {"entailed": None, "why": "invalid model name"}
    valid_timeout = _validate_timeout(timeout)
    if valid_timeout is None:
        return {"entailed": None, "why": "invalid timeout"}
    prompt = ENTAIL_PROMPT % (claim, passage[:6000])
    try:
        out = subprocess.run(
            ["agy", "-p", prompt, "--model", model],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=valid_timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError, ValueError, OverflowError):
        return {"entailed": None, "why": "model call failed"}
    if type(out.returncode) is not int or out.returncode != 0:
        return {"entailed": None, "why": "model call failed"}
    text = out.stdout or ""
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        return {"entailed": None, "why": "unparseable model reply"}
    try:
        obj = _strict_json_loads(text[start:end + 1])
    except ValueError:
        return {"entailed": None, "why": "unparseable model reply"}
    if not isinstance(obj, dict) or not isinstance(obj.get("entailed"), bool):
        return {"entailed": None, "why": "unparseable model reply"}
    why = _sanitize_text(obj.get("why", ""), limit=200)
    return {"entailed": obj["entailed"], "why": why}


# -- driver ----------------------------------------------------------------

def run(facts: list[dict[str, Any]], *, do_entail: bool, model: str,
        timeout: float) -> list[dict[str, Any]]:
    if not isinstance(facts, list) or not all(isinstance(f, dict) for f in facts):
        raise ValueError("facts must be a list of objects")
    store = EvidenceStore()
    try:
        index = SearchIndex(store)
        cache: dict[str, tuple[str, str] | None] = {}
        recipes = just_recipes()
        results = []
        for i, fact in enumerate(facts, 1):
            v = ground(fact, store, index, cache)
            v.update(probe(fact, v, recipes))
            v["fact"] = fact.get("fact", "")
            v["claimed_confidence"] = fact.get("confidence")
            v["source_method"] = fact.get("source_method")
            v["checked_utc"] = utc_today()
            if do_entail and v["grounding"] == "grounded" and v["best_source"]:
                passage = ""
                for prefix in candidate_sources(fact):
                    got = cache.get(prefix)
                    if got and got[0] == v["best_source"]:
                        passage = got[1]
                        break
                if passage:
                    v["entailment"] = entail(v["fact"], passage, model=model,
                                             timeout=timeout)
                print(f"  entailed {i}/{len(facts)}", file=sys.stderr, flush=True)
            results.append(v)
        return results
    finally:
        store.close()


def report(results: list[dict[str, Any]]) -> None:
    from collections import Counter
    g = Counter(r["grounding"] for r in results)
    m = Counter(r["machine"] for r in results)
    print(f"\n{len(results)} facts checked on {utc_today()}\n")
    print("  grounding — do the fact's literals appear in its own sources?")
    for k in ("grounded", "ungrounded", "no-literals", "sources-unreadable"):
        if g[k]:
            print(f"    {g[k]:4}  {k}")
    print("\n  machine — do the things it names still exist here?")
    for k in ("confirmed", "partial", "contradicted", "not-probeable"):
        if m[k]:
            print(f"    {m[k]:4}  {k}")

    # The cross-tab is the number that matters: neither axis alone says a fact
    # is worth trusting. Grounded-and-confirmed means the evidence supports it
    # *and* the machine still agrees.
    both = sum(1 for r in results
               if r["grounding"] == "grounded" and r["machine"] == "confirmed")
    unknowable = sum(1 for r in results
                     if r["grounding"] == "no-literals"
                     and r["machine"] == "not-probeable")
    print(f"\n  {both} fact(s) grounded in their evidence AND confirmed against "
          f"this machine.")
    print(f"  {unknowable} fact(s) too abstract for either check — not wrong, "
          f"just unfalsifiable\n  by this method; they need a human or a "
          f"different kind of review.")

    suspect = [r for r in results
               if r["grounding"] == "ungrounded" or r["machine"] == "contradicted"]
    if suspect:
        print(f"\n  {len(suspect)} fact(s) need a human look:\n")
        for r in suspect[:20]:
            why = []
            if r["grounding"] == "ungrounded":
                why.append(f"no source contains its literals "
                           f"(best match {r['match_rate']})")
            if r["machine"] == "contradicted":
                gone = ", ".join(
                    _sanitize_text(c.get("value", ""))
                    for c in r.get("checks", [])
                    if isinstance(c, dict) and not c.get("present")
                )
                why.append(f"missing from this machine: {gone}")
            print(f"    - {_sanitize_text(r.get('fact', ''), limit=110)}")
            print(f"      {'; '.join(why)}")
    ent = [
        r for r in results
        if isinstance(r.get("entailment"), dict)
        and r["entailment"].get("entailed") is False
    ]
    if ent:
        print(f"\n  {len(ent)} grounded fact(s) the model says its passage "
              f"does not establish:\n")
        for r in ent[:20]:
            print(f"    - {_sanitize_text(r.get('fact', ''), limit=110)}")
            print(f"      {_sanitize_text(r['entailment'].get('why', ''))}")


def _error(message: object) -> int:
    print(f"error: {_sanitize_text(message)}", file=sys.stderr)
    return 2


def main(argv: list[str] | None = None) -> int:
    try:
        ap = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
        sub = ap.add_subparsers(dest="command", required=True)
        c = sub.add_parser("check")
        c.add_argument("facts", help="JSON array from `mine_sessions.py distil`")
        c.add_argument("-o", "--out", default=None, help="write full results here")
        c.add_argument("--json", action="store_true", help="print JSON, not a report")
        c.add_argument("--entail", action="store_true",
                       help="also ask a model whether each passage establishes its "
                            "claim (spends tokens)")
        c.add_argument("--model", default=ENTAIL_MODEL)
        c.add_argument("--timeout", type=int, default=300)
        c.add_argument("--limit", type=int, default=None)
        args = ap.parse_args(argv)

        if args.limit is not None and args.limit <= 0:
            return _error("--limit must be a positive integer")
        if _validate_timeout(args.timeout) is None:
            return _error(f"--timeout must be an integer between 1 and {int(_MAX_TIMEOUT_S)}")
        if not _valid_model(args.model):
            return _error("--model must be a non-empty name without leading '-' or whitespace")

        try:
            facts_path = _expand_path(args.facts)
        except ValueError as exc:
            return _error(f"invalid facts path: {exc}")

        out_path: Path | None = None
        if args.out is not None:
            try:
                out_path = _expand_path(args.out)
            except ValueError as exc:
                return _error(f"invalid output path: {exc}")

        try:
            raw_text = _read_regular_file_utf8(facts_path, max_bytes=_MAX_FACTS_BYTES)
            facts = _strict_json_loads(raw_text)
        except (OSError, ValueError) as exc:
            return _error(f"cannot load facts: {exc}")

        if not isinstance(facts, list) or not all(isinstance(f, dict) for f in facts):
            return _error("facts JSON must be a list of objects")

        if args.limit is not None:
            facts = facts[: args.limit]
        results = run(facts, do_entail=args.entail, model=args.model,
                      timeout=args.timeout)

        if out_path is not None:
            try:
                _write_json_atomic(out_path, results)
            except (OSError, ValueError) as exc:
                return _error(f"cannot write output: {exc}")
            print(f"{len(results)} results -> {_sanitize_text(args.out)}",
                  file=sys.stderr)
        if args.json:
            try:
                rendered = json.dumps(results, indent=1, allow_nan=False)
            except ValueError as exc:
                return _error(f"cannot serialize results: {exc}")
            print(rendered)
        else:
            report(results)
        return 0
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    raise SystemExit(main())
