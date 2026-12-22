#!/usr/bin/env python3
"""OpenObserve upgrade verification — run before and after, then diff.

Usage:
  python3 oo_verify.py --out baseline.json      # on the old version
  python3 oo_verify.py --out after.json         # on the new version
  python3 oo_verify.py --compare baseline.json after.json

Every check is read-only except INGEST, which writes one record to a
dedicated throwaway stream (`upgrade_probe`) and reads it back.
"""
from __future__ import annotations

import argparse
import base64
import http.client
import json
import math
import os
import plistlib
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import xml.parsers.expat
from pathlib import Path

PLIST = Path.home() / "Library/LaunchAgents/com.djbclark.openobserve.plist"
DATA = Path.home() / ".local/share/openobserve/data/data/openobserve"
BASE = "http://127.0.0.1:5080"

_DEFAULT_HTTP_TIMEOUT = 30.0
_MAX_HTTP_TIMEOUT = 300.0
_CMD_TIMEOUT = 15.0
_MAX_RESPONSE_BYTES = 16 * 1024 * 1024
_MAX_JSON_FILE_BYTES = 16 * 1024 * 1024


def _safe_timeout(timeout: object, default: float = _DEFAULT_HTTP_TIMEOUT) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        return default
    try:
        val = float(timeout)
    except OverflowError:
        return default
    if not math.isfinite(val) or val <= 0:
        return default
    return min(val, _MAX_HTTP_TIMEOUT)


def _has_control_chars(s: str) -> bool:
    return any(ord(c) < 32 or ord(c) == 127 for c in s)


def _parse_json_object(text: str) -> dict | None:
    try:
        obj = json.loads(text)
    except (ValueError, RecursionError):
        return None
    return obj if isinstance(obj, dict) else None


def _run_cmd(cmd: list[str], *, timeout: float = _CMD_TIMEOUT) -> subprocess.CompletedProcess[str] | None:
    try:
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return None


def _atomic_write_text(path: Path, text: str) -> None:
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    tmp = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        f = os.fdopen(fd, "w", encoding="utf-8")
        fd = -1
        with f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _read_json_file(path: Path) -> dict:
    with path.open("rb") as f:
        raw = f.read(_MAX_JSON_FILE_BYTES + 1)
    if len(raw) > _MAX_JSON_FILE_BYTES:
        raise ValueError(f"JSON file exceeds {_MAX_JSON_FILE_BYTES} bytes: {path}")
    text = raw.decode("utf-8")
    try:
        obj = json.loads(text)
    except (ValueError, RecursionError) as e:
        raise ValueError(f"invalid JSON in {path}: {type(e).__name__}") from e
    if not isinstance(obj, dict):
        raise ValueError(f"expected JSON object in {path}")  # noqa: TRY004
    return obj


def creds() -> tuple[str, str, str]:
    try:
        data = plistlib.loads(PLIST.read_bytes())
    except (
        OSError,
        plistlib.InvalidFileException,
        xml.parsers.expat.ExpatError,
        ValueError,
        TypeError,
    ) as e:
        raise RuntimeError(f"failed to load credentials plist ({type(e).__name__})") from None
    if not isinstance(data, dict):
        raise RuntimeError("credentials plist root must be a dict")  # noqa: TRY004
    env = data.get("EnvironmentVariables")
    if not isinstance(env, dict):
        raise RuntimeError("credentials plist missing EnvironmentVariables dict")  # noqa: TRY004
    email = env.get("ZO_ROOT_USER_EMAIL")
    pw = env.get("ZO_ROOT_USER_PASSWORD")
    base_uri = env.get("ZO_BASE_URI", "")
    if not isinstance(email, str) or not email or _has_control_chars(email):
        raise RuntimeError("invalid or missing ZO_ROOT_USER_EMAIL")
    if not isinstance(pw, str) or not pw or _has_control_chars(pw):
        raise RuntimeError("invalid or missing ZO_ROOT_USER_PASSWORD")
    if (
        not isinstance(base_uri, str)
        or (base_uri and not base_uri.startswith("/"))
        or _has_control_chars(base_uri)
    ):
        raise RuntimeError("invalid ZO_BASE_URI")
    return email, pw, base_uri


def req(
    path: str,
    email: str,
    pw: str,
    *,
    data: bytes | None = None,
    auth: bool = True,
    timeout: float = _DEFAULT_HTTP_TIMEOUT,
) -> tuple[int, str]:
    if not isinstance(path, str) or not path.startswith("/") or _has_control_chars(path):
        return 0, "ValueError: invalid request parameters"
    if (
        not isinstance(email, str)
        or not isinstance(pw, str)
        or _has_control_chars(email)
        or _has_control_chars(pw)
    ):
        return 0, "ValueError: invalid request parameters"
    eff_timeout = _safe_timeout(timeout)
    r = urllib.request.Request(BASE + path, data=data, method="POST" if data else "GET")
    tok = ""
    if auth:
        tok = base64.b64encode(f"{email}:{pw}".encode()).decode("ascii")
        r.add_header("Authorization", "Basic " + tok)
    if data:
        r.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(r, timeout=eff_timeout) as resp:
            return resp.status, resp.read(_MAX_RESPONSE_BYTES).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        with e:
            try:
                body = e.read(_MAX_RESPONSE_BYTES)
            except (OSError, http.client.HTTPException):
                body = b""
            return e.code, body.decode("utf-8", "replace")
    except (
        urllib.error.URLError,
        http.client.HTTPException,
        OSError,
        TimeoutError,
        ValueError,
        OverflowError,
    ) as e:
        msg = str(e)
        if pw and pw in msg:
            msg = msg.replace(pw, "[redacted]")
        if tok and tok in msg:
            msg = msg.replace(tok, "[redacted]")
        return 0, f"{type(e).__name__}: {msg}"


def collect() -> dict:
    email, pw, base_uri = creds()
    if (
        not isinstance(base_uri, str)
        or (base_uri and not base_uri.startswith("/"))
        or _has_control_chars(base_uri)
    ):
        raise RuntimeError("invalid ZO_BASE_URI")
    prefix = base_uri.rstrip("/")
    out: dict = {"ts": time.strftime("%Y-%m-%dT%H:%M:%S%z"), "base_uri": base_uri, "checks": {}}
    c = out["checks"]

    # 1. process + launchd
    p = _run_cmd(["pgrep", "-f", "/openobserve"])
    c["process_running"] = bool(p is not None and (p.stdout or "").strip())
    b = _run_cmd([str(Path.home() / ".local/bin/openobserve"), "--version"])
    c["binary_version"] = (
        ((b.stdout or "").strip() or (b.stderr or "").strip()) if b is not None else ""
    )

    # 2. health must be 200 at the base-URI-prefixed path
    st, _ = req(f"{prefix}/healthz", email, pw)
    c["healthz_status"] = st

    # 3. version via /config — documented to stop exposing internals after 1.0.0
    st, body = req(f"{prefix}/config", email, pw)
    c["config_status"] = st
    cfg = _parse_json_object(body)
    c["config_version"] = cfg.get("version") if cfg is not None else None

    # 4. auth actually enforced
    st, _ = req(f"{prefix}/api/default/streams", email, pw, auth=False)
    c["unauth_streams_status"] = st
    c["auth_enforced"] = st in (401, 403)

    # 5. streams + doc counts per org
    c["streams"] = {}
    for org in ("default", "_meta"):
        st, body = req(f"{prefix}/api/{org}/streams", email, pw)
        rows: dict[str, dict] = {}
        payload = _parse_json_object(body)
        items = payload.get("list") if payload is not None else None
        if isinstance(items, list):
            for s in items:
                if not isinstance(s, dict):
                    continue
                name = s.get("name")
                if not isinstance(name, str):
                    continue
                stats = s.get("stats")
                raw_docs = stats.get("doc_num", 0) if isinstance(stats, dict) else 0
                docs = raw_docs if type(raw_docs) is int else 0
                rows[name] = {
                    "type": s.get("stream_type"),
                    "docs": docs,
                }
        c["streams"][org] = {"status": st, "rows": rows}

    # 6. search returns rows for each real stream
    c["search"] = {}
    now = int(time.time() * 1_000_000)
    start = now - 7 * 24 * 3600 * 1_000_000
    for org, stream in (("default", "android_logs"), ("default", "soft_health"), ("_meta", "usage")):
        q = json.dumps({"query": {
            "sql": f'SELECT * FROM "{stream}" LIMIT 5',
            "start_time": start, "end_time": now, "from": 0, "size": 5,
        }}).encode("utf-8")
        st, body = req(f"{prefix}/api/{org}/_search", email, pw, data=q)
        payload = _parse_json_object(body)
        hits = payload.get("hits") if payload is not None else None
        n = len(hits) if isinstance(hits, list) else None
        c["search"][f"{org}/{stream}"] = {"status": st, "hits": n}

    # 7. the exact Prometheus path Grafana's datasource uses
    st, body = req(f"{prefix}/api/default/prometheus/api/v1/query?query=up", email, pw)
    c["prometheus_query"] = {"status": st, "ok": '"status":"success"' in body}

    # 8. ingest round-trip into a throwaway stream
    rec = json.dumps([{"level": "info", "msg": "upgrade_probe", "probe_id": str(now)}]).encode("utf-8")
    st, _ = req(f"{prefix}/api/default/upgrade_probe/_json", email, pw, data=rec)
    c["ingest_status"] = st
    found = 0
    for _ in range(12):
        time.sleep(5)
        q = json.dumps({"query": {
            "sql": f"SELECT * FROM \"upgrade_probe\" WHERE probe_id = '{now}'",
            "start_time": now - 60 * 1_000_000, "end_time": int(time.time() * 1_000_000) + 60_000_000,
            "from": 0, "size": 5,
        }}).encode("utf-8")
        _st2, body2 = req(f"{prefix}/api/default/_search", email, pw, data=q)
        payload2 = _parse_json_object(body2)
        hits2 = payload2.get("hits") if payload2 is not None else None
        found = len(hits2) if isinstance(hits2, list) else 0
        if found:
            break
    c["ingest_roundtrip_hits"] = found

    # 9. on-disk layout
    disk: dict[str, bool] = {}
    for d in ("db", "stream", "wal", "remote_stream_wal", "mmdb"):
        try:
            disk[d] = (DATA / d).is_dir()
        except OSError:
            disk[d] = False
    c["disk"] = disk
    wal_dir = DATA / "wal"
    pending_wal: int | None
    try:
        if wal_dir.is_dir():
            count = 0
            for entry in wal_dir.rglob("*.wal"):
                try:
                    if stat.S_ISREG(entry.stat().st_mode):
                        count += 1
                except OSError:
                    continue
            pending_wal = count
        else:
            pending_wal = 0
    except OSError:
        pending_wal = None
    c["pending_wal_files"] = pending_wal
    sqlite_wal = DATA / "db/metadata.sqlite-wal"
    sqlite_wal_bytes: int | None
    try:
        sqlite_wal_bytes = sqlite_wal.stat().st_size
    except FileNotFoundError:
        sqlite_wal_bytes = 0
    except OSError:
        sqlite_wal_bytes = None
    c["sqlite_wal_bytes"] = sqlite_wal_bytes

    # 10. vector is still delivering
    v = _run_cmd(["pgrep", "-f", "vector"])
    c["vector_running"] = bool(v is not None and (v.stdout or "").strip())
    return out


FATAL = ("healthz_status", "auth_enforced", "process_running")


def verdict(d: dict) -> list[str]:
    if not isinstance(d, dict) or not isinstance(d.get("checks"), dict):
        return ["invalid report structure"]
    c, bad = d["checks"], []
    if c.get("healthz_status") != 200:
        bad.append(f"healthz != 200 (got {c.get('healthz_status')})")
    if not c.get("auth_enforced"):
        bad.append(f"auth NOT enforced (unauth streams -> {c.get('unauth_streams_status')})")
    if not c.get("process_running"):
        bad.append("openobserve process not running")
    if c.get("ingest_status") not in (200,):
        bad.append(f"ingest rejected ({c.get('ingest_status')})")
    if not c.get("ingest_roundtrip_hits"):
        bad.append("ingested record never became searchable")
    prom = c.get("prometheus_query")
    if not isinstance(prom, dict) or not prom.get("ok"):
        bad.append("prometheus /query (Grafana's path) not returning success")
    if "search" in c:
        search = c["search"]
        if not isinstance(search, dict):
            bad.append("search results invalid")
        else:
            for k, v in search.items():
                if not isinstance(v, dict):
                    bad.append(f"search {k} invalid")
                elif v.get("status") != 200:
                    bad.append(f"search {k} status {v.get('status')}")
    if "disk" in c:
        disk = c["disk"]
        if not isinstance(disk, dict):
            bad.append("disk layout invalid")
        else:
            for d_, ok in disk.items():
                if not ok and d_ != "remote_stream_wal":
                    bad.append(f"data dir missing: {d_}")
    return bad


def _extract_org_rows(streams: dict, org: str, label: str) -> tuple[dict, bool]:
    if org not in streams:
        return {}, True
    org_data = streams[org]
    if not isinstance(org_data, dict):
        print(f"  INVALID {label} streams[{org}]")
        return {}, False
    if "rows" not in org_data:
        return {}, True
    rows = org_data["rows"]
    if not isinstance(rows, dict):
        print(f"  INVALID {label} streams[{org}].rows")
        return {}, False
    return rows, True


def compare(a: dict, b: dict) -> int:
    if (
        not isinstance(a, dict)
        or not isinstance(b, dict)
        or not isinstance(a.get("checks"), dict)
        or not isinstance(b.get("checks"), dict)
    ):
        print("error: invalid report structure for compare", file=sys.stderr)
        return 2
    rc, ac, bc = 0, a["checks"], b["checks"]
    print(f"version:  {ac.get('binary_version')}  ->  {bc.get('binary_version')}")
    if "streams" in ac and not isinstance(ac["streams"], dict):
        print("  INVALID baseline streams mapping")
        rc = 1
        astreams: dict = {}
    else:
        astreams = ac.get("streams", {})
    if "streams" in bc and not isinstance(bc["streams"], dict):
        print("  INVALID target streams mapping")
        rc = 1
        bstreams: dict = {}
    else:
        bstreams = bc.get("streams", {})
    for org in ("default", "_meta"):
        ar, ok_a = _extract_org_rows(astreams, org, "baseline")
        br, ok_b = _extract_org_rows(bstreams, org, "target")
        if not ok_a or not ok_b:
            rc = 1
        for name in sorted(ar, key=str):
            av = ar[name]
            bv = br.get(name)
            if not isinstance(av, dict) or type(av.get("docs")) is not int:
                print(f"  INVALID {org}/{name}: malformed baseline row")
                rc = 1
                continue
            adocs = av["docs"]
            if bv is None:
                print(f"  LOST   {org}/{name} (had {adocs} docs)")
                rc = 1
            elif not isinstance(bv, dict) or type(bv.get("docs")) is not int:
                print(f"  INVALID {org}/{name}: malformed target row")
                rc = 1
            elif bv["docs"] < adocs:
                print(f"  SHRANK {org}/{name}: {adocs} -> {bv['docs']}")
                rc = 1
            else:
                print(f"  ok     {org}/{name}: {adocs} -> {bv['docs']}")
        for name in sorted(set(br) - set(ar), key=str):
            bv = br[name]
            if not isinstance(bv, dict) or type(bv.get("docs")) is not int:
                print(f"  INVALID {org}/{name}: malformed target row")
                rc = 1
            else:
                print(f"  new    {org}/{name}: {bv['docs']} docs")
    bad = verdict(b)
    if bad:
        rc = 1
        print("\nFAILED CHECKS on the new version:")
        for x in bad:
            print("  -", x)
    else:
        print("\nAll functional checks pass on the new version.")
    if bc.get("config_status") != 200 or not bc.get("config_version"):
        print("note: /config no longer reports the version — expected, removed in 1.0.0.")
    return rc


def main(argv: list[str] | None = None) -> int:
    try:
        ap = argparse.ArgumentParser()
        ap.add_argument("--out")
        ap.add_argument("--compare", nargs=2, metavar=("BEFORE", "AFTER"))
        a = ap.parse_args(argv)
        if a.compare:
            try:
                before = _read_json_file(Path(a.compare[0]))
                after = _read_json_file(Path(a.compare[1]))
            except (OSError, ValueError, RecursionError) as e:
                print(f"error: failed to read comparison file: {e}", file=sys.stderr)
                return 2
            return compare(before, after)
        try:
            d = collect()
        except (RuntimeError, OSError, ValueError) as e:
            print(f"error: collection failed: {e}", file=sys.stderr)
            return 2
        txt = json.dumps(d, indent=2)
        if a.out:
            try:
                _atomic_write_text(Path(a.out), txt)
            except OSError as e:
                print(f"error: failed to write output file: {e}", file=sys.stderr)
                return 2
        print(txt)
        bad = verdict(d)
        print("\nVERDICT:", "OK" if not bad else "PROBLEMS: " + "; ".join(bad), file=sys.stderr)
        return 0 if not bad else 1
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
