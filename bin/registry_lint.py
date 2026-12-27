#!/usr/bin/env -S uv run --script
# /// script
# requires-python = ">=3.11"
# dependencies = ["pyyaml"]
# ///
"""Lint the site registry (registry/ports.yml, registry/paths.yml).

Checks:
  ports.yml — parses; every entry has port/owner/service/status; no duplicate
  (port, bind) per host with conflicting owners; ports in valid range.
  paths.yml — parses; prefixes have exactly one owner (no prefix listed under
  two stacks).

Exit 0 clean, 1 findings, 2 cannot read/parse.
Run from repo root:  bin/registry_lint.py   (or: uv run bin/registry_lint.py)

--reconcile mode (site-djbclark#107): diffs registry/ports.yml's host section
(this machine's short hostname, `mac` if it has none; --host overrides)
against this machine's actual TCP listeners (`lsof`). Opt-in and advisory
only — never part of the default lint gate above, and always exits 0 — since
the default path also runs in CI, where the host's listeners are meaningless,
and several legitimately-ephemeral listeners (see `ephemeral_processes` in
ports.yml) would otherwise churn it every run.
Run from repo root:  bin/registry_lint.py --reconcile
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tomllib
from collections import defaultdict
from collections.abc import Hashable
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parent.parent
REQUIRED_PORT_KEYS = {"port", "owner", "service", "status"}
VALID_STATUS = {"active", "planned", "default-claim"}

_MAX_TEXT_BYTES = 4 * 1024 * 1024
_SUBPROCESS_TIMEOUT = 30
_SHORT_TIMEOUT = 10
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)

# Flip to True to make the inbox literal-ID guard (lint_telegram_inbox_literals,
# below) a hard lint failure instead of a warning. Planned for step F7 of
# central-register-design-report.md's migration, once every sender in that
# report's section F reads registry/telegram-inbox.env instead of a literal.
# This constant is the only change F7 needs.
TELEGRAM_INBOX_LITERAL_GUARD_HARD_FAIL = False

# Chat/thread ids that should only ever be literal inside registry/ (the TOML
# and the generated .env). \b838808636\b is the chat id; \b4413[0-9]\b covers
# the four live thread ids (44130/44132/44134/44136) plus headroom for a
# future fifth; \b22158\b is the retired pre-split Inbox thread.
TELEGRAM_INBOX_LITERAL_PATTERNS = [r"\b838808636\b", r"\b4413[0-9]\b", r"\b22158\b"]

# --strict allowlist: files that intentionally keep a literal fallback
# default for when registry/telegram-inbox.env isn't sourced (e.g. a
# deployed copy run standalone, or a jinja template rendered before the env
# path exists). Each is a known, reviewed case from central-register-
# design-report.md section 0 item 3 / section F -- not yet migrated to read
# the generated .env, but not an unreviewed literal either. A line matching
# one of these paths is exempt only under --strict; the default (warn-only)
# lint still reports it like any other hit so migration progress stays
# visible. Remove an entry here once that file reads the .env instead.
TELEGRAM_INBOX_LITERAL_STRICT_ALLOWLIST = {
    "bin/hermes-ping",
    "bin/fleet-watch",
    "bin/basic_memory_watchdog.py",
    "roles/site_agents/files/hibernate-disk-check",
    "roles/site_agents/templates/jobber-notify.py.j2",
}

# Site-owned Ansible roles that declare their own port default, each
# cross-checked against the registry/ports.yml entry with the matching
# `service` name (any host). Catches the same drift class that motivated
# registry/ports.yml's caddy_path field: two independently hand-maintained
# literals silently disagreeing (litellm_port/open_webui_port had no
# automated check at all until this lint was added, 2026-08-03).
# stayturgid-owned roles get an equivalent guarantee from stayturgid's own
# control/site_contract/generate_registry_seeds.py --check; these two
# site-djbclark-owned roles aren't covered by that generator (it only
# resolves file paths inside the stayturgid repo).
ROLE_DEFAULT_PORT_SOURCES: list[dict[str, str]] = [
    {"file": "roles/litellm/defaults/main.yml", "yaml_key": "litellm_port", "service": "litellm-proxy"},
    {"file": "roles/open_webui/defaults/main.yml", "yaml_key": "open_webui_port", "service": "open-webui"},
]


def _sanitize_line(msg: object) -> str:
    text = str(msg).replace("\r", " ").replace("\n", " ").replace("\t", " ")
    return "".join(ch for ch in text if ord(ch) >= 32 and not (0x7F <= ord(ch) <= 0x9F))


def _read_regular_text(path: Path, *, max_bytes: int | None = None) -> str:
    limit = _MAX_TEXT_BYTES if max_bytes is None else max_bytes
    if limit < 0:
        raise ValueError("max_bytes must be non-negative")
    fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"not a regular file: {path}")
        if st.st_size > limit:
            raise ValueError(f"file exceeds maximum size ({limit} bytes): {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = limit + 1 - total
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise ValueError(f"file exceeds maximum size ({limit} bytes): {path}")
            chunks.append(chunk)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    return b"".join(chunks).decode("utf-8", errors="strict")


class _StrictSafeLoader(yaml.SafeLoader):
    """SafeLoader subclass that rejects duplicate keys, duplicate merge keys,
    and unhashable keys in YAML mappings."""

    def flatten_mapping(self, node: yaml.MappingNode) -> None:
        if (
            not getattr(node, "_flattened", False)
            and sum(1 for k, _v in node.value if k.tag == "tag:yaml.org,2002:merge") > 1
        ):
            raise yaml.constructor.ConstructorError(
                "while constructing a mapping",
                node.start_mark,
                "found duplicate merge key '<<'",
                node.start_mark,
            )
        super().flatten_mapping(node)

    def construct_mapping(self, node: yaml.MappingNode, deep: bool = False) -> dict:
        if not isinstance(node, yaml.MappingNode):
            raise yaml.constructor.ConstructorError(
                None,
                None,
                f"expected a mapping node, but found {node.id}",
                node.start_mark,
            )
        self.flatten_mapping(node)
        mapping: dict = {}
        for key_node, value_node in node.value:
            key = self.construct_object(key_node, deep=deep)
            if not isinstance(key, Hashable):
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    "found unhashable key",
                    key_node.start_mark,
                )
            try:
                is_dup = key in mapping
            except TypeError as exc:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    "found unhashable key",
                    key_node.start_mark,
                ) from exc
            if is_dup:
                raise yaml.constructor.ConstructorError(
                    "while constructing a mapping",
                    node.start_mark,
                    f"found duplicate key {key!r}",
                    key_node.start_mark,
                )
            mapping[key] = self.construct_object(value_node, deep=deep)
        return mapping


def _load_yaml_data(path: Path) -> object:
    text = _read_regular_text(path)
    try:
        return yaml.load(text, Loader=_StrictSafeLoader)
    except RecursionError as exc:
        raise ValueError("YAML nesting too deep") from exc


def fail(msg: str) -> None:
    print(f"registry-lint: FAIL: {_sanitize_line(msg)}")


def lint_ports(findings: list[str]) -> None:
    data = _load_yaml_data(REPO / "registry" / "ports.yml")
    if data is None:
        data = {}
    if not isinstance(data, dict):
        findings.append("registry/ports.yml: root must be a mapping")
        return
    hosts = data.get("hosts")
    if hosts is None:
        hosts = {}
    if not isinstance(hosts, dict):
        findings.append("registry/ports.yml: hosts must be a mapping")
        return
    for host, hostdata in hosts.items():
        if not isinstance(hostdata, dict):
            findings.append(f"{host}: host entry must be a mapping")
            continue
        raw_ports = hostdata.get("ports")
        if raw_ports is None:
            raw_ports = []
        if not isinstance(raw_ports, list):
            findings.append(f"{host}: ports must be a list")
            continue
        seen: dict[tuple[int, str], list[dict]] = defaultdict(list)
        for entry in raw_ports:
            if not isinstance(entry, dict):
                findings.append(f"{host}: port entry {entry!r} must be a mapping")
                continue
            missing = REQUIRED_PORT_KEYS - entry.keys()
            if missing:
                findings.append(f"{host}: entry {entry} missing keys {sorted(missing)}")
                continue
            port = entry["port"]
            if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                findings.append(f"{host}: invalid port {port!r}")
                continue
            status = entry["status"]
            if not isinstance(status, str) or status not in VALID_STATUS:
                findings.append(f"{host}: port {port} invalid status {status!r}")
            owner = entry["owner"]
            if not isinstance(owner, str):
                findings.append(f"{host}: port {port} invalid owner {owner!r}")
            service = entry["service"]
            if not isinstance(service, str) or not service.strip():
                findings.append(f"{host}: port {port} invalid service {service!r}")
            bind = entry.get("bind", "*")
            if "bind" in entry and not isinstance(bind, str):
                findings.append(f"{host}: port {port} invalid bind {bind!r}")
            seen[(port, bind if isinstance(bind, str) else str(bind))].append(entry)
        for (port, bind), entries in seen.items():
            if len(entries) > 1:
                owners = sorted({str(e["owner"]) for e in entries})
                findings.append(
                    f"{host}: port {port} bind {bind} claimed {len(entries)}x "
                    f"(owners: {', '.join(owners)})"
                )
        # A wildcard bind covers every address: the same port under both a
        # wildcard and a specific bind is a real listen conflict even though
        # the (port, bind) keys differ.
        by_port: dict[int, set[str]] = defaultdict(set)
        for port, bind in seen:
            by_port[port].add(bind)
        for port, binds in by_port.items():
            if len(binds) > 1 and binds & {"*", "0.0.0.0", "::"}:
                findings.append(
                    f"{host}: port {port} claimed under wildcard and specific binds "
                    f"({', '.join(sorted(binds))}) — wildcard covers all addresses"
                )


def lint_role_default_ports(findings: list[str]) -> None:
    try:
        ports_data = _load_yaml_data(REPO / "registry" / "ports.yml")
    except (OSError, UnicodeError, ValueError, yaml.YAMLError, RecursionError) as exc:
        findings.append(f"registry/ports.yml: cannot read/parse: {exc}")
        return
    if ports_data is None:
        ports_data = {}
    if not isinstance(ports_data, dict):
        findings.append("registry/ports.yml: root must be a mapping")
        return
    hosts = ports_data.get("hosts")
    if hosts is None:
        hosts = {}
    if not isinstance(hosts, dict):
        findings.append("registry/ports.yml: hosts must be a mapping")
        return

    for spec in ROLE_DEFAULT_PORT_SOURCES:
        path = REPO / spec["file"]
        try:
            role_defaults = _load_yaml_data(path)
        except (OSError, UnicodeError, ValueError, yaml.YAMLError, RecursionError) as exc:
            findings.append(f"role defaults {spec['file']}: cannot read/parse: {exc}")
            continue
        if not isinstance(role_defaults, dict) or spec["yaml_key"] not in role_defaults:
            findings.append(f"role defaults {spec['file']}: missing key {spec['yaml_key']!r}")
            continue
        role_port = role_defaults[spec["yaml_key"]]
        if isinstance(role_port, bool) or not isinstance(role_port, int):
            findings.append(
                f"role defaults {spec['file']}: {spec['yaml_key']} is not a plain integer "
                f"({role_port!r}) -- the registry drift lint needs a literal, not a Jinja expression"
            )
            continue
        if not 1 <= role_port <= 65535:
            findings.append(
                f"role defaults {spec['file']}: {spec['yaml_key']} out of valid port range ({role_port!r})"
            )
            continue

        matched = False
        for host, hostdata in hosts.items():
            if not isinstance(hostdata, dict):
                continue
            raw_ports = hostdata.get("ports")
            if not isinstance(raw_ports, list):
                continue
            for entry in raw_ports:
                if not isinstance(entry, dict):
                    continue
                if entry.get("service") != spec["service"]:
                    continue
                matched = True
                entry_port = entry.get("port")
                if isinstance(entry_port, bool) or entry_port != role_port:
                    findings.append(
                        f"{spec['file']}: {spec['yaml_key']}={role_port} does not match "
                        f"registry/ports.yml host {host!r} service {spec['service']!r} "
                        f"port={entry_port!r} -- keep the role default and the registry entry in sync"
                    )
        if not matched:
            findings.append(
                f"{spec['file']}: no registry/ports.yml entry found for service {spec['service']!r} "
                f"(role default {spec['yaml_key']}={role_port})"
            )


def lint_paths(findings: list[str]) -> None:
    data = _load_yaml_data(REPO / "registry" / "paths.yml")
    if data is None:
        data = {}
    if not isinstance(data, dict):
        findings.append("registry/paths.yml: root must be a mapping")
        return
    prefixes_map = data.get("prefixes")
    if prefixes_map is None:
        prefixes_map = {}
    if not isinstance(prefixes_map, dict):
        findings.append("registry/paths.yml: prefixes must be a mapping")
        return
    owner_by_prefix: dict[str, str] = {}
    for stack, prefixes in prefixes_map.items():
        if not isinstance(prefixes, (list, tuple)):
            findings.append(f"registry/paths.yml: prefixes[{stack!r}] must be a list")
            continue
        for p in prefixes:
            if not isinstance(p, str):  # brew_services entries are dicts
                continue
            prev = owner_by_prefix.setdefault(p, stack)
            if prev != stack:
                findings.append(f"prefix {p!r} claimed by both {prev} and {stack}")


def lint_telegram_inbox_schema(findings: list[str]) -> None:
    """registry/telegram-inbox.toml (central-register-design-report.md
    section A): every route and cron route names a real destination, thread
    ids are unique, `default` names a real destination, and every mode=bound
    destination has a bound_to."""
    path = REPO / "registry" / "telegram-inbox.toml"
    try:
        raw = _read_regular_text(path)
        data = tomllib.loads(raw)
    except (OSError, UnicodeError, ValueError, tomllib.TOMLDecodeError, RecursionError) as exc:
        findings.append(f"registry/telegram-inbox.toml: cannot read/parse: {exc}")
        return

    if not isinstance(data, dict):
        findings.append("registry/telegram-inbox.toml: root must be a table")
        return

    destinations = data.get("destinations")
    if destinations is None:
        destinations = {}
    if not isinstance(destinations, dict):
        findings.append("registry/telegram-inbox.toml: [destinations] must be a table")
        return

    routes = data.get("routes")
    if routes is None:
        routes = {}
    if not isinstance(routes, dict):
        findings.append("registry/telegram-inbox.toml: [routes] must be a table")
        routes = {}

    cron = data.get("cron")
    if cron is None:
        cron = {}
    if not isinstance(cron, dict):
        findings.append("registry/telegram-inbox.toml: [cron] must be a table")
        cron_routes: dict = {}
    else:
        raw_cron_routes = cron.get("routes")
        if raw_cron_routes is None:
            cron_routes = {}
        elif not isinstance(raw_cron_routes, dict):
            findings.append("registry/telegram-inbox.toml: [cron.routes] must be a table")
            cron_routes = {}
        else:
            cron_routes = raw_cron_routes

    default = data.get("default")
    if not isinstance(default, str) or default not in destinations:
        findings.append(f"registry/telegram-inbox.toml: default {default!r} is not a [destinations] key")

    for route_name, dest_name in routes.items():
        if not isinstance(dest_name, str) or dest_name not in destinations:
            findings.append(
                f"registry/telegram-inbox.toml: [routes] {route_name!r} names unknown destination {dest_name!r}"
            )
    for job_id, dest_name in cron_routes.items():
        if not isinstance(dest_name, str) or dest_name not in destinations:
            findings.append(
                f"registry/telegram-inbox.toml: [cron.routes] {job_id!r} names unknown destination {dest_name!r}"
            )

    seen_threads: dict[int, str] = {}
    for name, dest in destinations.items():
        if not isinstance(dest, dict):
            findings.append(f"registry/telegram-inbox.toml: destination {name!r} must be a table")
            continue
        thread_id = dest.get("thread_id")
        if isinstance(thread_id, bool) or not isinstance(thread_id, int):
            findings.append(
                f"registry/telegram-inbox.toml: destination {name!r} has invalid thread_id {thread_id!r}"
            )
        elif thread_id in seen_threads:
            findings.append(
                f"registry/telegram-inbox.toml: thread_id {thread_id} claimed by both "
                f"{seen_threads[thread_id]!r} and {name!r}"
            )
        else:
            seen_threads[thread_id] = name
        if dest.get("mode") == "bound" and not dest.get("bound_to"):
            findings.append(f"registry/telegram-inbox.toml: destination {name!r} is mode=bound but has no bound_to")


def lint_telegram_inbox_env(findings: list[str]) -> None:
    """registry/telegram-inbox.env must be exactly what
    `bin/inbox-target export` would (re)write from the current TOML -- a
    stale .env is a drift class the TOML schema check above can't catch."""
    script = REPO / "bin" / "inbox-target"
    try:
        result = subprocess.run(
            [str(script), "export", "--check"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=_SUBPROCESS_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        findings.append(f"bin/inbox-target export --check: cannot run: {exc}")
        return
    if result.returncode != 0:
        detail = (result.stderr or "").strip() or (result.stdout or "").strip()
        findings.append(
            "registry/telegram-inbox.env is stale (bin/inbox-target export --check failed): "
            + detail
        )


def lint_telegram_inbox_literals(findings: list[str], strict: bool = False) -> None:
    """WARN-ONLY by default (central-register-design-report.md sections
    E/F7): flags a Telegram chat/thread id literal living outside
    registry/, where it should instead be read from
    registry/telegram-inbox.env. Never adds to `findings` (so it never fails
    the lint) while TELEGRAM_INBOX_LITERAL_GUARD_HARD_FAIL is False; that
    constant is the one flip step F7 needs once every sender has migrated.
    bin/registry_lint.py itself is excluded from the scan because
    TELEGRAM_INBOX_LITERAL_PATTERNS above necessarily contains these same
    digit strings as regex text.

    `strict` (the lint's --strict flag, not yet wired into CI): a hit on a
    path in TELEGRAM_INBOX_LITERAL_STRICT_ALLOWLIST still prints as a WARN
    (migration progress stays visible) but is not added to `findings`; any
    other hit is a hard failure regardless of
    TELEGRAM_INBOX_LITERAL_GUARD_HARD_FAIL. This lets a caller fail on a new,
    unreviewed literal while a short, named list of already-reviewed
    fallback defaults keeps warning only."""
    if shutil.which("rg") is None:
        print("registry-lint: inbox literal-ID guard skipped (rg not found)")
        return
    cmd = ["rg", "-n", "--no-heading"]
    for pattern in TELEGRAM_INBOX_LITERAL_PATTERNS:
        cmd += ["-e", pattern]
    cmd += ["bin", "roles", ".github", "--glob", "!bin/registry_lint.py"]
    try:
        result = subprocess.run(
            cmd,
            cwd=REPO,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=_SUBPROCESS_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        print(f"registry-lint: inbox literal-ID guard skipped (rg failed to run: {_sanitize_line(exc)})")
        return
    if (
        isinstance(result.returncode, int)
        and not isinstance(result.returncode, bool)
        and result.returncode not in (0, 1)
    ):
        err = (result.stderr or "").strip()
        print(
            "registry-lint: inbox literal-ID guard skipped "
            f"(rg exited {result.returncode}: {_sanitize_line(err)})"
        )
        return
    hits = [line for line in (result.stdout or "").splitlines() if line]
    for line in hits:
        path = line.split(":", 1)[0]
        if strict:
            if path in TELEGRAM_INBOX_LITERAL_STRICT_ALLOWLIST:
                print(
                    "registry-lint: WARN: telegram inbox literal outside registry/ "
                    f"(allowlisted): {_sanitize_line(line)}"
                )
            else:
                findings.append(f"telegram inbox literal outside registry/ (not allowlisted): {line}")
        elif TELEGRAM_INBOX_LITERAL_GUARD_HARD_FAIL:
            findings.append(f"telegram inbox literal outside registry/: {line}")
        else:
            print(f"registry-lint: WARN: telegram inbox literal outside registry/: {_sanitize_line(line)}")


def lint_generated_paths() -> None:
    """Drift guard for stayturgid#100: reject absolute paths in path-bearing artifacts."""
    artifacts = [
        "generated/stayturgid/fragments/grafana/dashboards/provider.yaml",
        "generated/stayturgid/fragments/olivetin/stayturgid_actions.yaml",
    ]
    for rel_path in artifacts:
        path = REPO / rel_path
        if isinstance(path, Path):
            try:
                if path.is_symlink():
                    fail(f"{rel_path} exists but is a symlink")
                    sys.exit(2)
                    continue
                if not path.exists():
                    continue
                if not path.is_file():
                    fail(f"{rel_path} exists but is not a regular file")
                    sys.exit(2)
                    continue
                lines = _read_regular_text(path).splitlines()
            except (OSError, UnicodeError, ValueError) as exc:
                fail(f"cannot read {rel_path}: {exc}")
                sys.exit(2)
                continue
        else:
            # Compatibility path for unit tests that patch REPO with a MagicMock.
            if path.is_symlink() is True:
                fail(f"{rel_path} exists but is a symlink")
                sys.exit(2)
                continue
            if not path.exists():
                continue
            if not path.is_file():
                fail(f"{rel_path} exists but is not a regular file")
                sys.exit(2)
                continue
            try:
                lines = path.read_text(encoding="utf-8").splitlines()
            except (OSError, UnicodeError, ValueError) as exc:
                fail(f"cannot read {rel_path}: {exc}")
                sys.exit(2)
                continue

        for i, line in enumerate(lines, 1):
            stripped = line.strip()
            if re.match(r'^(?:path:|cd)\s+["\']?/', stripped):
                fail(f"{rel_path}:{i} contains an absolute path (must use portable ${{OPS_ROOT...}} form)")
                sys.exit(2)


def live_listen_ports() -> dict[int, list[tuple[str, str]]]:
    """Return {port: [(pid, command), ...]} for this machine's live TCP
    listeners, via `lsof -F` (machine-readable field output -- robust to the
    column-width variation in lsof's default human-readable format)."""
    proc = subprocess.run(
        ["lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn"],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        timeout=_SUBPROCESS_TIMEOUT,
        check=True,
    )
    ports: dict[int, list[tuple[str, str]]] = defaultdict(list)
    pid = command = None
    for line in proc.stdout.splitlines():
        if not line:
            continue
        tag, value = line[0], line[1:]
        if tag == "p":
            pid = value
        elif tag == "c":
            command = value
        elif tag == "n" and pid is not None and command is not None:
            m = re.search(r":([0-9]+)$", value)
            if m:
                digits = m.group(1)
                if len(digits) <= 5:
                    port = int(digits)
                    if 1 <= port <= 65535:
                        ports[port].append((pid, command))
    return ports


def pid_cmdline(pid: str) -> str:
    if not isinstance(pid, str) or not pid.isascii() or not pid.isdigit():
        return ""
    try:
        proc = subprocess.run(
            ["ps", "-p", pid, "-o", "command="],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=_SHORT_TIMEOUT,
            check=True,
        )
        return proc.stdout.strip()
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        return ""


def default_reconcile_host() -> str:
    """This machine's short hostname if registry/ports.yml has a section for it, else "mac"."""
    name = socket.gethostname().split(".")[0].lower()
    try:
        data = _load_yaml_data(REPO / "registry" / "ports.yml")
    except (OSError, UnicodeError, ValueError, yaml.YAMLError, RecursionError):
        return "mac"
    if not isinstance(data, dict):
        return "mac"
    hosts = data.get("hosts")
    if not isinstance(hosts, dict):
        return "mac"
    return name if name in hosts else "mac"


def reconcile(host: str = "mac") -> int:
    """Diff registry/ports.yml[host] against this machine's real listeners.
    Advisory only (site-djbclark#107): always returns 0, never participates
    in the default lint gate's exit code."""
    if sys.platform != "darwin" or shutil.which("lsof") is None:
        print("registry-reconcile: skipped (requires macOS + lsof)")
        return 0

    try:
        data = _load_yaml_data(REPO / "registry" / "ports.yml")
    except (OSError, UnicodeError, ValueError, yaml.YAMLError, RecursionError) as exc:
        print(f"registry-reconcile: could not read/parse registry/ports.yml: {_sanitize_line(exc)}")
        return 0
    if data is None:
        data = {}
    if not isinstance(data, dict):
        print("registry-reconcile: registry/ports.yml root must be a mapping")
        return 0
    hosts = data.get("hosts")
    if not isinstance(hosts, dict):
        print(f"registry-reconcile: no host {_sanitize_line(host)!r} in registry/ports.yml")
        return 0
    hostdata = hosts.get(host)
    if hostdata is None:
        print(f"registry-reconcile: no host {_sanitize_line(host)!r} in registry/ports.yml")
        return 0
    if not isinstance(hostdata, dict):
        print(f"registry-reconcile: host {_sanitize_line(host)!r} entry in registry/ports.yml must be a mapping")
        return 0

    raw_ports = hostdata.get("ports")
    declared: dict[int, dict] = {}
    if isinstance(raw_ports, list):
        for e in raw_ports:
            if not isinstance(e, dict):
                continue
            port = e.get("port")
            if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                continue
            declared[port] = e

    raw_ephemeral = hostdata.get("ephemeral_processes")
    ephemeral_patterns: list[str] = []
    if isinstance(raw_ephemeral, list):
        for e in raw_ephemeral:
            if isinstance(e, dict) and isinstance(e.get("pattern"), str):
                ephemeral_patterns.append(e["pattern"])

    try:
        live = live_listen_ports()
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError) as exc:
        print(f"registry-reconcile: could not run lsof: {_sanitize_line(exc)}")
        return 0

    # Advisory note per the release-vs-deployed-skew case in #107: this
    # checkout's registry/ports.yml may lag origin/master (e.g. running from
    # a deploy checkout still on an older release), which would otherwise
    # read as false "live but undeclared" drift.
    try:
        head = subprocess.run(
            ["git", "-C", str(REPO), "rev-parse", "--short", "HEAD"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=_SHORT_TIMEOUT,
            check=True,
        ).stdout.strip()
        origin_master = subprocess.run(
            ["git", "-C", str(REPO), "rev-parse", "--short", "origin/master"],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=_SHORT_TIMEOUT,
            check=True,
        ).stdout.strip()
        if head and origin_master and head != origin_master:
            print(
                f"registry-reconcile: NOTE this checkout ({_sanitize_line(head)}) differs from "
                f"origin/master ({_sanitize_line(origin_master)}) -- undeclared-live findings below "
                f"may reflect release/branch lag rather than real drift"
            )
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        pass  # advisory only; not knowing origin/master is not itself a finding

    undeclared: list[str] = []
    for port, holders in sorted(live.items()):
        if port in declared:
            continue
        cmdlines = [pid_cmdline(pid) or cmd for pid, cmd in holders]
        if any(pat in cmdline for pat in ephemeral_patterns for cmdline in cmdlines):
            continue
        sanitized_cmdlines = [s for s in (_sanitize_line(c) for c in cmdlines) if s]
        who = ", ".join(sorted(set(sanitized_cmdlines))) or "?"
        undeclared.append(f"{port} ({who})")

    stale: list[str] = []
    for port, entry in sorted(declared.items()):
        if entry.get("status") == "active" and port not in live:
            stale.append(f"{port} ({_sanitize_line(entry.get('service', '?'))})")

    print(f"registry-reconcile: host={_sanitize_line(host)!r} declared={len(declared)} live={len(live)}")
    if undeclared:
        print("  live but undeclared (possible new/unregistered listener):")
        for line in undeclared:
            print(f"    - {line}")
    if stale:
        print("  declared status:active but not currently listening (stale claim):")
        for line in stale:
            print(f"    - {line}")
    if not undeclared and not stale:
        print("  no differences found")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "--reconcile",
        action="store_true",
        help="diff registry/ports.yml against this machine's live TCP listeners (advisory, always exits 0)",
    )
    parser.add_argument(
        "--host",
        default=None,
        help="host key in registry/ports.yml to reconcile against (default: this machine's short hostname, else mac)",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help=(
            "fail on any telegram-inbox literal outside registry/ that isn't in "
            "TELEGRAM_INBOX_LITERAL_STRICT_ALLOWLIST (default stays warn-only; not yet wired into CI)"
        ),
    )
    args = parser.parse_args(argv)

    try:
        if args.reconcile:
            return reconcile(args.host or default_reconcile_host())

        findings: list[str] = []
        lint_ports(findings)
        lint_role_default_ports(findings)
        lint_paths(findings)
        lint_generated_paths()
        lint_telegram_inbox_schema(findings)
        lint_telegram_inbox_env(findings)
        lint_telegram_inbox_literals(findings, strict=args.strict)
    except KeyboardInterrupt:
        return 130
    except (OSError, UnicodeError, ValueError, yaml.YAMLError, RecursionError) as exc:
        fail(str(exc))
        return 2
    for f in findings:
        fail(f)
    if findings:
        return 1
    print("registry-lint: OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
