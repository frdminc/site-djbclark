"""Managed Paseo policy and deterministic bundle identity; no CLI authority overrides."""
from __future__ import annotations

import hashlib
import json
import os
import pwd
import re
import stat
from pathlib import Path, PurePosixPath

_MAX_POLICY_BYTES = 1024 * 1024
_MAX_MARKER_BYTES = 64 * 1024
_MAX_BUNDLE_DEPTH = 128
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)


class Hold(Exception):
    """Authorization or identity uncertain; retain artifacts and reservation."""


def fingerprint(s):
    return (s.st_dev, s.st_ino, s.st_mode, s.st_size, s.st_mtime_ns, s.st_ctime_ns)


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in value)


def _reject_nonfinite(token: str) -> None:
    raise ValueError(f"non-finite JSON constant: {token}")


def _unique_json_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Hold("duplicate JSON key")
        result[key] = value
    return result


def _validate_path_arg(value: object, message: str) -> Path:
    if not isinstance(value, (str, os.PathLike)):
        raise Hold(message)
    try:
        raw = os.fspath(value)
    except (TypeError, ValueError) as exc:
        raise Hold(message) from exc
    if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
        raise Hold(message)
    try:
        return Path(raw)
    except (TypeError, ValueError) as exc:
        raise Hold(message) from exc


def bundle_sha256(root):
    """Shared bundle JSONL v1. Two complete observations reject unstable closure."""
    root = _validate_path_arg(root, "bundle root must be a directory")
    try:
        if root.is_symlink() or not root.is_dir():
            raise Hold("bundle root must be a directory")
        base = root.resolve(strict=True)
    except (OSError, ValueError, RuntimeError) as exc:
        raise Hold("bundle root must be a directory") from exc

    def observe():
        records, metadata = [], {}
        def walk(directory, depth=0):
            if depth > _MAX_BUNDLE_DEPTH:
                raise Hold("bundle nesting exceeds limit")
            before = directory.lstat()
            metadata[str(directory)] = fingerprint(before)
            for p in sorted(directory.iterdir(), key=lambda p: p.name):
                rel = p.relative_to(root).as_posix()
                rel.encode("utf-8", errors="strict")
                s = p.lstat()
                metadata[str(p)] = fingerprint(s)
                mode = stat.S_IMODE(s.st_mode) & 0o777
                if stat.S_ISLNK(s.st_mode):
                    target = os.readlink(p)
                    target.encode("utf-8", errors="strict")
                    if not p.resolve(strict=True).is_relative_to(base):
                        raise Hold("bundle link escapes closure")
                    records.append(["l", rel, mode, target])
                elif stat.S_ISDIR(s.st_mode):
                    records.append(["d", rel, mode])
                    walk(p, depth + 1)
                elif stat.S_ISREG(s.st_mode):
                    fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | _O_CLOEXEC)
                    try:
                        f = os.fdopen(fd, "rb")
                        fd = None
                        with f:
                            if fingerprint(os.fstat(f.fileno())) != fingerprint(s):
                                raise Hold("bundle changed before read")
                            h, size = hashlib.sha256(), 0
                            while True:
                                chunk = f.read(1024 * 1024)
                                if not chunk:
                                    break
                                size += len(chunk)
                                h.update(chunk)
                            if size != s.st_size or fingerprint(os.fstat(f.fileno())) != fingerprint(s):
                                raise Hold("bundle changed during read")
                    finally:
                        if fd is not None:
                            try:
                                os.close(fd)
                            except OSError:
                                pass
                    records.append(["f", rel, mode, size, h.hexdigest()])
                else:
                    raise Hold("bundle contains special file")
                if fingerprint(p.lstat()) != fingerprint(s):
                    raise Hold("bundle changed during traversal")
            if fingerprint(directory.lstat()) != fingerprint(before):
                raise Hold("bundle directory changed")
        walk(root)
        records.sort(key=lambda entry: entry[1])
        return records, metadata
    try:
        first, metadata = observe()
        second, current = observe()
        if first != second or metadata != current:
            raise Hold("bundle closure changed")
        return hashlib.sha256(b"".join((json.dumps(r, ensure_ascii=False, separators=(",", ":")) + "\n").encode("utf-8") for r in first)).hexdigest()
    except (OSError, ValueError, UnicodeError, RuntimeError, RecursionError) as exc:
        raise Hold("cannot establish stable bundle closure") from exc


def read_policy():
    """Fixed real-account path, verified parents and regular owned private file."""
    fds, links = [], []
    try:
        pw_dir = pwd.getpwuid(os.getuid()).pw_dir
        if not isinstance(pw_dir, str) or not pw_dir.startswith("/") or "\x00" in pw_dir or pw_dir.startswith("//") or ".." in PurePosixPath(pw_dir).parts:
            raise Hold("protected controller policy unavailable")
        path = Path(pw_dir) / ".local/state/djbclark-ade/forks/paseo-desktop-policy.json"
        fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | _O_CLOEXEC)
        fds.append(fd)
        for part in path.parts[1:-1]:
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | _O_CLOEXEC, dir_fd=fd)
            fds.append(nxt)
            s = os.fstat(nxt)
            if s.st_uid not in (0, os.getuid()) or s.st_mode & 0o022:
                raise Hold("unprotected policy parent")
            links.append((fd, part, fingerprint(s)))
            fd = nxt
        leaf_fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | _O_CLOEXEC, dir_fd=fd)
        try:
            f = os.fdopen(leaf_fd, "rb")
            leaf_fd = None
            with f:
                s = os.fstat(f.fileno())
                if not stat.S_ISREG(s.st_mode) or s.st_uid != os.getuid() or s.st_mode & 0o077 or s.st_nlink != 1:
                    raise Hold("unprotected policy file")
                raw = f.read(_MAX_POLICY_BYTES + 1)
                if len(raw) > _MAX_POLICY_BYTES or fingerprint(s) != fingerprint(os.fstat(f.fileno())):
                    raise Hold("unstable policy file")
        finally:
            if leaf_fd is not None:
                try:
                    os.close(leaf_fd)
                except OSError:
                    pass
        if fingerprint(os.stat(path.name, dir_fd=fd, follow_symlinks=False)) != fingerprint(s):
            raise Hold("policy path changed during read")
        for parent, name, expected in links:
            if fingerprint(os.stat(name, dir_fd=parent, follow_symlinks=False)) != expected:
                raise Hold("policy ancestor changed during read")
        return json.loads(raw, object_pairs_hook=_unique_json_pairs, parse_constant=_reject_nonfinite)
    except (OSError, KeyError, ValueError, UnicodeError, RecursionError) as exc:
        raise Hold("protected controller policy unavailable") from exc
    finally:
        for fd in reversed(fds):
            try:
                os.close(fd)
            except OSError:
                pass


def grant(policy, operation):
    if not isinstance(policy, dict) or type(policy.get("schemaVersion")) is not int or policy["schemaVersion"] != 1 or policy.get("component") != "paseo-desktop":
        raise Hold("invalid policy schema")
    if type(policy.get("generation")) is not int or policy["generation"] <= 0 or policy.get("stateCompatibility") != "binary-only":
        raise Hold("policy generation/state compatibility denied")
    if not isinstance(operation, str) or not operation.strip() or _has_control_chars(operation):
        raise Hold("operation not authorized")
    operations = policy.get("operations")
    op = operations.get(operation) if isinstance(operations, dict) else None
    if not isinstance(op, dict) or op.get("allowed") is not True:
        raise Hold("operation not authorized")
    for key in ("transactionId", "version"):
        if not isinstance(op.get(key), str) or not op[key].strip() or _has_control_chars(op[key]):
            raise Hold("invalid policy operation")
    for key in ("receiptSha256", "bundleSha256", "previousBundleSha256") + (("archiveSha256",) if operation == "activate" else ()):
        if not isinstance(op.get(key), str) or not re.fullmatch("[0-9a-f]{64}", op[key]):
            raise Hold("invalid policy digest")
    runtime_plugins(op)
    return op


def runtime_plugins(op):
    """Controller-derived whole enrolled cohort; empty is an explicit enrollment decision."""
    if not isinstance(op, dict):
        raise Hold("protected runtime plugin cohort missing")
    rows = op.get("runtimePlugins")
    if not isinstance(rows, list):
        raise Hold("protected runtime plugin cohort missing")
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"pluginId", "sourcePath", "snapshotRoot", "snapshotSha256", "serverBundleSha256", "activationGeneration"}:
            raise Hold("invalid runtime plugin cohort record")
        plugin_id = row["pluginId"]
        if not isinstance(plugin_id, str) or not plugin_id.strip() or _has_control_chars(plugin_id) or plugin_id in seen:
            raise Hold("invalid or duplicate runtime plugin ID")
        try:
            plugin_id.encode("utf-8", errors="strict")
        except UnicodeError as exc:
            raise Hold("invalid runtime plugin Unicode") from exc
        seen.add(plugin_id)
        for key in ("sourcePath", "snapshotRoot"):
            value = row[key]
            if not isinstance(value, str) or "\x00" in value or _has_control_chars(value):
                raise Hold("invalid plugin snapshot path")
            try:
                value.encode("utf-8", errors="strict")
            except UnicodeError as exc:
                raise Hold("invalid plugin snapshot Unicode") from exc
            path = PurePosixPath(value)
            if value == "/" or not value.startswith("/") or value.startswith("//") or str(path) != value or ".." in path.parts:
                raise Hold("plugin snapshot path must be canonical absolute POSIX")
        if not PurePosixPath(row["sourcePath"]).is_relative_to(PurePosixPath(row["snapshotRoot"])):
            raise Hold("plugin source is outside enrolled snapshot")
        for key in ("snapshotSha256", "serverBundleSha256"):
            if not isinstance(row[key], str) or not re.fullmatch("[0-9a-f]{64}", row[key]):
                raise Hold("invalid runtime plugin digest")
        if type(row["activationGeneration"]) is not int or row["activationGeneration"] <= 0:
            raise Hold("invalid runtime plugin activation generation")
    return rows


def marker(bundle):
    bundle_path = _validate_path_arg(bundle, "managed candidate marker missing")
    fds = []
    try:
        fd = os.open(bundle_path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | _O_CLOEXEC)
        fds.append(fd)
        for part in ("Contents", "Resources"):
            nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | _O_CLOEXEC, dir_fd=fd)
            fds.append(nxt)
            fd = nxt
        leaf_fd = os.open("managed-release.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | _O_CLOEXEC, dir_fd=fd)
        try:
            f = os.fdopen(leaf_fd, "rb")
            leaf_fd = None
            with f:
                if not stat.S_ISREG(os.fstat(f.fileno()).st_mode):
                    raise Hold("managed candidate marker missing")
                raw = f.read(_MAX_MARKER_BYTES + 1)
        finally:
            if leaf_fd is not None:
                try:
                    os.close(leaf_fd)
                except OSError:
                    pass
        if len(raw) > _MAX_MARKER_BYTES:
            raise Hold("managed candidate marker missing")
        value = json.loads(raw.decode("utf-8", errors="strict"), object_pairs_hook=_unique_json_pairs, parse_constant=_reject_nonfinite)
    except (OSError, ValueError, UnicodeError, RecursionError) as exc:
        raise Hold("managed candidate marker missing") from exc
    finally:
        for fd in reversed(fds):
            try:
                os.close(fd)
            except OSError:
                pass
    if value != {"schemaVersion": 1, "component": "paseo-desktop"} or type(value.get("schemaVersion")) is not int:
        raise Hold("invalid managed candidate marker")
