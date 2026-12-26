#!/usr/bin/env python3
"""Deploy coordinated, immutable releases to the three ~/ops checkouts.

Mutating commands (check preflight that takes the lock, deploy, memory-sync)
take an exclusive ops-release flock so concurrent agents cannot interleave
fast-forwards. Multi-step cut/deploy series should also take a version claim
via ``bin/ops_release_lock.py claim begin|end`` (see docs/OPS-RELEASES.md).
"""

from __future__ import annotations

import argparse
import errno
import fcntl
import json
import math
import os
import re
import socket
import stat
import subprocess
import sys
import tempfile
import unicodedata
from dataclasses import dataclass
from pathlib import Path

REPOSITORIES = ("stayturgid", "site-public-djbclark", "site-private-djbclark")
# Live-data directories (operational data, not code/config) a deploy checkout
# may carry ahead of the released tag via direct-to-master commits made in
# place. Since 2026-08-23 every path is edited that way and releases are
# optional; this mapping only shapes the optional release checks and
# memory-sync (which fetches and rebases exactly these repos).
DATA_DIRS = {
    "site-private-djbclark": "memory/",
    "site-public-djbclark": "research/",
}
RELEASE_FILE = "ops-release.json"
LOCAL_CODEX_CONFIG = "codex/config.toml"
LOCAL_CODEX_CONFIG_EXAMPLE = f"{LOCAL_CODEX_CONFIG}.example"
LOCAL_CODEX_CONFIG_BACKUP = "ops-release/codex-config.toml.backup"
TAG_RE = re.compile(r"^ops-v(?P<version>0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
EX_TEMPFAIL = 75
RELEASE_LIST_LIMIT = 100
DEFAULT_SUBPROCESS_TIMEOUT = 120.0
MAX_SUBPROCESS_TIMEOUT = 86400.0
MAX_CLAIM_BYTES = 1 * 1024 * 1024
MAX_LOCAL_FILE_BYTES = 16 * 1024 * 1024
MAX_RELEASE_JSON_BYTES = 16 * 1024 * 1024
_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_NONBLOCK = getattr(os, "O_NONBLOCK", 0)
_O_CLOEXEC = getattr(os, "O_CLOEXEC", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)
_ANSI_RE = re.compile(
    r"\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])"
)
_URL_RE = re.compile(
    r"([A-Za-z][A-Za-z0-9+.-]*://)(?:[^\s/?#'\"<>]*@)?([^\s/?#'\"<>]*)([^\s?#'\"<>]*)(?:[?#][^\s'\"<>]*)?"
)


class ReleaseError(RuntimeError):
    """A release precondition failed."""


@dataclass(frozen=True)
class LocalFileMigration:
    relative_path: str
    content: bytes
    mode: int


@dataclass(frozen=True)
class ReleasePlan:
    name: str
    path: Path
    tag: str
    current_commit: str
    target_commit: str
    data_ahead: bool = False
    data_rebase_from: str | None = None
    local_file_migration: LocalFileMigration | None = None


def _has_control_chars(value: str) -> bool:
    return any(
        unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp") for ch in value
    )


def _sanitize_text(value: str) -> str:
    stripped = _ANSI_RE.sub("", value)
    scrubbed = _URL_RE.sub(r"\1\2\3", stripped)
    cleaned = "".join(
        " " if unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp") else ch
        for ch in scrubbed
    )
    return " ".join(cleaned.split())


def _succeeded(result: subprocess.CompletedProcess[str]) -> bool:
    return type(result.returncode) is int and result.returncode == 0


def _unique_json_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON key: {key!r}")
        result[key] = value
    return result


def _reject_nonfinite(value: str) -> object:
    raise ValueError(f"non-finite JSON constant: {value!r}")


def _parse_finite_float(raw: str) -> float:
    value = float(raw)
    if not math.isfinite(value):
        raise ValueError(f"non-finite JSON float: {raw!r}")
    return value


def _loads_strict_json(raw: str) -> object:
    try:
        if not isinstance(raw, str):
            raise TypeError("JSON input must be text")
        return json.loads(
            raw,
            object_pairs_hook=_unique_json_pairs,
            parse_constant=_reject_nonfinite,
            parse_float=_parse_finite_float,
        )
    except (json.JSONDecodeError, ValueError, TypeError, RecursionError) as exc:
        raise ValueError(f"invalid JSON: {_sanitize_text(str(exc))}") from exc


def _read_regular_bytes_and_mode(
    path: Path,
    *,
    max_bytes: int = MAX_LOCAL_FILE_BYTES,
) -> tuple[bytes, int]:
    try:
        path_str = os.fspath(path)
    except TypeError as exc:
        raise ReleaseError("file path must be a path") from exc
    if not isinstance(path_str, str) or "\x00" in path_str:
        raise ReleaseError("file path must be a string without NUL bytes")
    if type(max_bytes) is not int or max_bytes < 0:
        raise ReleaseError(f"invalid max_bytes limit: {max_bytes!r}")
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    fd = os.open(path_str, flags)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ReleaseError(f"not a regular file: {_sanitize_text(path_str)}")
        if info.st_size > max_bytes:
            raise ReleaseError(
                f"file exceeds {max_bytes} byte limit: {_sanitize_text(path_str)}"
            )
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
            raise ReleaseError(
                f"file exceeds {max_bytes} byte limit: {_sanitize_text(path_str)}"
            )
        return b"".join(chunks), stat.S_IMODE(info.st_mode)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


def _validate_path_text(value: str, label: str) -> str:
    if "\x00" in value or _has_control_chars(value):
        raise ReleaseError(f"{label} must not contain NUL or control characters")
    return value


def _safe_home() -> Path:
    raw = os.environ.get("HOME", "")
    if not raw or not raw.strip():
        raise ReleaseError("HOME must be set and non-empty")
    _validate_path_text(raw, "HOME")
    if raw != raw.strip():
        raise ReleaseError("HOME must not have leading or trailing whitespace")
    home = Path(raw)
    if not home.is_absolute():
        raise ReleaseError("HOME must be an absolute path")
    return home


def _expand_user_path(raw: str, label: str) -> Path:
    _validate_path_text(raw, label)
    if not raw.strip():
        raise ReleaseError(f"{label} must not be blank")
    if raw != raw.strip():
        raise ReleaseError(f"{label} must not have leading or trailing whitespace")
    if raw == "~":
        return _safe_home()
    if raw.startswith("~/"):
        suffix = raw[2:]
        if suffix.startswith(("/", "\\")):
            raise ReleaseError(
                f"{label} must not contain an absolute path after '~/': "
                f"{_sanitize_text(raw)}"
            )
        return _safe_home() / suffix
    if raw.startswith("~"):
        raise ReleaseError(
            f"{label} must not use ~user syntax: {_sanitize_text(raw)}"
        )
    return Path(raw)


def run(
    *args: str,
    cwd: Path,
    check: bool = True,
    timeout: float = DEFAULT_SUBPROCESS_TIMEOUT,
) -> subprocess.CompletedProcess[str]:
    if not args:
        raise ReleaseError("refusing to run an empty command")
    for arg in args:
        if not isinstance(arg, str) or "\x00" in arg:
            raise ReleaseError("command argument must be a string without NUL bytes")
    try:
        cwd_str = os.fspath(cwd)
    except TypeError as exc:
        raise ReleaseError("command working directory must be a path") from exc
    if not isinstance(cwd_str, str) or "\x00" in cwd_str:
        raise ReleaseError(
            "command working directory must be a string path without NUL bytes"
        )
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ReleaseError(
            f"invalid subprocess timeout {timeout!r}; "
            f"expected finite number in (0, {MAX_SUBPROCESS_TIMEOUT}]"
        )
    try:
        timeout_value = float(timeout)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ReleaseError(f"invalid subprocess timeout {timeout!r}") from exc
    if (
        not math.isfinite(timeout_value)
        or timeout_value <= 0
        or timeout_value > MAX_SUBPROCESS_TIMEOUT
    ):
        raise ReleaseError(
            f"invalid subprocess timeout {timeout!r}; "
            f"expected finite number in (0, {MAX_SUBPROCESS_TIMEOUT}]"
        )
    try:
        result = subprocess.run(
            args,
            cwd=cwd_str,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_value,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise ReleaseError(
            f"{_sanitize_text(' '.join(args))} timed out after {timeout_value}s "
            f"in {_sanitize_text(cwd_str)}"
        ) from exc
    except (OSError, ValueError, OverflowError, subprocess.SubprocessError) as exc:
        raise ReleaseError(
            f"{_sanitize_text(' '.join(args))} could not run in "
            f"{_sanitize_text(cwd_str)}: {_sanitize_text(str(exc))}"
        ) from exc
    if check and not _succeeded(result):
        raw_detail = result.stderr or result.stdout or ""
        if not isinstance(raw_detail, str):
            raw_detail = str(raw_detail)
        detail = _sanitize_text(raw_detail)
        if type(result.returncode) is not int:
            raise ReleaseError(
                f"{_sanitize_text(' '.join(args))} returned non-integer status "
                f"{result.returncode!r} in {_sanitize_text(cwd_str)}: {detail}"
            )
        raise ReleaseError(
            f"{_sanitize_text(' '.join(args))} failed in "
            f"{_sanitize_text(cwd_str)}: {detail}"
        )
    return result


def git(path: Path, *args: str, check: bool = True) -> str:
    return run("git", *args, cwd=path, check=check).stdout.strip()


def normalize_tag(value: str) -> str:
    tag = value if value.startswith("ops-v") else f"ops-v{value}"
    if not TAG_RE.fullmatch(tag):
        raise ReleaseError(
            f"invalid release {value!r}; expected MAJOR.MINOR.PATCH or ops-vMAJOR.MINOR.PATCH"
        )
    return tag


def version_from_tag(tag: str) -> str:
    match = TAG_RE.fullmatch(tag)
    if not match:
        raise ReleaseError(f"invalid coordinated release tag: {tag}")
    return match.group("version") + f".{match.group(2)}.{match.group(3)}"


def declared_version(path: Path, ref: str) -> str:
    raw = git(path, "show", f"{ref}:{RELEASE_FILE}")
    try:
        document = _loads_strict_json(raw)
    except ValueError as exc:
        raise ReleaseError(
            f"{path.name} {ref}:{RELEASE_FILE} is invalid JSON: {exc}"
        ) from exc
    if (
        not isinstance(document, dict)
        or type(document.get("schema")) is not int
        or document.get("schema") != 1
        or document.get("suite") != "djbclark-ops"
    ):
        raise ReleaseError(
            f"{path.name} {ref}:{RELEASE_FILE} is not a djbclark-ops schema-1 manifest"
        )
    version = document.get("version")
    if not isinstance(version, str) or not version.strip() or _has_control_chars(version):
        raise ReleaseError(
            f"{path.name} {ref}:{RELEASE_FILE} has no valid string version"
        )
    return version


def is_ancestor(path: Path, ancestor: str, descendant: str) -> bool:
    return _succeeded(
        run(
            "git",
            "merge-base",
            "--is-ancestor",
            ancestor,
            descendant,
            cwd=path,
            check=False,
        )
    )


def require_annotated_tag(path: Path, tag: str) -> None:
    if git(path, "cat-file", "-t", f"refs/tags/{tag}") != "tag":
        raise ReleaseError(f"{path.name} {tag} is not an annotated tag")


def require_clean_master(
    path: Path,
    *,
    allowed_dirty_paths: tuple[str, ...] = (),
) -> None:
    pathspecs = [".", *(f":(exclude){item}" for item in allowed_dirty_paths)]
    if git(path, "status", "--porcelain", "--untracked-files=all", "--", *pathspecs):
        raise ReleaseError(
            f"{path} is dirty; release deployment requires a clean checkout"
        )
    branch = git(path, "symbolic-ref", "--short", "HEAD", check=False)
    if branch != "master":
        raise ReleaseError(f"{path} is on {branch or 'detached HEAD'}, expected master")


def ref_tracks_path(path: Path, ref: str, relative_path: str) -> bool:
    return _succeeded(
        run(
            "git",
            "cat-file",
            "-e",
            f"{ref}:{relative_path}",
            cwd=path,
            check=False,
        )
    )


def ref_ignores_path(path: Path, ref: str, relative_path: str) -> bool:
    with tempfile.TemporaryDirectory(prefix="ops-release-ignore-") as directory:
        worktree = Path(directory) / "target"
        run(
            "git",
            "worktree",
            "add",
            "--detach",
            "--quiet",
            str(worktree),
            ref,
            cwd=path,
        )
        try:
            return _succeeded(
                run(
                    "git",
                    "check-ignore",
                    "--no-index",
                    "-q",
                    "--",
                    relative_path,
                    cwd=worktree,
                    check=False,
                )
            )
        finally:
            run(
                "git",
                "worktree",
                "remove",
                "--force",
                str(worktree),
                cwd=path,
                check=False,
            )


def inspect_local_file_migration(
    name: str,
    path: Path,
    current_commit: str,
    target_commit: str,
) -> LocalFileMigration | None:
    if (
        name != "site-private-djbclark"
        or not ref_tracks_path(path, current_commit, LOCAL_CODEX_CONFIG)
        or ref_tracks_path(path, target_commit, LOCAL_CODEX_CONFIG)
    ):
        return None
    if not ref_ignores_path(path, target_commit, LOCAL_CODEX_CONFIG):
        raise ReleaseError(
            f"{name} target removes {LOCAL_CODEX_CONFIG} without ignoring it"
        )
    if not ref_tracks_path(path, target_commit, LOCAL_CODEX_CONFIG_EXAMPLE):
        raise ReleaseError(
            f"{name} target removes {LOCAL_CODEX_CONFIG} without a tracked "
            f"{LOCAL_CODEX_CONFIG_EXAMPLE}"
        )
    if git(
        path,
        "diff",
        "--cached",
        "--name-only",
        "--",
        LOCAL_CODEX_CONFIG,
    ):
        raise ReleaseError(
            f"{name} {LOCAL_CODEX_CONFIG} is staged; unstage it before deployment"
        )
    local_path = path / LOCAL_CODEX_CONFIG
    try:
        content, mode = _read_regular_bytes_and_mode(local_path)
    except (OSError, ReleaseError) as exc:
        raise ReleaseError(
            f"{name} cannot preserve missing, oversized, or non-regular "
            f"{LOCAL_CODEX_CONFIG}: {_sanitize_text(str(exc))}"
        ) from exc
    return LocalFileMigration(LOCAL_CODEX_CONFIG, content, mode)


def write_file_atomically(target: Path, content: bytes, mode: int) -> None:
    try:
        target_str = os.fspath(target)
    except TypeError as exc:
        raise ReleaseError("target path must be a path") from exc
    if not isinstance(target_str, str) or "\x00" in target_str:
        raise ReleaseError("target path must be a string without NUL bytes")
    if type(mode) is not int or not (0 <= mode <= 0o7777):
        raise ReleaseError(f"invalid file mode: {mode!r}")
    dir_flags = os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC
    try:
        parent_info = os.lstat(target.parent)
    except FileNotFoundError:
        target.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ReleaseError(
                "refusing to write through non-directory or symlink parent: "
                f"{_sanitize_text(str(target.parent))}"
            ) from exc
        raise
    else:
        if not stat.S_ISDIR(parent_info.st_mode):
            raise ReleaseError(
                "refusing to write through non-directory or symlink parent: "
                f"{_sanitize_text(str(target.parent))}"
            )
    try:
        dir_fd = os.open(target.parent, dir_flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ReleaseError(
                "refusing to write through non-directory or symlink parent: "
                f"{_sanitize_text(str(target.parent))}"
            ) from exc
        raise
    try:
        if not stat.S_ISDIR(os.fstat(dir_fd).st_mode):
            raise ReleaseError(
                "refusing to write through non-directory or symlink parent: "
                f"{_sanitize_text(str(target.parent))}"
            )
        try:
            info = os.lstat(target_str)
        except FileNotFoundError:
            pass
        else:
            if not stat.S_ISREG(info.st_mode):
                raise ReleaseError(
                    f"refusing to replace non-regular target: {_sanitize_text(target_str)}"
                )
        descriptor, temporary_name = tempfile.mkstemp(
            prefix=f".{target.name}.release-",
            dir=target.parent,
        )
        temporary = Path(temporary_name)
        try:
            try:
                stream = os.fdopen(descriptor, "wb")
            except BaseException:
                try:
                    os.close(descriptor)
                except OSError:
                    pass
                raise
            with stream:
                stream.write(content)
                os.fchmod(stream.fileno(), mode)
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temporary, target)
            os.fsync(dir_fd)
        finally:
            temporary.unlink(missing_ok=True)
    finally:
        try:
            os.close(dir_fd)
        except OSError:
            pass


def restore_local_file(path: Path, migration: LocalFileMigration) -> None:
    write_file_atomically(
        path / migration.relative_path,
        migration.content,
        migration.mode,
    )


def local_file_backup_path(path: Path) -> Path:
    raw = git(path, "rev-parse", "--git-path", LOCAL_CODEX_CONFIG_BACKUP)
    backup = Path(raw)
    return backup if backup.is_absolute() else path / backup


def persist_local_file_backup(path: Path, migration: LocalFileMigration) -> Path:
    backup = local_file_backup_path(path)
    if os.path.lexists(backup):
        raise ReleaseError(
            f"{path.name} has an unrecovered local config backup at {backup}"
        )
    write_file_atomically(backup, migration.content, migration.mode)
    return backup


def recover_local_file_backup(path: Path) -> None:
    backup = local_file_backup_path(path)
    if not os.path.lexists(backup):
        return
    try:
        content, mode = _read_regular_bytes_and_mode(backup)
    except FileNotFoundError:
        return
    except (OSError, ReleaseError) as exc:
        raise ReleaseError(
            f"{path.name} local config backup is not a readable regular file: "
            f"{_sanitize_text(str(backup))} ({_sanitize_text(str(exc))})"
        ) from exc
    migration = LocalFileMigration(LOCAL_CODEX_CONFIG, content, mode)
    restore_local_file(path, migration)
    if not local_file_matches(path, migration):
        raise ReleaseError(
            f"{path.name} could not recover local {LOCAL_CODEX_CONFIG} from {backup}"
        )
    backup.unlink()
    print(f"{path.name}: recovered local {LOCAL_CODEX_CONFIG} from interrupted deploy")


def local_file_matches(path: Path, migration: LocalFileMigration) -> bool:
    local_path = path / migration.relative_path
    try:
        content, mode = _read_regular_bytes_and_mode(local_path)
    except (OSError, ReleaseError):
        return False
    return content == migration.content and mode == migration.mode


def _release_json(result: subprocess.CompletedProcess[str]) -> object | None:
    if not _succeeded(result):
        return None
    if not isinstance(result.stdout, str):
        return None
    if (
        len(result.stdout) > MAX_RELEASE_JSON_BYTES
        or len(result.stdout.encode("utf-8", errors="replace"))
        > MAX_RELEASE_JSON_BYTES
    ):
        return None
    try:
        return _loads_strict_json(result.stdout)
    except ValueError:
        return None


def release_via_list(name: str, tag: str, path: Path) -> dict | None:
    """Look the release up through `gh release list` (GraphQL-backed)."""
    payload = _release_json(
        run(
            "gh",
            "release",
            "list",
            "--repo",
            f"djbclark/{name}",
            "--limit",
            str(RELEASE_LIST_LIMIT),
            "--json",
            "tagName,isDraft,isPrerelease",
            cwd=path,
            check=False,
        )
    )
    if not isinstance(payload, list):
        return None
    for entry in payload:
        if isinstance(entry, dict) and entry.get("tagName") == tag:
            return entry
    return None


def release_via_tag(name: str, tag: str, path: Path) -> dict | None:
    """Look the release up through `gh release view` (REST get-by-tag)."""
    payload = _release_json(
        run(
            "gh",
            "release",
            "view",
            tag,
            "--repo",
            f"djbclark/{name}",
            "--json",
            "tagName,isDraft,isPrerelease",
            cwd=path,
            check=False,
        )
    )
    return payload if isinstance(payload, dict) else None


def verify_github_release(name: str, tag: str, path: Path) -> None:
    """Require `tag` to be a published, stable GitHub release for the repo.

    `gh release list` is the primary lookup because it resolves through
    GraphQL. The obvious alternative, `gh release view <tag>`, goes through
    the REST get-release-by-tag endpoint, whose tag->release index was
    observed 404ing for a release that demonstrably existed: on 2026-08-17
    ops-v1.3.25 on the private repo djbclark/site-private read fine by
    numeric id and via GraphQL but 404'd by tag, which made deploy, status
    and memory-sync a coin flip. By-tag is kept only as a fallback, for a
    release older than RELEASE_LIST_LIMIT.

    Drafts and pre-releases are deliberately left in the listing (no
    --exclude-drafts) so an unpublished release is rejected explicitly
    rather than looking like no release at all.
    """
    release = release_via_list(name, tag, path)
    if release is None:
        release = release_via_tag(name, tag, path)
    if release is None:
        raise ReleaseError(f"djbclark/{name} has no GitHub release for {tag}")
    if (
        release.get("tagName") != tag
        or release.get("isDraft")
        or release.get("isPrerelease")
    ):
        raise ReleaseError(
            f"djbclark/{name} {tag} is not a published stable GitHub release"
        )


def inspect_release(
    ops_root: Path,
    name: str,
    tag: str,
    *,
    fetch: bool = True,
    verify_github: bool = True,
) -> ReleasePlan:
    path = ops_root / name
    if not path.exists():
        raise ReleaseError(f"missing deploy checkout: {path}")
    if fetch:
        run("git", "fetch", "origin", "--prune", "--tags", cwd=path)
    require_annotated_tag(path, tag)
    target_commit = git(path, "rev-parse", f"refs/tags/{tag}^{{commit}}")
    current_commit = git(path, "rev-parse", "HEAD")
    local_file_migration = inspect_local_file_migration(
        name,
        path,
        current_commit,
        target_commit,
    )
    allowed_dirty_paths = tuple(
        migration.relative_path
        for migration in (local_file_migration,)
        if migration
    )
    require_clean_master(path, allowed_dirty_paths=allowed_dirty_paths)
    remote_master = git(path, "rev-parse", "origin/master")
    expected_version = version_from_tag(tag)
    actual_version = declared_version(path, tag)
    if actual_version != expected_version:
        raise ReleaseError(
            f"{name} {tag} declares version {actual_version!r}, expected {expected_version!r}"
        )
    if not is_ancestor(path, target_commit, remote_master):
        raise ReleaseError(f"{name} {tag} is not reachable from origin/master")
    data_ahead = False
    data_rebase_from = None
    data_prefix = DATA_DIRS.get(name)
    if not is_ancestor(path, current_commit, target_commit):
        if (
            data_prefix
            and is_ancestor(path, target_commit, current_commit)
            and all(
                item.startswith(data_prefix)
                for item in changed_paths(path, tag, "HEAD")
            )
        ):
            data_ahead = True
        elif data_prefix:
            prior_tag = latest_release_tag(path, current_commit)
            require_annotated_tag(path, prior_tag)
            data_paths = changed_paths(path, prior_tag, current_commit)
            if (
                is_ancestor(path, prior_tag, target_commit)
                and data_paths
                and all(item.startswith(data_prefix) for item in data_paths)
            ):
                data_rebase_from = prior_tag
            else:
                raise ReleaseError(
                    f"{name} cannot fast-forward from {current_commit[:12]} to {tag}"
                )
        else:
            raise ReleaseError(
                f"{name} cannot fast-forward from {current_commit[:12]} to {tag}"
            )
    if verify_github:
        verify_github_release(name, tag, path)
    return ReleasePlan(
        name,
        path,
        tag,
        current_commit,
        target_commit,
        data_ahead,
        data_rebase_from,
        local_file_migration,
    )


def apply_release_plan(plan: ReleasePlan) -> None:
    migration = plan.local_file_migration
    backup: Path | None = None
    if migration:
        backup = persist_local_file_backup(plan.path, migration)
        run(
            "git",
            "restore",
            "--worktree",
            "--",
            migration.relative_path,
            cwd=plan.path,
        )
    try:
        if plan.data_rebase_from:
            run(
                "git",
                "rebase",
                "--onto",
                plan.target_commit,
                plan.data_rebase_from,
                cwd=plan.path,
            )
        elif not plan.data_ahead:
            run("git", "merge", "--ff-only", plan.target_commit, cwd=plan.path)
    finally:
        if migration:
            restore_local_file(plan.path, migration)
            if not local_file_matches(plan.path, migration):
                raise ReleaseError(
                    f"{plan.name} did not restore local {migration.relative_path}"
                )
            if backup:
                backup.unlink()
    deployed = git(plan.path, "rev-parse", "HEAD")
    if plan.data_ahead or plan.data_rebase_from:
        data_prefix = DATA_DIRS[plan.name]
        drift = changed_paths(plan.path, plan.tag, "HEAD")
        valid = is_ancestor(plan.path, plan.target_commit, deployed) and all(
            item.startswith(data_prefix) for item in drift
        )
    else:
        valid = deployed == plan.target_commit
    if not valid:
        raise ReleaseError(f"{plan.name} did not land on {plan.target_commit}")
    if migration and not local_file_matches(plan.path, migration):
        raise ReleaseError(
            f"{plan.name} did not preserve local {migration.relative_path}"
        )
    require_clean_master(plan.path)


def rollback_release_plan(plan: ReleasePlan) -> None:
    migration = plan.local_file_migration
    local_backup: Path | None = None
    if migration:
        local_backup = persist_local_file_backup(plan.path, migration)
    if migration:
        local_target = plan.path / migration.relative_path
        if os.path.lexists(local_target):
            info = local_target.lstat()
            if not stat.S_ISREG(info.st_mode) or local_target.is_symlink():
                raise ReleaseError(f"{plan.name} rollback found unsafe local config")
            local_target.unlink()
    try:
        run("git", "rebase", "--abort", cwd=plan.path, check=False)
        result = run("git", "reset", "--hard", plan.current_commit, cwd=plan.path, check=False)
        if not _succeeded(result):
            raise ReleaseError(f"{plan.name} rollback reset failed")
    finally:
        if migration:
            restore_local_file(plan.path, migration)
            if local_backup:
                local_backup.unlink()
    if git(plan.path, "rev-parse", "HEAD") != plan.current_commit:
        raise ReleaseError(f"{plan.name} rollback did not restore original commit")


def deploy_release(
    ops_root: Path,
    tag: str,
    *,
    apply: bool,
    fetch: bool = True,
    verify_github: bool = True,
) -> list[ReleasePlan]:
    private_path = ops_root / "site-private-djbclark"
    if private_path.exists():
        recover_local_file_backup(private_path)
    plans = [
        inspect_release(ops_root, name, tag, fetch=fetch, verify_github=verify_github)
        for name in REPOSITORIES
    ]
    for plan in plans:
        action = "would deploy" if not apply else "deploying"
        details = []
        if plan.data_rebase_from:
            details.append(f"rebased data commits after {plan.data_rebase_from}")
        elif plan.data_ahead:
            details.append("existing data-dir commits")
        if plan.local_file_migration:
            details.append(f"preserved local {plan.local_file_migration.relative_path}")
        suffix = "".join(f" + {detail}" for detail in details)
        print(f"{plan.name}: {action} {plan.tag} ({plan.target_commit[:12]}){suffix}")
    if not apply:
        return plans
    for plan in plans:
        allowed_dirty_paths = tuple(
            migration.relative_path
            for migration in (plan.local_file_migration,)
            if migration
        )
        require_clean_master(
            plan.path,
            allowed_dirty_paths=allowed_dirty_paths,
        )
        if git(plan.path, "rev-parse", "HEAD") != plan.current_commit:
            raise ReleaseError(
                f"{plan.name} changed after release preflight; nothing was deployed"
            )
        if plan.local_file_migration and not local_file_matches(
            plan.path,
            plan.local_file_migration,
        ):
            raise ReleaseError(
                f"{plan.name} {plan.local_file_migration.relative_path} "
                "changed after release preflight; nothing was deployed"
            )
    apply_plans = sorted(
        plans,
        key=lambda plan: (
            plan.data_rebase_from is None,
            plan.local_file_migration is not None,
        ),
    )
    attempted: list[ReleasePlan] = []
    try:
        for plan in apply_plans:
            attempted.append(plan)
            apply_release_plan(plan)
    except Exception as deployment_error:
        rollback_errors: list[str] = []
        for attempted_plan in reversed(attempted):
            try:
                rollback_release_plan(attempted_plan)
            except Exception as rollback_error:
                rollback_errors.append(f"{attempted_plan.name}: {rollback_error}")
        if rollback_errors:
            raise ReleaseError(
                f"deployment failed ({deployment_error}); rollback also failed: "
                + "; ".join(rollback_errors)
            ) from deployment_error
        raise
    return plans


def reachable_release_tags(path: Path, ref: str = "HEAD") -> list[str]:
    tags = git(path, "tag", "--merged", ref, "--list", "ops-v*").splitlines()

    def key(tag: str) -> tuple[int, int, int]:
        match = TAG_RE.fullmatch(tag)
        return tuple(int(part) for part in match.groups()) if match else (-1, -1, -1)

    return sorted((tag for tag in tags if TAG_RE.fullmatch(tag)), key=key, reverse=True)


def latest_release_tag(path: Path, ref: str = "HEAD") -> str:
    tags = reachable_release_tags(path, ref)
    if not tags:
        raise ReleaseError(f"{path} has no reachable ops-vMAJOR.MINOR.PATCH release")
    return tags[0]


def changed_paths(path: Path, old_ref: str, new_ref: str) -> list[str]:
    return [
        line
        for line in git(
            path, "diff", "--name-only", f"{old_ref}..{new_ref}"
        ).splitlines()
        if line
    ]


def status(
    ops_root: Path,
    *,
    fetch: bool = True,
    verify_github: bool = True,
) -> None:
    failed = False
    deployed_tags: dict[str, str] = {}
    for name in REPOSITORIES:
        path = ops_root / name
        require_clean_master(path)
        if fetch:
            run("git", "fetch", "origin", "--prune", "--tags", cwd=path)
        tag = latest_release_tag(path)
        deployed_tags[name] = tag
        require_annotated_tag(path, tag)
        expected_version = version_from_tag(tag)
        if declared_version(path, tag) != expected_version:
            raise ReleaseError(
                f"{name} {tag} does not declare version {expected_version}"
            )
        if verify_github:
            verify_github_release(name, tag, path)
        changed = changed_paths(path, tag, "HEAD")
        if not changed:
            print(f"{name}: {tag}")
            continue
        data_prefix = DATA_DIRS.get(name)
        if data_prefix and all(item.startswith(data_prefix) for item in changed):
            print(
                f"{name}: {tag} + {len(changed)} data-only path(s) under {data_prefix}"
            )
            continue
        failed = True
        print(
            f"{name}: ERROR unversioned paths after {tag}: {', '.join(changed)}",
            file=sys.stderr,
        )
    if len(set(deployed_tags.values())) != 1:
        failed = True
        summary = ", ".join(f"{name}={tag}" for name, tag in deployed_tags.items())
        print(
            f"ERROR: deploy checkouts are on different releases: {summary}",
            file=sys.stderr,
        )
    if failed:
        raise ReleaseError(
            "one or more deploy checkouts contain unversioned code/config"
        )


def memory_sync(
    ops_root: Path,
    *,
    fetch: bool = True,
    verify_github: bool = True,
) -> None:
    # The release-gating this used to do was retired on 2026-08-23 along with the
    # coordinated-release regime: it refused to sync whenever origin/master held
    # any unreleased change outside the data dir, which by then described normal
    # operation and blocked memory writes outright. What remains is the part that
    # was always useful — bring every repo up to date before writing.
    for name in DATA_DIRS:
        path = ops_root / name
        require_clean_master(path)
        if fetch:
            run("git", "fetch", "origin", "--prune", "--tags", cwd=path)
        run("git", "rebase", "origin/master", cwd=path)
        print(f"{name}: synchronized with origin/master")


def _xdg_state_home() -> Path:
    if "XDG_STATE_HOME" in os.environ:
        raw = os.environ["XDG_STATE_HOME"]
        if raw:
            return _expand_user_path(raw, "XDG_STATE_HOME")
    return _safe_home() / ".local" / "state"


def default_lock_path() -> Path:
    if "SITE_OPS_RELEASE_LOCK" in os.environ:
        raw = os.environ["SITE_OPS_RELEASE_LOCK"]
        if raw:
            return _expand_user_path(raw, "SITE_OPS_RELEASE_LOCK")
    if "SITE_OPS_RELEASE_STATE" in os.environ:
        raw = os.environ["SITE_OPS_RELEASE_STATE"]
        if raw:
            return _expand_user_path(raw, "SITE_OPS_RELEASE_STATE") / "ops-release.lock"
    return _xdg_state_home() / "site-public-djbclark" / "ops-release.lock"


def default_claim_path() -> Path:
    if "SITE_OPS_RELEASE_CLAIM" in os.environ:
        raw = os.environ["SITE_OPS_RELEASE_CLAIM"]
        if raw:
            return _expand_user_path(raw, "SITE_OPS_RELEASE_CLAIM")
    if "SITE_OPS_RELEASE_STATE" in os.environ:
        raw = os.environ["SITE_OPS_RELEASE_STATE"]
        if raw:
            return (
                _expand_user_path(raw, "SITE_OPS_RELEASE_STATE")
                / "ops-release.claim.json"
            )
    return _xdg_state_home() / "site-public-djbclark" / "ops-release.claim.json"


def read_active_claim() -> dict | None:
    path = default_claim_path()
    try:
        raw_bytes, _ = _read_regular_bytes_and_mode(path, max_bytes=MAX_CLAIM_BYTES)
        data = _loads_strict_json(raw_bytes.decode("utf-8"))
    except (OSError, ReleaseError, UnicodeDecodeError, ValueError):
        return None
    if (
        not isinstance(data, dict)
        or type(data.get("schema")) is not int
        or data.get("schema") != 1
    ):
        return None
    return data


def assert_claim_allows(version: str | None, *, require_claim: bool) -> None:
    """Refuse when another live claim owns a different version.

    When require_claim is True, a live matching claim must already exist
    (used by deploy when OPS_RELEASE_REQUIRE_CLAIM=1).
    """
    claim = read_active_claim()
    if claim is None:
        if require_claim:
            raise ReleaseError(
                "no ops-release claim; run: bin/ops_release_lock.py claim begin "
                f"{version or 'VERSION'} --operation deploy"
            )
        return
    claim_version = str(claim.get("version") or "")
    # Claims outlive the begin CLI process; PID death alone is not stale.
    # Conflicting live claims always block until end/force/age expiry.
    if version is not None and claim_version and claim_version != version:
        raise ReleaseError(
            f"active ops-release claim is for {claim_version}, not {version}; "
            "wait for that cut/deploy to finish (bin/ops_release_lock.py claim status)"
        )
    if require_claim and version is not None and claim_version != version:
        raise ReleaseError(
            f"ops-release claim version {claim_version!r} does not match {version!r}"
        )


class OpsReleaseLock:
    """Exclusive fcntl flock for the duration of a deploy/check/memory-sync."""

    def __init__(self, *, enabled: bool = True, note: str = "") -> None:
        self.enabled = enabled
        self.note = _sanitize_text(note)
        self.path = default_lock_path()
        self.fd = -1

    def __enter__(self) -> OpsReleaseLock:  # noqa: PYI034 - Python 3.9+ (no typing.Self)
        if not self.enabled:
            return self
        try:
            path_str = os.fspath(self.path)
        except TypeError as exc:
            raise ReleaseError("lock path must be a path") from exc
        if not isinstance(path_str, str) or _has_control_chars(path_str):
            raise ReleaseError("lock path must not contain NUL or control characters")
        try:
            parent_info = os.lstat(self.path.parent)
        except FileNotFoundError:
            try:
                self.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                parent_info = os.lstat(self.path.parent)
            except OSError as exc:
                raise ReleaseError(
                    "could not create ops-release lock directory: "
                    f"{_sanitize_text(str(exc))}"
                ) from exc
        except OSError as exc:
            raise ReleaseError(
                "could not inspect ops-release lock directory: "
                f"{_sanitize_text(str(exc))}"
            ) from exc
        if not stat.S_ISDIR(parent_info.st_mode):
            raise ReleaseError(
                "ops-release lock parent must be a real non-symlink directory: "
                f"{_sanitize_text(str(self.path.parent))}"
            )
        try:
            os.chmod(self.path.parent, 0o700)
        except OSError:
            pass
        flags = os.O_RDWR | os.O_CREAT | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
        try:
            fd = os.open(path_str, flags, 0o600)
        except OSError as exc:
            raise ReleaseError(
                f"could not open ops-release lock: {_sanitize_text(str(exc))}"
            ) from exc
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode):
                raise ReleaseError(
                    f"ops-release lock path is not a regular file: {_sanitize_text(path_str)}"
                )
            os.fchmod(fd, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError as exc:
                if not isinstance(exc, BlockingIOError) and exc.errno not in (
                    errno.EACCES,
                    errno.EAGAIN,
                    errno.EWOULDBLOCK,
                ):
                    raise ReleaseError(
                        f"could not acquire ops-release lock: {_sanitize_text(str(exc))}"
                    ) from exc
                # Block after announcing contention.
                print(
                    f"deploy_ops_release: waiting for exclusive lock ({_sanitize_text(path_str)})…",
                    file=sys.stderr,
                )
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                except OSError as wait_exc:
                    raise ReleaseError(
                        f"could not acquire ops-release lock: {_sanitize_text(str(wait_exc))}"
                    ) from wait_exc
        except BaseException:
            try:
                os.close(fd)
            except OSError:
                pass
            self.fd = -1
            raise
        self.fd = fd
        try:
            host = _sanitize_text(socket.gethostname())
            note = _sanitize_text(self.note)
            payload = f"pid={os.getpid()} host={host} {note}\n".encode(
                "utf-8", errors="replace"
            )
            os.ftruncate(self.fd, 0)
            os.lseek(self.fd, 0, os.SEEK_SET)
            os.write(self.fd, payload)
        except OSError:
            pass
        return self

    def __exit__(self, *exc: object) -> None:
        fd = self.fd
        if fd >= 0:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
            try:
                os.close(fd)
            finally:
                self.fd = -1


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--ops-root",
        default=None,
    )
    parser.add_argument(
        "--no-lock",
        action="store_true",
        help="skip exclusive flock (tests only; never use for live deploys)",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)
    check_parser = subparsers.add_parser(
        "check", help="preflight a coordinated release"
    )
    check_parser.add_argument("version")
    deploy_parser = subparsers.add_parser(
        "deploy", help="fast-forward all checkouts to a release"
    )
    deploy_parser.add_argument("version")
    subparsers.add_parser("status", help="verify deployed code/config is versioned")
    subparsers.add_parser(
        "memory-sync",
        help=(
            "sync data dirs (site-private memory/, site-djbclark research/) "
            "only when remote drift is data-only"
        ),
    )
    args = parser.parse_args(argv)
    if args.ops_root is not None:
        args.ops_root = _expand_user_path(args.ops_root, "--ops-root")
    elif raw_ops_root := os.environ.get("OPS_ROOT"):
        args.ops_root = _expand_user_path(raw_ops_root, "OPS_ROOT")
    else:
        args.ops_root = _safe_home() / "ops"
    return args


def main(argv: list[str] | None = None) -> int:
    try:
        args = parse_args(argv)
        require_claim = os.environ.get("OPS_RELEASE_REQUIRE_CLAIM", "").lower() in {
            "1",
            "true",
            "yes",
        }
        if args.command == "check":
            tag = normalize_tag(args.version)
            version = version_from_tag(tag)
            assert_claim_allows(version, require_claim=False)
            with OpsReleaseLock(enabled=not args.no_lock, note=f"check {version}"):
                deploy_release(args.ops_root, tag, apply=False)
        elif args.command == "deploy":
            tag = normalize_tag(args.version)
            version = version_from_tag(tag)
            assert_claim_allows(version, require_claim=require_claim)
            with OpsReleaseLock(enabled=not args.no_lock, note=f"deploy {version}"):
                deploy_release(args.ops_root, tag, apply=True)
        elif args.command == "status":
            # Read-only; no flock (status must stay cheap for concurrent agents).
            status(args.ops_root)
        else:
            with OpsReleaseLock(enabled=not args.no_lock, note="memory-sync"):
                memory_sync(args.ops_root)
    except KeyboardInterrupt:
        print("ERROR: interrupted", file=sys.stderr)
        return 130
    except (
        OSError,
        ReleaseError,
        json.JSONDecodeError,
        ValueError,
        RecursionError,
    ) as exc:
        message = _sanitize_text(str(exc))
        print(f"ERROR: {message}", file=sys.stderr)
        # Map "active claim" collisions to EX_TEMPFAIL for scripting.
        if "active ops-release claim" in message or "no ops-release claim" in message:
            return EX_TEMPFAIL
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
