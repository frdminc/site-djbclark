#!/usr/bin/env python3
"""Registry-driven upstream release alerts. No models; GitHub issues are append-only."""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import errno
import fcntl
import json
import math
import os
import re
import stat
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Optional
from urllib.parse import quote

CENTRAL = 'djbclark/upstream-releases'
SLUG = re.compile(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z')
TAG = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+/-]{0,180}\Z')
VERSION = re.compile(r'[A-Za-z0-9][A-Za-z0-9.+_-]{0,100}\Z')
ETAG_SAFE = re.compile(r'[\x21-\x7e ]{1,256}\Z')
RETRY_BASE_SECONDS = 300
RETRY_MAX_SECONDS = 21600
_MAX_RETRY_FAILS = 1000
BUDGET_HOLD_DEFAULT_SECONDS = 1800
BUDGET_HOLD_MAX_SECONDS = 3600
_MAX_JSON_BYTES = 4 * 1024 * 1024
_O_NOFOLLOW = getattr(os, 'O_NOFOLLOW', 0)
_O_NONBLOCK = getattr(os, 'O_NONBLOCK', 0)
_O_CLOEXEC = getattr(os, 'O_CLOEXEC', 0)
_O_DIRECTORY = getattr(os, 'O_DIRECTORY', 0)
_ANSI_RE = re.compile(r'\x1b\[[0-?]*[ -/]*[@-~]')
_CTRL_RE = re.compile(r'[\x00-\x1f\x7f-\x9f]+')
_ASCII_DIGITS = re.compile(r'[0-9]+\Z')


def _has_control_chars(s: str) -> bool:
    return any(ord(ch) < 32 or 0x7F <= ord(ch) <= 0x9F for ch in s)


def _sanitize_line(v: object, max_len: int = 300) -> str:
    text = str(v)
    text = _ANSI_RE.sub(' ', text)
    text = _CTRL_RE.sub(' ', text)
    text = ' '.join(text.split())
    max_len = max(max_len, 0)
    if len(text) > max_len:
        return text[:max_len - 3] + '...' if max_len > 3 else text[:max_len]
    return text


def _unique_json_pairs(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f'duplicate JSON key: {_sanitize_line(key, 64)}')
        result[key] = value
    return result


def _reject_nonfinite(token: str) -> object:
    raise ValueError(f'non-finite JSON constant: {_sanitize_line(token, 32)}')


def _parse_finite_float(token: str) -> float:
    try:
        value = float(token)
    except (OverflowError, ValueError) as error:
        raise ValueError(f'non-finite JSON number: {_sanitize_line(token, 32)}') from error
    if not math.isfinite(value):
        raise ValueError(f'non-finite JSON number: {_sanitize_line(token, 32)}')
    return value


def _loads_strict(raw: str) -> object:
    if not isinstance(raw, str):
        raise ValueError('JSON input must be text')
    return json.loads(
        raw,
        object_pairs_hook=_unique_json_pairs,
        parse_constant=_reject_nonfinite,
        parse_float=_parse_finite_float,
    )


def _safe_home() -> Path:
    raw_home = os.environ.get('HOME', '')
    if not raw_home.strip() or _has_control_chars(raw_home):
        raise ValueError('HOME environment variable is unset or empty')
    try:
        home = Path.home()
    except (RuntimeError, ValueError, OSError) as error:
        raise ValueError('unable to resolve home directory') from error
    home_str = str(home)
    if not home_str.strip() or _has_control_chars(home_str):
        raise ValueError('invalid home directory')
    return home


def _coerce_path(value: object, label: str) -> Path:
    if isinstance(value, (bool, bytes, bytearray)):
        raise ValueError(f'invalid {label} path')
    try:
        raw = os.fspath(value)
    except (TypeError, ValueError) as error:
        raise ValueError(f'invalid {label} path') from error
    if not isinstance(raw, str):
        raise ValueError(f'invalid {label} path')
    if not raw or not raw.strip():
        raise ValueError(f'{label} path must not be empty')
    if _has_control_chars(raw):
        raise ValueError(f'{label} path contains control characters')
    if raw.endswith(('/', os.sep)):
        raise ValueError(f'{label} path must not end with a directory separator')
    stripped = raw.lstrip()
    if stripped != raw and stripped.startswith('~'):
        raise ValueError(f'{label} path must not have leading whitespace before ~')
    if raw.startswith('~'):
        if raw == '~' or raw.startswith('~/'):
            _safe_home()
        try:
            expanded = str(Path(raw).expanduser())
        except (RuntimeError, ValueError, OSError) as error:
            raise ValueError(f'failed to expand {label} path') from error
        if expanded.startswith('~'):
            raise ValueError(f'{label} path contains unexpanded ~')
        if not expanded or not expanded.strip() or _has_control_chars(expanded):
            raise ValueError(f'invalid expanded {label} path')
        if expanded.endswith(('/', os.sep)):
            raise ValueError(f'{label} path must not end with a directory separator')
        return Path(expanded)
    return Path(raw)


def _refuse_nonregular_target(target: Path, label: str) -> None:
    try:
        st = target.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise ValueError(f'refusing symlink {label} path')
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f'refusing non-regular {label} path')


def _read_regular_text(path: Path, *, max_bytes: Optional[int] = None) -> str:
    limit = _MAX_JSON_BYTES if max_bytes is None else max_bytes
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
        raise ValueError('invalid max_bytes limit')
    flags = os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(path, flags)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ValueError(f'refusing symlink path: {_sanitize_line(path, 120)}') from error
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f'refusing non-regular file: {_sanitize_line(path, 120)}')
        if st.st_size > limit:
            raise ValueError(f'file exceeds {limit}-byte limit')
        chunks: list[bytes] = []
        total = 0
        while True:
            remaining = (limit + 1) - total
            if remaining <= 0:
                raise ValueError(f'file exceeds {limit}-byte limit')
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            total += len(chunk)
            if total > limit:
                raise ValueError(f'file exceeds {limit}-byte limit')
            chunks.append(chunk)
        raw = b''.join(chunks)
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
    return raw.decode('utf-8', errors='strict')


@contextlib.contextmanager
def _locked_file(lock_path: Path):
    target = _coerce_path(lock_path, 'lock')
    flags = os.O_CREAT | os.O_RDWR | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
    try:
        fd = os.open(target, flags, 0o600)
    except OSError as error:
        if error.errno == errno.ELOOP:
            raise ValueError('refusing symlink lock file') from error
        raise
    locked = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError('refusing non-regular lock file')
        os.fchmod(fd, 0o600)
        fcntl.flock(fd, fcntl.LOCK_EX)
        locked = True
        yield
    finally:
        if locked:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            except OSError:
                pass
        try:
            os.close(fd)
        except OSError:
            pass


def _finite_number(v: object) -> Optional[float]:
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    try:
        num = float(v)
    except (OverflowError, ValueError, TypeError):
        return None
    return num if math.isfinite(num) else None


def _bounded_int(raw: object, *, max_digits: int = 12) -> Optional[int]:
    if max_digits < 1 or isinstance(raw, bool):
        return None
    if isinstance(raw, int):
        if raw < 0 or raw >= 10 ** max_digits:
            return None
        return raw
    if not isinstance(raw, str) or _has_control_chars(raw):
        return None
    text = raw.strip()
    if not text or len(text) > max_digits or not _ASCII_DIGITS.fullmatch(text):
        return None
    return int(text)


class BudgetExceededError(ValueError):
    """Raised when GitHub REST quota reserve or per-run call cap is reached."""


def command(argv, env=None):
    return subprocess.run(
        argv,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding='utf-8',
        errors='replace',
        check=True,
        timeout=30,
        env=env,
    ).stdout


def parse_http_response(raw):
    """Parse optional `gh api -i` HTTP headers + body.

    Returns `(status_code_or_None, headers_lower_dict, body_text)`.
    Plain JSON responses without HTTP headers return `(None, {}, raw)`.
    """
    if not raw.startswith('HTTP/'):
        return None, {}, raw
    rest = raw
    status = None
    headers = {}
    while rest.startswith('HTTP/'):
        sep_idx = -1
        sep_len = 0
        rn = rest.find('\r\n\r\n')
        nn = rest.find('\n\n')
        if rn != -1 and (nn == -1 or rn < nn):
            sep_idx, sep_len = rn, 4
        elif nn != -1:
            sep_idx, sep_len = nn, 2
        if sep_idx == -1:
            header_block, rest = rest, ''
        else:
            header_block, rest = rest[:sep_idx], rest[sep_idx + sep_len:]
        lines = header_block.splitlines()
        if not lines:
            break
        match = re.match(r'HTTP/\S+\s+(\d{3})\b', lines[0])
        if not match:
            return None, {}, raw
        status = int(match.group(1))
        headers = {}
        for line in lines[1:]:
            if ':' in line:
                k, v = line.split(':', 1)
                headers[k.strip().lower()] = v.strip()
        if status not in (100, 301, 302, 303, 307, 308):
            break
    return status, headers, rest


def parse_ls_remote_tags(output):
    """Extract raw tag names from `git ls-remote --tags --refs` output."""
    tags = []
    seen = set()
    for line in output.splitlines():
        if '\t' not in line:
            continue
        _sha, ref = line.split('\t', 1)
        if not ref.startswith('refs/tags/') or ref.endswith('^{}'):
            continue
        tag = ref[len('refs/tags/'):]
        if tag and tag not in seen:
            seen.add(tag)
            tags.append(tag)
    return tags


def registry(path):
    try:
        reg_path = _coerce_path(path, 'registry')
        data = _loads_strict(_read_regular_text(reg_path))
        if not isinstance(data, dict):
            raise ValueError('registry root must be an object')
        if type(data['schema_version']) is not int or data['schema_version'] != 1:
            raise ValueError('unsupported schema_version')
        if not isinstance(data['owners'], dict) or set(data['owners']) != {'djbclark', 'djbcsipb', 'frdminc'}:
            raise ValueError('invalid owners')
        if (
            not isinstance(data['generated_at'], str)
            or not data['generated_at'].endswith('Z')
            or _has_control_chars(data['generated_at'])
        ):
            raise ValueError('invalid generated_at')
        if not isinstance(data['components'], list):
            raise ValueError('invalid components')
        for owner, coverage in data['owners'].items():
            if not isinstance(owner, str) or not re.fullmatch(r'[A-Za-z0-9-]+', owner):
                raise ValueError('invalid owner key')
            if not isinstance(coverage, dict):
                raise ValueError('invalid owner coverage')
            if type(coverage['complete']) is not bool:
                raise ValueError('invalid owner complete flag')
            if coverage['scope'] != 'credential-visible':
                raise ValueError('invalid owner scope')
        ids = set()
        for row in data['components']:
            if not isinstance(row, dict):
                raise ValueError('invalid component row')
            if not isinstance(row['id'], str) or not row['id']:
                raise ValueError('invalid component id')
            if type(row['private']) is not bool:
                raise ValueError('invalid component private flag')
            if not isinstance(row['catalog_ids'], list) or not all(isinstance(c, str) for c in row['catalog_ids']):
                raise ValueError('invalid component catalog_ids')
            if not isinstance(row['upstream_repo'], str) or not isinstance(row['fork_repo'], str):
                raise ValueError('invalid component repo')
            if not SLUG.fullmatch(row['upstream_repo']) or not SLUG.fullmatch(row['fork_repo']):
                raise ValueError('invalid component slug')
            if row['upstream'] != 'https://github.com/' + row['upstream_repo']:
                raise ValueError('invalid component upstream url')
            if row['fork'] != 'https://github.com/' + row['fork_repo']:
                raise ValueError('invalid component fork url')
            if row['fork_repo'].split('/')[0] not in data['owners']:
                raise ValueError('invalid component fork owner')
            if type(row['watch_releases']) is not bool:
                raise ValueError('invalid component watch_releases flag')
            if row['base_tag'] is not None and (not isinstance(row['base_tag'], str) or not TAG.fullmatch(row['base_tag'])):
                raise ValueError('invalid component base_tag')
            if row['id'] in ids:
                raise ValueError('duplicate component id')
            ids.add(row['id'])
            installed_ver = row.get('installed_version')
            if installed_ver is not None and (not isinstance(installed_ver, str) or not VERSION.fullmatch(installed_ver)):
                raise ValueError('invalid component installed_version')
        return data
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as error:
        raise ValueError('missing, malformed or unsupported registry (schema_version must be 1)') from error


def save(path, data):
    target = _coerce_path(path, 'state')
    _refuse_nonregular_target(target, 'state')
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=target.name + '.', dir=target.parent)
    fd_owned = True
    replaced = False
    try:
        os.fchmod(fd, 0o600)
        stream = os.fdopen(fd, 'w', encoding='utf-8')
        fd_owned = False
        with stream:
            json.dump(data, stream, allow_nan=False)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, target)
        replaced = True
        dir_fd: Optional[int] = None
        try:
            dir_fd = os.open(target.parent, os.O_RDONLY | _O_DIRECTORY | _O_CLOEXEC)
            os.fsync(dir_fd)
        except OSError:
            pass
        finally:
            if dir_fd is not None:
                try:
                    os.close(dir_fd)
                except OSError:
                    pass
    finally:
        if fd_owned:
            try:
                os.close(fd)
            except OSError:
                pass
        if not replaced:
            try:
                os.unlink(temporary)
            except OSError:
                pass


def stamp(now):
    ts = _finite_number(now)
    if ts is None:
        raise ValueError('invalid timestamp')
    try:
        return dt.datetime.fromtimestamp(ts, dt.timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')
    except (ValueError, OverflowError, OSError) as error:
        raise ValueError('invalid timestamp') from error


def _parse_utc_timestamp(raw: object, label: str) -> str:
    if not isinstance(raw, str):
        raise ValueError(f'invalid {label} timestamp')
    try:
        parsed = dt.datetime.fromisoformat(raw.replace('Z', '+00:00'))
    except ValueError as error:
        raise ValueError(f'invalid {label} timestamp') from error
    try:
        offset = parsed.utcoffset() if parsed.tzinfo is not None else None
    except (OverflowError, ValueError) as error:
        raise ValueError(f'invalid {label} timestamp') from error
    if offset is None:
        raise ValueError(f'{label} timestamp lacks timezone')
    try:
        return parsed.astimezone(dt.timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')
    except (OverflowError, ValueError) as error:
        raise ValueError(f'invalid {label} timestamp') from error


class Watcher:
    def __init__(self, gh=None, clock=time.time, ping=None, installed=None, ls_remote=None, include_headers=None):
        self._custom_transport = gh is not None
        self._custom_ls_remote = ls_remote is not None
        self._include_headers = (not self._custom_transport) if include_headers is None else bool(include_headers)
        self.transport = gh or (lambda args: command(['gh', *args]))
        self.ls_remote = ls_remote if ls_remote is not None else (None if self._custom_transport else self._git_ls_remote)
        self.remaining = None
        self.reset_at = None
        self.calls = 0
        self.issue_cache = None
        self.label_cache = None
        self.clock = clock
        self.ping = ping or (lambda text: command([str(_safe_home() / '.local/bin/hermes-ping'), text]))
        self.installed = installed or self.app_version

    @staticmethod
    def _git_ls_remote(repo):
        if not SLUG.fullmatch(repo):
            raise ValueError('invalid repo slug for git ls-remote')
        env = dict(os.environ, GIT_TERMINAL_PROMPT='0', GCM_INTERACTIVE='never')
        out = command(['git', 'ls-remote', '--tags', '--refs', '--', f'https://github.com/{repo}.git'], env=env)
        return parse_ls_remote_tags(out)

    @staticmethod
    def app_version(row):
        value = row.get('installed_version')
        if value is None and row['upstream_repo'].lower() == 'getpaseo/paseo':
            try:
                value = command(['plutil', '-extract', 'CFBundleShortVersionString', 'raw', '-o', '-',
                                 '/Applications/Paseo.app/Contents/Info.plist']).strip()
            except (OSError, subprocess.SubprocessError):
                pass
        return value if isinstance(value, str) and VERSION.fullmatch(value) else 'n/a'

    def gh(self, args):
        if self.remaining is None:
            try:
                quota = _loads_strict(self.transport(['api', 'rate_limit']))
            except RecursionError as error:
                raise ValueError('invalid GitHub rate_limit response') from error
            if not isinstance(quota, dict):
                raise ValueError('invalid GitHub rate_limit response')
            resources = quota.get('resources')
            if not isinstance(resources, dict):
                raise ValueError('invalid GitHub rate_limit response')
            core = resources.get('core')
            if not isinstance(core, dict):
                raise ValueError('invalid GitHub rate_limit response')
            remaining = core.get('remaining')
            if type(remaining) is not int:
                raise ValueError('invalid GitHub rate_limit remaining value')
            self.remaining = remaining
            reset = core.get('reset')
            if reset is None:
                self.reset_at = None
            else:
                reset_num = _finite_number(reset)
                if reset_num is None:
                    raise ValueError('invalid GitHub rate_limit reset value')
                self.reset_at = int(reset_num)
        if self.remaining <= 500 or self.calls >= 200:
            raise BudgetExceededError('GitHub budget held (500 reserve or 200-call run cap)')
        self.remaining -= 1
        self.calls += 1
        try:
            return self.transport(args)
        except subprocess.CalledProcessError as error:
            out_text = error.stdout or ''
            err_text = error.stderr or ''
            err_status, _hdrs, _body = parse_http_response(out_text)
            if err_status == 304 or (err_status is None and re.fullmatch(r'gh:\s+HTTP 304', err_text.strip())):
                return out_text if err_status == 304 else 'HTTP/2.0 304 Not Modified\r\n\r\n'
            combined = err_text + ' ' + out_text
            if re.search(r'API rate limit exceeded|secondary rate limit|HTTP 429', combined, re.I):
                self.remaining = 0
                raise BudgetExceededError('GitHub rate limit exceeded') from error
            raise

    def api(self, path):
        rows = []
        for page in range(1, 201):
            try:
                batch = _loads_strict(self.gh(['api', path + ('&' if '?' in path else '?') + f'page={page}']))
            except RecursionError as error:
                raise ValueError('invalid paginated GitHub response') from error
            if not isinstance(batch, list):
                raise ValueError('invalid paginated GitHub response')
            rows.extend(batch)
            if len(batch) < 100:
                return rows
        raise ValueError('pagination exceeds budget; no complete snapshot')

    def list_tags(self, repo, private=False):
        """List upstream tag names; uses `git ls-remote --tags --refs` (0 REST calls) for public repos."""
        if self.ls_remote is not None and (not private or self._custom_ls_remote):
            raw_tags = self.ls_remote(repo)
            if not isinstance(raw_tags, list):
                raise ValueError('invalid ls-remote tag list')
            return raw_tags
        return [row['name'] for row in self.api(f'repos/{repo}/tags?per_page=100')]

    def fetch_releases_page1(self, repo, etag=None):
        """Fetch page 1 only of GitHub releases with optional ETag/If-None-Match (304 is free)."""
        path = f'repos/{repo}/releases?per_page=100&page=1'
        if self._include_headers:
            args = ['api', '-i']
            if isinstance(etag, str) and ETAG_SAFE.fullmatch(etag):
                args += ['-H', f'If-None-Match: {etag}']
            args.append(path)
        else:
            args = ['api', path]
        raw = self.gh(args)
        status, headers, body = parse_http_response(raw)
        if 'x-ratelimit-remaining' in headers:
            parsed_rem = _bounded_int(headers['x-ratelimit-remaining'])
            if parsed_rem is not None:
                self.remaining = parsed_rem
        if 'x-ratelimit-reset' in headers:
            parsed_reset = _bounded_int(headers['x-ratelimit-reset'])
            if parsed_reset is not None:
                self.reset_at = parsed_reset
        new_etag = headers.get('etag')
        if not (isinstance(new_etag, str) and ETAG_SAFE.fullmatch(new_etag)):
            new_etag = etag if status == 304 else None
        if status == 304:
            # 304 Not Modified does not consume GitHub REST core quota.
            self.calls = max(0, self.calls - 1)
            if 'x-ratelimit-remaining' not in headers and self.remaining is not None:
                self.remaining += 1
            return None, new_etag
        try:
            batch = _loads_strict(body)
        except RecursionError as error:
            raise ValueError('invalid GitHub releases response') from error
        if not isinstance(batch, list):
            raise ValueError('invalid GitHub releases response')
        return batch, new_etag

    def snapshot(self, repo, now, previous=None, private=False):
        tags = self.list_tags(repo, private=private)
        result = {}
        skipped_tags = 0
        for tag in tags:
            if not isinstance(tag, str) or not TAG.fullmatch(tag):
                skipped_tags += 1
                continue
            result[tag] = {'published': None, 'beta': bool(re.search(r'-(beta|rc|alpha)(?:[.\d-]|$)', tag, re.I)),
                           'url': f'https://github.com/{repo}/releases/tag/{quote(tag, safe="")}' }
        if skipped_tags:
            print(f'upstream-release: {_sanitize_line(repo, 120)}: skipped {skipped_tags} non-conforming tag(s)', file=sys.stderr)
        prev_etag = previous.get('releases_etag') if isinstance(previous, dict) else None
        used_ls_remote = self.ls_remote is not None and (not private or self._custom_ls_remote)
        # When tag discovery used zero-REST git ls-remote:
        # - On initial baseline (previous is None): all tags are already known; no REST needed.
        # - On steady-state checks with no unseen tags: no alert can fire; skip REST /releases.
        # - Only when an unseen tag appears do we fetch page 1 of /releases with ETag/If-None-Match.
        need_releases = True
        if used_ls_remote:
            if previous is None:
                need_releases = False
            else:
                unseen = set(result) - set(previous.get('seen', ()))
                need_releases = bool(unseen)
        new_etag = prev_etag
        if need_releases:
            releases, new_etag = self.fetch_releases_page1(repo, etag=prev_etag)
            if releases is not None:
                skipped_releases = 0
                for row in releases:
                    if not isinstance(row, dict):
                        raise ValueError('invalid release row')
                    draft = row.get('draft', False)
                    if type(draft) is not bool:
                        raise ValueError('invalid release draft flag')
                    if draft:
                        continue
                    tag = row.get('tag_name')
                    if not isinstance(tag, str):
                        raise ValueError('invalid release tag_name')
                    if not TAG.fullmatch(tag):
                        skipped_releases += 1
                        continue
                    published_utc = _parse_utc_timestamp(row.get('published_at'), 'release')
                    prerelease = row.get('prerelease', False)
                    if type(prerelease) is not bool:
                        raise ValueError('invalid release prerelease flag')
                    result[tag] = {'published': published_utc,
                                   'beta': prerelease or bool(re.search(r'-(beta|rc|alpha)(?:[.\d-]|$)', tag, re.I)),
                                   'url': f'https://github.com/{repo}/releases/tag/{quote(tag, safe="")}' }
                if skipped_releases:
                    print(f'upstream-release: {_sanitize_line(repo, 120)}: skipped {skipped_releases} non-conforming release tag(s)', file=sys.stderr)
        return result, new_etag

    def issue(self, row, tag, event, dry, siblings=()):
        repo = row['upstream_repo']
        if event['published'] is None:
            # Annotated tags carry their tagger date; lightweight tags expose only
            # the commit date (GitHub does not expose their publication time).
            try:
                ref = _loads_strict(self.gh(['api', f'repos/{repo}/git/ref/tags/{quote(tag, safe="")}']))
                if not isinstance(ref, dict):
                    raise ValueError('invalid tag metadata response')
                ref_obj = ref.get('object')
                if not isinstance(ref_obj, dict):
                    raise ValueError('invalid tag metadata response')
                ref_type = ref_obj.get('type')
                if not isinstance(ref_type, str) or not ref_type:
                    raise ValueError('invalid tag metadata response')
                if ref_type == 'tag':
                    ref_sha = ref_obj.get('sha')
                    if not isinstance(ref_sha, str) or not re.fullmatch(r'[0-9a-fA-F]+', ref_sha):
                        raise ValueError('invalid tag metadata response')
                    obj = _loads_strict(self.gh(['api', f'repos/{repo}/git/tags/{ref_sha}']))
                    if not isinstance(obj, dict):
                        raise ValueError('invalid tag metadata response')
                    tagger = obj.get('tagger')
                    if not isinstance(tagger, dict):
                        raise ValueError('invalid tag metadata response')
                    published = tagger.get('date')
                else:
                    commit = _loads_strict(self.gh(['api', f'repos/{repo}/commits/{quote(tag, safe="")}']))
                    if not isinstance(commit, dict):
                        raise ValueError('invalid tag metadata response')
                    commit_info = commit.get('commit')
                    if not isinstance(commit_info, dict):
                        raise ValueError('invalid tag metadata response')
                    committer = commit_info.get('committer')
                    if not isinstance(committer, dict):
                        raise ValueError('invalid tag metadata response')
                    published = committer.get('date')
            except RecursionError as error:
                raise ValueError('invalid tag metadata response') from error
            event['published'] = _parse_utc_timestamp(published, 'tag commit')
        title = f'[radar][urgent] Upstream {repo} release {tag}'
        # One issue per (upstream, tag) even when several forks track the same upstream:
        # the primary fork fills the body, every fork gets its own label.
        labels = ['radar', 'urgent', 'upstream-release']
        for fork in (row, *siblings):
            label = 'fork:' + fork['fork_repo'].split('/')[1]
            if label not in labels:
                labels.append(label)
        body = '\n'.join([
            f'Upstream: {repo}', f'Fork: {row["fork_repo"]}', f'Tag: {tag}',
            f'Release URL: {event["url"]}', f'Published (UTC): {event["published"]}',
            'Kind: ' + ('beta' if event['beta'] else 'stable'),
            'Our fork base tag: ' + (row['base_tag'] or 'unknown'),
            'Installed app version: ' + self.installed(row),
            'Action: review changelog; check whether our open upstream issues are fixed; fork needs rebase'])
        # List ALL states, never recreate closed alerts. Use complete paginated listing
        # instead of eventually-consistent search indexing after an uncertain create.
        if self.issue_cache is None:
            self.issue_cache = self.api(f'repos/{CENTRAL}/issues?state=all&per_page=100')
        issues = self.issue_cache
        for issue in issues:
            if issue.get('title') == title and 'pull_request' not in issue:
                return issue['html_url'], False
        if dry:
            print(json.dumps({'title': title, 'labels': labels, 'body': body}, allow_nan=False))
            return None, False
        if self.label_cache is None:
            self.label_cache = {r['name'] for r in self.api(f'repos/{CENTRAL}/labels?per_page=100')}
        existing = self.label_cache
        for label in labels:
            if label not in existing:
                self.gh(['label', 'create', label, '--repo', CENTRAL, '--color', 'D93F0B'])
                existing.add(label)
        with tempfile.NamedTemporaryFile(mode='w', suffix='.txt', encoding='utf-8') as stream:
            stream.write(body)
            stream.flush()
            args = ['issue', 'create', '--repo', CENTRAL, '--title', title, '--body-file', stream.name]
            for label in labels:
                args += ['--label', label]
            url = self.gh(args).strip()
        if not re.fullmatch(r'https://github.com/djbclark/upstream-releases/issues/\d+', url):
            raise ValueError('issue create returned no valid URL; next run will reconcile by title')
        issues.append({'title': title, 'html_url': url})
        return url, True

    def scheduled(self, registry_path, state_path):
        """A not-yet-generated production inventory is a daily notice, not a failure."""
        reg_path = _coerce_path(registry_path, 'registry')
        st_path = _coerce_path(state_path, 'state')
        if reg_path.exists() or reg_path.is_symlink():
            return self.run(reg_path, st_path)
        path = st_path.with_name('upstream-release-missing-registry.json')
        message = 'upstream-release: production registry is missing; generate fork inventory'
        try:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with _locked_file(path.with_suffix('.lock')):
                raw_now = self.clock()
                now = _finite_number(raw_now)
                if now is None:
                    raise ValueError('invalid clock timestamp')
                try:
                    previous = _loads_strict(_read_regular_text(path))
                except FileNotFoundError:
                    previous = {}
                if not isinstance(previous, dict):
                    raise ValueError('invalid notice state')
                last_notice = previous.get('last_notice_at')
                if last_notice is not None:
                    last_ts = _finite_number(last_notice)
                    if last_ts is not None and now - last_ts < 86400:
                        return
                # Record the attempt first: a failed/uncertain ping must not spam.
                save(path, {'last_notice_at': raw_now})
            print('WARNING: ' + message, file=sys.stderr)
            try:
                self.ping(message)
            except (OSError, subprocess.SubprocessError):
                pass
        except (OSError, ValueError, TypeError, RecursionError):
            # Keep other scheduled profiles running even if the notice store fails.
            print('WARNING: ' + message + '; daily notice state unavailable', file=sys.stderr)

    def run(self, registry_path, state_path, dry=False, force=False, interval=3600):
        interval_num = _finite_number(interval)
        if interval_num is None or interval_num < 0:
            raise ValueError('interval must be a finite non-negative number')
        data = registry(registry_path)  # Validate before any state/lock writes.
        path = _coerce_path(state_path, 'state')
        self.remaining = None
        self.reset_at = None
        self.calls = 0
        self.issue_cache = self.label_cache = None
        warning = [owner for owner, c in data['owners'].items() if not c['complete']]
        if warning:
            text = _sanitize_line('coverage incomplete (credential-visible): ' + ', '.join(warning), 400)
            print('WARNING: ' + text)
            # Partial inventory must never change prior state or open alerts.
            if not dry:
                try:
                    self.ping('upstream-release: ' + text)
                except (OSError, subprocess.SubprocessError):
                    pass
            return
        print('coverage: complete (credential-visible only)')
        if dry:
            return self.check(data, path, dry, force, interval_num)
        _refuse_nonregular_target(path, 'state')
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with _locked_file(path.with_suffix('.lock')):
            return self.check(data, path, dry, force, interval_num)

    def check(self, data, path, dry, force, interval):
        interval_num = _finite_number(interval)
        if interval_num is None or interval_num < 0:
            raise ValueError('interval must be a finite non-negative number')
        path = _coerce_path(path, 'state')
        try:
            state = _loads_strict(_read_regular_text(path))
        except FileNotFoundError:
            state = {'upstreams': {}}
        except RecursionError as error:
            raise ValueError('invalid state file (nesting too deep)') from error
        if not isinstance(state, dict):
            raise ValueError('invalid state file: root must be an object')
        if 'upstreams' not in state:
            state['upstreams'] = {}
        if not isinstance(state['upstreams'], dict):
            raise ValueError('invalid state file: upstreams must be an object')
        if 'retry' not in state:
            state['retry'] = {}
        retry_map = state['retry']
        if not isinstance(retry_map, dict):
            raise ValueError('invalid state file: retry must be an object')
        budget_hold = state.get('budget_hold_until')
        if budget_hold is not None:
            budget_hold_num = _finite_number(budget_hold)
            if budget_hold_num is None:
                raise ValueError('invalid state file: budget_hold_until must be a finite number')
        else:
            budget_hold_num = 0.0
        raw_now = self.clock()
        now = _finite_number(raw_now)
        if now is None:
            raise ValueError('invalid clock timestamp')
        if not force and now < budget_hold_num:
            return
        opened = []
        errors = []
        groups = {}
        for row in data['components']:
            if row['watch_releases']:
                groups.setdefault(row['upstream_repo'], []).append(row)
        for rows in groups.values():
            # Curated rows lead, then fork name: the primary row is stable across runs.
            rows.sort(key=lambda r: (r.get('upstream_source') != 'curated', r['fork_repo']))
            row, siblings = rows[0], rows[1:]
            repo = row['upstream_repo']
            previous = state['upstreams'].get(repo)
            if previous is not None:
                if not isinstance(previous, dict):
                    raise ValueError(f'invalid state entry for {_sanitize_line(repo, 120)}')
                seen = previous.get('seen')
                if not isinstance(seen, list) or not all(isinstance(t, str) for t in seen):
                    raise ValueError(f'invalid seen list for {_sanitize_line(repo, 120)}')
                issues_map = previous.get('issues')
                if not isinstance(issues_map, dict) or not all(
                    isinstance(k, str) and (v is None or isinstance(v, str)) for k, v in issues_map.items()
                ):
                    raise ValueError(f'invalid issues map for {_sanitize_line(repo, 120)}')
                checked_at = previous.get('checked_at')
                if checked_at is not None:
                    checked_at_num = _finite_number(checked_at)
                    if checked_at_num is None:
                        raise ValueError(f'invalid checked_at for {_sanitize_line(repo, 120)}')
                else:
                    checked_at_num = 0.0
                if not force and now - checked_at_num < interval_num:
                    continue
            retry_info = retry_map.get(repo)
            if retry_info is not None:
                if not isinstance(retry_info, dict):
                    raise ValueError(f'invalid retry entry for {_sanitize_line(repo, 120)}')
                next_retry = retry_info.get('next_retry_at')
                if next_retry is not None:
                    next_retry_num = _finite_number(next_retry)
                    if next_retry_num is None:
                        raise ValueError(f'invalid next_retry_at for {_sanitize_line(repo, 120)}')
                else:
                    next_retry_num = 0.0
                if not force and now < next_retry_num:
                    continue
            try:
                events, new_etag = self.snapshot(repo, raw_now, previous=previous, private=bool(row.get('private')))
                if previous is None:
                    print(f'{_sanitize_line(repo, 120)}: baseline {len(events)} tags; no issues')
                    if not dry:
                        entry = {'baseline_at': stamp(raw_now), 'seen': sorted(events), 'issues': {}, 'checked_at': raw_now}
                        if new_etag:
                            entry['releases_etag'] = new_etag
                        state['upstreams'][repo] = entry
                        retry_map.pop(repo, None)
                        save(path, state)
                    continue
                for tag in sorted(events.keys() - set(previous['seen'])):
                    url, created = self.issue(row, tag, events[tag], dry, siblings)
                    if dry:
                        continue
                    previous['issues'][tag] = url
                    previous['seen'].append(tag)
                    save(path, state)  # Commit each issue only after it exists.
                    if created:
                        opened.append(_sanitize_line(f'{repo} {tag} {url}', 300))
                if not dry:
                    previous['checked_at'] = raw_now
                    if new_etag:
                        previous['releases_etag'] = new_etag
                    retry_map.pop(repo, None)
                    save(path, state)
            except BudgetExceededError as error:
                errors.append(_sanitize_line(f'{repo}: {type(error).__name__} (budget held; pausing sweep)', 300))
                if not dry:
                    reset_num = _finite_number(self.reset_at) if self.reset_at is not None else None
                    if reset_num is not None and reset_num > now:
                        hold_s = min(max(reset_num - now + 30, RETRY_BASE_SECONDS), BUDGET_HOLD_MAX_SECONDS)
                    else:
                        hold_s = BUDGET_HOLD_DEFAULT_SECONDS
                    state['budget_hold_until'] = raw_now + hold_s
                    save(path, state)
                break
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
                existing_retry = retry_map.get(repo)
                prev_fails = existing_retry.get('fails', 0) if isinstance(existing_retry, dict) else 0
                parsed_fails = _bounded_int(prev_fails)
                if parsed_fails is None:
                    prev_count = _MAX_RETRY_FAILS if type(prev_fails) is int and prev_fails > 0 else 0
                else:
                    prev_count = parsed_fails
                fails = min(prev_count + 1, _MAX_RETRY_FAILS)
                delay = min(RETRY_BASE_SECONDS * (2 ** min(fails - 1, 6)), RETRY_MAX_SECONDS)
                if not dry:
                    retry_map[repo] = {'fails': fails, 'next_retry_at': raw_now + delay, 'last_error': type(error).__name__}
                    save(path, state)
                errors.append(_sanitize_line(f'{repo}: {type(error).__name__} (fetch/create failed; backoff {delay}s)', 300))
        if not dry:
            if not errors:
                state.pop('budget_hold_until', None)
            state['last_run'] = stamp(raw_now)
            save(path, state)
        if opened:
            try:
                self.ping(_sanitize_line('upstream-release: ' + '; '.join(opened), 4000))
            except (OSError, subprocess.SubprocessError):
                print('WARNING: hermes-ping failed; issues remain recorded', file=sys.stderr)
        if errors:
            raise ValueError(_sanitize_line('; '.join(errors), 4000))


def paseo_status(registry_path, state_path):
    """Read-only terminal status; never launches the app or calls a model."""
    data = registry(registry_path)
    st_path = _coerce_path(state_path, 'state')
    row = next((r for r in data['components'] if r['upstream_repo'].lower() == 'getpaseo/paseo'), None)
    if row is None:
        raise ValueError('registry has no paseo row')
    tags = Watcher().list_tags(row['upstream_repo'])
    versions = []
    for name in tags:
        if not isinstance(name, str):
            continue
        match = re.fullmatch(r'v?([0-9]+)\.([0-9]+)\.([0-9]+)(?:-(alpha|beta|rc)[.-]?([0-9]+)?)?(?:\+.*)?', name)
        if match:
            major_s, minor_s, patch_s, pre, number_s = match.groups()
            major = _bounded_int(major_s)
            minor = _bounded_int(minor_s)
            patch = _bounded_int(patch_s)
            number = 0 if number_s is None else _bounded_int(number_s)
            if None in (major, minor, patch, number):
                continue
            key = (major, minor, patch, {None: 3, 'rc': 2, 'beta': 1, 'alpha': 0}[pre], number)
            versions.append((key, name))
    newest = max(versions)[1] if versions else 'unknown'
    base = command(['git', '-C', str(_safe_home() / 'src/paseo-beta2-local-wt'),
                    'describe', '--tags', '--abbrev=0', '--match', 'v*']).strip()
    installed = Watcher.app_version(row)
    try:
        issues = _loads_strict(command(['gh', 'issue', 'list', '--repo', CENTRAL, '--label', 'radar',
                                        '--state', 'open', '--limit', '1000', '--json', 'number,title,url']))
    except RecursionError as error:
        raise ValueError('invalid GitHub issues response') from error
    if not isinstance(issues, list):
        raise ValueError('invalid GitHub issues response')
    titles = [
        i['title']
        for i in issues
        if isinstance(i, dict)
        and isinstance(i.get('title'), str)
        and i['title'].startswith('[radar][urgent] Upstream getpaseo/paseo release ')
    ]
    try:
        state = _loads_strict(_read_regular_text(st_path))
    except FileNotFoundError:
        state = {}
    except RecursionError as error:
        raise ValueError('invalid state file (nesting too deep)') from error
    if not isinstance(state, dict):
        raise ValueError('invalid state file: root must be an object')
    print(json.dumps({
        'upstream_tag': newest,
        'fork_base_tag': base,
        'installed_version': installed,
        'installed_matches_base': installed == base.lstrip('v'),
        'last_watcher_run': state.get('last_run', 'never'),
        'open_alert_count': len(titles),
        'open_alert_titles': titles,
    }, allow_nan=False))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--registry', default=None)
    parser.add_argument('--scheduled', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--state', default=None)
    parser.add_argument('--status', action='store_true', help='read-only Paseo terminal status')
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--once', action='store_true', help='force an immediate single check, bypassing cache interval')
    parser.add_argument('--interval', type=int, default=3600)
    try:
        args = parser.parse_args(argv)
        if args.interval < 0:
            raise ValueError('interval must be non-negative')
        explicit_registry = args.registry is not None
        if args.registry is None:
            reg_path = _safe_home() / '.local/state/djbclark-ade/forks/registry.json'
        else:
            reg_path = _coerce_path(args.registry, 'registry')
        if args.state is None:
            st_path = _safe_home() / '.local/state/fleet-watch/upstream-release.json'
        else:
            st_path = _coerce_path(args.state, 'state')
        if args.scheduled and not explicit_registry and not args.dry_run and not args.status:
            Watcher().scheduled(reg_path, st_path)
        elif args.status:
            paseo_status(reg_path, st_path)
        else:
            Watcher().run(reg_path, st_path, args.dry_run, args.once, args.interval)
        return 0
    except KeyboardInterrupt:
        print('upstream-release: interrupted', file=sys.stderr)
        return 130
    except (OSError, ValueError, TypeError, KeyError, RecursionError, subprocess.SubprocessError) as error:
        print(f'upstream-release: {_sanitize_line(error, 300)}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
