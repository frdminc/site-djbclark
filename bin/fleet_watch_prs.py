#!/usr/bin/env python3
"""Watch the pull requests, issues, discussions and security advisories we wait on; ping Hermes on news.
No model, stdlib only.

  fleet-watch prs         [--state-dir D] add|rm OWNER/REPO N [N...]      (also: ls)
  fleet-watch issues      [--state-dir D] add|rm OWNER/REPO N [N...]      (also: ls)
  fleet-watch discussions [--state-dir D] add|rm OWNER/REPO N [N...]      (also: ls)
  fleet-watch advisories  [--state-dir D] add|rm OWNER/REPO GHSA-xxxx-xxxx-xxxx   (also: ls)
  fleet-watch prs|issues|discussions|advisories [--state-dir D] check [--dry-run] (check covers all four kinds)

The watch list and per-item state are one JSON file, <state-dir>/prs.json (written atomically;
the `issues`, `discussions` and `advisories` keys are added on first use, so a file from before
them loads as it is). Declarative drop-in files in <state-dir>/watch.d/*.json (each a dict or list
of dicts: {"kind": "prs"|"issues"|"discussions"|"advisories", "repo": "OWNER/REPO", "targets": [...]})
are synced into state on check/ls without clobbering existing baselines or closed entries. Removing
a drop-in file alone does not delete already-imported items from prs.json (remove or edit the drop-in
first, then run `fleet-watch <kind> rm`; `rm` refuses to delete an item while a drop-in still declares
it). One GraphQL query per repo batches that repo's active PRs, issues and discussions together.
Events that ping, one ping per item per run:
  prs: <PR URL> <event; event>   a new issue comment, a new review, CI turning FAILURE/ERROR on
      the current head (once per head sha and failed check set), merged / closed without merge
  issues: <issue URL> <event; event>   new comments, closed (as completed / not planned /
      duplicate), reopened
  discussions: <discussion URL> <event; event>   new comments or nested replies, marked answered,
      closed (as resolved / outdated / duplicate)
  advisory: <advisory URL> <event; event>   state change, CVE assigned, published, closed,
      collaborator count change, new comment count, or a bare "updated"
A merged / closed PR, a closed issue, a closed discussion, and a published / closed advisory pings
once and goes inactive (no longer fetched). Events by the authenticated user are left out; bots
count. The first time an item is seen is a silent baseline. Pings never carry titles, bodies,
summaries, descriptions or comment text: third-party text stays out of Hermes (F-CRIT-1, the
paused upstream watcher), and a private advisory's text never leaves GitHub.

Advisories are fetched with REST `GET repos/OWNER/REPO/security-advisories/GHSA` using conditional
`ETag`/`If-None-Match` (`304 Not Modified` costs no REST quota; a private advisory needs access to it,
and a 403/404 is a fetch failure like any other). In `--scheduled` mode, fetch failures record
exponential retry backoff (`5m` to `6h` for transient errors; `15m` to `6h` for HTTP 403/404/429) so
broken items do not hammer GitHub every 5 minutes (extending the time to the 6th-failure alert).
The API exposes no advisory comment thread, only an undocumented integer `comments` count (tracked
when present), so "updated" means: look at the advisory page. The advisory URL is built, never taken
from the response, and the GHSA id is checked against the GitHub format before any URL is built.

Environment: FLEET_WATCH_GH (gh binary), FLEET_WATCH_GH_TIMEOUT, FLEET_WATCH_PRS_SELF
(our login, else `gh api user`), HERMES_BIN / HERMES_PING_TARGET (as fleet-watch's notify()
passes them; else FLEET_WATCH_HERMES / FLEET_WATCH_TO / bin/inbox-target / the default).
"""
import argparse
import contextlib
import datetime as dt
import errno
import fcntl
import json
import math
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
import time
import unicodedata
import urllib.parse
from pathlib import Path

SLUG = re.compile(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z')
GHSA = re.compile(r'GHSA(-[23456789cfghjmpqrvwx]{4}){3}\Z')
CVE = re.compile(r'CVE-[0-9]{4}-[0-9]{4,19}\Z')
DATE = re.compile(r'[0-9]{4}-[0-9]{2}-[0-9]{2}\Z')
UNSAFE = re.compile(r'[^A-Za-z0-9 ._:/#@+-]')
ETAG_SAFE = re.compile(r'[\x21-\x7e ]{1,256}\Z')
_ASCII_DIGITS = re.compile(r'[0-9]+\Z')
_URL_RE = re.compile(r'[A-Za-z][A-Za-z0-9+.-]*://[^\s<>"\'\])]+')
_O_DIRECTORY = getattr(os, 'O_DIRECTORY', 0)
_O_NOFOLLOW = getattr(os, 'O_NOFOLLOW', 0)
_O_NONBLOCK = getattr(os, 'O_NONBLOCK', 0)
_O_CLOEXEC = getattr(os, 'O_CLOEXEC', 0)
FAIL_FAILS_AFTER = 6
RETRY_BASE_SECONDS = 300
RETRY_HARD_BASE_SECONDS = 900
RETRY_MAX_SECONDS = 21600
MAX_GH_TIMEOUT = 86400
MAX_STATE_BYTES = 16 * 1024 * 1024
SEEN_CAP = 300
CI_CAP = 50
WATCH_DROPIN_MAX_BYTES = 64 * 1024
FAILED_CONCLUSIONS = {'FAILURE', 'TIMED_OUT', 'STARTUP_FAILURE', 'CANCELLED'}
FAILED_STATES = {'FAILURE', 'ERROR'}
CLOSE_REASONS = {'COMPLETED': 'completed', 'NOT_PLANNED': 'not planned', 'DUPLICATE': 'duplicate'}
DISCUSSION_CLOSE_REASONS = {'RESOLVED': 'resolved', 'OUTDATED': 'outdated', 'DUPLICATE': 'duplicate'}
DONE_ADVISORY_STATES = ('published', 'closed')
DEFAULT_TARGET = 'telegram:838808636:44130'
KINDS = ('prs', 'issues', 'discussions', 'advisories')
LABEL = {'prs': 'prs', 'issues': 'issues', 'discussions': 'discussions', 'advisories': 'advisory'}

QUERY_HEAD = 'query($owner:String!, $repo:String!) { repository(owner:$owner, name:$repo) {\n'
QUERY_PR = '''  p%(n)d: pullRequest(number:%(n)d) {
    state merged url headRefOid
    comments(last:30) { nodes { id createdAt author { login } } }
    reviews(last:30) { nodes { id state submittedAt author { login } } }
    statusCheckRollup { state contexts(first:50) { nodes { __typename
      ... on CheckRun { name conclusion } ... on StatusContext { context state } } } }
  }
'''
QUERY_ISSUE = '''  i%(n)d: issue(number:%(n)d) {
    state stateReason url
    comments(last:30) { nodes { id createdAt author { login } } }
    timelineItems(last:10, itemTypes:[REOPENED_EVENT]) { nodes { __typename ... on ReopenedEvent { id } } }
  }
'''
QUERY_DISCUSSION = '''  d%(n)d: discussion(number:%(n)d) {
    closed stateReason isAnswered answerChosenAt url
    comments(last:30) { nodes { id createdAt author { login }
      replies(last:20) { nodes { id createdAt author { login } } } } }
  }
'''
QUERY_KIND = '  x%(n)d: issueOrPullRequest(number:%(n)d) { __typename }\n'
QUERY_DISCUSSION_KIND = '  d%(n)d: discussion(number:%(n)d) { __typename }\n'
QUERY_TAIL = '} }\n'


def _has_forbidden_path_chars(text):
    for ch in text:
        if ch == '\0' or unicodedata.category(ch) in ('Cc', 'Cf', 'Zl', 'Zp'):
            return True
    return False


def _sanitize_text(text):
    """Flatten whitespace controls and strip Cc/Cf/Zl/Zp characters."""
    out = []
    for ch in str(text if text is not None else ''):
        if ch in ('\r', '\n', '\t'):
            out.append(' ')
        elif unicodedata.category(ch) in ('Cc', 'Cf', 'Zl', 'Zp'):
            continue
        else:
            out.append(ch)
    return ''.join(out)


def _redact_url_match(match):
    raw = match.group(0)
    try:
        parts = urllib.parse.urlsplit(raw)
    except ValueError:
        return '<url>'
    netloc = parts.netloc
    if '@' in netloc:
        netloc = netloc.rsplit('@', 1)[1]
    return urllib.parse.urlunsplit((parts.scheme, netloc, parts.path, '', ''))


def _sanitize_error_text(text):
    """Strip control/bidi/line-sep chars and URL userinfo/query/fragment."""
    return _URL_RE.sub(_redact_url_match, _sanitize_text(text))


def _safe_home():
    """Return validated absolute HOME from the environment (no pwd fallback)."""
    raw = os.environ.get('HOME', '')
    if not isinstance(raw, str) or not raw:
        raise ValueError('HOME environment variable is unset or empty')
    if raw != raw.strip():
        raise ValueError('HOME environment variable must not have leading or trailing whitespace')
    if _has_forbidden_path_chars(raw):
        raise ValueError('HOME environment variable contains invalid control characters')
    if not os.path.isabs(raw):
        raise ValueError('HOME environment variable must be an absolute path')
    return Path(raw)


def _parse_gh_timeout(raw):
    """Validate FLEET_WATCH_GH_TIMEOUT as an ASCII integer in 1..86400."""
    if raw is None or raw == '':
        return 30
    if isinstance(raw, bool) or not isinstance(raw, str):
        raise ValueError('FLEET_WATCH_GH_TIMEOUT must be an ASCII integer between 1 and %d' % MAX_GH_TIMEOUT)
    if not _ASCII_DIGITS.fullmatch(raw) or len(raw) > 10:
        raise ValueError('FLEET_WATCH_GH_TIMEOUT must be an ASCII integer between 1 and %d' % MAX_GH_TIMEOUT)
    value = int(raw)
    if value < 1 or value > MAX_GH_TIMEOUT:
        raise ValueError('FLEET_WATCH_GH_TIMEOUT must be between 1 and %d' % MAX_GH_TIMEOUT)
    return value


def _reject_json_constant(token):
    raise ValueError('non-finite JSON constant: %s' % token)


def _parse_finite_float(token):
    val = float(token)
    if not math.isfinite(val):
        raise ValueError('non-finite JSON number')
    return val


def _unique_object_pairs(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError('duplicate JSON key')
        obj[key] = value
    return obj


def _loads_strict_json(raw, max_bytes=MAX_STATE_BYTES):
    """Decode JSON strictly: UTF-8 byte cap, unique object keys, finite numbers, bounded nesting."""
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) > max_bytes:
            raise ValueError('JSON payload exceeds size cap')
        text = bytes(raw).decode('utf-8')
    elif isinstance(raw, str):
        if len(raw) > max_bytes or len(raw.encode('utf-8')) > max_bytes:
            raise ValueError('JSON payload exceeds size cap')
        text = raw
    else:
        raise ValueError('JSON payload must be text or bytes')
    try:
        return json.loads(
            text,
            object_pairs_hook=_unique_object_pairs,
            parse_float=_parse_finite_float,
            parse_constant=_reject_json_constant,
        )
    except RecursionError as error:
        raise ValueError('JSON nesting too deep') from error


def _read_regular_file(dir_fd, name, max_bytes):
    """Open `name` inside `dir_fd` without following symlinks and read up to `max_bytes` bytes."""
    fd = -1
    try:
        fd = os.open(
            name,
            os.O_RDONLY | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
            dir_fd=dir_fd,
        )
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise OSError(errno.EINVAL, 'not a regular file', name)
        if info.st_size > max_bytes:
            raise ValueError('file exceeds size cap')
        chunks = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes + 1 - total))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError('file exceeds size cap')
            chunks.append(chunk)
        return b''.join(chunks)
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def _validate_no_nul(value, label):
    if not isinstance(value, str) or '\0' in value:
        raise ValueError('%s must be a string without NUL bytes' % label)
    return value


def _run_subprocess(argv, *, env=None, timeout=30):
    if not argv:
        raise ValueError('empty command')
    clean_argv = []
    for i, item in enumerate(argv):
        if not isinstance(item, str) or (i == 0 and not item) or '\0' in item:
            raise ValueError('invalid subprocess argument')
        clean_argv.append(item)
    clean_env = None
    if env is not None:
        clean_env = {}
        for k, v in env.items():
            if not isinstance(k, str) or not isinstance(v, str) or '\0' in k or '\0' in v:
                raise ValueError('invalid subprocess environment')
            clean_env[k] = v
    return subprocess.run(
        clean_argv,
        env=clean_env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        encoding='utf-8',
        errors='replace',
        timeout=timeout,
    )


def clean(text):
    """Allow-list a third-party string for a ping: only [A-Za-z0-9 ._:/#@+-], 60 chars."""
    sanitized = _sanitize_error_text(text).replace('[bot]', ' bot')
    return UNSAFE.sub('', sanitized)[:60].strip()


def log_line(state_dir, text):
    dir_fd = -1
    fd = -1
    try:
        state_str = os.fspath(state_dir)
        if not state_str or '\0' in state_str:
            return
        dir_fd = os.open(state_str, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
        if not stat.S_ISDIR(os.fstat(dir_fd).st_mode):
            return
        flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC
        fd = os.open('fleet-watch.log', flags, 0o600, dir_fd=dir_fd)
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return
        os.fchmod(fd, 0o600)
        line = '%s prs: %s\n' % (dt.datetime.now().strftime('%F %T'), _sanitize_text(text))
        data = line.encode('utf-8', errors='replace')
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                break
            view = view[written:]
    except (OSError, ValueError, TypeError):
        pass
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if dir_fd >= 0:
            try:
                os.close(dir_fd)
            except OSError:
                pass


def atomic_write(path, data):
    path = Path(path)
    raw_path = str(path)
    name = path.name
    if not name or name in ('.', '..') or '/' in name or '\0' in raw_path:
        raise ValueError('invalid output path')
    dir_fd = -1
    fd = -1
    stream = None
    tmp_name = None
    try:
        dir_fd = os.open(str(path.parent), os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
        if not stat.S_ISDIR(os.fstat(dir_fd).st_mode):
            raise OSError(errno.ENOTDIR, 'parent path is not a directory', str(path.parent))
        try:
            target_stat = os.lstat(name, dir_fd=dir_fd)
        except FileNotFoundError:
            target_stat = None
        if target_stat is not None and not stat.S_ISREG(target_stat.st_mode):
            err_no = errno.ELOOP if stat.S_ISLNK(target_stat.st_mode) else errno.EINVAL
            raise OSError(err_no, 'refusing to replace non-regular file', raw_path)
        payload = json.dumps(data, indent=1, sort_keys=True, allow_nan=False) + '\n'
        encoded = payload.encode('utf-8')
        for _ in range(32):
            candidate = '.%s.%s.tmp' % (name, secrets.token_hex(8))
            try:
                fd = os.open(
                    candidate,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | _O_NOFOLLOW | _O_CLOEXEC,
                    0o600,
                    dir_fd=dir_fd,
                )
                tmp_name = candidate
                break
            except FileExistsError:
                continue
        if tmp_name is None or fd < 0:
            raise OSError(errno.EEXIST, 'could not create unique temporary file', raw_path)
        os.fchmod(fd, 0o600)
        stream = os.fdopen(fd, 'wb')
        fd = -1
        try:
            stream.write(encoded)
            stream.flush()
            os.fsync(stream.fileno())
        finally:
            to_close = stream
            stream = None
            to_close.close()
        os.replace(tmp_name, name, src_dir_fd=dir_fd, dst_dir_fd=dir_fd)
        tmp_name = None
        os.fsync(dir_fd)
    except BaseException:
        if stream is not None:
            try:
                stream.close()
            except OSError:
                pass
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass
        if tmp_name is not None and dir_fd >= 0:
            try:
                os.unlink(tmp_name, dir_fd=dir_fd)
            except OSError:
                pass
        raise
    finally:
        if dir_fd >= 0:
            try:
                os.close(dir_fd)
            except OSError:
                pass


def parse_http_response(raw):
    """Parse optional `gh api -i` HTTP headers + body; plain JSON returns `(None, {}, raw)`."""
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


class Watcher:
    def __init__(self, state_dir, dry=False, quiet=False, scheduled=False, clock=None):
        state_str = os.fspath(state_dir)
        if not state_str or _has_forbidden_path_chars(state_str):
            raise ValueError('invalid state directory')
        self.dir = Path(state_str)
        self.path = self.dir / 'prs.json'
        self.dry = dry
        self.quiet = quiet
        self.scheduled = scheduled
        self.clock = clock or self._default_clock
        self.gh_bin = os.environ.get('FLEET_WATCH_GH') or shutil.which('gh', path=os.environ.get('PATH', '') + ':/opt/homebrew/bin') or 'gh'
        self.timeout = _parse_gh_timeout(os.environ.get('FLEET_WATCH_GH_TIMEOUT'))

    @staticmethod
    def _default_clock():
        raw = os.environ.get('FLEET_WATCH_PRS_NOW')
        if raw:
            try:
                return float(raw)
            except ValueError:
                pass
        return time.time()

    # ---- state -------------------------------------------------------
    def load(self):
        dir_fd = -1
        try:
            try:
                dir_fd = os.open(str(self.dir), os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
            except FileNotFoundError:
                return {'version': 1, 'prs': {}, 'issues': {}, 'discussions': {}, 'advisories': {}, 'fetch': {}}
            if not stat.S_ISDIR(os.fstat(dir_fd).st_mode):
                raise OSError(errno.ENOTDIR, 'state path is not a directory', str(self.dir))
            try:
                raw = _read_regular_file(dir_fd, 'prs.json', MAX_STATE_BYTES)
            except FileNotFoundError:
                return {'version': 1, 'prs': {}, 'issues': {}, 'discussions': {}, 'advisories': {}, 'fetch': {}}
        finally:
            if dir_fd >= 0:
                try:
                    os.close(dir_fd)
                except OSError:
                    pass
        data = _loads_strict_json(raw, max_bytes=MAX_STATE_BYTES)
        if not isinstance(data, dict) or not isinstance(data.get('prs'), dict):
            raise ValueError('malformed %s' % self.path)
        for kind in ('issues', 'discussions', 'advisories', 'fetch'):
            if not isinstance(data.setdefault(kind, {}), dict):
                raise ValueError('malformed %s' % self.path)
        return data

    def read_watch_dir(self, *, warn=True):
        """Read and validate declarative drop-in files from `<state-dir>/watch.d/*.json`.

        Opens `watch.d` and each entry with `O_NOFOLLOW` + regular-file/size checks, ignores
        hidden/temp `.*` files, validates an ENTIRE file atomically before accepting any of its
        entries, catches `RecursionError`, and skips malformed files with a content-free warning
        (never writing `fleet-watch.log` when `--dry-run`). Returns list of `(filename, kind, repo, target)`.
        """
        state_dir_fd = -1
        dir_fd = -1
        declared = []
        try:
            state_dir_fd = os.open(str(self.dir), os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
            if not stat.S_ISDIR(os.fstat(state_dir_fd).st_mode):
                return []
            dir_fd = os.open(
                'watch.d',
                os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC,
                dir_fd=state_dir_fd,
            )
            if not stat.S_ISDIR(os.fstat(dir_fd).st_mode):
                return []
            entries = sorted(os.listdir(dir_fd))
            for name in entries:
                if name.startswith('.') or not name.endswith('.json') or '/' in name or '\0' in name:
                    continue
                try:
                    raw = _read_regular_file(dir_fd, name, WATCH_DROPIN_MAX_BYTES)
                    payload = _loads_strict_json(raw, max_bytes=WATCH_DROPIN_MAX_BYTES)
                    if isinstance(payload, dict):
                        records = [payload]
                    elif isinstance(payload, list):
                        records = payload
                    else:
                        raise ValueError('drop-in must be an object or array')
                    file_items = []
                    for rec in records:
                        if not isinstance(rec, dict):
                            raise ValueError('record must be an object')
                        kind = rec.get('kind')
                        if kind not in KINDS:
                            raise ValueError('unsupported kind')
                        repo = rec.get('repo')
                        if not isinstance(repo, str):
                            raise ValueError('missing repo')
                        raw_targets = rec.get('targets')
                        if raw_targets is None:
                            for singular in ('target', 'number', 'ghsa'):
                                if singular in rec and rec[singular] is not None:
                                    raw_targets = [rec[singular]]
                                    break
                        if not isinstance(raw_targets, list) or not raw_targets:
                            raise ValueError('missing targets')
                        str_targets = []
                        for t in raw_targets:
                            if isinstance(t, bool) or not isinstance(t, (int, str)):
                                raise ValueError('bad target type')
                            str_targets.append(str(t))
                        for target in parse_targets(kind, repo, str_targets):
                            file_items.append((name, kind, repo, target))
                    declared.extend(file_items)
                except (OSError, UnicodeDecodeError, ValueError, TypeError, RecursionError, OverflowError) as err:
                    if warn:
                        msg = 'watch.d/%s skipped: %s' % (clean(name), type(err).__name__)
                        if not self.dry:
                            log_line(self.dir, msg)
                        print('fleet-watch: %s' % msg, file=sys.stderr)
        except OSError:
            return []
        finally:
            if dir_fd >= 0:
                try:
                    os.close(dir_fd)
                except OSError:
                    pass
            if state_dir_fd >= 0:
                try:
                    os.close(state_dir_fd)
                except OSError:
                    pass
        return declared

    def sync_watch_dir(self, state):
        """Insert any newly declared `(kind, repo, target)` from `watch.d/*.json` into `state`."""
        changed = False
        for _name, kind, repo, target in self.read_watch_dir(warn=True):
            key = item_key(repo, target)
            if key not in state[kind]:
                state[kind][key] = new_entry(kind, repo, target)
                changed = True
        return changed

    def save(self, state):
        if not self.dry:
            atomic_write(self.path, state)

    @contextlib.contextmanager
    def locked(self):
        try:
            st = os.lstat(str(self.dir))
        except FileNotFoundError:
            self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        else:
            if stat.S_ISLNK(st.st_mode):
                raise OSError(errno.ELOOP, 'refusing symlinked state directory', str(self.dir))
            if not stat.S_ISDIR(st.st_mode):
                raise OSError(errno.ENOTDIR, 'state path is not a directory', str(self.dir))
        dir_fd = -1
        fd = -1
        acquired = False
        try:
            dir_fd = os.open(str(self.dir), os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW | _O_CLOEXEC)
            if not stat.S_ISDIR(os.fstat(dir_fd).st_mode):
                raise OSError(errno.ENOTDIR, 'state path is not a directory', str(self.dir))
            fd = os.open(
                'prs.lock',
                os.O_RDWR | os.O_CREAT | _O_NOFOLLOW | _O_NONBLOCK | _O_CLOEXEC,
                0o600,
                dir_fd=dir_fd,
            )
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError(errno.EINVAL, 'refusing non-regular lockfile', str(self.dir / 'prs.lock'))
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            acquired = True
            yield fd
        finally:
            if acquired:
                try:
                    fcntl.flock(fd, fcntl.LOCK_UN)
                except OSError:
                    pass
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass
            if dir_fd >= 0:
                try:
                    os.close(dir_fd)
                except OSError:
                    pass

    def info(self, text, kind='prs'):
        if not self.quiet:
            print('%s: %s' % (LABEL[kind], text))

    # ---- gh and hermes -----------------------------------------------
    def gh(self, args):
        _validate_no_nul(self.gh_bin, 'FLEET_WATCH_GH')
        if not self.gh_bin:
            raise ValueError('FLEET_WATCH_GH must not be empty')
        if not isinstance(args, (list, tuple)):
            raise ValueError('gh args must be a sequence')
        for arg in args:
            _validate_no_nul(arg, 'gh arg')
        return _run_subprocess([self.gh_bin] + list(args), timeout=self.timeout)

    def whoami(self, state):
        env = os.environ.get('FLEET_WATCH_PRS_SELF')
        if env:
            return env
        if state.get('self'):
            return state['self']
        r = self.gh(['api', 'user', '--jq', '.login'])
        rc = r.returncode
        stdout = r.stdout if isinstance(r.stdout, str) else ''
        login = stdout.strip()
        if type(rc) is not int or rc != 0 or not re.fullmatch(r'[A-Za-z0-9-]{1,39}', login):
            raise ValueError('cannot resolve our GitHub login (gh api user rc=%s)' % clean(rc))
        state['self'] = login
        return login

    def ping(self, message):
        """Send through hermes-ping the way fleet-watch's notify() does. True on success."""
        if self.dry:
            self.info('DRY-RUN would ping: ' + message)
            return True
        try:
            home = _safe_home()
            env = dict(os.environ)
            if not env.get('HERMES_BIN'):
                env['HERMES_BIN'] = os.environ.get('FLEET_WATCH_HERMES') or str(home / '.local/bin/hermes')
            if not env.get('HERMES_PING_TARGET'):
                target = os.environ.get('FLEET_WATCH_TO', '')
                if not target:
                    try:
                        inbox = Path(__file__).resolve().parent / 'inbox-target'
                        ir = _run_subprocess([str(inbox), 'fleet-watch'], timeout=5)
                        target = ir.stdout.strip() if (
                            type(ir.returncode) is int and ir.returncode == 0 and isinstance(ir.stdout, str)
                        ) else ''
                    except (OSError, ValueError, OverflowError, subprocess.SubprocessError):
                        target = ''
                env['HERMES_PING_TARGET'] = target or DEFAULT_TARGET
            r = _run_subprocess([str(home / '.local/bin/hermes-ping'), message], env=env, timeout=60)
        except (OSError, ValueError, OverflowError, subprocess.SubprocessError) as error:
            log_line(self.dir, 'hermes-ping FAILED (%s) for: %s' % (type(error).__name__, message))
            return False
        if type(r.returncode) is not int or r.returncode != 0:
            log_line(self.dir, 'hermes-ping FAILED rc=%s for: %s' % (clean(r.returncode), message))
            return False
        return True

    # ---- fetch -------------------------------------------------------
    def graphql_repository(self, repo, body):
        """Run one repository query; returns the repository dict, raises ValueError otherwise."""
        if not isinstance(repo, str) or not SLUG.match(repo):
            raise ValueError('invalid repo slug')
        owner, name = repo.split('/')
        r = self.gh(['api', 'graphql', '-f', 'query=' + QUERY_HEAD + body + QUERY_TAIL,
                     '-f', 'owner=' + owner, '-f', 'repo=' + name])
        rc = r.returncode
        stdout = r.stdout if isinstance(r.stdout, str) else ''
        stderr = r.stderr if isinstance(r.stderr, str) else ''
        if type(rc) is not int or rc != 0:
            raise ValueError('graphql failed rc=%s: %s' % (clean(rc), clean(stderr or stdout)))
        try:
            payload = _loads_strict_json(stdout, max_bytes=MAX_STATE_BYTES)
        except (ValueError, RecursionError, OverflowError):
            raise ValueError('graphql failed rc=%s: %s' % (clean(rc), clean(stderr or stdout))) from None
        if not isinstance(payload, dict):
            raise ValueError('graphql returned invalid payload')
        data = payload.get('data')
        repository = data.get('repository') if isinstance(data, dict) else None
        if not isinstance(repository, dict):
            raise ValueError('graphql returned no repository')
        return repository

    def fetch_repo(self, repo, pr_numbers, issue_numbers=(), discussion_numbers=()):
        """One GraphQL call for the repo. Returns ({number: pr}, {number: issue}, {number: discussion}),
        a value None when missing; raises on a failed call."""
        body = (''.join(QUERY_PR % {'n': n} for n in pr_numbers)
                + ''.join(QUERY_ISSUE % {'n': n} for n in issue_numbers)
                + ''.join(QUERY_DISCUSSION % {'n': n} for n in discussion_numbers))
        repository = self.graphql_repository(repo, body)
        return ({n: repository.get('p%d' % n) for n in pr_numbers},
                {n: repository.get('i%d' % n) for n in issue_numbers},
                {n: repository.get('d%d' % n) for n in discussion_numbers})

    def fetch_advisory(self, repo, ghsa, etag=None):
        """REST GET of one repository security advisory with ETag/If-None-Match (304 is free).

        Returns `(snapshot_or_None, new_etag)` where `snapshot is None` means HTTP 304 Not Modified.
        Error text never includes the response body (a private advisory's text stays out of logs).
        """
        if not isinstance(repo, str) or not SLUG.match(repo) or not isinstance(ghsa, str) or not GHSA.match(ghsa):
            raise ValueError('invalid advisory target')
        args = ['api', '-i']
        if isinstance(etag, str) and ETAG_SAFE.fullmatch(etag):
            args += ['-H', 'If-None-Match: ' + etag]
        args.append('repos/%s/security-advisories/%s' % (repo, ghsa))
        r = self.gh(args)
        rc = r.returncode
        if type(rc) is not int:
            raise ValueError('advisory fetch failed: gh rc=%s' % clean(rc))
        stdout = r.stdout if isinstance(r.stdout, str) else ''
        stderr = r.stderr if isinstance(r.stderr, str) else ''
        if len(stdout) > MAX_STATE_BYTES + 65536:
            raise ValueError('advisory response exceeds size cap')
        status, headers, body = parse_http_response(stdout)
        is_304 = (status == 304) or (
            status is None and rc != 0 and bool(re.fullmatch(r'gh:\s+HTTP 304', stderr.strip()))
        )
        if rc != 0 and not is_304:
            code = re.search(r'HTTP ([0-9]{3})', stderr)
            raise ValueError('advisory fetch failed: %s' % ('HTTP ' + code.group(1) if code else 'gh rc=%d' % rc))
        new_etag = headers.get('etag')
        if not (isinstance(new_etag, str) and ETAG_SAFE.fullmatch(new_etag)):
            new_etag = etag if is_304 else None
        if is_304:
            return None, new_etag
        try:
            advisory = _loads_strict_json(body, max_bytes=MAX_STATE_BYTES)
        except (ValueError, RecursionError, OverflowError):
            raise ValueError('advisory response is not valid JSON') from None
        if not isinstance(advisory, dict) or not isinstance(advisory.get('state'), str):
            raise ValueError('advisory response has no state')
        return self.advisory_snapshot(advisory), new_etag

    # ---- one PR ------------------------------------------------------
    @staticmethod
    def login(node):
        author = node.get('author') if isinstance(node, dict) else None
        return (author or {}).get('login') or 'ghost'

    def comment_event(self, comments, seen, me):
        """'N comments by a, b' for comments not seen and not ours, else None."""
        mine = me.lower()
        authors = []
        for c in comments:
            who = self.login(c)
            if c['id'] not in seen and who.lower() != mine and clean(who) not in authors:
                authors.append(clean(who))
        total = len([c for c in comments if c['id'] not in seen and self.login(c).lower() != mine])
        if not total:
            return None
        return '%d comment%s by %s' % (total, '' if total == 1 else 's', ', '.join(authors[:5]))

    @staticmethod
    def failed_checks(pr):
        rollup = pr.get('statusCheckRollup') or {}
        if rollup.get('state') not in FAILED_STATES:
            return None
        names = set()
        for node in ((rollup.get('contexts') or {}).get('nodes')) or []:
            if node.get('__typename') == 'CheckRun' and node.get('conclusion') in FAILED_CONCLUSIONS:
                names.add(clean(node.get('name')))
            elif node.get('__typename') == 'StatusContext' and node.get('state') in FAILED_STATES:
                names.add(clean(node.get('context')))
        names.discard('')
        return sorted(names) or ['unknown check']

    def examine(self, entry, pr, me):
        """Return (events, delta) for a fetched PR; delta is applied to the entry after a ping."""
        comments = [n for n in ((pr.get('comments') or {}).get('nodes')) or [] if n]
        reviews = [n for n in ((pr.get('reviews') or {}).get('nodes')) or [] if n and n.get('state') != 'PENDING']
        sha = str(pr.get('headRefOid') or '')[:40]
        failed = self.failed_checks(pr) if pr.get('state') == 'OPEN' else None
        ci_key = '%s:%s' % (sha, ','.join(failed)) if failed else None
        delta = {'comments': [c['id'] for c in comments], 'reviews': [r['id'] for r in reviews],
                 'ci': ci_key, 'closed': pr.get('state') in ('MERGED', 'CLOSED')}
        if not entry.get('baselined'):
            return None, delta
        events = []
        mine = me.lower()
        seen_r = set(entry.get('seen_reviews', []))
        said = self.comment_event(comments, set(entry.get('seen_comments', [])), me)
        if said:
            events.append(said)
        for r in reviews:
            who = self.login(r)
            if r['id'] not in seen_r and who.lower() != mine:
                events.append('review %s by %s' % (clean(r.get('state')), clean(who)))
        if ci_key and ci_key not in entry.get('ci_pinged', []):
            names = failed[:5] + (['+%d more' % (len(failed) - 5)] if len(failed) > 5 else [])
            events.append('CI failing on %s: %s' % (sha[:7], ', '.join(names)))
        if pr.get('merged') or pr.get('state') == 'MERGED':
            events.append('merged')
        elif pr.get('state') == 'CLOSED':
            events.append('closed without merge')
        return events, delta

    def examine_issue(self, entry, issue, me):
        """Return (events, delta) for a fetched issue (same shape as examine)."""
        comments = [n for n in ((issue.get('comments') or {}).get('nodes')) or [] if n]
        reopens = [n['id'] for n in ((issue.get('timelineItems') or {}).get('nodes')) or [] if n and n.get('id')]
        closed = issue.get('state') == 'CLOSED'
        delta = {'comments': [c['id'] for c in comments], 'reopens': reopens, 'closed': closed}
        if not entry.get('baselined'):
            return None, delta
        events = []
        said = self.comment_event(comments, set(entry.get('seen_comments', [])), me)
        if said:
            events.append(said)
        if [i for i in reopens if i not in entry.get('seen_reopens', [])]:
            events.append('reopened')
        if closed:
            reason = CLOSE_REASONS.get(issue.get('stateReason'))
            events.append('closed as ' + reason if reason else 'closed')
        return events, delta

    def examine_discussion(self, entry, discussion, me):
        """Return (events, delta) for a fetched GitHub Discussion (top-level comments + nested replies)."""
        all_comments = []
        seen_in_fetch = set()
        for c in ((discussion.get('comments') or {}).get('nodes')) or []:
            if isinstance(c, dict) and c.get('id') and c['id'] not in seen_in_fetch:
                seen_in_fetch.add(c['id'])
                all_comments.append(c)
            for rep in (((c or {}).get('replies') or {}).get('nodes')) or []:
                if isinstance(rep, dict) and rep.get('id') and rep['id'] not in seen_in_fetch:
                    seen_in_fetch.add(rep['id'])
                    all_comments.append(rep)
        answered = bool(discussion.get('isAnswered') or discussion.get('answerChosenAt'))
        closed = bool(discussion.get('closed'))
        delta = {'comments': [c['id'] for c in all_comments], 'answered': answered, 'closed': closed}
        if not entry.get('baselined'):
            return None, delta
        events = []
        said = self.comment_event(all_comments, set(entry.get('seen_comments', [])), me)
        if said:
            events.append(said)
        if answered and not entry.get('answered'):
            events.append('marked answered')
        if closed:
            reason = DISCUSSION_CLOSE_REASONS.get(discussion.get('stateReason'))
            events.append('closed as ' + reason if reason else 'closed')
        return events, delta

    # ---- one advisory --------------------------------------------------
    @staticmethod
    def advisory_snapshot(advisory):
        def count(value):
            return len(value) if isinstance(value, list) else 0

        def stamp(value):
            return str(value)[:40] if value else None

        cve = advisory.get('cve_id')
        comments = advisory.get('comments')
        return {
            'state': clean(advisory.get('state')),
            'updated_at': stamp(advisory.get('updated_at')),
            'published_at': stamp(advisory.get('published_at')),
            'closed_at': stamp(advisory.get('closed_at')),
            'cve': (cve if isinstance(cve, str) and CVE.match(cve) else '?') if cve else None,
            'users': count(advisory.get('collaborating_users')),
            'teams': count(advisory.get('collaborating_teams')),
            'comments': comments if isinstance(comments, int) and not isinstance(comments, bool) else None,
        }

    @staticmethod
    def advisory_done(snap):
        return snap['state'] in DONE_ADVISORY_STATES or bool(snap['published_at'] or snap['closed_at'])

    def examine_advisory(self, entry, snap):
        """Return (events, delta) for a fetched advisory; delta is the new snapshot."""
        if not entry.get('baselined'):
            return None, snap
        old = entry.get('snap') or {}
        events = []
        if snap['state'] != old.get('state'):
            if snap['state'] in DONE_ADVISORY_STATES:
                events.append(snap['state'])
            else:
                events.append('state %s to %s' % (old.get('state') or '?', snap['state'] or '?'))
        elif snap['published_at'] and not old.get('published_at'):
            events.append('published')
        elif snap['closed_at'] and not old.get('closed_at'):
            events.append('closed')
        if snap['cve'] != old.get('cve'):
            if snap['cve'] and not old.get('cve'):
                events.append('CVE assigned ' + snap['cve'])
            elif snap['cve']:
                events.append('CVE changed to ' + snap['cve'])
            else:
                events.append('CVE removed')
        for field, word in (('users', 'users'), ('teams', 'teams')):
            if snap[field] != old.get(field):
                events.append('collaborating %s %s to %d' % (word, old.get(field, '?'), snap[field]))
        if snap['comments'] is not None and old.get('comments') is not None and snap['comments'] > old['comments']:
            events.append('%d new comment%s' % (snap['comments'] - old['comments'], '' if snap['comments'] - old['comments'] == 1 else 's'))
        if not events and snap['updated_at'] != old.get('updated_at'):
            day = (snap['updated_at'] or '')[:10]
            events.append('updated%s, see the advisory page' % (' ' + day if DATE.match(day) else ''))
        return events, snap

    @staticmethod
    def apply_advisory(entry, snap):
        entry['snap'] = snap
        entry['baselined'] = True
        if Watcher.advisory_done(snap):
            entry['active'] = False

    @staticmethod
    def apply(entry, delta):
        for key, ids in (('seen_comments', delta.get('comments')), ('seen_reviews', delta.get('reviews')),
                         ('seen_reopens', delta.get('reopens'))):
            if ids is None:
                continue
            # Preserve EVERY ID from the current snapshot (discussions can hold up to 630 IDs:
            # 30 comments x 21) plus bounded older IDs up to max(SEEN_CAP, len(current)).
            current = list(dict.fromkeys(ids))
            cur_set = set(current)
            older = [i for i in entry.get(key, []) if i not in cur_set]
            keep_old = max(SEEN_CAP - len(current), 0)
            entry[key] = (older[-keep_old:] if keep_old else []) + current
        if delta.get('ci'):
            pinged = list(entry.get('ci_pinged', []))
            if delta['ci'] not in pinged:
                pinged.append(delta['ci'])
            entry['ci_pinged'] = pinged[-CI_CAP:]
        if delta.get('answered'):
            entry['answered'] = True
        entry['baselined'] = True
        if delta['closed']:
            entry['active'] = False

    # ---- run ---------------------------------------------------------
    def run(self):
        if not self.dry:
            with self.locked():
                return self.check()
        return self.check()

    def account(self, state, key, failed, label, subject, *, backoff=True):
        """Count a fetch failure (or recovery) for `key`; ping after FAIL_FAILS_AFTER in a row, once.
        Records exponential backoff (`next_retry_at`) used in `--scheduled` mode to prevent retry storms
        unless `backoff=False` (e.g. a partial GraphQL response with healthy sibling items).
        Returns 1 for a failure."""
        fetch = state['fetch'].setdefault(key, {'fails': 0, 'alerted': False})
        if failed:
            fetch['fails'] += 1
            if backoff:
                if re.search(r'HTTP (403|404|429)\b', failed):
                    delay = min(RETRY_HARD_BASE_SECONDS * (2 ** min(fetch['fails'] - 1, 5)), RETRY_MAX_SECONDS)
                else:
                    delay = min(RETRY_BASE_SECONDS * (2 ** min(fetch['fails'] - 1, 6)), RETRY_MAX_SECONDS)
                if not self.dry:
                    fetch['next_retry_at'] = self.clock() + delay
            elif not self.dry:
                fetch.pop('next_retry_at', None)
            safe_subject = _sanitize_error_text(subject)
            safe_failed = _sanitize_error_text(failed)
            log_line(self.dir, 'fetch failed for %s (%d in a row): %s' % (safe_subject, fetch['fails'], safe_failed))
            print('%s: fetch failed for %s (%d in a row): %s' % (label, safe_subject, fetch['fails'], safe_failed), file=sys.stderr)
            if fetch['fails'] >= FAIL_FAILS_AFTER and not fetch['alerted'] and self.ping('%s: fetch failing for %s' % (label, subject)):
                fetch['alerted'] = True
            return 1
        fetch.pop('next_retry_at', None)
        if fetch['fails']:
            if not fetch['alerted'] or self.ping('%s: fetch recovered for %s' % (label, subject)):
                fetch['fails'], fetch['alerted'] = 0, False
        return 0

    def _in_backoff(self, state, key, now):
        if not self.scheduled:
            return False
        fetch = state['fetch'].get(key)
        return bool(isinstance(fetch, dict) and now < fetch.get('next_retry_at', 0))

    def check(self):
        state = self.load()
        synced = self.sync_watch_dir(state)
        now = self.clock()
        groups = {}
        for kind in ('prs', 'issues', 'discussions'):
            for key, entry in sorted(state[kind].items()):
                if entry.get('active', True):
                    groups.setdefault(entry['repo'], {'prs': [], 'issues': [], 'discussions': []})[kind].append(entry['number'])
        advisories = [(k, e) for k, e in sorted(state['advisories'].items()) if e.get('active', True)]
        if not groups and not advisories:
            if synced:
                self.save(state)
            self.info('nothing active to check')
            return 0
        active_groups = {r: g for r, g in groups.items() if not self._in_backoff(state, r, now)}
        me = self.whoami(state) if active_groups else ''
        errors = 0
        for repo, group in sorted(active_groups.items()):
            failed = None
            prs, issues, discussions = {}, {}, {}
            try:
                prs, issues, discussions = self.fetch_repo(repo, group['prs'], group['issues'], group['discussions'])
                missing = []
                if [n for n, pr in prs.items() if not isinstance(pr, dict)]:
                    missing.append('PR(s) not found: %s' % ','.join('#%d' % n for n, pr in prs.items() if not isinstance(pr, dict)))
                if [n for n, item in issues.items() if not isinstance(item, dict)]:
                    missing.append('issue(s) not found: %s' % ','.join('#%d' % n for n, item in issues.items() if not isinstance(item, dict)))
                if [n for n, disc in discussions.items() if not isinstance(disc, dict)]:
                    missing.append('discussion(s) not found: %s' % ','.join('#%d' % n for n, disc in discussions.items() if not isinstance(disc, dict)))
                if missing:
                    # A missing alias counts as the repo's fetch failure, but the items that did come back are still processed.
                    failed = 'ValueError: ' + '; '.join(missing)
            except (OSError, ValueError, RecursionError, OverflowError, subprocess.SubprocessError) as error:
                failed = '%s: %s' % (type(error).__name__, _sanitize_error_text(error))
                prs, issues, discussions = {}, {}, {}
            repo_label = 'prs' if group['prs'] else ('issues' if group['issues'] else 'discussions')
            has_good_sibling = (
                any(isinstance(v, dict) for v in prs.values())
                or any(isinstance(v, dict) for v in issues.values())
                or any(isinstance(v, dict) for v in discussions.values())
            )
            errors += self.account(state, repo, failed, repo_label, repo, backoff=not has_good_sibling)
            # Good aliases are processed even when a sibling alias was missing.
            for number in group['prs']:
                pr = prs.get(number)
                if isinstance(pr, dict):
                    self.one(state, repo, number, pr, me)
            for number in group['issues']:
                issue = issues.get(number)
                if isinstance(issue, dict):
                    self.one_issue(state, repo, number, issue, me)
            for number in group['discussions']:
                disc = discussions.get(number)
                if isinstance(disc, dict):
                    self.one_discussion(state, repo, number, disc, me)
            self.save(state)
        for key, entry in advisories:
            fetch_key = 'advisory:' + key
            if self._in_backoff(state, fetch_key, now):
                continue
            repo, ghsa = entry['repo'], entry['ghsa']
            failed, snap, new_etag = None, None, None
            try:
                if not SLUG.match(repo) or not GHSA.match(ghsa):
                    raise ValueError('bad advisory entry in the state file')
                snap, new_etag = self.fetch_advisory(repo, ghsa, etag=entry.get('etag'))
            except (OSError, ValueError, RecursionError, OverflowError, subprocess.SubprocessError) as error:
                failed = '%s: %s' % (type(error).__name__, _sanitize_error_text(error) if isinstance(error, ValueError) else '')
            errors += self.account(state, fetch_key, failed, 'advisory', '%s %s' % (repo, ghsa))
            if failed is None:
                if snap is not None:
                    if self.one_advisory(entry, repo, ghsa, snap) and new_etag and not self.dry:
                        entry['etag'] = new_etag
                else:
                    if new_etag and not self.dry:
                        entry['etag'] = new_etag
                    self.info('https://github.com/%s/security/advisories/%s no news (304)' % (repo, ghsa), 'advisories')
        self.save(state)
        return 1 if errors else 0

    def deliver(self, kind, url, entry, events, delta, apply, note=''):
        """Baseline silently, or ping the events and advance the entry only after the ping succeeds.
        Returns True if state was applied (or no ping was needed), False if the ping failed."""
        if events is None:
            self.info('%s baseline recorded%s (silent)' % (url, note), kind)
            if not self.dry:
                apply(entry, delta)
            return True
        if not events:
            self.info('%s no news' % url, kind)
            if not self.dry:
                apply(entry, delta)
            return True
        message = ('%s: %s %s' % (LABEL[kind], url, '; '.join(events)))[:400]
        if self.ping(message):
            if not self.dry:
                apply(entry, delta)
            return True
        print('%s: ping failed for %s; will retry next run' % (LABEL[kind], url), file=sys.stderr)
        return False

    def one(self, state, repo, number, pr, me):
        entry = state['prs']['%s#%d' % (repo, number)]
        url = 'https://github.com/%s/pull/%d' % (repo, number)
        events, delta = self.examine(entry, pr, me)
        note = ', already ' + clean(pr.get('state')).lower() if delta['closed'] else ''
        self.deliver('prs', url, entry, events, delta, self.apply, note)

    def one_issue(self, state, repo, number, issue, me):
        entry = state['issues']['%s#%d' % (repo, number)]
        url = 'https://github.com/%s/issues/%d' % (repo, number)
        events, delta = self.examine_issue(entry, issue, me)
        note = ', already closed' if delta['closed'] else ''
        self.deliver('issues', url, entry, events, delta, self.apply, note)

    def one_discussion(self, state, repo, number, discussion, me):
        entry = state['discussions']['%s#%d' % (repo, number)]
        url = 'https://github.com/%s/discussions/%d' % (repo, number)
        events, delta = self.examine_discussion(entry, discussion, me)
        note = ', already closed' if delta['closed'] else ''
        self.deliver('discussions', url, entry, events, delta, self.apply, note)

    def one_advisory(self, entry, repo, ghsa, snap):
        url = 'https://github.com/%s/security/advisories/%s' % (repo, ghsa)
        events, delta = self.examine_advisory(entry, snap)
        note = ', already ' + snap['state'] if self.advisory_done(snap) else ''
        return self.deliver('advisories', url, entry, events, delta, self.apply_advisory, note)

    # ---- add-time kind check ------------------------------------------
    def verify_kind(self, repo, numbers, want):
        """Refuse numbers that do not exist or are the other kind (an issue for `prs add`, a PR for
        `issues add`). One GraphQL call; raises ValueError with a clear message."""
        try:
            repository = self.graphql_repository(repo, ''.join(QUERY_KIND % {'n': n} for n in numbers))
        except (OSError, OverflowError, subprocess.SubprocessError) as error:
            raise ValueError('cannot check %s with GitHub (%s)' % (repo, type(error).__name__))
        problems = []
        for n in numbers:
            node = repository.get('x%d' % n)
            found = node.get('__typename') if isinstance(node, dict) else None
            if found is None:
                problems.append('%s#%d does not exist' % (repo, n))
            elif found != want:
                other = 'a pull request' if found == 'PullRequest' else 'an issue'
                problems.append('%s#%d is %s, not %s; use `fleet-watch %s add`' % (
                    repo, n, other, 'a pull request' if want == 'PullRequest' else 'an issue',
                    'prs' if found == 'PullRequest' else 'issues'))
        if problems:
            raise ValueError('; '.join(problems))

    def verify_discussions(self, repo, numbers):
        """Refuse discussion numbers that do not exist in `repo`. One GraphQL call."""
        try:
            repository = self.graphql_repository(repo, ''.join(QUERY_DISCUSSION_KIND % {'n': n} for n in numbers))
        except (OSError, OverflowError, subprocess.SubprocessError) as error:
            raise ValueError('cannot check %s with GitHub (%s)' % (repo, type(error).__name__))
        problems = []
        for n in numbers:
            node = repository.get('d%d' % n)
            found = node.get('__typename') if isinstance(node, dict) else None
            if found != 'Discussion':
                problems.append('%s discussion #%d does not exist' % (repo, n))
        if problems:
            raise ValueError('; '.join(problems))


# ---- list management ---------------------------------------------------
def parse_targets(kind, repo, targets):
    if not isinstance(repo, str) or not SLUG.match(repo):
        raise ValueError('repo must be OWNER/REPO, got %r' % clean(repo))
    out = []
    for text in targets:
        if kind == 'advisories':
            if not GHSA.match(text):
                raise ValueError('advisory id must look like GHSA-xxxx-xxxx-xxxx, got %r' % clean(text))
            out.append(text)
        else:
            if not re.fullmatch(r'[1-9][0-9]{0,8}', text):
                word = {'prs': 'PR', 'issues': 'issue', 'discussions': 'discussion'}[kind]
                raise ValueError('%s number must be a positive integer, got %r' % (word, clean(text)))
            out.append(int(text))
    return out


def item_key(repo, target):
    return '%s#%s' % (repo, target)


def new_entry(kind, repo, target):
    if kind == 'prs':
        return {'repo': repo, 'number': target, 'active': True, 'baselined': False,
                'seen_comments': [], 'seen_reviews': [], 'ci_pinged': []}
    if kind == 'issues':
        return {'repo': repo, 'number': target, 'active': True, 'baselined': False,
                'seen_comments': [], 'seen_reopens': []}
    if kind == 'discussions':
        return {'repo': repo, 'number': target, 'active': True, 'baselined': False,
                'seen_comments': [], 'answered': False}
    return {'repo': repo, 'ghsa': target, 'active': True, 'baselined': False}


def command_add(watcher, kind, repo, targets):
    items = parse_targets(kind, repo, targets)
    label = LABEL[kind]
    with watcher.locked():
        state = watcher.load()
        todo = []
        for target in items:
            old = state[kind].get(item_key(repo, target))
            if old and old.get('active', True):
                print('%s: %s already watched' % (label, item_key(repo, target)))
            elif target not in todo:
                todo.append(target)
        if kind in ('prs', 'issues') and todo:
            watcher.verify_kind(repo, todo, 'PullRequest' if kind == 'prs' else 'Issue')
        elif kind == 'discussions' and todo:
            watcher.verify_discussions(repo, todo)
        for target in todo:
            state[kind][item_key(repo, target)] = new_entry(kind, repo, target)
            print('%s: watching %s (baseline on the next check)' % (label, item_key(repo, target)))
        watcher.save(state)
    return 0


def command_rm(watcher, kind, repo, targets):
    items = parse_targets(kind, repo, targets)
    label = LABEL[kind]
    with watcher.locked():
        declared = {}
        for fname, dk, drepo, dtarget in watcher.read_watch_dir(warn=False):
            if dk == kind:
                declared.setdefault(item_key(drepo, dtarget), []).append(fname)
        blocked = [
            '%s is still declared in watch.d/%s' % (item_key(repo, t), clean(declared[item_key(repo, t)][0]))
            for t in items if item_key(repo, t) in declared
        ]
        if blocked:
            raise ValueError('; '.join(blocked) + ' — remove or edit the watch.d file first, then run rm')
        state = watcher.load()
        for target in items:
            key = item_key(repo, target)
            if state[kind].pop(key, None) is None:
                print('%s: %s was not watched' % (label, key))
            else:
                print('%s: removed %s' % (label, key))
            if kind == 'advisories':
                state['fetch'].pop('advisory:' + key, None)
        if not any(e['repo'] == repo for k in ('prs', 'issues', 'discussions') for e in state[k].values()):
            state['fetch'].pop(repo, None)
        watcher.save(state)
    return 0


def command_ls(watcher, kind):
    state = watcher.load()
    watcher.sync_watch_dir(state)
    if not state[kind]:
        print('%s: nothing watched' % LABEL[kind])
    for key, entry in sorted(state[kind].items()):
        print('%s %s %s' % (key, 'active' if entry.get('active', True) else 'inactive',
                            'baselined' if entry.get('baselined') else 'new'))
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--state-dir', default=None)
    parser.add_argument('--kind', choices=KINDS, default='prs', help=argparse.SUPPRESS)
    parser.add_argument('--scheduled', action='store_true', help=argparse.SUPPRESS)
    sub = parser.add_subparsers(dest='cmd')
    for name in ('add', 'rm'):
        p = sub.add_parser(name)
        p.add_argument('repo')
        p.add_argument('targets', nargs='+', help='PR or issue numbers, or GHSA ids')
    sub.add_parser('ls')
    check = sub.add_parser('check')
    check.add_argument('--dry-run', action='store_true', help='read GitHub, print would-be pings, write and send nothing')
    state_dir = None
    kind = 'prs'
    dry_run = False
    try:
        args = parser.parse_args(argv)
        kind = args.kind
        dry_run = getattr(args, 'dry_run', False)
        cmd = args.cmd or 'check'
        if args.state_dir is None:
            state_dir = str(_safe_home() / '.local' / 'state' / 'fleet-watch')
        else:
            if not args.state_dir or _has_forbidden_path_chars(args.state_dir):
                raise ValueError('invalid --state-dir')
            state_dir = args.state_dir
        watcher = Watcher(state_dir, dry=dry_run, quiet=args.scheduled, scheduled=args.scheduled)
        if cmd == 'add':
            return command_add(watcher, args.kind, args.repo, args.targets)
        if cmd == 'rm':
            return command_rm(watcher, args.kind, args.repo, args.targets)
        if cmd == 'ls':
            return command_ls(watcher, args.kind)
        return watcher.run()
    except KeyboardInterrupt:
        print('%s: interrupted' % LABEL[kind], file=sys.stderr)
        return 130
    except (OSError, ValueError, TypeError, KeyError, RecursionError, OverflowError, subprocess.SubprocessError) as error:
        safe_err = _sanitize_error_text(error)
        print('%s: %s: %s' % (LABEL[kind], type(error).__name__, safe_err), file=sys.stderr)
        if state_dir and not dry_run:
            log_line(state_dir, 'run failed: %s: %s' % (type(error).__name__, safe_err))
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
