#!/usr/bin/env python3
"""Registry-driven upstream release alerts. No models; GitHub issues are append-only."""
import argparse
import datetime as dt
import fcntl
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
from urllib.parse import quote

CENTRAL = 'djbclark/upstream-releases'
SLUG = re.compile(r'[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+\Z')
TAG = re.compile(r'[A-Za-z0-9][A-Za-z0-9._+/-]{0,180}\Z')
VERSION = re.compile(r'[A-Za-z0-9][A-Za-z0-9.+_-]{0,100}\Z')
ETAG_SAFE = re.compile(r'[\x21-\x7e ]{1,256}\Z')
RETRY_BASE_SECONDS = 300
RETRY_MAX_SECONDS = 21600
BUDGET_HOLD_DEFAULT_SECONDS = 1800
BUDGET_HOLD_MAX_SECONDS = 3600


class BudgetExceededError(ValueError):
    """Raised when GitHub REST quota reserve or per-run call cap is reached."""


def command(argv, env=None):
    return subprocess.run(argv, capture_output=True, text=True, check=True, timeout=30, env=env).stdout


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
        data = json.loads(Path(path).read_text())
        assert type(data['schema_version']) is int and data['schema_version'] == 1
        assert isinstance(data['owners'], dict) and set(data['owners']) == {'djbclark', 'djbcsipb', 'frdminc'}
        assert isinstance(data['generated_at'], str) and data['generated_at'].endswith('Z')
        assert isinstance(data['components'], list)
        for owner, coverage in data['owners'].items():
            assert re.fullmatch(r'[A-Za-z0-9-]+', owner)
            assert type(coverage['complete']) is bool
            assert coverage['scope'] == 'credential-visible'
        ids = set()
        for row in data['components']:
            assert isinstance(row['id'], str) and row['id']
            assert type(row['private']) is bool
            assert isinstance(row['catalog_ids'], list) and all(isinstance(c, str) for c in row['catalog_ids'])
            assert row['upstream'] == 'https://github.com/' + row['upstream_repo']
            assert row['fork'] == 'https://github.com/' + row['fork_repo']
            assert SLUG.fullmatch(row['upstream_repo']) and SLUG.fullmatch(row['fork_repo'])
            assert row['fork_repo'].split('/')[0] in data['owners']
            assert type(row['watch_releases']) is bool
            assert row['base_tag'] is None or TAG.fullmatch(row['base_tag'])
            assert row['id'] not in ids, 'duplicate component id'
            ids.add(row['id'])
            if row.get('installed_version') is not None:
                assert VERSION.fullmatch(row['installed_version'])
        return data
    except (OSError, ValueError, KeyError, TypeError, AssertionError) as error:
        raise ValueError('missing, malformed or unsupported registry (schema_version must be 1)') from error


def save(path, data):
    with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as stream:
        os.chmod(stream.name, 0o600)
        json.dump(data, stream)
        stream.flush()
        os.fsync(stream.fileno())
        temporary = stream.name
    os.replace(temporary, path)


def stamp(now):
    return dt.datetime.fromtimestamp(now, dt.timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')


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
        self.ping = ping or (lambda text: command([str(Path.home()/'.local/bin/hermes-ping'), text]))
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
            quota = json.loads(self.transport(['api', 'rate_limit']))
            core = quota['resources']['core']
            self.remaining = core['remaining']
            reset = core.get('reset')
            self.reset_at = int(reset) if isinstance(reset, (int, float)) else None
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
            batch = json.loads(self.gh(['api', path + ('&' if '?' in path else '?') + f'page={page}']))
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
            try:
                self.remaining = int(headers['x-ratelimit-remaining'])
            except ValueError:
                pass
        if 'x-ratelimit-reset' in headers:
            try:
                self.reset_at = int(headers['x-ratelimit-reset'])
            except ValueError:
                pass
        new_etag = headers.get('etag')
        if not (isinstance(new_etag, str) and ETAG_SAFE.fullmatch(new_etag)):
            new_etag = etag if status == 304 else None
        if status == 304:
            # 304 Not Modified does not consume GitHub REST core quota.
            self.calls = max(0, self.calls - 1)
            if 'x-ratelimit-remaining' not in headers and self.remaining is not None:
                self.remaining += 1
            return None, new_etag
        batch = json.loads(body)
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
            print(f'upstream-release: {repo}: skipped {skipped_tags} non-conforming tag(s)', file=sys.stderr)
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
                    if row.get('draft'):
                        continue
                    tag = row['tag_name']
                    if not isinstance(tag, str) or not TAG.fullmatch(tag):
                        skipped_releases += 1
                        continue
                    published = row['published_at']
                    parsed = dt.datetime.fromisoformat(published.replace('Z', '+00:00'))
                    if parsed.tzinfo is None:
                        raise ValueError('release timestamp lacks timezone')
                    result[tag] = {'published': parsed.astimezone(dt.timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z'),
                                   'beta': bool(row['prerelease']) or bool(re.search(r'-(beta|rc|alpha)(?:[.\d-]|$)', tag, re.I)),
                                   'url': f'https://github.com/{repo}/releases/tag/{quote(tag, safe="")}' }
                if skipped_releases:
                    print(f'upstream-release: {repo}: skipped {skipped_releases} non-conforming release tag(s)', file=sys.stderr)
        return result, new_etag

    def issue(self, row, tag, event, dry, siblings=()):
        repo = row['upstream_repo']
        if event['published'] is None:
            # Annotated tags carry their tagger date; lightweight tags expose only
            # the commit date (GitHub does not expose their publication time).
            ref = json.loads(self.gh(['api', f'repos/{repo}/git/ref/tags/{quote(tag, safe="")}']))
            if ref['object']['type'] == 'tag':
                obj = json.loads(self.gh(['api', f'repos/{repo}/git/tags/{ref["object"]["sha"]}']))
                published = obj['tagger']['date']
            else:
                commit = json.loads(self.gh(['api', f'repos/{repo}/commits/{quote(tag, safe="")}']))
                published = commit['commit']['committer']['date']
            date = dt.datetime.fromisoformat(published.replace('Z', '+00:00'))
            if date.tzinfo is None:
                raise ValueError('tag commit timestamp lacks timezone')
            event['published'] = date.astimezone(dt.timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')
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
            print(json.dumps({'title': title, 'labels': labels, 'body': body}))
            return None, False
        if self.label_cache is None:
            self.label_cache = {r['name'] for r in self.api(f'repos/{CENTRAL}/labels?per_page=100')}
        existing = self.label_cache
        for label in labels:
            if label not in existing:
                self.gh(['label', 'create', label, '--repo', CENTRAL, '--color', 'D93F0B'])
                existing.add(label)
        with tempfile.NamedTemporaryFile(mode='w', suffix='.txt') as stream:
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
        if Path(registry_path).exists():
            return self.run(registry_path, state_path)
        path = Path(state_path).with_name('upstream-release-missing-registry.json')
        message = 'upstream-release: production registry is missing; generate fork inventory'
        try:
            path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with path.with_suffix('.lock').open('a') as lock:
                fcntl.flock(lock, fcntl.LOCK_EX)
                now = self.clock()
                previous = json.loads(path.read_text()) if path.exists() else {}
                if now - previous.get('last_notice_at', float('-inf')) < 86400:
                    return
                # Record the attempt first: a failed/uncertain ping must not spam.
                save(path, {'last_notice_at': now})
            print('WARNING: ' + message, file=sys.stderr)
            try:
                self.ping(message)
            except (OSError, subprocess.SubprocessError):
                pass
        except (OSError, ValueError, TypeError):
            # Keep other scheduled profiles running even if the notice store fails.
            print('WARNING: ' + message + '; daily notice state unavailable', file=sys.stderr)

    def run(self, registry_path, state_path, dry=False, force=False, interval=3600):
        data = registry(registry_path)  # Validate before any state/lock writes.
        self.remaining = None
        self.reset_at = None
        self.calls = 0
        self.issue_cache = self.label_cache = None
        warning = [owner for owner, c in data['owners'].items() if not c['complete']]
        if warning:
            text = 'coverage incomplete (credential-visible): ' + ', '.join(warning)
            print('WARNING: ' + text)
            # Partial inventory must never change prior state or open alerts.
            if not dry:
                try:
                    self.ping('upstream-release: ' + text)
                except (OSError, subprocess.SubprocessError):
                    pass
            return
        print('coverage: complete (credential-visible only)')
        path = Path(state_path)
        if dry:
            return self.check(data, path, dry, force, interval)
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with path.with_suffix('.lock').open('a') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            return self.check(data, path, dry, force, interval)

    def check(self, data, path, dry, force, interval):
        state = json.loads(path.read_text()) if path.exists() else {'upstreams': {}}
        state.setdefault('upstreams', {})
        retry_map = state.setdefault('retry', {})
        now = self.clock()
        if not force and now < state.get('budget_hold_until', 0):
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
            if previous and not force and now - previous.get('checked_at', 0) < interval:
                continue
            retry_info = retry_map.get(repo)
            if retry_info and not force and now < retry_info.get('next_retry_at', 0):
                continue
            try:
                events, new_etag = self.snapshot(repo, now, previous=previous, private=bool(row.get('private')))
                if previous is None:
                    print(f'{repo}: baseline {len(events)} tags; no issues')
                    if not dry:
                        entry = {'baseline_at': stamp(now), 'seen': sorted(events), 'issues': {}, 'checked_at': now}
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
                        opened.append(f'{repo} {tag} {url}')
                if not dry:
                    previous['checked_at'] = now
                    if new_etag:
                        previous['releases_etag'] = new_etag
                    retry_map.pop(repo, None)
                    save(path, state)
            except BudgetExceededError as error:
                errors.append(f'{repo}: {type(error).__name__} (budget held; pausing sweep)')
                if not dry:
                    if self.reset_at and self.reset_at > now:
                        hold_s = min(max(self.reset_at - now + 30, RETRY_BASE_SECONDS), BUDGET_HOLD_MAX_SECONDS)
                    else:
                        hold_s = BUDGET_HOLD_DEFAULT_SECONDS
                    state['budget_hold_until'] = now + hold_s
                    save(path, state)
                break
            except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError) as error:
                fails = int(retry_map.get(repo, {}).get('fails', 0)) + 1
                delay = min(RETRY_BASE_SECONDS * (2 ** min(fails - 1, 6)), RETRY_MAX_SECONDS)
                if not dry:
                    retry_map[repo] = {'fails': fails, 'next_retry_at': now + delay, 'last_error': type(error).__name__}
                    save(path, state)
                errors.append(f'{repo}: {type(error).__name__} (fetch/create failed; backoff {delay}s)')
        if not dry:
            if not errors:
                state.pop('budget_hold_until', None)
            state['last_run'] = stamp(now)
            save(path, state)
        if opened:
            try:
                self.ping('upstream-release: ' + '; '.join(opened))
            except (OSError, subprocess.SubprocessError):
                print('WARNING: hermes-ping failed; issues remain recorded', file=sys.stderr)
        if errors:
            raise ValueError('; '.join(errors))



def paseo_status(registry_path, state_path):
    """Read-only terminal status; never launches the app or calls a model."""
    data = registry(registry_path)
    row = next((r for r in data['components'] if r['upstream_repo'].lower() == 'getpaseo/paseo'), None)
    if row is None:
        raise ValueError('registry has no paseo row')
    tags = Watcher().list_tags(row['upstream_repo'])
    versions = []
    for name in tags:
        match = re.fullmatch(r'v?(\d+)\.(\d+)\.(\d+)(?:-(alpha|beta|rc)[.-]?(\d+)?)?(?:\+.*)?', name)
        if match:
            major, minor, patch, pre, number = match.groups()
            key = (int(major), int(minor), int(patch), {None: 3, 'rc': 2, 'beta': 1, 'alpha': 0}[pre], int(number or 0))
            versions.append((key, name))
    newest = max(versions)[1] if versions else 'unknown'
    base = command(['git', '-C', str(Path.home()/'src/paseo-beta2-local-wt'),
                    'describe', '--tags', '--abbrev=0', '--match', 'v*']).strip()
    installed = Watcher.app_version(row)
    issues = json.loads(command(['gh', 'issue', 'list', '--repo', CENTRAL, '--label', 'radar',
                                 '--state', 'open', '--limit', '1000', '--json', 'number,title,url']))
    titles = [i['title'] for i in issues if i['title'].startswith('[radar][urgent] Upstream getpaseo/paseo release ')]
    state = json.loads(Path(state_path).read_text()) if Path(state_path).exists() else {}
    print(json.dumps({'upstream_tag': newest, 'fork_base_tag': base, 'installed_version': installed,
                      'installed_matches_base': installed == base.lstrip('v'),
                      'last_watcher_run': state.get('last_run', 'never'),
                      'open_alert_count': len(titles), 'open_alert_titles': titles}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--registry', default=None)
    parser.add_argument('--scheduled', action='store_true', help=argparse.SUPPRESS)
    parser.add_argument('--state', default=str(Path.home()/'.local/state/fleet-watch/upstream-release.json'))
    parser.add_argument('--status', action='store_true', help='read-only Paseo terminal status')
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--once', action='store_true', help='force an immediate single check, bypassing cache interval')
    parser.add_argument('--interval', type=int, default=3600)
    args = parser.parse_args()
    explicit_registry = args.registry is not None
    args.registry = args.registry or str(Path.home()/'.local/state/djbclark-ade/forks/registry.json')
    try:
        if args.scheduled and not explicit_registry and not args.dry_run and not args.status:
            Watcher().scheduled(args.registry, args.state)
        elif args.status:
            paseo_status(args.registry, args.state)
        else:
            Watcher().run(args.registry, args.state, args.dry_run, args.once, args.interval)
        return 0
    except (OSError, ValueError, TypeError, KeyError, subprocess.SubprocessError) as error:
        print(f'upstream-release: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
