"""Offline release radar checks. No GitHub writes, network or real notification."""
from __future__ import annotations

import importlib.util
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

import pytest

SPEC = importlib.util.spec_from_file_location('radar', Path(__file__).resolve().parents[1]/'bin/fleet_watch_upstream_release.py')
m = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(m)


class Fake:
    def __init__(self):
        self.tags = ['v1']; self.releases = []; self.issues = []; self.created = []; self.labels = []
        self.fail_create = False; self.fail_tags = False
    def __call__(self, args):
        if args[0] == 'api':
            path = args[1]
            if path == 'rate_limit':
                return json.dumps({'resources': {'core': {'remaining': 5000}}})
            if '/tags?' in path:
                if self.fail_tags:
                    raise ValueError('fetch failed')
                rows = [{'name': t} for t in self.tags]
            elif '/releases?' in path:
                rows = self.releases
            elif '/issues?' in path:
                rows = self.issues
            elif '/git/ref/tags/' in path:
                return json.dumps({'object': {'type': 'commit', 'sha': 'abc'}})
            elif '/git/tags/' in path:
                return json.dumps({'tagger': {'date': '2026-11-18T09:00:00Z'}})
            elif '/commits/' in path:
                return json.dumps({'commit': {'committer': {'date': '2026-11-18T10:00:00Z'}}})
            else:
                rows = [{'name': label} for label in self.labels]
            return json.dumps(rows)
        if args[:2] == ['label', 'create']:
            self.labels.append(args[2]); return ''
        if self.fail_create:
            raise ValueError('create failed')
        title = args[args.index('--title')+1]
        body = Path(args[args.index('--body-file')+1]).read_text()
        labels = [args[i+1] for i, arg in enumerate(args) if arg == '--label']
        url = f'https://github.com/djbclark/upstream-releases/issues/{len(self.issues)+1}'
        self.issues.append({'title': title, 'html_url': url, 'state': 'closed'})
        self.created.append((title, body, labels))
        return url


@pytest.fixture
def setup(tmp_path):
    reg = tmp_path/'registry.json'; state = tmp_path/'state.json'
    data = {'schema_version': 1, 'generated_at': '2026-11-18T00:00:00Z',
            'owners': {o: {'complete': True, 'scope': 'credential-visible', 'error': None} for o in ('djbclark', 'djbcsipb', 'frdminc')},
            'components': [{'upstream_repo': 'getpaseo/paseo', 'fork_repo': 'djbclark/paseo',
                            'base_tag': None, 'watch_releases': True}]}
    for row in data['components']:
        row.update(id='paseo', private=False, catalog_ids=['paseo'], upstream='https://github.com/'+row['upstream_repo'], fork='https://github.com/'+row['fork_repo'])
    reg.write_text(json.dumps(data)); fake = Fake(); pings = []
    watcher = m.Watcher(fake, lambda: 1800000000, pings.append, lambda row: 'n/a')
    def run(dry=False):
        watcher.run(reg, state, dry=dry, force=True)
    return reg, state, data, fake, watcher, pings, run


def test_baseline_and_new_tag_exact_contract(setup):
    reg, state, data, fake, watcher, pings, run = setup
    run(); assert not fake.created and not pings
    assert json.loads(state.read_text())['upstreams']['getpaseo/paseo']['baseline_at']
    fake.tags.append('v2'); run(); run()
    assert len(fake.created) == 1 and len(pings) == 1
    title, body, labels = fake.created[0]
    assert title == '[radar][urgent] Upstream getpaseo/paseo release v2'
    assert labels == ['radar', 'urgent', 'upstream-release', 'fork:paseo']
    assert body == '\n'.join(['Upstream: getpaseo/paseo', 'Fork: djbclark/paseo', 'Tag: v2',
        'Release URL: https://github.com/getpaseo/paseo/releases/tag/v2',
        'Published (UTC): 2026-11-18T10:00:00Z', 'Kind: stable', 'Our fork base tag: unknown',
        'Installed app version: n/a', 'Action: review changelog; check whether our open upstream issues are fixed; fork needs rebase'])
    assert str(reg.parent) not in body and 'token' not in body


def test_shared_upstream_one_issue_all_fork_labels(setup):
    reg, state, data, fake, watcher, pings, run = setup
    def fork(owner, name, source, rid):
        return {'id': rid, 'private': False, 'catalog_ids': [], 'upstream_repo': 'getpaseo/paseo', 'fork_repo': f'{owner}/{name}',
                'upstream': 'https://github.com/getpaseo/paseo', 'fork': f'https://github.com/{owner}/{name}',
                'base_tag': None, 'watch_releases': True, 'upstream_source': source}
    data['components'] = [fork('frdminc', 'paseo-x', 'github-parent', 'b'), fork('djbclark', 'paseo-y', 'github-parent', 'c'),
                          fork('djbclark', 'paseo', 'curated', 'a'), fork('frdminc', 'paseo', 'github-parent', 'd')]
    reg.write_text(json.dumps(data))
    run(); fake.tags.append('v2'); run(); run()
    assert len(fake.created) == 1
    title, body, labels = fake.created[0]
    assert 'Fork: djbclark/paseo\n' in body
    assert labels == ['radar', 'urgent', 'upstream-release', 'fork:paseo', 'fork:paseo-y', 'fork:paseo-x']


def test_duplicate_component_id_rejected(setup):
    reg, state, data, fake, watcher, pings, run = setup
    data['components'].append(dict(data['components'][0]))
    reg.write_text(json.dumps(data))
    with pytest.raises(ValueError, match='registry'):
        run()


def test_crash_recovery_closed_title_prevents_duplicate(setup):
    reg, state, data, fake, watcher, pings, run = setup
    run(); before = state.read_bytes(); fake.tags.append('v2'); run()
    state.write_bytes(before); run()
    assert len(fake.created) == 1


def test_several_tags_beta_and_prerelease(setup):
    reg, state, data, fake, watcher, pings, run = setup
    run(); fake.tags += ['v2-beta.2', 'v2-rc.1', 'v2-alpha', 'v3']
    fake.releases = [{'tag_name': 'v3', 'prerelease': True, 'published_at': '2026-11-18T00:00:00Z'}]
    run(); assert len(fake.created) == 4 and len(pings) == 1
    assert all('Kind: beta' in body for _, body, _ in fake.created)


def test_partial_preserves_state_and_warns(setup, capsys):
    reg, state, data, fake, watcher, pings, run = setup
    run(); before = state.read_bytes(); fake.tags.append('v2')
    data['owners']['djbclark']['complete'] = False; reg.write_text(json.dumps(data)); run()
    assert state.read_bytes() == before and not fake.created
    assert 'coverage incomplete' in capsys.readouterr().out and 'coverage incomplete' in pings[-1]


@pytest.mark.parametrize('value', ['{', '{}', '{"schema_version":2}', '{"schema_version":true}'])
def test_bad_registry_unchanged(setup, value):
    reg, state, data, fake, watcher, pings, run = setup
    run(); before = state.read_bytes(); reg.write_text(value)
    with pytest.raises(ValueError, match='registry'):
        run()
    assert state.read_bytes() == before and not fake.created


def test_missing_registry_no_state(setup):
    reg, state, data, fake, watcher, pings, run = setup
    reg.unlink()
    with pytest.raises(ValueError): run()
    assert not state.exists()


def test_ping_failure_ignored_and_create_failure_retried(setup):
    reg, state, data, fake, watcher, pings, run = setup
    run(); fake.tags.append('v2'); fake.fail_create = True
    with pytest.raises(ValueError): run()
    assert 'v2' not in json.loads(state.read_text())['upstreams']['getpaseo/paseo']['seen']
    fake.fail_create = False
    def fail(text): raise subprocess.TimeoutExpired('ping', 1)
    watcher.ping = fail; run(); run(); assert len(fake.created) == 1


def test_dry_run_no_mutation_and_failed_fetch_no_baseline(setup, capsys):
    reg, state, data, fake, watcher, pings, run = setup
    fake.fail_tags = True
    with pytest.raises(ValueError): run()
    assert not json.loads(state.read_text())['upstreams']
    fake.fail_tags = False; run(); before = state.read_bytes(); fake.tags.append('v2')
    run(True)
    assert state.read_bytes() == before and not fake.created and not fake.labels
    assert '[radar][urgent]' in capsys.readouterr().out


def test_new_registry_repo_baselined_and_cache(setup):
    reg, state, data, fake, watcher, pings, run = setup
    run(); fake.tags.append('v2'); watcher.run(reg, state)
    assert not fake.created
    data['components'].append({'upstream_repo': 'other/project', 'fork_repo': 'djbclark/project', 'base_tag': None, 'watch_releases': True, 'id': 'project', 'private': False, 'catalog_ids': [], 'upstream': 'https://github.com/other/project', 'fork': 'https://github.com/djbclark/project'})
    reg.write_text(json.dumps(data)); watcher.run(reg, state)
    assert not fake.created and 'other/project' in json.loads(state.read_text())['upstreams']


def test_missing_owner_or_component_fields_hold(setup):
    reg, state, data, fake, watcher, pings, run = setup
    run(); before = state.read_bytes()
    del data['owners']['frdminc']; reg.write_text(json.dumps(data))
    with pytest.raises(ValueError): run()
    assert state.read_bytes() == before


def test_rate_reserve_holds_before_fetch(setup):
    reg, state, data, fake, watcher, pings, run = setup
    original = fake.__call__
    def limited(args):
        if args == ['api', 'rate_limit']:
            return json.dumps({'resources': {'core': {'remaining': 499}}})
        return original(args)
    watcher.transport = limited
    with pytest.raises(ValueError): run()
    assert not json.loads(state.read_text())['upstreams'] and not fake.created


def test_annotated_tag_uses_tagger_date(setup):
    reg, state, data, fake, watcher, pings, run = setup
    run(); fake.tags.append('v2')
    original = fake.__call__
    def annotated(args):
        if args[0] == 'api' and '/git/ref/tags/' in args[1]:
            return json.dumps({'object': {'type': 'tag', 'sha': 'abc'}})
        return original(args)
    watcher.transport = annotated; run()
    assert 'Published (UTC): 2026-11-18T09:00:00Z' in fake.created[0][1]


def test_paseo_status_semver_and_titles_only(setup, monkeypatch, capsys):
    reg, state, data, fake, watcher, pings, run = setup
    monkeypatch.setattr(m.Watcher, 'list_tags', lambda self, repo: ['v0.16.0', 'v0.17.0-beta.2', 'v0.17.0-beta.10'])
    monkeypatch.setattr(m.Watcher, 'app_version', staticmethod(lambda row: '0.16.0'))
    def cmd(argv):
        if argv[0] == 'git':
            assert argv[1] == '-C'
            return 'v0.16.0'
        assert argv[:3] == ['gh', 'issue', 'list']
        return json.dumps([{'title': '[radar][urgent] Upstream getpaseo/paseo release v2', 'body': 'UNTRUSTED BODY'}, {'title': 'other'}])
    monkeypatch.setattr(m, 'command', cmd)
    m.paseo_status(reg, state)
    result = json.loads(capsys.readouterr().out)
    assert result['upstream_tag'] == 'v0.17.0-beta.10'
    assert result['installed_matches_base'] is True
    assert result['open_alert_count'] == 1
    assert 'UNTRUSTED BODY' not in str(result)


def test_scheduled_missing_registry_daily_notice_only(setup, capsys):
    reg, state, data, fake, watcher, pings, run = setup
    reg.unlink()
    now = [1800000000]
    watcher.clock = lambda: now[0]
    watcher.scheduled(reg, state)
    assert len(pings) == 1 and 'registry is missing' in pings[0]
    assert capsys.readouterr().err.count('WARNING:') == 1
    assert not state.exists() and not fake.created
    watcher.scheduled(reg, state)
    now[0] += 86399
    watcher.scheduled(reg, state)
    assert len(pings) == 1 and not capsys.readouterr().err
    now[0] += 1
    watcher.scheduled(reg, state)
    assert len(pings) == 2 and capsys.readouterr().err.count('WARNING:') == 1


def test_scheduled_missing_registry_failed_ping_not_retried(setup, capsys):
    reg, state, data, fake, watcher, pings, run = setup
    reg.unlink()
    def fail(text):
        pings.append(text)
        raise subprocess.TimeoutExpired('ping', 1)
    watcher.ping = fail
    watcher.scheduled(reg, state)
    watcher.scheduled(reg, state)
    assert len(pings) == 1 and not state.exists()


@pytest.mark.parametrize('contents', [None, '{'])
def test_explicit_cli_missing_or_bad_registry_fails_unchanged(setup, monkeypatch, capsys, contents):
    reg, state, data, fake, watcher, pings, run = setup
    run(); before = state.read_bytes()
    if contents is None:
        reg.unlink()
    else:
        reg.write_text(contents)
    monkeypatch.setattr(m.sys, 'argv', ['upstream-release', '--registry', str(reg), '--state', str(state)])
    assert m.main() == 1
    assert 'registry' in capsys.readouterr().err
    assert state.read_bytes() == before


def test_scheduled_cli_missing_default_succeeds(setup, monkeypatch, capsys):
    reg, state, data, fake, watcher, pings, run = setup
    monkeypatch.setattr(m.Path, 'home', classmethod(lambda cls: reg.parent))
    monkeypatch.setattr(m, 'Watcher', lambda: watcher)
    monkeypatch.setattr(m.sys, 'argv', ['upstream-release', '--scheduled', '--state', str(state)])
    assert m.main() == 0
    assert len(pings) == 1 and 'registry is missing' in capsys.readouterr().err
    assert not state.exists()


def test_tick_runs_existing_profiles_before_nonfatal_release_check():
    script = (Path(__file__).resolve().parents[1]/'bin/fleet-watch').read_text()
    profiles = script.index('for p in $UPSTREAM_PROFILES; do upr_profile "$p" && upstream_watch check; done')
    release = script.index('"$REPO_ROOT/bin/fleet_watch_upstream_release.py" --scheduled')
    assert profiles < release
    assert '--scheduled || echo "upstream-release: check failed" >&2' in script


def test_ls_remote_zero_rest_steady_state_and_skips_nonconforming_tags(setup, capsys):
    reg, state, data, fake, watcher, pings, run = setup
    gh_calls = []
    def tracking_gh(args):
        gh_calls.append(args)
        return fake(args)
    tags = ['v1.0.0', '_gh-attach-assets', '__sso_probe__']
    w = m.Watcher(tracking_gh, lambda: 1800000000, pings.append, lambda row: 'n/a',
                  ls_remote=lambda repo: list(tags), include_headers=True)
    # Baseline: 0 REST calls, non-conforming tags skipped safely without aborting repo.
    w.run(reg, state, force=False)
    assert gh_calls == []
    saved = json.loads(state.read_text())['upstreams']['getpaseo/paseo']
    assert saved['seen'] == ['v1.0.0']
    assert 'skipped 2 non-conforming tag(s)' in capsys.readouterr().err
    # Steady-state hourly refresh with no new tags: still 0 REST calls.
    w.clock = lambda: 1800004000
    w.run(reg, state, force=False)
    assert gh_calls == []


def test_releases_page1_only_etag_and_304_free(setup):
    reg, state, data, fake, watcher, pings, run = setup
    tags = ['v1'] + [f'v-old-{i}' for i in range(99)]
    release_calls = []
    def header_gh(args):
        if args[:2] == ['api', 'rate_limit']:
            return json.dumps({'resources': {'core': {'remaining': 4000, 'reset': 1800003600}}})
        if args[0] == 'api' and any('/releases?' in a for a in args):
            release_calls.append(args)
            if '-H' in args and 'If-None-Match: W/"etag-1"' in args:
                # Real gh exits 1 on HTTP 304 Not Modified with headers on stdout and `gh: HTTP 304` on stderr.
                raise subprocess.CalledProcessError(
                    1, ['gh', *args],
                    output='HTTP/2.0 304 Not Modified\r\nETag: W/"etag-1"\r\nX-RateLimit-Remaining: 3999\r\n\r\n',
                    stderr='gh: HTTP 304\n',
                )
            # Return 100 items to verify we NEVER paginate to page=2.
            items = [{'tag_name': f'v-old-{i}', 'prerelease': False, 'published_at': '2026-11-18T00:00:00Z'} for i in range(99)]
            items.insert(0, {'tag_name': 'v2', 'prerelease': False, 'published_at': '2026-11-18T05:00:00Z'})
            return 'HTTP/2.0 200 OK\r\nETag: W/"etag-1"\r\nX-RateLimit-Remaining: 3999\r\n\r\n' + json.dumps(items)
        return fake(args)
    w = m.Watcher(header_gh, lambda: 1800000000, pings.append, lambda row: 'n/a',
                  ls_remote=lambda repo: list(tags), include_headers=True)
    w.run(reg, state, force=True)
    assert release_calls == []
    # New tag v2 triggers exactly ONE page=1 release fetch and saves ETag.
    tags.append('v2')
    w.run(reg, state, force=True)
    assert len(release_calls) == 1
    assert any('page=1' in a for a in release_calls[0])
    assert json.loads(state.read_text())['upstreams']['getpaseo/paseo']['releases_etag'] == 'W/"etag-1"'
    # Another tag v3 (lightweight, no new release) sends If-None-Match and handles real gh exit-1 304 cleanly.
    w.calls = 0
    w.remaining = 3999
    res_before_304 = w.fetch_releases_page1('getpaseo/paseo', etag='W/"etag-1"')
    assert res_before_304 == (None, 'W/"etag-1"')
    assert w.calls == 0 and w.remaining == 3999
    # Full end-to-end run with lightweight tag v3 + exit-1 304 advances seen, opens issue, and records no retry failure.
    tags.append('v3')
    w.run(reg, state, force=True)
    saved = json.loads(state.read_text())
    assert 'v3' in saved['upstreams']['getpaseo/paseo']['seen']
    assert 'getpaseo/paseo' not in saved.get('retry', {})
    assert len(fake.created) == 2


def test_per_repo_backoff_and_recovery(setup):
    reg, state, data, fake, watcher, pings, run = setup
    now = [1800000000]
    ls_calls = []
    should_fail = [True]
    def flaky_ls(repo):
        ls_calls.append(now[0])
        if should_fail[0]:
            raise subprocess.CalledProcessError(128, ['git', 'ls-remote'], stderr='fatal: network')
        return ['v1']
    w = m.Watcher(fake, lambda: now[0], pings.append, lambda row: 'n/a', ls_remote=flaky_ls)
    with pytest.raises(ValueError, match='backoff 300s'):
        w.run(reg, state, force=False)
    assert len(ls_calls) == 1
    saved = json.loads(state.read_text())
    assert saved['upstreams'] == {}
    assert saved['retry']['getpaseo/paseo']['fails'] == 1
    assert saved['retry']['getpaseo/paseo']['next_retry_at'] == 1800000300
    # 2 minutes later: inside backoff window -> 0 calls, no error!
    now[0] += 120
    w.run(reg, state, force=False)
    assert len(ls_calls) == 1
    # At +300s: retries and fails again -> backoff doubles to 600s.
    now[0] += 180
    with pytest.raises(ValueError, match='backoff 600s'):
        w.run(reg, state, force=False)
    assert len(ls_calls) == 2
    assert json.loads(state.read_text())['retry']['getpaseo/paseo']['next_retry_at'] == 1800000900
    # At +600s: recovers, baselines repo, clears retry entry.
    now[0] += 600
    should_fail[0] = False
    w.run(reg, state, force=False)
    assert len(ls_calls) == 3
    saved = json.loads(state.read_text())
    assert 'getpaseo/paseo' in saved['upstreams']
    assert 'getpaseo/paseo' not in saved.get('retry', {})


def test_budget_hold_stops_sweep_immediately_and_pauses_next_ticks(setup):
    reg, state, data, fake, watcher, pings, run = setup
    for idx in range(3):
        repo = f'org/repo{idx}'
        data['components'].append({
            'id': f'r{idx}', 'private': False, 'catalog_ids': [], 'upstream_repo': repo,
            'fork_repo': f'djbclark/repo{idx}', 'upstream': f'https://github.com/{repo}',
            'fork': f'https://github.com/djbclark/repo{idx}', 'base_tag': None, 'watch_releases': True,
        })
    reg.write_text(json.dumps(data))
    now = [1800000000]
    calls = []
    def low_quota_gh(args):
        calls.append(args)
        if args == ['api', 'rate_limit']:
            return json.dumps({'resources': {'core': {'remaining': 450, 'reset': now[0] + 1200}}})
        return fake(args)
    w = m.Watcher(low_quota_gh, lambda: now[0], pings.append, lambda row: 'n/a')
    with pytest.raises(ValueError, match='budget held'):
        w.run(reg, state, force=False)
    # Stopped on the FIRST repo instead of hammering all 4 repos.
    assert len(calls) == 1
    saved = json.loads(state.read_text())
    assert saved['budget_hold_until'] == now[0] + 1230
    # 5 minutes later: skipped completely with 0 API calls.
    now[0] += 300
    w.run(reg, state, force=False)
    assert len(calls) == 1


def test_parse_ls_remote_tags_and_local_git_repo(tmp_path):
    repo_dir = tmp_path / 'upstream.git'
    work_dir = tmp_path / 'work'
    subprocess.run(['git', 'init', '--bare', str(repo_dir)], check=True, capture_output=True)
    subprocess.run(['git', 'init', str(work_dir)], check=True, capture_output=True)
    env = dict(subprocess.os.environ, GIT_AUTHOR_NAME='t', GIT_AUTHOR_EMAIL='t@e',
               GIT_COMMITTER_NAME='t', GIT_COMMITTER_EMAIL='t@e')
    (work_dir / 'f').write_text('x')
    subprocess.run(['git', '-C', str(work_dir), 'add', 'f'], check=True, env=env)
    subprocess.run(['git', '-C', str(work_dir), 'commit', '-m', 'init'], check=True, env=env, capture_output=True)
    subprocess.run(['git', '-C', str(work_dir), 'tag', 'v1.0.0'], check=True, env=env)
    subprocess.run(['git', '-C', str(work_dir), 'tag', '-a', 'v1.1.0', '-m', 'rel'], check=True, env=env)
    subprocess.run(['git', '-C', str(work_dir), 'tag', '_gh-attach-assets'], check=True, env=env)
    subprocess.run(['git', '-C', str(work_dir), 'push', str(repo_dir), '--tags'], check=True, env=env, capture_output=True)
    out = subprocess.run(['git', 'ls-remote', '--tags', '--refs', '--', str(repo_dir)],
                         capture_output=True, text=True, check=True).stdout
    parsed = m.parse_ls_remote_tags(out)
    assert set(parsed) == {'v1.0.0', 'v1.1.0', '_gh-attach-assets'}
    assert not any(t.endswith('^{}') for t in parsed)


def test_fleet_watch_repo_uses_graphql_and_backs_off_on_failure(tmp_path):
    script = Path(__file__).resolve().parents[1] / 'bin/fleet-watch'
    fake_gh = tmp_path / 'fake-gh'
    state = tmp_path / 'state'
    state.mkdir()
    gh_log = tmp_path / 'gh.log'
    gh_mode = tmp_path / 'gh.mode'
    gh_mode.write_text('ok')
    fake_gh.write_text(
        '#!/bin/bash\n'
        f'echo "$*" >> "{gh_log}"\n'
        f'mode=$(cat "{gh_mode}")\n'
        '[ "$mode" = "fail" ] && exit 1\n'
        'echo "abcdef1/42"\n'
    )
    fake_gh.chmod(0o755)
    gdate = subprocess.run(['which', 'gdate'], capture_output=True, text=True).stdout.strip() or 'date'
    gstat = subprocess.run(['which', 'gstat'], capture_output=True, text=True).stdout.strip() or 'stat'
    gtee = subprocess.run(['which', 'gtee'], capture_output=True, text=True).stdout.strip() or 'tee'
    # Extract and invoke `repo` from bin/fleet-watch with explicit FLEET_WATCH_GH (no PATH hijack).
    harness = (
        f'export FLEET_WATCH_GH="{fake_gh}"\n'
        f'STATE_DIR="{state}"\n'
        'REPO_INTERVAL=3600\n'
        'GH_TIMEOUT=10\n'
        f'gdate() {{ "{gdate}" "$@"; }}\n'
        f'gstat() {{ "{gstat}" "$@"; }}\n'
        f'gtee() {{ "{gtee}" "$@"; }}\n'
        'runb() { shift; "$@"; }\n'
        f'eval "$(awk \'/^repo\\(\\) \\{{/ {{p=1}} p {{print}} p && /^\\}}$/ {{exit}}\' "{script}")"\n'
        'repo pkb-rocks/plektra\n'
    )
    r1 = subprocess.run(['bash', '-c', harness], capture_output=True, text=True, check=True)
    assert r1.stdout.strip() == 'abcdef1/42'
    calls = gh_log.read_text().splitlines()
    assert len(calls) == 1 and calls[0].startswith('api graphql ')
    assert 'repos/' not in calls[0]
    # Failure backoff: clear cache, set fail mode, run twice -> only ONE gh call!
    (state / 'repo-pkb-rocks_plektra').unlink()
    gh_mode.write_text('fail')
    r2 = subprocess.run(['bash', '-c', harness], capture_output=True, text=True, check=True)
    r3 = subprocess.run(['bash', '-c', harness], capture_output=True, text=True, check=True)
    assert r2.stdout.strip() == 'unknown' and r3.stdout.strip() == 'unknown'
    assert len(gh_log.read_text().splitlines()) == 2


def test_command_passes_devnull_and_utf8_replace(monkeypatch):
    seen = {}

    class DummyResult:
        stdout = 'ok'

    def fake_run(argv, **kwargs):
        seen['argv'] = argv
        seen['kwargs'] = kwargs
        return DummyResult()

    monkeypatch.setattr(m.subprocess, 'run', fake_run)
    assert m.command(['echo', 'hi']) == 'ok'
    assert seen['kwargs']['stdin'] is subprocess.DEVNULL
    assert seen['kwargs']['encoding'] == 'utf-8'
    assert seen['kwargs']['errors'] == 'replace'
    assert seen['kwargs']['capture_output'] is True
    assert seen['kwargs']['text'] is True
    assert seen['kwargs']['check'] is True
    assert seen['kwargs']['timeout'] == 30


def test_sanitize_line_strips_controls_and_ansi_and_truncates():
    raw = 'ok\x1b[31mred\x1b[0m\r\nnext\x00line\x7f\x85end'
    cleaned = m._sanitize_line(raw, 100)
    assert '\x1b' not in cleaned
    assert '\r' not in cleaned
    assert '\n' not in cleaned
    assert '\x00' not in cleaned
    assert '\x7f' not in cleaned
    assert '\x85' not in cleaned
    assert 'ok' in cleaned and 'red' in cleaned and 'next' in cleaned
    short = m._sanitize_line('a' * 50, 10)
    assert len(short) == 10 and short.endswith('...')


def test_coerce_path_rejections_and_home_expansion(monkeypatch, tmp_path):
    bad_inputs = [
        b'foo.json',
        bytearray(b'foo.json'),
        True,
        False,
        123,
        '',
        '   ',
        'bad\npath.json',
        'bad\x00path.json',
        str(tmp_path) + '/',
        'relative/dir/',
        ' ~/state.json',
        '\t~/state.json',
    ]
    for bad in bad_inputs:
        with pytest.raises(ValueError):
            m._coerce_path(bad, 'state')

    monkeypatch.delenv('HOME', raising=False)
    for home_rel in ('~', '~/state.json'):
        with pytest.raises(ValueError):
            m._coerce_path(home_rel, 'state')

    monkeypatch.setenv('HOME', '   ')
    with pytest.raises(ValueError):
        m._safe_home()
    with pytest.raises(ValueError):
        m._coerce_path('~/state.json', 'state')

    monkeypatch.setenv('HOME', str(tmp_path))
    monkeypatch.setattr(m.Path, 'home', classmethod(lambda cls: (_ for _ in ()).throw(RuntimeError('boom'))))
    with pytest.raises(ValueError):
        m._safe_home()

    def fake_expanduser(self):
        return Path('~still-unexpanded/file.json')

    monkeypatch.setattr(m.Path, 'expanduser', fake_expanduser)
    monkeypatch.setattr(m.Path, 'home', classmethod(lambda cls: tmp_path))
    with pytest.raises(ValueError):
        m._coerce_path('~/file.json', 'state')


def test_registry_rejects_bad_schema_under_python_O(tmp_path):
    script_path = Path(__file__).resolve().parents[1] / 'bin/fleet_watch_upstream_release.py'
    bad_reg = tmp_path / 'bad.json'
    bad_reg.write_text(json.dumps({
        'schema_version': 2,
        'generated_at': '2026-11-18T00:00:00Z',
        'owners': {o: {'complete': True, 'scope': 'credential-visible'} for o in ('djbclark', 'djbcsipb', 'frdminc')},
        'components': [],
    }))
    code = (
        'import importlib.util, sys\n'
        'spec = importlib.util.spec_from_file_location("r", sys.argv[1])\n'
        'mod = importlib.util.module_from_spec(spec)\n'
        'spec.loader.exec_module(mod)\n'
        'try:\n'
        '    mod.registry(sys.argv[2])\n'
        'except ValueError:\n'
        '    sys.exit(0)\n'
        'sys.exit(2)\n'
    )
    proc = subprocess.run([sys.executable, '-O', '-c', code, str(script_path), str(bad_reg)], check=False, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr


def test_registry_rejects_nonobject_shapes_and_unsafe_files(setup, monkeypatch, tmp_path):
    reg, _state, data, _fake, _watcher, _pings, _run = setup
    bad_variants = [
        [],
        dict(data, owners={'djbclark': [], 'djbcsipb': {}, 'frdminc': {}}),
        dict(data, components=['not-a-dict']),
        dict(data, generated_at='2026-11-18T00:00:00Z\n'),
    ]
    for payload in bad_variants:
        reg.write_text(json.dumps(payload), encoding='utf-8')
        with pytest.raises(ValueError, match='registry'):
            m.registry(reg)

    dup_raw = '{"schema_version": 1, "schema_version": 1}'
    reg.write_text(dup_raw, encoding='utf-8')
    with pytest.raises(ValueError, match='registry'):
        m.registry(reg)

    nan_reg = dict(data, extra=float('nan'))
    reg.write_text(json.dumps(nan_reg, allow_nan=True), encoding='utf-8')
    with pytest.raises(ValueError, match='registry'):
        m.registry(reg)

    reg.write_text('[' * 2000 + ']' * 2000, encoding='utf-8')
    with pytest.raises(ValueError, match='registry'):
        m.registry(reg)

    reg.write_bytes(b'\xff\xfe')
    with pytest.raises(ValueError, match='registry'):
        m.registry(reg)

    real = tmp_path / 'real.json'
    real.write_text(json.dumps(data), encoding='utf-8')
    link = tmp_path / 'link.json'
    link.symlink_to(real)
    with pytest.raises(ValueError, match='registry'):
        m.registry(link)

    fifo = tmp_path / 'reg.fifo'
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match='registry'):
        m.registry(fifo)

    monkeypatch.setattr(m, '_MAX_JSON_BYTES', 16)
    reg.write_text(json.dumps(data), encoding='utf-8')
    with pytest.raises(ValueError, match='registry'):
        m.registry(reg)


def test_save_symlink_nonregular_mode_and_nan(tmp_path):
    target = tmp_path / 'state.json'
    m.save(target, {'ok': True})
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    assert json.loads(target.read_text(encoding='utf-8')) == {'ok': True}

    link = tmp_path / 'state-link.json'
    link.symlink_to(target)
    with pytest.raises(ValueError, match='symlink'):
        m.save(link, {'bad': True})

    dangling = tmp_path / 'dangling-link.json'
    dangling.symlink_to(tmp_path / 'missing-target.json')
    with pytest.raises(ValueError, match='symlink'):
        m.save(dangling, {'bad': True})

    subdir = tmp_path / 'subdir'
    subdir.mkdir()
    with pytest.raises(ValueError, match='non-regular'):
        m.save(subdir, {'bad': True})

    before = target.read_bytes()
    with pytest.raises(ValueError):
        m.save(target, {'bad': float('nan')})
    assert target.read_bytes() == before
    leftovers = [p for p in tmp_path.iterdir() if p.name.startswith('state.json.')]
    assert leftovers == []


def test_stamp_rejections_and_valid():
    assert m.stamp(1800000000) == '2027-01-15T08:00:00Z'
    for bad in (True, False, float('nan'), float('inf'), float('-inf'), 1e20, '1800000000', None):
        with pytest.raises(ValueError, match='invalid timestamp'):
            m.stamp(bad)


def test_watcher_gh_quota_and_header_bounds():
    bad_quotas = [
        [],
        {'resources': []},
        {'resources': {'core': []}},
        {'resources': {'core': {'remaining': True}}},
        {'resources': {'core': {'remaining': False}}},
        {'resources': {'core': {'remaining': '5000'}}},
        {'resources': {'core': {'remaining': 5000, 'reset': True}}},
        {'resources': {'core': {'remaining': 5000, 'reset': '1800000000'}}},
        {'resources': {'core': {'remaining': 5000, 'reset': 1e309}}},
        '{"resources":{"core":{"remaining":NaN}}}',
        '{"resources":{"core":{"remaining":5000,"remaining":4000}}}',
    ]
    for quota in bad_quotas:
        payload = quota if isinstance(quota, str) else json.dumps(quota)
        w = m.Watcher(lambda _args, p=payload: p)
        with pytest.raises(ValueError):
            w.gh(['api', 'repos/a/b'])

    def hdr_gh(args):
        if args == ['api', 'rate_limit']:
            return json.dumps({'resources': {'core': {'remaining': 4000, 'reset': 1800000100}}})
        huge = '9' * 500
        return (
            'HTTP/2.0 200 OK\r\n'
            f'X-RateLimit-Remaining: {huge}\r\n'
            'X-RateLimit-Reset: \u0661\u0662\u0663\r\n'
            '\r\n[]'
        )

    w = m.Watcher(hdr_gh, include_headers=True)
    batch, _etag = w.fetch_releases_page1('getpaseo/paseo')
    assert batch == []
    assert w.remaining == 3999
    assert w.reset_at == 1800000100


def test_watcher_run_rejects_bad_interval_and_unsafe_or_corrupt_state(setup, tmp_path):
    reg, state, _data, fake, watcher, pings, _run = setup
    for bad_interval in (-1, True, False, float('nan'), float('inf'), '10'):
        with pytest.raises(ValueError, match='interval'):
            watcher.run(reg, state, interval=bad_interval)

    real = tmp_path / 'real-state.json'
    real.write_text('{}', encoding='utf-8')
    link = tmp_path / 'sym-state.json'
    link.symlink_to(real)
    with pytest.raises(ValueError, match='symlink'):
        watcher.run(reg, link)

    fifo = tmp_path / 'state.fifo'
    os.mkfifo(fifo)
    with pytest.raises(ValueError, match='non-regular'):
        watcher.run(reg, fifo)

    bad_states = [
        '{',
        '[]',
        '{"upstreams": []}',
        '{"upstreams": {}, "retry": []}',
        '{"upstreams": {}, "budget_hold_until": true}',
        '{"upstreams": {}, "budget_hold_until": NaN}',
        '{"upstreams": {"a": 1}, "upstreams": {}}',
        '{"upstreams": {"getpaseo/paseo": []}}',
        '{"upstreams": {"getpaseo/paseo": {"seen": "v1", "issues": {}}}}',
        '{"upstreams": {"getpaseo/paseo": {"seen": [1], "issues": {}}}}',
        '{"upstreams": {"getpaseo/paseo": {"seen": ["v1"], "issues": []}}}',
        '{"upstreams": {"getpaseo/paseo": {"seen": ["v1"], "issues": {}, "checked_at": true}}}',
        '{"upstreams": {}, "retry": {"getpaseo/paseo": []}}',
        '{"upstreams": {}, "retry": {"getpaseo/paseo": {"next_retry_at": true}}}',
    ]
    for raw in bad_states:
        state.write_text(raw, encoding='utf-8')
        w = m.Watcher(fake, lambda: 1800000000, pings.append, lambda row: 'n/a')
        with pytest.raises(ValueError):
            w.run(reg, state)


def test_lockfile_hardening_for_run_and_scheduled(setup, tmp_path, capsys):
    reg, state, _data, _fake, watcher, _pings, _run = setup
    lock_path = state.with_suffix('.lock')
    lock_path.symlink_to(tmp_path / 'elsewhere.lock')
    with pytest.raises(ValueError, match='symlink lock'):
        watcher.run(reg, state)
    lock_path.unlink()

    os.mkfifo(lock_path)
    with pytest.raises(ValueError, match='non-regular lock'):
        watcher.run(reg, state)
    lock_path.unlink()

    lock_path.write_text('', encoding='utf-8')
    os.chmod(lock_path, 0o644)
    watcher.run(reg, state)
    assert stat.S_IMODE(lock_path.stat().st_mode) == 0o600

    # Scheduled missing-registry branch refuses symlinked lockfile without crashing.
    reg.unlink()
    notice_lock = state.with_name('upstream-release-missing-registry.lock')
    notice_lock.symlink_to(tmp_path / 'notice-target.lock')
    watcher.scheduled(reg, state)
    assert 'daily notice state unavailable' in capsys.readouterr().err


def test_main_argv_home_guards_and_signal_handling(setup, monkeypatch, capsys):
    reg, state, _data, _fake, watcher, _pings, _run = setup
    monkeypatch.delenv('HOME', raising=False)
    monkeypatch.setattr(m, 'Watcher', lambda: watcher)
    assert m.main(['--registry', str(reg), '--state', str(state), '--dry-run']) == 0

    monkeypatch.setenv('HOME', '   ')
    assert m.main(['--state', str(state)]) == 1
    assert 'HOME' in capsys.readouterr().err
    assert m.main(['--registry', str(reg)]) == 1
    assert 'HOME' in capsys.readouterr().err

    assert m.main(['--registry', str(reg), '--state', '']) == 1
    assert 'state path' in capsys.readouterr().err
    assert m.main(['--registry', '', '--state', str(state)]) == 1
    assert 'registry path' in capsys.readouterr().err
    assert m.main(['--registry', str(reg), '--state', str(state), '--interval', '-5']) == 1
    assert 'interval' in capsys.readouterr().err

    def raise_interrupt(*_args, **_kwargs):
        raise KeyboardInterrupt()

    def raise_recursion(*_args, **_kwargs):
        raise RecursionError('deep\x1b[31m\nboom')

    monkeypatch.setattr(watcher, 'run', raise_interrupt)
    assert m.main(['--registry', str(reg), '--state', str(state)]) == 130
    assert 'interrupted' in capsys.readouterr().err

    monkeypatch.setattr(watcher, 'run', raise_recursion)
    assert m.main(['--registry', str(reg), '--state', str(state)]) == 1
    err = capsys.readouterr().err
    assert '\x1b' not in err and err.count('\n') == 1


def test_paseo_status_bounded_semver_and_safe_state(setup, monkeypatch, capsys, tmp_path):
    reg, state, _data, _fake, _watcher, _pings, _run = setup
    huge = '9' * 20
    monkeypatch.setattr(
        m.Watcher,
        'list_tags',
        lambda self, repo: [f'v{huge}.0.0', 'v0.16.0', 'v\u0661.0.0', 'v0.17.0-rc.2'],
    )
    monkeypatch.setattr(m.Watcher, 'app_version', staticmethod(lambda row: '0.16.0'))
    monkeypatch.setenv('HOME', str(tmp_path))

    def cmd(argv):
        if argv[0] == 'git':
            return 'v0.16.0'
        return json.dumps([{'title': '[radar][urgent] Upstream getpaseo/paseo release v0.17.0-rc.2'}])

    monkeypatch.setattr(m, 'command', cmd)
    m.paseo_status(reg, state)
    result = json.loads(capsys.readouterr().out)
    assert result['upstream_tag'] == 'v0.17.0-rc.2'
    assert result['open_alert_count'] == 1

    real = tmp_path / 'real.json'
    real.write_text('{}', encoding='utf-8')
    sym = tmp_path / 'sym.json'
    sym.symlink_to(real)
    with pytest.raises(ValueError, match='symlink'):
        m.paseo_status(reg, sym)


def test_loads_strict_rejects_exponent_overflow_everywhere(setup):
    reg, state, data, fake, watcher, pings, _run = setup
    for raw in ('{"x": 1e999}', '{"x": -1e999}', '{"x": 1e309}'):
        with pytest.raises(ValueError, match='non-finite JSON number'):
            m._loads_strict(raw)
    assert m._loads_strict('{"x": 1e308}') == {'x': 1e308}
    assert m._loads_strict('{"x": 1e-999}') == {'x': 0.0}

    reg_raw = json.dumps(data)[:-1] + ', "extra": 1e999}'
    reg.write_text(reg_raw, encoding='utf-8')
    with pytest.raises(ValueError, match='registry'):
        m.registry(reg)

    reg.write_text(json.dumps(data), encoding='utf-8')
    for bad_state in (
        '{"upstreams": {}, "extra": 1e999}',
        '{"upstreams": {}, "budget_hold_until": 1e999}',
    ):
        state.write_text(bad_state, encoding='utf-8')
        before = state.read_bytes()
        with pytest.raises(ValueError, match='non-finite JSON number'):
            watcher.run(reg, state)
        assert state.read_bytes() == before

    quota_raw = '{"resources":{"core":{"remaining":5000,"reset":1e999}}}'
    w = m.Watcher(lambda _args: quota_raw)
    with pytest.raises(ValueError, match='non-finite JSON number'):
        w.gh(['api', 'repos/a/b'])


def test_snapshot_guards_release_row_schema_and_timestamp_overflow(setup):
    _reg, _state, _data, fake, _watcher, pings, _run = setup
    bad_releases = [
        'not-a-dict',
        {'draft': 'false', 'tag_name': 'v2', 'published_at': '2026-11-18T00:00:00Z'},
        {'draft': False, 'published_at': '2026-11-18T00:00:00Z'},
        {'draft': False, 'tag_name': 123, 'published_at': '2026-11-18T00:00:00Z'},
        {'tag_name': 'v2'},
        {'tag_name': 'v2', 'published_at': None},
        {'tag_name': 'v2', 'published_at': 'not-a-timestamp'},
        {'tag_name': 'v2', 'published_at': '2026-11-18T00:00:00'},
        {'tag_name': 'v2', 'published_at': '0001-01-01T00:00:00+05:00'},
        {'tag_name': 'v2', 'published_at': '9999-12-31T23:59:59-05:00'},
        {'tag_name': 'v2', 'published_at': '2026-11-18T00:00:00Z', 'prerelease': 'false'},
    ]
    for bad_row in bad_releases:
        fake.releases = [bad_row]
        w = m.Watcher(fake, lambda: 1800000000, pings.append, lambda row: 'n/a')
        with pytest.raises(ValueError):
            w.snapshot('getpaseo/paseo', 1800000000)

    fake.releases = [
        {'draft': True},
        {'tag_name': '_gh-attach-assets', 'published_at': '2026-11-18T00:00:00Z'},
        {'tag_name': 'v2', 'published_at': '2026-11-18T00:00:00Z'},
    ]
    w = m.Watcher(fake, lambda: 1800000000, pings.append, lambda row: 'n/a')
    events, _etag = w.snapshot('getpaseo/paseo', 1800000000)
    assert events['v2']['published'] == '2026-11-18T00:00:00Z'
    assert events['v2']['beta'] is False
    assert '_gh-attach-assets' not in events


def test_issue_guards_git_ref_metadata_and_timestamp_overflow(setup):
    _reg, _state, data, fake, _watcher, pings, _run = setup
    row = data['components'][0]

    bad_refs = [
        '[]',
        '{}',
        '{"object": []}',
        '{"object": {"type": 123}}',
        '{"object": {"type": ""}}',
        '{"object": {"type": "tag", "sha": "../bad"}}',
        '{"object": {"type": "tag", "sha": 123}}',
    ]
    for payload in bad_refs:
        def ref_gh(args, p=payload):
            if args[0] == 'api' and '/git/ref/tags/' in args[1]:
                return p
            return fake(args)
        w = m.Watcher(ref_gh, lambda: 1800000000, pings.append, lambda _row: 'n/a')
        event = {'published': None, 'beta': False, 'url': 'https://github.com/getpaseo/paseo/releases/tag/v2'}
        with pytest.raises(ValueError, match='tag metadata'):
            w.issue(row, 'v2', event, dry=True)

    bad_tag_objs = [
        '[]',
        '{"tagger": []}',
        '{"tagger": {"date": 123}}',
        '{"tagger": {"date": "0001-01-01T00:00:00+05:00"}}',
    ]
    for payload in bad_tag_objs:
        def tag_gh(args, p=payload):
            if args[0] == 'api' and '/git/ref/tags/' in args[1]:
                return json.dumps({'object': {'type': 'tag', 'sha': 'abc123'}})
            if args[0] == 'api' and '/git/tags/' in args[1]:
                return p
            return fake(args)
        w = m.Watcher(tag_gh, lambda: 1800000000, pings.append, lambda _row: 'n/a')
        event = {'published': None, 'beta': False, 'url': 'https://github.com/getpaseo/paseo/releases/tag/v2'}
        with pytest.raises(ValueError):
            w.issue(row, 'v2', event, dry=True)

    bad_commits = [
        '[]',
        '{"commit": []}',
        '{"commit": {"committer": []}}',
        '{"commit": {"committer": {"date": "0001-01-01T00:00:00+05:00"}}}',
    ]
    for payload in bad_commits:
        def commit_gh(args, p=payload):
            if args[0] == 'api' and '/git/ref/tags/' in args[1]:
                return json.dumps({'object': {'type': 'commit', 'sha': 'abc123'}})
            if args[0] == 'api' and '/commits/' in args[1]:
                return p
            return fake(args)
        w = m.Watcher(commit_gh, lambda: 1800000000, pings.append, lambda _row: 'n/a')
        event = {'published': None, 'beta': False, 'url': 'https://github.com/getpaseo/paseo/releases/tag/v2'}
        with pytest.raises(ValueError):
            w.issue(row, 'v2', event, dry=True)


def test_retry_fails_counter_capped_and_never_wraps(setup):
    reg, state, _data, fake, _watcher, pings, _run = setup
    now = [1800000000]
    fake.fail_tags = True
    w = m.Watcher(fake, lambda: now[0], pings.append, lambda _row: 'n/a')

    for initial_fails in (999999999999, 1000000000000):
        state.write_text(
            json.dumps({'upstreams': {}, 'retry': {'getpaseo/paseo': {'fails': initial_fails, 'next_retry_at': 0}}}),
            encoding='utf-8',
        )
        for _attempt in range(2):
            with pytest.raises(ValueError, match='backoff 19200s'):
                w.run(reg, state, force=False)
            retry_entry = json.loads(state.read_text(encoding='utf-8'))['retry']['getpaseo/paseo']
            assert retry_entry['fails'] == m._MAX_RETRY_FAILS
            assert retry_entry['fails'] != 1
            assert retry_entry['next_retry_at'] == now[0] + 19200
            now[0] += 19200

    for bad_fails in ('bad', True):
        state.write_text(
            json.dumps({'upstreams': {}, 'retry': {'getpaseo/paseo': {'fails': bad_fails, 'next_retry_at': 0}}}),
            encoding='utf-8',
        )
        with pytest.raises(ValueError, match='backoff 300s'):
            w.run(reg, state, force=False)
        retry_entry = json.loads(state.read_text(encoding='utf-8'))['retry']['getpaseo/paseo']
        assert retry_entry['fails'] == 1
        assert retry_entry['next_retry_at'] == now[0] + 300
        now[0] += 300
