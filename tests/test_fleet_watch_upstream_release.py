"""Offline release radar checks. No GitHub writes, network or real notification."""
import importlib.util
import json
from pathlib import Path
import subprocess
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
