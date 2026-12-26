from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

# deploy_release runs `git rebase`, which needs a committer identity. Tests must
# not depend on the host having user.name / user.email configured.
for _k, _v in {
    "GIT_AUTHOR_NAME": "Release Test",
    "GIT_AUTHOR_EMAIL": "release-test@example.invalid",
    "GIT_COMMITTER_NAME": "Release Test",
    "GIT_COMMITTER_EMAIL": "release-test@example.invalid",
}.items():
    os.environ.setdefault(_k, _v)


SCRIPT = Path(__file__).resolve().parents[1] / "bin" / "deploy_ops_release.py"
SPEC = importlib.util.spec_from_file_location("deploy_ops_release", SCRIPT)
assert SPEC and SPEC.loader
release = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = release
SPEC.loader.exec_module(release)


def git(path: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args],
        cwd=path,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


def commit_file(path: Path, relative: str, text: str, message: str) -> str:
    target = path / relative
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
    git(path, "add", relative)
    git(
        path,
        "-c",
        "user.name=Release Test",
        "-c",
        "user.email=release-test@example.invalid",
        "commit",
        "-m",
        message,
    )
    return git(path, "rev-parse", "HEAD")


def commit_all(path: Path, message: str) -> str:
    git(path, "add", "--all")
    git(
        path,
        "-c",
        "user.name=Release Test",
        "-c",
        "user.email=release-test@example.invalid",
        "commit",
        "-m",
        message,
    )
    return git(path, "rev-parse", "HEAD")


def make_repo(
    path: Path,
    *,
    tracked_codex_config: bool = False,
) -> str:
    path.mkdir()
    git(path, "init", "-b", "master")
    commit_file(path, "README.md", "test repo\n", "initial")
    if tracked_codex_config:
        commit_file(
            path,
            release.LOCAL_CODEX_CONFIG,
            'model = "released"\n',
            "tracked codex config",
        )
    manifest = {"schema": 1, "suite": "djbclark-ops", "version": "1.0.0"}
    commit = commit_file(path, "ops-release.json", json.dumps(manifest), "release")
    tag_release(path, "1.0.0")
    return commit


def tag_release(path: Path, version: str) -> None:
    git(
        path,
        "-c",
        "user.name=Release Test",
        "-c",
        "user.email=release-test@example.invalid",
        "tag",
        "-a",
        f"ops-v{version}",
        "-m",
        f"ops v{version}",
    )


class DeployOpsReleaseTest(unittest.TestCase):
    def test_normalize_tag(self) -> None:
        self.assertEqual(release.normalize_tag("1.2.3"), "ops-v1.2.3")
        self.assertEqual(release.normalize_tag("ops-v1.2.3"), "ops-v1.2.3")

    def test_inspect_release_and_fast_forward(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            ops_root = Path(directory) / "ops"
            ops_root.mkdir()
            targets: dict[str, str] = {}
            for name in release.REPOSITORIES:
                targets[name] = make_repo(ops_root / name)
                git(ops_root / name, "checkout", "--detach", "HEAD^")
                git(ops_root / name, "checkout", "-B", "master")
                git(
                    ops_root / name,
                    "update-ref",
                    "refs/remotes/origin/master",
                    targets[name],
                )

            plans = release.deploy_release(
                ops_root,
                "ops-v1.0.0",
                apply=True,
                fetch=False,
                verify_github=False,
            )

            self.assertEqual(len(plans), 3)
            for name, target in targets.items():
                self.assertEqual(git(ops_root / name, "rev-parse", "HEAD"), target)

    def test_later_repository_failure_rolls_back_entire_suite(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            ops_root = Path(directory) / "ops"
            ops_root.mkdir()
            originals: dict[str, str] = {}
            for name in release.REPOSITORIES:
                target = make_repo(ops_root / name)
                git(ops_root / name, "checkout", "--detach", "HEAD^")
                git(ops_root / name, "checkout", "-B", "master")
                originals[name] = git(ops_root / name, "rev-parse", "HEAD")
                git(
                    ops_root / name,
                    "update-ref",
                    "refs/remotes/origin/master",
                    target,
                )
            real_apply = release.apply_release_plan

            def fail_last(plan):
                if plan.name == "site-private-djbclark":
                    raise release.ReleaseError("injected staging failure")
                real_apply(plan)

            with patch.object(release, "apply_release_plan", side_effect=fail_last):
                with self.assertRaisesRegex(release.ReleaseError, "injected staging failure"):
                    release.deploy_release(
                        ops_root,
                        "ops-v1.0.0",
                        apply=True,
                        fetch=False,
                        verify_github=False,
                    )
            for name, original in originals.items():
                self.assertEqual(git(ops_root / name, "rev-parse", "HEAD"), original)

    def test_status_allows_only_site_private_memory_after_release(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            ops_root = Path(directory) / "ops"
            ops_root.mkdir()
            for name in release.REPOSITORIES:
                make_repo(ops_root / name)
            commit_file(ops_root / "site-private-djbclark", "memory/fact.md", "fact\n", "memory")

            release.status(ops_root, fetch=False, verify_github=False)

    def test_status_allows_only_site_djbclark_research_after_release(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            ops_root = Path(directory) / "ops"
            ops_root.mkdir()
            for name in release.REPOSITORIES:
                make_repo(ops_root / name)
            commit_file(
                ops_root / "site-public-djbclark",
                "research/autonomy/notes.md",
                "notes\n",
                "research",
            )

            release.status(ops_root, fetch=False, verify_github=False)

    def test_status_rejects_data_dir_of_wrong_repo(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            ops_root = Path(directory) / "ops"
            ops_root.mkdir()
            for name in release.REPOSITORIES:
                make_repo(ops_root / name)
            commit_file(
                ops_root / "stayturgid",
                "research/autonomy/notes.md",
                "notes\n",
                "research",
            )

            with self.assertRaisesRegex(
                release.ReleaseError, "unversioned code/config"
            ):
                release.status(ops_root, fetch=False, verify_github=False)

    def test_deploy_preserves_site_private_memory_after_release(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            ops_root = Path(directory) / "ops"
            ops_root.mkdir()
            targets: dict[str, str] = {}
            for name in release.REPOSITORIES:
                targets[name] = make_repo(ops_root / name)
            memory_commit = commit_file(
                ops_root / "site-private-djbclark",
                "memory/fact.md",
                "fact\n",
                "memory",
            )
            for name in release.REPOSITORIES:
                git(
                    ops_root / name,
                    "update-ref",
                    "refs/remotes/origin/master",
                    git(ops_root / name, "rev-parse", "HEAD"),
                )

            plans = release.deploy_release(
                ops_root,
                "ops-v1.0.0",
                apply=True,
                fetch=False,
                verify_github=False,
            )

            self.assertTrue(
                next(plan for plan in plans if plan.name == "site-private-djbclark").data_ahead
            )
            self.assertEqual(
                git(ops_root / "site-private-djbclark", "rev-parse", "HEAD"), memory_commit
            )
            for name in ("stayturgid", "site-public-djbclark"):
                self.assertEqual(
                    git(ops_root / name, "rev-parse", "HEAD"), targets[name]
                )

    def test_deploy_rebases_divergent_site_private_memory_onto_later_release(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            ops_root = Path(directory) / "ops"
            ops_root.mkdir()
            targets: dict[str, str] = {}
            for name in release.REPOSITORIES:
                path = ops_root / name
                make_repo(path)
                manifest = {"schema": 1, "suite": "djbclark-ops", "version": "1.1.0"}
                targets[name] = commit_file(
                    path,
                    "ops-release.json",
                    json.dumps(manifest),
                    "release 1.1",
                )
                tag_release(path, "1.1.0")
                git(path, "update-ref", "refs/remotes/origin/master", targets[name])
                git(path, "reset", "--hard", "ops-v1.0.0")
            memory_commit = commit_file(
                ops_root / "site-private-djbclark",
                "memory/fact.md",
                "fact\n",
                "memory",
            )

            plans = release.deploy_release(
                ops_root,
                "ops-v1.1.0",
                apply=True,
                fetch=False,
                verify_github=False,
            )

            private_plan = next(plan for plan in plans if plan.name == "site-private-djbclark")
            self.assertEqual(private_plan.data_rebase_from, "ops-v1.0.0")
            private_head = git(ops_root / "site-private-djbclark", "rev-parse", "HEAD")
            self.assertNotEqual(private_head, memory_commit)
            self.assertTrue(
                release.is_ancestor(
                    ops_root / "site-private-djbclark",
                    targets["site-private-djbclark"],
                    private_head,
                )
            )
            self.assertEqual(
                release.changed_paths(
                    ops_root / "site-private-djbclark",
                    "ops-v1.1.0",
                    "HEAD",
                ),
                ["memory/fact.md"],
            )

    def test_deploy_localizes_and_preserves_codex_config(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            ops_root = Path(directory) / "ops"
            ops_root.mkdir()
            targets: dict[str, str] = {}
            originals: dict[str, str] = {}
            for name in release.REPOSITORIES:
                path = ops_root / name
                make_repo(path, tracked_codex_config=name == "site-private-djbclark")
                manifest = {"schema": 1, "suite": "djbclark-ops", "version": "1.1.0"}
                (path / "ops-release.json").write_text(
                    json.dumps(manifest),
                    encoding="utf-8",
                )
                if name == "site-private-djbclark":
                    (path / release.LOCAL_CODEX_CONFIG).unlink()
                    (path / ".gitignore").write_text(
                        f"/{release.LOCAL_CODEX_CONFIG}\n",
                        encoding="utf-8",
                    )
                    example = path / f"{release.LOCAL_CODEX_CONFIG}.example"
                    example.parent.mkdir(parents=True, exist_ok=True)
                    example.write_text('model = "example"\n', encoding="utf-8")
                targets[name] = commit_all(path, "release 1.1")
                tag_release(path, "1.1.0")
                git(path, "update-ref", "refs/remotes/origin/master", targets[name])
                git(path, "reset", "--hard", "ops-v1.0.0")
                originals[name] = git(path, "rev-parse", "HEAD")

            private_path = ops_root / "site-private-djbclark"
            local_config = private_path / release.LOCAL_CODEX_CONFIG
            local_config.write_text('model = "local-choice"\n', encoding="utf-8")
            local_config.chmod(0o600)

            plans = release.deploy_release(
                ops_root,
                "ops-v1.1.0",
                apply=True,
                fetch=False,
                verify_github=False,
            )

            private_plan = next(plan for plan in plans if plan.name == "site-private-djbclark")
            self.assertIsNotNone(private_plan.local_file_migration)
            self.assertEqual(
                local_config.read_text(encoding="utf-8"), 'model = "local-choice"\n'
            )
            self.assertEqual(local_config.stat().st_mode & 0o777, 0o600)
            self.assertEqual(git(private_path, "status", "--porcelain"), "")
            self.assertEqual(
                git(private_path, "check-ignore", release.LOCAL_CODEX_CONFIG),
                release.LOCAL_CODEX_CONFIG,
            )
            for name, target in targets.items():
                self.assertEqual(git(ops_root / name, "rev-parse", "HEAD"), target)

            for plan in reversed(plans):
                release.rollback_release_plan(plan)
            self.assertEqual(local_config.read_text(encoding="utf-8"), 'model = "local-choice"\n')
            self.assertEqual(local_config.stat().st_mode & 0o777, 0o600)
            for name, original in originals.items():
                self.assertEqual(git(ops_root / name, "rev-parse", "HEAD"), original)
            plans = release.deploy_release(
                ops_root,
                "ops-v1.1.0",
                apply=True,
                fetch=False,
                verify_github=False,
            )

            later_targets: dict[str, str] = {}
            for name in release.REPOSITORIES:
                path = ops_root / name
                manifest = {"schema": 1, "suite": "djbclark-ops", "version": "1.2.0"}
                later_targets[name] = commit_file(
                    path,
                    "ops-release.json",
                    json.dumps(manifest),
                    "release 1.2",
                )
                tag_release(path, "1.2.0")
                git(
                    path,
                    "update-ref",
                    "refs/remotes/origin/master",
                    later_targets[name],
                )

            later_plans = release.deploy_release(
                ops_root,
                "ops-v1.2.0",
                apply=True,
                fetch=False,
                verify_github=False,
            )

            later_private_plan = next(
                plan for plan in later_plans if plan.name == "site-private-djbclark"
            )
            self.assertIsNone(later_private_plan.local_file_migration)
            self.assertEqual(
                local_config.read_text(encoding="utf-8"),
                'model = "local-choice"\n',
            )
            self.assertEqual(git(private_path, "status", "--porcelain"), "")
            for name, target in later_targets.items():
                self.assertEqual(git(ops_root / name, "rev-parse", "HEAD"), target)

    def test_deploy_rejects_dirty_codex_config_while_target_tracks_it(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            ops_root = Path(directory) / "ops"
            ops_root.mkdir()
            for name in release.REPOSITORIES:
                make_repo(
                    ops_root / name,
                    tracked_codex_config=name == "site-private-djbclark",
                )
                git(
                    ops_root / name,
                    "update-ref",
                    "refs/remotes/origin/master",
                    git(ops_root / name, "rev-parse", "HEAD"),
                )
            (ops_root / "site-private-djbclark" / release.LOCAL_CODEX_CONFIG).write_text(
                'model = "local-choice"\n',
                encoding="utf-8",
            )

            with self.assertRaisesRegex(release.ReleaseError, "dirty"):
                release.deploy_release(
                    ops_root,
                    "ops-v1.0.0",
                    apply=False,
                    fetch=False,
                    verify_github=False,
                )

    def test_codex_config_migration_rejects_other_dirty_paths(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            ops_root = Path(directory) / "ops"
            ops_root.mkdir()
            for name in release.REPOSITORIES:
                path = ops_root / name
                make_repo(path, tracked_codex_config=name == "site-private-djbclark")
                manifest = {"schema": 1, "suite": "djbclark-ops", "version": "1.1.0"}
                (path / "ops-release.json").write_text(
                    json.dumps(manifest),
                    encoding="utf-8",
                )
                if name == "site-private-djbclark":
                    (path / release.LOCAL_CODEX_CONFIG).unlink()
                    (path / ".gitignore").write_text(
                        f"/{release.LOCAL_CODEX_CONFIG}\n",
                        encoding="utf-8",
                    )
                    example = path / release.LOCAL_CODEX_CONFIG_EXAMPLE
                    example.parent.mkdir(parents=True, exist_ok=True)
                    example.write_text('model = "example"\n', encoding="utf-8")
                target = commit_all(path, "release 1.1")
                tag_release(path, "1.1.0")
                git(path, "update-ref", "refs/remotes/origin/master", target)
                git(path, "reset", "--hard", "ops-v1.0.0")
            private_path = ops_root / "site-private-djbclark"
            (private_path / release.LOCAL_CODEX_CONFIG).write_text(
                'model = "local-choice"\n',
                encoding="utf-8",
            )
            (private_path / "README.md").write_text(
                "unexpected drift\n",
                encoding="utf-8",
            )

            with self.assertRaisesRegex(release.ReleaseError, "dirty"):
                release.deploy_release(
                    ops_root,
                    "ops-v1.1.0",
                    apply=False,
                    fetch=False,
                    verify_github=False,
                )

    def test_codex_config_migration_requires_target_gitignore(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "site-private-djbclark"
            make_repo(path, tracked_codex_config=True)
            (path / release.LOCAL_CODEX_CONFIG).unlink()
            example = path / release.LOCAL_CODEX_CONFIG_EXAMPLE
            example.parent.mkdir(parents=True, exist_ok=True)
            example.write_text('model = "example"\n', encoding="utf-8")
            target = commit_all(path, "remove tracked config without gitignore")

            with self.assertRaisesRegex(
                release.ReleaseError,
                "target removes codex/config.toml without ignoring it",
            ):
                release.inspect_local_file_migration(
                    "site-private-djbclark",
                    path,
                    "ops-v1.0.0",
                    target,
                )

    def test_interrupted_codex_config_migration_recovers_backup(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "site-private-djbclark"
            make_repo(path, tracked_codex_config=True)
            local_config = path / release.LOCAL_CODEX_CONFIG
            local_config.write_text('model = "local-choice"\n', encoding="utf-8")
            local_config.chmod(0o600)
            migration = release.LocalFileMigration(
                release.LOCAL_CODEX_CONFIG,
                local_config.read_bytes(),
                local_config.stat().st_mode & 0o777,
            )
            backup = release.persist_local_file_backup(path, migration)
            local_config.write_text('model = "released"\n', encoding="utf-8")
            local_config.chmod(0o644)

            release.recover_local_file_backup(path)

            self.assertFalse(backup.exists())
            self.assertEqual(
                local_config.read_text(encoding="utf-8"),
                'model = "local-choice"\n',
            )
            self.assertEqual(local_config.stat().st_mode & 0o777, 0o600)

    def test_target_ignore_check_uses_nested_git_semantics(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "repo"
            make_repo(path)
            (path / "nested").mkdir()
            commit_file(path, "nested/.gitignore", "*.toml\n", "nested ignore")
            self.assertTrue(
                release.ref_ignores_path(path, "HEAD", "nested/runtime.toml")
            )
            commit_file(
                path,
                "nested/.gitignore",
                "*.toml\n!runtime.toml\n",
                "nested negation",
            )
            self.assertFalse(
                release.ref_ignores_path(path, "HEAD", "nested/runtime.toml")
            )

    def test_status_rejects_unversioned_code(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            ops_root = Path(directory) / "ops"
            ops_root.mkdir()
            for name in release.REPOSITORIES:
                make_repo(ops_root / name)
            commit_file(ops_root / "stayturgid", "code.txt", "drift\n", "unreleased")

            with self.assertRaisesRegex(
                release.ReleaseError, "unversioned code/config"
            ):
                release.status(ops_root, fetch=False, verify_github=False)

    def test_status_rejects_mismatched_release_versions(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            ops_root = Path(directory) / "ops"
            ops_root.mkdir()
            for name in release.REPOSITORIES:
                make_repo(ops_root / name)
            path = ops_root / "stayturgid"
            manifest = {"schema": 1, "suite": "djbclark-ops", "version": "1.1.0"}
            commit_file(path, "ops-release.json", json.dumps(manifest), "release 1.1")
            tag_release(path, "1.1.0")

            with self.assertRaisesRegex(
                release.ReleaseError, "unversioned code/config"
            ):
                release.status(ops_root, fetch=False, verify_github=False)

    def make_data_sync_repos(self, ops_root: Path) -> None:
        for name in release.DATA_DIRS:
            path = ops_root / name
            make_repo(path)
            git(
                path,
                "update-ref",
                "refs/remotes/origin/master",
                git(path, "rev-parse", "HEAD"),
            )

    def test_memory_sync_syncs_data_drift(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            ops_root = Path(directory) / "ops"
            ops_root.mkdir()
            self.make_data_sync_repos(ops_root)
            data_commits: dict[str, str] = {}
            for name, prefix in release.DATA_DIRS.items():
                path = ops_root / name
                released = git(path, "rev-parse", "HEAD")
                data_commits[name] = commit_file(
                    path, f"{prefix}fact.md", "fact\n", "data"
                )
                git(
                    path,
                    "update-ref",
                    "refs/remotes/origin/master",
                    data_commits[name],
                )
                git(path, "reset", "--hard", released)

            release.memory_sync(ops_root, fetch=False, verify_github=False)

            for name, commit in data_commits.items():
                self.assertEqual(git(ops_root / name, "rev-parse", "HEAD"), commit)

    def test_memory_sync_syncs_code_drift_too(self) -> None:
        # Until 2026-08-23 this raised: memory-sync refused whenever origin/master
        # held any unreleased change outside the data dir. The coordinated-release
        # regime that justified the gate is retired, so a code commit on the remote
        # is now just something to rebase onto.
        with tempfile.TemporaryDirectory() as directory:
            ops_root = Path(directory) / "ops"
            ops_root.mkdir()
            self.make_data_sync_repos(ops_root)
            path = ops_root / "site-private-djbclark"
            released = git(path, "rev-parse", "HEAD")
            code_commit = commit_file(path, "AGENTS.md", "changed\n", "code")
            git(path, "update-ref", "refs/remotes/origin/master", code_commit)
            git(path, "reset", "--hard", released)

            release.memory_sync(ops_root, fetch=False, verify_github=False)

            self.assertEqual(git(path, "rev-parse", "HEAD"), code_commit)

    def test_memory_sync_requires_clean_tree(self) -> None:
        # The one guard that survives: never rebase over uncommitted work.
        with tempfile.TemporaryDirectory() as directory:
            ops_root = Path(directory) / "ops"
            ops_root.mkdir()
            self.make_data_sync_repos(ops_root)
            (ops_root / "site-private-djbclark" / "AGENTS.md").write_text("dirty\n")

            with self.assertRaises(release.ReleaseError):
                release.memory_sync(ops_root, fetch=False, verify_github=False)


def completed(args: tuple[str, ...], returncode: int, stdout: str = "") -> subprocess.CompletedProcess[str]:
    return subprocess.CompletedProcess(args, returncode, stdout, "")


class VerifyGithubReleaseTest(unittest.TestCase):
    """Release verification must not depend on the REST get-by-tag index.

    See verify_github_release's docstring: that index 404'd for a release
    that existed, so `gh release list` is primary and by-tag is fallback.
    """

    def fake_run(
        self,
        *,
        list_payload: object | None = None,
        list_rc: int = 0,
        view_payload: object | None = None,
        view_rc: int = 0,
    ):
        calls: list[tuple[str, ...]] = []

        def _run(*args: str, cwd: Path, check: bool = True) -> subprocess.CompletedProcess[str]:
            calls.append(args)
            if "list" in args:
                body = "" if list_payload is None else json.dumps(list_payload)
                return completed(args, list_rc, body)
            if "view" in args:
                body = "" if view_payload is None else json.dumps(view_payload)
                return completed(args, view_rc, body)
            raise AssertionError(f"unexpected command: {args}")

        return _run, calls

    def test_accepts_release_found_via_list_without_using_by_tag(self) -> None:
        _run, calls = self.fake_run(
            list_payload=[
                {"tagName": "ops-v1.3.26", "isDraft": False, "isPrerelease": False},
                {"tagName": "ops-v1.3.25", "isDraft": False, "isPrerelease": False},
            ],
            # by-tag is the broken endpoint; make it fail loudly if consulted
            view_rc=1,
        )
        with patch.object(release, "run", _run):
            release.verify_github_release("site-private", "ops-v1.3.25", Path("."))
        self.assertTrue(any("list" in call for call in calls))
        self.assertFalse(any("view" in call for call in calls))

    def test_list_lookup_includes_drafts(self) -> None:
        _run, calls = self.fake_run(list_payload=[])
        with patch.object(release, "run", _run), self.assertRaises(release.ReleaseError):
            release.verify_github_release("site-private", "ops-v1.3.25", Path("."))
        list_call = next(call for call in calls if "list" in call)
        self.assertNotIn("--exclude-drafts", list_call)
        self.assertNotIn("--exclude-pre-releases", list_call)

    def test_falls_back_to_by_tag_when_outside_list_window(self) -> None:
        _run, calls = self.fake_run(
            list_payload=[
                {"tagName": "ops-v9.9.9", "isDraft": False, "isPrerelease": False}
            ],
            view_payload={
                "tagName": "ops-v1.0.0",
                "isDraft": False,
                "isPrerelease": False,
            },
        )
        with patch.object(release, "run", _run):
            release.verify_github_release("stayturgid", "ops-v1.0.0", Path("."))
        self.assertTrue(any("view" in call for call in calls))

    def test_rejects_draft_found_via_list(self) -> None:
        _run, _ = self.fake_run(
            list_payload=[
                {"tagName": "ops-v1.3.25", "isDraft": True, "isPrerelease": False}
            ],
            view_rc=1,
        )
        with patch.object(release, "run", _run):
            with self.assertRaisesRegex(release.ReleaseError, "not a published stable"):
                release.verify_github_release("site-private", "ops-v1.3.25", Path("."))

    def test_rejects_prerelease_found_via_list(self) -> None:
        _run, _ = self.fake_run(
            list_payload=[
                {"tagName": "ops-v1.3.25", "isDraft": False, "isPrerelease": True}
            ],
            view_rc=1,
        )
        with patch.object(release, "run", _run):
            with self.assertRaisesRegex(release.ReleaseError, "not a published stable"):
                release.verify_github_release("site-private", "ops-v1.3.25", Path("."))

    def test_raises_when_neither_lookup_finds_the_release(self) -> None:
        _run, _ = self.fake_run(list_payload=[], view_rc=1)
        with patch.object(release, "run", _run):
            with self.assertRaisesRegex(release.ReleaseError, "has no GitHub release"):
                release.verify_github_release("site-private", "ops-v1.3.25", Path("."))

    def test_survives_unparseable_list_output(self) -> None:
        def _run(*args: str, cwd: Path, check: bool = True):
            if "list" in args:
                return completed(args, 0, "not json")
            return completed(
                args,
                0,
                json.dumps(
                    {"tagName": "ops-v1.3.25", "isDraft": False, "isPrerelease": False}
                ),
            )

        with patch.object(release, "run", _run):
            release.verify_github_release("site-private", "ops-v1.3.25", Path("."))


class HardeningGuardsTest(unittest.TestCase):
    def test_python39_compatibility_and_no_typing_self(self) -> None:
        import ast

        source = SCRIPT.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(SCRIPT), feature_version=(3, 9))
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module == "typing":
                imported = {alias.name for alias in node.names}
                self.assertNotIn("Self", imported)
        self.assertEqual(
            release.OpsReleaseLock.__enter__.__annotations__.get("return"),
            "OpsReleaseLock",
        )

    def test_run_validates_args_cwd_and_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            cwd = Path(directory)
            with self.assertRaisesRegex(release.ReleaseError, "empty command"):
                release.run(cwd=cwd)
            with self.assertRaisesRegex(release.ReleaseError, "NUL"):
                release.run("echo", "bad\x00arg", cwd=cwd)
            with self.assertRaisesRegex(release.ReleaseError, "NUL"):
                release.run("echo", "ok", cwd=Path(directory + "\x00bad"))
            for bad_timeout in (
                True,
                False,
                0,
                -1.0,
                float("nan"),
                float("inf"),
                float("-inf"),
                release.MAX_SUBPROCESS_TIMEOUT + 1,
                10**1000,
                "10",
            ):
                with self.subTest(timeout=bad_timeout), self.assertRaisesRegex(
                    release.ReleaseError, "invalid subprocess timeout"
                ):
                    release.run("echo", "ok", cwd=cwd, timeout=bad_timeout)  # type: ignore[arg-type]

    def test_run_passes_hardened_kwargs_and_handles_failures(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            cwd = Path(directory)
            captured_kwargs: dict[str, object] = {}

            def fake_subproc(args, **kwargs):
                captured_kwargs.update(kwargs)
                return completed(tuple(args), 0, "ok\n")

            with patch.object(release.subprocess, "run", side_effect=fake_subproc):
                result = release.run("echo", "ok", cwd=cwd)
            self.assertEqual(result.stdout, "ok\n")
            self.assertEqual(captured_kwargs["stdin"], subprocess.DEVNULL)
            self.assertEqual(captured_kwargs["encoding"], "utf-8")
            self.assertEqual(captured_kwargs["errors"], "replace")
            self.assertEqual(
                captured_kwargs["timeout"], release.DEFAULT_SUBPROCESS_TIMEOUT
            )

            with patch.object(
                release.subprocess,
                "run",
                side_effect=subprocess.TimeoutExpired(["git"], 1.0),
            ), self.assertRaisesRegex(release.ReleaseError, "timed out"):
                release.run("git", "status", cwd=cwd, timeout=1.0)

            with patch.object(
                release.subprocess,
                "run",
                side_effect=OSError("boom\x1b[31m\nnext"),
            ), self.assertRaises(release.ReleaseError) as ctx:
                release.run("git", "status", cwd=cwd)
            self.assertNotIn("\x1b", str(ctx.exception))
            self.assertNotIn("\n", str(ctx.exception))

            for bad_rc in (False, None):
                with self.subTest(returncode=bad_rc):
                    fake_res = subprocess.CompletedProcess(
                        ("git", "status"), bad_rc, "", "bad\x1b[32mstatus"
                    )
                    with patch.object(
                        release.subprocess, "run", return_value=fake_res
                    ), self.assertRaisesRegex(
                        release.ReleaseError, "non-integer status"
                    ) as ctx:
                        release.run("git", "status", cwd=cwd)
                    self.assertNotIn("\x1b", str(ctx.exception))
                    with patch.object(release, "run", return_value=fake_res):
                        self.assertFalse(release.is_ancestor(cwd, "a", "b"))
                    self.assertIsNone(
                        release._release_json(
                            subprocess.CompletedProcess(("gh",), bad_rc, "[]", "")
                        )
                    )

    def test_rollback_rejects_non_int_returncode(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory) / "repo"
            head = make_repo(repo)
            plan = release.ReleasePlan(
                name="repo",
                path=repo,
                tag="ops-v1.0.0",
                current_commit=head,
                target_commit=head,
            )

            def fake_run(*args: str, cwd: Path, check: bool = True):
                if "reset" in args:
                    return subprocess.CompletedProcess(args, False, "", "")
                return completed(args, 0, "")

            with patch.object(
                release, "run", side_effect=fake_run
            ), self.assertRaisesRegex(release.ReleaseError, "rollback reset failed"):
                release.rollback_release_plan(plan)

    def test_strict_json_in_declared_version_and_release_json(self) -> None:
        repo = Path("repo")
        bad_payloads = [
            "[]",
            '"text"',
            json.dumps({"schema": True, "suite": "djbclark-ops", "version": "1.0.0"}),
            json.dumps({"schema": 1.0, "suite": "djbclark-ops", "version": "1.0.0"}),
            json.dumps({"schema": 1, "suite": "other", "version": "1.0.0"}),
            json.dumps({"schema": 1, "suite": "djbclark-ops", "version": "   "}),
            json.dumps({"schema": 1, "suite": "djbclark-ops", "version": "1.0.0\n"}),
            '{"schema": 1, "suite": "djbclark-ops", "version": "1.0.0", "extra": 1e999}',
            '{"schema": 1, "suite": "djbclark-ops", "version": "1.0.0", "extra": NaN}',
            '{"schema": 1, "schema": 1, "suite": "djbclark-ops", "version": "1.0.0"}',
        ]
        for payload in bad_payloads:
            with self.subTest(payload=payload), patch.object(
                release, "git", return_value=payload
            ), self.assertRaises(release.ReleaseError):
                release.declared_version(repo, "HEAD")

        with patch.object(release, "git", return_value="{}"), patch.object(
            release.json, "loads", side_effect=RecursionError("deep")
        ), self.assertRaisesRegex(release.ReleaseError, "invalid JSON"):
            release.declared_version(repo, "HEAD")

        for raw in (
            '{"a": 1, "a": 2}',
            '{"x": 1e999}',
            '{"x": Infinity}',
            "[]\x00",
        ):
            self.assertIsNone(release._release_json(completed(("gh",), 0, raw)))

    def test_read_active_claim_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            claim = root / "claim.json"
            real_target = root / "real.json"
            real_target.write_text(
                json.dumps({"schema": 1, "version": "1.2.3"}),
                encoding="utf-8",
            )
            with patch.dict(os.environ, {"SITE_OPS_RELEASE_CLAIM": str(claim)}):
                # Valid regular file
                claim.write_text(
                    json.dumps({"schema": 1, "version": "1.2.3"}),
                    encoding="utf-8",
                )
                self.assertEqual(
                    release.read_active_claim(),
                    {"schema": 1, "version": "1.2.3"},
                )
                # Symlink
                claim.unlink()
                claim.symlink_to(real_target)
                self.assertIsNone(release.read_active_claim())
                claim.unlink()
                # FIFO
                if hasattr(os, "mkfifo"):
                    os.mkfifo(claim)
                    self.assertIsNone(release.read_active_claim())
                    claim.unlink()
                # Oversized
                claim.write_bytes(b" " * (release.MAX_CLAIM_BYTES + 1))
                self.assertIsNone(release.read_active_claim())
                # Malformed / non-UTF-8 / dup key / non-finite / bool schema / non-dict
                for raw_bytes in (
                    b"{bad",
                    b"\xff\xfe",
                    b'{"schema": 1, "schema": 1, "version": "1.0.0"}',
                    b'{"schema": 1, "n": 1e999}',
                    b'{"schema": true, "version": "1.0.0"}',
                    b"[]",
                ):
                    with self.subTest(raw=raw_bytes):
                        claim.write_bytes(raw_bytes)
                        self.assertIsNone(release.read_active_claim())
                # RecursionError
                claim.write_text('{"schema": 1}', encoding="utf-8")
                with patch.object(
                    release.json, "loads", side_effect=RecursionError("deep")
                ):
                    self.assertIsNone(release.read_active_claim())

    def test_write_file_atomically_guards_symlink_mode_fd_and_cleanup(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            victim = root / "victim.txt"
            victim.write_text("keep", encoding="utf-8")
            link = root / "link.txt"
            link.symlink_to(victim)
            with self.assertRaisesRegex(release.ReleaseError, "non-regular"):
                release.write_file_atomically(link, b"new", 0o600)
            self.assertEqual(victim.read_text(encoding="utf-8"), "keep")

            dangling = root / "dangling.txt"
            dangling.symlink_to(root / "missing.txt")
            with self.assertRaisesRegex(release.ReleaseError, "non-regular"):
                release.write_file_atomically(dangling, b"new", 0o600)

            target = root / "out.txt"
            for bad_mode in (True, -1, 0o10000):
                with self.assertRaisesRegex(release.ReleaseError, "invalid file mode"):
                    release.write_file_atomically(target, b"x", bad_mode)  # type: ignore[arg-type]

            with patch.object(
                release.os, "replace", side_effect=RuntimeError("replace failed")
            ), self.assertRaisesRegex(RuntimeError, "replace failed"):
                release.write_file_atomically(target, b"x", 0o600)
            self.assertEqual(list(root.glob(".out.txt.release-*")), [])

            closed_fds: list[int] = []
            real_close = os.close

            def track_close(fd: int) -> None:
                closed_fds.append(fd)
                real_close(fd)

            with patch.object(
                release.os, "fdopen", side_effect=OSError("fdopen failed")
            ), patch.object(
                release.os, "close", side_effect=track_close
            ), self.assertRaisesRegex(OSError, "fdopen failed"):
                release.write_file_atomically(target, b"x", 0o600)
            self.assertEqual(len(closed_fds), 2)
            self.assertEqual(list(root.glob(".out.txt.release-*")), [])

            release.write_file_atomically(target, b"ok", 0o640)
            self.assertEqual(target.read_bytes(), b"ok")
            self.assertEqual(target.stat().st_mode & 0o777, 0o640)

    def test_local_file_helpers_reject_fifo_symlink_and_oversized(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repo = root / "site-private-djbclark"
            make_repo(repo, tracked_codex_config=True)
            (repo / release.LOCAL_CODEX_CONFIG).unlink()
            (repo / ".gitignore").write_text(
                f"/{release.LOCAL_CODEX_CONFIG}\n",
                encoding="utf-8",
            )
            example = repo / release.LOCAL_CODEX_CONFIG_EXAMPLE
            example.parent.mkdir(parents=True, exist_ok=True)
            example.write_text('model = "example"\n', encoding="utf-8")
            target = commit_all(repo, "remove tracked config")
            git(repo, "reset", "--hard", "ops-v1.0.0")
            local_config = repo / release.LOCAL_CODEX_CONFIG
            outside = root / "outside.toml"
            outside.write_text("secret\n", encoding="utf-8")
            migration = release.LocalFileMigration(
                release.LOCAL_CODEX_CONFIG,
                b"secret\n",
                0o600,
            )

            # Symlink
            local_config.unlink()
            local_config.symlink_to(outside)
            self.assertFalse(release.local_file_matches(repo, migration))
            with self.assertRaises(release.ReleaseError):
                release.inspect_local_file_migration(
                    "site-private-djbclark", repo, "ops-v1.0.0", target
                )

            # FIFO
            local_config.unlink()
            if hasattr(os, "mkfifo"):
                os.mkfifo(local_config)
                self.assertFalse(release.local_file_matches(repo, migration))
                with self.assertRaises(release.ReleaseError):
                    release.inspect_local_file_migration(
                        "site-private-djbclark", repo, "ops-v1.0.0", target
                    )
                local_config.unlink()

            # Oversized (patch limit down so test stays fast)
            local_config.write_bytes(b"1234567890")
            with patch.object(
                release, "MAX_LOCAL_FILE_BYTES", 4
            ), self.assertRaises(release.ReleaseError):
                release._read_regular_bytes_and_mode(local_config, max_bytes=4)
            with patch.object(
                release,
                "_read_regular_bytes_and_mode",
                side_effect=release.ReleaseError("file exceeds limit"),
            ):
                self.assertFalse(release.local_file_matches(repo, migration))
                with self.assertRaisesRegex(release.ReleaseError, "oversized"):
                    release.inspect_local_file_migration(
                        "site-private-djbclark", repo, "ops-v1.0.0", target
                    )

            # Backup symlink / FIFO / oversized in recover_local_file_backup
            backup = release.local_file_backup_path(repo)
            backup.parent.mkdir(parents=True, exist_ok=True)
            backup.symlink_to(root / "nonexistent-target")
            with self.assertRaises(release.ReleaseError):
                release.recover_local_file_backup(repo)
            backup.unlink()
            if hasattr(os, "mkfifo"):
                os.mkfifo(backup)
                with self.assertRaises(release.ReleaseError):
                    release.recover_local_file_backup(repo)
                backup.unlink()
            backup.write_bytes(b"backup")
            with patch.object(
                release,
                "_read_regular_bytes_and_mode",
                side_effect=release.ReleaseError("file exceeds limit"),
            ), self.assertRaises(release.ReleaseError):
                release.recover_local_file_backup(repo)

    def test_ops_release_lock_hardening(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lock_path = root / "state" / "ops-release.lock"
            lock_path.parent.mkdir(parents=True)
            target = root / "target.txt"
            target.write_text("x", encoding="utf-8")

            with patch.dict(os.environ, {"SITE_OPS_RELEASE_LOCK": str(lock_path)}):
                # Symlink refusal
                lock_path.symlink_to(target)
                with self.assertRaises(
                    release.ReleaseError
                ), release.OpsReleaseLock():
                    pass
                lock_path.unlink()

                # FIFO refusal
                if hasattr(os, "mkfifo"):
                    os.mkfifo(lock_path)
                    with self.assertRaises(
                        release.ReleaseError
                    ), release.OpsReleaseLock():
                        pass
                    lock_path.unlink()

                # Pre-existing 0o644 tightened to 0o600, note & host sanitized
                lock_path.write_text("old", encoding="utf-8")
                lock_path.chmod(0o644)
                with patch.object(
                    release.socket, "gethostname", return_value="host\n\x1b[31m1"
                ), release.OpsReleaseLock(note="deploy\n1.0.0\x1b[0m"):
                    self.assertEqual(lock_path.stat().st_mode & 0o777, 0o600)
                    content = lock_path.read_text(encoding="utf-8")
                self.assertEqual(content.count("\n"), 1)
                self.assertNotIn("\x1b", content)
                self.assertIn("host=host 1", content)
                self.assertIn("deploy 1.0.0", content)

                # KeyboardInterrupt during blocking flock closes fd
                closed_fds: list[int] = []
                real_close = os.close

                def track_close(fd: int) -> None:
                    closed_fds.append(fd)
                    real_close(fd)

                flock_calls = 0

                def interrupting_flock(fd: int, op: int) -> None:
                    nonlocal flock_calls
                    flock_calls += 1
                    if flock_calls == 1:
                        raise BlockingIOError("contended")
                    raise KeyboardInterrupt()

                lock = release.OpsReleaseLock(note="interrupt")
                with patch.object(
                    release.fcntl, "flock", side_effect=interrupting_flock
                ), patch.object(
                    release.os, "close", side_effect=track_close
                ), self.assertRaises(KeyboardInterrupt):
                    lock.__enter__()
                self.assertEqual(lock.fd, -1)
                self.assertEqual(len(closed_fds), 1)

                # __exit__ clears fd even when unlock and close raise
                lock2 = release.OpsReleaseLock(note="exit")
                lock2.fd = 999
                with patch.object(
                    release.fcntl, "flock", side_effect=OSError("unlock failed")
                ), patch.object(
                    release.os, "close", side_effect=OSError("close failed")
                ), self.assertRaises(OSError):
                    lock2.__exit__(None, None, None)
                self.assertEqual(lock2.fd, -1)

    def test_safe_home_and_env_path_validation(self) -> None:
        clean_env = {
            key: value
            for key, value in os.environ.items()
            if key
            not in {
                "HOME",
                "OPS_ROOT",
                "XDG_STATE_HOME",
                "SITE_OPS_RELEASE_LOCK",
                "SITE_OPS_RELEASE_CLAIM",
                "SITE_OPS_RELEASE_STATE",
            }
        }
        for bad_home in (None, "", "   ", "bad\nhome", "bad\x00home"):
            env = dict(clean_env)
            if bad_home is not None:
                env["HOME"] = bad_home
            with self.subTest(home=bad_home), patch.object(
                release.os, "environ", env
            ), patch(
                "pwd.getpwuid", side_effect=AssertionError("pwd fallback used")
            ):
                with self.assertRaises(release.ReleaseError):
                    release._safe_home()
                with self.assertRaises(release.ReleaseError):
                    release.default_lock_path()
                with self.assertRaises(release.ReleaseError):
                    release.parse_args(["status"])

        # Explicit --ops-root and OPS_ROOT work when HOME is unset
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(release.os, "environ", dict(clean_env)):
                args = release.parse_args(["--ops-root", directory, "status"])
                self.assertEqual(args.ops_root, Path(directory))
            env_with_ops = dict(clean_env)
            env_with_ops["OPS_ROOT"] = directory
            with patch.object(release.os, "environ", env_with_ops):
                args = release.parse_args(["status"])
                self.assertEqual(args.ops_root, Path(directory))

        for var_name in (
            "SITE_OPS_RELEASE_LOCK",
            "SITE_OPS_RELEASE_CLAIM",
            "SITE_OPS_RELEASE_STATE",
            "XDG_STATE_HOME",
            "OPS_ROOT",
        ):
            for bad_val in ("bad\npath", "bad\x00path", "   "):
                env = dict(clean_env)
                env["HOME"] = "/valid-home"
                env[var_name] = bad_val
                with self.subTest(var=var_name, value=bad_val), patch.object(
                    release.os, "environ", env
                ), self.assertRaises(release.ReleaseError):
                    if var_name == "SITE_OPS_RELEASE_LOCK":
                        release.default_lock_path()
                    elif var_name in (
                        "SITE_OPS_RELEASE_CLAIM",
                        "SITE_OPS_RELEASE_STATE",
                        "XDG_STATE_HOME",
                    ):
                        release.default_claim_path()
                    else:
                        release.parse_args(["status"])

        with self.assertRaises(release.ReleaseError):
            release.parse_args(["--ops-root", "bad\npath", "status"])
        with self.assertRaises(release.ReleaseError):
            release.parse_args(["--ops-root", "bad\x00path", "status"])
        with self.assertRaises(release.ReleaseError):
            release._expand_user_path("~otheruser/ops", "--ops-root")

    def test_main_handles_interrupt_value_error_and_claim_exit_codes(self) -> None:
        import io
        from contextlib import redirect_stderr

        stderr = io.StringIO()
        with patch.object(
            release, "status", side_effect=KeyboardInterrupt()
        ), redirect_stderr(stderr):
            rc = release.main(["--ops-root", "ops", "status"])
        self.assertEqual(rc, 130)

        stderr = io.StringIO()
        with patch.object(
            release,
            "status",
            side_effect=ValueError("bad\x1b[31m\nvalue"),
        ), redirect_stderr(stderr):
            rc = release.main(["--ops-root", "ops", "status"])
        self.assertEqual(rc, 1)
        self.assertNotIn("\x1b", stderr.getvalue())
        self.assertIn("ERROR: bad value", stderr.getvalue())

        for msg in (
            "active ops-release claim is for 1.0.0, not 2.0.0",
            "no ops-release claim; run claim begin",
        ):
            stderr = io.StringIO()
            with patch.object(
                release, "status", side_effect=release.ReleaseError(msg)
            ), redirect_stderr(stderr):
                rc = release.main(["--ops-root", "ops", "status"])
            self.assertEqual(rc, release.EX_TEMPFAIL)

    def test_write_file_atomically_refuses_symlinked_parent_without_mutating(
        self,
    ) -> None:
        import errno

        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            real_dir = root / "real_dir"
            real_dir.mkdir()
            link_dir = root / "link_dir"
            link_dir.symlink_to(real_dir)
            target = link_dir / "out.txt"

            with self.assertRaisesRegex(
                release.ReleaseError, "non-directory or symlink parent"
            ):
                release.write_file_atomically(target, b"new", 0o600)
            self.assertFalse((real_dir / "out.txt").exists())
            self.assertEqual(list(real_dir.iterdir()), [])

            existing = real_dir / "out.txt"
            existing.write_bytes(b"keep")
            with self.assertRaisesRegex(
                release.ReleaseError, "non-directory or symlink parent"
            ):
                release.write_file_atomically(target, b"new", 0o600)
            self.assertEqual(existing.read_bytes(), b"keep")
            self.assertEqual(list(real_dir.glob(".out.txt.release-*")), [])

            # Simulated swap between lstat and open (ENOTDIR / ELOOP)
            real_target = real_dir / "swap.txt"
            for err_code in (errno.ENOTDIR, errno.ELOOP):
                with self.subTest(errno=err_code), patch.object(
                    release.os,
                    "open",
                    side_effect=OSError(err_code, "symlink parent"),
                ), self.assertRaisesRegex(
                    release.ReleaseError, "non-directory or symlink parent"
                ):
                    release.write_file_atomically(real_target, b"new", 0o600)
            self.assertFalse(real_target.exists())
            self.assertEqual(list(real_dir.glob(".swap.txt.release-*")), [])

    def test_ops_release_lock_refuses_symlinked_parent_without_creating_lock(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            real_dir = root / "real_dir"
            real_dir.mkdir()
            link_dir = root / "link_dir"
            link_dir.symlink_to(real_dir)
            lock_path = link_dir / "ops.lock"
            with patch.dict(
                os.environ, {"SITE_OPS_RELEASE_LOCK": str(lock_path)}
            ), self.assertRaisesRegex(
                release.ReleaseError, "real non-symlink directory"
            ), release.OpsReleaseLock():
                pass
            self.assertFalse((real_dir / "ops.lock").exists())
            self.assertEqual(list(real_dir.iterdir()), [])

    def test_unicode_controls_and_url_scrubbing_in_sanitize_text(self) -> None:
        for bad in ("\u202e", "\u2028", "\u2029", "\x85", "\ufeff"):
            with self.subTest(char=repr(bad)):
                self.assertTrue(release._has_control_chars(f"a{bad}b"))
        self.assertEqual(release._sanitize_text("a\u202eb\u2028c\u2029d"), "a b c d")

        raw = "failed cloning https://user:pw@example.com/repo?token=abc#frag now"
        sanitized = release._sanitize_text(raw)
        self.assertEqual(sanitized, "failed cloning https://example.com/repo now")
        for secret in ("user", "pw", "token", "abc", "frag"):
            self.assertNotIn(secret, sanitized)
        self.assertEqual(
            release._sanitize_text("https://example.com/@user/repo"),
            "https://example.com/@user/repo",
        )

        fake_res = subprocess.CompletedProcess(
            ("git", "fetch"),
            128,
            "",
            "fatal: unable to access 'https://user:pw@example.com/repo?token=abc#frag'",
        )
        with patch.object(
            release.subprocess, "run", return_value=fake_res
        ), self.assertRaises(release.ReleaseError) as ctx:
            release.run("git", "fetch", cwd=Path("."))
        self.assertIn("https://example.com/repo", str(ctx.exception))
        for secret in ("user", "pw", "token", "abc", "frag"):
            self.assertNotIn(secret, str(ctx.exception))

    def test_safe_home_and_expand_user_path_reject_outer_space_and_abs_suffix(
        self,
    ) -> None:
        for bad_home in (
            " /virtual/home ",
            "/virtual/home ",
            " /virtual/home",
            "relative/home",
            "a\u202eb",
        ):
            with self.subTest(home=bad_home), patch.dict(
                os.environ, {"HOME": bad_home}, clear=False
            ), self.assertRaises(release.ReleaseError):
                release._safe_home()

        for bad_path in (
            "  /a/b  ",
            "/a/b ",
            " /a/b",
            "~//etc/passwd",
            "~/\\etc/passwd",
        ):
            with self.subTest(path=bad_path), patch.dict(
                os.environ, {"HOME": "/virtual/home"}, clear=False
            ), self.assertRaises(release.ReleaseError):
                release._expand_user_path(bad_path, "X")

    def test_main_catches_recursion_error_and_release_json_caps_stdout(self) -> None:
        import io
        from contextlib import redirect_stderr

        stderr = io.StringIO()
        with patch.object(
            release, "status", side_effect=RecursionError("deep")
        ), redirect_stderr(stderr):
            rc = release.main(["--ops-root", "ops", "status"])
        self.assertEqual(rc, 1)
        self.assertIn("ERROR: deep", stderr.getvalue())

        with patch.object(release, "MAX_RELEASE_JSON_BYTES", 10):
            self.assertEqual(release._release_json(completed(("gh",), 0, "[]")), [])
            self.assertIsNone(
                release._release_json(completed(("gh",), 0, "[" + (" " * 10) + "]"))
            )
            # 10 chars, > 10 UTF-8 bytes
            self.assertIsNone(
                release._release_json(completed(("gh",), 0, '{"a":"éé"}'))
            )
