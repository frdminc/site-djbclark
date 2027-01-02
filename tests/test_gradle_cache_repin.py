"""Tests for bin/gradle-cache-repin (Cosign root-key + SLSA provenance verification)."""

import base64
from datetime import datetime, timezone
import importlib.machinery
import importlib.util
import json
from pathlib import Path
import subprocess
from unittest import mock

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "bin" / "gradle-cache-repin"


def _load_module():
    loader = importlib.machinery.SourceFileLoader("gradle_cache_repin", str(SCRIPT))
    spec = importlib.util.spec_from_loader("gradle_cache_repin", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


gcr = _load_module()

SAMPLE_DIGEST = "sha256:" + "a" * 64
SAMPLE_PEM = "-----BEGIN PUBLIC KEY-----\nTESTKEY\n-----END PUBLIC KEY-----\n"
NOW = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc)


def _make_bundle(tag="v0.3.2", digest=SAMPLE_DIGEST, workflow=None, pred_type=None):
    want_ref = f"refs/tags/{tag}"
    payload = {
        "_type": "https://in-toto.io/Statement/v1",
        "predicateType": pred_type or gcr.SLSA_PROVENANCE_V1,
        "subject": [
            {
                "name": "image-production",
                "digest": {"sha256": digest.removeprefix("sha256:")},
            },
        ],
        "predicate": {
            "buildDefinition": {
                "externalParameters": {
                    "ref": want_ref,
                    "workflow": workflow or f"{gcr.EXPECTED_WORKFLOW_PREFIX}{want_ref}",
                }
            }
        },
    }
    encoded = base64.b64encode(json.dumps(payload).encode()).decode()
    return {"dsseEnvelope": {"payload": encoded}}


def test_pinned_root_key_exists_and_is_pem():
    assert gcr.ROOT_KEY.is_file()
    text = gcr.ROOT_KEY.read_text()
    assert "-----BEGIN PUBLIC KEY-----" in text
    assert "-----END PUBLIC KEY-----" in text


def test_validate_key_manifest_accepts_active_key():
    manifest = {"public_key": SAMPLE_PEM, "valid_from": "2026-11-28T00:00:00Z"}
    assert gcr.validate_key_manifest(manifest, now=NOW) == SAMPLE_PEM


def test_validate_key_manifest_rejects_not_yet_valid():
    manifest = {"public_key": SAMPLE_PEM, "valid_from": "2026-12-11T00:00:00Z"}
    with pytest.raises(SystemExit):
        gcr.validate_key_manifest(manifest, now=NOW)


def test_validate_key_manifest_rejects_expired():
    manifest = {
        "public_key": SAMPLE_PEM,
        "valid_from": "2026-11-01T00:00:00Z",
        "valid_to": "2026-12-10T12:00:00Z",
    }
    with pytest.raises(SystemExit):
        gcr.validate_key_manifest(manifest, now=NOW)


def test_validate_key_manifest_rejects_revoked():
    manifest = {
        "public_key": SAMPLE_PEM,
        "valid_from": "2026-11-01T00:00:00Z",
        "revoked_at": "2026-12-09T00:00:00Z",
    }
    with pytest.raises(SystemExit):
        gcr.validate_key_manifest(manifest, now=NOW)


def test_validate_key_manifest_rejects_naive_timestamp():
    manifest = {"public_key": SAMPLE_PEM, "valid_from": "2026-11-01T00:00:00"}
    with pytest.raises(SystemExit):
        gcr.validate_key_manifest(manifest, now=NOW)


def test_validate_provenance_bundle_accepts_valid():
    bundle = _make_bundle()
    gcr.validate_provenance_bundle(
        bundle,
        tag="v0.3.2",
        digest=SAMPLE_DIGEST,
        digests_map={"image-production": SAMPLE_DIGEST},
    )


def test_validate_provenance_bundle_rejects_digests_json_mismatch():
    bundle = _make_bundle()
    with pytest.raises(SystemExit):
        gcr.validate_provenance_bundle(
            bundle,
            tag="v0.3.2",
            digest=SAMPLE_DIGEST,
            digests_map={"image-production": "sha256:" + "b" * 64},
        )


def test_validate_provenance_bundle_rejects_subject_digest_mismatch():
    bundle = _make_bundle(digest="sha256:" + "b" * 64)
    with pytest.raises(SystemExit):
        gcr.validate_provenance_bundle(
            bundle,
            tag="v0.3.2",
            digest=SAMPLE_DIGEST,
            digests_map={"image-production": SAMPLE_DIGEST},
        )


def test_validate_provenance_bundle_rejects_tag_replay():
    bundle = _make_bundle(tag="v0.3.1")
    with pytest.raises(SystemExit):
        gcr.validate_provenance_bundle(
            bundle,
            tag="v0.3.2",
            digest=SAMPLE_DIGEST,
            digests_map={"image-production": SAMPLE_DIGEST},
        )


def test_validate_provenance_bundle_rejects_wrong_workflow():
    wf = "https://github.com/evil/repo/.github/workflows/release.yml@refs/tags/v0.3.2"
    bundle = _make_bundle(workflow=wf)
    with pytest.raises(SystemExit):
        gcr.validate_provenance_bundle(
            bundle,
            tag="v0.3.2",
            digest=SAMPLE_DIGEST,
            digests_map={"image-production": SAMPLE_DIGEST},
        )


def test_verify_full_flow_and_new_bundle_fallback(tmp_path, capsys):
    root_key = tmp_path / "root.pub"
    root_key.write_text(SAMPLE_PEM)
    calls = []
    manifest_json = json.dumps(
        {
            "key_id": "k1",
            "public_key": SAMPLE_PEM,
            "valid_from": "2026-11-28T00:00:00Z",
        }
    )

    def fake_run(cmd, cwd=None, text=False, capture_output=True, check=False, timeout=None):
        assert check is False
        assert timeout is not None and timeout > 0
        calls.append(cmd)
        if cmd[:3] == ["gh", "release", "download"]:
            out_dir = Path(cmd[cmd.index("-D") + 1])
            (out_dir / "release-key-manifest.json").write_text(manifest_json)
            (out_dir / "release-key-manifest.sig").write_text("SIG")
            (out_dir / "provenance.bundle.json").write_text(json.dumps(_make_bundle()))
            (out_dir / "digests.json").write_text(
                json.dumps({"image-production": SAMPLE_DIGEST})
            )
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[:2] == ["gh", "api"] and "release-key-manifest.json" in cmd[2]:
            return subprocess.CompletedProcess(cmd, 0, manifest_json.encode(), b"")
        if cmd[:2] == ["gh", "api"] and "release-key-manifest.sig" in cmd[2]:
            return subprocess.CompletedProcess(cmd, 0, b"SIG", b"")
        if cmd[:2] == ["cosign", "verify"] and "--new-bundle-format=false" in cmd:
            return subprocess.CompletedProcess(
                cmd, 1, "", "no matching signatures exist"
            )
        return subprocess.CompletedProcess(cmd, 0, "Verified OK", "")

    with mock.patch.object(gcr.subprocess, "run", side_effect=fake_run):
        gcr.verify("v0.3.2", SAMPLE_DIGEST, root_key=root_key, now=NOW)

    out = capsys.readouterr().out
    assert "Provenance verified" in out
    assert any("--new-bundle-format=false" in c for c in calls)
    assert any("--new-bundle-format=true" in c for c in calls)
    assert any(
        c[:2] == ["cosign", "verify-blob-attestation"]
        and "--new-bundle-format=true" in c
        for c in calls
    )
    assert any(
        c[:2] == ["gh", "api"] and "release-key-manifest.json" in c[2] for c in calls
    )


def test_verify_rejects_key_revoked_on_main(tmp_path):
    root_key = tmp_path / "root.pub"
    root_key.write_text(SAMPLE_PEM)
    rel_manifest = json.dumps(
        {
            "key_id": "k1",
            "public_key": SAMPLE_PEM,
            "valid_from": "2026-11-28T00:00:00Z",
        }
    )
    revoked_main = json.dumps(
        {
            "key_id": "k1",
            "public_key": SAMPLE_PEM,
            "valid_from": "2026-11-28T00:00:00Z",
            "revoked_at": "2026-12-09T00:00:00Z",
        }
    )

    def fake_run(cmd, cwd=None, text=False, capture_output=True, check=False, timeout=None):
        if cmd[:3] == ["gh", "release", "download"]:
            out_dir = Path(cmd[cmd.index("-D") + 1])
            (out_dir / "release-key-manifest.json").write_text(rel_manifest)
            (out_dir / "release-key-manifest.sig").write_text("SIG")
            (out_dir / "provenance.bundle.json").write_text(json.dumps(_make_bundle()))
            (out_dir / "digests.json").write_text(
                json.dumps({"image-production": SAMPLE_DIGEST})
            )
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[:2] == ["gh", "api"] and "release-key-manifest.json" in cmd[2]:
            return subprocess.CompletedProcess(cmd, 0, revoked_main.encode(), b"")
        if cmd[:2] == ["gh", "api"] and "release-key-manifest.sig" in cmd[2]:
            return subprocess.CompletedProcess(cmd, 0, b"SIG", b"")
        return subprocess.CompletedProcess(cmd, 0, "Verified OK", "")

    with mock.patch.object(gcr.subprocess, "run", side_effect=fake_run):
        with pytest.raises(SystemExit):
            gcr.verify("v0.3.2", SAMPLE_DIGEST, root_key=root_key, now=NOW)


def test_verify_rejects_rotated_key_mismatch_on_main(tmp_path):
    root_key = tmp_path / "root.pub"
    root_key.write_text(SAMPLE_PEM)
    rel_manifest = json.dumps(
        {
            "key_id": "k1",
            "public_key": SAMPLE_PEM,
            "valid_from": "2026-11-28T00:00:00Z",
        }
    )
    rotated_main = json.dumps(
        {
            "key_id": "k2",
            "public_key": SAMPLE_PEM,
            "valid_from": "2026-12-01T00:00:00Z",
        }
    )

    def fake_run(cmd, cwd=None, text=False, capture_output=True, check=False, timeout=None):
        if cmd[:3] == ["gh", "release", "download"]:
            out_dir = Path(cmd[cmd.index("-D") + 1])
            (out_dir / "release-key-manifest.json").write_text(rel_manifest)
            (out_dir / "release-key-manifest.sig").write_text("SIG")
            (out_dir / "provenance.bundle.json").write_text(json.dumps(_make_bundle()))
            (out_dir / "digests.json").write_text(
                json.dumps({"image-production": SAMPLE_DIGEST})
            )
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[:2] == ["gh", "api"] and "release-key-manifest.json" in cmd[2]:
            return subprocess.CompletedProcess(cmd, 0, rotated_main.encode(), b"")
        if cmd[:2] == ["gh", "api"] and "release-key-manifest.sig" in cmd[2]:
            return subprocess.CompletedProcess(cmd, 0, b"SIG", b"")
        return subprocess.CompletedProcess(cmd, 0, "Verified OK", "")

    with mock.patch.object(gcr.subprocess, "run", side_effect=fake_run):
        with pytest.raises(SystemExit):
            gcr.verify("v0.3.2", SAMPLE_DIGEST, root_key=root_key, now=NOW)


def test_validate_provenance_bundle_rejects_non_dict_predicate():
    payload = {
        "predicateType": gcr.SLSA_PROVENANCE_V1,
        "subject": [
            {
                "name": "image-production",
                "digest": {"sha256": SAMPLE_DIGEST.removeprefix("sha256:")},
            }
        ],
        "predicate": "malformed",
    }
    encoded = base64.b64encode(json.dumps(payload).encode()).decode()
    with pytest.raises(SystemExit):
        gcr.validate_provenance_bundle(
            {"dsseEnvelope": {"payload": encoded}},
            tag="v0.3.2",
            digest=SAMPLE_DIGEST,
            digests_map={"image-production": SAMPLE_DIGEST},
        )


def test_validate_provenance_bundle_rejects_non_dict_payload():
    encoded = base64.b64encode(json.dumps(["not-a-dict"]).encode()).decode()
    with pytest.raises(SystemExit):
        gcr.validate_provenance_bundle(
            {"dsseEnvelope": {"payload": encoded}},
            tag="v0.3.2",
            digest=SAMPLE_DIGEST,
            digests_map={"image-production": SAMPLE_DIGEST},
        )


def test_load_json_strict_rejects_malformed_and_duplicate_keys(tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    with pytest.raises(SystemExit):
        gcr._load_json_strict(bad)
    dup = tmp_path / "dup.json"
    dup.write_text('{"dsseEnvelope": {}, "dsseEnvelope": {}}')
    with pytest.raises(SystemExit):
        gcr._load_json_strict(dup)


def test_verify_rejects_bad_tag_and_digest():
    with pytest.raises(SystemExit):
        gcr.verify("0.3.2", SAMPLE_DIGEST)
    with pytest.raises(SystemExit):
        gcr.verify("v0.3.2", "sha256:nothex")


def test_resolve_uses_actual_oci_tag_and_preserves_normalized_version(capsys):
    calls = []

    def fake_http(url, headers=None, method="GET"):
        calls.append((url, method))
        if url == f"https://api.github.com/repos/{gcr.UPSTREAM}/releases/latest":
            return {}, json.dumps({"tag_name": "v0.5.17"}).encode()
        if url == f"https://ghcr.io/token?scope=repository:{gcr.UPSTREAM}:pull":
            return {}, json.dumps({"token": "fixture"}).encode()
        assert url == f"https://ghcr.io/v2/{gcr.UPSTREAM}/manifests/v0.5.17"
        assert method == "HEAD"
        return {
            "Content-Type": gcr.INDEX_TYPES[0],
            "Docker-Content-Digest": SAMPLE_DIGEST,
        }, b""

    with mock.patch.object(gcr, "http", side_effect=fake_http):
        gcr.main(["resolve"])
    assert len(calls) == 3
    assert capsys.readouterr().out == f"tag=v0.5.17\nversion=0.5.17\ndigest={SAMPLE_DIGEST}\n"


def test_resolve_rejects_nonrelease_tag_before_registry_lookup():
    with mock.patch.object(gcr, "http", return_value=({}, b'{"tag_name":"0.5.17"}')) as http:
        with pytest.raises(SystemExit):
            gcr.main(["resolve"])
    assert http.call_count == 1
