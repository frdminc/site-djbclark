"""Documentation and syntax checks for roles/tart_route/REBOOT-CHECKLIST.md."""

from __future__ import annotations

import pathlib
import re
import shutil
import subprocess

import pytest

REPO_ROOT = pathlib.Path(__file__).resolve().parents[1]
ROLE_DIR = REPO_ROOT / "roles" / "tart_route"
CHECKLIST = ROLE_DIR / "REBOOT-CHECKLIST.md"
README = ROLE_DIR / "README.md"
FIX_SCRIPT = ROLE_DIR / "files" / "fix-vmnet-route.sh"
SETUP_SCRIPT = ROLE_DIR / "files" / "tart-route-setup.sh"
CONTAINER_SETUP_SCRIPT = REPO_ROOT / "roles" / "container_route" / "files" / "container-route-setup.sh"

# Build sensitive patterns without embedding literal secret-like markers that
# trigger gitleaks when scanning this test file.
SECRET_PATTERNS = [
    ("private key header", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE " + r"KEY-----")),
    ("GitHub classic token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("AWS access key ID", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "hardcoded serviceAccountToken value",
        re.compile(r"""serviceAccountToken["']?\s*[:=]\s*["']?[A-Za-z0-9+/=_-]{16,}"""),
    ),
    (
        "hardcoded orchard bootstrap token",
        re.compile(r"\borchard-bootstrap-token-[A-Za-z0-9+/=_-]{8,}\b"),
    ),
    (
        "hardcoded ORCHARD_BOOTSTRAP_ADMIN_TOKEN value",
        re.compile(r"""\bORCHARD_BOOTSTRAP_ADMIN_TOKEN\s*=\s*["']?[^"'\s]+"""),
    ),
]

FILE_REF_RE = re.compile(r"(?<![A-Za-z0-9_./-])(roles/[a-z0-9_]+/files/[A-Za-z0-9._-]+|files/[A-Za-z0-9._-]+)")
MD_LINK_RE = re.compile(r"\]\(([^)]+)\)")
MD_TITLE_RE = re.compile(r"""\s+(?:"[^"]*"|'[^']*')\s*$""")


def test_checklist_exists_and_linked_from_readme() -> None:
    assert CHECKLIST.is_file(), f"missing {CHECKLIST}"
    assert README.is_file(), f"missing {README}"
    readme_text = README.read_text(encoding="utf-8")
    assert "](REBOOT-CHECKLIST.md)" in readme_text


@pytest.mark.parametrize("doc", [CHECKLIST, README], ids=lambda p: p.name)
def test_docs_contain_no_raw_secrets_or_local_vm_paths(doc: pathlib.Path) -> None:
    text = doc.read_text(encoding="utf-8")
    for label, pattern in SECRET_PATTERNS:
        assert not pattern.search(text), f"found potential {label} in {doc}"
    for prefix in ("/home/" + "antigravity", "/Users/"):
        assert prefix not in text, f"found forbidden local path {prefix!r} in {doc}"


def test_checklist_file_references_and_links_resolve() -> None:
    text = CHECKLIST.read_text(encoding="utf-8")

    refs = FILE_REF_RE.findall(text)
    assert refs, f"expected at least one files/... reference in {CHECKLIST}"
    for ref in refs:
        target = (REPO_ROOT / ref if ref.startswith("roles/") else ROLE_DIR / ref).resolve()
        assert target.is_relative_to(REPO_ROOT), f"file reference escapes repo root: {ref!r} -> {target}"
        assert target.is_file(), f"broken file reference {ref!r} -> {target}"

    for raw_link in MD_LINK_RE.findall(text):
        link = MD_TITLE_RE.sub("", raw_link.strip()).split("#", 1)[0].strip()
        if not link or link.startswith(("http://", "https://", "mailto:")):
            continue
        target = (ROLE_DIR / link).resolve()
        assert target.is_relative_to(REPO_ROOT), f"markdown link escapes repo root: {link!r} -> {target}"
        assert target.exists(), f"broken markdown link {link!r} -> {target}"


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash not installed")
@pytest.mark.parametrize(
    "script",
    [SETUP_SCRIPT, FIX_SCRIPT, CONTAINER_SETUP_SCRIPT],
    ids=lambda p: p.name,
)
def test_bash_syntax(script: pathlib.Path) -> None:
    bash = shutil.which("bash")
    assert bash is not None
    r = subprocess.run([bash, "-n", str(script)], check=False, capture_output=True, text=True)
    assert r.returncode == 0, f"bash -n failed for {script}: {r.stderr}"


@pytest.mark.skipif(shutil.which("sh") is None, reason="sh not installed")
def test_sh_syntax_fix_vmnet_route() -> None:
    sh = shutil.which("sh")
    assert sh is not None
    r = subprocess.run([sh, "-n", str(FIX_SCRIPT)], check=False, capture_output=True, text=True)
    assert r.returncode == 0, f"sh -n failed for {FIX_SCRIPT}: {r.stderr}"
