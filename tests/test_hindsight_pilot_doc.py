"""Consistency checks for docs/plans/hindsight-retention-pilot.md."""

from __future__ import annotations

import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
DOC_PATH = REPO_ROOT / "docs" / "plans" / "hindsight-retention-pilot.md"
ADDENDUM_HEADING = (
    "## 2026-12-20 Upstream Re-check Addendum (Hindsight v1.3.3, Refs #92, #129)"
)

FORBIDDEN_PATHS = (
    "/home/antigravity",
    "/Users/",
)

SECRET_PATTERNS = (
    ("private_key_header", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("github_classic_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    # Require realistic token lengths so doc placeholders like sk-ant-oat01-... pass.
    ("anthropic_token", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("generic_sk_token", re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b")),
)

MARKDOWN_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)\s]+)\)")
REPO_REL_REF_RE = re.compile(
    r"(?<![A-Za-z0-9_./-])(?:docs/plans/[A-Za-z0-9_.-]+\.md|bin/[A-Za-z0-9_.-]+\.py|registry/[A-Za-z0-9_.-]+\.ya?ml)"
)

EXPECTED_MATRIX_IDS = (
    "1",
    "2",
    "3",
    "4a",
    "4b",
    "5",
    "6",
    "7",
    "8",
    "9",
    "10",
    "11",
    "12",
)


class TestHindsightPilotDoc(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = DOC_PATH.read_text(encoding="utf-8")
        assert ADDENDUM_HEADING in cls.text, f"Missing heading: {ADDENDUM_HEADING}"
        cls.prefix, cls.addendum = cls.text.split(ADDENDUM_HEADING, maxsplit=1)

    def test_original_sections_preserved_before_addendum(self) -> None:
        self.assertIn("2026-10-09", self.prefix)
        for heading in (
            "## 1. What happened",
            "## 2. Current state, checked 2026-10-09",
            "## 3. Operator guide: doing the pilot's jobs today",
            "## 4. Confirming nothing is left",
            "## 5. If Hindsight ever comes back",
        ):
            self.assertIn(heading, self.prefix)

    def test_addendum_guardrails_matrix_and_checklist(self) -> None:
        self.assertIn("2026-12-20", ADDENDUM_HEADING)
        self.assertIn("hindsightai/hindsight", self.addendum)
        self.assertIn("v1.3.3", self.addendum)
        self.assertIn("2026-12-18", self.addendum)
        self.assertIn("retired and not running", self.addendum.lower())
        self.assertIn("same-corpus comparison", self.addendum.lower())
        self.assertIn("Basic Memory", self.addendum)
        self.assertNotIn("c116bc0", self.addendum)

        row_ids = re.findall(r"^\| (\d+[a-z]?) \|", self.addendum, flags=re.MULTILINE)
        self.assertEqual(tuple(row_ids), EXPECTED_MATRIX_IDS)

        checklist_items = re.findall(
            r"^[1-7]\. \*\*", self.addendum, flags=re.MULTILINE
        )
        self.assertEqual(len(checklist_items), 7)

    def test_no_machine_paths_or_raw_secrets(self) -> None:
        for forbidden in FORBIDDEN_PATHS:
            self.assertNotIn(forbidden, self.text)
        for label, pattern in SECRET_PATTERNS:
            self.assertIsNone(
                pattern.search(self.text),
                f"Matched forbidden secret pattern {label}",
            )

    def test_relative_markdown_links_resolve_within_repo(self) -> None:
        checked = 0
        for raw_target in MARKDOWN_LINK_RE.findall(self.text):
            if raw_target.startswith(("http://", "https://", "mailto:", "#")):
                continue
            target_no_fragment = raw_target.split("#", maxsplit=1)[0]
            resolved = (DOC_PATH.parent / target_no_fragment).resolve()
            self.assertTrue(
                resolved.is_relative_to(REPO_ROOT),
                f"Relative link escapes repo root: {raw_target} -> {resolved}",
            )
            self.assertTrue(
                resolved.exists(),
                f"Broken relative markdown link: {raw_target} -> {resolved}",
            )
            checked += 1
        self.assertGreater(checked, 0, "Expected relative markdown links in pilot doc")

    def test_repo_relative_references_in_addendum_exist(self) -> None:
        refs = sorted(set(REPO_REL_REF_RE.findall(self.addendum)))
        self.assertIn("bin/s1_evidence.py", refs)
        self.assertIn("bin/s1_search.py", refs)
        self.assertIn("registry/ports.yml", refs)
        missing = [rel for rel in refs if not (REPO_ROOT / rel).exists()]
        self.assertEqual(missing, [], f"Missing repo-relative references: {missing}")
        self.assertTrue((DOC_PATH.parent / "memory-architecture-v2.md").is_file())


if __name__ == "__main__":
    unittest.main()
