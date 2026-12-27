"""Consistency checks for docs/plans/s1-postgres-migration-notes.md."""

from __future__ import annotations

import ast
import re
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
NOTES_PATH = REPO_ROOT / "docs" / "plans" / "s1-postgres-migration-notes.md"
ADDENDUM_HEADING = "## Audit Addendum (2026-12-20, Refs #243)"

EVIDENCE_SYMBOLS = (
    "EvidenceStore",
    "derive_event_id",
    "_next_lsn",
    "newest_by_producer",
    "raw_for",
    "get_bytes",
    "get_bytes_prefix",
    "put_event",
    "put_bytes",
    "set_checkpoint",
    "assign_conversation",
    "snapshot",
)
SEARCH_SYMBOLS = (
    "SearchIndex",
    "_project",
    "_put_text",
)

SECRET_PATTERNS = (
    ("private_key_header", re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")),
    ("github_classic_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("github_pat", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("sk_api_key", re.compile(r"\bsk-[A-Za-z0-9]{20,}\b")),
    (
        "postgres_dsn_with_password",
        re.compile(r"postgres(?:ql)?://[^/\s:@]+:[^@\s]+@"),
    ),
)

BIN_S1_FILE_RE = re.compile(r"bin/s1_[a-z0-9_]+\.py")


def _defined_symbols(path: Path) -> set[str]:
    """Return top-level class/function names and direct class methods via ast."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    names: set[str] = set()
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            names.add(node.name)
            if isinstance(node, ast.ClassDef):
                for item in node.body:
                    if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                        names.add(item.name)
    return names


class TestS1PostgresMigrationNotes(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.text = NOTES_PATH.read_text(encoding="utf-8")
        assert ADDENDUM_HEADING in cls.text, f"Missing heading: {ADDENDUM_HEADING}"
        cls.prefix, cls.addendum = cls.text.split(ADDENDUM_HEADING, maxsplit=1)

    def test_original_sections_preserved_before_addendum(self) -> None:
        self.assertIn("2026-10-13", self.prefix)
        for section in (
            "## 0.",
            "## 1.",
            "## 2.",
            "## 3.",
            "## 4.",
            "## 5.",
            "## 6.",
        ):
            self.assertIn(section, self.prefix)

    def test_addendum_present_and_sanitized(self) -> None:
        self.assertIn("2026-12-20", ADDENDUM_HEADING)
        self.assertNotIn("/home/antigravity", self.text)
        self.assertNotIn("adversary-verdict", self.text)
        for label, pattern in SECRET_PATTERNS:
            self.assertIsNone(
                pattern.search(self.text),
                f"Matched forbidden secret pattern {label}",
            )

    def test_cited_s1_scripts_exist(self) -> None:
        cited = sorted(set(BIN_S1_FILE_RE.findall(self.addendum)))
        self.assertTrue(cited, "Expected addendum to cite bin/s1_*.py files")
        missing = [rel for rel in cited if not (REPO_ROOT / rel).is_file()]
        self.assertEqual(missing, [], f"Missing cited files: {missing}")

    def test_cited_symbols_exist_in_source(self) -> None:
        evidence_defs = _defined_symbols(REPO_ROOT / "bin" / "s1_evidence.py")
        search_defs = _defined_symbols(REPO_ROOT / "bin" / "s1_search.py")

        for symbol in EVIDENCE_SYMBOLS:
            self.assertIn(symbol, self.addendum, f"{symbol} not cited in addendum")
            self.assertIn(
                symbol, evidence_defs, f"{symbol} missing from bin/s1_evidence.py"
            )

        for symbol in SEARCH_SYMBOLS:
            self.assertIn(symbol, self.addendum, f"{symbol} not cited in addendum")
            self.assertIn(
                symbol, search_defs, f"{symbol} missing from bin/s1_search.py"
            )


if __name__ == "__main__":
    unittest.main()
