#!/usr/bin/env python3
"""Unit tests for shared append-only JSONL tailing helpers in bin/s1_jsonl.py."""
from __future__ import annotations

import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))

import s1_jsonl  # noqa: E402


class _BytesPathLike:
    def __fspath__(self) -> bytes:
        return b"fixture.jsonl"


class S1JsonlTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.data_file = self.root / "records.jsonl"

    def tearDown(self) -> None:
        self.temp.cleanup()

    def _make_fifo(self) -> Path:
        if not hasattr(os, "mkfifo"):
            self.skipTest("os.mkfifo is unavailable on this platform")
        fifo = self.root / "stream.fifo"
        os.mkfifo(fifo)
        return fifo

    def test_iter_records_complete_lines_and_blank_skip(self) -> None:
        first = b'{"a":1}\n'
        blank = b"   \n"
        second = b'{"b":2}\n'
        self.data_file.write_bytes(first + b"\n" + blank + second)

        rows = list(s1_jsonl.iter_records(self.data_file, 0))
        second_start = len(first) + 1 + len(blank)
        self.assertEqual(
            rows,
            [
                (0, len(first), first),
                (second_start, second_start + len(second), second),
            ],
        )

    def test_iter_records_ignores_incomplete_tail_and_resumes(self) -> None:
        first = b'{"n":1}\n'
        second = b'{"n":2}\n'
        tail = b'{"n":3'
        self.data_file.write_bytes(first + second + tail)

        self.assertEqual(
            list(s1_jsonl.iter_records(self.data_file, 0)),
            [
                (0, len(first), first),
                (len(first), len(first) + len(second), second),
            ],
        )
        self.assertEqual(
            list(s1_jsonl.iter_records(self.data_file, len(first))),
            [(len(first), len(first) + len(second), second)],
        )
        self.assertEqual(
            list(s1_jsonl.iter_records(self.data_file, len(first) + len(second))),
            [],
        )

    def test_iter_records_rejects_invalid_start(self) -> None:
        self.data_file.write_bytes(b'{"a":1}\n')
        for bad_start in (-1, True, False, "0"):
            with self.subTest(start=bad_start):
                with self.assertRaises(ValueError):
                    list(s1_jsonl.iter_records(self.data_file, bad_start))

    def test_iter_records_line_length_cap(self) -> None:
        exact = b"x" * 15 + b"\n"
        too_long = b"y" * 16 + b"\n"
        incomplete_too_long = b"z" * 17

        with mock.patch.object(s1_jsonl, "_MAX_LINE_BYTES", 16):
            self.data_file.write_bytes(exact)
            self.assertEqual(
                list(s1_jsonl.iter_records(self.data_file, 0)),
                [(0, 16, exact)],
            )

            self.data_file.write_bytes(too_long)
            with self.assertRaises(ValueError):
                list(s1_jsonl.iter_records(self.data_file, 0))

            self.data_file.write_bytes(incomplete_too_long)
            with self.assertRaises(ValueError):
                list(s1_jsonl.iter_records(self.data_file, 0))

    def test_iter_records_rejects_non_regular_and_invalid_paths(self) -> None:
        invalid_paths: list[object] = [
            self.root,
            "bad\x00path",
            b"records.jsonl",
            "",
            "   ",
            _BytesPathLike(),
            123,
        ]
        for bad_path in invalid_paths:
            with self.subTest(path=bad_path):
                with self.assertRaises(ValueError):
                    list(s1_jsonl.iter_records(bad_path, 0))  # type: ignore[arg-type]

        fifo = self._make_fifo()
        with self.assertRaises(ValueError):
            list(s1_jsonl.iter_records(fifo, 0))

    def test_parse_locator_valid_cases(self) -> None:
        cases = [
            ("0:42#1", 42),
            (":42", 42),
            ("10:10#0", 10),
            ("10:25#2:sha256:deadbeef", 25),
        ]
        for locator, expected in cases:
            with self.subTest(locator=locator):
                self.assertEqual(s1_jsonl.parse_locator(locator), expected)

    def test_parse_locator_invalid_cases_return_zero(self) -> None:
        cases: list[object] = [
            None,
            "",
            123,
            [],
            "0:10\n",
            "0:10\r",
            "0:10\x00",
            "0:10\x7f",
            "0:-5",
            "0:+5",
            "0:1_000",
            "0:\u0661",
            "\u0660:10",
            "20:10#1",
            "42",
            "a:10",
            "10:20:30#1",
            ":",
        ]
        for locator in cases:
            with self.subTest(locator=locator):
                self.assertEqual(s1_jsonl.parse_locator(locator), 0)  # type: ignore[arg-type]

    def test_parse_locator_oversized_digits_return_zero(self) -> None:
        cases = [
            "0:" + "9" * 5000,
            "9" * 5000 + ":10",
        ]
        for locator in cases:
            with self.subTest(length=len(locator), prefix=locator[:4]):
                self.assertEqual(s1_jsonl.parse_locator(locator), 0)

    def test_fingerprint_prefix_empty_zero_negative_and_invalid_upto(self) -> None:
        self.data_file.write_bytes(b"hello")
        self.assertEqual(s1_jsonl.fingerprint_prefix(self.data_file, 0), "")
        self.assertEqual(s1_jsonl.fingerprint_prefix(self.data_file, -5), "")

        empty_file = self.root / "empty.jsonl"
        empty_file.write_bytes(b"")
        self.assertEqual(
            s1_jsonl.fingerprint_prefix(empty_file, 10),
            hashlib.sha256(b"").hexdigest(),
        )

        for bad_upto in (True, False, "4", 1.5):
            with self.subTest(upto=bad_upto):
                with self.assertRaises(ValueError):
                    s1_jsonl.fingerprint_prefix(self.data_file, bad_upto)  # type: ignore[arg-type]

    def test_fingerprint_prefix_short_and_capped(self) -> None:
        short_data = b"short-prefix-data"
        self.data_file.write_bytes(short_data)
        self.assertEqual(
            s1_jsonl.fingerprint_prefix(self.data_file, 5),
            hashlib.sha256(short_data[:5]).hexdigest(),
        )
        self.assertEqual(
            s1_jsonl.fingerprint_prefix(self.data_file, 100),
            hashlib.sha256(short_data).hexdigest(),
        )

        cap = s1_jsonl.FINGERPRINT_BYTES
        long_data = b"a" * cap + b"b" * 256
        self.data_file.write_bytes(long_data)
        expected = hashlib.sha256(long_data[:cap]).hexdigest()
        self.assertEqual(
            s1_jsonl.fingerprint_prefix(self.data_file, cap + 100),
            expected,
        )
        self.assertEqual(
            s1_jsonl.fingerprint_prefix(self.data_file, cap + 256),
            expected,
        )

    def test_fingerprint_prefix_rejects_non_regular_and_invalid_paths(self) -> None:
        invalid_paths: list[object] = [
            self.root,
            "bad\x00path",
            b"records.jsonl",
            "",
            "   ",
            _BytesPathLike(),
            123,
        ]
        for bad_path in invalid_paths:
            with self.subTest(path=bad_path):
                with self.assertRaises(ValueError):
                    s1_jsonl.fingerprint_prefix(bad_path, 16)  # type: ignore[arg-type]

        fifo = self._make_fifo()
        with self.assertRaises(ValueError):
            s1_jsonl.fingerprint_prefix(fifo, 16)


if __name__ == "__main__":
    unittest.main()
