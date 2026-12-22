"""bin/finder_mds_probe.py: parse `top`, average Finder and mds, decide."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import math
import runpy
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "finder_mds_probe", REPO / "bin" / "finder_mds_probe.py"
)
assert SPEC and SPEC.loader
probe = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = probe
SPEC.loader.exec_module(probe)


def top(*samples: dict[str, float]) -> str:
    out = []
    for s in samples:
        out.append("Processes: 800 total\nLoad Avg: 1, 1, 1\n\nPID    COMMAND          %CPU")
        for i, (name, cpu) in enumerate(s.items(), start=100):
            out.append(f"{i}  {name:<16} {cpu:.1f} ")
    return "\n".join(out) + "\n"


class ProbeTests(unittest.TestCase):
    def test_parse_top_one_dict_per_sample_and_names_with_spaces(self) -> None:
        got = probe.parse_top(top({"Finder": 5.0, "Google Chrome He": 7.5}, {"mds": 1.0}))
        self.assertEqual(got, [{"Finder": 5.0, "Google Chrome He": 7.5}, {"mds": 1.0}])

    def test_first_sample_is_ignored_and_missing_counts_as_zero(self) -> None:
        samples = probe.parse_top(
            top({"Finder": 99.0, "mds": 99.0}, {"Finder": 40.0}, {"Finder": 20.0, "mds": 60.0})
        )
        avg = probe.averages(samples, ("Finder", "mds"))
        self.assertEqual(avg, {"Finder": 30.0, "mds": 30.0})

    def test_pinned_needs_both(self) -> None:
        both = {"Finder": 25.0, "mds": 20.0}
        self.assertTrue(probe.verdict(both, 20, 20)[0])
        self.assertFalse(probe.verdict({"Finder": 90.0, "mds": 5.0}, 20, 20)[0])
        self.assertFalse(probe.verdict({"Finder": 5.0, "mds": 90.0}, 20, 20)[0])

    def test_single_sample_is_used_when_it_is_all_there_is(self) -> None:
        avg = probe.averages(probe.parse_top(top({"Finder": 50.0})), ("Finder", "mds"))
        self.assertEqual(avg, {"Finder": 50.0, "mds": 0.0})

    def test_garbage_gives_no_samples(self) -> None:
        self.assertEqual(probe.parse_top("nothing useful\n"), [])

    def test_parse_top_rejects_non_ascii_and_non_digit_pids_and_keeps_pid_zero(self) -> None:
        text = (
            "PID    COMMAND          %CPU\n"
            "0      kernel_task      4.5\n"
            "123    Finder           10.0\n"
            "١٢٣    mds              50.0\n"
            "１２３ Finder           50.0\n"
            "²      mds              50.0\n"
            "-1     mds              50.0\n"
            "+1     mds              50.0\n"
            "12a    mds              50.0\n"
            "1_000  mds              50.0\n"
            "1.0    mds              50.0\n"
        )
        self.assertEqual(probe.parse_top(text), [{"kernel_task": 4.5, "Finder": 10.0}])

    def test_parse_top_rejects_non_finite_and_negative_cpu(self) -> None:
        text = (
            "PID    COMMAND          %CPU\n"
            "10     Finder           12.0\n"
            "11     Finder           nan\n"
            "12     Finder           NaN\n"
            "13     Finder           inf\n"
            "14     Finder           -inf\n"
            "15     Finder           +inf\n"
            "16     Finder           1e309\n"
            "17     Finder           -0.1\n"
            "18     mds              -5.0\n"
            "19     mds              bad\n"
        )
        self.assertEqual(probe.parse_top(text), [{"Finder": 12.0}])

    def test_parse_top_normalizes_negative_zero_and_guards_sum_overflow(self) -> None:
        text = (
            "PID    COMMAND          %CPU\n"
            "10     Finder           -0.0\n"
            "11     mds              1e308\n"
            "12     mds              1e308\n"
        )
        got = probe.parse_top(text)
        self.assertEqual(len(got), 1)
        self.assertEqual(got[0]["Finder"], 0.0)
        self.assertGreater(math.copysign(1.0, got[0]["Finder"]), 0.0)
        self.assertTrue(math.isfinite(got[0]["mds"]))
        self.assertEqual(got[0]["mds"], 1e308)

    def test_averages_empty_samples(self) -> None:
        self.assertEqual(probe.averages([], ("Finder", "mds")), {"Finder": 0.0, "mds": 0.0})
        self.assertEqual(probe.averages([], ()), {})

    def test_cli_rejects_invalid_thresholds_samples_and_interval(self) -> None:
        cases = [
            ["--finder", "-0.1"],
            ["--finder", "nan"],
            ["--finder", "inf"],
            ["--finder", "-inf"],
            ["--finder", "1e309"],
            ["--mds", "-1"],
            ["--mds", "nan"],
            ["--mds", "inf"],
            ["--mds", "-inf"],
            ["--mds", "1e309"],
            ["--samples", "0"],
            ["--samples", "-1"],
            ["--samples", "101"],
            ["--samples", "1.5"],
            ["--samples", "nan"],
            ["--interval", "0"],
            ["--interval", "-1"],
            ["--interval", "301"],
            ["--interval", "1.5"],
            ["--interval", "inf"],
        ]
        for args in cases:
            with self.subTest(args=args):
                err = io.StringIO()
                with (
                    mock.patch.object(probe.subprocess, "run") as run_mock,
                    contextlib.redirect_stderr(err),
                    self.assertRaises(SystemExit) as cm,
                ):
                    probe.main(args)
                self.assertEqual(cm.exception.code, 2)
                run_mock.assert_not_called()

    def test_cli_accepts_boundary_values_and_passes_safe_subprocess_kwargs(self) -> None:
        done = subprocess.CompletedProcess([], 0, stdout=top({"Finder": 0.0, "mds": 0.0}))
        with mock.patch.object(probe.subprocess, "run", return_value=done) as run_mock:
            rc = probe.main(
                ["--finder", "-0.0", "--mds", "-0.0", "--samples", "1", "--interval", "1"]
            )
        self.assertEqual(rc, 1)
        _, kwargs = run_mock.call_args
        self.assertEqual(kwargs["encoding"], "utf-8")
        self.assertEqual(kwargs["errors"], "replace")
        self.assertIs(kwargs["check"], False)
        self.assertIs(kwargs["capture_output"], True)
        self.assertIs(kwargs["text"], True)
        self.assertEqual(kwargs["timeout"], 11)

        samples = top(*([{"Finder": 0.0, "mds": 0.0}] * 100))
        done_max = subprocess.CompletedProcess([], 0, stdout=samples)
        with mock.patch.object(probe.subprocess, "run", return_value=done_max) as run_mock:
            rc = probe.main(
                ["--finder", "1", "--mds", "1", "--samples", "100", "--interval", "300"]
            )
        self.assertEqual(rc, 0)
        self.assertEqual(run_mock.call_args.kwargs["timeout"], 31000)

    def test_main_subprocess_errors_return_tempfail_with_safe_stderr(self) -> None:
        errors: list[BaseException] = [
            OSError("sensitive-detail"),
            FileNotFoundError("sensitive-detail"),
            subprocess.TimeoutExpired("top", 1),
            subprocess.SubprocessError("sensitive-detail"),
            ValueError("sensitive-detail"),
            OverflowError("sensitive-detail"),
        ]
        for exc in errors:
            with self.subTest(exc=type(exc).__name__):
                err = io.StringIO()
                with (
                    mock.patch.object(probe.subprocess, "run", side_effect=exc),
                    contextlib.redirect_stderr(err),
                ):
                    rc = probe.main([])
                self.assertEqual(rc, 75)
                self.assertEqual(err.getvalue().strip(), f"top failed: {type(exc).__name__}")
                self.assertNotIn("sensitive-detail", err.getvalue())

    def test_main_nonzero_returncode_returns_tempfail_with_stderr(self) -> None:
        for code in (1, 2, -9):
            with self.subTest(returncode=code):
                done = subprocess.CompletedProcess([], code, stdout=top({"Finder": 99.0, "mds": 99.0}))
                err = io.StringIO()
                with (
                    mock.patch.object(probe.subprocess, "run", return_value=done),
                    contextlib.redirect_stderr(err),
                ):
                    rc = probe.main([])
                self.assertEqual(rc, 75)
                self.assertEqual(err.getvalue().strip(), f"top exited with status {code}")

    def test_main_handles_none_stdout_and_too_few_samples(self) -> None:
        for stdout in (None, top({"Finder": 99.0, "mds": 99.0})):
            with self.subTest(stdout=stdout):
                done = subprocess.CompletedProcess([], 0, stdout=stdout)
                with mock.patch.object(probe.subprocess, "run", return_value=done):
                    self.assertEqual(probe.main([]), 75)

    def test_main_verdicts(self) -> None:
        pinned_out = top({"Finder": 0.0}, {"Finder": 25.0, "mds": 20.0}, {"Finder": 25.0, "mds": 20.0})
        healthy_out = top({"Finder": 99.0, "mds": 99.0}, {"Finder": 25.0, "mds": 5.0}, {"Finder": 25.0, "mds": 5.0})
        for text, expected in ((pinned_out, 1), (healthy_out, 0)):
            done = subprocess.CompletedProcess([], 0, stdout=text)
            with mock.patch.object(probe.subprocess, "run", return_value=done):
                self.assertEqual(probe.main([]), expected)

    def test_keyboard_interrupt_returns_130(self) -> None:
        with mock.patch.object(probe.subprocess, "run", side_effect=KeyboardInterrupt):
            self.assertEqual(probe.main([]), 130)

    def test_entrypoint_keyboard_interrupt_exits_130(self) -> None:
        with (
            mock.patch.object(sys, "argv", ["finder_mds_probe.py"]),
            mock.patch.object(subprocess, "run", side_effect=KeyboardInterrupt),
            self.assertRaises(SystemExit) as cm,
        ):
            runpy.run_path(str(REPO / "bin" / "finder_mds_probe.py"), run_name="__main__")
        self.assertEqual(cm.exception.code, 130)


if __name__ == "__main__":
    unittest.main()
