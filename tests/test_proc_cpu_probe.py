"""bin/proc_cpu_probe.py: one named process, exit code by CPU average."""

from __future__ import annotations

import contextlib
import importlib.util
import io
import math
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "proc_cpu_probe", REPO / "bin" / "proc_cpu_probe.py"
)
assert SPEC and SPEC.loader
probe = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = probe
SPEC.loader.exec_module(probe)


def top(*cpus: float) -> str:
    return "\n".join(
        f"PID    COMMAND          %CPU\n100  mobileassetd  {c:.1f} " for c in cpus
    ) + "\n"


def run(text: str, *args: str) -> int:
    done = subprocess.CompletedProcess([], 0, stdout=text)
    with mock.patch.object(probe.subprocess, "run", return_value=done):
        return probe.main(["mobileassetd", *args])


def top_named(name: str, *cpus: float) -> str:
    return "\n".join(
        f"PID    COMMAND          %CPU\n100  {name}  {c:.1f} " for c in cpus
    ) + "\n"


class ProcProbeTests(unittest.TestCase):
    def test_under_limit_is_healthy_and_first_sample_ignored(self) -> None:
        self.assertEqual(run(top(99.0, 10.0, 20.0)), 0)

    def test_at_limit_is_busy(self) -> None:
        self.assertEqual(run(top(0.0, 50.0, 50.0)), 1)

    def test_too_few_samples_is_a_skip(self) -> None:
        self.assertEqual(run(top(80.0)), 75)

    def test_absent_process_counts_as_zero(self) -> None:
        self.assertEqual(run("PID    COMMAND          %CPU\n" * 3), 0)

    def test_truncated_top_command_matches_full_name(self) -> None:
        text = top_named("ImageThumbnailEx", 0.0, 80.0, 90.0)
        done = subprocess.CompletedProcess([], 0, stdout=text)
        with mock.patch.object(probe.subprocess, "run", return_value=done):
            self.assertEqual(
                probe.main(["ImageThumbnailExtension", "--max", "50"]), 1
            )

    def test_short_name_is_not_a_prefix_of_longer_top_key(self) -> None:
        # "mds" must not pick up "mds_stores" via the truncation rule.
        text = top_named("mds_stores", 0.0, 90.0, 90.0)
        done = subprocess.CompletedProcess([], 0, stdout=text)
        with mock.patch.object(probe.subprocess, "run", return_value=done):
            self.assertEqual(probe.main(["mds", "--max", "50"]), 0)

    def test_average_cpu_rejects_empty_and_non_sequence_inputs(self) -> None:
        bad_inputs: list[object] = [
            [],
            (),
            None,
            123,
            {"mobileassetd": 10.0},
            (x for x in [{"mobileassetd": 10.0}]),
            "abc",
            b"abc",
            bytearray(b"abc"),
            memoryview(b"abc"),
        ]
        for bad in bad_inputs:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError):
                    probe.average_cpu(bad, "mobileassetd")  # type: ignore[arg-type]

    def test_cpu_for_rejects_invalid_container_and_name(self) -> None:
        self.assertEqual(probe.cpu_for(None, "mobileassetd"), 0.0)  # type: ignore[arg-type]
        self.assertEqual(probe.cpu_for([], "mobileassetd"), 0.0)  # type: ignore[arg-type]
        self.assertEqual(probe.cpu_for({"mobileassetd": 10.0}, ""), 0.0)
        self.assertEqual(probe.cpu_for({"mobileassetd": 10.0}, None), 0.0)  # type: ignore[arg-type]

    def test_cpu_for_normalizes_bad_and_negative_zero_exact_values(self) -> None:
        bad_values: list[object] = [
            True,
            False,
            float("nan"),
            float("inf"),
            float("-inf"),
            -1.0,
            10**400,
            "12.5",
            None,
        ]
        for bad in bad_values:
            with self.subTest(bad=bad):
                self.assertEqual(probe.cpu_for({"mobileassetd": bad}, "mobileassetd"), 0.0)  # type: ignore[arg-type]
        neg_zero = probe.cpu_for({"mobileassetd": -0.0}, "mobileassetd")
        self.assertEqual(neg_zero, 0.0)
        self.assertEqual(math.copysign(1.0, neg_zero), 1.0)

    def test_cpu_for_normalizes_bad_and_negative_zero_truncated_values(self) -> None:
        bad_values: list[object] = [
            True,
            False,
            float("nan"),
            float("inf"),
            float("-inf"),
            -1.0,
            10**400,
        ]
        for bad in bad_values:
            with self.subTest(bad=bad):
                sample = {"ImageThumbnailEx": bad}
                self.assertEqual(probe.cpu_for(sample, "ImageThumbnailExtension"), 0.0)  # type: ignore[arg-type]
        neg_zero = probe.cpu_for({"ImageThumbnailEx": -0.0}, "ImageThumbnailExtension")
        self.assertEqual(neg_zero, 0.0)
        self.assertEqual(math.copysign(1.0, neg_zero), 1.0)

    def test_cpu_for_skips_corrupt_truncated_entry_and_non_str_keys(self) -> None:
        sample: dict[object, object] = {
            123: 99.0,
            "ImageThumbnailEx": float("nan"),
            "ImageThumbnailExt": 42.5,
        }
        self.assertEqual(probe.cpu_for(sample, "ImageThumbnailExtension"), 42.5)  # type: ignore[arg-type]

    def test_cpu_for_invalid_exact_match_does_not_fall_through(self) -> None:
        sample = {"ImageThumbnailExtension": float("nan"), "ImageThumbnailEx": 75.0}
        self.assertEqual(probe.cpu_for(sample, "ImageThumbnailExtension"), 0.0)

    def test_invalid_cli_args_return_2(self) -> None:
        cases = [
            ["mobileassetd", "--samples", "0"],
            ["mobileassetd", "--samples", "-1"],
            ["mobileassetd", "--samples", "61"],
            ["mobileassetd", "--interval", "0"],
            ["mobileassetd", "--interval", "-5"],
            ["mobileassetd", "--interval", "301"],
            ["mobileassetd", "--max", "nan"],
            ["mobileassetd", "--max", "inf"],
            ["mobileassetd", "--max=-inf"],
            ["mobileassetd", "--max", "0"],
            ["mobileassetd", "--max", "-0.0"],
            ["mobileassetd", "--max", "-1"],
            [""],
            ["   "],
            ["foo\nbar"],
            ["foo\x00bar"],
            ["foo\x7fbar"],
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                err = io.StringIO()
                with mock.patch.object(probe.subprocess, "run") as mock_run:
                    with contextlib.redirect_stderr(err):
                        rc = probe.main(argv)
                self.assertEqual(rc, 2)
                self.assertTrue(err.getvalue().strip())
                mock_run.assert_not_called()

    def test_sampling_duration_at_or_above_timeout_cap_returns_2(self) -> None:
        cases = [
            ["mobileassetd", "--samples", "60", "--interval", "300"],
            ["mobileassetd", "--samples", "15", "--interval", "300"],
            ["mobileassetd", "--samples", "13", "--interval", "300"],
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                err = io.StringIO()
                with mock.patch.object(probe.subprocess, "run") as mock_run:
                    with contextlib.redirect_stderr(err):
                        rc = probe.main(argv)
                self.assertEqual(rc, 2)
                self.assertTrue(err.getvalue().strip())
                mock_run.assert_not_called()

    def test_multicore_max_over_100_is_accepted(self) -> None:
        self.assertEqual(run(top(0.0, 120.0, 120.0), "--max", "150"), 0)
        self.assertEqual(run(top(0.0, 150.0, 160.0), "--max", "150"), 1)

    def test_subprocess_run_options_and_timeout_cap(self) -> None:
        done = subprocess.CompletedProcess([], 0, stdout=top(0.0, 10.0, 10.0))
        with mock.patch.object(probe.subprocess, "run", return_value=done) as mock_run:
            self.assertEqual(probe.main(["mobileassetd"]), 0)
        _, kwargs = mock_run.call_args
        self.assertIs(kwargs["stdin"], subprocess.DEVNULL)
        self.assertTrue(kwargs["capture_output"])
        self.assertEqual(kwargs["encoding"], "utf-8")
        self.assertEqual(kwargs["errors"], "replace")
        self.assertIs(kwargs["check"], False)
        self.assertEqual(kwargs["timeout"], 48.0)

        done_big = subprocess.CompletedProcess([], 0, stdout=top(*([10.0] * 60)))
        with mock.patch.object(probe.subprocess, "run", return_value=done_big) as mock_run:
            self.assertEqual(
                probe.main(["mobileassetd", "--samples", "60", "--interval", "60"]), 0
            )
        self.assertEqual(mock_run.call_args.kwargs["timeout"], 3600.0)

    def test_nonzero_returncode_returns_75(self) -> None:
        done = subprocess.CompletedProcess([], 1, stdout=top(0.0, 10.0, 10.0))
        with mock.patch.object(probe.subprocess, "run", return_value=done):
            self.assertEqual(probe.main(["mobileassetd"]), 75)

    def test_stdout_none_returns_75(self) -> None:
        done = subprocess.CompletedProcess([], 0, stdout=None)
        with mock.patch.object(probe.subprocess, "run", return_value=done):
            self.assertEqual(probe.main(["mobileassetd"]), 75)

    def test_subprocess_errors_return_75(self) -> None:
        errors = [
            OSError("no top"),
            subprocess.TimeoutExpired(["/usr/bin/top"], 10.0),
            ValueError("bad timeout"),
        ]
        for exc in errors:
            with self.subTest(exc=type(exc).__name__):
                with mock.patch.object(probe.subprocess, "run", side_effect=exc):
                    self.assertEqual(probe.main(["mobileassetd"]), 75)

    def test_keyboard_interrupt_returns_130(self) -> None:
        with mock.patch.object(probe.subprocess, "run", side_effect=KeyboardInterrupt):
            self.assertEqual(probe.main(["mobileassetd"]), 130)

    def test_non_finite_average_returns_75(self) -> None:
        done = subprocess.CompletedProcess([], 0, stdout=top(0.0, 10.0, 10.0))
        for bad_avg in (float("nan"), float("inf")):
            with self.subTest(bad_avg=bad_avg):
                with mock.patch.object(probe.subprocess, "run", return_value=done):
                    with mock.patch.object(probe, "average_cpu", return_value=bad_avg):
                        self.assertEqual(probe.main(["mobileassetd"]), 75)


if __name__ == "__main__":
    unittest.main()
