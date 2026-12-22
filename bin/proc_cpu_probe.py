#!/usr/bin/env python3
"""proc_cpu_probe: is one process busy? (watchdogd probe)

Samples `top` like finder_mds_probe.py and averages the named process's CPU
over the samples after the first. Exit 0 under the limit, 1 at or over it, 75
(watchdogd skips) when top could not be run or parsed.

Usage: proc_cpu_probe.py NAME [--max PCT] [--samples N] [--interval S]
NAME may be the full process name; top truncates COMMAND (~16 characters), so
a longer NAME still matches its truncated top key (e.g. ImageThumbnailExtension
→ ImageThumbnailEx).
"""

from __future__ import annotations

import argparse
import math
import numbers
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from finder_mds_probe import EX_TEMPFAIL, parse_top  # noqa: E402

# top's COMMAND column is short; only treat a sample key as a truncation of
# NAME when the key is at least this long (avoids "mds" ↔ "mds_stores").
_MIN_TRUNC_KEY = 12
_MAX_SAMPLES = 60
_MAX_INTERVAL_SECONDS = 300
_MAX_SUBPROCESS_TIMEOUT = 3600.0


def _finite_nonneg_cpu(value: object) -> float | None:
    """Return value as a finite non-negative float (normalizing -0.0), or None."""
    if isinstance(value, bool) or not isinstance(value, numbers.Real):
        return None
    try:
        cpu = float(value)
    except (OverflowError, TypeError, ValueError):
        return None
    if not math.isfinite(cpu) or cpu < 0.0:
        return None
    return 0.0 if cpu == 0.0 else cpu


def cpu_for(sample: Mapping[str, float], name: str) -> float:
    """CPU for NAME in one top sample, honouring COMMAND truncation."""
    if not isinstance(sample, Mapping) or not isinstance(name, str) or not name:
        return 0.0
    if name in sample:
        val = _finite_nonneg_cpu(sample[name])
        return val if val is not None else 0.0
    for key, cpu in sample.items():
        if isinstance(key, str) and len(key) >= _MIN_TRUNC_KEY and name.startswith(key):
            val = _finite_nonneg_cpu(cpu)
            if val is not None:
                return val
    return 0.0


def average_cpu(samples: Sequence[Mapping[str, float]], name: str) -> float:
    """Mean CPU for NAME over every sample after the first (all when only one)."""
    if (
        not isinstance(samples, Sequence)
        or isinstance(samples, (str, bytes, bytearray, memoryview))
        or len(samples) == 0
    ):
        raise ValueError("samples must be a non-empty sequence")
    used = samples[1:] or samples
    return sum(cpu_for(s, name) for s in used) / len(used)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("name")
    ap.add_argument("--max", type=float, default=50.0)
    ap.add_argument("--samples", type=int, default=3)
    ap.add_argument("--interval", type=int, default=6)
    a = ap.parse_args(argv)
    if not a.name.strip() or any(ord(c) < 32 or ord(c) == 127 for c in a.name):
        print("error: name must be non-empty and contain no control characters", file=sys.stderr)
        return 2
    if not math.isfinite(a.max) or a.max <= 0.0:
        print("error: --max must be a finite number greater than 0", file=sys.stderr)
        return 2
    if a.samples < 1 or a.samples > _MAX_SAMPLES:
        print(f"error: --samples must be between 1 and {_MAX_SAMPLES}", file=sys.stderr)
        return 2
    if a.interval < 1 or a.interval > _MAX_INTERVAL_SECONDS:
        print(
            f"error: --interval must be between 1 and {_MAX_INTERVAL_SECONDS}",
            file=sys.stderr,
        )
        return 2
    duration = (a.samples - 1) * a.interval
    if duration >= _MAX_SUBPROCESS_TIMEOUT:
        print(
            f"error: expected sampling duration ({duration}s) must be less than "
            f"{_MAX_SUBPROCESS_TIMEOUT:.0f}s",
            file=sys.stderr,
        )
        return 2
    cmd = ["/usr/bin/top", "-l", str(a.samples), "-s", str(a.interval),
           "-n", "30", "-o", "cpu", "-stats", "pid,command,cpu"]
    timeout = min(float(a.samples * (a.interval + 10)), _MAX_SUBPROCESS_TIMEOUT)
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )
    except KeyboardInterrupt:
        return 130
    except (OSError, subprocess.TimeoutExpired, ValueError) as e:
        print(f"top failed: {e}")
        return EX_TEMPFAIL
    if proc.returncode != 0:
        print(f"top exited {proc.returncode}")
        return EX_TEMPFAIL
    out = proc.stdout or ""
    samples = parse_top(out)
    if len(samples) < a.samples:
        print(f"top gave {len(samples)} of {a.samples} samples")
        return EX_TEMPFAIL
    cpu = average_cpu(samples, a.name)
    if not math.isfinite(cpu):
        print("top gave non-finite CPU average")
        return EX_TEMPFAIL
    busy = cpu >= a.max
    print(f"{'BUSY' if busy else 'ok'}: {a.name} {cpu:.0f}% (limit {a.max:.0f}%) "
          f"over ~{(len(samples) - 1) * a.interval} s")
    return 1 if busy else 0


if __name__ == "__main__":
    sys.exit(main())
