#!/usr/bin/env python3
"""finder_mds_probe: is Finder pinned together with mds? (watchdogd probe)

2026-11-01: Finder re-listing /private/tmp kept Finder and mds both busy for
hours (load 20-160 on this Mac); `killall Finder` cured it and no rule covered
it. watchdogd.d/finder-mds.toml runs this probe and relaunches Finder when it
reports unhealthy twice in a row (roles/watchdogd/README.md).

It samples `top` and averages the CPU of Finder and mds over the samples after
the first (the first one is not an interval average). Unhealthy only when BOTH
stay at or over their threshold: Finder alone busy (a big copy) or mds alone
busy (a catch-up) is normal.

Exit 0 healthy, 1 Finder and mds both pinned, 75 (EX_TEMPFAIL, watchdogd skips)
when top could not be run or parsed. Usage: finder_mds_probe.py [--finder PCT]
[--mds PCT] [--samples N] [--interval S]
"""

from __future__ import annotations

import argparse
import math
import subprocess
import sys

EX_TEMPFAIL = 75
_MAX_SAMPLES = 100
_MAX_INTERVAL = 300


def parse_top(text: str) -> list[dict[str, float]]:
    """One {command: cpu} per sample, in order. top prints COMMAND truncated and
    may contain spaces, so the line is pid, the command words, then %CPU."""
    samples: list[dict[str, float]] = []
    current: dict[str, float] | None = None
    for line in text.splitlines():
        words = line.split()
        if words[:3] == ["PID", "COMMAND", "%CPU"]:
            current = {}
            samples.append(current)
            continue
        # Allow PID 0 (macOS kernel_task) while rejecting non-ASCII or signed digits.
        if (
            current is None
            or len(words) < 3
            or not (words[0].isascii() and words[0].isdigit())
        ):
            continue
        try:
            cpu = float(words[-1])
        except ValueError:
            continue
        if not math.isfinite(cpu) or cpu < 0.0:
            continue
        cpu = 0.0 if cpu == 0.0 else cpu
        name = " ".join(words[1:-1])
        total = current.get(name, 0.0) + cpu
        if not math.isfinite(total):
            continue
        current[name] = total
    return samples


def averages(samples: list[dict[str, float]], names: tuple[str, ...]) -> dict[str, float]:
    """Mean CPU per name over every sample after the first (all of them when
    only one was taken); a name absent from a sample counts as 0."""
    used = samples[1:] or samples
    if not used:
        return {n: 0.0 for n in names}
    return {n: sum(s.get(n, 0.0) for s in used) / len(used) for n in names}


def verdict(avg: dict[str, float], finder: float, mds: float) -> tuple[bool, str]:
    pinned = avg["Finder"] >= finder and avg["mds"] >= mds
    return pinned, f"Finder {avg['Finder']:.0f}% mds {avg['mds']:.0f}%"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--finder", type=float, default=20.0)
    ap.add_argument("--mds", type=float, default=20.0)
    ap.add_argument("--samples", type=int, default=3)
    ap.add_argument("--interval", type=int, default=6)
    try:
        a = ap.parse_args(argv)
        if not math.isfinite(a.finder) or a.finder < 0.0:
            ap.error("--finder must be a finite non-negative number")
        if not math.isfinite(a.mds) or a.mds < 0.0:
            ap.error("--mds must be a finite non-negative number")
        if not 1 <= a.samples <= _MAX_SAMPLES:
            ap.error(f"--samples must be an integer between 1 and {_MAX_SAMPLES}")
        if not 1 <= a.interval <= _MAX_INTERVAL:
            ap.error(f"--interval must be an integer between 1 and {_MAX_INTERVAL}")
        finder = 0.0 if a.finder == 0.0 else a.finder
        mds = 0.0 if a.mds == 0.0 else a.mds
        cmd = [
            "/usr/bin/top",
            "-l",
            str(a.samples),
            "-s",
            str(a.interval),
            "-n",
            "30",
            "-o",
            "cpu",
            "-stats",
            "pid,command,cpu",
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
                timeout=a.samples * (a.interval + 10),
            )
        except (OSError, subprocess.SubprocessError, ValueError, OverflowError) as e:
            print(f"top failed: {type(e).__name__}", file=sys.stderr)
            return EX_TEMPFAIL
        if proc.returncode != 0:
            print(f"top exited with status {proc.returncode}", file=sys.stderr)
            return EX_TEMPFAIL
        out = proc.stdout if isinstance(proc.stdout, str) else ""
        samples = parse_top(out)
        if len(samples) < a.samples:
            print(f"top gave {len(samples)} of {a.samples} samples")
            return EX_TEMPFAIL
        pinned, text = verdict(averages(samples, ("Finder", "mds")), finder, mds)
        window = (len(samples) - 1) * a.interval
        print(f"{'PINNED' if pinned else 'ok'}: {text} over ~{window} s")
        return 1 if pinned else 0
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
