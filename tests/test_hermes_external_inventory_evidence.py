#!/usr/bin/env python3
"""Unit tests for bin/hermes_external_inventory_evidence.py."""

from __future__ import annotations

import datetime as dt
import sys
import unittest
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "bin"))

import hermes_external_inventory_evidence as mod  # noqa: E402

UTC = dt.timezone.utc
NOW = dt.datetime(2026, 12, 20, 12, 0, 0, tzinfo=UTC)


class _NullOffsetTZ(dt.tzinfo):
    def utcoffset(self, dt_value: dt.datetime | None) -> dt.timedelta | None:
        return None

    def dst(self, dt_value: dt.datetime | None) -> dt.timedelta | None:
        return None

    def tzname(self, dt_value: dt.datetime | None) -> str | None:
        return "NULL"


def _make_record(host: str, captured_at: str = "2026-12-20T11:55:00Z", **overrides: Any) -> dict[str, Any]:
    commands: dict[str, Any] = dict.fromkeys(mod.COMMANDS, "/usr/local/bin/fixture")
    record: dict[str, Any] = {
        "schema_version": 2,
        "hostname": host,
        "captured_at_utc": captured_at,
        "commands": commands,
        "hermes_absolute_mac_symlinks": [],
    }
    record.update(overrides)
    return record


def _make_hosts(captured_at: str = "2026-12-20T11:55:00Z") -> dict[str, dict[str, Any]]:
    return {host: _make_record(host, captured_at) for host in sorted(mod.HOSTS)}


class ValidateHostsTest(unittest.TestCase):
    def test_valid_three_host_payload_returns_newest_timestamp(self) -> None:
        hosts = _make_hosts("2026-12-20T11:50:00Z")
        hosts["mac"]["captured_at_utc"] = "2026-12-20T11:59:30Z"
        hosts["vps-hub"]["captured_at_utc"] = "2026-12-20T11:55:00+00:00"
        hosts["bigmac"]["commands"]["Xvnc"] = None
        hosts["mac"]["commands"]["hermes"] = "/usr/local/bin/tool..v2"
        hosts["vps-hub"]["hermes_absolute_mac_symlinks"] = ["/opt/homebrew/bin/hermes"]

        result = mod.validate_hosts(
            hosts,
            now=NOW,
            max_age_minutes=60,
            after=dt.datetime(2026, 12, 20, 11, 50, 0, tzinfo=UTC),
        )
        self.assertEqual(result, "2026-12-20T11:59:30Z")

    def test_deterministic_tie_breaking_across_input_order(self) -> None:
        base_a = {
            "bigmac": _make_record("bigmac", "2026-12-20T11:55:00+00:00"),
            "mac": _make_record("mac", "2026-12-20T11:55:00.000000Z"),
            "vps-hub": _make_record("vps-hub", "2026-12-20T11:55:00Z"),
        }
        base_b = {
            "vps-hub": _make_record("vps-hub", "2026-12-20T11:55:00Z"),
            "bigmac": _make_record("bigmac", "2026-12-20T11:55:00+00:00"),
            "mac": _make_record("mac", "2026-12-20T11:55:00.000000Z"),
        }
        self.assertEqual(
            mod.validate_hosts(base_a, now=NOW, max_age_minutes=60),
            "2026-12-20T11:55:00Z",
        )
        self.assertEqual(
            mod.validate_hosts(base_b, now=NOW, max_age_minutes=60),
            "2026-12-20T11:55:00Z",
        )

    def test_accepts_space_separator_and_boundary_timestamps(self) -> None:
        hosts = _make_hosts("2026-12-20 12:00:00+00:00")
        hosts["mac"]["captured_at_utc"] = "2026-12-20T12:01:00Z"
        result = mod.validate_hosts(hosts, now=NOW, max_age_minutes=0)
        self.assertEqual(result, "2026-12-20T12:01:00Z")

    def test_rejects_invalid_hosts_container_and_keys(self) -> None:
        cases: list[Any] = [
            None,
            [],
            "bigmac",
            {"bigmac": _make_record("bigmac"), "mac": _make_record("mac")},
            dict(_make_hosts(), extra=_make_record("extra")),
        ]
        for bad_hosts in cases:
            with self.subTest(bad_hosts=type(bad_hosts).__name__):
                with self.assertRaisesRegex(ValueError, "exactly bigmac, mac, and vps-hub"):
                    mod.validate_hosts(bad_hosts, now=NOW, max_age_minutes=60)

    def test_rejects_invalid_record_schema_and_hostname(self) -> None:
        bad_versions: list[Any] = [None, 1, 3, 2.0, True, False, "2"]
        for version in bad_versions:
            with self.subTest(schema_version=version):
                hosts = _make_hosts()
                hosts["mac"]["schema_version"] = version
                with self.assertRaisesRegex(ValueError, "invalid collector schema or hostname"):
                    mod.validate_hosts(hosts, now=NOW, max_age_minutes=60)

        hosts_wrong_name = _make_hosts()
        hosts_wrong_name["vps-hub"]["hostname"] = "mac"
        with self.assertRaisesRegex(ValueError, "invalid collector schema or hostname"):
            mod.validate_hosts(hosts_wrong_name, now=NOW, max_age_minutes=60)

        hosts_non_dict = _make_hosts()
        hosts_non_dict["bigmac"] = ["not-a-dict"]  # type: ignore[assignment]
        with self.assertRaisesRegex(ValueError, "invalid collector schema or hostname"):
            mod.validate_hosts(hosts_non_dict, now=NOW, max_age_minutes=60)

    def test_utc_rejects_malformed_control_date_only_double_offset_and_non_utc(self) -> None:
        missing_cases: list[Any] = [
            None,
            123,
            "",
            "   ",
            " 2026-12-20T11:55:00Z",
            "2026-12-20T11:55:00Z ",
            "2026-12-20 ",
            "2026-12-20T11:55:00\nZ",
            "2026-12-20T11:55:00Z\x00",
            "2026-12-20T11:55:00Z\x7f",
            "2026-12-20\t11:55:00Z",
        ]
        for value in missing_cases:
            with self.subTest(missing=repr(value)):
                with self.assertRaises(ValueError):
                    mod._utc(value)

        invalid_cases = [
            "2026-12-20",
            "2026-12-20T",
            "2026-12-20T11:55:00+00:00Z",
            "2026-12-20T11:55:00-05:00Z",
            "2026-12-20T11:55:00+0000Z",
            "2026-12-20T11:55:00+00Z",
            "2026-12-20T11:55:00+00:00:00Z",
            "2026-12-20T11:55:00ZZ",
            "2026-02-30T11:55:00Z",
            "9999-13-01T00:00:00Z",
            "0000-01-01T00:00:00Z",
            "not-a-timestamp",
        ]
        for value in invalid_cases:
            with self.subTest(invalid=repr(value)):
                with self.assertRaisesRegex(ValueError, "invalid external inventory capture time"):
                    mod._utc(value)

        non_utc_cases = [
            "2026-12-20T11:55:00",
            "2026-12-20 11:55:00",
            "2026-12-20T11:55:00+02:00",
            "2026-12-20T11:55:00-05:00",
        ]
        for value in non_utc_cases:
            with self.subTest(non_utc=repr(value)):
                with self.assertRaisesRegex(ValueError, "must be UTC"):
                    mod._utc(value)

    def test_rejects_naive_or_non_datetime_now_and_after(self) -> None:
        hosts = _make_hosts()
        naive_dt = dt.datetime(2026, 12, 20, 12, 0, 0)
        null_offset_dt = dt.datetime(2026, 12, 20, 12, 0, 0, tzinfo=_NullOffsetTZ())
        bad_dts: list[Any] = [naive_dt, null_offset_dt, dt.date(2026, 12, 20), "2026-12-20T12:00:00Z", 123]
        for bad_dt in bad_dts:
            with self.subTest(now=repr(bad_dt)):
                with self.assertRaisesRegex(ValueError, "now must be a timezone-aware datetime"):
                    mod.validate_hosts(hosts, now=bad_dt, max_age_minutes=60)
            with self.subTest(after=repr(bad_dt)):
                with self.assertRaisesRegex(ValueError, "after must be a timezone-aware datetime"):
                    mod.validate_hosts(hosts, now=NOW, max_age_minutes=60, after=bad_dt)

    def test_rejects_invalid_max_age_minutes(self) -> None:
        hosts = _make_hosts()
        bad_ages: list[Any] = [True, False, -1, 1.5, 60.0, "60", None, mod._MAX_AGE_MINUTES + 1]
        for bad_age in bad_ages:
            with self.subTest(max_age_minutes=repr(bad_age)):
                with self.assertRaisesRegex(ValueError, "bounded non-negative integer"):
                    mod.validate_hosts(hosts, now=NOW, max_age_minutes=bad_age)

    def test_extreme_now_window_overflow_raises_value_error(self) -> None:
        hosts = _make_hosts()
        max_now = dt.datetime.max.replace(tzinfo=UTC)
        min_now = dt.datetime.min.replace(tzinfo=UTC)
        with self.assertRaisesRegex(ValueError, "invalid timestamp window"):
            mod.validate_hosts(hosts, now=max_now, max_age_minutes=1)
        with self.assertRaisesRegex(ValueError, "invalid timestamp window"):
            mod.validate_hosts(hosts, now=min_now, max_age_minutes=1)

    def test_rejects_stale_future_and_predating_after_records(self) -> None:
        stale_hosts = _make_hosts()
        stale_hosts["bigmac"]["captured_at_utc"] = "2026-12-20T10:59:59Z"
        with self.assertRaisesRegex(ValueError, "stale or future-dated"):
            mod.validate_hosts(stale_hosts, now=NOW, max_age_minutes=60)

        future_hosts = _make_hosts()
        future_hosts["mac"]["captured_at_utc"] = "2026-12-20T12:01:01Z"
        with self.assertRaisesRegex(ValueError, "stale or future-dated"):
            mod.validate_hosts(future_hosts, now=NOW, max_age_minutes=60)

        after_hosts = _make_hosts("2026-12-20T11:55:00Z")
        after_hosts["vps-hub"]["captured_at_utc"] = "2026-12-20T11:54:59Z"
        with self.assertRaisesRegex(ValueError, "predates the final source capture"):
            mod.validate_hosts(
                after_hosts,
                now=NOW,
                max_age_minutes=60,
                after=dt.datetime(2026, 12, 20, 11, 55, 0, tzinfo=UTC),
            )

    def test_rejects_invalid_commands_surface_and_paths(self) -> None:
        hosts_missing_key = _make_hosts()
        del hosts_missing_key["mac"]["commands"]["hermes"]
        with self.assertRaisesRegex(ValueError, "command surface"):
            mod.validate_hosts(hosts_missing_key, now=NOW, max_age_minutes=60)

        hosts_all_none = _make_hosts()
        hosts_all_none["bigmac"]["commands"] = dict.fromkeys(mod.COMMANDS, None)
        with self.assertRaisesRegex(ValueError, "command surface"):
            mod.validate_hosts(hosts_all_none, now=NOW, max_age_minutes=60)

        hosts_non_dict = _make_hosts()
        hosts_non_dict["vps-hub"]["commands"] = ["/usr/bin/hermes"]  # type: ignore[assignment]
        with self.assertRaisesRegex(ValueError, "command surface"):
            mod.validate_hosts(hosts_non_dict, now=NOW, max_age_minutes=60)

        bad_paths: list[Any] = [
            "usr/local/bin/hermes",
            "/usr/local/../bin/hermes",
            "/..",
            "/",
            "///",
            "",
            "/usr/local/bin/hermes\n",
            "/usr/local/bin/hermes\x00",
            "/usr/local/bin/hermes\x7f",
            "/usr/local/bin/hermes\t",
            123,
            ["/usr/local/bin/hermes"],
        ]
        for bad_path in bad_paths:
            with self.subTest(bad_path=repr(bad_path)):
                hosts = _make_hosts()
                hosts["mac"]["commands"]["hermes"] = bad_path
                with self.assertRaisesRegex(ValueError, "command surface"):
                    mod.validate_hosts(hosts, now=NOW, max_age_minutes=60)

        hosts_bad_extra = _make_hosts()
        hosts_bad_extra["bigmac"]["commands"]["extra-cmd"] = "relative/bin"
        with self.assertRaisesRegex(ValueError, "command surface"):
            mod.validate_hosts(hosts_bad_extra, now=NOW, max_age_minutes=60)

    def test_rejects_invalid_hermes_absolute_mac_symlinks(self) -> None:
        bad_scans: list[Any] = [
            None,
            "not-a-list",
            ("/opt/homebrew/bin/hermes",),
            {"path": "/opt/homebrew/bin/hermes"},
            [""],
            [123],
            [None],
            ["/opt/homebrew/bin/hermes\n"],
            ["/opt/homebrew/bin/hermes\x00"],
            ["/opt/homebrew/bin/hermes\x7f"],
        ]
        for bad_scan in bad_scans:
            with self.subTest(bad_scan=repr(bad_scan)):
                hosts = _make_hosts()
                hosts["vps-hub"]["hermes_absolute_mac_symlinks"] = bad_scan
                with self.assertRaisesRegex(ValueError, "lacks a symlink scan"):
                    mod.validate_hosts(hosts, now=NOW, max_age_minutes=60)


if __name__ == "__main__":
    unittest.main()
