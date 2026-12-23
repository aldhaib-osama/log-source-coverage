import datetime
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout

import log_source_coverage as lsc

NOW = datetime.datetime(2026, 12, 23, 8, 0, tzinfo=datetime.timezone.utc)


def expected(name, hours=None):
    item = {"name": name}
    if hours is not None:
        item["max_silence_hours"] = hours
    return item


def enabled(name, last_event="2026-12-23T06:00:00Z"):
    return {"name": name, "last_event": last_event}


def checks(findings):
    return sorted(f["check"] for f in findings)


class Coverage(unittest.TestCase):
    def test_healthy_source_is_clean(self):
        findings = lsc.check([expected("cloudtrail")], [enabled("cloudtrail")], NOW)
        self.assertEqual(findings, [])

    def test_missing_expected_source(self):
        findings = lsc.check([expected("vpc-flow")], [], NOW)
        self.assertEqual(checks(findings), ["expected-source-missing"])
        self.assertEqual(findings[0]["severity"], "high")

    def test_silent_source(self):
        findings = lsc.check([expected("cloudtrail")], [enabled("cloudtrail", "2026-12-21T06:00:00Z")], NOW)
        self.assertEqual(checks(findings), ["silent-source"])

    def test_custom_window_from_expected(self):
        findings = lsc.check([expected("cloudtrail", 1)], [enabled("cloudtrail", "2026-12-23T05:00:00Z")], NOW)
        self.assertEqual(checks(findings), ["silent-source"])

    def test_default_window_argument(self):
        findings = lsc.check([expected("cloudtrail")], [enabled("cloudtrail", "2026-12-23T04:00:00Z")], NOW, default_silence=2)
        self.assertEqual(checks(findings), ["silent-source"])

    def test_enabled_window_used_when_expected_has_none(self):
        item = enabled("cloudtrail", "2026-12-23T04:00:00Z")
        item["max_silence_hours"] = 2
        findings = lsc.check([expected("cloudtrail")], [item], NOW)
        self.assertEqual(checks(findings), ["silent-source"])

    def test_unmanaged_source(self):
        findings = lsc.check([expected("cloudtrail")], [enabled("cloudtrail"), enabled("debug-bucket")], NOW)
        self.assertEqual(checks(findings), ["unmanaged-source"])
        self.assertEqual(findings[0]["severity"], "low")

    def test_duplicate_enabled_source(self):
        findings = lsc.check([expected("cloudtrail")], [enabled("cloudtrail"), enabled("cloudtrail")], NOW)
        self.assertEqual(checks(findings), ["duplicate-source"])

    def test_no_last_event(self):
        findings = lsc.check([expected("cloudtrail")], [{"name": "cloudtrail"}], NOW)
        self.assertEqual(checks(findings), ["no-last-event"])

    def test_unreadable_last_event(self):
        findings = lsc.check([expected("cloudtrail")], [enabled("cloudtrail", "yesterday")], NOW)
        self.assertEqual(checks(findings), ["no-last-event"])

    def test_last_event_in_future(self):
        findings = lsc.check([expected("cloudtrail")], [enabled("cloudtrail", "2026-12-24T00:00:00Z")], NOW)
        self.assertEqual(checks(findings), ["last-event-in-future"])

    def test_offset_timestamp_parsed(self):
        findings = lsc.check([expected("cloudtrail")], [enabled("cloudtrail", "2026-12-23T09:00:00+03:00")], NOW)
        self.assertEqual(findings, [])

    def test_naive_timestamp_treated_as_utc(self):
        findings = lsc.check([expected("cloudtrail")], [enabled("cloudtrail", "2026-12-23T06:00:00")], NOW)
        self.assertEqual(findings, [])

    def test_expected_without_name(self):
        findings = lsc.check([{"max_silence_hours": 5}], [], NOW)
        self.assertEqual(checks(findings), ["expected-without-name"])

    def test_boundary_exactly_at_window_is_allowed(self):
        findings = lsc.check([expected("cloudtrail", 24)], [enabled("cloudtrail", "2026-12-22T08:00:00Z")], NOW)
        self.assertEqual(findings, [])


class Ordering(unittest.TestCase):
    def test_high_before_low(self):
        findings = lsc.check(
            [expected("missing"), expected("quiet")],
            [enabled("quiet", "2026-12-20T00:00:00Z"), enabled("extra")],
            NOW,
        )
        self.assertEqual(findings[0]["severity"], "high")
        self.assertEqual(findings[-1]["severity"], "low")

    def test_summary_counts(self):
        findings = lsc.check([expected("missing")], [], NOW)
        counts, gaps = lsc.summarize([expected("missing")], findings)
        self.assertEqual(counts["high"], 1)
        self.assertEqual(gaps, 1)


class Loading(unittest.TestCase):
    def write(self, payload):
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        handle.write(json.dumps(payload))
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return handle.name

    def test_loads(self):
        path = self.write({"expected": [], "enabled": []})
        self.assertEqual(lsc.load_input(path), ([], []))

    def test_missing_enabled(self):
        path = self.write({"expected": []})
        with self.assertRaises(ValueError):
            lsc.load_input(path)

    def test_non_object(self):
        path = self.write([1, 2])
        with self.assertRaises(ValueError):
            lsc.load_input(path)


class CommandLine(unittest.TestCase):
    def setUp(self):
        payload = {"expected": [expected("cloudtrail")], "enabled": [enabled("cloudtrail", "2026-12-20T00:00:00Z")]}
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        handle.write(json.dumps(payload))
        handle.close()
        self.path = handle.name
        self.addCleanup(os.unlink, self.path)

    def test_exit_one_on_silent_source(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(lsc.main([self.path, "--now", "2026-12-23T08:00:00Z"]), 1)

    def test_fail_on_never(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(lsc.main([self.path, "--now", "2026-12-23T08:00:00Z", "--fail-on", "never"]), 0)

    def test_json_output(self):
        buffer = io.StringIO()
        with redirect_stdout(buffer):
            lsc.main([self.path, "--now", "2026-12-23T08:00:00Z", "--json", "--fail-on", "never"])
        payload = json.loads(buffer.getvalue())
        self.assertEqual(payload["expected"], 1)
        self.assertEqual(payload["coverage_gaps"], 1)
        self.assertTrue(payload["as_of"].startswith("2026-12-23T08:00"))

    def test_date_only_now(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(lsc.main([self.path, "--now", "2026-12-23", "--fail-on", "never"]), 0)

    def test_bad_now_exits_two(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(lsc.main([self.path, "--now", "tomorrow"]), 2)

    def test_missing_file_exits_two(self):
        self.assertEqual(lsc.main(["/nonexistent/sources.json"]), 2)


if __name__ == "__main__":
    unittest.main()
