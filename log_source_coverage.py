#!/usr/bin/env python3
"""Check that the log sources you expect are actually sending, offline.

Input is a JSON file with two lists: the sources your logging policy expects, and
the sources your collector or SIEM currently has enabled, each with the timestamp
of its last event. The tool reports expected sources that are missing, sources
that have gone quiet past their silence window, and enabled sources nobody asked
for.

Standard library only. Educational prototype, not a SIEM integration.
"""

import argparse
import datetime
import json
import sys

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
DEFAULT_MAX_SILENCE_HOURS = 24


def parse_time(value):
    """Parse an ISO 8601 timestamp into an aware UTC datetime."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip().replace("Z", "+00:00")
    try:
        parsed = datetime.datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed.astimezone(datetime.timezone.utc)


def load_input(path):
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError("input must be a JSON object")
    expected = data.get("expected")
    enabled = data.get("enabled")
    if not isinstance(expected, list) or not isinstance(enabled, list):
        raise ValueError("input needs 'expected' and 'enabled' lists")
    return expected, enabled


def source_name(item):
    return str(item.get("name", "")).strip()


def max_silence_hours(item, default):
    value = item.get("max_silence_hours", default)
    if isinstance(value, (int, float)) and value > 0:
        return float(value)
    if isinstance(value, str):
        try:
            parsed = float(value)
        except ValueError:
            return default
        return parsed if parsed > 0 else default
    return default


def check(expected, enabled, now, default_silence=DEFAULT_MAX_SILENCE_HOURS):
    findings = []
    enabled_by_name = {}
    for index, item in enumerate(enabled):
        if not isinstance(item, dict):
            continue
        name = source_name(item) or "source-%d" % (index + 1)
        if name in enabled_by_name:
            findings.append(
                {
                    "check": "duplicate-source",
                    "severity": "low",
                    "source": name,
                    "detail": "the same source name appears more than once in the enabled list",
                }
            )
        enabled_by_name[name] = item

    expected_names = set()
    for item in expected:
        if not isinstance(item, dict):
            continue
        name = source_name(item)
        if not name:
            findings.append(
                {
                    "check": "expected-without-name",
                    "severity": "low",
                    "source": "(blank)",
                    "detail": "an expected source has no name, so it cannot be matched",
                }
            )
            continue
        expected_names.add(name)
        if name not in enabled_by_name:
            findings.append(
                {
                    "check": "expected-source-missing",
                    "severity": "high",
                    "source": name,
                    "detail": "expected by policy but not present in the enabled list",
                }
            )
            continue
        enabled_item = enabled_by_name[name]
        last_event = parse_time(enabled_item.get("last_event"))
        window = max_silence_hours(item, max_silence_hours(enabled_item, default_silence))
        if last_event is None:
            findings.append(
                {
                    "check": "no-last-event",
                    "severity": "medium",
                    "source": name,
                    "detail": "enabled but has no readable last-event timestamp, so silence cannot be measured",
                }
            )
            continue
        silent_hours = (now - last_event).total_seconds() / 3600.0
        if silent_hours < 0:
            findings.append(
                {
                    "check": "last-event-in-future",
                    "severity": "medium",
                    "source": name,
                    "detail": "last event is timestamped after the review time, so the clock or the feed is wrong",
                }
            )
        elif silent_hours > window:
            findings.append(
                {
                    "check": "silent-source",
                    "severity": "high",
                    "source": name,
                    "detail": "no events for %.1f hours, window is %.0f hours" % (silent_hours, window),
                }
            )

    for name in sorted(enabled_by_name):
        if name not in expected_names:
            findings.append(
                {
                    "check": "unmanaged-source",
                    "severity": "low",
                    "source": name,
                    "detail": "sending logs but not in the expected list, so nobody owns its retention or parsing",
                }
            )

    findings.sort(key=lambda f: (-SEVERITY_ORDER[f["severity"]], f["source"], f["check"]))
    return findings


def summarize(expected, findings):
    counts = {name: 0 for name in ("critical", "high", "medium", "low")}
    for finding in findings:
        counts[finding["severity"]] += 1
    silent = sum(1 for f in findings if f["check"] in ("silent-source", "expected-source-missing"))
    return counts, silent


def render_text(expected, findings, now):
    counts, gaps = summarize(expected, findings)
    lines = [
        "log-source-coverage: %d expected source(s), %d with a coverage gap, as of %s"
        % (len(expected), gaps, now.strftime("%Y-%m-%d %H:%M UTC"))
    ]
    lines.append(
        "  critical %d | high %d | medium %d | low %d"
        % (counts["critical"], counts["high"], counts["medium"], counts["low"])
    )
    if findings:
        lines.append("")
        for finding in findings:
            lines.append(
                "%-8s %-26s %-26s %s"
                % (finding["severity"].upper(), finding["source"], finding["check"], finding["detail"])
            )
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Report expected log sources that are missing or have gone quiet."
    )
    parser.add_argument("path", help="JSON file with expected and enabled sources")
    parser.add_argument(
        "--now",
        default=None,
        help="review time, ISO 8601 or YYYY-MM-DD (default: current UTC time)",
    )
    parser.add_argument(
        "--max-silence-hours",
        type=float,
        default=DEFAULT_MAX_SILENCE_HOURS,
        help="default silence window in hours (default: 24)",
    )
    parser.add_argument("--json", action="store_true", help="print findings as JSON")
    parser.add_argument(
        "--fail-on",
        default="high",
        choices=["low", "medium", "high", "critical", "never"],
        help="exit 1 when a finding at or above this severity exists (default: high)",
    )
    args = parser.parse_args(argv)

    if args.now:
        now = parse_time(args.now if "T" in args.now else args.now + "T00:00:00Z")
        if now is None:
            print("error: --now must be an ISO 8601 timestamp or YYYY-MM-DD", file=sys.stderr)
            return 2
    else:
        now = datetime.datetime.now(datetime.timezone.utc)

    try:
        expected, enabled = load_input(args.path)
    except (OSError, ValueError) as error:
        print("error: %s" % error, file=sys.stderr)
        return 2

    findings = check(expected, enabled, now, args.max_silence_hours)
    if args.json:
        counts, gaps = summarize(expected, findings)
        print(
            json.dumps(
                {
                    "expected": len(expected),
                    "enabled": len(enabled),
                    "coverage_gaps": gaps,
                    "as_of": now.isoformat(),
                    "findings": findings,
                    "summary": counts,
                },
                indent=2,
            )
        )
    else:
        print(render_text(expected, findings, now))

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER[f["severity"]] >= threshold for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
