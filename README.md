# log-source-coverage

An offline check that the log sources you expect are actually sending.

A logging standard lists the sources that must be collected. The collector has
its own list. The two drift, and the gap is invisible until an investigation
needs a log type that stopped arriving weeks ago. This tool compares the two
lists and reports what is missing, what has gone quiet, and what is sending
without anyone owning it.

Educational prototype by Dahoba. Initial code is AI-assisted. It compares two
JSON exports, it does not connect to a SIEM, and it has not been run against a
real logging estate.

## What it reports

| Check | Severity | Meaning |
| --- | --- | --- |
| `expected-source-missing` | high | Expected by policy, not in the enabled list |
| `silent-source` | high | Enabled, but no events inside its silence window |
| `no-last-event` | medium | Enabled with no readable last-event timestamp |
| `last-event-in-future` | medium | Timestamp is after the review time, so a clock or a feed is wrong |
| `unmanaged-source` | low | Sending, but not in the expected list, so nobody owns its retention or parsing |
| `duplicate-source` | low | Same source name appears twice in the enabled list |
| `expected-without-name` | low | Expected entry has no name, so it cannot be matched |

Each expected source can set `max_silence_hours`. If it does not, the enabled
entry's value is used, then `--max-silence-hours` (default 24). A source exactly
at its window is not flagged.

## Input format

```json
{
  "expected": [
    {"name": "cloudtrail", "service": "AWS", "max_silence_hours": 2}
  ],
  "enabled": [
    {"name": "cloudtrail", "last_event": "2026-12-23T07:45:00Z"}
  ]
}
```

Timestamps are ISO 8601. A trailing `Z`, an explicit offset, or a naive value
(treated as UTC) are all accepted.

`sample-sources.json` has five expected sources and five enabled ones: two
healthy, one expected source that is not enabled at all, one that has been quiet
for almost thirteen hours against a one-hour window, and one that sends logs
nobody asked for.

## Usage

```
python3 log_source_coverage.py sample-sources.json --now 2026-12-23T08:00:00Z
```

Output on the sample file:

```
log-source-coverage: 5 expected source(s), 2 with a coverage gap, as of 2026-12-23 08:00 UTC
  critical 0 | high 2 | medium 0 | low 1

HIGH     alb-access-logs   expected-source-missing  expected by policy but not present in the enabled list
HIGH     vpc-flow-logs     silent-source            no events for 12.8 hours, window is 1 hours
LOW      debug-bucket-access  unmanaged-source      sending logs but not in the expected list
```

Options:

```
--now TIMESTAMP        review time, ISO 8601 or YYYY-MM-DD (default: now, UTC)
--max-silence-hours N  default silence window (default: 24)
--json                 findings as JSON
--fail-on {low,medium,high,critical,never}
                       exit 1 when a finding at or above this severity exists
                       (default: high)
```

Exit codes: `0` clean or below the threshold, `1` findings at or above the
threshold, `2` the input or the review time could not be read.

## Where it fits

Run it weekly against the export your collector can produce. The useful part is
the silence check, because a source that stops is the one failure mode that
looks exactly like a quiet week.

`[TO FILL: which export your SIEM or collector can give you, and who owns the
response when a source goes quiet]`

## Limits

- It knows what the export says. A source that reports events but drops most of
  them looks healthy here.
- It compares names. Two systems naming the same feed differently will show as a
  missing source and an unmanaged one.
- Silence windows are guesses until someone sets them from the source's real
  cadence. A daily batch job and a real-time feed need different numbers.
- It does not check parsing, field mapping or retention, only arrival.

## Tests

```
python3 -m unittest -v test_log_source_coverage
```

CI runs the tests and the sample check on every push
(`.github/workflows/tests.yml`). `[VERIFY: test count and local run result]`
`[VERIFY: CI run status]`

## Related

- `log-retention-audit` checks how long logs are kept once they arrive.
- `cloudtrail-detect` looks at what the trail should be alerting on.
- `guardduty-triage` orders findings that a detection service produced.
