# UniFi dashboard feed

`GET /v1/unifi?window_minutes=5` exposes a bounded, read-only summary of the
existing `unifi_syslog` and `unifi_ipfix` Loki jobs with `vendor="ubiquiti"`.
Authentication uses the existing DAYSTROM_API_TOKEN. Supported windows are
5, 60 and 1440 minutes. No UniFi controller credential, new collector, database
schema, background job, LLM call or write permission is required.

## Data and limits

Each feed requests at most 501 recent records and summarizes up to 500, with an
explicit limited-data flag. The response includes up to 100 normalized CEF events,
IPFIX source/destination rankings, protocols, destination ports, interface IDs,
Wi-Fi disconnect counts grouped by AP/SSID, and bounded attention signals.

CEF escape sequences and explicit UNIFIutcTime are handled. Source event UTC and
Loki record timestamps remain distinct. Window selection applies to Loki record
time. Radio details are measurements at that event, not live AP telemetry. Wired
disconnects are not counted as Wi-Fi disconnects. Repeated Wi-Fi disconnects and
explicit reported offline/failover/security events are attention signals, not
confirmed diagnoses. No notification or remediation is triggered.

IPFIX counters and sampling semantics have not been independently verified.
Reported sums describe the bounded record sample, not exact transferred bytes,
unique flows, billing usage or bandwidth. No bitrate is inferred from zero-length
flow durations, and no application identity is guessed from port 443. Quiet logs
are distinguished from failed queries; neither proves an outage or all-clear.
Exact duplicate records are suppressed, but counter/report overlap is not assumed
solved. Interface IDs are not invented physical port names.

Queries are fixed server-side selectors; clients cannot submit arbitrary LogQL.
Both feeds are queried concurrently with the existing read-only Loki client and
an eight-second request timeout. A separate 30-second cache/lock per supported
window shares results across dashboard viewers. One failing feed returns partial
data; two failing feeds return unavailable. No retries or unbounded pagination.

Collection diagnostics are UTC JSON with boot/PID/request IDs, durations, record
counts, limited feeds and error types. Raw client events and credentials are not
included in the new logs. The API's existing access-log policy is unchanged.

## Deploy

Review/commit/push this checkout normally. On Daystrom, pull the updated code and:

```bash
sudo systemctl restart daystrom-api
sudo journalctl -u daystrom-api -n 60 --no-pager
```

The existing API service must reach Loki. `LOKI_URL` can be set in its existing
`/etc/daystrom/daystrom-api.env` if needed; otherwise the current Loki client uses
`http://loki.blaklabz.io:3100`. Keep its API token and read-only database role.
No Alembic migration, collector restart or extra database grant is required.

Then deploy the matching Sable checkout, restart `sable`, and reload the internal
web dashboard. It reuses DAYSTROM_API_URL / DAYSTROM_API_TOKEN; these credentials
are never exposed to browser code. A missing endpoint is shown explicitly, not as
empty healthy telemetry. The proxy rejects collection summaries older than three
minutes; older individual source events remain valid historical events.

The dashboard refreshes each minute while visible. Counts/coverage/limits, window
selection, category/search filters, event expansion, and partial/unavailable states
are displayed. Ask-bot buttons and proactive notifications are intentionally absent.
The node-metric, chat and memory-question panels remain available.

## Validation

API authentication/window contracts, parsers, sample limits, duplicate handling,
partial/quiet feeds, read-only query bounds, and shared cache expiry have fixture
coverage. Run the safe tests without invoking `tests/test_loki.py` (which is an
existing live-query script):

```bash
PYTHONPATH=.:tests python -m unittest test_api test_unifi_api test_unifi test_metrics
```

Browser preview used explicitly marked supplied-example records; no production
Loki, PostgreSQL or running service was modified for validation. After deploy,
confirm real feed timestamps/parsed counts and expand one real event. No new
host/client health claims should be inferred from a single event or quiet feed.
