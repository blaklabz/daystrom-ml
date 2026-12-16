# Phase 0: evidence integrity

This change is limited to backup outcome evidence (F02), UniFi detection/display
separation (F03), and timestamp/freshness consistency (F08). No database, collector
schedule, infrastructure, LLM, ML, host lifecycle policy or authentication change
is required.

## Backup outcomes

`backup_evidence.py` distinguishes failure, explicit successful completion,
ambiguous evidence and unrelated text. A nonzero supported diagnostic or explicit
failure remains a failure even if an earlier step says it succeeded. `errors=0`,
`no errors`, conditional/example text, invalid diagnostic fields and a successful
start request do not prove successful completion. Genuine failures retain the
critical `backup_failed` kind.

Recovery still requires an explicit later successful completion for the same
host/service/guest/task identity. Missing IDs, another task's success, equal/older
success timestamps, zero errors alone and ambiguous outcomes cannot recover a
failure. This parser does not validate backup contents or infer missed schedules.
Known text/structured outcome formats are supported; it is not a general language
or root-cause classifier.

## UniFi bounded detection and evidence

The two existing fixed Loki queries still request at most 501 records each and
process at most 500 per feed. Detection now uses the complete normalized syslog
sample before any event/curated-signal display slice, including all eligible
repeated-disconnect clients. JSON serialization retains the resulting evidence;
there is no hidden in-process-only event list required for correct projection.

Existing `/v1/unifi` fields remain: `events` contains at most 100 display rows and
`attention` at most 20 legacy summaries. New additive fields are:

- `findings`: up to 40 ranked, grouped Attention cards, carrying inline supporting
  normalized excerpts, IDs, event/receipt timestamps and source context.
- `finding_summary`: evaluated normalized event count, detected, returned and
  omitted finding counts. Each finding also exposes `evidence_available` and
  `evidence_omitted`; up to three supporting excerpts are retained per finding.
- `processing_truncated`: the known input exceeded the 500-record processing cap.
- `presentation`: available/returned/omitted counts for event, legacy Attention
  and finding arrays, plus omitted/excerpted finding-evidence counts.
- `presentation_truncated`: one of those output limits or excerpt bounds applied.
- `response_byte_budget`: 480 KiB. Display rows can be fewer than 100 to preserve
  the existing Sable client's 512 KiB wire budget. Detection/findings are not
  shortened to satisfy the event display limit; display omissions are explicit.

Supporting excerpts preserve evidence IDs, with UTF-8 byte bounds: message 240,
event title 160, other string fields 80. `excerpted_fields` identifies shortening;
these are excerpts, not full original logs. Finding details and normalized legacy
rows retain their existing character bounds.

Per-feed `queried_records` and `processing_truncated` are additive. Existing
`received_records` still means records retained for processing, and `limited`
keeps identifying an incomplete input sample. A 501st record outside that sample
cannot be assessed; it is not silently counted as healthy.

`/v1/attention` uses the already detected findings, independently of the 100-row
event display. UniFi feed metadata discloses `evaluated_events`,
`findings_detected`, `findings_omitted`, `processing_limited` and
`presentation_limited`. Input or finding omissions propagate to overall
`limited`/`partial`. Event-display trimming alone does not mean the detector
missed those events. The overall 40-item Attention presentation cap remains;
`presentation` reports its considered/returned/omitted item counts separately
from upstream feed omissions. Legacy summary input remains accepted but an
incomplete legacy event list is marked `evidence_input_incomplete` and limited.

Repeated-disconnect finding counts now reflect the distinct matching normalized
evidence IDs rather than only the one representative summary event.

No new recovery semantics are introduced for network findings. Reported events
remain reported, security blocks remain informational, and expired findings do
not become recoveries or an all-clear.

## Shared timestamp contract

`evidence_time.py` is used by inventory, presence and metric Attention. The
contract is exposed in `/v1/instances` and `/v1/attention/rules` (catalog version 6).
Freshness describes observation age, not value accuracy, host health or recovery.

| Observation time | timestamp_quality | fresh | Presence eligibility |
| --- | --- | --- | --- |
| Non-future, age <= 900 seconds | valid | true | Existing policy |
| Non-future, age > 900 seconds | valid | false | Existing policy |
| Future by > 0 and <= 30 seconds | clock_skew | false | Existing skew allowance |
| Future by > 30 seconds | future | false | Cannot establish last seen |
| Missing / naive / malformed | missing / naive / invalid | false | Cannot establish last seen |

Metric payloads retain `value`, `window_end`, `collected_at`, `age_seconds` and
`fresh`. Additive fields are `signed_age_seconds`, `timestamp_quality` and
`freshness` (`fresh`, `stale`, `future`, `unknown`). `age_seconds` retains its
nonnegative whole-second display convention; future samples now have an explicit
negative signed age and never `fresh=true`. Fractional boundary times are checked
before rounding. Attention recomputes validity rather than trusting new or old
caller-provided quality/fresh flags.

Presence states, thresholds and whole-second policy remain unchanged: reporting,
then assumed_off when whole-second age exceeds 900, and assumed_deleted at 30
full days, with reversible return. In particular, a permitted tiny future skew
can satisfy the existing last-seen policy while not establishing a fresh metric;
the quality is explicit. Presence adds timestamp quality diagnostics. A valid
other metric can still establish last seen if one metric is future-dated.

Inventory exposes its latest selected row with invalid/future quality; it does
not silently substitute an older row or rewrite observation timestamps. Default
inventory SQL limits and periodic-server suppression remain unchanged for Phase 1.

## Compatibility and review

All 58 original tests are retained unchanged. Focused fixtures cover genuine,
zero-error and ambiguous backup evidence; exact-task recovery; UniFi positions
1/100/101/200/500 and the 501 boundary; UTF-8 response size; JSON round trips;
and timestamp/clock-skew boundaries. No network/database access is needed.

Existing Sable consumers accept additive fields and preserve `fresh=false` and
Attention partial/limited flags. Sable's compact chat adapter intentionally strips
per-item extra evidence; the complete bounded excerpt view remains on Daystrom.
No Sable code, request authentication, required dependency or database schema
change is part of this patch.

Production deployment requires separate acceptance. This local review does not
push to main, dispatch CI or deploy. A subsequent release should test a clean
commit under the existing Python 3.10/3.12 CI gate and perform authenticated
revision/database/feed smoke checks. The existing Salt lane can auto-deploy main
when configured, so publishing the candidate is itself a separate release action.

Rollback is code-only to the reviewed preceding revision and a normal API restart,
using the existing deployment controls. There are no migrations or new persisted
records to undo; process-local caches clear on restart. Rollback also restores the
three old defects and cannot retract summaries already read/cached by clients.
