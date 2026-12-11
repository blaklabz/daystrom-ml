# Lab Attention feed

`GET /v1/attention` uses the existing bearer authentication. It is read-only: no notifications, remediation, moderation actions, model calls or database migrations.

## Signals

- UniFi: existing curated offline/failover/loss/latency/power/threat rules and Wi-Fi disconnect patterns, plus explicit security blocks and link-change reports. Blocks are informational; reports are not evidence of compromise or current outage.
- Node presence: after 15 minutes without observations, assume off and suppress missing-host alerts; after 30 days unseen, assume deleted and omit from default inventory. Fresh observations restore the host automatically. `ATTENTION_EXCLUDED_HOSTS` remains an explicit permanent manual override, not the normal policy for periodic servers.
- Storage growth: fresh maximum-disk-utilization reading up at least 10 percentage points and at least 10 points/hour, compared with a 30-minute to two-hour-old sample. Maximum filesystem identity can change, so this is a review signal, not a capacity forecast.
- Logs: backup failure (one record), explicit missed/overdue/stalled nightly-job reports (one), stale Ghostframe/frame/commentary reports (one); three distinct records in 15 minutes for homework validation/flagging, audio/transcription, Discord reconnects, lookup failures or generic backend errors.
- Backup recovery: only a later explicit success with the same host/service, guest (if logged) and `task_id`/`upid`. Without correlation it remains `reported`, never presumed recovered.

No expected backup schedule or remote timer history exists in Daystrom today. A job that never emits a start/failure cannot be detected as missed by these log rules. The Sable dashboard now independently polls its own verified nightly systemd schedules; other remote jobs still require a schedule/last-success source, not an inference from quiet logs. No Proxmox credentials or direct API access are added.

## Configure actual log feeds

In the existing `/etc/daystrom/daystrom-api.env`:

```dotenv
# Sable labels verified from the supplied Loki inventory.
ATTENTION_SABLE_SELECTOR={app="sable",log_type=~"api|application"}
# ATTENTION_VESPER_SELECTOR={your_verified_vesper_labels}
# No default: select your actual forwarded Proxmox backup task logs.
# ATTENTION_BACKUP_SELECTOR={job="your_actual_backup_job"}
# ATTENTION_EXCLUDED_HOSTS=eldc-inc
```

These are server-controlled LogQL queries, never accepted from dashboard clients. Choose operational logs, not prompt dumps or chat transcripts. Missing selectors are `not_configured`; empty queries are `no_recent_data`; errors are `unavailable`. These coverage states remain visible in the dashboard. A successful query with records means sample coverage, not proof every logger is connected. Verify a controlled failure appears before relying on a source.

The backup feed cannot work until backup task logs reach Loki. Do not add guessed selectors and assume it is monitored. Source keys (host/service/guest/task ID) must be consistent between failure and recovery logs. No claim is made that success for a different task recovers an earlier failure.

## Bounds and lifecycle

One-hour report window, max 500 records per log feed, 2 MiB log-query response limit, 8-second log-query timeout, max 40 cards, four collection threads, 30-second single-flight cache. Current snapshot response always lists source coverage. Older reports expire; expiration is not recovery. Repeated events group into cards, duplicates are discarded, critical cards precede warnings then information. Process restart loses only the short cache; the underlying log/metric history stays in Loki/Postgres. Historical disk query is limited to 10,000 rows, with truncation disclosed.

The endpoint logs UTC timestamp, boot ID, PID, request ID, duration, item count and source coverage. Failures log error class rather than raw log contents or credentials.

## Deploy

1. Pull this repository on Daystrom; restart `daystrom-api`.
2. Configure backup selector and any host overrides once the actual Loki labels are known; restart after changing env.
3. Pull Sable's matching dashboard change and restart its API service.
4. Check source coverage. Unconfigured feeds must not appear as healthy. Test a known error and verify severity, timestamp, grouping and expiry.

Existing `/v1/unifi` and `/v1/instances` remain available. Older Daystrom deployments without `/v1/attention` cause an explicit unavailable state on the updated Sable dashboard; deploy Daystrom first.

## Verified inventory (December 3, 2026)

Sable has `app="sable",log_type="api"` and `app="sable",log_type="application"`. That is now the default query; auth/syslog and raw prompt files are excluded. The supplied inventory only showed `/var/log/syslog` for `a-bot-named-discord`, not Vesper's dedicated JSON application logs. Vesper therefore has no guessed default selector and remains `not_configured` until its application stream is identified or forwarded. No dedicated Proxmox backup-task stream was supplied either.

Sable's dashboard independently checks her local systemd timer/service state for nightly schedules. Those local checks do not require forwarding a new log, cross-host credentials or a privileged agent. They are merged with Daystrom's response by Sable, so they do not appear in Daystrom's standalone `/v1/attention` endpoint.

## Proxmox backup forwarding through existing Alloy

Benson's supplied configuration only forwards syslog/auth/kernel files. `/var/log/vzdump/*.log` exists and is world-readable. The fragment `deploy/proxmox-backup.alloy` adds that path as `job="proxmox_backup"`, `app="proxmox"`, `log_type="backup"`, with the node hostname. It reuses the verified `loki.write.default.receiver`; keep all existing endpoint/authentication configuration unchanged.

Append this fragment once to the complete Alloy configuration on each Proxmox node that runs backups. Back up the existing file first, run `/usr/local/bin/alloy validate /etc/alloy/config.alloy`, and restart Alloy only after validation succeeds. Validate against the installed version: no installed Alloy binary was available in the local development environment.

`tail_from_end=true` avoids reading existing multi-megabyte historical logs as fresh failures. New lines get Loki ingestion timestamps; a completed backup before onboarding is not evidence of a newly observed run. File truncation/rewrite handling and log format must be verified with a fresh backup. Inspect a successful per-guest log before adding timestamp parsing or assuming task-ID correlation. A rotated/rewritten file can have a new identity, so this is a log feed, not an authoritative backup ledger. No historical backfill is requested.

On Daystrom, set the existing API environment file entry:

```dotenv
ATTENTION_BACKUP_SELECTOR='{job="proxmox_backup"}'
```

After restarting `daystrom-api`, confirm the Loki stream and then a fresh backup outcome. Enable this on every node: a cluster-wide job definition does not mean all task logs are on Benson. Do not simulate failure by breaking a real backup. Backup schedules supplied on December 3 show the enabled AI, real-estate, Kubernetes and active-gaming jobs targeting `darkstore-nfs`; idle gaming is intentionally disabled. Schedule metadata alone is not completion evidence. The cluster/node timezone must be checked before interpreting the Proxmox calendar times.

## Verified backup source and persistent staging

Benson's new `proxmox_backup` Alloy component was observed tailing the existing files from their ends, and a fresh CT 500 backup appeared in Loki. Daystrom therefore defaults `ATTENTION_BACKUP_SELECTOR` to `{job="proxmox_backup"}`; an explicit environment override still takes precedence. No env-file edit is needed unless an old empty/incorrect override exists. This verifies Benson's feed, not collection from every Proxmox node.

CT 500 backup to NFS succeeded using `/var/tmp/vzdump` with a root-owned 0711 parent. Salt's new `common.vzdump` state persists this on Benson only. Use its dry run and inspect free space before enabling it on other hosts. The final archive remains on NFS; staging needs local room for included guest files. No backup schedule changes are required.


## Detection expansion (December 10, 2026)

The expanded rules recognize Sable `generation.rejected`, `facts.answer_rejected`,
`facts.support_failed` and failed final support rewrites; Vesper structured speech
synthesis, transcription, capture/decoder, playback and model failures; explicit
watch startup failures; kernel OOM kills; full/read-only storage; repeated database
connection/capacity errors; and reported service restart loops. Repeated rules
require three distinct records in fifteen minutes. Optional journal-moment failure
is informational: it does not mean deterministic daily accounting failed.

Fresh CPU/memory readings warn at 85% and become critical at 95%; maximum disk
utilization warns at 75% and becomes critical at 90%. These are snapshot signals,
not sustained-duration alarms. Values, observation age and timezone-aware sample
stamp must all be valid; stale readings cannot trigger a current threshold card.
Node metric coverage is partial when monitored hosts lack fresh CPU, memory or
disk readings. Entirely absent hosts still require an expected inventory.

Successful/interrupted playback (`error: null`), canceled model requests,
ordinary context-change discards and known prompt/transcript records do not count
as operational failures. The collector still cannot authenticate arbitrary prose
inside a mixed log stream: use dedicated operational selectors, not chat or prompt
files. Specific categories precede generic backend errors. Reports expire; no new
rule infers recovery from silence or a successful unrelated request.

`GET /v1/attention/rules` uses the existing API token and returns the installed
rule catalogue, thresholds and evidence limits. It does not query data or expose
server selectors. On Daystrom:

```sh
python3 /opt/daystrom/daystrom-ml/scripts/check-attention.py --rules
python3 /opt/daystrom/daystrom-ml/scripts/check-attention.py --show-items
```

The latter prints bounded incident summaries without raw logs or credentials.
`ATTENTION_SYSTEM_SELECTOR` defaults to `{job="system_journal",log_type="system"}`
for the Salt-managed kernel/PID 1 feed. `ATTENTION_AUTH_SELECTOR` defaults to
`{job="host_auth",app="sshd",log_type="authentication"}` for SSH daemon records.
An empty explicit override disables either feed. Rules and default selectors do
not establish collection; verify actual records after applying Salt. Do not guess authentication, disk, temperature, certificates,
expected backup schedules or sustained baselines from absent data.

### Rollout and known gaps

Verified before rollout: Sable, node metrics, storage trends and UniFi are responding;
Vesper is not configured, and backup logs have no records in the current hour.
An empty hourly backup feed does not imply a missed overnight backup.

1. Update the clean Daystrom checkout and restart only `daystrom-api`.
2. Apply the tested Salt `common.alloy` change only to
   `a-bot-named-discord.blaklabz.io`, using `test=True` first. It adds a dedicated
   `vesper.service` journal source on that host, retains existing app overrides,
   and validates the full Alloy configuration before installation/restart.
3. Set `ATTENTION_VESPER_SELECTOR='{app="vesper",log_type="application"}'` in the
   existing private Daystrom environment file once the stream is confirmed.
   Configure a system selector only after inspecting actual Loki labels.
4. Restart Daystrom after env changes and inspect `--show-items`. A successful
   collection with no matching events is coverage, not an all-clear for every
   service. A `not_configured`, `no_recent_data`, `partial` or `unavailable` source
   must remain explicit until verified.

This release does not change backup schedules, secrets, database grants, collectors'
write privileges, devices, or Sable's local nightly timer verification. Schedule-
backed missed backups and hosts absent from inventory remain separate work requiring
an authoritative schedule/run/inventory source. Detection tests use isolated fixtures;
run the live check on the lab host after deploying.


## Periodic-host lifecycle

The last observed metric **window end**, not the collector/backfill insertion time,
defines last seen. Reporting hosts have a reading within the existing 900-second
freshness grace period. After that they are `assumed_off`; at 30 full days unseen
they become `assumed_deleted` and disappear from the default `/v1/instances`
inventory. `include_deleted=true` allows read-only inspection of archived entries
while their historical observations remain in retention. Archiving is applied to
the grouped latest timestamp before pagination so old names cannot crowd out
returning hosts. No observations, machines, or database rows are deleted by this
policy. Normal metric history retention remains unchanged.

An observation for the same instance name restores `reporting` automatically,
even after soft archival. Invalid or entirely unknown timestamps remain `unknown`,
not invented offline/deleted states. A future clock-skewed sample cannot establish
last seen. Presence is an assumption, not a ping, power check, or hypervisor deletion
confirmation. Failure to retrieve metrics still reports unavailable source coverage.

Assumed inactive hosts do not generate threshold/trend or missing-telemetry cards
and are excluded from the expected active CPU/memory/disk count. A returning host
with a missing metric is still partial coverage. If every known host is off, the
source has no recent active readings rather than declaring the lab healthy.

If earlier rollout instructions added periodic servers to
`ATTENTION_EXCLUDED_HOSTS`, remove those names: that explicit manual override would
otherwise keep suppressing their alerts after they return. No per-host exclusion
is needed for servers that are normally turned off between sessions.

## Commit-pinned deployment

The authenticated `/healthz` endpoint reports the process's startup Git revision,
tracked-dirty flag, start time and PID. It does not reread Git when an old process
is queried after the checkout changes. It reports not-ready if revision identity
cannot be established. This endpoint is for deployment verification, not a claim
that every monitored host is healthy. The deployer separately checks a real
read-only database request at `/v1/instances?limit=1`.

The Salt repository now provides `daystrom.deploy` and a dedicated CI wrapper,
pinned to `daystrom.blaklabz.io`. Its `daystrom/README.md` contains first-rollout and
runner setup instructions. It runs tests as the unprivileged API account, waits
for collectors, verifies the exact running revision, and preserves timer state.
No migrations or dependency installation happen automatically. The workflow's
production job remains disabled until `DAYSTROM_AUTO_DEPLOY=true` is configured
and a runner with label `daystrom-deployer` is installed. Existing manual
pull/restart remains available during bootstrap.


### Host system and authentication feeds

The Salt `common.alloy` update adds separate, one-hour journal readers for kernel
transport, PID 1 service-manager records, and `sshd` / `sshd-session` identifiers.
It preserves a manager record's `UNIT` as the `unit` label when present. It does
not ingest all application journals or change existing file/app stream positions.
The Loki feed is capped at 501 queried / 500 processed records per source per hour;
`limited=true` means coverage is truncated, not that all incidents were examined.
An empty feed remains `no_recent_data`, not an assurance that the host is safe.

Three matching SSH authentication-failure **records** in the latest 15 minutes
produce a warning, grouped per host/service. Duplicate records do not count again.
Several daemon records can describe one attempt; counts are not unique attackers
or unique login attempts. Accepted logins and ordinary disconnects do not trigger
this rule. The rule only runs on the dedicated authentication feed with `app=sshd`,
not on bot messages quoting examples. It establishes neither successful intrusion,
external origin, nor AI involvement. UniFi threat/block reports remain a separate
network evidence source. There is no neuralese detector or prompt-injection blocker
in this host-log change.

Roll out the Salt template on one known host with `test=True` first. After applying,
verify Alloy is active and the Daystrom feed has records. Expand to reviewed hosts
only after that check. Do not synthesize attack logs to test production alarms.


Structured `security.bot_message_rejected` receipts from the Sable/Vesper feeds
produce informational `unapproved_bot_contact` reports. Raw chat text mentioning
that event name is not sufficient. Receipts prove a gate reported a rejection,
not malicious intent. Availability depends on each Discord service's operational
logs actually reaching the configured application feed; a bot guard being
deployed does not establish that its telemetry is forwarded.
