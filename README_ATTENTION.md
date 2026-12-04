# Lab Attention feed

`GET /v1/attention` uses the existing bearer authentication. It is read-only: no notifications, remediation, moderation actions, model calls or database migrations.

## Signals

- UniFi: existing curated offline/failover/loss/latency/power/threat rules and Wi-Fi disconnect patterns, plus explicit security blocks and link-change reports. Blocks are informational; reports are not evidence of compromise or current outage.
- Node telemetry: newest returned metric older than 30 minutes. Set `ATTENTION_EXCLUDED_HOSTS` to a comma-separated list of retired node identifiers so intentionally retired nodes do not nag.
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
