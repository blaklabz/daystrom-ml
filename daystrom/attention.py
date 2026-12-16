"""Bounded, read-only Lab signals. Rules are not ML or service-health checks."""
import hashlib
import json
import math
import os
import re
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from uuid import uuid4

from daystrom.unifi import emit
from daystrom.backup_evidence import backup_evidence
from daystrom.evidence_time import assess_timestamp, timestamp_contract
from daystrom.presence import host_presence, DELETE_AFTER_DAYS, OFF_AFTER_SECONDS

LIMIT = 500
MAX_ITEMS = 40
_LOCK = threading.Lock()
_CACHE = None
# Selectors are operator configuration, never accepted from an HTTP request.
LOG_FEEDS = {
    'sable': ('ATTENTION_SABLE_SELECTOR', '{app="sable",log_type=~"api|application"}'),
    'vesper': ('ATTENTION_VESPER_SELECTOR', ''),
    'backups': ('ATTENTION_BACKUP_SELECTOR', '{job="proxmox_backup"}'),
    'system': ('ATTENTION_SYSTEM_SELECTOR', '{job="system_journal",log_type="system"}'),
    'authentication': ('ATTENTION_AUTH_SELECTOR', '{job="host_auth",app="sshd",log_type="authentication"}'),
}
# Operator-confirmed Valheim traffic: suppress only this rejection receipt.
# This does not authorize the sender in either bot or remove its original logs.
EXPECTED_BOT_REJECTIONS = frozenset(
    ('vesper', host, 'vesper', '1442597516318343168', '680386796303024135')
    for host in ('a-bot-named-discord', 'a-bot-named-discord.blaklabz.io')
)

RULES = (
    ('unapproved_bot_contact', r'\bsecurity\.bot_message_rejected\b', 1, 'info', 'Unapproved bot contact rejected'),
    ('ssh_auth_failed', r'^(?:\s*)?(?:Failed (?:password|publickey|keyboard-interactive(?:/pam)?) for |error: maximum authentication attempts exceeded for |pam_unix\(sshd:auth\): authentication failure\b)', 3, 'warning', 'Repeated SSH authentication failures'),
    ('backup_failed', r'\b(?:backup|vzdump)\b', 1, 'critical', 'Backup failure reported'),
    ('missed_job', r'(?:scheduled|nightly|homework|haiku).*?(?:missed|overdue|stalled|stuck)', 1, 'warning', 'Background job needs attention'),
    ('out_of_memory', r'\boom-kill(?:er)?\b|\bout of memory: killed process\b|\bmemory cgroup out of memory\b', 1, 'critical', 'Out-of-memory process kill reported'),
    ('storage_full', r'\bno space left on device\b|\bread-only file system\b|\bdisk quota exceeded\b', 1, 'critical', 'Storage write failure reported'),
    ('database_failed', r'\btoo many (?:connections|clients)\b|remaining connection slots are reserved|\bdatabase is locked\b|\bconnection pool (?:exhausted|timeout)\b', 3, 'warning', 'Repeated database connection or capacity errors'),
    ('generation_failed', r'\bgeneration\.rejected\b|\b(?:llm|observation)\.failed\b', 3, 'warning', 'Repeated incomplete or failed responses'),
    ('answer_unsupported', r'\bfacts\.(?:answer_rejected|support_failed)\b|\bfacts\.support_checked\b[^\n]*accepted=False[^\n]*rewritten=True', 3, 'warning', 'Repeated answer grounding failures'),
    ('journal_moments_unavailable', r'Journal moments omitted: model validation failed', 1, 'info', 'Journal optional moments unavailable'),
    ('watch_startup_failed', r'\bwatch\.startup_failed\b', 1, 'warning', 'Watch startup failed'),
    ('service_restart_loop', r'Start request repeated too quickly|Scheduled restart job[^\n]*restart counter is at (?:[3-9]|[1-9]\d+)\b|\bCrashLoopBackOff\b', 1, 'warning', 'Service restart loop reported'),
    ('homework_failed', r'homework.*(?:batch_failed|validation failed|reference_only|batch_flagged|did not complete)', 3, 'warning', 'Repeated homework review failures'),
    ('ghostframe_stale', r'(?:ghostframe|screenshot|frame|commentary).*?(?:stale|too old|lagging|expired)', 1, 'warning', 'Ghostframe freshness problem reported'),
    ('speech_failed', r'\b(?:synthesis|transcription|capture)\.(?:failed|decode_failed|stream_failed)\b|transcript did not match|(?:transcri|audio decod|tts|playback).*?(?:fail|error)', 3, 'warning', 'Repeated speech or audio failures'),
    ('discord_disconnected', r'discord.*(?:disconnect|reconnect|connection.*lost)', 3, 'warning', 'Repeated Discord connection trouble'),
    ('lookup_failed', r'LOOKUP_(?:FAILED|TIMEOUT|NOT_CONFIGURED|CONFIG_ERROR)|ghostwebz.*(?:failed|unavailable|status=busy|status=unavailable)|lookup.*(?:failed|timeout)', 3, 'warning', 'Repeated web lookup failures'),
    ('backend_failed', r'backend.*(?:error|fail)|HTTP[^\n]*\b50[0-9]\b|\|\s*ERROR\s*\||Bot error:|"level"\s*:\s*"error"', 3, 'warning', 'Repeated application errors'),
)


def iso(value):
    return value.astimezone(timezone.utc).isoformat()


def item(kind, subject, title, stamp, *, severity='warning', state='reported', detail='', count=1, source=''):
    identity = hashlib.sha256((kind+'\0'+subject).encode()).hexdigest()[:20]
    return {'id': identity, 'kind': kind, 'title': title, 'context': subject[:300],
            'timestamp': iso(stamp), 'expires_at': iso(stamp+timedelta(hours=1)),
            'severity': severity, 'state': state, 'detail': detail[:1200],
            'count': count, 'source': source}


def log_signals(events, feed, now):
    groups = defaultdict(list)
    recoveries = {}
    seen = set()
    for event in events[:LIMIT]:
        if not now-timedelta(hours=1) <= event.timestamp <= now+timedelta(seconds=30):
            continue
        identity = (event.timestamp_ns, event.host, event.app, event.message)
        if identity in seen: continue
        seen.add(identity)
        raw = event.message[:16000]
        try:
            record = json.loads(raw)
            if not isinstance(record, dict): record = {}
        except (ValueError, TypeError):
            record = {}
        message = str(record.get('message') or ('' if record.get('event') else raw))
        # Prompt/transcript content is not an operational incident, even when it
        # quotes a real-looking error. Actual structured operational fields stay visible.
        if record.get('logger') == 'sable.prompt' or record.get('role') in ('user','assistant','system'):
            continue
        if re.search(r'\|\s*sable\.prompt\s*\||^\s*\[(?:assistant|user|system)\]', message, re.I):
            continue
        if record.get('canceled') is True or (record.get('event') == 'synthesis.failed' and record.get('reason') == 'Speech canceled.'):
            continue
        searchable = str(record.get('event') or '') + ' ' + message
        if record.get('reason'):
            searchable += ' reason=' + str(record['reason'])
        error = record.get('error')
        if error:
            searchable += ' ' + str(error.get('message','') if isinstance(error,dict) else error)
        if record.get('accepted') is False:
            searchable += ' accepted=False'
        if record.get('rewritten') is True:
            searchable += ' rewritten=True'
        status = record.get('status')
        if type(status) is int and 500 <= status <= 599:
            searchable += ' HTTP ' + str(status)
        if record.get('event') == 'playback.finished' and record.get('reason') == 'error':
            searchable += ' playback error'
        if str(record.get('level') or '').lower() == 'error': searchable += ' | ERROR |'
        host = str(record.get('host') or event.host or feed)[:200]
        service = str(record.get('service') or record.get('unit') or event.labels.get('unit') or event.app or record.get('logger') or event.labels.get('job') or feed)[:100]
        # Only an explicit backup task identity can close a matching failure.
        task_match = re.search(r'\bUPID:[^\s]+', searchable)
        task = str(record.get('upid') or record.get('task_id') or (task_match.group(0) if task_match else ''))[:200]
        target_match = re.search(r'\b(?:VM|CT)\s+(\d+)\b', searchable)
        filename_target = re.search(r'(?:lxc|qemu)-(\d+)\.log$', str(event.labels.get('filename') or ''))
        target = str(record.get('vmid') or (target_match.group(1) if target_match else '') or (filename_target.group(1) if filename_target else ''))
        subject = host + ' / ' + service + (' / guest '+target if target else '')
        backup = backup_evidence(searchable.strip(), record)
        if task and backup.state == 'success':
            key = (subject, task)
            recoveries[key] = max(event.timestamp, recoveries.get(key, event.timestamp))
        for kind, pattern, threshold, severity, title in RULES:
            if kind == 'unapproved_bot_contact' and not (feed in ('sable','vesper') and record.get('event') == 'security.bot_message_rejected'):
                continue
            if (kind == 'unapproved_bot_contact'
                    and record.get('reason') == 'unapproved_bot_or_webhook'
                    and (feed, event.host, event.app, record.get('author_id'), record.get('channel_id'))
                    in EXPECTED_BOT_REJECTIONS):
                continue
            # Authentication signatures must come from the dedicated daemon feed,
            # never a bot quoting a security example or an arbitrary app message.
            if kind == 'ssh_auth_failed' and not (feed == 'authentication' and event.app == 'sshd'):
                continue
            if kind == 'backup_failed' and backup.state != 'failure':
                continue
            if (kind == 'backup_failed' and backup.state == 'failure') or re.search(pattern, searchable, re.I):
                # Without task IDs backup errors stay reports, never inferred recovery.
                key = (kind, subject, task if kind == 'backup_failed' else '')
                groups[key].append((event.timestamp, severity, title, threshold))
                break
    result = []
    for (kind, subject, task), rows in groups.items():
        newest = max(row[0] for row in rows)
        _, severity, title, threshold = rows[0]
        # Repeated-error rules use a recent 15-minute sample, not an hour of noise.
        selected = [row for row in rows if threshold == 1 or row[0] >= now-timedelta(minutes=15)]
        if len(selected) < threshold: continue
        state = 'reported'
        if task and recoveries.get((subject, task), datetime.min.replace(tzinfo=timezone.utc)) > newest:
            state, severity = 'recovered', 'info'
            newest = recoveries[(subject, task)]
        result.append(item(kind, subject + (' / task '+task if task else ''), title, newest,
                           severity=severity, state=state, count=len(selected), source=feed,
                           detail=f'{len(selected)} matching log records in the bounded sample. '
                           + ('The bot identity gate rejected contact. This does not establish malicious intent or successful intrusion.' if kind == 'unapproved_bot_contact' else
                              'Explicit success for the same backup task was reported.' if state == 'recovered' else 'Reported evidence; ongoing condition and recovery are not established.')))
    return result


def fresh_metric(reading, now, *, cpu=False):
    """Validate timestamp and numeric range independently of an API freshness flag."""
    if not isinstance(reading, dict) or reading.get('fresh') is not True:
        return None
    value, age = reading.get('value'), reading.get('age_seconds')
    if any(not isinstance(v,(int,float)) or isinstance(v,bool) or not math.isfinite(v) for v in (value,age)):
        return None
    if value < 0 or (not cpu and value > 100) or not 0 <= age <= 900:
        return None
    evidence = assess_timestamp(reading.get('window_end'), now)
    if not evidence.fresh:
        return None
    return value, evidence.stamp


def metric_signals(data, history, now):
    items = []
    excluded = {name.strip() for name in os.getenv('ATTENTION_EXCLUDED_HOSTS', '').split(',') if name.strip()}
    for host in data.get('instances', [])[:100]:
        name = str(host.get('instance') or '')
        if not name or name in excluded: continue
        observations = host.get('metrics') or {}
        if host_presence(host, now)['state'] in ('assumed_off','assumed_deleted'):
            continue
        for metric, warning, critical, title in (
                ('cpu_used_pct', 85, 95, 'CPU utilization'),
                ('memory_used_pct', 85, 95, 'Memory utilization'),
                ('disk_used_pct_max', 75, 90, 'Maximum disk utilization')):
            sample = fresh_metric(observations.get(metric), now, cpu=metric == 'cpu_used_pct')
            if sample is None:
                continue
            value, stamp = sample
            if value >= warning:
                items.append(item('high_'+metric, name, title+' is above threshold', stamp,
                    severity='critical' if value >= critical else 'warning', source='node_metrics',
                    detail=f'{value:.1f}% observed at {iso(stamp)}. Warning {warning}%, critical {critical}%. '
                    'This is a fresh snapshot, not proof of sustained load, an outage or recovery.'))
        disk = observations.get('disk_used_pct_max') or {}
        previous = history.get(name)
        sample = fresh_metric(disk, now)
        if sample is None or not previous: continue
        value, stamp = sample
        old_value, old_stamp = previous
        if (not isinstance(old_value, (int,float)) or isinstance(old_value,bool)
                or not math.isfinite(old_value) or not isinstance(old_stamp,datetime)
                or old_stamp.tzinfo is None): continue
        elapsed = (stamp-old_stamp).total_seconds()/3600
        if (isinstance(value,(int,float)) and not isinstance(value,bool) and math.isfinite(value)
                and 0 <= value <= 100 and 0 <= old_value <= 100 and .5 <= elapsed <= 3
                and value-old_value >= 10 and (value-old_value)/elapsed >= 10):
            items.append(item('storage_growth', name, 'Maximum disk utilization rose quickly', stamp,
                              source='node_metrics', detail=f'{old_value:.1f}% → {value:.1f}% over {elapsed:.1f} hours. '
                              'Maximum filesystem metric: the underlying filesystem may differ between samples; this is not a disk-full forecast.'))
    return items


def metric_coverage(data, now):
    excluded = {name.strip() for name in os.getenv('ATTENTION_EXCLUDED_HOSTS','').split(',') if name.strip()}
    hosts = [host for host in data.get('instances', [])[:100]
             if host.get('instance') and host['instance'] not in excluded]
    states = [host_presence(host, now)['state'] for host in hosts]
    off = states.count('assumed_off')
    deleted = states.count('assumed_deleted')
    hosts = [host for host in hosts if host_presence(host, now)['state'] not in ('assumed_off','assumed_deleted')]
    required = ('cpu_used_pct', 'memory_used_pct', 'disk_used_pct_max')
    total = len(hosts) * len(required)
    fresh = sum(fresh_metric((host.get('metrics') or {}).get(metric), now, cpu=metric=='cpu_used_pct') is not None
                for host in hosts for metric in required)
    status = ('unavailable' if not data.get('ok') else 'no_recent_data' if not fresh else
              'partial' if fresh < total else 'ok')
    return {'source':'node_metrics', 'status':status, 'limited':bool(data.get('more_available')),
            'monitored_hosts':len(hosts), 'assumed_off_hosts':off, 'assumed_deleted_hosts':deleted,
            'fresh_primary_metrics':fresh, 'expected_primary_metrics':total}


def rule_catalog():
    return {'version': 6, 'timestamp_contract':timestamp_contract(), 'log_window_minutes': 60, 'repeat_window_minutes': 15,
        'log_rules': [{'kind':kind, 'minimum_records':threshold, 'severity':severity, 'title':title,
                       'requires':'matching operational logs in a configured feed'}
                      for kind, pattern, threshold, severity, title in RULES],
        'metric_rules': [
            {'metric':'cpu_used_pct','warning':85,'critical':95},
            {'metric':'memory_used_pct','warning':85,'critical':95},
            {'metric':'disk_used_pct_max','warning':75,'critical':90}],
        'metric_freshness_seconds':900,
        'host_presence_policy':{'off_after_seconds':OFF_AFTER_SECONDS,'assumed_deleted_after_days':DELETE_AFTER_DAYS,
                                'reversible':True,'deletes_historical_observations':False},
        'other_signals':['storage_growth','curated_unifi_reports'],
        'not_inferred':['absence of an expected backup without schedule/run evidence',
                        'outage or recovery from silence', 'sustained load from one sample',
                        'hosts absent from the returned inventory'],
        'note':'Rules are not proof their log feeds are connected. Inspect /v1/attention feeds. Authentication failures are attempts, not proof of compromise or an external/AI origin.'}


def disk_history(now):
    """Bounded read of historical disk observations; no schema or data changes."""
    from sqlalchemy import select
    from daystrom.db import get_session_factory
    from daystrom.models import NodeMetricObservation as Row
    with get_session_factory()() as session:
        rows = session.scalars(select(Row).where(Row.metric_name == 'disk_used_pct_max',
            Row.window_end >= now-timedelta(hours=2), Row.window_end <= now-timedelta(minutes=30))
            .order_by(Row.window_end.asc()).limit(10000)).all()
    result = {}
    for row in rows:
        if row.instance not in result and math.isfinite(row.value):
            result[row.instance] = (row.value, row.window_end)
    return {'observations':result, 'limited':len(rows)>=10000}


def collect(metrics_provider, history_provider=disk_history):
    from daystrom.attention_loki import AttentionLokiClient
    from daystrom.unifi import cached_unifi
    started = time.monotonic()
    now = datetime.now(timezone.utc)
    request_id = uuid4().hex
    client = AttentionLokiClient(timeout=8)
    def logs(feed):
        env, fallback = LOG_FEEDS[feed]
        selector = os.getenv(env, fallback).strip()
        if not selector:
            return [], {'source':feed, 'status':'not_configured', 'limited':False}
        try:
            records = client.query_events(selector, start=int((now-timedelta(hours=1)).timestamp()*1e9),
                end=int(now.timestamp()*1e9), limit=LIMIT+1, direction='backward')
            return log_signals(records, feed, now), {'source':feed, 'status':'ok' if records else 'no_recent_data',
                'limited':len(records)>LIMIT, 'records':min(len(records),LIMIT)}
        except Exception as error:
            emit('attention.feed_failed', request_id=request_id, feed=feed, error_type=type(error).__name__)
            return [], {'source':feed, 'status':'unavailable', 'limited':False}
    def metrics():
        try:
            data = metrics_provider()
            history_limited = False
            try:
                payload = history_provider(now)
                history = payload.get('observations', payload)
                history_limited = bool(payload.get('limited'))
                trend_status = 'ok' if history else 'no_recent_data'
            except Exception: history = {}; trend_status = 'unavailable'
            return metric_signals(data, history, now), [
                metric_coverage(data, now),
                {'source':'storage_trends','status':trend_status,'limited':history_limited}]
        except Exception as error:
            emit('attention.feed_failed',request_id=request_id,feed='node_metrics',error_type=type(error).__name__)
            return [], [{'source':'node_metrics','status':'unavailable','limited':False},
                        {'source':'storage_trends','status':'unavailable','limited':False}]
    def network():
        try:
            from daystrom.attention_unifi import project_unifi
            return project_unifi(cached_unifi(60), now)
        except Exception as error:
            emit('attention.feed_failed',request_id=request_id,feed='unifi',error_type=type(error).__name__)
            return [], {'source':'unifi','status':'unavailable','limited':False}
    with ThreadPoolExecutor(max_workers=4) as pool:
        jobs = [pool.submit(logs, feed) for feed in LOG_FEEDS]
        jobs += [pool.submit(metrics), pool.submit(network)]
        results = [job.result() for job in jobs]
    items, feeds = [], []
    for found, coverage in results:
        items.extend(found); feeds.extend(coverage if isinstance(coverage,list) else [coverage])
    items = [entry for entry in items if entry['expires_at'] > iso(now)]
    rank = {'critical':0,'warning':1,'info':2}
    items.sort(key=lambda entry: (-datetime.fromisoformat(entry['timestamp']).timestamp()))
    items.sort(key=lambda entry: rank[entry['severity']])
    partial = any(feed['status'] != 'ok' or feed.get('limited') for feed in feeds)
    connected = any(feed['status'] == 'ok' for feed in feeds)
    result = {'status':'ok' if connected else 'unavailable', 'items':items[:MAX_ITEMS], 'feeds':feeds,
              'partial':partial,'limited':len(items)>MAX_ITEMS or any(feed.get('limited') for feed in feeds),
              'generated_at':iso(now),'window_minutes':60,'request_id':request_id,
              'presentation':{'items_considered':len(items),'items_returned':min(len(items),MAX_ITEMS),
                              'items_omitted':max(0,len(items)-MAX_ITEMS)}}
    emit('attention.completed',request_id=request_id,duration_ms=round((time.monotonic()-started)*1000,2),
         items=len(result['items']),partial=partial,feeds=feeds)
    return result


def cached_attention(metrics_provider):
    global _CACHE
    with _LOCK:
        if _CACHE and time.monotonic()-_CACHE[0] < 30: return _CACHE[1]
        result = collect(metrics_provider)
        _CACHE = (time.monotonic(),result)
        return result
