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

LIMIT = 500
MAX_ITEMS = 40
_LOCK = threading.Lock()
_CACHE = None
# Selectors are operator configuration, never accepted from an HTTP request.
LOG_FEEDS = {
    'sable': ('ATTENTION_SABLE_SELECTOR', '{app="sable",log_type=~"api|application"}'),
    'vesper': ('ATTENTION_VESPER_SELECTOR', ''),
    'backups': ('ATTENTION_BACKUP_SELECTOR', '{job="proxmox_backup"}'),
}
RULES = (
    ('backup_failed', r'backup.*(?:fail|error)|vzdump.*(?:fail|error)', 1, 'critical', 'Backup failure reported'),
    ('missed_job', r'(?:scheduled|nightly|homework|haiku).*?(?:missed|overdue|stalled|stuck)', 1, 'warning', 'Background job needs attention'),
    ('homework_failed', r'homework.*(?:batch_failed|validation failed|reference_only|batch_flagged|did not complete)', 3, 'warning', 'Repeated homework review failures'),
    ('ghostframe_stale', r'(?:ghostframe|screenshot|frame|commentary).*?(?:stale|too old|lagging|expired)', 1, 'warning', 'Ghostframe freshness problem reported'),
    ('speech_failed', r'transcript did not match|(?:transcri|audio decod|tts|playback).*?(?:fail|error)', 3, 'warning', 'Repeated speech or audio failures'),
    ('discord_disconnected', r'discord.*(?:disconnect|reconnect|connection.*lost)', 3, 'warning', 'Repeated Discord connection trouble'),
    ('lookup_failed', r'LOOKUP_FAILED|ghostwebz.*(?:failed|unavailable)|lookup.*(?:failed|timeout)', 3, 'warning', 'Repeated web lookup failures'),
    ('backend_failed', r'backend.*(?:error|fail)|HTTP[^\n]*\b50[0-9]\b|\|\s*ERROR\s*\||Bot error:|"level"\s*:\s*"error"', 3, 'warning', 'Repeated application errors'),
)
RECOVERY = re.compile(r'backup.*(?:completed successfully|finished successfully)|vzdump.*finished.*success', re.I)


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
        message = str(record.get('message') or raw)
        searchable = str(record.get('event') or '') + ' ' + message
        if str(record.get('level') or '').lower() == 'error': searchable += ' | ERROR |'
        host = str(record.get('host') or event.host or feed)[:200]
        service = str(record.get('service') or record.get('logger') or event.app or event.labels.get('job') or feed)[:100]
        # Only an explicit backup task identity can close a matching failure.
        task_match = re.search(r'\bUPID:[^\s]+', searchable)
        task = str(record.get('upid') or record.get('task_id') or (task_match.group(0) if task_match else ''))[:200]
        target_match = re.search(r'\b(?:VM|CT)\s+(\d+)\b', searchable)
        filename_target = re.search(r'(?:lxc|qemu)-(\d+)\.log$', str(event.labels.get('filename') or ''))
        target = str(record.get('vmid') or (target_match.group(1) if target_match else '') or (filename_target.group(1) if filename_target else ''))
        subject = host + ' / ' + service + (' / guest '+target if target else '')
        if task and RECOVERY.search(searchable):
            key = (subject, task)
            recoveries[key] = max(event.timestamp, recoveries.get(key, event.timestamp))
        for kind, pattern, threshold, severity, title in RULES:
            if re.search(pattern, searchable, re.I):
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
                           + ('Explicit success for the same backup task was reported.' if state == 'recovered' else 'Reported evidence; ongoing condition and recovery are not established.')))
    return result


def metric_signals(data, history, now):
    items = []
    excluded = {name.strip() for name in os.getenv('ATTENTION_EXCLUDED_HOSTS', '').split(',') if name.strip()}
    for host in data.get('instances', [])[:100]:
        name = str(host.get('instance') or '')
        if not name or name in excluded: continue
        observations = host.get('metrics') or {}
        ages = [m.get('age_seconds') for m in observations.values() if isinstance(m, dict)]
        valid_ages = [age for age in ages if isinstance(age, (int,float)) and not isinstance(age,bool) and math.isfinite(age) and age >= 0]
        if valid_ages and min(valid_ages) > 1800:
            items.append(item('missing_telemetry', name, 'Node telemetry is overdue', now, source='node_metrics',
                              detail=f'Newest returned metric is {int(min(valid_ages)/60)} minutes old. This does not establish an outage. Retired nodes must be excluded explicitly.'))
        disk = observations.get('disk_used_pct_max') or {}
        previous = history.get(name)
        if disk.get('fresh') is not True or not previous: continue
        value = disk.get('value')
        old_value, old_stamp = previous
        try: stamp = datetime.fromisoformat(str(disk.get('window_end')).replace('Z','+00:00'))
        except ValueError: continue
        elapsed = (stamp-old_stamp).total_seconds()/3600
        if (isinstance(value,(int,float)) and not isinstance(value,bool) and math.isfinite(value)
                and 0 <= value <= 100 and 0 <= old_value <= 100 and .5 <= elapsed <= 3
                and value-old_value >= 10 and (value-old_value)/elapsed >= 10):
            items.append(item('storage_growth', name, 'Maximum disk utilization rose quickly', stamp,
                              source='node_metrics', detail=f'{old_value:.1f}% → {value:.1f}% over {elapsed:.1f} hours. '
                              'Maximum filesystem metric: the underlying filesystem may differ between samples; this is not a disk-full forecast.'))
    return items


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
                {'source':'node_metrics','status':'ok' if data.get('ok') and data.get('instances') else 'no_recent_data','limited':bool(data.get('more_available'))},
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
              'generated_at':iso(now),'window_minutes':60,'request_id':request_id}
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
