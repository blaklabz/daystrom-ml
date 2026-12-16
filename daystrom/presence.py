"""Reversible inventory assumptions from observation time; never power checks."""
from datetime import timedelta
from daystrom.evidence_time import assess_timestamp, FRESH_SECONDS

OFF_AFTER_SECONDS = FRESH_SECONDS
DELETE_AFTER_DAYS = 30


def last_seen(metrics, now):
    stamps = []
    for reading in (metrics or {}).values():
        if not isinstance(reading, dict):
            continue
        evidence = assess_timestamp(reading.get('window_end'), now)
        if evidence.usable_for_presence:
            stamps.append(evidence.stamp)
    return max(stamps) if stamps else None


def presence(stamp, now):
    evidence = assess_timestamp(stamp, now)
    if not evidence.usable_for_presence:
        return {'state':'unknown','last_seen_at':None,'age_seconds':None,'assumed':True,
                'timestamp_quality':evidence.quality}
    stamp = evidence.stamp
    age = max(0, int(evidence.signed_age_seconds))
    state = ('assumed_deleted' if now-stamp >= timedelta(days=DELETE_AFTER_DAYS) else
             'assumed_off' if age > OFF_AFTER_SECONDS else 'reporting')
    return {'state':state,'last_seen_at':stamp.isoformat(),'age_seconds':age,
            'assumed':state != 'reporting','timestamp_quality':evidence.quality}


def host_presence(host, now):
    metrics = host.get('metrics') or {}
    result = presence(last_seen(metrics, now), now)
    if result['state'] == 'unknown':
        qualities = sorted({assess_timestamp(r.get('window_end'), now).quality
                            for r in metrics.values() if isinstance(r, dict)})
        if qualities:
            result['timestamp_quality'] = qualities[0] if len(qualities) == 1 else 'invalid'
            result['observed_timestamp_qualities'] = qualities
    return result
