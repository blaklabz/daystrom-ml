"""Reversible inventory assumptions from observation time; never power checks."""
from datetime import datetime, timedelta

OFF_AFTER_SECONDS = 900
DELETE_AFTER_DAYS = 30


def last_seen(metrics, now):
    stamps = []
    for reading in (metrics or {}).values():
        if not isinstance(reading, dict):
            continue
        try:
            stamp = datetime.fromisoformat(str(reading.get('window_end')).replace('Z','+00:00'))
        except ValueError:
            continue
        if stamp.tzinfo is not None and stamp <= now + timedelta(seconds=30):
            stamps.append(stamp)
    return max(stamps) if stamps else None


def presence(stamp, now):
    if stamp is None or stamp.tzinfo is None or stamp > now + timedelta(seconds=30):
        return {'state':'unknown','last_seen_at':None,'age_seconds':None,'assumed':True}
    age = max(0, int((now-stamp).total_seconds()))
    state = ('assumed_deleted' if now-stamp >= timedelta(days=DELETE_AFTER_DAYS) else
             'assumed_off' if age > OFF_AFTER_SECONDS else 'reporting')
    return {'state':state,'last_seen_at':stamp.isoformat(),'age_seconds':age,
            'assumed':state != 'reporting'}


def host_presence(host, now):
    return presence(last_seen(host.get('metrics'), now), now)
