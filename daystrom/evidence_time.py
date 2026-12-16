"""One timestamp contract for inventory, presence and metric Attention evidence.

Presence preserves its historical <=30s clock-skew allowance. Metric freshness
requires a non-future timestamp; tolerating skew is not proof of a fresh reading.
"""
from dataclasses import dataclass
from datetime import datetime, timezone

FRESH_SECONDS = 900
CLOCK_SKEW_SECONDS = 30


@dataclass(frozen=True)
class TimestampEvidence:
    stamp: datetime | None
    quality: str
    signed_age_seconds: float | None

    @property
    def usable_for_presence(self):
        return self.quality in ('valid', 'clock_skew')

    @property
    def fresh(self):
        return self.quality == 'valid' and self.signed_age_seconds <= FRESH_SECONDS

    def fields(self):
        age = self.signed_age_seconds
        return {
            # Compatibility: retain the old nonnegative, whole-second display age.
            # signed_age_seconds and timestamp_quality expose future/skew explicitly.
            'age_seconds': max(0, int(age)) if age is not None else None,
            'signed_age_seconds': age,
            'fresh': self.fresh,
            'timestamp_quality': self.quality,
            'freshness': 'fresh' if self.fresh else 'stale' if self.quality == 'valid' else
                         'future' if self.quality in ('clock_skew', 'future') else 'unknown',
        }


def assess_timestamp(value, now):
    if now.tzinfo is None or now.utcoffset() is None:
        raise ValueError('Evaluation time must be timezone-aware')
    if value is None or value == '':
        return TimestampEvidence(None, 'missing', None)
    try:
        stamp = value if isinstance(value, datetime) else datetime.fromisoformat(str(value).replace('Z', '+00:00'))
        if stamp.tzinfo is None or stamp.utcoffset() is None:
            return TimestampEvidence(None, 'naive', None)
        stamp = stamp.astimezone(timezone.utc)
        age = (now-stamp).total_seconds()
    except (ValueError, TypeError, OverflowError):
        return TimestampEvidence(None, 'invalid', None)
    quality = 'valid' if age >= 0 else 'clock_skew' if age >= -CLOCK_SKEW_SECONDS else 'future'
    return TimestampEvidence(stamp, quality, age)


def timestamp_contract():
    return {'version': 1, 'freshness_seconds': FRESH_SECONDS,
            'presence_clock_skew_seconds': CLOCK_SKEW_SECONDS, 'future_metric_is_fresh': False,
            'quality_states': ['valid', 'clock_skew', 'future', 'missing', 'naive', 'invalid']}
