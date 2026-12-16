"""Authenticated, read-only API for curated Daystrom node observations."""
import os
import secrets
from datetime import datetime, timezone, timedelta

from fastapi import Depends, FastAPI, Header, HTTPException, Query
from sqlalchemy import func, select

from daystrom.db import get_session_factory
from daystrom.presence import host_presence, DELETE_AFTER_DAYS, OFF_AFTER_SECONDS
from daystrom.models import NodeMetricObservation
from daystrom.evidence_time import assess_timestamp, timestamp_contract, FRESH_SECONDS

METRICS = frozenset({
    'cpu_used_pct', 'memory_used_pct', 'memory_available_bytes',
    'disk_used_pct_max', 'network_receive_bytes_per_second',
    'network_transmit_bytes_per_second',
})
MAX_INSTANCES = 100
app = FastAPI(title='Daystrom Read-Only API', docs_url=None, redoc_url=None, openapi_url=None)


def require_token(authorization: str | None = Header(default=None)) -> None:
    token = os.getenv('DAYSTROM_API_TOKEN')
    if not token:
        raise HTTPException(status_code=503, detail='API authentication not configured')
    supplied = authorization.removeprefix('Bearer ') if authorization and authorization.startswith('Bearer ') else ''
    if not secrets.compare_digest(supplied, token):
        raise HTTPException(status_code=401, detail='Unauthorized')


@app.get('/v1/instances', dependencies=[Depends(require_token)])
def list_instances(limit: int = Query(default=50, ge=1, le=MAX_INSTANCES), include_deleted: bool = False) -> dict:
    """Return latest known observation for each curated metric on each listed instance.

    The limit applies to distinct instances; more_available is true when truncated.
    Historical observations are not evidence that a machine is currently running.
    """
    now = datetime.now(timezone.utc)
    Session = get_session_factory()
    with Session() as session:
        # Select one additional instance to reliably signal truncation.
        inventory_query = (select(NodeMetricObservation.instance)
            .where(NodeMetricObservation.metric_name.in_(METRICS))
            .group_by(NodeMetricObservation.instance))
        if not include_deleted:
            # Filter archived names before LIMIT: old names must not crowd out
            # active/off hosts or prevent returning hosts from reappearing.
            inventory_query = inventory_query.having(
                func.max(NodeMetricObservation.window_end) > now-timedelta(days=DELETE_AFTER_DAYS))
        names = session.scalars(inventory_query.order_by(NodeMetricObservation.instance).limit(limit+1)).all()
        more_available = len(names) > limit
        names = names[:limit]
        rows = []
        if names:
            latest = (
                select(
                    NodeMetricObservation.instance,
                    NodeMetricObservation.metric_name,
                    func.max(NodeMetricObservation.window_end).label('latest_window'),
                )
                .where(NodeMetricObservation.instance.in_(names), NodeMetricObservation.metric_name.in_(METRICS))
                .group_by(NodeMetricObservation.instance, NodeMetricObservation.metric_name)
                .subquery()
            )
            rows = session.scalars(
                select(NodeMetricObservation)
                .join(latest, (
                    (NodeMetricObservation.instance == latest.c.instance)
                    & (NodeMetricObservation.metric_name == latest.c.metric_name)
                    & (NodeMetricObservation.window_end == latest.c.latest_window)
                ))
                .order_by(NodeMetricObservation.instance, NodeMetricObservation.metric_name)
            ).all()
        instances = {name: {'instance': name, 'metrics': {}} for name in names}
        for row in rows:
            evidence = assess_timestamp(row.window_end, now)
            instances[row.instance]['metrics'][row.metric_name] = {
                'value': row.value,
                'window_end': row.window_end.isoformat() if hasattr(row.window_end, 'isoformat') else row.window_end,
                'collected_at': row.collected_at.isoformat(),
                **evidence.fields(),
            }
    for host in instances.values():
        host['presence'] = host_presence(host, now)
    return {
        'ok': True,
        'generated_at': now.isoformat(),
        'freshness_threshold_seconds': FRESH_SECONDS,
        'timestamp_contract':timestamp_contract(),
        'limit': limit,
        'more_available': more_available,
        'instance_count': len(instances),
        'instances': list(instances.values()),
        'presence_policy': {'off_after_seconds':OFF_AFTER_SECONDS,'assumed_deleted_after_days':DELETE_AFTER_DAYS,
                            'include_deleted':include_deleted,'historical_observations_deleted':False},
        'note': 'After 15 minutes unseen, hosts are assumed off; after 30 days unseen they are assumed deleted and hidden by default. Fresh observations automatically restore them. These are inventory assumptions, not verified power/deletion states; historical metrics are retained.',
    }


@app.get('/v1/unifi', dependencies=[Depends(require_token)])
def unifi_summary(window_minutes: int = Query(default=5)) -> dict:
    """Summarize existing UniFi Loki records without collecting or changing devices."""
    from daystrom.unifi import cached_unifi, WINDOWS
    if window_minutes not in WINDOWS:
        raise HTTPException(status_code=422, detail='window_minutes must be 5, 60 or 1440')
    return cached_unifi(window_minutes)


@app.get('/v1/attention', dependencies=[Depends(require_token)])
def attention_summary() -> dict:
    from daystrom.attention import cached_attention
    return cached_attention(lambda: list_instances(limit=MAX_INSTANCES))


@app.get('/v1/attention/rules', dependencies=[Depends(require_token)])
def attention_rules() -> dict:
    """Describe detector requirements without exposing selectors or reading any feeds."""
    from daystrom.attention import rule_catalog
    return rule_catalog()


# Capture identity during startup, not on a later health request after a checkout
# has changed. The rollout helper separately exercises authenticated database reads.
from daystrom.runtime_health import snapshot as release_health


@app.get('/healthz', dependencies=[Depends(require_token)])
def deployment_health():
    from fastapi.responses import JSONResponse
    data = release_health()
    return JSONResponse(data,status_code=200 if data['status']=='ok' else 503)


@app.get('/v1/releases/latest', dependencies=[Depends(require_token)])
def latest_release() -> dict:
    from daystrom.release_notice import read_notice
    health=release_health()
    notice=read_notice(health.get('revision')) if health.get('status')=='ok' else None
    return {'status':'ok' if notice else 'no_release','release':notice}
