"""Project findings from full bounded evidence, independently of UI event limits."""
import re
from datetime import datetime, timedelta
from daystrom.attention import item

FINDING_LIMIT = 40
EVIDENCE_LIMIT = 3


def _support(event):
    """A bounded normalized excerpt, not an unrestricted original log record."""
    result = {}
    excerpted = []
    for key in ('id', 'timestamp', 'received_at', 'event', 'host', 'ap', 'ssid', 'client', 'message'):
        value = event.get(key)
        limit = 240 if key == 'message' else 160 if key == 'event' else 80
        if isinstance(value, str):
            excerpt = value.encode('utf-8')[:limit].decode('utf-8', errors='ignore')
            if excerpt != value:
                excerpted.append(key)
            value = excerpt
        result[key] = value
    result['excerpted_fields'] = excerpted
    return result


def detect_findings(events, signals, now):
    """Run existing network rules on all normalized records before presentation."""
    signals = {s.get('event_id'): s for s in signals}
    by_id = {e.get('id'): e for e in events}
    groups = {}
    for event in events:
        title = str(event.get('event') or '')
        detail = str(event.get('message') or '')
        blocked = bool(re.search(r'\b(?:blocked|prevented)\b', title+' '+detail, re.I) and
                       re.search(r'threat|intrusion|attack|security', title+' '+detail, re.I) and
                       not re.search(r'not (?:blocked|prevented)', title+' '+detail, re.I))
        network_report = bool(re.search(r'link (?:down|up|flap)|WAN.*(?:failover|disconnect)|AP.*offline', title, re.I))
        if event.get('id') not in signals and not blocked and not network_report:
            continue
        try:
            stamp = datetime.fromisoformat(str(event.get('timestamp')).replace('Z', '+00:00'))
        except ValueError:
            continue
        if stamp.tzinfo is None or not now-timedelta(hours=1) <= stamp <= now+timedelta(seconds=30):
            continue
        signal = signals.get(event.get('id'), {})
        subject = ' / '.join(str(event[k]) for k in ('ap', 'ssid', 'client') if event.get(k)) or 'UniFi network'
        key = (title, subject)
        entry = item(signal.get('type') or ('security_block' if blocked else 'network_report'), subject,
                     str(signal.get('title') or title), stamp,
                     severity='info' if blocked else 'warning', state='blocked' if blocked else 'reported',
                     detail=detail, source='unifi')
        entry['id'] = item(title, subject, title, stamp)['id']
        support_ids = set(signal.get('evidence_ids') or [event.get('id')])
        old = groups.get(key)
        if old:
            support_ids |= old.pop('_support_ids')
            if old['timestamp'] > entry['timestamp']:
                entry = old
        entry['_support_ids'] = support_ids
        entry['count'] = len(support_ids)
        groups[key] = entry
    for entry in groups.values():
        ids = entry.pop('_support_ids')
        supporting = sorted((by_id[i] for i in ids if i in by_id),
                            key=lambda e: e.get('timestamp') or '', reverse=True)
        entry['evidence'] = [_support(e) for e in supporting[:EVIDENCE_LIMIT]]
        entry['evidence_available'] = len(supporting)
        entry['evidence_omitted'] = max(0, len(supporting)-EVIDENCE_LIMIT)
    rank = {'critical': 0, 'warning': 1, 'info': 2}
    return sorted(groups.values(), key=lambda e: (rank[e['severity']], -datetime.fromisoformat(e['timestamp']).timestamp()))


def project_unifi(data, now):
    feed = next((f for f in data.get('feeds', []) if f.get('job') == 'unifi_syslog'), {})
    coverage = {'source': 'unifi', 'status': ('unavailable' if feed.get('status') == 'unavailable' or not feed else
                'no_recent_data' if feed.get('status') == 'no_events_in_window' else 'ok'),
                'limited': bool(feed.get('limited'))}
    if coverage['status'] == 'unavailable':
        return [], coverage
    if 'findings' in data:
        # This list was detected before any event/attention display slicing.
        findings = data['findings']
        summary = data.get('finding_summary') or {}
        coverage.update(evaluated_events=summary.get('evaluated_events'),
                        findings_detected=summary.get('detected'), findings_omitted=summary.get('omitted', 0),
                        processing_limited=bool(feed.get('limited')),
                        presentation_limited=bool(summary.get('omitted')))
        coverage['limited'] = coverage['limited'] or coverage['presentation_limited']
        result = []
        for entry in findings[:FINDING_LIMIT]:
            try:
                stamp = datetime.fromisoformat(str(entry.get('timestamp')).replace('Z', '+00:00'))
            except ValueError:
                continue
            if stamp.tzinfo is not None and now-timedelta(hours=1) <= stamp <= now+timedelta(seconds=30):
                result.append(entry)
        return result, coverage
    # Backward compatibility for older providers/fixtures; disclose incomplete input.
    events = data.get('events', [])[:500]
    findings = detect_findings(events, data.get('attention', []), now)
    omitted = max(0, len(findings)-FINDING_LIMIT)
    incomplete = data.get('events_available_in_sample', len(events)) > len(events)
    coverage.update(evaluated_events=len(events), findings_detected=len(findings), findings_omitted=omitted,
                    processing_limited=bool(feed.get('limited')), presentation_limited=bool(omitted),
                    evidence_input_incomplete=incomplete)
    coverage['limited'] = coverage['limited'] or bool(omitted) or incomplete
    return findings[:FINDING_LIMIT], coverage
