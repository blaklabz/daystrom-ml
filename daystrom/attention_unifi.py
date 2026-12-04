"""Group UniFi reports; blocked traffic is informational, not a compromise verdict."""
import re
from datetime import datetime, timedelta
from daystrom.attention import item

def project_unifi(data, now):
    feed = next((f for f in data.get('feeds',[]) if f.get('job')=='unifi_syslog'),{})
    coverage = {'source':'unifi','status':('unavailable' if feed.get('status')=='unavailable' or not feed else 'no_recent_data' if feed.get('status')=='no_events_in_window' else 'ok'), 'limited':bool(feed.get('limited'))}
    if coverage['status']=='unavailable': return [],coverage
    # Preserve existing curated rules and include explicit security block reports.
    signals = {s.get('event_id'):s for s in data.get('attention',[])}
    groups = {}
    for event in data.get('events',[])[:500]:
        title = str(event.get('event') or '')
        detail = str(event.get('message') or '')
        blocked = bool(re.search(r'\b(?:blocked|prevented)\b',title+' '+detail,re.I) and re.search(r'threat|intrusion|attack|security',title+' '+detail,re.I) and not re.search(r'not (?:blocked|prevented)',title+' '+detail,re.I))
        network_report = bool(re.search(r'link (?:down|up|flap)|WAN.*(?:failover|disconnect)|AP.*offline', title, re.I))
        if event.get('id') not in signals and not blocked and not network_report: continue
        try: stamp=datetime.fromisoformat(str(event.get('timestamp')).replace('Z','+00:00'))
        except ValueError: continue
        if not now-timedelta(hours=1)<=stamp<=now+timedelta(seconds=30): continue
        signal=signals.get(event.get('id'),{})
        subject=' / '.join(str(event[k]) for k in ('ap','ssid','client') if event.get(k)) or 'UniFi network'
        key=(title,subject)
        old=groups.get(key)
        entry=item(signal.get('type') or ('security_block' if blocked else 'network_report'),subject,str(signal.get('title') or title),stamp,
                   severity='info' if blocked else 'warning',state='blocked' if blocked else 'reported',
                   detail=detail,source='unifi')
        if old:
            entry['count']=old['count']+1
            if old['timestamp']>entry['timestamp']:
                old['count']=entry['count'];entry=old
        # Include event title in identity so different reports for one device remain distinct.
        entry['id']=item(title,subject,title,stamp)['id']
        groups[key]=entry
    return list(groups.values()),coverage
