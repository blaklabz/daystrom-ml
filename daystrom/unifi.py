"""Read-only, bounded UniFi views over existing Loki streams; no collector/DB writes."""

from __future__ import annotations
import hashlib
import ipaddress
import json
import logging
import math
import os
import re
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from uuid import uuid4

LOG = logging.getLogger("daystrom.unifi")
LOG.setLevel(logging.INFO)
if not LOG.hasHandlers():
    LOG.addHandler(logging.StreamHandler())
    LOG.propagate = False
BOOT_ID = uuid4().hex


def emit(event, level=logging.INFO, **fields):
    LOG.log(
        level,
        json.dumps(
            {
                "event": event,
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "boot_id": BOOT_ID,
                "pid": os.getpid(),
                **fields,
            }
        ),
    )


SAMPLE_LIMIT = 500
SUMMARY_BYTE_LIMIT = 480 * 1024  # Sable accepts at most 512 KiB, including the new evidence.
WINDOWS = (5, 60, 1440)
FRESH_SECONDS = 120
_CACHE = {}
_LOCKS = {window: threading.Lock() for window in WINDOWS}


def utc(value):
    try:
        parsed = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return parsed.astimezone(timezone.utc) if parsed.tzinfo else None
    except (ValueError, TypeError, OverflowError):
        return None


def text(value, limit=160):
    return str(value or "")[:limit]


def finite(value, minimum=0, maximum=2**53 - 1):
    if isinstance(value, bool):
        return None
    try:
        number = float(value)
        return (
            number if math.isfinite(number) and minimum <= number <= maximum else None
        )
    except (ValueError, TypeError, OverflowError):
        return None


def address(value):
    try:
        return str(ipaddress.ip_address(value))
    except (ValueError, TypeError):
        return None


def cef_parts(message):
    start = message.find("CEF:")
    if start < 0:
        return None
    parts = []
    current = []
    escaped = False
    for char in message[start:]:
        if char == "|" and not escaped and len(parts) < 7:
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
        if escaped:
            escaped = False
        elif char == "\\":
            escaped = True
    parts.append("".join(current))
    return parts if len(parts) == 8 else None


def unescape(value):
    return re.sub(r"\\([\\|=nr])", lambda m: " " if m[1] in "nr" else m[1], value)


def parse_syslog(event):
    if len(event.message) > 16384:
        return None
    parts = cef_parts(event.message)
    if not parts or parts[1] != "Ubiquiti" or not parts[2].startswith("UniFi"):
        return None
    matches = list(re.finditer(r"(?:^|\s)([A-Za-z][A-Za-z0-9_.]*)=", parts[7]))
    fields = {
        match[1]: unescape(
            parts[7][
                match.end() : matches[i + 1].start() if i + 1 < len(matches) else None
            ]
        ).strip()
        for i, match in enumerate(matches)
    }
    timestamp = utc(fields.get("UNIFIutcTime")) or event.timestamp
    return {
        "id": hashlib.sha256(
            (str(timestamp) + event.message[event.message.find("CEF:") :]).encode()
        ).hexdigest()[:20],
        "timestamp": timestamp.isoformat(),
        "received_at": event.timestamp.isoformat(),
        "event": text(unescape(parts[5])),
        "event_code": text(parts[4], 32),
        "is_wifi": bool(fields.get("UNIFIwifiName") or fields.get("UNIFIwifiBand") or re.search(r"\bwi-?fi\b",parts[5],re.I)),
        "severity": finite(parts[6], 0, 10),
        "category": text(fields.get("UNIFIcategory")),
        "host": text(fields.get("UNIFIhost") or event.host),
        "ap": text(
            fields.get("UNIFIlastConnectedToDeviceName")
            or fields.get("UNIFIconnectedToDeviceName")
        ),
        "client": text(
            fields.get("UNIFIclientAlias")
            or fields.get("UNIFIclientHostname")
            or fields.get("UNIFIclientIp")
        ),
        "client_ip": address(fields.get("UNIFIclientIp")),
        "client_key": text(
            fields.get("UNIFIclientMac")
            or fields.get("UNIFIclientIp")
            or fields.get("UNIFIclientAlias")
        ),
        "ssid": text(fields.get("UNIFIwifiName")),
        "network": text(fields.get("UNIFInetworkName")),
        "vlan": finite(fields.get("UNIFInetworkVlan"), 0, 4094),
        "rssi_dbm": finite(fields.get("UNIFIlastConnectedToWiFiRssi"), -127, 0),
        "channel": finite(fields.get("UNIFIwifiChannel"), 1, 233),
        "airtime_pct": finite(fields.get("UNIFIwifiAirtimeUtilization"), 0, 100),
        "interference_pct": finite(fields.get("UNIFIwifiInterference"), 0, 100),
        "duration": text(fields.get("UNIFIduration")),
        "message": text(fields.get("msg"), 700),
    }


def parse_flow(event):
    if len(event.message) > 16384:
        return None
    try:
        data = json.loads(event.message)
    except (ValueError, TypeError):
        return None
    if not isinstance(data, dict) or data.get("type") != "IPFIX":
        return None
    count = finite(data.get("bytes"))
    packets = finite(data.get("packets"))
    src = address(data.get("src_addr"))
    dst = address(data.get("dst_addr"))
    if (
        count is None
        or packets is None
        or not count.is_integer()
        or not packets.is_integer()
        or not src
        or not dst
    ):
        return None
    return {
        "id": hashlib.sha256(
            (str(event.timestamp_ns) + event.message).encode()
        ).hexdigest(),
        "timestamp": event.timestamp.isoformat(),
        "src": src,
        "dst": dst,
        "bytes": int(count),
        "packets": int(packets),
        "protocol": text(data.get("proto"), 16),
        "dst_port": finite(data.get("dst_port"), 0, 65535),
        "in_if": finite(data.get("in_if")),
        "out_if": finite(data.get("out_if")),
        "sampling_rate": finite(data.get("sampling_rate")),
    }


def leaders(counter, limit=5):
    return [
        {"name": name, "value": value} for name, value in counter.most_common(limit)
    ]


def summarize_batches(batches, window_minutes, *, now=None, request_id=None):
    now = now or datetime.now(timezone.utc)
    feeds = []
    events = []
    flows = []
    errors = []
    for job, parser, target in (
        ("unifi_syslog", parse_syslog, events),
        ("unifi_ipfix", parse_flow, flows),
    ):
        batch = batches[job]
        if batch.get("error"):
            feeds.append(
                {
                    "job": job,
                    "status": "unavailable",
                    "last_record_at": None,
                    "received_records": 0,
                    "parsed_records": 0,
                    "limited": False,
                }
            )
            errors.append({"feed": job, "error": batch["error"]})
            continue
        records = sorted(batch["events"], key=lambda e: e.timestamp_ns, reverse=True)
        limited = len(records) > SAMPLE_LIMIT
        records = records[:SAMPLE_LIMIT]
        seen = set()
        valid = []
        for record in records:
            parsed = parser(record)
            if parsed and parsed["id"] not in seen:
                seen.add(parsed["id"])
                valid.append(parsed)
        target.extend(valid)
        last = records[0].timestamp if records else None
        age = (now - last).total_seconds() if last else None
        feeds.append(
            {
                "job": job,
                "status": (
                    "recent"
                    if age is not None and 0 <= age <= FRESH_SECONDS
                    else "no_events_in_window" if not last else "older_events"
                ),
                "last_record_at": last.isoformat() if last else None,
                "age_seconds": age,
                "received_records": len(records),
                "queried_records": len(batch["events"]),
                "processing_truncated": limited,
                "parsed_records": len(valid),
                "unparsed_or_duplicate_records": len(records) - len(valid),
                "limited": limited,
                "oldest_sample_at": (
                    records[-1].timestamp.isoformat() if records else None
                ),
            }
        )
    sources = Counter()
    destinations = Counter()
    protocols = Counter()
    ports = Counter()
    interfaces = Counter()
    for flow in flows:
        sources[flow["src"]] += flow["bytes"]
        destinations[flow["dst"]] += flow["bytes"]
        protocols[flow["protocol"] or "unknown"] += flow["bytes"]
        if flow["dst_port"] is not None:
            ports[str(int(flow["dst_port"]))] += flow["bytes"]
        interfaces[
            f"{int(flow['in_if']) if flow['in_if'] is not None else '?'} → {int(flow['out_if']) if flow['out_if'] is not None else '?'}"
        ] += flow["bytes"]
    disconnects = Counter()
    aps = Counter()
    ssids = Counter()
    attention = []
    for event in events:
        if event["is_wifi"] and "disconnect" in event["event"].lower():
            if event["client_key"]:
                disconnects[event["client_key"]] += 1
            if event["ap"]:
                aps[event["ap"]] += 1
            if event["ssid"]:
                ssids[event["ssid"]] += 1
        if any(
            word in event["event"].lower()
            for word in (
                "device offline",
                "failover",
                "packet loss",
                "high latency",
                "underpowered",
                "threat detected",
            )
        ) or (event["severity"] is not None and event["severity"] >= 7):
            attention.append(
                {
                    "type": "reported_event",
                    "event_id": event["id"],
                    "title": event["event"],
                    "timestamp": event["timestamp"],
                }
            )
    for client, count in disconnects.most_common():
        if count >= 3:
            related = next(e for e in events if e["client_key"] == client)
            attention.append(
                {
                    "type": "repeated_disconnects",
                    "evidence_ids": [e["id"] for e in events if e["is_wifi"] and "disconnect" in e["event"].lower() and e["client_key"] == client],
                    "title": f"{related['client'] or 'Client'}: {count} disconnect events in the sample",
                    "event_id": related["id"],
                    "timestamp": related["timestamp"],
                }
            )
    events.sort(key=lambda e: e["timestamp"], reverse=True)
    from daystrom.attention_unifi import detect_findings, FINDING_LIMIT
    findings = detect_findings(events, attention, now)
    presentation = {
        "events": {"available":len(events), "returned":min(len(events),100), "omitted":max(0,len(events)-100)},
        "attention": {"available":len(attention), "returned":min(len(attention),20), "omitted":max(0,len(attention)-20)},
        "findings": {"available":len(findings), "returned":min(len(findings),FINDING_LIMIT), "omitted":max(0,len(findings)-FINDING_LIMIT)},
        "finding_evidence_omitted":sum(e["evidence_omitted"] for e in findings[:FINDING_LIMIT]),
        "finding_evidence_excerpted":sum(bool(e["excerpted_fields"]) for i in findings[:FINDING_LIMIT] for e in i["evidence"]),
    }
    result = {
        "ok": not errors,
        "partial": bool(errors) and len(errors) < 2,
        "request_id": request_id,
        "generated_at": now.isoformat(),
        "window_minutes": window_minutes,
        "sample_limit_per_feed": SAMPLE_LIMIT,
        "feeds": feeds,
        "errors": errors,
        "events": events[:100],
        "events_available_in_sample": len(events),
        "traffic": {
            "records": len(flows),
            "reported_bytes_sum": sum(f["bytes"] for f in flows),
            "reported_packets_sum": sum(f["packets"] for f in flows),
            "top_sources": leaders(sources),
            "top_destinations": leaders(destinations),
            "protocols": leaders(protocols),
            "ports": leaders(ports),
            "interfaces": leaders(interfaces),
            "counter_semantics": "unverified",
            "sampling_rates": sorted(
                {f["sampling_rate"] for f in flows if f["sampling_rate"] is not None}
            ),
        },
        "wifi": {
            "disconnect_events": sum(disconnects.values()),
            "by_ap": leaders(aps),
            "by_ssid": leaders(ssids),
        },
        "attention": [{k:v for k,v in a.items() if k != 'evidence_ids'} for a in attention[:20]],
        "findings": findings[:FINDING_LIMIT],
        "finding_summary": {"evaluated_events":len(events), "detected":len(findings),
                            "returned":min(len(findings),FINDING_LIMIT), "omitted":max(0,len(findings)-FINDING_LIMIT)},
        "processing_truncated":any(f.get("limited") for f in feeds),
        "presentation":presentation,
        "response_byte_budget":SUMMARY_BYTE_LIMIT,
        "presentation_truncated":any(presentation[k]["omitted"] for k in ("events","attention","findings")) or bool(presentation["finding_evidence_omitted"]) or bool(presentation["finding_evidence_excerpted"]),
        "notes": [
            "Recent records only; busy feeds may not cover the selected window. Counts are not complete totals.",
            "Reported byte sums are not verified bandwidth, billing usage or unique flows; sampling/counter semantics remain unverified.",
            "Quiet logs do not establish an outage. Radio details describe individual events, not live AP health.",
        ],
    }
    # Preserve the existing consumer's byte limit without shortening detection.
    # Only event display rows are trimmed; returned findings retain their excerpts.
    def encoded_size():
        return len(json.dumps(result, ensure_ascii=False, separators=(',', ':'), allow_nan=False).encode('utf-8'))
    while encoded_size() > SUMMARY_BYTE_LIMIT and result['events']:
        result['events'].pop()
        presentation['events']['returned'] -= 1
        presentation['events']['omitted'] += 1
        result['presentation_truncated'] = True
    if encoded_size() > SUMMARY_BYTE_LIMIT:
        raise ValueError('UniFi finding response exceeds its bounded presentation budget')
    return result



def collect_unifi(client, window_minutes=5):
    if window_minutes not in WINDOWS:
        raise ValueError("Unsupported window")
    started = time.monotonic()
    request_id = uuid4().hex
    now = datetime.now(timezone.utc)
    start = int((now - timedelta(minutes=window_minutes)).timestamp() * 1e9)
    end = int(now.timestamp() * 1e9)

    def fetch(job):
        try:
            result = client.query_events(
                '{job="' + job + '",vendor="ubiquiti"}',
                start=start,
                end=end,
                limit=SAMPLE_LIMIT + 1,
                direction="backward",
            )
            return {"events": result}
        except Exception as error:
            emit(
                "unifi.feed_failed",
                logging.WARNING,
                request_id=request_id,
                feed=job,
                error_type=type(error).__name__,
            )
            return {"error": "Loki query unavailable"}

    with ThreadPoolExecutor(max_workers=2) as pool:
        jobs = ("unifi_syslog", "unifi_ipfix")
        values = list(pool.map(fetch, jobs))
    result = summarize_batches(
        dict(zip(jobs, values)), window_minutes, now=now, request_id=request_id
    )
    emit(
        "unifi.completed",
        request_id=request_id,
        window_minutes=window_minutes,
        duration_ms=round((time.monotonic() - started) * 1000, 2),
        partial=result["partial"],
        events=len(result["events"]),
        flows=result["traffic"]["records"],
        limited_feeds=[feed["job"] for feed in result["feeds"] if feed["limited"]],
    )
    return result


def cached_unifi(window_minutes=5):
    from daystrom.loki import LokiClient

    if window_minutes not in WINDOWS:
        raise ValueError("Unsupported window")
    with _LOCKS[window_minutes]:
        cached = _CACHE.get(window_minutes)
        if cached and time.monotonic() - cached[0] < 30:
            return cached[1]
        result = collect_unifi(LokiClient(timeout=8), window_minutes)
        _CACHE[window_minutes] = (time.monotonic(), result)
        return result
