"""Pure parsers and collector orchestration; no production Loki or DB calls."""

from datetime import datetime, timezone
from types import SimpleNamespace
import json
import unittest
from daystrom.unifi import (
    parse_syslog,
    parse_flow,
    summarize_batches,
    collect_unifi,
    SAMPLE_LIMIT,
)

STAMP = datetime(2026, 12, 3, 1, 7, 47, tzinfo=timezone.utc)
CEF = "Dec 02 20:07:47 blakstar CEF:0|Ubiquiti|UniFi Network|11.0.104|401|WiFi Client Disconnected|2|UNIFIcategory=Client Devices UNIFIhost=blakstar UNIFIlastConnectedToDeviceName=U6 Lite UNIFIclientAlias=Watch UNIFIclientIp=9.9.9.18 UNIFIclientMac=12:3f:38:a3:b7:49 UNIFIwifiName=undernet UNIFIlastConnectedToWiFiRssi=-65 UNIFIwifiChannel=1 UNIFIwifiAirtimeUtilization=55 UNIFInetworkVlan=22 UNIFIutcTime=2026-12-03T01:07:47Z msg=Watch disconnected from undernet."
FLOW = {
    "type": "IPFIX",
    "bytes": 80,
    "packets": 1,
    "src_addr": "10.10.10.164",
    "dst_addr": "172.64.148.235",
    "proto": "TCP",
    "dst_port": 443,
    "in_if": 42,
    "out_if": 3,
    "sampling_rate": 0,
}


def event(message, tick=0):
    return SimpleNamespace(
        message=message,
        timestamp=STAMP,
        timestamp_ns=1796259667000000000 + tick,
        host="blakstar",
    )


def batches(logs=None, flows=None):
    return {
        "unifi_syslog": {"events": logs or []},
        "unifi_ipfix": {"events": flows or []},
    }


class ParserTests(unittest.TestCase):
    def test_user_cef_example_preserves_event_time_and_context(self):
        row = parse_syslog(event(CEF))
        self.assertEqual(row["ap"], "U6 Lite")
        self.assertEqual(row["ssid"], "undernet")
        self.assertEqual(row["rssi_dbm"], -65)
        self.assertEqual(row["vlan"], 22)
        self.assertEqual(row["timestamp"], "2026-12-03T01:07:47+00:00")
        self.assertEqual(row["severity"], 2)

    def test_cef_escape_rules_and_space_containing_fields(self):
        row = parse_syslog(
            event(
                CEF.replace(
                    "WiFi Client Disconnected", "WiFi Client \\| Disconnected"
                ).replace(
                    "msg=Watch disconnected from undernet.",
                    r"msg=Value x\=y and pipe \| safe",
                )
            )
        )
        self.assertEqual(row["event"], "WiFi Client | Disconnected")
        self.assertEqual(row["message"], "Value x=y and pipe | safe")
        self.assertEqual(row["category"], "Client Devices")

    def test_malformed_records_are_not_zero_or_valid_flows(self):
        for message in ("not CEF", "CEF:broken", "x" * 17000):
            self.assertIsNone(parse_syslog(event(message)))
        for changes in (
            {"bytes": -1},
            {"bytes": 1.5},
            {"bytes": True},
            {"bytes": "nan"},
            {"src_addr": "not-an-ip"},
        ):
            self.assertIsNone(parse_flow(event(json.dumps({**FLOW, **changes}))))
        row = parse_flow(event(json.dumps(FLOW)))
        self.assertEqual(row["bytes"], 80)
        self.assertEqual(row["sampling_rate"], 0)


class SummaryTests(unittest.TestCase):
    def test_reported_sums_are_sampled_and_not_declared_bandwidth(self):
        result = summarize_batches(
            batches([event(CEF)], [event(json.dumps(FLOW))]), 5, now=STAMP
        )
        self.assertEqual(result["traffic"]["reported_bytes_sum"], 80)
        self.assertEqual(result["traffic"]["counter_semantics"], "unverified")
        self.assertEqual(result["traffic"]["top_sources"][0]["name"], "10.10.10.164")
        self.assertEqual(result["wifi"]["disconnect_events"], 1)
        self.assertEqual(result["attention"], [])
        self.assertEqual(result["feeds"][0]["status"], "recent")

    def test_limit_dedup_and_malformed_counts_are_explicit(self):
        flows = [event(json.dumps(FLOW), i) for i in range(SAMPLE_LIMIT + 1)]
        result = summarize_batches(
            batches([event(CEF), event(CEF), event("bad")], flows), 60, now=STAMP
        )
        self.assertTrue(result["feeds"][1]["limited"])
        self.assertEqual(result["traffic"]["records"], SAMPLE_LIMIT)
        self.assertEqual(result["feeds"][0]["unparsed_or_duplicate_records"], 2)

    def test_repeated_disconnects_are_patterns_not_outage_claims(self):
        logs = [
            event(CEF.replace("01:07:47", "01:07:" + str(second)), second)
            for second in (41, 42, 43)
        ]
        result = summarize_batches(batches(logs), 5, now=STAMP)
        self.assertEqual(result["attention"][0]["type"], "repeated_disconnects")
        self.assertNotIn("offline", result["attention"][0]["title"])

    def test_wired_disconnects_are_not_wifi_disconnects(self):
        record=CEF.replace('WiFi Client Disconnected','Wired Client Disconnected').replace('UNIFIwifiName=undernet ','')
        result=summarize_batches(batches([event(record)]),5,now=STAMP)
        self.assertEqual(result['wifi']['disconnect_events'],0)
        self.assertFalse(result['events'][0]['is_wifi'])

    def test_missing_feed_partial_and_quiet_data_are_distinct(self):
        data = batches([event(CEF)])
        data["unifi_ipfix"] = {"error": "unavailable"}
        result = summarize_batches(data, 5, now=STAMP)
        self.assertFalse(result["ok"])
        self.assertTrue(result["partial"])
        self.assertEqual(result["feeds"][1]["status"], "unavailable")
        quiet = summarize_batches(batches(), 5, now=STAMP)
        self.assertTrue(quiet["ok"])
        self.assertEqual(quiet["feeds"][0]["status"], "no_events_in_window")

    def test_collector_uses_fixed_bounded_read_queries_and_catches_errors(self):
        class Client:
            def __init__(self):
                self.calls = []

            def query_events(self, query, **kwargs):
                self.calls.append((query, kwargs))
                if "ipfix" in query:
                    raise RuntimeError("not available")
                return [event(CEF)]

        client = Client()
        result = collect_unifi(client, 5)
        self.assertEqual(len(client.calls), 2)
        self.assertTrue(result["partial"])
        for query, kwargs in client.calls:
            self.assertIn('vendor="ubiquiti"', query)
            self.assertEqual(kwargs["limit"], 501)
            self.assertEqual(kwargs["direction"], "backward")
        with self.assertRaises(ValueError):
            collect_unifi(client, 999)


class CacheTests(unittest.TestCase):
    def test_shared_cache_is_per_window_and_expires(self):
        from unittest.mock import patch
        from daystrom import unifi
        with patch.dict(unifi._CACHE,{},clear=True),patch('daystrom.loki.LokiClient'),patch('daystrom.unifi.collect_unifi',return_value={'ok':True}) as collect,patch('daystrom.unifi.time.monotonic',return_value=100) as clock:
            unifi.cached_unifi(5);unifi.cached_unifi(5)
            self.assertEqual(collect.call_count,1)
            unifi.cached_unifi(60)
            self.assertEqual(collect.call_count,2)
            clock.return_value=131
            unifi.cached_unifi(5)
            self.assertEqual(collect.call_count,3)
