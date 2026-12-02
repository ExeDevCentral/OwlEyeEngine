"""
OwlEyeEngine - Automated Unit, Security, and Integration Tests for Unified `nids/` Subsystem.
Uses Python standard library unittest (zero external test runner dependencies required).
"""

import importlib.util
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from pydantic import ValidationError

from nids.agent import fmt_event, packet_to_event
from nids.analyzer import NidsAnalyzer
from nids.database import NidsDatabase
from nids.integrators import NidsIntegrator
from nids.pipeline import NidsPipeline
from security_config import (
    NidsEventRequest,
    validate_webhook_url,
    verify_nids_api_key,
)
from telemetry_engine import TelemetryEngine
from kernel_telemetry import KernelTelemetryEngine


class _FakeLayer:
    def __init__(self, **fields):
        for k, v in fields.items():
            setattr(self, k, v)


class _FakePacket:
    def __init__(self, layers, length=64):
        self._layers = layers
        self._length = length

    def haslayer(self, layer_key):
        return layer_key in self._layers

    def __getitem__(self, layer_key):
        return self._layers[layer_key]

    def __len__(self):
        return self._length


class TestNidsSecurityBoundaries(unittest.TestCase):
    def test_valid_nids_event_request_normalizes_and_defaults_timestamp(self):
        ev = NidsEventRequest(
            src_ip="  198.51.100.10 ",
            dst_ip="203.0.113.5",
            layer4="TCP",
            direction="to_server",
            src_port=54321,
            dst_port=443,
            packet_len=128,
            flags="S",
        )
        self.assertEqual(ev.src_ip, "198.51.100.10")
        self.assertEqual(ev.dst_ip, "203.0.113.5")
        self.assertTrue(ev.timestamp_utc)

    def test_nids_event_rejects_injection_and_out_of_bounds_values(self):
        bad_payloads = [
            {"src_ip": "1.2.3.4; rm -rf /", "dst_ip": "10.0.0.1"},
            {"src_ip": "10.0.0.1", "dst_ip": "<script>alert(1)</script>"},
            {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "dst_port": 70_000},
            {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "layer4": "INVALID"},
            {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "flags": "S;DROP TABLE"},
            {"src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", "timestamp_utc": "not-a-date"},
        ]
        for payload in bad_payloads:
            with self.subTest(payload=payload):
                with self.assertRaises(ValidationError):
                    NidsEventRequest(**payload)

    def test_webhook_url_ssrf_defenses(self):
        self.assertEqual(
            validate_webhook_url("https://hooks.example.com/webhook/abc"),
            "https://hooks.example.com/webhook/abc",
        )
        blocked_urls = [
            "",
            "file:///etc/passwd",
            "http://hooks.example.com/insecure",
            "https://user:pass@hooks.example.com/hook",
            "https://127.0.0.1/hook",
            "https://169.254.169.254/latest/meta-data/",
            "https://10.0.0.5/internal",
            "https://localhost/hook",
        ]
        for url in blocked_urls:
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    validate_webhook_url(url, allow_private=False)

        # Explicit opt-in for local n8n instances
        self.assertEqual(
            validate_webhook_url("http://127.0.0.1:5678/webhook/test", allow_private=True),
            "http://127.0.0.1:5678/webhook/test",
        )

    def test_api_key_verification_constant_time(self):
        self.assertTrue(verify_nids_api_key(None, None))
        self.assertTrue(verify_nids_api_key("secret-token", "secret-token"))
        self.assertFalse(verify_nids_api_key(None, "secret-token"))
        self.assertFalse(verify_nids_api_key("wrong", "secret-token"))


class TestNidsDatabaseAndCooldown(unittest.TestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.db_path = str(Path(self._tmpdir.name) / "test_nids.db")
        self.db = NidsDatabase(db_path=self.db_path, cooldown_seconds=60.0, enable_supabase=False)

    def tearDown(self):
        self._tmpdir.cleanup()

    def test_event_persistence_and_chronological_order(self):
        for idx in range(5):
            self.db.insert_event(
                {
                    "timestamp_utc": f"2026-12-02T10:00:0{idx}+00:00",
                    "src_ip": "198.51.100.1",
                    "dst_ip": "10.0.0.5",
                    "layer4": "TCP",
                    "dst_port": 80 + idx,
                    "packet_len": 60,
                }
            )
        events = self.db.get_recent_events(limit=3)
        self.assertEqual(len(events), 3)
        self.assertEqual([e["dst_port"] for e in events], [82, 83, 84])
        self.assertEqual(self.db.get_counts()["events"], 5)

    def test_true_alert_cooldown_suppresses_duplicates_until_expiry(self):
        t0 = datetime(2026, 12, 2, 12, 0, 0, tzinfo=timezone.utc)
        t_within = t0 + timedelta(seconds=15)
        t_after = t0 + timedelta(seconds=65)

        first = self.db.insert_alert("high", "SYN Flood", "detail", "syn-1", now=t0)
        dup = self.db.insert_alert("high", "SYN Flood", "detail", "syn-1", now=t_within)
        rearmed = self.db.insert_alert("high", "SYN Flood", "detail", "syn-1", now=t_after)

        self.assertTrue(first)
        self.assertFalse(dup)
        self.assertTrue(rearmed)
        self.assertEqual(len(self.db.get_recent_alerts()), 1)


class TestNidsAnalyzerAndPipeline(unittest.TestCase):
    def test_detects_sensitive_port_scan_syn_flood_and_burst(self):
        analyzer = NidsAnalyzer(
            window_ms=10_000,
            burst_threshold=10,
            scan_threshold=5,
            syn_threshold=4,
        )
        # Sensitive port (4444)
        res = analyzer.analyze_event(
            {"src_ip": "198.51.100.9", "dst_ip": "10.0.0.2", "layer4": "TCP", "dst_port": 4444, "flags": "S"},
            now_ms=1_000,
        )
        self.assertTrue(any(a["alert_key"] == "sensitive-198.51.100.9-10.0.0.2-4444" for a in res))

        # Trigger SYN flood (4 SYN) + Port scan (5 distinct ports)
        alerts_all = []
        for port in (1001, 1002, 1003, 1004, 1005):
            alerts_all.extend(
                analyzer.analyze_event(
                    {"src_ip": "198.51.100.20", "dst_ip": "10.0.0.2", "layer4": "TCP", "dst_port": port, "flags": "S"},
                    now_ms=2_000,
                )
            )
        keys = {a["alert_key"] for a in alerts_all}
        self.assertIn("synflood-198.51.100.20->10.0.0.2", keys)
        self.assertIn("scan-198.51.100.20", keys)

        # Window eviction: events far in the future evict old window
        evicted_res = analyzer.analyze_event(
            {"src_ip": "198.51.100.99", "dst_ip": "10.0.0.2", "layer4": "TCP", "dst_port": 443, "flags": "A"},
            now_ms=50_000,
        )
        self.assertEqual(evicted_res, [])
        self.assertEqual(analyzer.get_config()["window_buffered_events"], 1)

    def test_end_to_end_pipeline_persists_and_correlates_telemetry(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            db = NidsDatabase(db_path=str(Path(tmpdir) / "pipe.db"), cooldown_seconds=60.0, enable_supabase=False)
            integrator = NidsIntegrator()
            k_engine = KernelTelemetryEngine(demo_mode=True, max_buffer_size=20)
            t_engine = TelemetryEngine(kernel_engine=k_engine)
            pipeline = NidsPipeline(db=db, integrator=integrator, telemetry_engine=t_engine)

            result = pipeline.ingest(
                {
                    "src_ip": "203.0.113.77",
                    "dst_ip": "10.0.0.5",
                    "layer4": "TCP",
                    "dst_port": 3389,
                    "packet_len": 74,
                    "flags": "S",
                }
            )
            self.assertTrue(result["ok"])
            self.assertEqual(result["alerts_triggered"], 1)
            self.assertEqual(pipeline.get_status()["counts"], {"events": 1, "alerts": 1})

            # Second identical event within cooldown must NOT re-trigger alert
            second = pipeline.ingest(
                {
                    "src_ip": "203.0.113.77",
                    "dst_ip": "10.0.0.5",
                    "layer4": "TCP",
                    "dst_port": 3389,
                    "packet_len": 74,
                    "flags": "S",
                }
            )
            self.assertEqual(second["alerts_triggered"], 0)
            self.assertEqual(t_engine.export_ocsf_batch(limit=10)["metadata"]["total_records"], 1)

    def test_integrator_rejects_ssrf_without_network_call(self):
        integrator = NidsIntegrator(n8n_webhook_url="http://169.254.169.254/latest/meta-data/")
        with patch("nids.integrators._OPENER.open") as mock_open:
            results = integrator.notify_all_channels("high", "Test", "SSRF probe")
            mock_open.assert_not_called()
        self.assertTrue(results["n8n"].startswith("invalid_url:"))

    def test_agent_packet_to_event_and_formatter(self):
        pkt = _FakePacket(
            {
                "IP": _FakeLayer(src="198.51.100.2", dst="10.0.0.5", proto=6),
                "TCP": _FakeLayer(sport=44100, dport=443, flags="SA"),
            },
            length=128,
        )
        ev = packet_to_event(pkt, server_ip="10.0.0.5", ip_layer="IP", tcp_layer="TCP", udp_layer="UDP", icmp_layer="ICMP")
        self.assertIsNotNone(ev)
        self.assertEqual(ev["direction"], "to_server")
        self.assertEqual(ev["layer4"], "TCP")
        self.assertEqual(ev["dst_port"], 443)
        formatted = fmt_event(ev)
        self.assertIn("to_server TCP 198.51.100.2:44100 -> 10.0.0.5:443", formatted)
        self.assertIn("flags=SA", formatted)


HAS_FASTAPI_TESTCLIENT = (
    importlib.util.find_spec("fastapi") is not None
    and importlib.util.find_spec("httpx") is not None
)


@unittest.skipUnless(HAS_FASTAPI_TESTCLIENT, "fastapi + httpx not installed in local stdlib env")
class TestNidsFastAPIRoutes(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls._tmpdir = tempfile.TemporaryDirectory()
        os.environ["OWLEYE_DEMO_MODE"] = "true"
        os.environ["OWLEYE_NIDS_DB_PATH"] = str(Path(cls._tmpdir.name) / "api_nids.db")
        os.environ["OWLEYE_NIDS_API_KEY"] = "test-nids-key"
        from fastapi.testclient import TestClient
        import web_dashboard

        web_dashboard.CORE_STATE["nids_pipeline"] = None
        cls.client = TestClient(web_dashboard.app)

    @classmethod
    def tearDownClass(cls):
        os.environ.pop("OWLEYE_NIDS_API_KEY", None)
        os.environ.pop("OWLEYE_NIDS_DB_PATH", None)
        cls._tmpdir.cleanup()

    def test_nids_ingest_auth_validation_and_query(self):
        payload = {
            "src_ip": "198.51.100.42",
            "dst_ip": "10.0.0.5",
            "layer4": "TCP",
            "dst_port": 4444,
            "packet_len": 64,
            "flags": "S",
        }
        # Missing key -> 401
        unauth = self.client.post("/api/nids/ingest", json=payload)
        self.assertEqual(unauth.status_code, 401)

        # Valid key -> 201
        ok = self.client.post("/api/nids/ingest", json=payload, headers={"X-OwlEye-Key": "test-nids-key"})
        self.assertEqual(ok.status_code, 201)
        self.assertEqual(ok.json()["alerts_triggered"], 1)

        # Status / events / alerts endpoints
        status = self.client.get("/api/nids/status")
        self.assertEqual(status.status_code, 200)
        self.assertEqual(status.json()["counts"]["events"], 1)

        events = self.client.get("/api/nids/events?limit=10")
        self.assertEqual(events.status_code, 200)
        self.assertEqual(len(events.json()["events"]), 1)

        alerts = self.client.get("/api/nids/alerts?limit=10")
        self.assertEqual(alerts.status_code, 200)
        self.assertEqual(len(alerts.json()["alerts"]), 1)


if __name__ == "__main__":
    unittest.main()
