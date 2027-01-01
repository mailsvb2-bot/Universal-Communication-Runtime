"""Unit tests for the UCR manual stress-test impairment models, analyzers,
control-churn guard, and workflow configuration.
"""

import ast
import contextlib
import io
import json
import tempfile
import time
from pathlib import Path
import socket
import struct
import threading
import unittest

import yaml

from tools.rtp_stress_impairment import (
    BurstyLossAndBandwidthImpairment,
    CONTROL_CHURN_BOUNDS,
    IPV4_UDP_HEADER_BYTES,
    QueueBottleneckImpairment,
    VpnLikeImpairment,
    analyze_memory_trend,
    evaluate_control_churn,
    udp_stress_link,
)
from tools.rtp_stress_suite import (
    AUDIO_GAP_MAX_MS,
    CAMERA_GAP_MAX_MS,
    FLAP_INTERVALS_S,
    METRO_BLACKOUT_DURATIONS_S,
    PLAYOUT_RATIO_MIN,
    SCENARIOS,
    _preserve_failure_evidence,
)


def _fake_turn_rtp_packet(payload_type=111, payload_len=120):
    """Build a syntactically valid TURN ChannelData-wrapped RTP packet header."""
    # RTP v2 header (12 bytes) + zero payload
    rtp = bytes([0x80, payload_type & 0x7F, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1]) + (b"\x00" * payload_len)
    # TURN ChannelData header: channel 0x4000, length = len(rtp)
    return struct.pack("!HH", 0x4000, len(rtp)) + rtp


class StressImpairmentTests(unittest.TestCase):
    def test_bursty_loss_produces_bounded_millisecond_bursts(self):
        imp = BurstyLossAndBandwidthImpairment(
            burst_rate_per_s=0.85,
            min_burst_ms=100.0,
            max_burst_ms=250.0,
            seed=42,
        )
        pkt = _fake_turn_rtp_packet()
        burst_spans_ms = []
        burst_start = None
        last_dropped = None
        # Simulate 30 seconds of 20 ms ptime packets (50 pkt/s).
        for i in range(1500):
            t = 1.0 + i * 0.020
            if imp.drop(0, pkt, now=t):
                if burst_start is None:
                    burst_start = t
                last_dropped = t
            else:
                if burst_start is not None:
                    burst_spans_ms.append((last_dropped - burst_start) * 1000.0 + 20.0)
                    burst_start = None
        self.assertGreater(len(burst_spans_ms), 5, "expected multiple time-based bursts over 30s")
        for span in burst_spans_ms:
            self.assertGreaterEqual(span, 99.9)
            self.assertLessEqual(span, 260.1)
        ev = imp.evidence()
        self.assertGreater(ev["bursts_completed"][0], 5)
        self.assertGreaterEqual(ev["max_burst_ms_observed"][0], 100.0)
        self.assertLessEqual(ev["max_burst_ms_observed"][0], 250.0)
        # Reject bursts exceeding 250 ms.
        with self.assertRaises(ValueError):
            BurstyLossAndBandwidthImpairment(min_burst_ms=100.0, max_burst_ms=300.0)

    def test_bandwidth_collapse_shapes_to_30_kbps_and_restores(self):
        imp = BurstyLossAndBandwidthImpairment(
            burst_rate_per_s=0.0,  # isolate bandwidth policing from random bursts
            collapse_bps=30_000,
            collapse_duration_s=20.0,
            seed=7,
        )
        pkt = _fake_turn_rtp_packet(payload_len=500)  # ~516B per packet
        t = 100.0
        imp.start_collapse(now=t)
        self.assertTrue(imp.is_collapse_active(now=t + 1.0))

        passed_bytes = 0
        dropped = 0
        # Send 100 packets/sec (~412 kbps) for 5s -> must be policed to ~30 kbps
        for i in range(500):
            now = t + i * 0.01
            if imp.drop(0, pkt, now=now):
                dropped += 1
            else:
                passed_bytes += len(pkt)
        self.assertGreater(dropped, 0, "30 kbps shaper must drop excess RTP packets")
        effective_bps = (passed_bytes * 8.0) / 5.0
        self.assertLessEqual(effective_bps, 38_000.0, "shaped throughput should stay near 30 kbps")

        # After 20s collapse ends automatically -> packets pass freely again
        self.assertFalse(imp.is_collapse_active(now=t + 20.1))
        for i in range(50):
            self.assertFalse(imp.drop(0, pkt, now=t + 21.0 + i * 0.01))

    def test_vpn_like_mtu_drops_oversized_and_preserves_fifo_delay(self):
        vpn = VpnLikeImpairment(max_mtu_bytes=1200, base_rtt_ms=80, jitter_ms=20, seed=99)
        max_payload = 1200 - IPV4_UDP_HEADER_BYTES
        self.assertFalse(vpn.drop(0, b"a" * max_payload))
        self.assertTrue(vpn.drop(0, b"a" * (max_payload + 1)))
        self.assertEqual(vpn.evidence()["dropped_mtu"][0], 1)

        # FIFO ordering: deliver times must be monotonically non-decreasing
        prev_deliver = 0.0
        for i in range(50):
            t = 10.0 + i * 0.002
            deliver = t + vpn.next_delay_s(0, now=t)
            self.assertGreaterEqual(deliver, prev_deliver)
            prev_deliver = deliver

    def test_udp_stress_link_blackout_blocks_and_resumes(self):
        backend = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        backend.bind(("127.0.0.1", 0))
        backend.settimeout(0.3)
        backend_port = backend.getsockname()[1]
        blackout = threading.Event()
        client = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        client.settimeout(0.3)
        try:
            with udp_stress_link(backend_port, blackout=blackout) as front_port:
                client.sendto(b"ping1", ("127.0.0.1", front_port))
                data, _ = backend.recvfrom(1024)
                self.assertEqual(data, b"ping1")

                blackout.set()
                client.sendto(b"dropped", ("127.0.0.1", front_port))
                with self.assertRaises(socket.timeout):
                    backend.recvfrom(1024)

                blackout.clear()
                client.sendto(b"ping2", ("127.0.0.1", front_port))
                data2, _ = backend.recvfrom(1024)
                self.assertEqual(data2, b"ping2")
        finally:
            client.close()
            backend.close()

    def test_memory_trend_passes_flat_and_fails_monotonic_leak(self):
        # Stable ~40 MB heap over 30 minutes
        flat = [
            {"t_s": i * 10.0, "heap_bytes": int((40 + (i % 5) * 0.5) * 1024 * 1024)}
            for i in range(180)
        ]
        res_flat = analyze_memory_trend(flat)
        self.assertTrue(res_flat["passed"], res_flat)

        # Monotonic leak growing +90 MB/hour over 30 minutes (+45 MB total)
        leak = [
            {"t_s": i * 10.0, "heap_bytes": int((40 + i * 0.25) * 1024 * 1024)}
            for i in range(180)
        ]
        res_leak = analyze_memory_trend(leak)
        self.assertFalse(res_leak["passed"], res_leak)
        self.assertTrue(any("monotonic_memory_growth" in v for v in res_leak["violations"]))

        # Absolute heap ceiling > 512 MB
        huge = [{"t_s": 0.0, "heap_bytes": 520 * 1024 * 1024}, {"t_s": 10.0, "heap_bytes": 520 * 1024 * 1024}]
        self.assertFalse(analyze_memory_trend(huge)["passed"])

    def test_control_churn_evaluator_enforces_documented_bounds(self):
        ok_steady = evaluate_control_churn(
            {"setParametersCalls": 10, "keyframeRequests": 2},
            duration_s=1800.0,
            steady_state=True,
        )
        self.assertTrue(ok_steady["passed"], ok_steady)

        bad_steady = evaluate_control_churn(
            {"setParametersCalls": 500, "keyframeRequests": 1},
            duration_s=600.0,  # 50/min > 12/min
            steady_state=True,
        )
        self.assertFalse(bad_steady["passed"])

        bad_kf = evaluate_control_churn(
            {"setParametersCalls": 5, "keyframeRequests": 20},
            duration_s=60.0,  # 20/min > 15/min adversity bound
            steady_state=False,
        )
        self.assertFalse(bad_kf["passed"])
        self.assertLess(CONTROL_CHURN_BOUNDS["adversity"]["keyframe_requests_per_min"], 24.0)

    def test_gates_and_workflow_are_strict_and_manual_only(self):
        self.assertEqual(AUDIO_GAP_MAX_MS, 350.0)
        self.assertEqual(CAMERA_GAP_MAX_MS, 500.0)
        self.assertEqual(PLAYOUT_RATIO_MIN, 0.8)
        self.assertGreaterEqual(len(FLAP_INTERVALS_S), 20)
        self.assertEqual(METRO_BLACKOUT_DURATIONS_S, (5, 15, 30))

        wf_path = Path(__file__).resolve().parent.parent / ".github/workflows/stress.yml"
        wf = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
        # PyYAML parses top-level 'on' key as boolean True in YAML 1.1
        triggers = wf.get("on", wf.get(True))
        self.assertEqual(list(triggers.keys()), ["workflow_dispatch"], "stress.yml must be workflow_dispatch only")
        inputs = triggers["workflow_dispatch"]["inputs"]
        self.assertEqual(inputs["scenarios"]["default"], "all")
        self.assertEqual(str(inputs["soak_minutes"]["default"]), "30")

        matrix_scenarios = [
            entry["scenario"]
            for entry in wf["jobs"]["stress-matrix"]["strategy"]["matrix"]["include"]
        ]
        # 'all' must cover each supported scenario exactly once, including
        # the queue-congestion test that exercises end-to-end voice protection.
        self.assertCountEqual(matrix_scenarios, SCENARIOS)
        self.assertEqual(len(matrix_scenarios), len(SCENARIOS))
        self.assertIn("queue-bottleneck", inputs["scenarios"]["description"])

    def test_sampler_failure_preserves_evidence_and_still_fails(self):
        class Page:
            def evaluate(self, _):
                return {"recovery": {"peerRebuilds": 1}, "controls": None, "trace": {"events": [], "dropped": 0}}
        class Missing:
            def evaluate(self, _):
                raise RuntimeError("private-error")
        summary = {"passed": False, "violations": []}
        with tempfile.TemporaryDirectory() as d:
            target = Path(d) / "summary.json"
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaisesRegex(RuntimeError, "stress peer retired"):
                with _preserve_failure_evidence([Page(), Missing()], summary, time.monotonic(), target):
                    raise RuntimeError("stress peer retired during sampling")
            data = json.loads(target.read_text())
        self.assertFalse(data["passed"])
        self.assertEqual(data["violations"], ["peer-retired-during-sampling"])
        self.assertEqual(data["early_failure_evidence"][0]["recovery"]["peerRebuilds"], 1)
        self.assertEqual(data["early_failure_evidence"][1], {"peer": 1, "available": False})
        self.assertNotIn("private-error", json.dumps(data))

    def test_full_packet_metering_includes_ip_udp_headers(self):
        imp = BurstyLossAndBandwidthImpairment(
            burst_rate_per_s=0.0,
            collapse_bps=30_000,
            collapse_duration_s=10.0,
            transport_overhead_bytes=IPV4_UDP_HEADER_BYTES,
            seed=11,
        )
        pkt = _fake_turn_rtp_packet(payload_len=80)  # 96 B UDP payload + 28 B IP+UDP = 124 B wire
        t = 10.0
        imp.start_collapse(now=t)
        passed_wire = 0
        for i in range(250):
            now = t + i * 0.02
            if not imp.drop(0, pkt, now=now):
                passed_wire += len(pkt) + IPV4_UDP_HEADER_BYTES
        # 5s at 30 kbps = 18,750 B + 0.5s initial burst (1,875 B) = 20,625 B max wire bytes.
        self.assertLessEqual(passed_wire, 21_500)
        self.assertEqual(imp.evidence()["transport_overhead_bytes"], IPV4_UDP_HEADER_BYTES)

    def test_queue_bottleneck_queues_then_tail_drops_and_drains(self):
        q = QueueBottleneckImpairment(
            rate_bps=30_000,  # 3,750 B/s
            max_queue_ms=1000.0,
            base_rtt_ms=40.0,
            transport_overhead_bytes=IPV4_UDP_HEADER_BYTES,
        )
        pkt = _fake_turn_rtp_packet(payload_len=200)  # 216 B payload + 28 B IP+UDP = 244 B wire -> 65.1 ms tx
        delays = []
        dropped = 0
        for i in range(30):
            d = q.schedule(0, pkt, now=1.0 + i * 0.02)
            if d is None:
                dropped += 1
            else:
                delays.append(d)
        self.assertGreater(len(delays), 10, "packets must queue before tail-dropping")
        self.assertGreater(dropped, 0, "overflow above 1000 ms must tail-drop")
        self.assertGreater(max(delays), 0.5, "queued packets must experience bufferbloat delay")
        self.assertLessEqual(max(delays), 1.0 + 0.02 + 0.001, "delay must stay bounded by max_queue_ms + prop")
        drained = q.schedule(0, pkt, now=4.0)
        self.assertIsNotNone(drained)
        self.assertLess(drained, 0.12)



    def test_live_phases_pump_playwright_instead_of_bare_sleep(self):
        """Blocking time.sleep while pages are live stalls expose_function signaling."""
        suite = Path(__file__).with_name("rtp_stress_suite.py")
        tree = ast.parse(suite.read_text(encoding="utf-8"))
        bare = []
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if isinstance(node.func.value, ast.Name) and node.func.value.id == "time" and node.func.attr == "sleep":
                    bare.append(node.lineno)
        self.assertEqual(bare, [], f"bare time.sleep during live stress phases: {bare}")

        helper = next(n for n in tree.body if isinstance(n, ast.FunctionDef) and n.name == "_pump_pages")
        calls = [
            n for n in ast.walk(helper)
            if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute) and n.func.attr == "wait_for_timeout"
        ]
        self.assertTrue(calls, "_pump_pages must pump Playwright with page.wait_for_timeout")

        class FakePage:
            def __init__(self):
                self.waits = []
            def wait_for_timeout(self, ms):
                self.waits.append(ms)

        from tools.rtp_stress_suite import _pump_pages
        page = FakePage()
        _pump_pages([page], 0.05, slice_ms=150)
        self.assertTrue(page.waits, "pump helper must call wait_for_timeout")
        self.assertTrue(all(1 <= ms <= 150 for ms in page.waits))



if __name__ == "__main__":
    unittest.main()
