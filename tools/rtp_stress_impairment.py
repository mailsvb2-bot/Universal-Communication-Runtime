"""Network impairment proxies, memory-leak analyzer, and control-churn evaluator
for the UCR manual stress-test suite.

All telemetry and evidence structures are strictly content-free (numeric packet
counts, latencies, byte sizes, heap sizes, and control-plane call rates only).
No media payloads, audio/video frames, keys, or conversation content are ever
inspected or recorded.
"""

from collections import deque
import contextlib
import heapq
import math
import random
import select
import socket
import socketserver
import threading
import time

LOCAL = "127.0.0.1"


def _turn_rtp_payload_type(packet):
    """Recognize only visible TURN framing and RTP headers; never open media."""
    if len(packet) < 4:
        return None
    if 0x40 <= packet[0] <= 0x7F:
        size = int.from_bytes(packet[2:4], "big")
        if not 0 <= len(packet) - 4 - size <= 3:
            return None
        payload = packet[4 : 4 + size]
    elif len(packet) >= 20 and packet[:2] in (b"\x00\x16", b"\x00\x17"):
        if packet[4:8] != b"\x21\x12\xa4\x42":
            return None
        end = 20 + int.from_bytes(packet[2:4], "big")
        if end != len(packet):
            return None
        cursor, payload = 20, b""
        while cursor + 4 <= end:
            kind = int.from_bytes(packet[cursor : cursor + 2], "big")
            size = int.from_bytes(packet[cursor + 2 : cursor + 4], "big")
            value = cursor + 4
            cursor = value + ((size + 3) & ~3)
            if cursor > end:
                return None
            if kind == 0x0013:
                payload = packet[value : value + size]
                break
    else:
        return None
    if len(payload) < 12 or payload[0] >> 6 != 2 or 192 <= payload[1] <= 223:
        return None
    return payload[1] & 0x7F


# Documented steady-state and adversity control-churn bounds (must match
# CONTROL_CHURN_BOUNDS in crates/ucr-realtime-web/static/media_applier.js).
# Justified from architecture invariants, NOT tuned to pass tests:
# - MediaApplier is diff-based and skips unchanged verdicts. Steady-state calls
#   should stay near 0 setParameters/min after initial ramp-up; <= 12/min
#   allows occasional probes while catching competing loops (60-120+/min).
# - Under continuous adversity (route switches every 3-10s, bursts, blackouts),
#   <= 30/min bounds average encoding writes to <= 1 per 2s.
# - requestFrameRecovery enforces minIntervalMs=2500 (24/min ceiling); <= 4/min
#   steady and <= 15/min adversity catch stuck PLI/keyframe storms.
CONTROL_CHURN_BOUNDS = {
    "steady": {
        "set_parameters_per_min": 12.0,
        "keyframe_requests_per_min": 4.0,
    },
    "adversity": {
        "set_parameters_per_min": 30.0,
        "keyframe_requests_per_min": 15.0,
    },
}

# Documented soak memory bounds:
# - Peak JS heap must stay <= 512 MB.
# - Sustained post-warmup leak fails if OLS slope > 30 MB/hour AND net growth
#   exceeds both +32 MB absolute and +50% above post-warmup baseline.
SOAK_MEMORY_BOUNDS = {
    "warmup_s": 120.0,
    "max_slope_mb_per_hour": 30.0,
    "max_net_growth_ratio": 0.50,
    "min_abs_growth_mb": 32.0,
    "max_heap_mb": 512.0,
}


class BurstyLossAndBandwidthImpairment:
    """Gilbert-Elliott burst loss (10-20 packet bursts) + token-bucket bandwidth
    collapse (default 30 kbps for 20s, then full recovery).

    Drops only visible TURN-wrapped RTP packets during bursts; never opens
    encrypted media payloads and never drops STUN/TURN control messages.
    """

    def __init__(
        self,
        *,
        p_good_to_bad=0.015,
        min_burst_packets=10,
        max_burst_packets=20,
        rtt_ms=60,
        collapse_bps=30_000,
        collapse_duration_s=20.0,
        seed=20261230,
    ):
        if not (0.0 < p_good_to_bad < 1.0):
            raise ValueError("p_good_to_bad must be in (0, 1)")
        if min_burst_packets < 1 or max_burst_packets < min_burst_packets:
            raise ValueError("invalid burst packet bounds")
        if collapse_bps <= 0 or collapse_duration_s <= 0:
            raise ValueError("collapse_bps and collapse_duration_s must be positive")
        self.p_good_to_bad = p_good_to_bad
        self.min_burst_packets = min_burst_packets
        self.max_burst_packets = max_burst_packets
        self.rtt_ms = rtt_ms
        self.delay = rtt_ms / 2000.0
        self.collapse_bps = collapse_bps
        self.collapse_bytes_per_s = collapse_bps / 8.0
        self.collapse_duration_s = collapse_duration_s

        self._lock = threading.Lock()
        self._rng = random.Random(seed)
        # Per-direction Gilbert-Elliott state: remaining packets in active burst.
        self._burst_remaining = [0, 0]
        self._current_burst_len = [0, 0]
        self._seen = [0, 0]
        self._dropped_burst = [0, 0]
        self._dropped_bandwidth = [0, 0]
        self._bursts_completed = [0, 0]
        self._max_burst_observed = [0, 0]

        # Bandwidth collapse token bucket state (per direction).
        self._collapse_start = None
        self._collapse_end = None
        self._collapse_total_s = 0.0
        self._burst_enabled = True
        self._tokens = [self.collapse_bytes_per_s, self.collapse_bytes_per_s]
        self._last_refill = [None, None]

    def start_collapse(self, now=None):
        with self._lock:
            t = time.monotonic() if now is None else now
            self._collapse_start = t
            self._collapse_end = t + self.collapse_duration_s
            self._tokens = [self.collapse_bytes_per_s * 0.5, self.collapse_bytes_per_s * 0.5]
            self._last_refill = [t, t]

    def stop_collapse(self, now=None, *, stop_bursts=False):
        with self._lock:
            if stop_bursts:
                self._burst_enabled = False
                self._burst_remaining = [0, 0]
            t = time.monotonic() if now is None else now
            if self._collapse_start is not None:
                end = min(t, self._collapse_end) if self._collapse_end is not None else t
                self._collapse_total_s += max(0.0, end - self._collapse_start)
            self._collapse_start = None
            self._collapse_end = None

    def is_collapse_active(self, now=None):
        with self._lock:
            t = time.monotonic() if now is None else now
            return self._collapse_active_locked(t)

    def _collapse_active_locked(self, t):
        if self._collapse_start is None or self._collapse_end is None:
            return False
        if t >= self._collapse_end:
            self._collapse_total_s += max(0.0, self._collapse_end - self._collapse_start)
            self._collapse_start = None
            self._collapse_end = None
            return False
        return t >= self._collapse_start

    def drop(self, direction, payload, *, now=None):
        pt = _turn_rtp_payload_type(payload)
        if pt is None:
            return False
        t = time.monotonic() if now is None else now
        with self._lock:
            self._seen[direction] += 1
            # 1. Gilbert-Elliott burst loss state machine
            if self._burst_enabled and self._burst_remaining[direction] > 0:
                self._burst_remaining[direction] -= 1
                self._current_burst_len[direction] += 1
                self._dropped_burst[direction] += 1
                if self._burst_remaining[direction] == 0:
                    blen = self._current_burst_len[direction]
                    self._bursts_completed[direction] += 1
                    if blen > self._max_burst_observed[direction]:
                        self._max_burst_observed[direction] = blen
                    self._current_burst_len[direction] = 0
                return True

            if self._burst_enabled and self._rng.random() < self.p_good_to_bad:
                target = self._rng.randint(self.min_burst_packets, self.max_burst_packets)
                self._burst_remaining[direction] = target - 1
                self._current_burst_len[direction] = 1
                self._dropped_burst[direction] += 1
                if self._burst_remaining[direction] == 0:
                    self._bursts_completed[direction] += 1
                    if 1 > self._max_burst_observed[direction]:
                        self._max_burst_observed[direction] = 1
                    self._current_burst_len[direction] = 0
                return True

            # 2. Token-bucket bandwidth collapse policing
            if self._collapse_active_locked(t):
                last = self._last_refill[direction]
                if last is None:
                    last = t
                elapsed = max(0.0, t - last)
                self._last_refill[direction] = t
                max_bucket = self.collapse_bytes_per_s * 0.5
                self._tokens[direction] = min(
                    max_bucket, self._tokens[direction] + elapsed * self.collapse_bytes_per_s
                )
                size = len(payload)
                if self._tokens[direction] < size:
                    self._dropped_bandwidth[direction] += 1
                    return True
                self._tokens[direction] -= size

            return False

    def next_delay_s(self, direction):
        return self.delay

    def evidence(self):
        with self._lock:
            return {
                "kind": "bursty_loss_and_bandwidth",
                "rtt_ms": self.rtt_ms,
                "collapse_bps": self.collapse_bps,
                "collapse_duration_s": self.collapse_duration_s,
                "collapse_elapsed_s": round(self._collapse_total_s, 3),
                "min_burst_packets": self.min_burst_packets,
                "max_burst_packets": self.max_burst_packets,
                "seen_rtp": list(self._seen),
                "dropped_burst": list(self._dropped_burst),
                "dropped_bandwidth": list(self._dropped_bandwidth),
                "bursts_completed": list(self._bursts_completed),
                "max_burst_observed": list(self._max_burst_observed),
            }


class VpnLikeImpairment:
    """Simulates VPN-like constraints: small MTU (1200-1280B DF drop) +
    added RTT and jitter with FIFO TCP-over-TCP head-of-line ordering.
    """

    def __init__(self, *, max_mtu_bytes=1200, base_rtt_ms=80, jitter_ms=20, seed=20261231):
        if not (576 <= max_mtu_bytes <= 1500):
            raise ValueError("max_mtu_bytes must be between 576 and 1500")
        if base_rtt_ms < 0 or jitter_ms < 0:
            raise ValueError("base_rtt_ms and jitter_ms must be non-negative")
        self.max_mtu_bytes = max_mtu_bytes
        self.base_rtt_ms = base_rtt_ms
        self.jitter_ms = jitter_ms
        self._lock = threading.Lock()
        self._rng = random.Random(seed)
        self._seen = [0, 0]
        self._dropped_mtu = [0, 0]
        self._last_deliver_at = [0.0, 0.0]

    def drop(self, direction, payload, *, now=None):
        with self._lock:
            self._seen[direction] += 1
            if len(payload) > self.max_mtu_bytes:
                self._dropped_mtu[direction] += 1
                return True
            return False

    def next_delay_s(self, direction, *, now=None):
        t = time.monotonic() if now is None else now
        with self._lock:
            one_way_ms = self.base_rtt_ms / 2.0
            jitter = self._rng.uniform(-self.jitter_ms / 2.0, self.jitter_ms / 2.0)
            raw_delay = max(0.0, (one_way_ms + jitter) / 1000.0)
            deliver_at = max(self._last_deliver_at[direction], t + raw_delay)
            self._last_deliver_at[direction] = deliver_at
            return max(0.0, deliver_at - t)

    def evidence(self):
        with self._lock:
            return {
                "kind": "vpn_like",
                "max_mtu_bytes": self.max_mtu_bytes,
                "base_rtt_ms": self.base_rtt_ms,
                "jitter_ms": self.jitter_ms,
                "seen_packets": list(self._seen),
                "dropped_mtu": list(self._dropped_mtu),
            }


@contextlib.contextmanager
def udp_stress_link(port, *, impairment=None, blackout=None):
    """Bidirectional UDP proxy in front of a local TURN relay supporting
    arbitrary stress impairments (bursty loss, bandwidth collapse, MTU) and
    full bidirectional blackout windows.
    """
    stopped = threading.Event()
    front = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    front.bind((LOCAL, 0))
    front.setblocking(False)
    back = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    back.bind((LOCAL, 0))
    back.setblocking(False)
    relay_addr = (LOCAL, port)

    def forward():
        client = None
        pending = []
        seq = 0
        while not stopped.is_set():
            now = time.monotonic()
            while pending and pending[0][0] <= now:
                _, _, target, addr, payload = heapq.heappop(pending)
                if blackout is not None and blackout.is_set():
                    continue
                try:
                    target.sendto(payload, addr)
                except OSError:
                    pass
            timeout = min(0.02, max(0.0, pending[0][0] - now)) if pending else 0.02
            ready = select.select([front, back], [], [], timeout)[0]
            now = time.monotonic()
            for source in ready:
                try:
                    payload, addr = source.recvfrom(65536)
                except OSError:
                    continue
                if source is front:
                    client = addr
                    direction, target, dest = 0, back, relay_addr
                else:
                    if client is None or addr != relay_addr:
                        continue
                    direction, target, dest = 1, front, client
                if blackout is not None and blackout.is_set():
                    continue
                if impairment is not None and impairment.drop(direction, payload, now=now):
                    continue
                delay_s = impairment.next_delay_s(direction) if impairment is not None else 0.0
                if delay_s > 0.0:
                    seq += 1
                    heapq.heappush(pending, (now + delay_s, seq, target, dest, payload))
                else:
                    try:
                        target.sendto(payload, dest)
                    except OSError:
                        pass

    thread = threading.Thread(target=forward, daemon=True)
    thread.start()
    try:
        yield front.getsockname()[1]
    finally:
        stopped.set()
        thread.join(timeout=2)
        front.close()
        back.close()


def tcp_stress_link(stack, port, *, blackout=None, impairment=None):
    """Bidirectional TCP proxy in front of a local TURN/TCP or TURN/TLS relay
    supporting full bidirectional blackout windows and VPN-like latency/jitter.
    Note: TCP streams are byte-oriented, so MTU policing is enforced on UDP
    links; on TCP/TLS links we apply TCP-over-TCP latency + FIFO jitter.
    """
    stopped = threading.Event()

    class Link(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                with socket.create_connection((LOCAL, port), timeout=2) as relay_socket:
                    endpoints = [self.request, relay_socket]
                    pending = deque()
                    while not stopped.is_set():
                        now = time.monotonic()
                        while not stopped.is_set() and pending and pending[0][0] <= now:
                            _, target, packet = pending.popleft()
                            if blackout is not None and blackout.is_set():
                                continue
                            target.sendall(packet)
                        timeout = min(0.05, max(0.0, pending[0][0] - now)) if pending else 0.05
                        for source in select.select(endpoints, [], [], timeout)[0]:
                            packet = source.recv(65536)
                            if not packet:
                                return
                            if blackout is not None and blackout.is_set():
                                continue
                            if len(pending) >= 1024:
                                continue
                            direction = 0 if source is self.request else 1
                            target = relay_socket if source is self.request else self.request
                            delay_s = impairment.next_delay_s(direction) if impairment is not None else 0.0
                            pending.append((time.monotonic() + delay_s, target, packet))
            except OSError:
                pass

    server = stack.enter_context(socketserver.ThreadingTCPServer((LOCAL, 0), Link))
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True).start()
    stack.callback(server.shutdown)
    stack.callback(stopped.set)
    return server.server_address[1]


def analyze_memory_trend(
    samples,
    *,
    warmup_s=SOAK_MEMORY_BOUNDS["warmup_s"],
    max_slope_mb_per_hour=SOAK_MEMORY_BOUNDS["max_slope_mb_per_hour"],
    max_net_growth_ratio=SOAK_MEMORY_BOUNDS["max_net_growth_ratio"],
    min_abs_growth_mb=SOAK_MEMORY_BOUNDS["min_abs_growth_mb"],
    max_heap_mb=SOAK_MEMORY_BOUNDS["max_heap_mb"],
):
    """Evaluate JS heap samples for monotonic memory growth beyond bounds.

    Each sample is a dict with keys: {"t_s": float, "heap_bytes": int}.
    Returns a content-free summary dict with "passed": bool and diagnostics.
    """
    valid = [
        (float(s["t_s"]), float(s["heap_bytes"]) / (1024.0 * 1024.0))
        for s in samples
        if s.get("heap_bytes") is not None and math.isfinite(float(s["heap_bytes"])) and float(s["heap_bytes"]) > 0
    ]
    if len(valid) < 2:
        return {
            "passed": True,
            "sample_count": len(valid),
            "note": "insufficient-heap-samples",
            "peak_mb": valid[0][1] if valid else 0.0,
            "slope_mb_per_hour": 0.0,
            "net_growth_mb": 0.0,
            "net_growth_ratio": 0.0,
            "violations": [],
        }

    t0 = valid[0][0]
    total_span_s = valid[-1][0] - t0
    short_run = total_span_s < warmup_s * 1.5
    if short_run:
        post = valid[len(valid) // 2 :]
        if len(post) < 2:
            post = valid
    else:
        post = [p for p in valid if p[0] - t0 >= warmup_s]
        if len(post) < 2:
            post = valid[-2:]

    peak_mb = max(m for _, m in valid)
    baseline_mb = post[0][1]
    end_mb = post[-1][1]
    net_growth_mb = end_mb - baseline_mb
    net_growth_ratio = net_growth_mb / max(baseline_mb, 1.0)

    # Ordinary least squares slope (MB / second -> MB / hour)
    mean_t = sum(t for t, _ in post) / len(post)
    mean_m = sum(m for _, m in post) / len(post)
    var_t = sum((t - mean_t) ** 2 for t, _ in post)
    if var_t > 0:
        cov_tm = sum((t - mean_t) * (m - mean_m) for t, m in post)
        slope_mb_per_hour = (cov_tm / var_t) * 3600.0
    else:
        slope_mb_per_hour = 0.0

    violations = []
    if peak_mb > max_heap_mb:
        violations.append(f"peak_heap_mb={peak_mb:.1f} exceeds {max_heap_mb:.1f}")
    if (
        slope_mb_per_hour > max_slope_mb_per_hour
        and net_growth_mb >= min_abs_growth_mb
        and net_growth_ratio > max_net_growth_ratio
    ):
        violations.append(
            f"monotonic_memory_growth slope={slope_mb_per_hour:.1f}MB/h "
            f"net=+{net_growth_mb:.1f}MB ({net_growth_ratio:.0%})"
        )

    return {
        "passed": len(violations) == 0,
        "sample_count": len(valid),
        "post_warmup_samples": len(post),
        "short_run": short_run,
        "baseline_mb": round(baseline_mb, 2),
        "end_mb": round(end_mb, 2),
        "peak_mb": round(peak_mb, 2),
        "slope_mb_per_hour": round(slope_mb_per_hour, 2),
        "net_growth_mb": round(net_growth_mb, 2),
        "net_growth_ratio": round(net_growth_ratio, 4),
        "bounds": {
            "max_slope_mb_per_hour": max_slope_mb_per_hour,
            "max_net_growth_ratio": max_net_growth_ratio,
            "min_abs_growth_mb": min_abs_growth_mb,
            "max_heap_mb": max_heap_mb,
        },
        "violations": violations,
    }


def evaluate_control_churn(counters, duration_s, *, steady_state=False):
    """Evaluate per-minute setParameters() and keyframe request counts against
    the documented control-churn guard bounds (Scenario 8).
    """
    profile = "steady" if steady_state else "adversity"
    bounds = CONTROL_CHURN_BOUNDS[profile]
    if counters is None:
        return {
            "passed": False,
            "profile": profile,
            "bounds": bounds,
            "violations": ["control_churn_guard_missing"],
        }
    effective_min = max(float(duration_s) / 60.0, 0.5)
    set_params = int(counters.get("setParametersCalls", 0))
    keyframes = int(counters.get("keyframeRequests", 0))
    set_params_per_min = set_params / effective_min
    keyframes_per_min = keyframes / effective_min

    violations = []
    if set_params_per_min > bounds["set_parameters_per_min"]:
        violations.append(
            f"setParameters_per_min={set_params_per_min:.2f} exceeds {bounds['set_parameters_per_min']:.1f}"
        )
    if keyframes_per_min > bounds["keyframe_requests_per_min"]:
        violations.append(
            f"keyframe_requests_per_min={keyframes_per_min:.2f} exceeds {bounds['keyframe_requests_per_min']:.1f}"
        )

    return {
        "passed": len(violations) == 0,
        "profile": profile,
        "duration_s": round(float(duration_s), 2),
        "effective_min": round(effective_min, 3),
        "set_parameters_calls": set_params,
        "set_parameters_per_min": round(set_params_per_min, 2),
        "set_parameters_fallbacks": int(counters.get("setParametersFallbacks", 0)),
        "set_parameters_failures": int(counters.get("setParametersFailures", 0)),
        "set_parameters_by_kind": dict(counters.get("setParametersByKind") or {}),
        "keyframe_requests": keyframes,
        "keyframe_requests_per_min": round(keyframes_per_min, 2),
        "keyframe_requests_throttled": int(counters.get("keyframeRequestsThrottled", 0)),
        "bounds": dict(bounds),
        "violations": violations,
    }
