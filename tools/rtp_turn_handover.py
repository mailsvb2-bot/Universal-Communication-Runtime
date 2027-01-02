"""Local child of the ignored ucr-webrtc test. Stdout is private signalling."""

from collections import deque
import contextlib
import functools
import http.server
import json
import math
import os
from pathlib import Path
import secrets
import select
import shutil
import socket
import socketserver
import ssl
import subprocess
import sys
import tempfile
import threading
import time

from playwright.sync_api import sync_playwright, TimeoutError as BrowserTimeout

HERE = Path(__file__).resolve().parent
WEB = HERE.parent / "crates/ucr-realtime-web/static"
LOCAL = "127.0.0.1"


def write_failure_evidence(label, evidence, *, fd=None, timeout_seconds=10):
    """Drain the complete numeric evidence line, even on Cargo's nonblocking pipe."""
    fd = sys.stderr.fileno() if fd is None else fd
    pending = memoryview((label + json.dumps(evidence) + "\n").encode("utf-8"))
    until = time.monotonic() + timeout_seconds
    while pending:
        try:
            written = os.write(fd, pending)
            if not written:
                return False
            pending = pending[written:]
        except InterruptedError:
            continue
        except BlockingIOError:
            remaining = until - time.monotonic()
            if remaining <= 0 or not select.select([], [fd], [], remaining)[1]:
                return False
        except OSError:
            return False
    return True


def create_test_tls(home):
    """Create a temporary CA usable only by this browser process and test services."""
    ca, cert, key = (home / name for name in ("ca.pem", "relay.pem", "relay.key"))

    def quiet(*command):
        subprocess.run(command, cwd=home, stdout=subprocess.DEVNULL,
                       stderr=subprocess.PIPE, check=True)

    quiet("openssl", "req", "-x509", "-nodes", "-newkey", "rsa:2048", "-days", "1",
          "-subj", "/CN=PetrelLink loopback test CA", "-keyout", "ca.key", "-out", str(ca),
          "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign")
    quiet("openssl", "req", "-new", "-nodes", "-newkey", "rsa:2048",
          "-subj", f"/CN={LOCAL}", "-keyout", str(key), "-out", "relay.csr")
    (home / "relay.ext").write_text(
        f"basicConstraints=critical,CA:FALSE\nsubjectAltName=IP:{LOCAL}\nextendedKeyUsage=serverAuth\n",
        encoding="utf-8")
    quiet("openssl", "x509", "-req", "-in", "relay.csr", "-CA", str(ca), "-CAkey", "ca.key",
          "-CAcreateserial", "-out", str(cert), "-days", "1", "-extfile", "relay.ext")
    # Chromium uses an existing legacy NSS DB even on versions with a new default.
    nss = home / ".pki/nssdb"
    nss.mkdir(parents=True)
    quiet("certutil", "-N", "--empty-password", "-d", f"sql:{nss}")
    quiet("certutil", "-A", "-d", f"sql:{nss}", "-t", "C,,", "-n", "loopback TURN CA", "-i", str(ca))
    return cert, key, ssl.create_default_context(cafile=str(ca))


def browser_relay_protocols(profile, allocation_count):
    return ["tls", "udp", "tls"] if profile == "tls" and allocation_count == 3 else [profile] * allocation_count


def browser_turn_url(port, protocol):
    if protocol == "tls":
        return f"turns:{LOCAL}:{port}?transport=tcp"
    if protocol in ("tcp", "udp"):
        return f"turn:{LOCAL}:{port}?transport={protocol}"
    raise ValueError("unexpected TURN protocol")


def relay_startup_failure(proc, log_path, error, index):
    """Report only fixed startup symptoms, never TURN logs or credentials."""
    exit_code = proc.poll()
    symptom = "unknown"
    try:
        with log_path.open("rb") as handle:
            # coturn may have printed addresses/passwords: retain no text.
            raw = handle.read(65536).lower()
        if b"address already in use" in raw:
            symptom = "address-in-use"
        elif b"cannot bind" in raw or b"could not bind" in raw:
            symptom = "bind-failed"
        elif b"permission denied" in raw:
            symptom = "permission-denied"
    except OSError:
        pass
    return {"relay_index": index, "stage": "process-exited" if exit_code is not None else "readiness-timeout",
            "process_exit": exit_code, "probe_errno": error.errno, "symptom": symptom}


@contextlib.contextmanager
def relay(index, tls=None):
    """Each allocation lives only on loopback with a single-use test password."""
    with tempfile.TemporaryDirectory() as tmp:
        secret = secrets.token_urlsafe(24)
        with socket.socket() as sock, socket.socket() as tls_sock:
            sock.bind((LOCAL, 0))
            port = sock.getsockname()[1]
            if tls:
                tls_sock.bind((LOCAL, 0))
                tls_port = tls_sock.getsockname()[1]
        tls_config = [f"tls-listening-port={tls_port}", f"cert={tls[0]}", f"pkey={tls[1]}"] if tls else ["no-tls"]
        client_port = tls_port if tls else port
        config = Path(tmp) / "turn.conf"
        low = 46000 + index * 64
        config.write_text("\n".join([
            f"listening-ip={LOCAL}", f"relay-ip={LOCAL}", f"listening-port={port}",
            f"min-port={low}", f"max-port={low + 63}", "no-cli", "no-dtls", *tls_config,
            "no-multicast-peers", "allow-loopback-peers", "no-tcp-relay",
            "denied-peer-ip=0.0.0.0-255.255.255.255", f"allowed-peer-ip={LOCAL}",
            "denied-peer-ip=::-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fingerprint", "lt-cred-mech", "realm=local.test", f"user=test:{secret}",
            "relay-threads=2", f"pidfile={tmp}/turn.pid", f"userdb={tmp}/turn.sqlite",
            "simple-log", f"log-file={tmp}/turn.log", "",
        ]), encoding="utf-8")
        proc = subprocess.Popen(["turnserver", "-c", str(config)], cwd=tmp,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            limit = time.monotonic() + 5
            while True:
                try:
                    with socket.create_connection((LOCAL, client_port), timeout=.5) as conn:
                        if tls:
                            with tls[2].wrap_socket(conn, server_hostname=LOCAL):
                                pass
                        break
                except ssl.SSLCertVerificationError:
                    raise
                except OSError as error:
                    if proc.poll() is not None or time.monotonic() > limit:
                        write_failure_evidence("relay_startup_failure=", relay_startup_failure(proc, Path(tmp) / "turn.log", error, index))
                        raise RuntimeError("local coturn did not start") from None
                    time.sleep(.05)
            yield client_port, secret
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()


class QuietFiles(http.server.SimpleHTTPRequestHandler):
    def do_GET(self):
        if self.path in ("/__ucr_handover_sampler.mjs", "/__ucr_audio_output_probe.mjs"):
            # Exact test-only module on the disposable loopback origin.
            body = (HERE / ("rtp_turn_sampler.mjs" if self.path == "/__ucr_handover_sampler.mjs"
                            else "field_trace/audio_output_probe.mjs")).read_bytes()
            self.send_response(200)
            self.send_header("Content-Type", "text/javascript")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        super().do_GET()

    def log_message(self, *_):
        pass


def control_handler(directory, outage):
    class ControlFiles(QuietFiles):
        def do_POST(self):
            if self.path != "/v1/realtime/heartbeat":
                self.send_error(404)
                return
            # This is an isolated HTTPS response fixture, not runtime
            # admission. Never log the body or authorization header.
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 <= length <= 128:
                self.send_error(413)
                return
            self.rfile.read(length)
            self.send_response(503 if outage.is_set() else 204)
            self.send_header("Content-Length", "0")
            self.end_headers()

    return functools.partial(ControlFiles, directory=str(directory))


def assert_https_code(pages, expected):
    codes = [page.evaluate("handover.checkFixtureHttps()") for page in pages]
    if codes != [expected] * len(pages):
        raise AssertionError(f"independent HTTPS fixture expected {expected}, observed {codes}")


def assert_media_during_https_fault(before, after):
    if len(before) != 2 or len(after) != 2:
        raise AssertionError("both receiver measurements are required")
    for old, new in zip(before, after, strict=True):
        if (not new["ready"] or new["path"] != old["path"] or new["verified"] != old["verified"]
                or new["openedAudio"] - old["openedAudio"] < 15 or new["painted"] - old["painted"] < 5):
            raise AssertionError("HTTPS outage did not preserve the same protected A/V path in both directions")


def assert_media_blocked_while_https_live(before, after):
    if len(before) != 2 or len(after) != 2:
        raise AssertionError("both receiver measurements are required")
    # Compare newly authenticated frames, not a local audio buffer or ICE label.
    for old, new in zip(before, after, strict=True):
        if new["openedAudio"] != old["openedAudio"] or new["openedVideo"] != old["openedVideo"]:
            raise AssertionError("RTP-only outage not observed while HTTPS fixture was reachable")


def test_link(stack, port, drop, delay, *, downlink):
    """Keep TURN open during a one-way outage, optionally emulating latency."""
    stopped = threading.Event()

    class Link(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                with socket.create_connection((LOCAL, port), timeout=2) as relay_socket:
                    endpoints = [self.request, relay_socket]
                    pending = deque()
                    while not stopped.is_set():
                        while not stopped.is_set() and pending and pending[0][0] <= time.monotonic():
                            _, target, packet = pending.popleft()
                            if not drop.is_set() or (target is self.request) != downlink:
                                target.sendall(packet)
                        timeout = min(.25, max(0, pending[0][0] - time.monotonic())) if pending else .25
                        for source in select.select(endpoints, [], [], timeout)[0]:
                            packet = source.recv(65536)
                            if not packet:
                                return
                            if len(pending) >= 512:
                                return
                            target = relay_socket if source is self.request else self.request
                            pending.append((time.monotonic() + delay, target, packet))
            except OSError:
                pass  # The old allocation is retired during ICE restart.

    server = stack.enter_context(socketserver.ThreadingTCPServer((LOCAL, 0), Link))
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, args=(.05,), daemon=True).start()
    stack.callback(server.shutdown)
    stack.callback(stopped.set)
    return server.server_address[1]


def _turn_rtp_payload_type(packet):
    """Recognize only visible TURN framing and RTP headers; never open media."""
    if len(packet) < 4:
        return None
    if 0x40 <= packet[0] <= 0x7F:
        size = int.from_bytes(packet[2:4], "big")
        if not 0 <= len(packet) - 4 - size <= 3:
            return None
        payload = packet[4:4 + size]
    elif len(packet) >= 20 and packet[:2] in (b"\x00\x16", b"\x00\x17"):
        if packet[4:8] != b"\x21\x12\xa4\x42":
            return None
        end = 20 + int.from_bytes(packet[2:4], "big")
        if end != len(packet):
            return None
        cursor, payload = 20, b""
        while cursor + 4 <= end:
            kind = int.from_bytes(packet[cursor:cursor + 2], "big")
            size = int.from_bytes(packet[cursor + 2:cursor + 4], "big")
            value = cursor + 4
            cursor = value + ((size + 3) & ~3)
            if cursor > end:
                return None
            if kind == 0x0013:
                payload = packet[value:value + size]
                break
    else:
        return None
    # In multiplexed RTP/RTCP, 192..223 in the second octet is RTCP.
    if len(payload) < 12 or payload[0] >> 6 != 2 or 192 <= payload[1] <= 223:
        return None
    return payload[1] & 0x7F


def _turn_rtp_payload(packet):
    return _turn_rtp_payload_type(packet) is not None


class UdpMediaImpairment:
    """Repeatable spaced loss of RTP only, and one-way delay of all UDP traffic."""

    def __init__(self, loss_pct, rtt_ms):
        if loss_pct not in (1, 3, 5) or rtt_ms not in (40, 100, 180):
            raise ValueError("use a 1/3/5% loss and 40/100/180 ms added RTT profile")
        self.loss_pct = loss_pct
        self.rtt_ms = rtt_ms
        self.delay = rtt_ms / 2000
        self.lock = threading.Lock()
        self.seen = [0, 0]
        self.dropped = [0, 0]
        self.by_payload = [{}, {}]

    def drop(self, direction, payload):
        pt = _turn_rtp_payload_type(payload)
        if pt is None:
            return False
        with self.lock:
            self.seen[direction] += 1
            n = self.seen[direction]
            wanted = (n * self.loss_pct + 50 + 13 * direction) // 100
            drop = wanted > self.dropped[direction]
            self.dropped[direction] += int(drop)
            # RTP payload type is session-local; keep raw counts, not a
            # codec-name guess. This never changes the impairment schedule.
            counts = self.by_payload[direction].setdefault(pt, [0, 0])
            counts[0] += 1
            counts[1] += int(drop)
            return drop

    def snapshot_by_payload(self):
        with self.lock:
            return tuple({pt: tuple(counts) for pt, counts in leg.items()} for leg in self.by_payload)

    def effective_loss_by_payload(self, since=({}, {})):
        return [
            {pt: {"seen": n - previous.get(pt, (0, 0))[0],
                  "dropped": lost - previous.get(pt, (0, 0))[1]}
             for pt, (n, lost) in current.items() if n > previous.get(pt, (0, 0))[0]}
            for previous, current in zip(since, self.snapshot_by_payload(), strict=True)
        ]

    def snapshot(self):
        with self.lock:
            return tuple(self.seen), tuple(self.dropped)

    def evidence(self, since=((0, 0), (0, 0))):
        seen, dropped = self.snapshot()
        seen = [b - a for a, b in zip(since[0], seen, strict=True)]
        dropped = [b - a for a, b in zip(since[1], dropped, strict=True)]
        if min(dropped) <= 0:
            raise AssertionError("configured UDP loss was not observed on both media directions")
        return dict(rtp_seen=seen, rtp_dropped=dropped,
                    configured_loss_pct=self.loss_pct, added_rtt_ms=self.rtt_ms)


def standby_udp_links(loss_pct, rtt_ms):
    """Independent physical allocations; no impairment observation can transfer between them."""
    if loss_pct == 0 and rtt_ms == 0:
        return {}
    return {n: UdpMediaImpairment(loss_pct, rtt_ms) for n in (0, 1)}


@contextlib.contextmanager
def udp_test_link(port, profile):
    """Loopback datagram link, retaining the browser's TURN allocation identity."""
    stopped = threading.Event()
    error = []
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as listener:
        listener.bind((LOCAL, 0))

        def forward():
            with contextlib.ExitStack() as peers:
                clients, upstream = {}, {}
                # All datagrams use the same delay, so queued due times are ordered.
                pending = deque()
                try:
                    while not stopped.is_set():
                        # Closing an allocation is an explicit retirement,
                        # not a network failure on the replacement route. Do
                        # not flush its delayed packets after retirement.
                        while not stopped.is_set() and pending and pending[0][0] <= time.monotonic():
                            _, target, host, packet = pending.popleft()
                            if host is None:
                                target.send(packet)
                            else:
                                target.sendto(packet, host)
                        if stopped.is_set():
                            break
                        timeout = min(.05, max(0, pending[0][0] - time.monotonic())) if pending else .05
                        for source in select.select([listener, *upstream], [], [], timeout)[0]:
                            if stopped.is_set():
                                break
                            if source is listener:
                                packet, host = listener.recvfrom(65536)
                                if host not in clients:
                                    if len(clients) == 8:
                                        raise RuntimeError("test UDP client limit exceeded")
                                    relay_socket = peers.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
                                    relay_socket.connect((LOCAL, port))
                                    clients[host] = relay_socket
                                    upstream[relay_socket] = host
                                target, address, direction = clients[host], None, 0
                            else:
                                packet = source.recv(65536)
                                target, address, direction = listener, upstream[source], 1
                            if not profile.drop(direction, packet):
                                if len(pending) >= 2048:
                                    raise RuntimeError("test UDP delay queue overflow")
                                pending.append((time.monotonic() + profile.delay, target, address, packet))
                except OSError as exc:
                    if not stopped.is_set():
                        error.append(exc)
                except RuntimeError as exc:
                    error.append(exc)

        worker = threading.Thread(target=forward, daemon=True)
        worker.start()
        try:
            yield listener.getsockname()[1]
        finally:
            stopped.set()
            worker.join(timeout=2)
            if worker.is_alive() or error:
                raise RuntimeError(f"UDP delay fixture did not finish cleanly: {error}")


def receive_concealment(before, after):
    """Use only the current receiver's valid sample-counter interval."""
    generation = before.get("audioCounterGeneration")
    if type(generation) is not int or generation != after.get("audioCounterGeneration"):
        return None
    diff = []
    for key in ("audioTotalSamples", "audioConcealedSamples", "audioSilentSamples"):
        a, b = before.get(key), after.get(key)
        if type(a) is not int or type(b) is not int or not 0 <= a <= b:
            return None
        diff.append(b - a)
    total, concealed, silent = diff
    if not 0 < total or not 0 <= silent <= concealed <= total:
        return None
    return dict(total_samples=total, active_concealed_samples=concealed - silent,
                active_concealed_fraction=(concealed - silent) / total)


def flowing(before, after, *, monitoring=False):
    # Chromium briefly rechecks consent on a healthy selected pair. Only
    # after initial verification allow one such sample with full A/V proof.
    current = after["ready"] or (monitoring and before["ready"] and after["checking"])
    return (current and after["played"] - before["played"] >= (46080 if monitoring else 12000)
            and after["energy"] > before["energy"]
            and all(after[key] - before[key] >= 3 for key in ("decoded", "painted", "video", "openedVideo"))
            and all(after[key] - before[key] >= 8 for key in ("audio", "openedAudio")))


def continuity(rows, attempt, path, *, window_ms=1000):
    """Prove bounded receive gaps on the current route, not one late burst."""
    # A reset, route change, or missing/unready interval breaks evidence.
    latest = []
    for row in rows:
        if row.get("attempt") != attempt or row.get("path") != path or not row.get("ready"):
            latest.clear()
            continue
        if not all(isinstance(row.get(key), (int, float)) and math.isfinite(row[key])
                   for key in ("t", "played", "camera", "energy", "openedAudio")):
            latest.clear()
            continue
        if latest and (not 0 < row["t"] - latest[-1]["t"] <= 230
                       or any(row[k] < latest[-1][k] for k in ("played", "camera", "energy", "openedAudio"))):
            latest.clear()
        latest.append(row)
    if not latest or latest[-1]["t"] - latest[0]["t"] < window_ms:
        return None
    # Use one complete rolling second, including its initial sample.
    cut = latest[-1]["t"] - window_ms
    start = max(i for i, row in enumerate(latest) if row["t"] <= cut)
    rows = latest[start:]
    duration = rows[-1]["t"] - rows[0]["t"]
    clocks = {}
    gaps = bounded_gaps(rows, clocks=clocks)
    if gaps is None:
        return None
    a_gap, v_gap = gaps
    ratio = (rows[-1]["played"] - rows[0]["played"]) / (48 * duration)
    opened = rows[-1]["openedAudio"] - rows[0]["openedAudio"]
    return dict(audio_gap_ms=a_gap, camera_gap_ms=v_gap, audio_playout_ratio=ratio,
                **clocks, duration_ms=duration, passed=a_gap <= 350 and v_gap <= 500 and ratio >= .8 and opened >= 8)


def bounded_gaps(rows, *, clocks=None, frame_intervals=None):
    callback_gap = presentation_gap = 0
    last_audio = last_video = rows[0]["t"]
    exact = any("cameraEvents" in row for row in rows)
    # In the real browser we know the last presented frame at the window
    # boundary. Its age matters, including a freeze straddling that boundary.
    last_presented = rows[0].get("cameraAt") if exact else None
    if last_presented is not None and (type(last_presented) not in (int, float)
            or not math.isfinite(last_presented) or last_presented > last_video):
        return None
    if exact and (not isinstance(rows[0].get("cameraEvents"), list)
                  or type(rows[0]["camera"]) is not int or rows[0]["camera"] < 0
                  or (rows[0]["camera"] > 0 and last_presented is None)):
        return None
    last_observed_event = None
    a_gap = v_gap = 0
    for before, after in zip(rows, rows[1:]):
        if (after.get("audioGeneration") == before.get("audioGeneration")
                and after["played"] > before["played"] and after["energy"] > before["energy"]):
            a_gap = max(a_gap, after["t"] - last_audio)
            last_audio = after["t"]
        if exact:
            events = after.get("cameraEvents")
            if (not isinstance(events, list) or type(after["camera"]) is not int
                    or after["camera"] - before["camera"] != len(events)):
                return None
            for seq, event in enumerate(events, before["camera"] + 1):
                if not isinstance(event, dict) or type(event.get("seq")) is not int or event["seq"] != seq:
                    return None
                presented, observed = event.get("presentedAt"), event.get("observedAt")
                if (any(type(t) not in (int, float) or not math.isfinite(t) for t in (presented, observed))
                        or not before["t"] <= observed <= after["t"]
                        or not 0 <= presented <= after["t"]
                        or (last_observed_event is not None and observed <= last_observed_event)
                        or (last_presented is not None and presented <= last_presented)):
                    return None
                # Browser timer quantization can tie a callback with a poll or
                # report presentationTime a fraction after callback entry. The
                # exact frame sequence and independently monotonic clocks, each
                # bounded by the completed sample, prove the actual event. No
                # rounding or tolerance is applied to either continuity gap.
                if frame_intervals is not None and last_observed_event is not None and last_presented is not None:
                    # Only complete intervals between two observed frames.
                    # A leading/trailing censored gap remains in the hard max.
                    frame_intervals.append(max(observed-last_observed_event, presented-last_presented))
                last_observed_event = observed
                callback_gap = max(callback_gap, observed - last_video)
                previous = last_presented if last_presented is not None else rows[0]["t"]
                presentation_gap = max(presentation_gap, presented - previous)
                v_gap = max(callback_gap, presentation_gap)
                last_video, last_presented = observed, presented
            if after.get("cameraAt") != last_presented:
                return None
        elif after["camera"] > before["camera"]:
            vt = after.get("cameraAt", after["t"])
            if (type(vt) not in (int, float) or not math.isfinite(vt)
                    or not before["t"] < vt <= after["t"] or vt <= last_video):
                return None
            v_gap = max(v_gap, vt - last_video)
            last_video = vt
    a_gap = max(a_gap, rows[-1]["t"] - last_audio)
    v_gap = max(v_gap, rows[-1]["t"] - last_video,
                rows[-1]["t"] - last_presented if last_presented is not None else 0)
    if exact and clocks is not None:
        clocks["callback_gap_ms"] = max(callback_gap, rows[-1]["t"] - last_video)
        clocks["presentation_gap_ms"] = max(
            presentation_gap, rows[-1]["t"] - (last_presented if last_presented is not None else rows[0]["t"]))
    return a_gap, v_gap


def quiet_media_continuity(rows):
    """Separate deliberate digital-silence fixture: count actual authenticated
    frames and NetEq output instead of requiring audible-energy growth.
    Never use this predicate to claim speech intelligibility or relax an
    ordinary call's audio/video continuity gates.
    """
    if (len(rows) < 2 or type(rows[0].get("audioGeneration")) is not int or
            not all(r.get("ready") and r.get("continuousVoice") is True for r in rows)):
        return None
    if any((r.get("attempt"), r.get("path"), r.get("audioGeneration")) !=
           (rows[0].get("attempt"), rows[0].get("path"), rows[0].get("audioGeneration")) for r in rows):
        return None
    for before, after in zip(rows, rows[1:]):
        if not 0 < after["t"] - before["t"] <= 230:
            return None
        if any(type(r.get(k)) not in (int, float) or not math.isfinite(r[k]) or r[k] < 0
               for r in (before, after) for k in ("sentAudioPackets", "openedAudio", "played")):
            return None
        if any(after[k] < before[k] for k in ("sentAudioPackets", "openedAudio", "played")):
            return None
    duration = rows[-1]["t"] - rows[0]["t"]
    if duration < 3000:
        return None
    counts = {k: (rows[-1][k] - rows[0][k]) * 1000 / duration for k in ("sentAudioPackets", "openedAudio")}
    ratio = (rows[-1]["played"] - rows[0]["played"]) / (48 * duration)
    observed = [dict(r, energy=r["openedAudio"]) for r in rows]
    gaps = bounded_gaps(observed)
    if gaps is None:
        return None
    return dict(audio_gap_ms=gaps[0], camera_gap_ms=gaps[1], playout_ratio=ratio,
                sent_pps=counts["sentAudioPackets"], opened_pps=counts["openedAudio"],
                passed=gaps[0] <= 350 and gaps[1] <= 500 and ratio >= .8 and
                min(counts.values()) >= 12)


def stable_frame_intervals(row, start_t, attempt):
    """Summarize non-overlapping exact render intervals, never rolling-window maxima."""
    rows = [r for r in row.get("samples", []) if r["t"] >= start_t]
    if (len(rows) < 2 or rows[0]["t"] != start_t or
            any(r.get("attempt") != attempt or r.get("path") != row["path"] or not r.get("ready")
                or not isinstance(r.get("cameraEvents"), list) for r in rows) or
            any(not 0 < b["t"]-a["t"] <= 230 for a,b in zip(rows,rows[1:]))):
        return None
    intervals = []
    gaps = bounded_gaps(rows, frame_intervals=intervals)
    if gaps is None or not intervals:
        return None
    ordered = sorted(intervals)
    return {"count": len(ordered), "p50_ms": ordered[math.ceil(.5*len(ordered))-1],
            "p95_ms": ordered[math.ceil(.95*len(ordered))-1],
            "p99_ms": ordered[math.ceil(.99*len(ordered))-1],
            "max_ms": ordered[-1], "complete_window_max_ms": gaps[1]}


def stable_audio_progress_intervals(row,start_t,attempt):
    """Poll-resolution evidence of authenticated playout progress, not acoustic latency."""
    rows=[r for r in row.get("samples",[]) if r["t"]>=start_t]
    keys=("played","energy","openedAudio")
    if len(rows)<2 or rows[0]["t"]!=start_t:
        return None
    generation=rows[0].get("audioGeneration")
    if type(generation) is not int or any(
        r.get("attempt")!=attempt or r.get("path")!=row["path"] or not r.get("ready") or
        r.get("audioGeneration")!=generation or any(type(r.get(k)) not in (int,float) or
        not math.isfinite(r[k]) or r[k]<0 for k in keys) for r in rows):
        return None
    spacing=[]
    for a,b in zip(rows,rows[1:]):
        if not 0<b["t"]-a["t"]<=230 or any(b[k]<a[k] for k in keys):
            return None
        spacing.append(b["t"]-a["t"])
    start=last=rows[0]
    intervals=[]
    for r in rows[1:]:
        if all(r[k]>last[k] for k in keys):
            if last is not start:
                intervals.append(r["t"]-last["t"])
            last=r
    if not intervals:
        return None
    ordered=sorted(intervals)
    return {"count":len(ordered),"p50_ms":ordered[math.ceil(.5*len(ordered))-1],
            "p95_ms":ordered[math.ceil(.95*len(ordered))-1],
            "p99_ms":ordered[math.ceil(.99*len(ordered))-1],"max_ms":ordered[-1],
            "max_poll_spacing_ms":max(spacing),"measurement":"sampled_authenticated_playout_progress"}


def observe_verified_route_recovery(previous, rows):
    """Observe progress after both peers verify the route, not physical RF availability.

    Clocks are per browser. Counter generations and path changes invalidate
    the observation; a decoded packet by itself is not playout or rendering.
    Returns sampled upper bounds, not exact acoustic/physical timestamps.
    """
    required = ("played", "energy", "openedAudio", "painted", "decoded", "openedVideo", "t")
    if len(rows) != 2 or any(
        any(type(r.get(k)) not in (int,float) or not math.isfinite(r[k]) or r[k]<0 for k in required)
        or type(r.get("audioCounterGeneration")) is not int
        or type(r.get("path")) is not int or type(r.get("attempt")) is not int
        for r in rows):
        return None
    if previous is not None:
        for original, last, row in zip(previous["baseline"],previous["last"],rows,strict=True):
            if (not (row.get("ready") or row.get("checking")) or
                    any(row[k]!=original[k] for k in ("path","attempt","audioCounterGeneration")) or
                    row["t"]<=last["t"] or row["t"]-last["t"]>230 or
                    any(row[k]<last[k] for k in required[:-1])):
                previous=None
                break
    if previous is None:
        if not all(row.get("ready") is True for row in rows):
            return None
        return {"baseline":[{k:r[k] for k in (*required,"path","attempt","audioCounterGeneration")} for r in rows],
                "last":[{k:r[k] for k in required} for r in rows],
                "audio_ms":[None,None],"video_ms":[None,None]}
    for i,(before,row) in enumerate(zip(previous["baseline"],rows,strict=True)):
        elapsed=row["t"]-before["t"]
        if previous["audio_ms"][i] is None and all(row[k]>before[k] for k in ("played","energy","openedAudio")):
            previous["audio_ms"][i]=elapsed
        if previous["video_ms"][i] is None and all(row[k]>before[k] for k in ("painted","decoded","openedVideo")):
            previous["video_ms"][i]=elapsed
    previous["last"]=[{k:r[k] for k in required} for r in rows]
    return previous


def verified_route_recovery_result(state):
    if state is None:
        return None
    return {"clock":"per_endpoint_monotonic_poll_ms",
            "origin":"both_endpoints_verified_route",
            "audio_observed_ms":state["audio_ms"],"video_observed_ms":state["video_ms"]}


def browser_clock_marks(pages):
    """Bracket fixture events in each browser clock; no clock cross-subtraction."""
    return [page.evaluate("performance.now()") for page in pages]


def recovery_phase_bounds(markers, state, rows, attempt, changed, previous_paths):
    """Conservative sampled progress bounds, NOT frame-to-route attribution.

    Both peers must verify the current route; progress must follow the verified
    baseline without a counter/path/attempt discontinuity. Browser decoder
    counters alone do not identify which ICE pair delivered a particular frame.
    """
    if state is None or len(rows) != 2 or len(previous_paths) != 2:
        return None
    directions = []
    for i, (baseline, row) in enumerate(zip(state["baseline"], rows, strict=True)):
        if (baseline["attempt"] != attempt or (i in changed and
                baseline["path"] == previous_paths[i])):
            return None
        start = baseline["t"]
        end = row["t"]
        fault = [markers["fault_begin"][i], markers["fault_end"][i]]
        access = [markers["access_begin"][i], markers["access_end"][i]]
        if not (fault[0] <= fault[1] <= access[1] <= start <= end and
                fault[0] <= access[0] <= access[1]):
            return None
        samples = [s for s in row.get("samples", []) if start <= s["t"] <= end]
        if not samples or samples[0]["t"] != start or samples[-1]["t"] != end:
            return None
        first = samples[0]
        if any(s.get("attempt") != attempt or s.get("path") != baseline["path"] or
                s.get("audioGeneration") != baseline["audioCounterGeneration"] or
                s.get("receiverKey") != first.get("receiverKey") or
                not s.get("ready") for s in samples):
            return None
        if not first.get("receiverKey") or any(
                not 0 < b["t"]-a["t"] <= 230 or
                any(type(a.get(k)) not in (int,float) or type(b.get(k)) not in (int,float) or
                    not math.isfinite(a[k]) or not math.isfinite(b[k]) or b[k]<a[k]
                    for k in ("played","energy","openedAudio","camera","decoded","openedVideo"))
                for a,b in zip(samples,samples[1:])):
            return None
        def interval(event):
            # Lower/upper bounds on sampled event time relative to fixture fault.
            return [max(0, event-fault[1]), event-fault[0]]
        def observation_elapsed(key):
            value = state[key][i]
            return None if value is None else interval(start+value)
        notify = None
        if "notify_begin" in markers:
            notify = [max(0,markers["notify_begin"][i]-fault[1]),
                      markers["notify_end"][i]-fault[0]]
        def from_release(key):
            value=state[key][i]
            if not markers.get("explicit_release") or value is None:
                return None
            event=start+value
            return [max(0,event-access[1]),event-access[0]]
        directions.append({"fault_bracket_width_ms":fault[1]-fault[0],
                           "accessibility_fixture_ms": [max(0,access[0]-fault[1]),access[1]-fault[0]],
                           "notification_ms":notify,
                           "verified_route_ms":interval(start),
                           "authenticated_playout_observation_ms":observation_elapsed("audio_ms"),
                           "authenticated_render_observation_ms":observation_elapsed("video_ms"),
                           "playout_since_fixture_release_ms":from_release("audio_ms"),
                           "render_since_fixture_release_ms":from_release("video_ms"),
                           "continuity_confirmation_ms":interval(end)})
    return {"clock":"per_endpoint_monotonic_bracket_ms",
            "measurement":"post_verified_route_progress_observation",
            "route_frame_provenance":"not_established",
            "availability":"fixture_release" if markers.get("explicit_release") else "alternate_configured",
            "directions":directions}


def observed_transition_gaps(row, attempt):
    rows = [r for r in row.get("samples", []) if r.get("attempt") == attempt]
    if len(rows) < 2 or any(not 0 < b["t"] - a["t"] <= 230 for a, b in zip(rows, rows[1:])):
        return None
    gaps = bounded_gaps(rows)
    if gaps is None:
        return None
    audio, camera = gaps
    return dict(observed_audio_gap_ms=round(audio), observed_camera_gap_ms=round(camera))



def transition_stages(row, attempt):
    """Report each stage even when a long interruption eventually passes.

    Times are relative to the first sample of this attempt on this page.
    Preserve the gap across a route change, but never subtract counters
    across a stats identity change, reset or missing observation.
    """
    series = [s for s in row.get("samples", []) if s["attempt"] == attempt]
    if not series:
        return []
    origin = series[0]["t"]
    groups = []
    for sample in series:
        if not groups or sample["t"] - groups[-1][0]["t"] >= 500 or (
                sample["path"], sample.get("ready"), sample.get("cap")
        ) != (groups[-1][-1]["path"], groups[-1][-1].get("ready"), groups[-1][-1].get("cap")):
            groups.append([])
        groups[-1].append(sample)

    def advance(batch, key, identity=None):
        if len(batch) < 2:
            return None
        for a, b in zip(batch, batch[1:]):
            if a["path"] != b["path"] or not 0 < b["t"] - a["t"] <= 230:
                return None
            if identity and (a.get(identity) is None or a.get(identity) != b.get(identity)):
                return None
            if any(type(s.get(key)) is not int for s in (a, b)) or b[key] < a[key]:
                return None
        return batch[-1][key] - batch[0][key]

    trace = []
    previous = []
    for group in groups:
        batch = previous + group
        last = group[-1]
        previous = [last]
        admission = last.get("admission") or {}
        recovery = admission.get("recovery") or {}
        arbiter = recovery.get("arbiter") or {}
        report = recovery.get("mergedAudioReport") or {}
        motion = recovery.get("publisherMotion") or {}
        trace.append(dict(
            ms=round(last["t"] - origin), ready=last.get("ready"), cap=last.get("cap"),
            sent=advance(batch, "sent", "senderKey"), encoded=advance(batch, "encoded", "senderKey"),
            key_sent=advance(batch, "keyEncoded", "senderKey"), pli=advance(batch, "sendPli", "senderKey"),
            received=advance(batch, "received", "receiverKey"), opened=advance(batch, "openedVideo"),
            key_decoded=advance(batch, "keyDecoded", "receiverKey"),
            decoded=advance(batch, "decoded", "receiverKey"), painted=advance(batch, "camera"),
            # The last applied veto can predate a fresh wait on a new path.
            veto=arbiter.get("baseVeto"), reason=arbiter.get("reason"),
            wait=recovery.get("wait"), ready_ms=recovery.get("readyMs"),
            tcp_wait=recovery.get("tcpWait"), tcp_return=recovery.get("tcpFloorReturn"),
            pair=admission.get("pair"), switched=recovery.get("pairChanged"),
            repaired=recovery.get("repairOnSampledPair"), repair_ms=recovery.get("repairAgeMs"),
            clean=recovery.get("cleanReportStreak"), jb=admission.get("bufferMs"),
            pm_age=motion.get("ageMs"), raw_age=report.get("ageMs"),
            audio=admission.get("audioLoss"), video=admission.get("videoLoss"),
            concealed=admission.get("concealed"), queue=admission.get("queue"),
            local_loss=admission.get("localLossPressure"), playout=admission.get("playout"),
            pressure=admission.get("pressure"), bwe=admission.get("bwe"), feedback=recovery.get("feedback"),
            duplex_anchor=arbiter.get("duplexAnchor"), duplex_current=arbiter.get("duplexCurrent"),
            open_gap=arbiter.get("openGap"), send_confirmed=arbiter.get("sendConfirmed"),
            publisher=[motion.get("sent"), motion.get("received")],
            raw=report.get("raw"), merged=report.get("merged"),
        ))
    return trace[-32:]


def confirmed(rows, attempt):
    return [continuity(row.get("samples", []), attempt, row.get("path")) for row in rows]


def assert_current_receipt_dispatch(proof, *, expected_version=9):
    """Same-build V9 requires fresh actual audio-lane delivery on both endpoints.

    Explicitly pinned older V6/V7/V8 oracles keep their original compatibility
    condition; it cannot be selected as fallback by the modern fixture.
    """
    if expected_version not in (6, 7, 8, 9) or len(proof) != 2 or not all(
            row.get("version") == expected_version
            and (expected_version == 6 or row.get("lane") == "audio")
            and isinstance(row.get("age_ms"), (int, float))
            and not isinstance(row.get("age_ms"), bool)
            and 0 <= row["age_ms"] <= 1500 for row in proof):
        raise AssertionError(f"current V{expected_version} receipt dispatch not proved on both paths: {proof}")


def all_continuous(results):
    return len(results) == 2 and all(r is not None and r["passed"] for r in results)


def camera_stage_trace(row, attempt, *, horizon_ms=1400):
    """Report a bounded, same-path timeline; never difference across a reset."""
    sender = ("encoded", "sent", "sendNack", "sendPli", "retransmitted")
    receiver = ("received", "lost", "recvNack", "recvPli", "decoded", "jbEmitted",
                "jbDelay", "jbTarget", "procDelay", "decodeTime", "framesDropped")
    fields = ("captured", *sender, *receiver, "openedVideo", "camera")
    identities = {"captured": "sourceKey", **dict.fromkeys(sender, "senderKey"), **dict.fromkeys(receiver, "receiverKey")}
    end = row["t"]
    samples = [sample for sample in row.get("samples", [])
               if sample["attempt"] == attempt and sample["path"] == row["path"]
               and 0 <= end - sample["t"] <= horizon_ms]
    trace = []
    for before, after in zip(samples, samples[1:]):
        elapsed = after["t"] - before["t"]
        deltas = {}
        for field in fields:
            old, new = before.get(field), after.get(field)
            valid = (before.get("ready") and after.get("ready") and 0 < elapsed <= 230
                     and all(isinstance(value, (int, float)) and math.isfinite(value) for value in (old, new)))
            identity = identities.get(field)
            if identity is not None:
                valid = valid and before.get(identity) is not None and before.get(identity) == after.get(identity)
            # The WebRTC total packetsLost may legitimately decrease after repair.
            deltas[field] = new - old if valid and (new >= old or field == "lost") else None
        def mean_ms(total, frames):
            added, count = deltas[total], deltas[frames]
            return round(1000 * added / count, 3) if added is not None and count else None

        # Processing includes buffering; these are independent means, not
        # additive stages. Emit no timing when no new frame finished a stage.
        receiver_mean_ms = dict(jitter_buffer=mean_ms("jbDelay", "jbEmitted"),
                                jitter_target=mean_ms("jbTarget", "jbEmitted"),
                                processing=mean_ms("procDelay", "decoded"),
                                decode=mean_ms("decodeTime", "decoded"))
        entry = dict(end_ms_ago=round(end - after["t"]), interval_ms=round(elapsed),
                     receiver_mean_ms=receiver_mean_ms,
                     tier=after.get("tier"), cap=after.get("cap"), base_picture=after.get("basePicture"),
                     **deltas)
        timing = after.get("sampling")
        if isinstance(timing, dict):
            entry["sampling"] = {key: round(timing[key], 3) if type(timing.get(key)) in (int, float)
                                 and math.isfinite(timing[key]) and timing[key] >= 0 else None
                                 for key in ("statsMs", "collectMs", "schedulerLateMs")}
        # Clock-only evidence, no media or endpoint identifiers. A missing
        # interval now exposes exactly which frame notification was absent.
        if "cameraEvents" in after:
            def age(value):
                return round(end - value, 3) if type(value) in (int, float) and math.isfinite(value) else None
            events = after.get("cameraEvents")
            entry["frame_clock"] = (None if not isinstance(events, list) else [
                dict(presented_ms_ago=age(event.get("presentedAt")), observed_ms_ago=age(event.get("observedAt")))
                if isinstance(event, dict) else None for event in events])
        trace.append(entry)
    return trace


def camera_admission_trace(row, attempt, *, horizon_ms=4500):
    """Sample the evidence leading up to a freeze, including the 3s readmission window."""
    buckets = {}
    for sample in row.get("samples", ()):
        age = row["t"] - sample["t"]
        if sample["attempt"] != attempt or sample["path"] != row["path"] or not 0 <= age <= horizon_ms:
            continue
        admission = sample.get("admission")
        if isinstance(admission, dict):
            buckets[int(age) // 250] = {
                "end_ms_ago": round(age), "tier": sample.get("tier"), "cap": sample.get("cap"),
                "base_picture": sample.get("basePicture"), **admission,
            }
    return [buckets[key] for key in sorted(buckets, reverse=True)]

def continuity_failure_evidence(rows, attempt, results, *, switched, transport, silent, downlink, rtt_ms):
    """Snapshot both directions on the measured route for any transport."""
    return dict(
        turn=attempt, switched=list(switched), transport=transport,
        silent=silent, downlink=downlink, added_rtt_ms=rtt_ms,
        directions=[
            dict(endpoint=i, path=row["path"], relay=row.get("relayProtocol"),
                 continuity=proof, camera=camera_stage_trace(row, attempt),
                 admission=camera_admission_trace(row, attempt))
            for i, (row, proof) in enumerate(zip(rows, results, strict=True))
        ],
    )



def recovery_timeout_evidence(rows, baseline, attempt, results, *, elapsed_ms, lost_sdp, **profile):
    evidence = continuity_failure_evidence(rows, attempt, results, **profile)
    evidence.update(phase="recovery", elapsed_ms=elapsed_ms, lost_sdp=lost_sdp)
    for i, direction in enumerate(evidence["directions"]):
        row = rows[i]
        direction.update(
            ready=row["ready"],
            media_advanced=flowing(baseline[i], row) if baseline else None,
            answer_retries=row.get("answerRetries"),
            recovery_gates=row.get("recoveryGates"),
            media_progress={key: row[key]-baseline[i][key] for key in
                            ("played","energy","decoded","painted","video","openedVideo","audio","openedAudio")}
                           if baseline else None,
        )
    return evidence


def handover_changes(transport, *, hold, silent, rtt_ms, passive, repeat):
    if transport in ("udp", "tls"):
        # This short profile actually retires one allocation. The existing
        # TCP stream shim is not a UDP loss simulator.
        if hold or silent or rtt_ms or passive or repeat:
            raise ValueError("UDP and TLS profiles only run hard allocation loss")
        return [(0,), (0,)] if transport == "tls" else [(0,)]
    if transport != "tcp":
        raise ValueError("UCR_TEST_BROWSER_RELAY must be tcp, udp or tls")
    if silent:
        return [(0,), (0,)] if repeat else [(0,)]
    return [(0, 1)] if hold else [(0,), (1,), (0, 1)]


def trace_network_sequence_plan(scope):
    """Diagnostic-only route replacements: stable, poor, severe, restored."""
    sides = {"a": (0,), "b": (1,), "both": (0, 1)}
    if scope not in sides:
        raise ValueError("invalid trace network sequence")
    # Simultaneous impairment of two independently routed endpoints can compound
    # loss/delay; use a different explicit profile rather than calling it 5%.
    profiles = (None, (1, 40), (3, 100), None) if scope == "both" else (None, (3, 100), (5, 180), None)
    return [sides[scope]] * 3, profiles


def mark_fixture(page, scenario, stage, turn, loss=0, rtt=0, affected=False):
    if not page.evaluate("""args=>globalThis.__ucrFieldTrace.fixtureMark(...args)""",
                         [scenario, stage, turn, loss, rtt, affected]):
        raise AssertionError("diagnostic scenario marker rejected")


def observe_failed_call_tail(pages, trace_directory, turn, loss, rtt, changed):
    """Keep a failed diagnostic call alive briefly without changing its verdict."""
    if trace_directory is None:
        return
    try:
        for side, page in enumerate(pages):
            mark_fixture(page, "failure-observation", "before", turn, loss, rtt, side in changed)
        pages[0].wait_for_timeout(5000)
        for side, page in enumerate(pages):
            mark_fixture(page, "failure-observation", "after", turn, loss, rtt, side in changed)
    except Exception as exc:
        # The original failure and numeric evidence always win. Do not retain
        # exception text, URLs, credentials or other call identifiers.
        print("diagnostic_failure_tail_unavailable=" + type(exc).__name__, file=sys.stderr)


class SampleHistory:
    """Transfer each retained sample once. Keep the same rolling evidence per endpoint."""

    def __init__(self):
        self.cursor = 0
        self.samples = []

    def poll(self, page):
        row = page.evaluate("cursor=>handover.stats(cursor)", self.cursor)
        batch = row["samples"]
        cursor = row.pop("cursor")
        if (not batch or cursor != self.cursor + len(batch) or
                any(row.get(key) != batch[-1].get(key) for key in ("t", "path", "attempt"))):
            raise AssertionError("handover sample history discontinuity")
        self.cursor = cursor
        self.samples = (self.samples + batch)[-800:]
        return {**row, "samples": self.samples}


def _field_trace_helpers():
    # The fixture runs directly (tools on sys.path); unit tests run as a package.
    if __package__:
        from .verify_release_artifacts import FILES, hashes, release_revision
        from .field_trace.analyze import analyze, MAX_BYTES
    else:
        from verify_release_artifacts import FILES, hashes, release_revision
        from field_trace.analyze import analyze, MAX_BYTES
    return FILES, hashes, release_revision, analyze, MAX_BYTES


def _write_trace_json(path, data):
    _, _, _, _, limit = _field_trace_helpers()
    body = json.dumps(data, allow_nan=False, separators=(",", ":")).encode("utf-8")
    if len(body) > limit:
        raise ValueError("trace JSON exceeds bound")
    fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "wb") as file:
        file.write(body)


def fixture_trace_overlay(stack, original=WEB):
    """Build only an explicit, source-bound private diagnostic fixture overlay."""
    configured = os.environ.get("UCR_FIXTURE_FIELD_TRACE_DIR")
    if not configured:
        return original, None
    if os.environ.get("UCR_ENABLE_FIELD_TRACE_TEST") != "1":
        raise RuntimeError("field trace fixture requires explicit test opt-in")
    directory = Path(configured)
    if (not directory.is_absolute() or directory.resolve(strict=True) != directory
            or not directory.is_dir() or directory.stat().st_mode & 0o077):
        raise ValueError("trace directory must be an existing private absolute non-symlink directory")
    if not os.environ.get("UCR_FIELD_TRACE_NATIVE_ESBUILD"):
        raise ValueError("field trace fixture requires pinned native diagnostic esbuild")
    if original.resolve() != WEB.resolve():
        raise ValueError("fixture requires canonical current source directory")
    root = HERE.parent.resolve()
    commit = subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD"],text=True).strip()
    if os.environ.get("UCR_FIELD_TRACE_SOURCE_SHA") != commit:
        raise ValueError("exact trace fixture source SHA required")
    files, hashes, revision, _, _ = _field_trace_helpers()
    # Existing public E2EE artifact manifest supplies source-bound test WASM
    # bytes. Never consume a production asset directory or arbitrary manifest.
    release_path = original / "ucr-browser-release-manifest.json"
    if release_path.is_symlink() or release_path.stat().st_size > 65536:
        raise ValueError("invalid test release manifest")
    release = json.loads(release_path.read_text(encoding="utf-8"))
    observed = hashes(original)
    expected = {"schema":1,"source_sha":commit,"files":observed,"revision":revision(observed)}
    if release != expected:
        raise ValueError("source-bound test E2EE artifact mismatch")
    temporary = Path(stack.enter_context(tempfile.TemporaryDirectory()))
    overlay = temporary / "static"
    overlay.mkdir(mode=0o700)
    # Copy only tracked canonical static public files and explicitly named
    # generated test WASM assets; do not copy any arbitrary untracked files.
    prefix = original.relative_to(root)
    tracked = subprocess.check_output(["git","-C",str(root),"ls-files","-z","--",str(prefix)]).decode().split("\0")
    for path in filter(None, tracked):
        source = root / path
        if source.resolve(strict=True) != source or not source.is_file():
            raise ValueError("invalid canonical static file")
        if subprocess.check_output(["git","-C",str(root),"hash-object","--no-filters",path],text=True).strip() != subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD:"+path],text=True).strip():
            raise ValueError("canonical static source differs from exact Git HEAD")
        target = overlay / source.relative_to(original)
        target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(source,target)
    for name in files:
        target = overlay / name
        target.parent.mkdir(parents=True,exist_ok=True)
        shutil.copyfile(original/name,target)
    subprocess.run(["node",str(HERE/"field_trace/generate.mjs"),str(original),str(overlay)],
                   check=True,stdout=sys.stderr,stderr=sys.stderr)
    manifest = json.loads((overlay/"manifest.json").read_text(encoding="utf-8"))
    if manifest["sourceSha"] != commit or not manifest.get("nativeBundleSha256"):
        raise ValueError("exact native diagnostic bundle mandatory")
    native = overlay/"reference_browser_media_installer.js"
    shutil.copyfile(native,overlay/"endpoint-media/reference_browser_media_installer.js")
    native.unlink()
    if hashes(overlay)["endpoint-media/reference_browser_media_installer.js"]["sha256"] != manifest["nativeBundleSha256"]:
        raise ValueError("diagnostic native fixture bundle changed")
    _write_trace_json(directory/"manifest.json",manifest)
    _write_trace_json(directory/"test-assets.json",{"normalRelease":release,"diagnosticNativeSha256":manifest["nativeBundleSha256"]})
    return overlay, directory


def export_fixture_trace(page, directory, side):
    data = page.evaluate("()=>{const t=globalThis.__ucrFieldTrace;if(!t)throw Error('test trace unavailable');t.stop();return t.exportTrace();}")
    _,_,_,analyze,_ = _field_trace_helpers()
    manifest = json.loads((directory/"manifest.json").read_text(encoding="utf-8"))
    # Even failing trials may yield a valid partial trace. Invalid/raw values
    # cannot be persisted; missing evidence fails the independent matrix gate.
    analyze(data,manifest)
    _write_trace_json(directory/f"browser-{side}.json",data)


def register_fixture_export(stack, page, directory, side):
    def on_close(exc_type, exc_value, traceback):
        try:
            export_fixture_trace(page,directory,side)
        except Exception as error:
            print("diagnostic_export_unavailable="+type(error).__name__,file=sys.stderr)
            # Never replace the original media failure with a trace error.
            if exc_type is None:
                raise
        return False
    stack.push(on_close)


def run():
    # Optional long mode delays only the local signalling fixture past the
    # webrtc-ice failed timeout. It does not change application deadlines.
    hold = 32500 if os.getenv("UCR_TEST_LONG_HANDOVER") == "1" else 0
    uplink = os.getenv("UCR_TEST_SILENT_UPLINK") == "1"
    downlink = os.getenv("UCR_TEST_SILENT_DOWNLINK") == "1"
    if uplink and downlink:
        raise ValueError("use one loss direction per run")
    silent = uplink or downlink
    rtt_ms = int(os.getenv("UCR_TEST_RTT_MS", "0"))
    if not 0 <= rtt_ms <= 400:
        raise ValueError("UCR_TEST_RTT_MS must be between 0 and 400")
    passive = silent or os.getenv("UCR_TEST_PASSIVE_HANDOVER") == "1"
    transport = os.getenv("UCR_TEST_BROWSER_RELAY", "tcp")
    lose_sdp = os.getenv("UCR_TEST_LOST_SDP_REPLY") == "1"
    isolate_https = os.getenv("UCR_TEST_HTTPS_ISOLATION") == "1"
    if isolate_https and (transport != "udp" or lose_sdp or os.getenv("UCR_TEST_PASSIVE_HANDOVER") == "1"):
        raise ValueError("use active short UDP handover for independent HTTPS isolation")
    if lose_sdp and transport != "udp":
        raise ValueError("use the short UDP profile for a lost SDP acknowledgement")
    repeat = os.getenv("UCR_TEST_REPEAT_LOSS") == "1" or (uplink and os.getenv("UCR_TEST_REPEAT_UPLINK") == "1")
    loss_pct = int(os.getenv("UCR_TEST_RTP_LOSS_PCT", "0"))
    if loss_pct and (transport != "udp" or isolate_https or lose_sdp or hold or silent or passive or repeat):
        raise ValueError("spaced loss requires the isolated active UDP profile")
    impairment = UdpMediaImpairment(loss_pct, rtt_ms) if loss_pct else None
    changes = handover_changes(transport, hold=hold, silent=silent, rtt_ms=0 if impairment else rtt_ms,
                               passive=passive, repeat=repeat)
    sequence = os.getenv("UCR_TEST_TRACE_NETWORK_SEQUENCE", "")
    sequence_profiles = ()
    sequence_links = {}
    if sequence:
        if (os.getenv("UCR_ENABLE_FIELD_TRACE_TEST") != "1" or not os.getenv("UCR_FIXTURE_FIELD_TRACE_DIR")
                or transport != "udp" or isolate_https or lose_sdp or hold or silent or passive or repeat or impairment or rtt_ms):
            raise ValueError("network sequence requires the otherwise clean, opt-in field-trace UDP fixture")
        changes, sequence_profiles = trace_network_sequence_plan(sequence)
        sequence_links = {(side, index): UdpMediaImpairment(*profile)
                          for side in changes[0] for index, profile in enumerate(sequence_profiles) if profile is not None}
    standby_mode = os.getenv("UCR_TEST_STANDBY_HANDOVER") == "1"
    standby_gap_failure = None
    if standby_mode and (os.getenv("UCR_ENABLE_FIELD_TRACE_TEST") != "1" or not os.getenv("UCR_FIXTURE_FIELD_TRACE_DIR")
                         or transport != "udp" or isolate_https or lose_sdp or hold or silent or passive
                         or repeat or sequence or (rtt_ms and not impairment)):
        raise ValueError("standby probe requires an isolated opt-in active UDP profile")
    # A standby and its active predecessor coexist. Their deterministic loss
    # counters must never be pooled: a healthy replacement could otherwise
    # inherit the old path's loss evidence (or vice versa).
    standby_links = standby_udp_links(loss_pct, rtt_ms) if standby_mode else {}
    relay_sequence = os.getenv("UCR_TEST_TRACE_RELAY_SEQUENCE", "")
    relay_protocol_sequence = ("udp", "tcp", "tls", "udp")
    if relay_sequence:
        if standby_mode:
            raise ValueError("standby probe uses exactly one planned relay retirement")
        if (os.getenv("UCR_ENABLE_FIELD_TRACE_TEST") != "1" or not os.getenv("UCR_FIXTURE_FIELD_TRACE_DIR")
                or transport != "udp" or isolate_https or lose_sdp or hold or silent or passive or repeat
                or impairment or rtt_ms or sequence):
            raise ValueError("relay sequence requires the otherwise clean, opt-in field-trace UDP fixture")
        changes, _ = trace_network_sequence_plan(relay_sequence)
    drops = [threading.Event() for _ in changes]
    with contextlib.ExitStack() as stack:
        server_port, credential = stack.enter_context(relay(0))

        def signal(side, op, payload):
            request = dict(side=side, op=op, payload=payload, port=server_port, credential=credential)
            print(json.dumps(request), flush=True)
            return json.loads(sys.stdin.readline())

        pw = stack.enter_context(sync_playwright())
        executable = shutil.which("chromium") or shutil.which("google-chrome")
        browser_env = dict(os.environ)
        tls = None
        if transport == "tls" or isolate_https or relay_sequence:
            home = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            tls = create_test_tls(home)
            browser_env |= {"HOME": str(home), "XDG_DATA_HOME": str(home / ".local/share"),
                            "XDG_CONFIG_HOME": str(home / ".config")}
        control_outage = threading.Event()
        web, trace_directory = fixture_trace_overlay(stack)
        files = control_handler(web, control_outage) if isolate_https else functools.partial(QuietFiles, directory=str(web))
        server = stack.enter_context(http.server.ThreadingHTTPServer((LOCAL, 0), files))
        if isolate_https:
            web_tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            web_tls.load_cert_chain(tls[0], tls[1])
            server.socket = web_tls.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        stack.callback(server.shutdown)
        browser = pw.chromium.launch(executable_path=executable, headless=True, env=browser_env,
                                     args=["--autoplay-policy=no-user-gesture-required",
                                           "--disable-background-timer-throttling",
                                           "--disable-renderer-backgrounding"])
        stack.callback(browser.close)
        pages = [browser.new_page(), browser.new_page()]
        origin = f"{'https' if isolate_https else 'http'}://{LOCAL}:{server.server_port}"
        script = (HERE / "rtp_turn_handover.js").read_text(encoding="utf-8")
        allocations = [[], []]
        for side, page in enumerate(pages):
            urls = []
            protocols = (list(relay_protocol_sequence) if relay_sequence and side in changes[0]
                         else browser_relay_protocols(transport, 1 + sum(side in pair for pair in changes)))
            for n, protocol in enumerate(protocols):
                allocation = stack.enter_context(contextlib.ExitStack())
                port, password = allocation.enter_context(relay(1 + 4 * side + n, tls if protocol == "tls" else None))
                if (side, n) in sequence_links:
                    port = allocation.enter_context(udp_test_link(port, sequence_links[(side, n)]))
                elif side == 0 and standby_links:
                    port = allocation.enter_context(udp_test_link(port, standby_links[n]))
                elif side == 0 and impairment is not None:
                    port = allocation.enter_context(udp_test_link(port, impairment))
                elif side == 0 and (rtt_ms or (silent and n < len(changes))):
                    drop = drops[n] if silent and n < len(changes) else threading.Event()
                    port = test_link(allocation, port, drop, rtt_ms / 2000, downlink=downlink)
                allocations[side].append(allocation)
                urls.append(dict(urls=browser_turn_url(port, protocol),
                                 username="test", credential=password))
            page.route("**/*", lambda route: route.continue_()
                       if route.request.url.startswith(origin + "/") else route.abort())
            page.goto(origin + "/client.html")
            if trace_directory is not None:
                page.evaluate("()=>{const t=globalThis.__ucrFieldTrace;if(!t)throw Error('test trace not loaded');t.start();}")
                # ExitStack exports even when an actual media gate fails, and
                # does so before the browser and its temporary overlay close.
                register_fixture_export(stack, page, trace_directory, side)
            page.expose_function("signalLocal", signal)
            package = page.evaluate(script, dict(side=side, relays=urls, holdMs=hold, expectedRelays=protocols, loseSdpReply=lose_sdp, isolateHttps=isolate_https, standbyMode=standby_mode))
        welcome = pages[0].evaluate("pack=>handover.invite(pack)", package)
        keys = [page.evaluate("w=>handover.bind(w)", welcome) for page in pages]
        for side, page in enumerate(pages):
            page.evaluate("key=>handover.connect(key)", keys[1 - side])

        histories = {page: SampleHistory() for page in pages}
        for turn, changed in enumerate([(), *changes]):
            active_links = [sequence_links[(side, turn)] for side in changed if (side, turn) in sequence_links]
            if sequence:
                loss_pct, rtt_ms = sequence_profiles[turn] or (0, 0)
                impairment = active_links[0] if active_links else None
            if standby_links:
                impairment = standby_links[turn]
            scenario = ("relay-sequence-" + relay_protocol_sequence[turn] if relay_sequence else
                        "variable-network" if sequence else "fixture-baseline" if not changed else
                        "silent-downlink" if downlink else "silent-uplink" if uplink else
                        "lost-sdp-reply" if lose_sdp else "https-isolation" if isolate_https else "relay-retire")
            if standby_mode and changed:
                probe = pages[0]
                # Actual independent ICE/DTLS/SCTP with current protected
                # capture still rendering through the old physical leg.
                try:
                    probe.wait_for_function("()=>handover.prepareStandby()", timeout=8000)
                    probe.wait_for_function("()=>handover.standbyReady()", timeout=12000)
                except BrowserTimeout:
                    # No candidate, identifier, exception string, or media in
                    # the only failure record admitted by the outer harness.
                    write_failure_evidence("standby_admission_failure=", probe.evaluate("()=>handover.standbyAdmission()"))
                    raise
                print("standby_preflight_ready=true old_capture_retained=true", file=sys.stderr)
            for side, page in enumerate(pages):
                if trace_directory is not None:
                    mark_fixture(page, scenario, "before", turn, loss_pct, rtt_ms, side in changed)
                page.evaluate("async turn=>{handover.beginMeasurement(turn);await handover.stats();}", turn)
            if trace_directory is not None:
                signal(0, "fixture-phase", {"turn": turn, "phase": 0})
            start = time.monotonic()
            # Extra browser clock reads are opt-in and diagnostic only.
            phase_markers = {} if trace_directory is not None and changed else None
            previous_paths = ([histories[page].samples[-1]["path"] if histories[page].samples else None for page in pages]
                              if phase_markers is not None else [])
            if changed:
                if phase_markers is not None:
                    phase_markers["fault_begin"] = browser_clock_marks(pages)
                for side in changed:
                    pages[side].evaluate("handover.switchRelay()")
                    if silent:
                        drops[turn - 1].set()
                    else:
                        allocations[side].pop(0).close()
                if phase_markers is not None:
                    phase_markers["fault_end"] = browser_clock_marks(pages)
                    phase_markers["access_begin"] = phase_markers["fault_begin"]
                    phase_markers["access_end"] = phase_markers["fault_end"]
                if isolate_https:
                    assert_https_code(pages, 204)
                    pages[0].wait_for_timeout(450)  # let already queued frames finish
                    before_gap = [histories[page].poll(page) for page in pages]
                    pages[0].wait_for_timeout(750)
                    after_gap = [histories[page].poll(page) for page in pages]
                    assert_https_code(pages, 204)
                    assert_media_blocked_while_https_live(before_gap, after_gap)
                    if phase_markers is not None:
                        phase_markers["explicit_release"] = True
                        phase_markers["access_begin"] = browser_clock_marks(pages)
                    for side in changed:
                        pages[side].evaluate("handover.allowRtpRecovery()")
                    if phase_markers is not None:
                        phase_markers["access_end"] = browser_clock_marks(pages)
                    print("rtp_blocked_both_directions=true https_during_rtp_fault=204", file=sys.stderr)
                if not passive:
                    pages[0].wait_for_timeout(160)
                    if phase_markers is not None:
                        phase_markers["notify_begin"] = browser_clock_marks(pages)
                    for side in changed:
                        pages[side].evaluate("handover.notify()")
                    if phase_markers is not None:
                        phase_markers["notify_end"] = browser_clock_marks(pages)
                if trace_directory is not None:
                    for side in changed:
                        mark_fixture(pages[side], scenario, "after", turn, loss_pct, rtt_ms, True)
            baseline = None
            verified_route_recovery = None
            traced = -1
            one_way = False
            previous = None
            while True:
                stats = [histories[page].poll(page) for page in pages]
                elapsed = round(1000 * (time.monotonic() - start))
                if silent and changed and elapsed // 1000 > traced:
                    traced = elapsed // 1000
                    if previous is not None:
                        moving, stalled = (1, 0) if downlink else (0, 1)
                        if (stats[moving]["audio"] - previous[moving]["audio"] > 8
                                and stats[stalled]["audio"] - previous[stalled]["audio"] < 4):
                            one_way = True
                    previous = stats
                    if os.getenv("UCR_TEST_TRACE") == "1":
                        print(f"t={traced} sender={stats[0]} received_audio={stats[1]['audio']}", file=sys.stderr)
                if baseline and any(
                    a["path"] != b["path"] or a["attempt"] != b["attempt"]
                    or any(b[k] < a[k] for k in ("played", "painted", "openedAudio"))
                    for a, b in zip(baseline, stats)
                ):
                    baseline = None
                if baseline is None and all(row["ready"] for row in stats):
                    baseline = stats
                if changed:
                    verified_route_recovery=observe_verified_route_recovery(verified_route_recovery,stats)
                continuity_proof = confirmed(stats, turn)
                if elapsed > 15000 + (hold if changed else 0):
                    evidence = recovery_timeout_evidence(
                        stats, baseline, turn, continuity_proof, switched=changed, transport=transport,
                        silent=silent, downlink=downlink, rtt_ms=rtt_ms, elapsed_ms=elapsed, lost_sdp=lose_sdp,
                    )
                    if impairment is not None:
                        evidence.update(loss_pct=loss_pct, udp_at_failure=impairment.snapshot(),
                                        udp_rtp_by_payload_since_start=impairment.effective_loss_by_payload())
                    if trace_directory is not None:
                        signal(0, "fixture-phase", {"turn": turn, "phase": 2})
                    # First preserve the unchanged failure-tail trace. Stop
                    # its clocks before the separate A/B playback experiment,
                    # so a diagnostic rebind cannot contaminate the QoE trace.
                    if trace_directory is not None and standby_links:
                        observe_failed_call_tail(pages, trace_directory, turn, loss_pct, rtt_ms, changed)
                        for page in pages:
                            try:
                                page.evaluate("globalThis.__ucrFieldTrace.stop()")
                            except Exception:
                                pass
                        for endpoint, page in enumerate(pages):
                            try:
                                evidence["directions"][endpoint]["audio_output_probe"] = page.evaluate(
                                    "handover.diagnoseAudioOutputAfterFailure()")
                            except Exception:
                                evidence["directions"][endpoint]["audio_output_probe"] = None
                        write_failure_evidence("media_recovery_timeout=", evidence)
                    else:
                        write_failure_evidence("media_recovery_timeout=", evidence)
                        observe_failed_call_tail(pages, trace_directory, turn, loss_pct, rtt_ms, changed)
                    summary = [{key: value for key, value in row.items() if key != "samples"}
                               for row in stats]
                    raise TimeoutError(
                        f"protected media did not recover: transport={transport} "
                        f"turn={turn} changed={changed} lost_sdp={lose_sdp} "
                        f"continuity={continuity_proof} stats={summary}"
                    )
                if baseline and all(map(flowing, baseline, stats)) and all_continuous(continuity_proof):
                    if silent and changed and not (one_way and stats[0]["uplinkRequests"] == (turn if uplink else 0)):
                        raise AssertionError("silent one-way outage or automatic recovery not observed")
                    if lose_sdp and changed and stats[0]["answerRetries"] != 1:
                        raise AssertionError("answer acknowledgement loss or exact retry not observed")
                    selected = [row["relayProtocol"] for row in stats]
                    if relay_sequence:
                        expected = [relay_protocol_sequence[turn] if side in changes[0] else "udp" for side in range(2)]
                        if selected != expected:
                            raise AssertionError("diagnostic transport sequence did not select the expected relay protocols")
                    if changed:
                        for endpoint, row in enumerate(stats):
                            print("transition_stages=" + json.dumps(dict(
                                turn=turn, endpoint=endpoint, stages=transition_stages(row, turn)
                            ), separators=(",", ":"), allow_nan=False), file=sys.stderr)
                    print(f"switched={list(changed)} relay_transport={transport} selected_relay={selected} passive={passive} silent={silent} downlink={downlink} "
                          f"hold_ms={hold if changed else 0} "
                          f"rtt_added_ms={rtt_ms} confirmed_av_ms={elapsed} "
                          f"direction_proof={json.dumps(continuity_proof)} "
                          f"transition_observed={json.dumps([observed_transition_gaps(row, turn) for row in stats])}",
                          file=sys.stderr)
                    if standby_mode and changed:
                        if pages[0].evaluate("handover.standbyPromotionCount()") != 1:
                            raise AssertionError("exact browser standby was not promoted")
                        gaps = [observed_transition_gaps(row, turn) for row in stats]
                        print("standby_transition="+json.dumps(gaps),file=sys.stderr)
                        if any(gap is None or gap["observed_audio_gap_ms"] >= 500 or
                               gap["observed_camera_gap_ms"] >= 500 for gap in gaps):
                            # Keep collecting current receipt, steady playout and quiet-source
                            # proof after a missed transition target. The gap remains a hard
                            # failure at fixture exit, never hidden by later continuity.
                            standby_gap_failure = gaps
                    if changed:
                        print("verified_route_recovery="+json.dumps(verified_route_recovery_result(verified_route_recovery)),
                              file=sys.stderr)
                        if phase_markers is not None:
                            # Silent/held paths have no observed alternative-availability boundary.
                            phase = None if silent or hold else recovery_phase_bounds(
                                phase_markers, verified_route_recovery, stats, turn, changed, previous_paths)
                            print("recovery_phase_bounds="+json.dumps(phase, allow_nan=False), file=sys.stderr)
                    if trace_directory is not None:
                        for side, page in enumerate(pages):
                            mark_fixture(page, scenario, "verified", turn, loss_pct, rtt_ms, side in changed)
                    break
                pages[0].wait_for_timeout(60)
            # Observe the entire stable period continuously on both sides.
            # A large buffer jump must not hide a preceding freeze.
            observe_ms = 6000 if changed else 1600
            https_window = isolate_https and not changed
            if https_window:
                assert_https_code(pages, 204)
                before_https = [histories[page].poll(page) for page in pages]
                if trace_directory is not None:
                    for page in pages:
                        mark_fixture(page, "https-down", "before", turn, affected=True)
                control_outage.set()
                assert_https_code(pages, 503)
                if trace_directory is not None:
                    for page in pages:
                        mark_fixture(page, "https-down", "after", turn, affected=True)
            impairment_baseline = [histories[page].poll(page) for page in pages] if impairment else None
            impairment_counts = impairment.snapshot() if impairment is not None else None
            impairment_payloads = impairment.snapshot_by_payload() if impairment is not None else None
            sequence_counts = {link: link.snapshot() for link in active_links}
            sfu_before = signal(0, "fixture-counters", {}) if impairment is not None else None
            after = [histories[page].poll(page) for page in pages]
            stable_start = [row["samples"][-1]["t"] for row in after]
            if trace_directory is not None:
                signal(0, "fixture-phase", {"turn": turn, "phase": 1})
            observed_at = time.monotonic()
            maxima = [{"audio_gap_ms": 0, "camera_gap_ms": 0} for _ in pages]
            while (time.monotonic() - observed_at) * 1000 < observe_ms:
                pages[0].wait_for_timeout(200)
                after = [histories[page].poll(page) for page in pages]
                measured = confirmed(after, turn)
                if not all_continuous(measured):
                    if trace_directory is not None:
                        signal(0, "fixture-phase", {"turn": turn, "phase": 2})
                    # Snapshot browser counters for both transports before peers close.
                    evidence = continuity_failure_evidence(
                        after, turn, measured, switched=changed, transport=transport,
                        silent=silent, downlink=downlink, rtt_ms=rtt_ms,
                    )
                    if impairment is not None:
                        evidence.update(loss_pct=loss_pct, udp_before=impairment_counts,
                                        udp_at_failure=impairment.snapshot(),
                                        udp_rtp_by_payload_since_start=impairment.effective_loss_by_payload(),
                                        udp_rtp_by_payload_since_baseline=impairment.effective_loss_by_payload(impairment_payloads))
                    evidence["sfu_before"] = sfu_before
                    evidence["sfu_at_failure"] = signal(0, "fixture-counters", {})
                    write_failure_evidence("udp_camera_failure=" if impairment is not None else "media_continuity_failure=", evidence)
                    observe_failed_call_tail(pages, trace_directory, turn, loss_pct, rtt_ms, changed)
                    raise AssertionError(f"media stalled during continuity observation: {measured}")
                for maximum, result in zip(maxima, measured):
                    for stream in maximum:
                        maximum[stream] = max(maximum[stream], result[stream])
            if https_window:
                assert_https_code(pages, 503)
                assert_media_during_https_fault(before_https, after)
                if trace_directory is not None:
                    for page in pages:
                        mark_fixture(page, "https-up", "before", turn, affected=True)
                control_outage.clear()
                assert_https_code(pages, 204)
                if trace_directory is not None:
                    for page in pages:
                        mark_fixture(page, "https-up", "after", turn, affected=True)
                print("https_outage=503 https_recovered=204 av_same_path_both_directions=true", file=sys.stderr)
            print(f"post_recovery_av_ms={observe_ms} direction_maxima={json.dumps(maxima)}", file=sys.stderr)
            frame_intervals = [stable_frame_intervals(row, start, turn)
                               for row,start in zip(after,stable_start,strict=True)]
            print(f"stable_render_intervals={json.dumps(frame_intervals)}", file=sys.stderr)
            audio_intervals=[stable_audio_progress_intervals(row,start,turn)
                             for row,start in zip(after,stable_start,strict=True)]
            print(f"stable_audio_progress_intervals={json.dumps(audio_intervals)}",file=sys.stderr)
            if impairment_baseline is not None:
                values = [receive_concealment(old, new) for old, new in zip(impairment_baseline, after, strict=True)]
                print(f"udp_receiver_trial={turn} active_concealment={json.dumps(values)}", file=sys.stderr)
            if impairment is not None:
                print(f"udp_rtp_by_payload trial={turn} " + json.dumps(
                    impairment.effective_loss_by_payload(impairment_payloads)), file=sys.stderr)
            if standby_links:
                print("standby_link_evidence=" + json.dumps(dict(
                    turn=turn, endpoint=0, **impairment.evidence(impairment_counts))), file=sys.stderr)
            if impairment is not None and changed:
                print(f"udp_link_evidence={json.dumps(impairment.evidence(impairment_counts))}", file=sys.stderr)
            if sequence:
                for side in changed:
                    link = sequence_links.get((side, turn))
                    if link is not None:
                        mark = link.evidence(sequence_counts[link])
                        print("variable_udp_link_evidence=" + json.dumps(dict(turn=turn, endpoint=side, **mark)), file=sys.stderr)
        # No successful same-build fixture may silently exercise only legacy
        # receipt semantics. Verify actual browser DataChannel delivery on the
        # recovered path *after* continuity measurement, without extending it.
        proof = [dict(version=row.get("receiptVersion"), lane=row.get("receiptLane"), age_ms=row.get("receiptAgeMs"),
                      negotiation=row.get("receiptNegotiation")) for row in after]
        print(f"receipt_dispatch_proof={json.dumps(proof)}", file=sys.stderr)
        assert_current_receipt_dispatch(proof, expected_version=9)
        if passive and hold >= 30_000 and any(row["lane"] != "audio" for row in proof):
            raise AssertionError(f"unordered receipt lane not proved after long path outage: {proof}")
        # A real, clean UDP call with one quiet (but still live) microphone
        # must keep the actual RTP cadence and both rendered cameras. This
        # separate observation never replaces the spoken-tone handover proof.
        if transport == "udp" and not (sequence or relay_sequence or loss_pct or rtt_ms or silent or lose_sdp or isolate_https or passive or repeat):
            if trace_directory is not None:
                mark_fixture(pages[0], "quiet-source", "before", turn, affected=True)
            pages[0].evaluate("handover.quietSource(true)")
            if trace_directory is not None:
                mark_fixture(pages[0], "quiet-source", "after", turn, affected=True)
            pages[0].wait_for_timeout(1200)
            before = [histories[page].poll(page) for page in pages]
            quiet_start = [r["samples"][-1]["t"] for r in before]
            pages[0].wait_for_timeout(3300)
            after_quiet = [histories[page].poll(page) for page in pages]
            results = [quiet_media_continuity([x for x in r["samples"] if x["t"] >= t])
                       for r, t in zip(after_quiet, quiet_start, strict=True)]
            print("quiet_source_continuity=" + json.dumps(results), file=sys.stderr)
            if not all(r and r["passed"] for r in results):
                raise AssertionError(f"quiet microphone lost RTP cadence or video: {results}")
        for page in pages:
            if trace_directory is not None:
                page.evaluate("globalThis.__ucrFieldTrace.stop()")
            page.evaluate("handover.close()")
        if standby_gap_failure is not None:
            write_failure_evidence("standby_transition_limit=", {"limit_ms_exclusive": 500, "directions": standby_gap_failure})
            raise AssertionError(f"standby did not meet <500ms actual media gap: {standby_gap_failure}")


if __name__ == "__main__":
    run()
