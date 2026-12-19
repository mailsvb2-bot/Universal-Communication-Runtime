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

from playwright.sync_api import sync_playwright

HERE = Path(__file__).resolve().parent
WEB = HERE.parent / "crates/ucr-realtime-web/static"
LOCAL = "127.0.0.1"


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
                except OSError:
                    if proc.poll() is not None or time.monotonic() > limit:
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
                        while pending and pending[0][0] <= time.monotonic():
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
    a_gap, v_gap = bounded_gaps(rows)
    ratio = (rows[-1]["played"] - rows[0]["played"]) / (48 * duration)
    opened = rows[-1]["openedAudio"] - rows[0]["openedAudio"]
    return dict(audio_gap_ms=a_gap, camera_gap_ms=v_gap, audio_playout_ratio=ratio,
                duration_ms=duration, passed=a_gap <= 350 and v_gap <= 500 and ratio >= .8 and opened >= 8)


def bounded_gaps(rows):
    last_audio = last_video = rows[0]["t"]
    a_gap = v_gap = 0
    for before, after in zip(rows, rows[1:]):
        if after["played"] > before["played"] and after["energy"] > before["energy"]:
            a_gap = max(a_gap, after["t"] - last_audio)
            last_audio = after["t"]
        if after["camera"] > before["camera"]:
            v_gap = max(v_gap, after["t"] - last_video)
            last_video = after["t"]
    a_gap = max(a_gap, rows[-1]["t"] - last_audio)
    v_gap = max(v_gap, rows[-1]["t"] - last_video)
    return a_gap, v_gap


def observed_transition_gaps(row, attempt):
    rows = [r for r in row.get("samples", []) if r.get("attempt") == attempt]
    if len(rows) < 2 or any(not 0 < b["t"] - a["t"] <= 230 for a, b in zip(rows, rows[1:])):
        return None
    audio, camera = bounded_gaps(rows)
    return dict(observed_audio_gap_ms=round(audio), observed_camera_gap_ms=round(camera))



def confirmed(rows, attempt):
    return [continuity(row.get("samples", []), attempt, row.get("path")) for row in rows]


def all_continuous(results):
    return len(results) == 2 and all(r is not None and r["passed"] for r in results)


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
    changes = handover_changes(transport, hold=hold, silent=silent, rtt_ms=rtt_ms,
                               passive=passive, repeat=repeat)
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
        if transport == "tls" or isolate_https:
            home = Path(stack.enter_context(tempfile.TemporaryDirectory()))
            tls = create_test_tls(home)
            browser_env |= {"HOME": str(home), "XDG_DATA_HOME": str(home / ".local/share"),
                            "XDG_CONFIG_HOME": str(home / ".config")}
        control_outage = threading.Event()
        files = control_handler(WEB, control_outage) if isolate_https else functools.partial(QuietFiles, directory=str(WEB))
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
            protocols = browser_relay_protocols(transport, 1 + sum(side in pair for pair in changes))
            for n, protocol in enumerate(protocols):
                allocation = stack.enter_context(contextlib.ExitStack())
                port, password = allocation.enter_context(relay(1 + 4 * side + n, tls if protocol == "tls" else None))
                if side == 0 and (rtt_ms or (silent and n < len(changes))):
                    drop = drops[n] if silent and n < len(changes) else threading.Event()
                    port = test_link(allocation, port, drop, rtt_ms / 2000, downlink=downlink)
                allocations[side].append(allocation)
                urls.append(dict(urls=browser_turn_url(port, protocol),
                                 username="test", credential=password))
            page.route("**/*", lambda route: route.continue_()
                       if route.request.url.startswith(origin + "/") else route.abort())
            page.goto(origin + "/client.html")
            page.expose_function("signalLocal", signal)
            package = page.evaluate(script, dict(side=side, relays=urls, holdMs=hold, expectedRelays=protocols, loseSdpReply=lose_sdp, isolateHttps=isolate_https))
        welcome = pages[0].evaluate("pack=>handover.invite(pack)", package)
        keys = [page.evaluate("w=>handover.bind(w)", welcome) for page in pages]
        for side, page in enumerate(pages):
            page.evaluate("key=>handover.connect(key)", keys[1 - side])

        for turn, changed in enumerate([(), *changes]):
            for page in pages:
                page.evaluate("async turn=>{handover.beginMeasurement(turn);await handover.stats();}", turn)
            start = time.monotonic()
            if changed:
                for side in changed:
                    pages[side].evaluate("handover.switchRelay()")
                    if silent:
                        drops[turn - 1].set()
                    else:
                        allocations[side].pop(0).close()
                if isolate_https:
                    assert_https_code(pages, 204)
                    pages[0].wait_for_timeout(450)  # let already queued frames finish
                    before_gap = [page.evaluate("handover.stats()") for page in pages]
                    pages[0].wait_for_timeout(750)
                    after_gap = [page.evaluate("handover.stats()") for page in pages]
                    assert_https_code(pages, 204)
                    assert_media_blocked_while_https_live(before_gap, after_gap)
                    for side in changed:
                        pages[side].evaluate("handover.allowRtpRecovery()")
                    print("rtp_blocked_both_directions=true https_during_rtp_fault=204", file=sys.stderr)
                if not passive:
                    pages[0].wait_for_timeout(160)
                    for side in changed:
                        pages[side].evaluate("handover.notify()")
            baseline = None
            traced = -1
            one_way = False
            previous = None
            while True:
                stats = [page.evaluate("handover.stats()") for page in pages]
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
                if elapsed > 15000 + (hold if changed else 0):
                    summary = [{key: value for key, value in row.items() if key != "samples"}
                               for row in stats]
                    raise TimeoutError(
                        f"protected media did not recover: transport={transport} "
                        f"turn={turn} changed={changed} lost_sdp={lose_sdp} "
                        f"continuity={confirmed(stats, turn)} stats={summary}"
                    )
                continuity_proof = confirmed(stats, turn)
                if baseline and all(map(flowing, baseline, stats)) and all_continuous(continuity_proof):
                    if silent and changed and not (one_way and stats[0]["uplinkRequests"] == (turn if uplink else 0)):
                        raise AssertionError("silent one-way outage or automatic recovery not observed")
                    if lose_sdp and changed and stats[0]["answerRetries"] != 1:
                        raise AssertionError("answer acknowledgement loss or exact retry not observed")
                    selected = [row["relayProtocol"] for row in stats]
                    print(f"switched={list(changed)} relay_transport={transport} selected_relay={selected} passive={passive} silent={silent} downlink={downlink} "
                          f"hold_ms={hold if changed else 0} "
                          f"rtt_added_ms={rtt_ms} confirmed_av_ms={elapsed} "
                          f"direction_proof={json.dumps(continuity_proof)} "
                          f"transition_observed={json.dumps([observed_transition_gaps(row, turn) for row in stats])}",
                          file=sys.stderr)
                    break
                pages[0].wait_for_timeout(60)
            # Observe the entire stable period continuously on both sides.
            # A large buffer jump must not hide a preceding freeze.
            observe_ms = 6000 if changed else 1600
            https_window = isolate_https and not changed
            if https_window:
                assert_https_code(pages, 204)
                before_https = [page.evaluate("handover.stats()") for page in pages]
                control_outage.set()
                assert_https_code(pages, 503)
            observed_at = time.monotonic()
            maxima = [{"audio_gap_ms": 0, "camera_gap_ms": 0} for _ in pages]
            while (time.monotonic() - observed_at) * 1000 < observe_ms:
                pages[0].wait_for_timeout(200)
                after = [page.evaluate("handover.stats()") for page in pages]
                measured = confirmed(after, turn)
                if not all_continuous(measured):
                    raise AssertionError(f"media stalled again after recovery: {measured}")
                for maximum, result in zip(maxima, measured):
                    for stream in maximum:
                        maximum[stream] = max(maximum[stream], result[stream])
            if https_window:
                assert_https_code(pages, 503)
                assert_media_during_https_fault(before_https, after)
                control_outage.clear()
                assert_https_code(pages, 204)
                print("https_outage=503 https_recovered=204 av_same_path_both_directions=true", file=sys.stderr)
            print(f"post_recovery_av_ms={observe_ms} direction_maxima={json.dumps(maxima)}", file=sys.stderr)
        for page in pages:
            page.evaluate("handover.close()")


if __name__ == "__main__":
    run()
