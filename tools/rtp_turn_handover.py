"""Local child of the ignored ucr-webrtc test. Stdout is private signalling."""

from collections import deque
import contextlib
import functools
import http.server
import json
import os
from pathlib import Path
import secrets
import select
import shutil
import socket
import socketserver
import subprocess
import sys
import tempfile
import threading
import time

from playwright.sync_api import sync_playwright

HERE = Path(__file__).resolve().parent
WEB = HERE.parent / "crates/ucr-realtime-web/static"
LOCAL = "127.0.0.1"


@contextlib.contextmanager
def relay(index):
    """Each allocation lives only on loopback with a single-use test password."""
    with tempfile.TemporaryDirectory() as tmp:
        secret = secrets.token_urlsafe(24)
        with socket.socket() as sock:
            sock.bind((LOCAL, 0))
            port = sock.getsockname()[1]
        config = Path(tmp) / "turn.conf"
        low = 46000 + index * 64
        config.write_text("\n".join([
            f"listening-ip={LOCAL}", f"relay-ip={LOCAL}", f"listening-port={port}",
            f"min-port={low}", f"max-port={low + 63}", "no-cli", "no-dtls", "no-tls",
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
                    with socket.create_connection((LOCAL, port), timeout=.1):
                        break
                except OSError:
                    if proc.poll() is not None or time.monotonic() > limit:
                        raise RuntimeError("local coturn did not start") from None
                    time.sleep(.05)
            yield port, secret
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
    return (current and after["played"] - before["played"] >= 12000
            and after["energy"] > before["energy"]
            and all(after[key] - before[key] >= 3 for key in ("decoded", "painted", "video", "openedVideo"))
            and all(after[key] - before[key] >= 8 for key in ("audio", "openedAudio")))



class ContinuousMedia:
    """Conservative sampled evidence; missing or delayed samples reset the window."""
    def __init__(self):
        self.previous = None
        self.since = None
        self.origin = None

    def observe(self, now, rows):
        valid = len(rows) == 2 and all(r.get("ready") for r in rows)
        previous = self.previous
        self.previous = (now, rows) if valid else None
        if not valid or previous is None:
            self.since = self.origin = None
            return False
        then, before = previous
        dt = now - then
        keys = ("played", "painted", "decoded", "audio", "video", "openedAudio", "openedVideo", "energy")
        if not 0 < dt <= .35 or any(
            any(b.get(k) is None or a.get(k) is None or b[k] < a[k] for k in keys)
            or b["played"] - a["played"] < 48000 * dt * .65
            or b["painted"] <= a["painted"]
            or b["energy"] <= a["energy"]
            for a, b in zip(before, rows)
        ):
            self.since = self.origin = None
            return False
        if self.since is None:
            self.since, self.origin = then, before
        return now - self.since >= 1 and all(map(flowing, self.origin, rows))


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
    changes = [(0, 1)] if hold else [(0,), (1,), (0, 1)]
    if silent:
        repeat = os.getenv("UCR_TEST_REPEAT_LOSS") == "1" or (uplink and os.getenv("UCR_TEST_REPEAT_UPLINK") == "1")
        changes = [(0,), (0,)] if repeat else [(0,)]
    drops = [threading.Event() for _ in changes]
    with contextlib.ExitStack() as stack:
        server_port, credential = stack.enter_context(relay(0))

        def signal(side, op, payload):
            request = dict(side=side, op=op, payload=payload, port=server_port, credential=credential)
            print(json.dumps(request), flush=True)
            return json.loads(sys.stdin.readline())

        files = functools.partial(QuietFiles, directory=str(WEB))
        server = stack.enter_context(http.server.ThreadingHTTPServer((LOCAL, 0), files))
        threading.Thread(target=server.serve_forever, daemon=True).start()
        stack.callback(server.shutdown)
        pw = stack.enter_context(sync_playwright())
        executable = shutil.which("chromium") or shutil.which("google-chrome")
        browser = pw.chromium.launch(executable_path=executable, headless=True,
                                     args=["--autoplay-policy=no-user-gesture-required",
                                           "--disable-background-timer-throttling",
                                           "--disable-renderer-backgrounding"])
        stack.callback(browser.close)
        pages = [browser.new_page(), browser.new_page()]
        origin = f"http://{LOCAL}:{server.server_port}"
        script = (HERE / "rtp_turn_handover.js").read_text(encoding="utf-8")
        allocations = [[], []]
        for side, page in enumerate(pages):
            urls = []
            for n in range(1 + sum(side in pair for pair in changes)):
                allocation = stack.enter_context(contextlib.ExitStack())
                port, password = allocation.enter_context(relay(1 + 4 * side + n))
                if side == 0 and (rtt_ms or (silent and n < len(changes))):
                    drop = drops[n] if silent and n < len(changes) else threading.Event()
                    port = test_link(allocation, port, drop, rtt_ms / 2000, downlink=downlink)
                allocations[side].append(allocation)
                urls.append(dict(urls=f"turn:{LOCAL}:{port}?transport=tcp",
                                 username="test", credential=password))
            page.route("**/*", lambda route: route.continue_()
                       if route.request.url.startswith(origin + "/") else route.abort())
            page.goto(origin + "/client.html")
            page.expose_function("signalLocal", signal)
            package = page.evaluate(script, dict(side=side, relays=urls, holdMs=hold))
        welcome = pages[0].evaluate("pack=>handover.invite(pack)", package)
        keys = [page.evaluate("w=>handover.bind(w)", welcome) for page in pages]
        for side, page in enumerate(pages):
            page.evaluate("key=>handover.connect(key)", keys[1 - side])

        for turn, changed in enumerate([(), *changes]):
            start = time.monotonic()
            if changed:
                for side in changed:
                    pages[side].evaluate("handover.switchRelay()")
                    if silent:
                        drops[turn - 1].set()
                    else:
                        allocations[side].pop(0).close()
                if not passive:
                    pages[0].wait_for_timeout(160)
                    for side in changed:
                        pages[side].evaluate("handover.notify()")
            baseline = None
            continuity = ContinuousMedia()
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
                if baseline is None and all(row["ready"] for row in stats):
                    baseline = stats
                if elapsed > 15000 + (hold if changed else 0):
                    raise TimeoutError(f"protected media did not recover: {stats}")
                if continuity.observe(time.monotonic(), stats):
                    if silent and changed and not (one_way and stats[0]["uplinkRequests"] == (turn if uplink else 0)):
                        raise AssertionError("silent one-way outage or automatic recovery not observed")
                    print(f"switched={list(changed)} passive={passive} silent={silent} downlink={downlink} "
                          f"hold_ms={hold if changed else 0} "
                          f"rtt_added_ms={rtt_ms} confirmed_av_ms={elapsed}", file=sys.stderr)
                    break
                pages[0].wait_for_timeout(120)
            if silent and changed:
                # The first RR after this transition can still count the
                # old outage. Catch a second, self-inflicted video freeze.
                for _ in range(5):
                    pages[0].wait_for_timeout(1200)
                    after = [page.evaluate("handover.stats()") for page in pages]
                    if os.getenv("UCR_TEST_TRACE") == "1":
                        print(f"stable sender={after[0]} remote={after[1]}", file=sys.stderr)
                    if not all(flowing(a, b, monitoring=True) for a, b in zip(stats, after)):
                        raise AssertionError(f"media stalled again after recovery: {after}")
                    stats = after
                print("post_recovery_av_ms=6000", file=sys.stderr)
            else:
                pages[0].wait_for_timeout(8000 if silent else 1600)
        for page in pages:
            page.evaluate("handover.close()")


if __name__ == "__main__":
    run()
