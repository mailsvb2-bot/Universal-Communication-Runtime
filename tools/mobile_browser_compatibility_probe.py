#!/usr/bin/env python3
"""Serve the reference client and collect fail-closed mobile browser evidence."""

from __future__ import annotations

import argparse
import functools
import http.server
import json
from pathlib import Path
import sys
import socketserver
import threading
import time
from typing import Any


ROOT = Path(__file__).resolve().parents[1]
CLIENT_ROOT = ROOT / "crates" / "ucr-realtime-web" / "static"
MAX_RESULT_BYTES = 1024 * 1024


class ProbeServer(http.server.ThreadingHTTPServer):
    # Mobile Safari may retain an HTTP keep-alive connection while the
    # simulator is being torn down. Never let idle handler threads prevent
    # an already validated probe process from exiting.
    daemon_threads = True
    block_on_close = False
    def server_bind(self) -> None:
        # HTTPServer.server_bind resolves the local address through getfqdn.
        # This collector only binds numeric addresses; DNS is unnecessary
        # and can stall startup on hosted macOS before HTTP is available.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def __init__(
        self,
        server_address: tuple[str, int],
        handler: type[http.server.BaseHTTPRequestHandler],
        expected_browser: str,
        *, armed: bool = True,
    ) -> None:
        super().__init__(server_address, handler)
        self.expected_browser = expected_browser
        self.result_lock = threading.Lock()
        self.deferred_arm = not armed
        self.armed = armed
        self.result_event = threading.Event()
        self.result_payload: dict[str, Any] | None = None


class ProbeHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, _format: str, *_args: object) -> None:
        if self.path != "/__mobile_probe_ready":
            super().log_message(_format, *_args)

    def do_GET(self) -> None:  # noqa: N802
        if self.path != "/__mobile_probe_ready":
            super().do_GET()
            return
        server = self.server
        body = b"ucr-mobile-probe-ready"
        if isinstance(server, ProbeServer) and server.deferred_arm and server.armed:
            body += b":armed"
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802 - stdlib HTTP handler contract
        if self.path != "/__mobile_probe_result":
            self.send_error(404)
            return
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_error(400)
            return
        if length <= 0 or length > MAX_RESULT_BYTES:
            self.send_error(413)
            return
        try:
            payload = json.loads(self.rfile.read(length))
        except (json.JSONDecodeError, UnicodeDecodeError):
            self.send_error(400)
            return
        server = self.server
        if not isinstance(server, ProbeServer):
            self.send_error(500)
            return
        if not isinstance(payload, dict):
            self.send_error(400)
            return
        if payload.get("browser_requested") != server.expected_browser:
            self.send_error(409)
            return
        with server.result_lock:
            accepted = server.armed and server.result_payload is None
            if accepted:
                server.result_payload = payload
                server.result_event.set()
        if not accepted:
            self.send_error(409)
            return
        self.send_response(204)
        self.send_header("Cache-Control", "no-store")
        self.end_headers()


def evidence_kind(browser: str) -> str:
    if browser == "android-chrome":
        return "real-android-emulator-chrome-self-probe"
    if browser == "ios-safari":
        return "real-ios-simulator-safari-self-probe"
    raise AssertionError(browser)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--browser",
        choices=["android-chrome", "ios-safari"],
        required=True,
    )
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--timeout-seconds", type=int, default=240)
    parser.add_argument("--arm-on-stdin", action="store_true",
                        help="Serve before boot; start evidence deadline on parent ARM")
    args = parser.parse_args()
    if args.timeout_seconds <= 0:
        parser.error("--timeout-seconds must be positive")

    handler = functools.partial(ProbeHandler, directory=str(CLIENT_ROOT))
    server = ProbeServer(("127.0.0.1" if args.browser == "ios-safari" else "0.0.0.0", args.port), handler, args.browser, armed=not args.arm_on_stdin)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    try:
        if args.arm_on_stdin:
            if sys.stdin.readline() != "ARM\n":
                raise RuntimeError("mobile probe owner closed without arming")
            with server.result_lock:
                server.armed = True
        started_at = time.monotonic()
        if not server.result_event.wait(args.timeout_seconds):
            raise RuntimeError(
                f"timed out waiting for {args.browser} mobile browser evidence"
            )
        payload = server.result_payload
        if payload is None:
            raise RuntimeError("mobile browser probe signalled without evidence")
        envelope = {
            "schema": "ucr.mobile-browser-compatibility.v1",
            "browser_requested": args.browser,
            "evidence_kind": evidence_kind(args.browser),
            "reference_page": "crates/ucr-realtime-web/static/client.html",
            "probe": payload,
            "elapsed_seconds": round(time.monotonic() - started_at, 3),
            "passed": payload.get("passed") is True,
            "notes": {
                "simulator_or_emulator_backed": True,
                "desktop_user_agent_emulation": False,
                "media_permission_prompt_exercised": False,
                "conference_network_join_exercised": False,
                "generated_endpoint_wasm_exercised": True,
                "indexeddb_round_trip_exercised": True,
            },
        }
        args.output.parent.mkdir(parents=True, exist_ok=True)
        temporary = args.output.with_name(args.output.name + ".tmp")
        temporary.write_text(
            json.dumps(envelope, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        temporary.replace(args.output)
        if not envelope["passed"]:
            raise RuntimeError(
                f"{args.browser} failed mobile browser checks: "
                f"{payload.get('failures', [])!r}"
            )
        print(json.dumps(envelope, sort_keys=True))
        return 0
    finally:
        server.shutdown()
        server.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
