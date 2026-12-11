#!/usr/bin/env python3
"""Live tests for tools/ucr_doctor.py against a throw-away local coturn.

Skipped unless `turnserver` and `openssl` are on PATH. Everything runs on
127.0.0.1 with high ports and a temporary test CA; nothing outside the temp
directory is touched. Set UCR_DOCTOR_LOG_DIR to keep each scenario's report.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import secrets
import shutil
import socket
import ssl
import string
import subprocess
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ucr_doctor as d  # noqa: E402

HAVE = shutil.which("turnserver") and shutil.which("openssl")
HOST = "turn.test"


def free_port(kind=socket.SOCK_STREAM) -> int:
    while True:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as t, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as u:
            t.bind(("127.0.0.1", 0))
            p = t.getsockname()[1]
            try:
                u.bind(("127.0.0.1", p))
            except OSError:
                continue
            return p


def wait_port(port: int, timeout=6.0) -> None:
    end = time.time() + timeout
    while time.time() < end:
        with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", port), 0.3):
            return
        time.sleep(0.1)
    raise RuntimeError(f"port {port} did not open")


def sh(*args, cwd):
    subprocess.run(args, cwd=cwd, check=True, capture_output=True)


@unittest.skipUnless(HAVE, "turnserver/openssl not installed")
class LiveCoturn(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.dir = tempfile.mkdtemp(prefix="ucr-doctor-live-")
        w = cls.dir
        sh("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "60", "-subj", "/CN=ucr-doctor test CA",
           "-keyout", "ca.key", "-out", "ca.pem", "-addext", "basicConstraints=critical,CA:TRUE",
           "-addext", "keyUsage=critical,keyCertSign,cRLSign", cwd=w)
        sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", "/CN=ucr-doctor test int", "-keyout", "int.key", "-out", "int.csr", cwd=w)
        with open(os.path.join(w, "int.ext"), "w") as fh:
            fh.write("basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n")
        sh("openssl", "x509", "-req", "-in", "int.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial", "-days", "60",
           "-extfile", "int.ext", "-out", "int.pem", cwd=w)
        sh("openssl", "req", "-newkey", "rsa:2048", "-nodes", "-subj", f"/CN={HOST}", "-keyout", "leaf.key", "-out", "leaf.csr", cwd=w)
        with open(os.path.join(w, "leaf.ext"), "w") as fh:
            fh.write(f"subjectAltName=DNS:{HOST}\nextendedKeyUsage=serverAuth\n")
        sh("openssl", "x509", "-req", "-in", "leaf.csr", "-CA", "int.pem", "-CAkey", "int.key", "-CAcreateserial", "-days", "30",
           "-extfile", "leaf.ext", "-out", "leaf.pem", cwd=w)
        with open(os.path.join(w, "fullchain.pem"), "w") as fh:
            fh.write(open(os.path.join(w, "leaf.pem")).read() + open(os.path.join(w, "int.pem")).read())
        alphabet = string.ascii_letters + string.digits
        cls.secret = "".join(secrets.choice(alphabet) for _ in range(32))
        cls.procs = []

    @classmethod
    def tearDownClass(cls):
        for p in cls.procs:
            with contextlib.suppress(Exception):
                p.terminate()
                p.wait(5)
        shutil.rmtree(cls.dir, ignore_errors=True)

    # --- helpers -----------------------------------------------------------------
    def coturn(self, name, *, plain, tls, cert=True, chain="fullchain.pem", secret=None, extra=""):
        w = self.dir
        relay = free_port()
        conf = os.path.join(w, f"{name}.conf")
        lines = [
            "listening-ip=127.0.0.1", "relay-ip=127.0.0.1", f"listening-port={plain}", f"tls-listening-port={tls}",
            f"min-port={40000 + relay % 20000}", f"max-port={40000 + relay % 20000 + 250}",
            "fingerprint", "use-auth-secret", f"static-auth-secret={secret or self.secret}", f"realm={HOST}",
            "allow-loopback-peers", "no-cli", "no-dtls", "simple-log", f"log-file={w}/{name}.log", f"pidfile={w}/{name}.pid",
        ]
        if cert:
            lines += [f"cert={w}/{chain}", f"pkey={w}/leaf.key"]
        lines += [x for x in extra.splitlines() if x]
        with open(conf, "w") as fh:
            fh.write("\n".join(lines) + "\n")
        os.chmod(conf, 0o600)
        p = subprocess.Popen(["turnserver", "-c", conf], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.procs.append(p)
        self.addCleanup(lambda: (p.terminate(), p.wait(5)))
        if "no-tcp" not in extra:
            wait_port(plain)
        else:
            time.sleep(1.0)
        return conf

    def env(self, urls, hex_value=None):
        path = os.path.join(self.dir, f"ucr-{secrets.token_hex(3)}.env")
        with open(path, "w") as fh:
            fh.write(f"UCR_WEBRTC_TURN_SECRET_HEX={hex_value or self.secret.encode().hex()}\n")
            fh.write("UCR_WEBRTC_TURN_URLS=" + ",".join(urls) + "\n")
        os.chmod(path, 0o600)
        return path

    def run_doctor(self, name, args):
        out_json = os.path.join(self.dir, f"{name}.json")
        buf = io.StringIO()
        argv = ["--no-proc", "--connect-to", f"{HOST}=127.0.0.1", "--ca-file", os.path.join(self.dir, "ca.pem"),
                "--timeout", "1.5", "--json-out", out_json] + args
        with contextlib.redirect_stdout(buf):
            rc = d.main(argv)
        text = buf.getvalue()
        with open(out_json) as fh:
            raw = fh.read()
        for blob in (text, raw):
            self.assertNotIn(self.secret, blob, "secret leaked")
            self.assertNotIn(self.secret.encode().hex(), blob, "secret hex leaked")
        log_dir = os.environ.get("UCR_DOCTOR_LOG_DIR")
        if log_dir:
            os.makedirs(log_dir, exist_ok=True)
            with open(os.path.join(log_dir, f"{name}.txt"), "w") as fh:
                fh.write(f"$ ucr_doctor.py {' '.join(argv)}\n(exit {rc})\n\n{text}")
            with open(os.path.join(log_dir, f"{name}.json"), "w") as fh:
                fh.write(raw)
        report = json.loads(raw)
        return rc, report, text

    @staticmethod
    def titles(report, check=None):
        return [f"{f['status']}|{f['check']}|{f['title']}" for f in report["findings"] if check in (None, f["check"])]

    def assertFinding(self, report, status, check, needle):
        hits = [t for t in self.titles(report, check) if t.startswith(status + "|") and needle in t]
        self.assertTrue(hits, f"no {status} {check} ~ {needle!r} in:\n" + "\n".join(self.titles(report)))

    def std_urls(self, plain, tls):
        return [f"turn:{HOST}:{plain}?transport=udp", f"turn:{HOST}:{plain}?transport=tcp", f"turns:{HOST}:{tls}?transport=tcp"]

    # --- scenarios ---------------------------------------------------------------
    def test_01_healthy(self):
        plain, tls = free_port(), free_port()
        conf = self.coturn("healthy", plain=plain, tls=tls)
        wait_port(tls)
        rc, rep, _ = self.run_doctor("01-healthy", ["--env-file", self.env(self.std_urls(plain, tls)), "--turn-config", conf, "--tls-port", str(tls)])
        self.assertEqual((rc, rep["status"]), (0, "ok"), "\n".join(self.titles(rep)))
        self.assertFinding(rep, "ok", "relay", "туда и обратно")
        self.assertFinding(rep, "ok", "secret", "совпадает")

    def test_02_tls_without_cert(self):
        plain, tls = free_port(), free_port()
        conf = self.coturn("tls-no-cert", plain=plain, tls=tls, cert=False)
        rc, rep, _ = self.run_doctor("02-tls-no-cert", ["--env-file", self.env(self.std_urls(plain, tls)), "--turn-config", conf, "--tls-port", str(tls)])
        self.assertEqual(rc, 1)
        self.assertFinding(rep, "degraded", "coturn-config", "cert/pkey")
        self.assertTrue(any(f["check"] == "turn-probe" and f["status"] != "ok" and str(tls) in f["title"] for f in rep["findings"]),
                        "\n".join(self.titles(rep)))
        self.assertFinding(rep, "ok", "turn-probe", "(udp)")

    def test_03_no_tcp(self):
        plain, tls = free_port(), free_port()
        conf = self.coturn("no-tcp", plain=plain, tls=tls, extra="no-tcp")
        rc, rep, _ = self.run_doctor("03-no-tcp", ["--env-file", self.env(self.std_urls(plain, tls)), "--turn-config", conf, "--tls-port", str(tls)])
        self.assertEqual(rc, 1)
        self.assertFinding(rep, "degraded", "coturn-config", "no-tcp")
        self.assertFinding(rep, "degraded", "turn-probe", f"{plain} (tcp)")
        self.assertFinding(rep, "ok", "turn-probe", "(udp)")

    def test_04_tls_port_taken_by_web_server(self):
        plain, tls, web = free_port(), free_port(), free_port()
        conf = self.coturn("port-taken", plain=plain, tls=tls)
        ctx = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        ctx.load_cert_chain(os.path.join(self.dir, "fullchain.pem"), os.path.join(self.dir, "leaf.key"))
        ctx.set_alpn_protocols(["h2", "http/1.1"])
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", web))
        srv.listen(8)
        stop = threading.Event()

        def serve():
            srv.settimeout(0.2)
            while not stop.is_set():
                try:
                    c, _ = srv.accept()
                except OSError:
                    continue
                try:
                    with ctx.wrap_socket(c, server_side=True) as s:
                        s.settimeout(1)
                        with contextlib.suppress(OSError):
                            s.recv(2048)
                        s.sendall(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                except (OSError, ssl.SSLError):
                    pass

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        self.addCleanup(lambda: (stop.set(), t.join(2), srv.close()))
        urls = self.std_urls(plain, tls) + [f"turns:{HOST}:{web}?transport=tcp"]
        rc, rep, _ = self.run_doctor("04-tls-port-taken", ["--env-file", self.env(urls), "--turn-config", conf, "--tls-port", str(web)])
        self.assertEqual(rc, 1)
        self.assertFinding(rep, "degraded", "tls", "ALPN")
        self.assertTrue(any(f["check"] == "turn-probe" and f["status"] == "degraded" and str(web) in f["title"]
                            and (f.get("evidence") or {}).get("error") in ("not-stun", "closed") for f in rep["findings"]),
                        "\n".join(self.titles(rep)))
        self.assertFinding(rep, "degraded", "listening", f"{web}/tcp занят не coturn")

    def test_10_sni_passthrough_proxy_in_front_of_coturn(self):
        # r8 field run: haproxy owns 443 and passes TURN/TLS through to coturn.
        # TLS + Allocate + relay data work there, so "port taken" is INFO, not DEGRADED.
        plain, tls, front = free_port(), free_port(), free_port()
        conf = self.coturn("sni-proxy", plain=plain, tls=tls)
        wait_port(tls)
        srv = socket.socket()
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", front))
        srv.listen(16)
        stop = threading.Event()

        def pump(a, b):
            with contextlib.suppress(OSError):
                while True:
                    data = a.recv(65536)
                    if not data:
                        break
                    b.sendall(data)
            with contextlib.suppress(OSError):
                b.shutdown(socket.SHUT_WR)

        def serve():
            srv.settimeout(0.2)
            while not stop.is_set():
                try:
                    c, _ = srv.accept()
                except OSError:
                    continue
                try:
                    up = socket.create_connection(("127.0.0.1", tls), timeout=2)
                except OSError:
                    c.close()
                    continue
                for x, y in ((c, up), (up, c)):
                    threading.Thread(target=pump, args=(x, y), daemon=True).start()

        t = threading.Thread(target=serve, daemon=True)
        t.start()
        self.addCleanup(lambda: (stop.set(), t.join(2), srv.close()))
        urls = [f"turn:{HOST}:{plain}?transport=udp", f"turn:{HOST}:{plain}?transport=tcp", f"turns:{HOST}:{front}?transport=tcp"]
        rc, rep, _ = self.run_doctor("10-sni-proxy", ["--env-file", self.env(urls), "--turn-config", conf, "--tls-port", str(front)])
        self.assertFinding(rep, "ok", "relay", f"{front} (tls)")
        self.assertFinding(rep, "info", "listening", "маршрутизация TURN работает")
        self.assertFalse([x for x in self.titles(rep, "listening") if x.startswith("degraded|")], "\n".join(self.titles(rep)))
        self.assertEqual((rc, rep["status"]), (0, "ok"), "\n".join(self.titles(rep)))

    def test_05_hex_literal_secret_pitfall(self):
        plain, tls = free_port(), free_port()
        conf = self.coturn("hex-pitfall", plain=plain, tls=tls, secret=self.secret.encode().hex())
        rc, rep, _ = self.run_doctor("05-hex-literal-secret", ["--env-file", self.env(self.std_urls(plain, tls)), "--turn-config", conf, "--tls-port", str(tls)])
        self.assertEqual(rc, 2)
        self.assertFinding(rep, "fail", "secret", "hex-СТРОКА")
        self.assertFinding(rep, "fail", "turn-probe", "401")

    def test_06_incomplete_chain(self):
        plain, tls = free_port(), free_port()
        conf = self.coturn("leaf-only", plain=plain, tls=tls, chain="leaf.pem")
        wait_port(tls)
        rc, rep, _ = self.run_doctor("06-incomplete-chain", ["--env-file", self.env(self.std_urls(plain, tls)), "--turn-config", conf, "--tls-port", str(tls)])
        self.assertGreaterEqual(rc, 1)
        self.assertFinding(rep, "degraded", "coturn-config", "1 сертификат")
        self.assertTrue(any(f["check"] == "tls" and f["status"] != "ok" for f in rep["findings"]), "\n".join(self.titles(rep)))

    def test_07_silent_udp_port(self):
        blackhole = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        blackhole.bind(("127.0.0.1", 0))
        self.addCleanup(blackhole.close)
        port = blackhole.getsockname()[1]
        rc, rep, _ = self.run_doctor("07-silent-udp", ["--external", "--turn-url", f"turn:{HOST}:{port}?transport=udp"])
        self.assertEqual(rc, 2)
        self.assertFinding(rep, "degraded", "turn-probe", "нет ответа")

    def test_08_external_without_secret(self):
        plain, tls = free_port(), free_port()
        self.coturn("external", plain=plain, tls=tls)
        wait_port(tls)
        args = ["--external", "--tls-port", str(tls)]
        for u in self.std_urls(plain, tls):
            args += ["--turn-url", u]
        rc, rep, _ = self.run_doctor("08-external-no-secret", args)
        self.assertEqual(rc, 0, "\n".join(self.titles(rep)))
        self.assertFinding(rep, "ok", "turn-probe", "401")

    def test_09_secret_mismatch(self):
        plain, tls = free_port(), free_port()
        other = "Q" * 32
        conf = self.coturn("mismatch", plain=plain, tls=tls, secret=other)
        rc, rep, _ = self.run_doctor("09-secret-mismatch", ["--env-file", self.env(self.std_urls(plain, tls)), "--turn-config", conf, "--tls-port", str(tls)])
        self.assertEqual(rc, 2)
        self.assertFinding(rep, "fail", "secret", "не совпадает")
        self.assertFinding(rep, "fail", "turn-probe", "401")


if __name__ == "__main__":
    unittest.main(verbosity=2)
