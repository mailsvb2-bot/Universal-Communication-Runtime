#!/usr/bin/env python3
"""Unit tests for tools/ucr_doctor.py (parsers, secret comparison, classification)."""
from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import hmac
import io
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ucr_doctor as d  # noqa: E402

S = "Ab3dEf6hIj9kLm2nOp5qRs8tUv1wXy4z"  # 32 coturn-safe chars (test only)
HEX = S.encode().hex()


def ns(**kw) -> argparse.Namespace:
    a = d.build_parser().parse_args([])
    for k, v in kw.items():
        setattr(a, k, v)
    return a


class CoturnParser(unittest.TestCase):
    def test_file_syntax(self):
        c = d.parse_coturn_text("""
# comment
listening-port=3478
--tls-listening-port=443
realm = turn.example
static-auth-secret="abc"
static-auth-secret=def
use-auth-secret
no-tcp
cert /etc/letsencrypt/live/t/fullchain.pem
min-port=49160
max-port=49999
external-ip=203.0.113.5/10.0.0.5
""")
        self.assertEqual(c.listening_port, 3478)
        self.assertEqual(c.tls_listening_port, 443)
        self.assertEqual(c.get("realm"), "turn.example")
        self.assertEqual(c.all("static-auth-secret"), ["abc", "def"])
        self.assertTrue(c.has("use-auth-secret"))
        self.assertTrue(c.has("no-tcp"))
        self.assertEqual(c.get("cert"), "/etc/letsencrypt/live/t/fullchain.pem")
        self.assertEqual(c.all("external-ip"), ["203.0.113.5/10.0.0.5"])

    def test_defaults_and_tls_needs_cert(self):
        c = d.parse_coturn_text("use-auth-secret\n")
        self.assertEqual(c.listening_port, 3478)
        self.assertEqual(c.tls_listening_port, 5349)
        self.assertEqual(c.tls_ports(), set(), "no cert -> no TLS listener")
        c = d.parse_coturn_text("cert=/x\npkey=/y\nalt-tls-listening-port=443\n")
        self.assertEqual(c.tls_ports(), {5349}, "alt-tls-listening-port is not a second TLS listener")
        c = d.parse_coturn_text("cert=/x\nno-tls\n")
        self.assertEqual(c.tls_ports(), set())

    def test_argv_overrides_and_conf_path(self):
        base = d.parse_coturn_text("listening-port=3478\nrealm=a\n")
        cfg, conf = d.parse_coturn_argv(["turnserver", "-c", "/etc/t.conf", "--listening-port=3479", "--no-tls",
                                         "--realm", "b", "-n", "--use-auth-secret"], base)
        self.assertEqual(conf, "/etc/t.conf")
        self.assertEqual(cfg.listening_port, 3479)
        self.assertEqual(cfg.get("realm"), "b")
        self.assertTrue(cfg.has("no-tls"))
        self.assertTrue(cfg.has("use-auth-secret"))

    def test_bad_number_is_reported_not_crash(self):
        c = d.parse_coturn_text("listening-port=abc\n")
        self.assertEqual(c.listening_port, 3478)
        self.assertTrue(c.errors)


class EnvAndUrls(unittest.TestCase):
    def test_env_file(self):
        env = d.parse_env_file('# x\nexport A=1\nB="two words"\nC=\'3\'\nbad line\n')
        self.assertEqual(env, {"A": "1", "B": "two words", "C": "3"})

    def test_proc_environ(self):
        self.assertEqual(d.parse_proc_environ(b"A=1\0B=x=y\0\0"), {"A": "1", "B": "x=y"})

    def test_ice_urls(self):
        u = d.parse_ice_url("turns:turn.example.org:443?transport=tcp")
        self.assertEqual((u.scheme, u.host, u.port, u.transport), ("turns", "turn.example.org", 443, "tls"))
        u = d.parse_ice_url("turn:turn.example.org")
        self.assertEqual((u.port, u.transport), (3478, "udp"))
        self.assertEqual(d.parse_ice_url("turns:h").port, 5349)
        self.assertEqual(d.parse_ice_url("turn:[2001:db8::1]:3478?transport=tcp").host, "2001:db8::1")
        with self.assertRaises(ValueError):
            d.parse_ice_url("http://x")

    def test_ucr_hex_secret(self):
        c = d.ucr_config_from_env({"UCR_WEBRTC_TURN_SECRET_HEX": HEX, "UCR_WEBRTC_TURN_URLS": "turn:a, turns:a:443"}, "t")
        self.assertEqual(c.turn_urls, ["turn:a", "turns:a:443"])
        self.assertEqual(c.secrets[0].key(), S.encode())
        self.assertEqual(c.literal.key(), HEX.encode())
        bad = d.ucr_config_from_env({"UCR_WEBRTC_TURN_SECRET_HEX": "zz"}, "t")
        self.assertTrue(bad.secret_problem)

    def test_provider_manifest(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            fh.write(f"current_version_id=v2\ncurrent_secret_hex={HEX}\nprevious_version_id=v1\nprevious_secret_hex={('x' * 32).encode().hex()}\n")
        try:
            c = d.ucr_config_from_env({"UCR_WEBRTC_TURN_SECRET_PROVIDER": "file-reload", "UCR_WEBRTC_TURN_SECRET_FILE": fh.name}, "t")
            self.assertEqual([s.key() for s in c.secrets], [S.encode(), b"x" * 32])
            self.assertEqual(c.secret_problem, "")
        finally:
            os.unlink(fh.name)


class Credentials(unittest.TestCase):
    def test_same_algorithm_as_ucr_webrtc_and_dev_package(self):
        root = d.SecretBytes(b"\x07" * 32, "t")
        user, cred = d.mint_turn_credential(root, "session", 300, now=1000)
        self.assertEqual(user, "1300:session")  # ucr-webrtc unit test vector
        self.assertEqual(cred, base64.b64encode(hmac.new(b"\x07" * 32, b"1300:session", hashlib.sha1).digest()).decode())

    def test_coturn_safe(self):
        self.assertTrue(d.coturn_safe(S.encode()))
        self.assertFalse(d.coturn_safe(HEX.encode()))
        self.assertFalse(d.coturn_safe(b"\x07" * 32))

    def test_secret_never_printed(self):
        s = d.SecretBytes(S.encode(), "x")
        for text in (repr(s), str(s), f"{s}", json.dumps({"fp": s.fingerprint()})):
            self.assertNotIn(S, text)
            self.assertNotIn(HEX, text)
        self.assertEqual(len(s.fingerprint()), 12)


class Stun(unittest.TestCase):
    def test_roundtrip_integrity_fingerprint(self):
        key = hashlib.md5(b"u:r:p").digest()
        msg = d.build_message(d.M_ALLOCATE, d.C_REQUEST, [(d.A_USERNAME, b"u"), (d.A_REALM, b"r")], key=key)
        m = d.parse_message(msg)
        self.assertEqual((m.method, m.cls), (d.M_ALLOCATE, d.C_REQUEST))
        self.assertEqual(m.get(d.A_USERNAME), b"u")
        self.assertTrue(m.integrity_ok(key))
        self.assertFalse(m.integrity_ok(b"x" * 16))
        fp = m.get(d.A_FINGERPRINT)
        import struct, zlib
        body_end = len(msg) - 8
        hdr = msg[:2] + struct.pack("!H", len(msg) - 20) + msg[4:20]
        self.assertEqual(struct.unpack("!I", fp)[0], (zlib.crc32(hdr + msg[20:body_end]) & 0xFFFFFFFF) ^ 0x5354554E)

    def test_type_encoding(self):
        for method in (d.M_BINDING, d.M_ALLOCATE, d.M_SEND, d.M_DATA, d.M_CREATE_PERMISSION):
            for cls in (d.C_REQUEST, d.C_INDICATION, d.C_SUCCESS, d.C_ERROR):
                self.assertEqual(d.split_type(d.stun_type(method, cls)), (method, cls))
        self.assertEqual(d.stun_type(d.M_ALLOCATE, d.C_ERROR), 0x0113)
        self.assertEqual(d.stun_type(d.M_DATA, d.C_INDICATION), 0x0017)

    def test_xor_address(self):
        tid = b"\x01" * 12
        for ip in ("203.0.113.7", "2001:db8::42"):
            self.assertEqual(d.decode_xor_addr(d.xor_addr(ip, 50123, tid), tid), (ip, 50123))

    def test_error_code(self):
        m = d.parse_message(d.build_message(d.M_ALLOCATE, d.C_ERROR, [(d.A_ERROR, bytes([0, 0, 4, 1]) + b"Unauthorized")]))
        self.assertEqual(m.error(), (401, "Unauthorized"))

    def test_non_stun_rejected(self):
        self.assertIsNone(d.parse_message(b"HTTP/1.1 400 Bad Request\r\n\r\n"))


class Classification(unittest.TestCase):
    def test_overall(self):
        F = d.Finding
        self.assertEqual(d.overall([F("a", d.OK, ""), F("b", d.SKIP, ""), F("c", d.INFO, "")]), d.OK)
        self.assertEqual(d.overall([F("a", d.OK, ""), F("b", d.DEGRADED, "")]), d.DEGRADED)
        self.assertEqual(d.overall([F("a", d.DEGRADED, ""), F("b", d.FAIL, "")]), d.FAIL)
        self.assertEqual((d.EXIT[d.OK], d.EXIT[d.DEGRADED], d.EXIT[d.FAIL]), (0, 1, 2))

    def _doctor(self, env, coturn_text, **kw):
        doc = d.Doctor(ns(external=False, **kw))
        doc.ucr = d.ucr_config_from_env(env, "t")
        doc.urls = [d.parse_ice_url(u) for u in doc.ucr.turn_urls]
        doc.coturn = d.parse_coturn_text(coturn_text)
        return doc

    def test_secret_match_and_pitfall(self):
        env = {"UCR_WEBRTC_TURN_SECRET_HEX": HEX}
        doc = self._doctor(env, f"use-auth-secret\nstatic-auth-secret={S}\n")
        doc.check_secret()
        self.assertEqual(doc.findings[-1].status, d.OK)
        doc = self._doctor(env, f"use-auth-secret\nstatic-auth-secret={HEX}\n")
        doc.check_secret()
        f = doc.findings[-1]
        self.assertEqual(f.status, d.FAIL)
        self.assertIn("hex-СТРОКА", f.title)
        doc = self._doctor(env, "use-auth-secret\nstatic-auth-secret=" + "Z" * 32 + "\n")
        doc.check_secret()
        self.assertEqual(doc.findings[-1].status, d.FAIL)
        for f in doc.findings:
            self.assertNotIn(S, json.dumps(f.as_json(), ensure_ascii=False))

    def test_coturn_vs_advertised(self):
        env = {"UCR_WEBRTC_TURN_URLS": "turn:h:3478?transport=udp,turn:h:3478?transport=tcp,turns:h:443?transport=tcp"}
        doc = self._doctor(env, "no-tcp\nlistening-port=3478\n")
        doc.check_coturn()
        titles = " | ".join(f.title for f in doc.findings)
        self.assertIn("без use-auth-secret", titles)
        self.assertIn("no-tcp в coturn", titles)
        self.assertIn("не заданы cert/pkey", titles)
        self.assertEqual(d.overall(doc.findings), d.FAIL)

    def test_advertised(self):
        doc = self._doctor({"UCR_WEBRTC_TURN_URLS": "turn:h"}, "")
        doc.check_advertised()
        self.assertIn("только TURN/UDP", doc.findings[-1].title)
        doc = self._doctor({"UCR_WEBRTC_TURN_URLS": "turn:h,turn:h?transport=tcp,turns:h:443?transport=tcp"}, "")
        doc.check_advertised()
        self.assertEqual(doc.findings[-1].status, d.OK)
        doc = self._doctor({}, "")
        doc.check_advertised()
        self.assertEqual(doc.findings[-1].status, d.FAIL)

    def test_ss_parse(self):
        ls = d.parse_ss('udp UNCONN 0 0 0.0.0.0:3478 0.0.0.0:* users:(("turnserver",pid=1,fd=4))\n'
                        'tcp LISTEN 0 511 [::]:443 [::]:* users:(("nginx",pid=2,fd=6))\n'
                        'tcp LISTEN 0 5 127.0.0.1%lo:5349 0.0.0.0:*\n')
        self.assertEqual([(l.proto, l.ip, l.port, l.process) for l in ls],
                         [("udp", "0.0.0.0", 3478, "turnserver"), ("tcp", "::", 443, "nginx"), ("tcp", "127.0.0.1", 5349, "")])

    def test_firewall_heuristics(self):
        ports = {"3478/udp": 3478, "443/tcp": 443}
        st, missing, _ = d.analyze_firewall("ufw", "Status: active\nDefault: deny (incoming)\n3478/udp ALLOW IN Anywhere\n", ports, (49160, 49999))
        self.assertEqual(st, d.DEGRADED)
        self.assertIn("443/tcp", missing)
        self.assertTrue(any("relay" in m for m in missing))
        st, missing, _ = d.analyze_firewall("ufw", "Status: active\nDefault: deny (incoming)\n3478 ALLOW IN Anywhere\n443/tcp ALLOW IN Anywhere\n49160:49999/udp ALLOW IN Anywhere\n", ports, (49160, 49999))
        self.assertEqual((st, missing), (d.OK, []))
        st, _, _ = d.analyze_firewall("ufw", "Status: inactive\n", ports, (1, 2))
        self.assertEqual(st, d.OK)
        st, missing, _ = d.analyze_firewall("iptables", "-P INPUT DROP\n-A INPUT -p udp -m udp --dport 3478 -j ACCEPT\n", ports, (49160, 49999))
        self.assertEqual(st, d.DEGRADED)
        st, _, _ = d.analyze_firewall("iptables", "-P INPUT ACCEPT\n", ports, (1, 2))
        self.assertEqual(st, d.OK)

    # r8 field run 2026-12-10: iptables-nft + Docker. Docker's FORWARD chain
    # has "policy drop" and raw PREROUTING drops container addresses; the INPUT
    # hook accepts. That is not "inbound denied by default".
    DOCKER_NFT = """# Warning: table ip nat is managed by iptables-nft, do not touch!
table ip nat {
\tchain PREROUTING {
\t\ttype nat hook prerouting priority dstnat; policy accept;
\t\tiifname != "br-x" udp dport 443 counter packets 340 bytes 131760 dnat to 172.18.0.3:443
\t}
}
# Warning: table ip filter is managed by iptables-nft, do not touch!
table ip filter {
\tchain INPUT {
\t\ttype filter hook input priority filter; policy accept;
\t}
\tchain FORWARD {
\t\ttype filter hook forward priority filter; policy drop;
\t\tiifname != "br-x" oifname "br-x" counter packets 0 bytes 0 drop
\t}
\tchain DOCKER-USER {
\t}
}
table ip raw {
\tchain PREROUTING {
\t\ttype filter hook prerouting priority raw; policy accept;
\t\tip daddr 172.18.0.2 iifname != "br-x" counter packets 0 bytes 0 drop
\t}
}
"""

    def test_nft_docker_forward_drop_is_not_inbound_policy(self):
        ports = {"3478/udp": 3478, "443/tcp": 443}
        st, missing, summary = d.analyze_firewall("nft", self.DOCKER_NFT, ports, (49160, 49260))
        self.assertEqual((st, missing), (d.OK, []), summary)
        self.assertIn("hook input", summary)

    def test_nft_input_policy_drop_still_detected(self):
        ports = {"3478/udp": 3478, "443/tcp": 443}
        text = ("table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n"
                "\t\tudp dport 3478 accept\n\t}\n}\n")
        st, missing, _ = d.analyze_firewall("nft", text, ports, (49160, 49260))
        self.assertEqual(st, d.DEGRADED)
        self.assertIn("443/tcp", missing)
        text = ("table inet filter {\n\tchain input {\n\t\ttype filter hook input priority 0; policy accept;\n"
                "\t\tct state established,related accept\n\t\tudp dport 3478 accept\n\t\ttcp dport 443 accept\n"
                "\t\tudp dport 49160-49260 accept\n\t\tcounter packets 5 bytes 300 drop\n\t}\n}\n")
        st, missing, _ = d.analyze_firewall("nft", text, ports, (49160, 49260))
        self.assertEqual((st, missing), (d.OK, []))
        text = text.replace("\t\ttcp dport 443 accept\n", "")
        st, missing, _ = d.analyze_firewall("nft", text, ports, (49160, 49260))
        self.assertEqual((st, missing), (d.DEGRADED, ["443/tcp"]))

    def test_nft_conditional_turn_drop(self):
        ports = {"3478/udp": 3478, "3478/tcp": 3478}
        text = self.DOCKER_NFT.replace("hook input priority filter; policy accept;", "hook input priority filter; policy accept;\n udp dport 3478 drop")
        status, missing, _ = d.analyze_firewall("nft", text, ports, (49160, 49999))
        self.assertEqual((status, missing), (d.DEGRADED, ["3478/udp"]))
        text = text.replace("udp dport 3478 drop", "udp dport 49500-49600 reject")
        status, missing, _ = d.analyze_firewall("nft", text, ports, (49160, 49999))
        self.assertEqual((status, missing), (d.DEGRADED, ["relay 49160-49999/udp"]))

    def test_proxy_does_not_hide_udp_or_unverified_relay(self):
        doc = self._proxied(True)
        doc.add("listening", d.DEGRADED, "443/udp занят не coturn: other", "", "", {"port": "443/udp"})
        doc.reconcile_proxied_ports()
        self.assertEqual(doc.findings[-1].status, d.DEGRADED)
        doc = self._proxied(False)
        doc.findings = [f for f in doc.findings if f.check != "relay"]
        doc.reconcile_proxied_ports()
        self.assertEqual(doc.findings[0].status, d.DEGRADED)

    def _proxied(self, relay_ok: bool):
        doc = self._doctor({"UCR_WEBRTC_TURN_URLS": "turn:h:3478?transport=udp,turns:h:443?transport=tcp"}, "")
        u = doc.urls[1]
        doc.add("listening", d.DEGRADED, "443/tcp занят не coturn: haproxy", "", "", {"port": "443/tcp"})
        doc.add("tls", d.OK, f"{u.label}: TLS ок, сертификат действителен ещё 86 дн.")
        doc.add("turn-probe", d.OK, f"{u.label}: Allocate с учёткой UCR — успех")
        doc.add("relay", d.OK if relay_ok else d.DEGRADED,
                f"{u.label}: " + ("данные прошли через relay туда и обратно" if relay_ok else "данные через relay не вернулись"))
        doc.reconcile_proxied_ports()
        return doc

    def test_sni_proxy_on_443_is_info_when_turn_works_end_to_end(self):
        doc = self._proxied(True)
        f = doc.findings[0]
        self.assertEqual(f.status, d.INFO)
        self.assertIn("haproxy", f.title)
        self.assertEqual(d.overall(doc.findings), d.OK)

    def test_port_owner_stays_degraded_when_turn_fails_there(self):
        doc = self._proxied(False)
        self.assertEqual(doc.findings[0].status, d.DEGRADED)

    def test_external_requires_urls(self):
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(d.main(["--external"]), 3)


class Clock(unittest.TestCase):
    def _serve(self, offset):
        import email.utils
        import http.server
        import threading
        import time as _t

        class H(http.server.BaseHTTPRequestHandler):
            def do_HEAD(self):
                self.send_response(200)
                self.send_header("Date", email.utils.formatdate(_t.time() + offset, usegmt=True))
                self.end_headers()

            def date_time_string(self, timestamp=None):  # keep the skewed header only
                return email.utils.formatdate(_t.time() + offset, usegmt=True)

            def log_message(self, *a):
                pass

        srv = http.server.HTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        return f"http://127.0.0.1:{srv.server_address[1]}"

    def _check(self, offset, external=False):
        doc = d.Doctor(ns(external=external, origin=self._serve(offset), timeout=2.0))
        doc.ucr = d.ucr_config_from_env({}, "t")
        doc.check_clock()
        return [f for f in doc.findings if f.check == "clock"][-1]

    def test_skew_classification(self):
        self.assertIn(self._check(0).status, (d.OK,))
        self.assertEqual(self._check(-120).status, d.DEGRADED)
        f = self._check(-1000)
        self.assertEqual(f.status, d.FAIL)
        self.assertIn("больше TTL", f.title)
        self.assertEqual(self._check(-1000, external=True).status, d.INFO)


class Network(unittest.TestCase):
    def test_fake_ip_detection(self):
        self.assertTrue(d.is_fake_ip("198.18.0.1"))
        self.assertTrue(d.is_fake_ip("198.19.255.1"))
        self.assertFalse(d.is_fake_ip("198.20.0.1"))
        doc = d.Doctor(ns(external=True))
        doc.urls = [d.parse_ice_url("turns:turn.example.org:443?transport=tcp")]
        doc._resolve = lambda host: ["198.18.0.7"]
        doc.check_network()
        self.assertEqual([(f.check, f.status) for f in doc.findings], [("network", d.DEGRADED)])
        doc = d.Doctor(ns(external=True))
        doc.urls = [d.parse_ice_url("turns:turn.example.org:443?transport=tcp")]
        doc._resolve = lambda host: ["203.0.113.9"]
        doc.check_network()
        self.assertEqual(doc.findings, [], "egress reference is opt-in, no traffic by default")


if __name__ == "__main__":
    unittest.main()
