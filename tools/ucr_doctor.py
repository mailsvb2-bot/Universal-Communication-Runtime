#!/usr/bin/env python3
"""ucr-doctor: READ-ONLY diagnostic of the TURN/ICE deployment of a UCR server.

It never writes configuration, restarts services, edits firewall rules or
issues certificates. It reads (when permitted) the ucr-runtime environment,
the coturn configuration, listening sockets and firewall rules, and probes
the advertised TURN URLs over UDP / TCP / TLS with a real TURN Allocate,
using a short-lived credential minted exactly like ucr-webrtc mints them
(username "<expiry>:<session>", password base64(HMAC-SHA1(root, username))).

Secrets are never printed: only short domain-separated fingerprints.

Exit codes: 0 OK, 1 DEGRADED, 2 FAIL (3 usage error).
"""
from __future__ import annotations

import argparse
import base64
import binascii
import datetime as dt
import email.utils
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
from dataclasses import dataclass, field
from typing import Any, Iterable

OK, DEGRADED, FAIL, SKIP, INFO = "ok", "degraded", "fail", "skip", "info"
RANK = {OK: 0, INFO: 0, SKIP: 0, DEGRADED: 1, FAIL: 2}
STATUS_RU = {OK: "OK", INFO: "ИНФО", SKIP: "ПРОПУСК", DEGRADED: "ДЕГРАДАЦИЯ", FAIL: "ОШИБКА"}

# --------------------------------------------------------------------------
# Findings


@dataclass
class Finding:
    check: str
    status: str
    title: str
    detail: str = ""
    fix: str = ""
    evidence: dict = field(default_factory=dict)

    def as_json(self) -> dict:
        return {"check": self.check, "status": self.status, "title": self.title,
                "detail": self.detail, "fix": self.fix, "evidence": self.evidence}


def overall(findings: Iterable[Finding]) -> str:
    worst = 0
    for f in findings:
        worst = max(worst, RANK[f.status])
    return {0: OK, 1: DEGRADED, 2: FAIL}[worst]


EXIT = {OK: 0, DEGRADED: 1, FAIL: 2}

# --------------------------------------------------------------------------
# Secrets: held as bytes, never printed.


class SecretBytes:
    __slots__ = ("_b", "label")

    def __init__(self, data: bytes, label: str):
        self._b = bytes(data)
        self.label = label

    def __repr__(self) -> str:  # never leak
        return f"<secret {self.label} fp={self.fingerprint()}>"

    __str__ = __repr__

    def fingerprint(self) -> str:
        return hashlib.sha256(b"ucr-doctor-fp-v1\0" + self._b).hexdigest()[:12]

    def key(self) -> bytes:
        return self._b

    def __eq__(self, other: object) -> bool:
        return isinstance(other, SecretBytes) and hmac.compare_digest(self._b, other._b)

    def __hash__(self) -> int:
        return hash(self.fingerprint())


def coturn_safe(material: bytes) -> bool:
    """Same rule as ucr_webrtc::validate_coturn_rest_secret_material."""
    return len(material) == 32 and all(chr(b).isalnum() and b < 128 or b in b"-_" for b in material)


def mint_turn_credential(root: SecretBytes, session: str, ttl: int, now: int | None = None) -> tuple[str, str]:
    """Exactly ucr-webrtc TurnCredentialIssuer::issue (coturn REST API)."""
    expires = int(now if now is not None else time.time()) + ttl
    username = f"{expires}:{session}"
    mac = hmac.new(root.key(), username.encode(), hashlib.sha1).digest()
    return username, base64.b64encode(mac).decode()


# --------------------------------------------------------------------------
# Environment of ucr-runtime (read-only)

ENV_KEYS = ("UCR_WEBRTC_TURN_URLS", "UCR_WEBRTC_STUN_URLS", "UCR_WEBRTC_TURN_SECRET_HEX",
            "UCR_WEBRTC_TURN_SECRET_PROVIDER", "UCR_WEBRTC_TURN_SECRET_FILE", "UCR_WEBRTC_TURN_SECRET_ID",
            "UCR_WEBRTC_TURN_TTL_SECONDS", "UCR_WEBRTC_RELAY_ONLY", "UCR_FIRST_PARTY_PUBLIC_ORIGIN")


def parse_env_file(text: str) -> dict[str, str]:
    """systemd EnvironmentFile / docker .env subset: KEY=VALUE, optional quotes, # comments."""
    out: dict[str, str] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        if "=" not in line:
            continue
        k, v = line.split("=", 1)
        k, v = k.strip(), v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            v = v[1:-1]
        out[k] = v
    return out


def parse_proc_environ(data: bytes) -> dict[str, str]:
    out = {}
    for item in data.split(b"\0"):
        if b"=" in item:
            k, v = item.split(b"=", 1)
            out[k.decode(errors="replace")] = v.decode(errors="replace")
    return out


def find_processes(pattern: re.Pattern) -> list[tuple[int, list[str]]]:
    found = []
    if not os.path.isdir("/proc"):
        return found
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/cmdline", "rb") as fh:
                argv = [a.decode(errors="replace") for a in fh.read().split(b"\0") if a]
        except OSError:
            continue
        if argv and pattern.search(" ".join(argv[:3])):
            found.append((int(name), argv))
    return found


def proc_uid(pid: int) -> int | None:
    try:
        with open(f"/proc/{pid}/status") as fh:
            for line in fh:
                if line.startswith("Uid:"):
                    return int(line.split()[2])  # effective uid
    except OSError:
        return None
    return None


@dataclass
class UcrConfig:
    source: str = ""
    turn_urls: list[str] = field(default_factory=list)
    stun_urls: list[str] = field(default_factory=list)
    ttl: int = 300
    relay_only: bool = False
    secrets: list[SecretBytes] = field(default_factory=list)  # current first
    secret_source: str = ""
    secret_problem: str = ""
    public_origin: str = ""
    literal: SecretBytes | None = None  # UCR_WEBRTC_TURN_SECRET_HEX text itself (doc pitfall)


def csv(value: str | None) -> list[str]:
    return [p.strip() for p in (value or "").split(",") if p.strip()]


def parse_provider_manifest(text: str) -> list[bytes]:
    """ucr-secrets file-reload manifest: current_secret_hex / previous_secret_hex."""
    cur = prev = None
    for raw in text.splitlines():
        line = raw.strip()
        if not line or "=" not in line:
            continue
        k, v = (s.strip() for s in line.split("=", 1))
        if k in ("current_secret_hex", "current_seed_hex") and cur is None:
            cur = v
        elif k in ("previous_secret_hex", "previous_seed_hex") and prev is None:
            prev = v
    out = []
    for v in (cur, prev):
        if v is not None:
            out.append(binascii.unhexlify(v))
    return out


def ucr_config_from_env(env: dict[str, str], source: str) -> UcrConfig:
    c = UcrConfig(source=source)
    c.turn_urls = csv(env.get("UCR_WEBRTC_TURN_URLS"))
    c.stun_urls = csv(env.get("UCR_WEBRTC_STUN_URLS"))
    try:
        c.ttl = int(env.get("UCR_WEBRTC_TURN_TTL_SECONDS") or 300)
    except ValueError:
        c.ttl = 300
    c.relay_only = (env.get("UCR_WEBRTC_RELAY_ONLY") or "").lower() in ("1", "true", "yes", "on")
    c.public_origin = env.get("UCR_FIRST_PARTY_PUBLIC_ORIGIN", "")
    provider = env.get("UCR_WEBRTC_TURN_SECRET_PROVIDER")
    if provider:
        path = env.get("UCR_WEBRTC_TURN_SECRET_FILE", "")
        c.secret_source = f"provider {provider} ({path})"
        try:
            with open(path) as fh:
                materials = parse_provider_manifest(fh.read())
            c.secrets = [SecretBytes(m, "ucr-" + ("current" if i == 0 else "previous")) for i, m in enumerate(materials)]
            if not c.secrets:
                c.secret_problem = "в манифесте нет current_secret_hex"
            elif not all(coturn_safe(s.key()) for s in c.secrets):
                c.secret_problem = "материал не 32 символа [A-Za-z0-9-_] (ucr-runtime его отвергнет)"
        except (OSError, binascii.Error, ValueError) as e:
            c.secret_problem = f"файл секрета недоступен: {type(e).__name__}"
    elif env.get("UCR_WEBRTC_TURN_SECRET_HEX"):
        c.secret_source = "UCR_WEBRTC_TURN_SECRET_HEX"
        value = env["UCR_WEBRTC_TURN_SECRET_HEX"].strip()
        try:
            raw = binascii.unhexlify(value)
            if len(raw) != 32:
                raise ValueError
            c.secrets = [SecretBytes(raw, "ucr-hex")]
            # Remember the literal too: the documented pitfall stores it in coturn.
            c.literal = SecretBytes(value.encode(), "ucr-hex-literal")
        except (binascii.Error, ValueError):
            c.secret_problem = "UCR_WEBRTC_TURN_SECRET_HEX не 64 hex-символа (ucr-runtime не стартует)"
    return c


# --------------------------------------------------------------------------
# coturn configuration (read-only parse)

MULTI = {"listening-ip", "relay-ip", "external-ip", "static-auth-secret", "denied-peer-ip",
         "allowed-peer-ip", "user", "realm"}
FLAGS = {"no-udp", "no-tcp", "no-tls", "no-dtls", "no-udp-relay", "no-tcp-relay", "use-auth-secret",
         "lt-cred-mech", "no-auth", "fingerprint", "allow-loopback-peers", "no-loopback-peers",
         "no-multicast-peers", "verbose", "no-cli", "stale-nonce", "no-stdout-log", "secure-stun",
         "no-software-attribute", "listening-only", "check-origin-consistency"}


@dataclass
class CoturnConfig:
    path: str = ""
    values: dict[str, list[str]] = field(default_factory=dict)
    flags: set[str] = field(default_factory=set)
    errors: list[str] = field(default_factory=list)

    def get(self, key: str, default: str | None = None) -> str | None:
        v = self.values.get(key)
        return v[-1] if v else default

    def all(self, key: str) -> list[str]:
        return list(self.values.get(key, []))

    def has(self, flag: str) -> bool:
        return flag in self.flags

    def int(self, key: str, default: int) -> int:
        try:
            return int(self.get(key, str(default)) or default)
        except ValueError:
            self.errors.append(f"{key}: не число")
            return default

    @property
    def listening_port(self) -> int:
        return self.int("listening-port", 3478)

    @property
    def tls_listening_port(self) -> int:
        return self.int("tls-listening-port", 5349)

    @property
    def alt_listening_port(self) -> int:
        return self.int("alt-listening-port", 0)

    @property
    def alt_tls_listening_port(self) -> int:
        return self.int("alt-tls-listening-port", 0)

    def tls_ports(self) -> set[int]:
        if self.has("no-tls") or not self.get("cert"):
            return set()
        # alt-tls-listening-port is the RFC 5780 alternate port, opened only
        # with alternate addresses; it is NOT a second TLS listener (measured,
        # coturn 4.6.1). One coturn process has one TLS listening port.
        return {self.tls_listening_port}

    def plain_ports(self) -> set[int]:
        ports = {self.listening_port}
        if self.alt_listening_port:
            ports.add(self.alt_listening_port)
        return ports


def _put(cfg: CoturnConfig, key: str, value: str | None) -> None:
    key = key.strip().lstrip("-")
    if value is None:
        cfg.flags.add(key)
        return
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
        value = value[1:-1]
    cfg.values.setdefault(key, []).append(value)


SHORT = {"-c": "conf-file", "-p": "listening-port", "-r": "realm", "-L": "listening-ip",
         "-E": "relay-ip", "-X": "external-ip", "-n": None, "-a": "lt-cred-mech", "-f": "fingerprint",
         "-v": "verbose", "-o": None}


def parse_coturn_text(text: str, cfg: CoturnConfig | None = None, path: str = "") -> CoturnConfig:
    cfg = cfg or CoturnConfig(path=path)
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            _put(cfg, k, v)
        else:
            parts = line.split(None, 1)
            if len(parts) == 2 and parts[0].lstrip("-") not in FLAGS:
                _put(cfg, parts[0], parts[1])
            else:
                _put(cfg, parts[0], None)
    return cfg


def parse_coturn_argv(argv: list[str], cfg: CoturnConfig) -> tuple[CoturnConfig, str | None]:
    """Command-line options override the file (coturn semantics). Returns conf path."""
    conf = None
    i = 1
    while i < len(argv):
        a = argv[i]
        if a in SHORT:
            name = SHORT[a]
            if name in ("lt-cred-mech", "fingerprint", "verbose") or name is None:
                if name:
                    cfg.flags.add(name)
                i += 1
                continue
            if i + 1 < len(argv):
                if name == "conf-file":
                    conf = argv[i + 1]
                else:
                    _put(cfg, name, argv[i + 1])
            i += 2
            continue
        if a.startswith("--"):
            body = a[2:]
            if "=" in body:
                k, v = body.split("=", 1)
                if k == "conf-file":
                    conf = v
                else:
                    _put(cfg, k, v)
            elif body in FLAGS or i + 1 >= len(argv) or argv[i + 1].startswith("-"):
                _put(cfg, body, None)
            else:
                if body == "conf-file":
                    conf = argv[i + 1]
                else:
                    _put(cfg, body, argv[i + 1])
                i += 1
        i += 1
    return cfg, conf


def coturn_db_secrets(cfg: CoturnConfig, realm: str | None) -> tuple[list[SecretBytes], str]:
    """Read-only (mode=ro) coturn SQLite turn_secret rows for the realm."""
    db = cfg.get("userdb") or cfg.get("db")
    if not db:
        return [], ""
    try:
        con = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=2)
        try:
            if realm:
                rows = con.execute("SELECT value FROM turn_secret WHERE realm=?", (realm,)).fetchall()
            else:
                rows = con.execute("SELECT value FROM turn_secret").fetchall()
        finally:
            con.close()
        return [SecretBytes(str(r[0]).encode(), "coturn-db") for r in rows], db
    except sqlite3.Error as e:
        return [], f"{db} (не прочитан: {type(e).__name__})"


# --------------------------------------------------------------------------
# ICE URLs


@dataclass
class IceUrl:
    raw: str
    scheme: str
    host: str
    port: int
    transport: str  # udp | tcp | tls

    @property
    def label(self) -> str:
        return f"{self.scheme}:{self.host}:{self.port} ({self.transport})"


def parse_ice_url(raw: str) -> IceUrl:
    m = re.match(r"^(stuns?|turns?):(\[[^\]]+\]|[^:?]+)(?::(\d+))?(?:\?transport=(udp|tcp))?$", raw.strip(), re.I)
    if not m:
        raise ValueError(f"не ICE URL: {raw}")
    scheme = m.group(1).lower()
    host = m.group(2).strip("[]")
    secure = scheme.endswith("s")
    port = int(m.group(3) or (5349 if secure else 3478))
    transport = "tls" if secure else (m.group(4) or "udp").lower()
    return IceUrl(raw.strip(), scheme, host, port, transport)


# --------------------------------------------------------------------------
# STUN / TURN (RFC 5389 / 5766) - minimal client

MAGIC = 0x2112A442
M_BINDING, M_ALLOCATE, M_REFRESH, M_SEND, M_DATA, M_CREATE_PERMISSION = 0x001, 0x003, 0x004, 0x006, 0x007, 0x008
C_REQUEST, C_INDICATION, C_SUCCESS, C_ERROR = 0x000, 0x010, 0x100, 0x110
A_MAPPED, A_USERNAME, A_MI, A_ERROR, A_LIFETIME = 0x0001, 0x0006, 0x0008, 0x0009, 0x000D
A_XOR_PEER, A_DATA, A_REALM, A_NONCE, A_XOR_RELAYED = 0x0012, 0x0013, 0x0014, 0x0015, 0x0016
A_REQ_TRANSPORT, A_XOR_MAPPED, A_SOFTWARE, A_FINGERPRINT = 0x0019, 0x0020, 0x8022, 0x8028


def stun_type(method: int, cls: int) -> int:
    m = method
    return (m & 0x000F) | ((m & 0x0070) << 1) | ((m & 0x0F80) << 2) | cls


def split_type(t: int) -> tuple[int, int]:
    cls = t & 0x0110
    m = (t & 0x000F) | ((t >> 1) & 0x0070) | ((t >> 2) & 0x0F80)
    return m, cls


def _attr(t: int, v: bytes) -> bytes:
    return struct.pack("!HH", t, len(v)) + v + b"\0" * ((4 - len(v) % 4) % 4)


def xor_addr(ip: str, port: int, tid: bytes) -> bytes:
    addr = ipaddress.ip_address(ip)
    xport = port ^ (MAGIC >> 16)
    if addr.version == 4:
        return struct.pack("!BBH", 0, 1, xport) + struct.pack("!I", int(addr) ^ MAGIC)
    key = struct.pack("!I", MAGIC) + tid
    raw = addr.packed
    return struct.pack("!BBH", 0, 2, xport) + bytes(a ^ b for a, b in zip(raw, key))


def decode_xor_addr(v: bytes, tid: bytes) -> tuple[str, int]:
    fam = v[1]
    port = struct.unpack("!H", v[2:4])[0] ^ (MAGIC >> 16)
    if fam == 1:
        ip = str(ipaddress.IPv4Address(struct.unpack("!I", v[4:8])[0] ^ MAGIC))
    else:
        key = struct.pack("!I", MAGIC) + tid
        ip = str(ipaddress.IPv6Address(bytes(a ^ b for a, b in zip(v[4:20], key))))
    return ip, port


def build_message(method: int, cls: int, attrs: list[tuple[int, bytes]], tid: bytes | None = None,
                  key: bytes | None = None, fingerprint: bool = True) -> bytes:
    tid = tid or secrets.token_bytes(12)
    body = b"".join(_attr(t, v) for t, v in attrs)
    t = stun_type(method, cls)
    if key is not None:
        hdr = struct.pack("!HHI", t, len(body) + 24, MAGIC) + tid
        mac = hmac.new(key, hdr + body, hashlib.sha1).digest()
        body += _attr(A_MI, mac)
    if fingerprint:
        hdr = struct.pack("!HHI", t, len(body) + 8, MAGIC) + tid
        crc = (zlib.crc32(hdr + body) & 0xFFFFFFFF) ^ 0x5354554E
        body += _attr(A_FINGERPRINT, struct.pack("!I", crc))
    return struct.pack("!HHI", t, len(body), MAGIC) + tid + body


@dataclass
class StunMessage:
    method: int
    cls: int
    tid: bytes
    attrs: list[tuple[int, bytes]]
    raw: bytes

    def get(self, t: int) -> bytes | None:
        for at, v in self.attrs:
            if at == t:
                return v
        return None

    def error(self) -> tuple[int, str] | None:
        v = self.get(A_ERROR)
        if not v or len(v) < 4:
            return None
        return (v[2] & 0x7) * 100 + v[3], v[4:].decode(errors="replace")

    def integrity_ok(self, key: bytes) -> bool:
        off = 20
        while off + 4 <= len(self.raw):
            t, ln = struct.unpack("!HH", self.raw[off:off + 4])
            if t == A_MI:
                hdr = struct.pack("!HHI", stun_type(self.method, self.cls), off - 20 + 24, MAGIC) + self.tid
                mac = hmac.new(key, hdr + self.raw[20:off], hashlib.sha1).digest()
                return hmac.compare_digest(mac, self.raw[off + 4:off + 24])
            off += 4 + ln + ((4 - ln % 4) % 4)
        return False


def parse_message(data: bytes) -> StunMessage | None:
    if len(data) < 20:
        return None
    t, ln, magic = struct.unpack("!HHI", data[:8])
    if magic != MAGIC or t & 0xC000 or len(data) < 20 + ln:
        return None
    tid = data[8:20]
    attrs = []
    off = 20
    while off + 4 <= 20 + ln:
        at, al = struct.unpack("!HH", data[off:off + 4])
        attrs.append((at, data[off + 4:off + 4 + al]))
        off += 4 + al + ((4 - al % 4) % 4)
    m, cls = split_type(t)
    return StunMessage(m, cls, tid, attrs, data[:20 + ln])


class ProbeError(Exception):
    def __init__(self, kind: str, detail: str = ""):
        super().__init__(f"{kind}: {detail}")
        self.kind = kind
        self.detail = detail


class TurnConnection:
    """One client transport to a TURN server: udp | tcp | tls."""

    def __init__(self, url: IceUrl, addr: str, timeout: float, ssl_ctx: ssl.SSLContext | None = None,
                 sni: str | None = None):
        self.url, self.timeout = url, timeout
        self.buf = b""
        fam = socket.AF_INET6 if ":" in addr else socket.AF_INET
        self.peer = (addr, url.port)
        if url.transport == "udp":
            self.sock = socket.socket(fam, socket.SOCK_DGRAM)
            self.sock.settimeout(timeout)
            self.sock.connect(self.peer)
            self.stream = False
            return
        s = socket.socket(fam, socket.SOCK_STREAM)
        s.settimeout(timeout)
        try:
            s.connect(self.peer)
        except socket.timeout:
            s.close()
            raise ProbeError("tcp-timeout", "нет ответа на TCP SYN (порт фильтруется firewall или хост недоступен)")
        except ConnectionRefusedError:
            s.close()
            raise ProbeError("tcp-refused", "соединение отвергнуто: на порту никто не слушает")
        except OSError as e:
            s.close()
            raise ProbeError("tcp-error", str(e))
        if url.transport == "tls":
            ctx = ssl_ctx or ssl.create_default_context()
            try:
                s = ctx.wrap_socket(s, server_hostname=sni)
            except ssl.SSLError as e:
                s.close()
                raise ProbeError("tls-handshake", e.reason or str(e))
            except (socket.timeout, OSError) as e:
                s.close()
                raise ProbeError("tls-handshake", f"{type(e).__name__}: {e}")
        self.sock = s
        self.stream = True

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass

    def send(self, msg: bytes) -> None:
        if self.stream:
            self.sock.sendall(msg)
        else:
            self.sock.send(msg)

    def recv_message(self, deadline: float) -> StunMessage:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ProbeError("no-response", "нет STUN-ответа")
            self.sock.settimeout(remaining)
            if not self.stream:
                try:
                    data = self.sock.recv(65535)
                except socket.timeout:
                    raise ProbeError("no-response", "нет STUN-ответа по UDP")
                except ConnectionRefusedError:
                    raise ProbeError("udp-refused", "ICMP port unreachable: на UDP-порту никто не слушает")
                msg = parse_message(data)
                if msg:
                    return msg
                continue
            while len(self.buf) < 20 or len(self.buf) < 20 + struct.unpack("!H", self.buf[2:4])[0]:
                if len(self.buf) >= 8 and struct.unpack("!I", self.buf[4:8])[0] != MAGIC:
                    raise ProbeError("not-stun", "ответ не STUN (на порту другой сервис, например HTTP/nginx): "
                                     + repr(self.buf[:16]))
                try:
                    chunk = self.sock.recv(65535)
                except socket.timeout:
                    raise ProbeError("no-response", "нет STUN-ответа")
                except ssl.SSLError as e:
                    raise ProbeError("tls-error", e.reason or str(e))
                except OSError as e:
                    raise ProbeError("stream-error", str(e))
                if not chunk:
                    raise ProbeError("closed", "сервер закрыл соединение без STUN-ответа")
                self.buf += chunk
            ln = struct.unpack("!H", self.buf[2:4])[0]
            data, self.buf = self.buf[:20 + ln], self.buf[20 + ln:]
            msg = parse_message(data)
            if msg is None:
                raise ProbeError("not-stun", "ответ не STUN: " + repr(data[:16]))
            return msg

    def transact(self, msg: bytes, want: set[int] | None = None) -> StunMessage:
        tid = msg[8:20]
        tries = 1 if self.stream else 4
        rto = self.timeout / tries if not self.stream else self.timeout
        for _ in range(tries):
            self.send(msg)
            deadline = time.monotonic() + rto
            try:
                while True:
                    r = self.recv_message(deadline)
                    if r.tid == tid:
                        return r
            except ProbeError as e:
                if e.kind != "no-response" or self.stream:
                    raise
        raise ProbeError("no-response", "нет STUN-ответа (UDP, 4 попытки): порт фильтруется или сервер не слушает UDP")


@dataclass
class Allocation:
    conn: TurnConnection
    username: str
    realm: str
    nonce: bytes
    key: bytes
    relayed: tuple[str, int]
    mapped: tuple[str, int] | None


def turn_allocate(conn: TurnConnection, username: str | None, password: str | None) -> tuple[StunMessage, Allocation | None]:
    """Allocate. Without credentials: one unauthenticated request (expect 401 + REALM/NONCE)."""
    req_tr = [(A_REQ_TRANSPORT, bytes([17, 0, 0, 0])), (A_LIFETIME, struct.pack("!I", 120))]
    first = conn.transact(build_message(M_ALLOCATE, C_REQUEST, req_tr))
    if first.cls == C_SUCCESS:
        raise ProbeError("no-auth", "TURN выдал relay без аутентификации (no-auth): открытый relay")
    err = first.error()
    if not err or err[0] != 401:
        return first, None
    if username is None:
        return first, None
    realm = (first.get(A_REALM) or b"").decode(errors="replace")
    nonce = first.get(A_NONCE) or b""
    for _ in range(2):
        key = hashlib.md5(f"{username}:{realm}:{password}".encode()).digest()
        attrs = req_tr + [(A_USERNAME, username.encode()), (A_REALM, realm.encode()), (A_NONCE, nonce)]
        r = conn.transact(build_message(M_ALLOCATE, C_REQUEST, attrs, key=key))
        e = r.error()
        if e and e[0] == 438:  # stale nonce
            nonce = r.get(A_NONCE) or nonce
            continue
        if r.cls != C_SUCCESS:
            return r, None
        relayed = decode_xor_addr(r.get(A_XOR_RELAYED) or b"", r.tid) if r.get(A_XOR_RELAYED) else None
        mapped = decode_xor_addr(r.get(A_XOR_MAPPED) or b"", r.tid) if r.get(A_XOR_MAPPED) else None
        if relayed is None:
            raise ProbeError("bad-response", "успех Allocate без XOR-RELAYED-ADDRESS")
        return r, Allocation(conn, username, realm, nonce, key, relayed, mapped)
    return r, None


def _auth_attrs(a: Allocation) -> list[tuple[int, bytes]]:
    return [(A_USERNAME, a.username.encode()), (A_REALM, a.realm.encode()), (A_NONCE, a.nonce)]


def turn_permit(a: Allocation, peer: tuple[str, int]) -> StunMessage:
    tid = secrets.token_bytes(12)
    m = build_message(M_CREATE_PERMISSION, C_REQUEST, [(A_XOR_PEER, xor_addr(peer[0], 0, tid))] + _auth_attrs(a),
                      tid=tid, key=a.key)
    return a.conn.transact(m)


def turn_send(a: Allocation, peer: tuple[str, int], data: bytes) -> None:
    tid = secrets.token_bytes(12)
    a.conn.send(build_message(M_SEND, C_INDICATION, [(A_XOR_PEER, xor_addr(peer[0], peer[1], tid)), (A_DATA, data)],
                              tid=tid, fingerprint=True))


def turn_recv_data(a: Allocation, timeout: float) -> tuple[tuple[str, int], bytes] | None:
    deadline = time.monotonic() + timeout
    try:
        while True:
            m = a.conn.recv_message(deadline)
            if m.method == M_DATA and m.cls == C_INDICATION and m.get(A_DATA) is not None:
                peer = decode_xor_addr(m.get(A_XOR_PEER) or b"", m.tid)
                return peer, m.get(A_DATA) or b""
    except ProbeError:
        return None


def turn_release(a: Allocation) -> None:
    try:
        a.conn.transact(build_message(M_REFRESH, C_REQUEST, [(A_LIFETIME, struct.pack("!I", 0))] + _auth_attrs(a),
                                      key=a.key))
    except ProbeError:
        pass
    a.conn.close()


# --------------------------------------------------------------------------
# Read-only system helpers


def run_ro(argv: list[str], timeout: float = 5) -> tuple[int, str]:
    """Runs a READ-ONLY inspection command. Returns (rc, output); rc 127 = absent."""
    if not shutil.which(argv[0]):
        return 127, ""
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                           env={**os.environ, "LC_ALL": "C"})
        return p.returncode, (p.stdout + p.stderr)
    except (OSError, subprocess.TimeoutExpired) as e:
        return 126, str(e)


@dataclass
class Listener:
    proto: str  # tcp | udp
    ip: str
    port: int
    process: str


def parse_ss(text: str) -> list[Listener]:
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0] not in ("tcp", "udp"):
            continue
        local = parts[4]
        m = re.match(r"^(.*):(\d+|\*)$", local)
        if not m or m.group(2) == "*":
            continue
        ip = m.group(1).strip("[]").split("%")[0]
        proc = ""
        pm = re.search(r'users:\(\("([^"]+)"', line)
        if pm:
            proc = pm.group(1)
        out.append(Listener(parts[0], ip, int(m.group(2)), proc))
    return out


def is_loopback(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


EGRESS_REF = "stun.cloudflare.com:3478"
FAKE_IP_NET = ipaddress.ip_network("198.18.0.0/15")  # RFC 2544; used as "fake-IP" by Clash/sing-box/VPN TUN modes


def is_fake_ip(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip) in FAKE_IP_NET
    except ValueError:
        return False


def is_private(ip: str) -> bool:
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_link_local
    except ValueError:
        return False


# --------------------------------------------------------------------------
# Firewall (read-only, heuristic)


def port_mentioned(text: str, port: int) -> bool:
    if re.search(rf"(?<![\d:]){port}(?![\d])", text):
        return True
    for a, b in re.findall(r"(\d+)[-:](\d+)", text):
        if int(a) <= port <= int(b) and int(a) != int(b):
            return True
    return False


def nft_input_chains(text: str) -> list[list[str]]:
    """Lines of every nft chain whose base-chain declaration uses hook input."""
    chains: list[list[str]] = []
    current: list[str] | None = None
    depth = 0
    for line in text.splitlines():
        stripped = line.strip()
        if current is None:
            if re.match(r"chain\s+\S+\s*\{", stripped):
                current, depth = [], 1
            continue
        depth += stripped.count("{") - stripped.count("}")
        if depth <= 0:
            if any(re.search(r"\bhook\s+input\b", l) for l in current):
                chains.append(current)
            current = None
            continue
        current.append(stripped)
    return chains


def nft_chain_denies(lines: list[str]) -> bool:
    """Conservative INPUT-chain denial heuristic, including conditional rules."""
    for l in lines:
        low = l.lower()
        if re.search(r"\bhook\s+input\b", low) and re.search(r"policy\s+drop", low):
            return True
        if re.search(r"\b(drop|reject)\b", low):
            return True
    return False


def analyze_firewall(kind: str, text: str, ports: dict[str, int], relay: tuple[int, int]) -> tuple[str, list[str], str]:
    """Returns (status, missing, summary). Heuristic over ufw/iptables/nft listings."""
    t = text.lower()
    if kind == "ufw":
        if "status: inactive" in t:
            return OK, [], "ufw выключен"
        if "deny (incoming)" not in t and "reject (incoming)" not in t:
            return OK, [], "ufw: входящие по умолчанию разрешены"
        allow = "\n".join(l for l in text.splitlines() if "ALLOW" in l)
    elif kind == "iptables":
        policy_drop = re.search(r"^-P INPUT (DROP|REJECT)", text, re.M) is not None
        drops = re.search(r"^-A INPUT .*-j (DROP|REJECT)\s*$", text, re.M) is not None
        if not policy_drop and not drops:
            return OK, [], "iptables: INPUT ACCEPT без запрещающих правил"
        allow = "\n".join(l for l in text.splitlines() if "-j ACCEPT" in l)
    else:  # nft
        # Only chains attached to the INPUT hook decide what reaches this host.
        # Docker's forward chain ("policy drop") and raw/prerouting drops for
        # container addresses are not inbound policy (field run 2026-12-10).
        chains = nft_input_chains(text)
        if not any(nft_chain_denies(c) for c in chains):
            return OK, [], "nftables: входящие (hook input) не режутся"
        # A conditional denial must not be hidden by an allow in another chain.
        # Unknown predicates remain heuristic, never proof of reachability.
        denied = []
        for c in chains:
            for line in c:
                rule = line.lower()
                if not re.search(r"\b(drop|reject)\b", rule) or "hook input" in rule:
                    continue
                match = re.search(r"\b(tcp|udp)\s+dport\s+(\{[^}]+\}|[0-9,-]+)", rule)
                if not match:
                    continue
                proto, values = match.groups()
                denied.extend(name for name, port in ports.items()
                              if name.endswith("/" + proto) and port_mentioned(values, port))
                if proto == "udp":
                    for lo, hi in re.findall(r"(\d+)(?:-(\d+))?", values):
                        if int(lo) <= relay[1] and int(hi or lo) >= relay[0]:
                            denied.append(f"relay {relay[0]}-{relay[1]}/udp")
        if denied:
            return DEGRADED, list(dict.fromkeys(denied)), "nft: возможный запрет TURN в hook input"
        allow = "\n".join(l for c in chains for l in c if "accept" in l.lower())
    missing = [name for name, port in ports.items() if not port_mentioned(allow, port)]
    if not (port_mentioned(allow, relay[0]) and port_mentioned(allow, relay[1])):
        missing.append(f"relay {relay[0]}-{relay[1]}/udp")
    return (DEGRADED if missing else OK), missing, f"{kind}: входящие по умолчанию запрещены"


# --------------------------------------------------------------------------
# Doctor


class Doctor:
    def __init__(self, args: argparse.Namespace):
        self.a = args
        self.findings: list[Finding] = []
        self.ucr: UcrConfig | None = None
        self.coturn: CoturnConfig | None = None
        self.coturn_pid: int | None = None
        self.urls: list[IceUrl] = []
        self.connect_to = dict(x.split("=", 1) for x in (args.connect_to or []))
        self.allocations: list[tuple[IceUrl, Allocation]] = []
        self.probe_ok: dict[str, bool] = {}

    def add(self, *a, **k) -> Finding:
        f = Finding(*a, **k)
        self.findings.append(f)
        return f

    # ---- configuration discovery
    def load_ucr(self) -> None:
        env: dict[str, str] = {}
        source = []
        for path in self.a.env_file or []:
            try:
                with open(path) as fh:
                    env.update(parse_env_file(fh.read()))
                source.append(path)
            except OSError as e:
                self.add("ucr-env", SKIP, f"env-файл {path} не прочитан", f"{type(e).__name__}", "Запустите от root или укажите верный путь.")
        if not self.a.external and not self.a.no_proc:
            pids = [self.a.runtime_pid] if self.a.runtime_pid else \
                [p for p, argv in find_processes(re.compile(r"ucr-runtime")) if "serve-realtime" in argv]
            for pid in pids:
                try:
                    with open(f"/proc/{pid}/environ", "rb") as fh:
                        penv = parse_proc_environ(fh.read())
                    env.update({k: v for k, v in penv.items() if k in ENV_KEYS})
                    source.append(f"/proc/{pid}/environ")
                except OSError:
                    self.add("ucr-env", SKIP, f"окружение ucr-runtime (pid {pid}) не прочитано",
                             "нужны права root или того же пользователя", "Запустите: sudo python3 tools/ucr_doctor.py")
        if self.a.secret_hex_file:
            with open(self.a.secret_hex_file) as fh:
                env["UCR_WEBRTC_TURN_SECRET_HEX"] = fh.read().strip()
                env.pop("UCR_WEBRTC_TURN_SECRET_PROVIDER", None)
            source.append(self.a.secret_hex_file)
        if self.a.secret_file:
            env["UCR_WEBRTC_TURN_SECRET_PROVIDER"] = "file-reload"
            env["UCR_WEBRTC_TURN_SECRET_FILE"] = self.a.secret_file
        self.ucr = ucr_config_from_env(env, ", ".join(source) or "нет")
        if self.a.turn_url:
            self.ucr.turn_urls = list(self.a.turn_url)
        if self.a.ttl:
            self.ucr.ttl = self.a.ttl
        for raw in self.ucr.turn_urls + self.ucr.stun_urls:
            try:
                self.urls.append(parse_ice_url(raw))
            except ValueError as e:
                self.add("advertised", FAIL, "некорректный ICE URL в конфигурации UCR", str(e),
                         "Исправьте UCR_WEBRTC_TURN_URLS / UCR_WEBRTC_STUN_URLS.")

    def load_coturn(self) -> None:
        if self.a.external:
            return
        cfg = CoturnConfig()
        conf = self.a.turn_config
        procs = find_processes(re.compile(r"(^|/)turnserver(\s|$)")) if not self.a.no_proc else []
        if procs:
            self.coturn_pid, argv = procs[0]
            cfg, conf_from_argv = parse_coturn_argv(argv, cfg)
            conf = conf or conf_from_argv
        candidates = [conf] if conf else ["/etc/turnserver.conf", "/etc/coturn/turnserver.conf", "/usr/local/etc/turnserver.conf"]
        for path in candidates:
            if path and os.path.exists(path):
                try:
                    with open(path) as fh:
                        text = fh.read()
                except OSError as e:
                    self.add("coturn-config", SKIP, f"конфиг coturn {path} не прочитан", type(e).__name__,
                             "Запустите от root (только чтение).")
                    return
                # file first, command line overrides
                file_cfg = parse_coturn_text(text, path=path)
                for k, v in cfg.values.items():
                    file_cfg.values[k] = v
                file_cfg.flags |= cfg.flags
                cfg = file_cfg
                cfg.path = path
                break
        if not cfg.path and not procs:
            self.add("coturn-config", SKIP, "coturn на этом хосте не найден",
                     "нет процесса turnserver и стандартного конфига",
                     "Если TURN на другом сервере, запустите ucr-doctor там, или укажите --turn-config.")
            return
        self.coturn = cfg

    # ---- checks
    def check_advertised(self) -> None:
        turn = [u for u in self.urls if u.scheme.startswith("turn")]
        if not turn:
            self.add("advertised", FAIL, "UCR не раздаёт клиентам TURN",
                     "UCR_WEBRTC_TURN_URLS пуст или не прочитан" + ("" if self.ucr.source != "нет" else " (источник конфигурации не найден)"),
                     "Задайте UCR_WEBRTC_TURN_URLS (UDP, TCP и TLS, лучше и turns:…:443) или передайте --turn-url.")
            return
        tr = {u.transport for u in turn}
        tls443 = any(u.transport == "tls" and u.port == self.a.tls_port for u in turn)
        ev = {"turn": [u.raw for u in turn], "stun": [u.raw for u in self.urls if u.scheme.startswith("stun")],
              "ttl_seconds": self.ucr.ttl, "relay_only": self.ucr.relay_only}
        if not (tr & {"tcp", "tls"}):
            self.add("advertised", DEGRADED, "раздаётся только TURN/UDP", "при блокировке UDP (мобильная сеть, VPN) запасного пути нет",
                     "Добавьте в UCR_WEBRTC_TURN_URLS turn:<хост>:3478?transport=tcp и turns:<хост>:443.", ev)
        elif not tls443:
            self.add("advertised", DEGRADED, f"нет turns:…:{self.a.tls_port}", "под VPN и в корпоративных сетях часто открыт только TCP 443 с TLS",
                     "Добавьте turns:<turn-хост>:443?transport=tcp и поднимите TLS-листенер coturn на 443 (см. README).", ev)
        else:
            self.add("advertised", OK, f"раздаются TURN UDP + TCP/TLS (включая {self.a.tls_port})", "", "", ev)
        if not 60 <= self.ucr.ttl <= 86400:
            self.add("advertised", DEGRADED, f"TTL TURN-учёток {self.ucr.ttl} с вне разумных границ", "", "UCR_WEBRTC_TURN_TTL_SECONDS=300 (по умолчанию).")

    def check_listening(self) -> None:
        if self.a.external:
            return
        rc, out = run_ro(["ss", "-H", "-lntup"])
        if rc == 127:
            rc, out = run_ro(["ss", "-H", "-lntu"])
        if rc != 0:
            self.add("listening", SKIP, "список слушающих портов недоступен", "нет утилиты ss", "Установите iproute2.")
            return
        ls = parse_ss(out)
        want: dict[tuple[str, int], list[str]] = {}
        for u in self.urls:
            if u.scheme.startswith("turn") or u.scheme.startswith("stun"):
                want.setdefault(("udp" if u.transport == "udp" else "tcp", u.port), []).append(u.raw)
        if self.coturn:
            for p in self.coturn.plain_ports():
                want.setdefault(("udp", p), []).append("coturn listening-port")
                want.setdefault(("tcp", p), []).append("coturn listening-port")
            for p in self.coturn.tls_ports():
                want.setdefault(("tcp", p), []).append("coturn tls-listening-port")
        for (proto, port), why in sorted(want.items()):
            hits = [l for l in ls if l.proto == proto and l.port == port]
            ev = {"port": f"{port}/{proto}", "for": why, "listeners": [f"{l.ip} {l.process or '?'}" for l in hits]}
            if not hits:
                self.add("listening", DEGRADED, f"{port}/{proto}: никто не слушает",
                         "нужен для: " + ", ".join(why),
                         "Проверьте, что coturn запущен и что порт не выключен (no-tcp/no-udp/no-tls, нет cert).", ev)
                continue
            local_only = all(is_loopback(ip) for w in why for u in self.urls if u.raw == w for ip in self._resolve(u.host))
            if all(is_loopback(l.ip) for l in hits) and not (local_only and any(u.raw in why for u in self.urls)):
                self.add("listening", DEGRADED, f"{port}/{proto}: слушается только на loopback",
                         "снаружи недоступен", "Уберите ограничение listening-ip=127.0.0.1 в coturn.", ev)
                continue
            owners = {l.process for l in hits if l.process}
            if owners and "turnserver" not in owners and any("turns" in w or "turn" in w or "coturn" in w for w in why):
                self.add("listening", DEGRADED, f"{port}/{proto} занят не coturn: {', '.join(sorted(owners))}",
                         "TURN-клиенты попадут в другой сервис (типично: nginx на 443)",
                         "Дайте TURN отдельный IP для 443 или маршрутизацию по SNI (nginx stream ssl_preread / haproxy).", ev)
                continue
            self.add("listening", OK, f"{port}/{proto} слушается" + (f" ({', '.join(sorted(owners))})" if owners else ""), "", "", ev)

    def reconcile_proxied_ports(self) -> None:
        """A TLS/SNI proxy (haproxy, nginx stream) in front of coturn is a valid
        setup. 'Port owned by something else' is only a problem when TURN on
        that port does not work end to end: keep DEGRADED unless TLS, Allocate
        and relay data all passed for every TURN URL there."""
        def passed(check: str, u: "IceUrl") -> bool:
            return any(g.check == check and g.status == OK and g.title.startswith(u.label + ":") for g in self.findings)

        def checked(check: str, u: "IceUrl") -> bool:
            return any(g.check == check and g.title.startswith(u.label + ":") for g in self.findings)

        verified: list[int] = []
        for f in self.findings:
            if f.check != "listening" or f.status != DEGRADED or "занят не coturn" not in f.title:
                continue
            try:
                port_text, proto = str(f.evidence.get("port", "")).split("/", 1)
                if proto != "tcp":
                    continue
                port = int(port_text)
            except ValueError:
                continue
            urls = [u for u in self.urls if u.scheme.startswith("turn") and u.transport != "udp" and u.port == port]
            if not urls:
                continue
            if all((not u.scheme.startswith("turns") or passed("tls", u)) and passed("turn-probe", u) and
                   passed("relay", u) for u in urls):
                owners = f.title.split("занят не coturn:", 1)[-1].strip()
                f.status = INFO
                f.title = f"{port}/tcp: перед coturn стоит {owners} — маршрутизация TURN работает"
                f.detail = "TLS, Allocate" + (" и данные через relay" if any(checked("relay", u) for u in urls) else "") + \
                    " на этом порту прошли: " + ", ".join(u.label for u in urls)
                f.fix = ""
                f.evidence = {**f.evidence, "proxied_turn_verified": [u.label for u in urls]}
                verified.append(port)
        # coturn's own TLS/plain port that no client URL names is the proxy's
        # backend; loopback-only is then the intended layout, not a fault.
        if not verified:
            return
        for f in self.findings:
            if f.check != "listening" or f.status != DEGRADED or "только на loopback" not in f.title:
                continue
            why = list(f.evidence.get("for") or [])
            if str(f.evidence.get("port", "")).endswith("/tcp") and why and all(w == "coturn tls-listening-port" for w in why):
                f.status = INFO
                f.title = f"{f.evidence.get('port')}: backend coturn только на loopback — клиенты приходят через прокси"
                f.detail = "TURN через прокси на " + ", ".join(f"{p}/tcp" for p in verified) + " проверен целиком"
                f.fix = ""

    def check_coturn(self) -> None:
        c = self.coturn
        if not c:
            return
        ev = {"config": c.path or "(только командная строка)", "pid": self.coturn_pid,
              "listening_port": c.listening_port, "tls_ports": sorted(c.tls_ports()),
              "relay_range": [c.int("min-port", 49152), c.int("max-port", 65535)],
              "realm": c.get("realm"), "external_ip": c.all("external-ip"), "listening_ip": c.all("listening-ip"),
              "flags": sorted(c.flags & {"no-udp", "no-tcp", "no-tls", "no-udp-relay", "no-tcp-relay", "use-auth-secret", "no-auth", "lt-cred-mech"})}
        problems = 0
        if not c.has("use-auth-secret"):
            problems += 1
            self.add("coturn-config", FAIL, "coturn без use-auth-secret",
                     "UCR выдаёт временные учётки TURN REST API (HMAC от общего секрета); без use-auth-secret coturn их отвергает (401) → ICE 701",
                     "В turnserver.conf: use-auth-secret и static-auth-secret=<секрет UCR>.", ev)
        if c.has("no-auth"):
            problems += 1
            self.add("coturn-config", FAIL, "coturn в режиме no-auth (открытый relay)", "любой в интернете может гонять трафик через сервер",
                     "Уберите no-auth, включите use-auth-secret.", ev)
        if c.has("no-udp-relay"):
            problems += 1
            self.add("coturn-config", FAIL, "no-udp-relay: браузерам нужен UDP-relay", "WebRTC всегда запрашивает UDP relay (REQUESTED-TRANSPORT=UDP)",
                     "Уберите no-udp-relay.", ev)
        by_tr = {u.transport for u in self.urls if u.scheme.startswith("turn")}
        for flag, tr in (("no-udp", "udp"), ("no-tcp", "tcp"), ("no-tls", "tls")):
            if c.has(flag) and tr in by_tr:
                problems += 1
                self.add("coturn-config", DEGRADED, f"{flag} в coturn, но UCR раздаёт TURN/{tr.upper()}",
                         f"клиенты получают URL с транспортом {tr}, который coturn отключил → ICE 701",
                         f"Уберите {flag} из turnserver.conf (или уберите URL из UCR_WEBRTC_TURN_URLS).", ev)
        if "tls" in by_tr and not c.has("no-tls"):
            cert, pkey = c.get("cert"), c.get("pkey")
            if not cert or not pkey:
                problems += 1
                self.add("coturn-config", DEGRADED, "TLS: в coturn не заданы cert/pkey",
                         "без сертификата TLS-листенер coturn не работает → turns: даёт ICE 701",
                         "cert=/etc/letsencrypt/live/<turn-хост>/fullchain.pem и pkey=…/privkey.pem (доступны пользователю turnserver).", ev)
            else:
                for label, path in (("cert", cert), ("pkey", pkey)):
                    st = self._readable_by_turnserver(path)
                    if st is not True:
                        problems += 1
                        self.add("coturn-config", DEGRADED if st is False else SKIP, f"{label} {path}: " + ("не читается пользователем turnserver" if st is False else "права не проверены"),
                                 "coturn стартует, но TLS-листенер без ключа не поднимается" if st is False else "запустите ucr-doctor от root",
                                 "Права: chgrp turnserver <файл>; chmod 640, и права на каталоги live/ archive/ (или deploy-hook certbot)." if st is False else "", ev)
                if os.path.exists(cert):
                    self._cert_file_check(cert, ev)
            for u in self.urls:
                if u.transport == "tls" and u.port not in c.tls_ports():
                    self.add("coturn-config", INFO, f"{u.raw}: порт {u.port} не TLS-порт coturn ({sorted(c.tls_ports())})",
                             "работать будет только если перед coturn стоит TLS/SNI-прокси на этом порту — проверка TLS ниже это покажет",
                             "Либо tls-listening-port=443 (если 443 на этом IP свободен), либо второй экземпляр coturn, либо stream-прокси с ssl_preread на coturn.", ev)
        for u in self.urls:
            if u.transport in ("udp", "tcp") and u.scheme.startswith("turn") and u.port not in c.plain_ports():
                problems += 1
                self.add("coturn-config", DEGRADED, f"{u.raw}: coturn слушает {sorted(c.plain_ports())}, а не {u.port}", "",
                         "Согласуйте listening-port coturn и UCR_WEBRTC_TURN_URLS.", ev)
        lo, hi = c.int("min-port", 49152), c.int("max-port", 65535)
        if hi - lo < 200:
            self.add("coturn-config", DEGRADED, f"узкий relay-диапазон {lo}-{hi}", "каждый участник занимает порт(ы) relay",
                     "Расширьте min-port/max-port (например 49160-49999) и откройте его по UDP.", ev)
        if not c.all("external-ip"):
            self.add("coturn-config", INFO, "external-ip не задан", "нужен, если сервер за NAT (облако с приватным адресом); проверка relay ниже покажет адрес",
                     "external-ip=<публичный IP>/<приватный IP> при NAT.", ev)
        if not problems:
            self.add("coturn-config", OK, "конфигурация coturn согласована с URL UCR", "", "", ev)

    def _readable_by_turnserver(self, path: str) -> bool | None:
        try:
            st = os.stat(path)
        except PermissionError:
            return None
        except OSError:
            return False
        uid = proc_uid(self.coturn_pid) if self.coturn_pid else None
        if uid is None:
            return os.access(path, os.R_OK) or None
        if uid == 0:
            return True
        gids: set[int] = set()
        try:
            with open(f"/proc/{self.coturn_pid}/status") as fh:
                for line in fh:
                    if line.startswith("Gid:"):
                        gids.add(int(line.split()[2]))
                    if line.startswith("Groups:"):
                        gids |= {int(x) for x in line.split()[1:]}
        except OSError:
            pass
        mode = st.st_mode
        return bool((st.st_uid == uid and mode & 0o400) or (st.st_gid in gids and mode & 0o040) or mode & 0o004)

    def _cert_file_check(self, path: str, ev: dict) -> None:
        try:
            with open(path) as fh:
                pem = fh.read()
        except OSError:
            return
        n = pem.count("BEGIN CERTIFICATE")
        if n == 1:
            self.add("coturn-config", DEGRADED, f"{path}: в файле 1 сертификат (нет промежуточного)",
                     "часть клиентов (Android, Windows без кэша) не построит цепочку → TLS к TURN не пройдёт",
                     "Используйте fullchain.pem, а не cert.pem.", ev)
        rc, out = run_ro(["openssl", "x509", "-noout", "-enddate", "-in", path])
        m = re.search(r"notAfter=(.+)", out)
        if rc == 0 and m:
            exp = ssl.cert_time_to_seconds(m.group(1).strip())
            days = int((exp - time.time()) // 86400)
            ev["cert_file_days_left"] = days
            if days < 0:
                self.add("coturn-config", DEGRADED, f"{path}: сертификат истёк {-days} дн. назад", "",
                         "Обновите сертификат и перезапустите coturn (он не перечитывает cert сам).", ev)

    def check_secret(self) -> None:
        u = self.ucr
        if u.secret_problem:
            self.add("secret", FAIL, "секрет TURN в UCR некорректен", u.secret_problem, "Исправьте секрет UCR (см. README).")
            return
        if not u.secrets:
            self.add("secret", SKIP, "секрет TURN UCR недоступен", "сравнение с coturn и выдача тестовой учётки невозможны",
                     "На сервере запустите от root (читает окружение ucr-runtime) или укажите --env-file / --secret-file.")
            return
        ev = {"ucr_source": u.secret_source, "ucr": [s.fingerprint() for s in u.secrets]}
        if not self.coturn:
            self.add("secret", INFO, "секрет UCR найден; coturn локально не прочитан",
                     "совпадение проверит реальный Allocate ниже", "", ev)
            return
        realm = self.coturn.get("realm")
        turn = [SecretBytes(v.encode(), "coturn-static") for v in self.coturn.all("static-auth-secret")]
        db, dbpath = coturn_db_secrets(self.coturn, realm)
        turn += db
        ev["coturn"] = [s.fingerprint() for s in turn]
        if dbpath:
            ev["coturn_db"] = dbpath
        if not turn:
            self.add("secret", FAIL, "в coturn нет static-auth-secret", "учётки UCR проверять нечем",
                     "static-auth-secret=<секрет> в turnserver.conf (или turn_secret в БД coturn).", ev)
            return
        if u.secrets[0] in turn:
            self.add("secret", OK, "секрет UCR совпадает с coturn", "сравнены отпечатки, сами секреты не выводятся", "", ev)
            return
        if u.literal is not None and u.literal in turn:
            self.add("secret", FAIL, "в coturn записана hex-СТРОКА, а UCR подписывает декодированными байтами",
                     "UCR_WEBRTC_TURN_SECRET_HEX декодируется в 32 байта; coturn использует текст static-auth-secret как есть → каждая учётка UCR получает 401 → ICE 701",
                     "Секрет coturn должен быть 32-символьной строкой S [A-Za-z0-9-_], а UCR_WEBRTC_TURN_SECRET_HEX = hex(S). "
                     "Сгенерировать: S=$(openssl rand -base64 48 | tr -dc 'A-Za-z0-9' | head -c 32); printf %s \"$S\" | xxd -p -c 64", ev)
            return
        if any(s in turn for s in u.secrets[1:]):
            self.add("secret", FAIL, "coturn знает только ПРЕДЫДУЩИЙ секрет UCR", "новые учётки (текущий секрет) получают 401",
                     "ucr-runtime reconcile-turn-secrets … (см. spec/secret-management.md).", ev)
            return
        self.add("secret", FAIL, "секрет UCR не совпадает с coturn", "каждая TURN-учётка UCR получит 401 → ICE 701",
                 "Запишите в coturn тот же секрет (см. README) и перезапустите coturn.", ev)

    def _resolve(self, host: str) -> list[str]:
        if host in self.connect_to:
            return [self.connect_to[host]]
        try:
            infos = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except socket.gaierror:
            return []
        v4 = [i[4][0] for i in infos if i[0] == socket.AF_INET]
        v6 = [i[4][0] for i in infos if i[0] == socket.AF_INET6]
        return list(dict.fromkeys(v4 + v6))

    def _ssl_ctx(self, verify: bool = True, alpn: bool = False) -> ssl.SSLContext:
        if verify:
            ctx = ssl.create_default_context(cafile=self.a.ca_file) if self.a.ca_file else ssl.create_default_context()
            # Python >= 3.13 adds VERIFY_X509_STRICT by default; browsers do not
            # enforce those extra RFC 5280 rules, so mirror browser behaviour.
            if hasattr(ssl, "VERIFY_X509_STRICT"):
                ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT
        else:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
        if alpn:
            ctx.set_alpn_protocols(["stun.turn", "h2", "http/1.1"])
        return ctx

    def check_tls(self, u: IceUrl, addr: str) -> bool:
        ev: dict[str, Any] = {"url": u.raw, "address": addr}
        name = u.host
        try:
            ipaddress.ip_address(name)
            sni = None
        except ValueError:
            sni = name
        # 1) verified handshake with SNI (what browsers do)
        verified = False
        try:
            raw = socket.create_connection((addr, u.port), timeout=self.a.timeout)
        except OSError as e:
            self.add("tls", DEGRADED, f"{u.label}: TCP не устанавливается", str(e), "См. проверку TURN ниже.", ev)
            return False
        der_sni = None
        try:
            with self._ssl_ctx(True, alpn=True).wrap_socket(raw, server_hostname=sni or name) as s:
                verified = True
                cert = s.getpeercert()
                der_sni = s.getpeercert(binary_form=True)
                ev.update(protocol=s.version(), alpn=s.selected_alpn_protocol(),
                          subject=dict(x[0] for x in cert.get("subject", ())).get("commonName"),
                          san=[v for k, v in cert.get("subjectAltName", ()) if k == "DNS"][:8])
                if hasattr(s, "get_verified_chain"):
                    try:
                        ev["chain_len"] = len(s.get_verified_chain())
                    except Exception:  # noqa: BLE001
                        pass
                days = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
                ev["days_left"] = days
        except ssl.SSLCertVerificationError as e:
            ev["verify_error"] = e.verify_message
            reason = e.verify_message or str(e)
            hint = {
                "unable to get local issuer certificate": "сервер не отдаёт промежуточный сертификат (нужен fullchain) или сертификат самоподписанный",
                "self-signed certificate": "самоподписанный сертификат — браузеры его отвергнут",
                "certificate has expired": "сертификат истёк",
            }.get(reason, "")
            if "Hostname mismatch" in reason or "IP address mismatch" in reason:
                hint = f"сертификат выдан не на {name}"
            self.add("tls", DEGRADED, f"{u.label}: TLS-сертификат не принимается", f"{reason}. {hint}".strip(),
                     "Выпустите сертификат на имя TURN-хоста и укажите fullchain.pem в cert= coturn (или в TLS-прокси).", ev)
        except ssl.SSLError as e:
            ev["tls_error"] = e.reason or str(e)
            self.add("tls", DEGRADED, f"{u.label}: TLS-рукопожатие не проходит", e.reason or str(e),
                     "На этом порту нет TLS (coturn без cert/pkey или no-tls) — задайте cert/pkey.", ev)
            return False
        except OSError as e:
            ev["tls_error"] = str(e)
            self.add("tls", DEGRADED, f"{u.label}: TLS-рукопожатие оборвано", str(e),
                     "Проверьте, что на порту TLS-листенер coturn, а не другой сервис/фильтр DPI.", ev)
            return False
        # 2) without SNI: which certificate does a non-SNI client get?
        try:
            with socket.create_connection((addr, u.port), timeout=self.a.timeout) as r2, \
                    self._ssl_ctx(False).wrap_socket(r2, server_hostname=None) as s2:
                der_nosni = s2.getpeercert(binary_form=True)
                ev["same_cert_without_sni"] = der_nosni == der_sni if der_sni else None
        except (OSError, ssl.SSLError) as e:
            ev["without_sni"] = f"рукопожатие без SNI не прошло: {type(e).__name__}"
        if not verified:
            return False
        if ev.get("alpn") in ("h2", "http/1.1"):
            self.add("tls", DEGRADED, f"{u.label}: порт выбрал ALPN {ev['alpn']} — это веб-сервер",
                     "TLS на этом порту завершает HTTP-сервер (обычно nginx на 443), а не coturn",
                     "Маршрутизируйте по SNI до TLS (nginx stream ssl_preread / haproxy) или дайте TURN отдельный IP.", ev)
            return True
        if ev.get("days_left", 99) < 14:
            self.add("tls", DEGRADED, f"{u.label}: сертификат истекает через {ev['days_left']} дн.", "",
                     "Проверьте автопродление и перезапуск coturn после него (deploy-hook).", ev)
        else:
            self.add("tls", OK, f"{u.label}: TLS ок, сертификат действителен ещё {ev.get('days_left')} дн.", "", "", ev)
        return True

    def probe(self, u: IceUrl) -> None:
        ev: dict[str, Any] = {"url": u.raw}
        addrs = self._resolve(u.host)
        if not addrs:
            self.add("turn-probe", DEGRADED, f"{u.label}: имя не резолвится", "", "Проверьте DNS-запись TURN-хоста.", ev)
            self.probe_ok[u.raw] = False
            return
        addr = addrs[0]
        ev["address"] = addr
        if u.transport == "tls":
            self.check_tls(u, addr)
        ctx = self._ssl_ctx(True)
        sni = None if re.match(r"^[\d.:]+$", u.host) else u.host
        if u.transport == "tls":
            # TURN probe must not fail on cert trust (reported above) - browsers would, coturn-level liveness is separate.
            ctx = self._ssl_ctx(False)
        cred = None
        if u.scheme.startswith("turn") and self.ucr and self.ucr.secrets and not self.a.no_allocate:
            cred = mint_turn_credential(self.ucr.secrets[0], f"ucr-doctor-{secrets.token_hex(4)}", min(self.ucr.ttl, 120))
            ev["credential"] = "временная (TTL ≤120 с, не выводится)"
        t0 = time.monotonic()
        try:
            conn = TurnConnection(u, addr, self.a.timeout, ctx, sni)
        except ProbeError as e:
            self._probe_fail(u, e, ev)
            return
        try:
            if u.scheme.startswith("stun"):
                r = conn.transact(build_message(M_BINDING, C_REQUEST, []))
                m = r.get(A_XOR_MAPPED)
                ev["mapped"] = "%s:%d" % decode_xor_addr(m, r.tid) if m else None
                self.add("turn-probe", OK, f"{u.label}: STUN отвечает", "", "", ev)
                self.probe_ok[u.raw] = True
                conn.close()
                return
            first, alloc = turn_allocate(conn, *(cred or (None, None)))
            ev["rtt_ms"] = int((time.monotonic() - t0) * 1000)
            err = first.error()
            realm = (first.get(A_REALM) or b"").decode(errors="replace")
            if realm:
                ev["realm"] = realm
            if alloc:
                ev["relayed"] = "%s:%d" % alloc.relayed
                self.allocations.append((u, alloc))
                self.probe_ok[u.raw] = True
                addr_public = not is_private(addr)
                if addr_public and is_private(alloc.relayed[0]):
                    self.add("turn-probe", DEGRADED, f"{u.label}: relay-адрес приватный ({alloc.relayed[0]})",
                             "coturn за NAT без external-ip: браузеры получат недостижимый relay-кандидат",
                             "external-ip=<публичный IP>/<приватный IP> в turnserver.conf.", ev)
                else:
                    self.add("turn-probe", OK, f"{u.label}: Allocate с учёткой UCR — успех", "", "", ev)
                return
            if cred is None and err and err[0] == 401:
                self.probe_ok[u.raw] = True
                self.add("turn-probe", OK if self.a.external or self.a.no_allocate else INFO,
                         f"{u.label}: TURN отвечает (401 + realm/nonce)",
                         "аутентификация не проверялась (нет секрета UCR)" if not self.a.no_allocate else "аутентификация пропущена (--no-allocate)", "", ev)
                conn.close()
                return
            self.probe_ok[u.raw] = False
            code = err[0] if err else None
            ev["error"] = f"{code} {err[1]}" if err else "?"
            if code == 401:
                self.add("turn-probe", FAIL, f"{u.label}: учётка UCR отвергнута (401)",
                         "секрет UCR ≠ coturn, realm/секрет в БД coturn другой, или часы coturn ушли вперёд больше чем на TTL",
                         "См. проверки «secret» и «clock».", ev)
            elif code == 403:
                self.add("turn-probe", FAIL, f"{u.label}: 403 Forbidden", "запрет по IP/политике coturn (denied-peer-ip, allowed-peer-ip, no-tcp-relay)",
                         "Проверьте ограничения в turnserver.conf.", ev)
            elif code in (486, 508):
                self.add("turn-probe", DEGRADED, f"{u.label}: {code} — нет квоты/портов relay", ev["error"],
                         "Увеличьте total-quota/user-quota или диапазон min-port..max-port.", ev)
            else:
                self.add("turn-probe", DEGRADED, f"{u.label}: неожиданный ответ {ev['error']}", "", "", ev)
            conn.close()
        except ProbeError as e:
            conn.close()
            self._probe_fail(u, e, ev)

    def _probe_fail(self, u: IceUrl, e: ProbeError, ev: dict) -> None:
        self.probe_ok[u.raw] = False
        ev["error"] = e.kind
        why = {
            "tcp-timeout": ("порт не отвечает (фильтруется firewall/облачной группой безопасности или провайдером)",
                            "Откройте порт снаружи (ufw/iptables И firewall хостинга)."),
            "tcp-refused": ("на порту никто не слушает", "Включите этот листенер в coturn (порт, no-tcp/no-tls, cert/pkey)."),
            "udp-refused": ("на UDP-порту никто не слушает", "Проверьте listening-port coturn и no-udp."),
            "no-response": ("нет ответа (UDP режется или сервер не слушает)", "Откройте UDP-порт снаружи и проверьте coturn."),
            "tls-handshake": ("TLS-рукопожатие не прошло", "Задайте cert/pkey в coturn (fullchain) или проверьте TLS-прокси."),
            "not-stun": ("на порту отвечает не TURN (обычно HTTP-сервер)", "Маршрутизация по SNI или отдельный IP для TURN на 443."),
            "closed": ("сервер закрыл соединение без ответа TURN", "На порту другой сервис или TLS-прокси без бэкенда TURN."),
            "no-auth": ("relay выдан без аутентификации", "Уберите no-auth, включите use-auth-secret."),
        }.get(e.kind, (e.detail, ""))
        status = FAIL if e.kind == "no-auth" else DEGRADED
        self.add("turn-probe", status, f"{u.label}: {why[0]}", f"{e.kind}: {e.detail} — в браузере это ICE 701", why[1], ev)

    def check_relay_roundtrip(self) -> None:
        if not self.allocations:
            return
        udp_urls = [u for u, _ in self.allocations if u.transport == "udp"] or [self.allocations[0][0]]
        peer_url = udp_urls[0]
        try:
            addr = self._resolve(peer_url.host)[0]
            conn = TurnConnection(peer_url, addr, self.a.timeout, self._ssl_ctx(False),
                                  None if re.match(r"^[\d.:]+$", peer_url.host) else peer_url.host)
            cred = mint_turn_credential(self.ucr.secrets[0], f"ucr-doctor-peer-{secrets.token_hex(4)}", min(self.ucr.ttl, 120))
            _, peer = turn_allocate(conn, *cred)
        except (ProbeError, IndexError) as e:
            self.add("relay", SKIP, "второй relay для проверки данных не получен", str(e), "")
            return
        if not peer:
            self.add("relay", SKIP, "второй relay для проверки данных не получен", "", "")
            return
        try:
            for u, a in self.allocations:
                ev = {"from": u.label, "to": peer_url.label + " (второй relay)"}
                t0 = time.monotonic()
                r1, r2 = turn_permit(a, peer.relayed), turn_permit(peer, a.relayed)
                if r1.cls != C_SUCCESS or r2.cls != C_SUCCESS:
                    e = (r1.error() or r2.error() or (0, ""))
                    self.add("relay", DEGRADED, f"{u.label}: CreatePermission отклонён ({e[0]} {e[1]})",
                             "coturn запрещает пиров (denied-peer-ip / no-loopback-peers) — relay между участниками не пойдёт",
                             "Проверьте denied-peer-ip/allowed-peer-ip.", ev)
                    continue
                payload = secrets.token_bytes(16)
                turn_send(a, peer.relayed, payload)
                got = turn_recv_data(peer, self.a.timeout)
                back_ok = False
                if got and got[1] == payload:
                    turn_send(peer, a.relayed, payload[::-1])
                    back = turn_recv_data(a, self.a.timeout)
                    back_ok = bool(back and back[1] == payload[::-1])
                ev["roundtrip_ms"] = int((time.monotonic() - t0) * 1000)
                if back_ok:
                    self.add("relay", OK, f"{u.label}: данные прошли через relay туда и обратно", "", "", ev)
                else:
                    self.add("relay", DEGRADED, f"{u.label}: данные через relay не вернулись",
                             "Allocate работает, а пакеты между relay-адресами не ходят: firewall на relay-диапазоне или denied-peer-ip",
                             "Откройте UDP min-port..max-port coturn на firewall хоста и хостинга.", ev)
        finally:
            turn_release(peer)
            for _, a in self.allocations:
                turn_release(a)

    def check_clock(self) -> None:
        origin = self.a.origin or (self.ucr.public_origin if self.ucr else "")
        ev: dict[str, Any] = {}
        if not self.a.external:
            rc, out = run_ro(["timedatectl", "show", "-p", "NTPSynchronized", "--value"])
            if rc == 0:
                ev["ntp_synchronized"] = out.strip()
                if out.strip() == "no":
                    self.add("clock", DEGRADED, "часы сервера не синхронизированы по NTP",
                             "учётки TURN REST содержат время истечения: расхождение часов ucr-runtime и coturn > TTL даёт 401",
                             "Включите chrony/systemd-timesyncd: timedatectl set-ntp true.", ev)
        if not origin:
            if "ntp_synchronized" in ev and ev["ntp_synchronized"] == "yes":
                self.add("clock", OK, "часы синхронизированы по NTP", "", "", ev)
            elif not ev:
                self.add("clock", SKIP, "время не с чем сравнить", "", "Передайте --origin https://<ваш-домен>.")
            return
        try:
            req = urllib.request.Request(origin.rstrip("/") + "/healthz", method="HEAD")
            t0 = time.time()
            with urllib.request.urlopen(req, timeout=self.a.timeout, context=self._ssl_ctx(True)) as r:
                date = r.headers.get("Date")
            t1 = time.time()
        except urllib.error.HTTPError as e:
            date, t0, t1 = e.headers.get("Date"), time.time(), time.time()
        except (OSError, ValueError) as e:
            self.add("clock", SKIP, f"{origin}: время сервера не получено", str(e), "")
            return
        if not date:
            self.add("clock", SKIP, f"{origin}: нет заголовка Date", "", "")
            return
        remote = email.utils.parsedate_to_datetime(date).timestamp()
        skew = (t0 + t1) / 2 - remote
        ev.update(origin=origin, skew_seconds=round(skew, 1))
        ttl = self.ucr.ttl if self.ucr else 300
        if self.a.external:
            self.add("clock", INFO, f"часы этого компьютера расходятся с {origin} на {skew:+.0f} с",
                     "для TURN важны только часы ucr-runtime и coturn; локальные часы клиента не мешают", "", ev)
        elif abs(skew) > ttl:
            self.add("clock", FAIL, f"расхождение часов {skew:+.0f} с больше TTL учёток ({ttl} с)", "coturn отвергнет все учётки UCR (401)",
                     "Синхронизируйте часы (chrony/timesyncd) на хостах ucr-runtime и coturn.", ev)
        elif abs(skew) > 30:
            self.add("clock", DEGRADED, f"расхождение часов {skew:+.0f} с", "уменьшает реальный срок жизни учёток TURN",
                     "Синхронизируйте часы по NTP.", ev)
        else:
            self.add("clock", OK, f"расхождение часов с {origin}: {skew:+.1f} с", "", "", ev)

    def check_network(self) -> None:
        """Is the network we probe FROM trustworthy? (fake-IP VPN, UDP blocked, TCP intercepted)."""
        fake = sorted({u.host for u in self.urls if u.host not in self.connect_to
                       and (a := self._resolve(u.host)) and all(is_fake_ip(x) for x in a)})
        if fake:
            self.add("network", DEGRADED, "DNS вернул адреса 198.18.x.x (fake-IP) для: " + ", ".join(fake),
                     "так отвечает VPN/прокси в TUN-режиме (Clash, sing-box, v2rayN, Hiddify и т.п.): трафик к TURN идёт "
                     "через прокси, который обычно пропускает только HTTP/TLS. Результаты ниже — про прокси, а не про сервер; "
                     "в браузере под таким VPN TURN/TCP и TURN/UDP тоже дают ICE 701",
                     "Выключите VPN/TUN-режим (или добавьте TURN-хосты в исключения/«direct») и повторите проверку.",
                     {"hosts": fake, "range": str(FAKE_IP_NET)})
        if not self.a.egress_check:
            return
        ref = [parse_ice_url(f"stun:{EGRESS_REF}?transport=udp"), parse_ice_url(f"stun:{EGRESS_REF}?transport=tcp")]
        for u in ref:
            addrs = self._resolve(u.host)
            ev: dict[str, Any] = {"reference": u.raw, "address": addrs[0] if addrs else None}
            try:
                if not addrs:
                    raise ProbeError("dns", "имя не резолвится")
                conn = TurnConnection(u, addrs[0], self.a.timeout, None, None)
                conn.transact(build_message(M_BINDING, C_REQUEST, []))
                conn.close()
                self.add("network", OK, f"эталонный STUN по {u.transport.upper()} ({EGRESS_REF}) отвечает", "", "", ev)
            except ProbeError as e:
                ev["error"] = e.kind
                what = {"udp": "UDP из этой сети наружу не проходит", "tcp": "TCP из этой сети перехватывается или режется"}[u.transport]
                self.add("network", DEGRADED, f"{what} (эталон {EGRESS_REF} не ответил по STUN/{u.transport.upper()})",
                         f"{e.kind}: {e.detail}. Ошибки {u.transport.upper()} к вашему серверу ниже — вероятно, из-за сети, а не сервера",
                         "Повторите с другой сети (мобильный интернет без VPN) или на самом сервере.", ev)

    def check_firewall(self) -> None:
        if self.a.external:
            return
        ports: dict[str, int] = {}
        for u in self.urls:
            if u.scheme.startswith("turn"):
                ports[f"{u.port}/{'udp' if u.transport == 'udp' else 'tcp'}"] = u.port
        lo, hi = (self.coturn.int("min-port", 49152), self.coturn.int("max-port", 65535)) if self.coturn else (49152, 65535)
        seen = False
        for kind, argv in (("ufw", ["ufw", "status", "verbose"]), ("nft", ["nft", "list", "ruleset"]), ("iptables", ["iptables", "-S"])):
            rc, out = run_ro(argv)
            if rc == 127:
                continue
            if rc != 0 or not out.strip():
                self.add("firewall", SKIP, f"{kind}: правила не прочитаны", "нужен root", "sudo python3 tools/ucr_doctor.py")
                seen = True
                continue
            seen = True
            st, missing, summary = analyze_firewall(kind, out, ports, (lo, hi))
            ev = {"tool": kind, "missing": missing, "checked_ports": sorted(ports), "relay": f"{lo}-{hi}"}
            if st == OK:
                self.add("firewall", OK, summary, "эвристика по выводу правил", "", ev)
            else:
                self.add("firewall", DEGRADED, f"{summary}; не видно разрешений: {', '.join(missing)}",
                         "эвристика: правило может быть записано иначе — сверяйтесь с внешней проверкой",
                         "Разрешите порты (пример для ufw в README).", ev)
        if not seen:
            self.add("firewall", SKIP, "локальный firewall не обнаружен (ufw/nft/iptables нет)", "", "")
        self.add("firewall", INFO, "firewall хостинга (security groups) изнутри не виден",
                 "", "Запустите ucr-doctor во внешнем режиме с другого компьютера/сети (см. README).")

    def run(self) -> None:
        self.load_ucr()
        self.load_coturn()
        self.check_advertised()
        self.check_secret()
        self.check_coturn()
        self.check_listening()
        self.check_firewall()
        self.check_clock()
        self.check_network()
        for u in self.urls:
            self.probe(u)
        if self.ucr and self.ucr.secrets and not self.a.no_allocate:
            self.check_relay_roundtrip()
        self.reconcile_proxied_ports()
        turn = [u.raw for u in self.urls if u.scheme.startswith("turn")]
        if turn and not any(self.probe_ok.get(t) for t in turn):
            self.add("summary", FAIL, "ни один TURN URL не работает", "TURN недоступен ни по одному транспорту",
                     "Начните с первых ошибок выше.")


# --------------------------------------------------------------------------
# Report


def render_text(findings: list[Finding], status: str, meta: dict) -> str:
    lines = [f"ucr-doctor (только чтение) — режим: {meta['mode']}, {meta['generated_at']}", ""]
    order = ["network", "advertised", "secret", "coturn-config", "listening", "firewall", "clock", "tls", "turn-probe", "relay", "summary", "ucr-env"]
    groups: dict[str, list[Finding]] = {}
    for f in findings:
        groups.setdefault(f.check, []).append(f)
    titles = {"advertised": "URL, которые UCR раздаёт клиентам", "secret": "Секрет TURN (UCR ↔ coturn)",
              "coturn-config": "Конфигурация coturn", "listening": "Слушающие порты", "firewall": "Firewall",
              "clock": "Часы", "tls": "TLS", "turn-probe": "Реальный TURN Allocate", "relay": "Данные через relay",
              "summary": "Сводка", "ucr-env": "Окружение UCR",
              "network": "Сеть, из которой идёт проверка"}
    for key in order + [k for k in groups if k not in order]:
        if key not in groups:
            continue
        lines.append(f"== {titles.get(key, key)}")
        for f in groups[key]:
            lines.append(f"  [{STATUS_RU[f.status]}] {f.title}")
            if f.detail:
                lines.append(f"      почему: {f.detail}")
            if f.fix and f.status in (DEGRADED, FAIL, SKIP, INFO):
                lines.append(f"      что сделать: {f.fix}")
        lines.append("")
    bad = [f for f in findings if f.status in (DEGRADED, FAIL)]
    lines.append(f"ИТОГ: {STATUS_RU[status]} (код выхода {EXIT[status]})")
    for f in bad:
        lines.append(f"  - {f.title}" + (f" → {f.fix}" if f.fix else ""))
    return "\n".join(lines) + "\n"


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="ucr-doctor", description="Read-only TURN/ICE diagnostic for a UCR server.")
    p.add_argument("--external", action="store_true", help="внешний режим: только сетевые проверки, без чтения файлов сервера")
    p.add_argument("--env-file", action="append", help="EnvironmentFile ucr-runtime (можно несколько)")
    p.add_argument("--runtime-pid", type=int, help="pid ucr-runtime serve-realtime (иначе ищется автоматически)")
    p.add_argument("--no-proc", action="store_true", help="не читать /proc")
    p.add_argument("--turn-config", help="путь к turnserver.conf")
    p.add_argument("--turn-url", action="append", help="TURN/STUN URL (вместо UCR_WEBRTC_TURN_URLS), можно несколько")
    p.add_argument("--secret-file", help="манифест file-reload с секретом TURN (как UCR_WEBRTC_TURN_SECRET_FILE)")
    p.add_argument("--secret-hex-file", help="файл с 64 hex (как UCR_WEBRTC_TURN_SECRET_HEX)")
    p.add_argument("--ttl", type=int, help="переопределить TTL учёток")
    p.add_argument("--origin", help="публичный origin UCR для сверки часов, например https://app.example.org")
    p.add_argument("--connect-to", action="append", help="HOST=IP: подключаться к IP, сохраняя имя для SNI")
    p.add_argument("--ca-file", help="доверенный CA (для тестов)")
    p.add_argument("--timeout", type=float, default=3.0)
    p.add_argument("--egress-check", action="store_true",
                   help=f"проверить свою сеть: STUN-запрос по UDP и TCP к {EGRESS_REF} (сторонний сервер; по умолчанию выключено)")
    p.add_argument("--tls-port", type=int, default=443, help="TLS-порт, который должен быть у TURN для VPN/мобильных сетей (по умолчанию 443)")
    p.add_argument("--no-allocate", action="store_true", help="не выпускать учётку: только проверка, что TURN отвечает")
    p.add_argument("--json", action="store_true", help="вывод JSON")
    p.add_argument("--json-out", help="дополнительно записать JSON в файл")
    return p


def main(argv: list[str] | None = None) -> int:
    # Windows: a redirected stdout uses the ANSI code page (cp1251) - never crash on '→', '≠'.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            try:
                stream.reconfigure(errors="replace")
            except (ValueError, OSError):
                pass
    args = build_parser().parse_args(argv)
    if args.external and not args.turn_url:
        print("внешний режим: укажите --turn-url (например turns:turn.example.org:443?transport=tcp)", file=sys.stderr)
        return 3
    d = Doctor(args)
    d.run()
    status = overall(d.findings)
    meta = {"mode": "external" if args.external else "server",
            "generated_at": dt.datetime.now(dt.timezone.utc).astimezone().isoformat(timespec="seconds"),
            "host": socket.gethostname()}
    doc = {"tool": "ucr-doctor", "version": 1, "status": status, "exit_code": EXIT[status], **meta,
           "findings": [f.as_json() for f in d.findings]}
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(doc, fh, ensure_ascii=False, indent=2)
    if args.json:
        print(json.dumps(doc, ensure_ascii=False, indent=2))
    else:
        sys.stdout.write(render_text(d.findings, status, meta))
    return EXIT[status]


if __name__ == "__main__":
    sys.exit(main())
