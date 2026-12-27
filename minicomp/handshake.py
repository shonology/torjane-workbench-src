"""
handshake.py - PQC TLS handshake probe (the workbench's Network view).

Why this exists
---------------
Post-quantum key exchange makes the first TLS message much bigger: a
classical X25519 key share is 32 bytes, the hybrid X25519MLKEM768 share is
1216 bytes.  That raises two questions for a server owner:
  * Does my server actually negotiate the post-quantum hybrid, or does it
    quietly fall back to classical crypto ("harvest now, decrypt later")?
  * Do the bigger, multi-record ClientHello messages open a door for
    denial of service (huge hellos, slow hellos, odd record sizes)?

The probe answers them by sending HAND-BUILT TLS 1.3 ClientHello messages and
reading only the server's first reply (ServerHello, HelloRetryRequest or an
alert).  It never finishes a handshake and never sends application data.

Safety rules (this is a network tool, so they are strict)
---------------------------------------------------------
  * Targets: loopback only (127.0.0.0/8, ::1).  Any other host must be named
    in the environment variable MINICOMP_PROBE_ALLOW (comma-separated), as a
    deliberate "I am authorised to test this" step.  The name is resolved
    ONCE, checked, and we connect to that checked IP, so DNS tricks cannot
    move us to another machine afterwards.
  * Limits: at most MAX_CONNECTIONS connections per run, a pause between
    them, a timeout on every socket, at most READ_LIMIT bytes read per reply,
    and the "slow hello" test is capped at SLOW_CAP seconds.
  * Lab mode (`probe --lab`) starts its own OpenSSL test server on
    127.0.0.1 with a throwaway certificate, and stops it afterwards.
  * Key shares are well-formed but random: no real keys are created, and
    nothing secret is ever sent.

Wire formats used here: RFC 8446 (TLS 1.3), draft-ietf-tls-ecdhe-mlkem
(X25519MLKEM768 = 0x11EC, client share = ML-KEM-768 key 1184 bytes || X25519
32 bytes; server share = ciphertext 1088 || X25519 32 = 1120 bytes), FIPS 203.
"""

from __future__ import annotations

import ipaddress
import os
import re
import secrets
import shutil
import socket
import struct
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

# ------------------------------------------------------------------ constants
TLS13 = 0x0304
HANDSHAKE, ALERT = 22, 21                  # record content types
CLIENT_HELLO, SERVER_HELLO = 1, 2          # handshake message types
MAX_RECORD = 16384                         # largest plaintext record (2^14)

# Named groups (IANA "TLS Supported Groups").
GROUPS = {
    "x25519": 0x001D,
    "secp256r1": 0x0017,
    "X25519MLKEM768": 0x11EC,
    "SecP256r1MLKEM768": 0x11EB,
    "MLKEM768": 0x0201,
}
GROUP_NAMES = {v: k for k, v in GROUPS.items()}
PQC_GROUPS = {0x11EC, 0x11EB, 0x11ED, 0x0200, 0x0201, 0x0202}
# Expected size of the SERVER's key share for each group (sanity check).
SERVER_SHARE_LEN = {0x001D: 32, 0x0017: 65, 0x11EC: 1120, 0x11EB: 65 + 1088, 0x0201: 1088}

# A HelloRetryRequest is a ServerHello with this fixed "random" (RFC 8446 4.1.3).
HRR_RANDOM = bytes.fromhex(
    "CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")

ALERTS = {10: "unexpected_message", 20: "bad_record_mac", 22: "record_overflow",
          40: "handshake_failure", 47: "illegal_parameter", 50: "decode_error",
          70: "protocol_version", 80: "internal_error", 109: "missing_extension",
          110: "unsupported_extension"}

# The P-256 generator point: a valid public key that is not anyone's key.
P256_G = bytes.fromhex(
    "04" "6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296"
    "4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5")

# Limits.
MAX_CONNECTIONS = 20
PAUSE = 0.2                 # seconds between connections
TIMEOUT = 5.0               # per socket operation
READ_LIMIT = 64 * 1024      # bytes read from one reply
SLOW_CAP = 30.0             # never hold a slow connection longer than this
# ClientHello sizes tried.  The extensions block has a 16-bit length, so a
# TLS 1.3 ClientHello can never be much bigger than 64 KB.
OVERSIZE_STEPS = (8 * 1024, 16 * 1024, 32 * 1024, 60 * 1024)


class ProbeError(Exception):
    """Bad target, missing OpenSSL, or a refused setting."""


# ------------------------------------------------------------------ key shares
def _mlkem768_public_key() -> bytes:
    """A well-formed but random ML-KEM-768 encapsulation key (1184 bytes).
    FIPS 203 makes servers check that every 12-bit coefficient is < q = 3329,
    so we encode 768 random coefficients below q, then a random 32-byte seed.
    Nobody knows a matching private key: we never need to decrypt anything."""
    q, out = 3329, bytearray()
    coeffs = [secrets.randbelow(q) for _ in range(768)]
    for a, b in zip(coeffs[0::2], coeffs[1::2]):   # two 12-bit values -> 3 bytes
        out += bytes((a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4))
    return bytes(out) + secrets.token_bytes(32)


def key_share_for(group: int) -> bytes:
    """Client key share bytes for a named group."""
    if group == 0x001D:
        return secrets.token_bytes(32)
    if group == 0x0017:
        return P256_G
    if group == 0x11EC:                            # ML-KEM first, then X25519
        return _mlkem768_public_key() + secrets.token_bytes(32)
    if group == 0x11EB:                            # P-256 first, then ML-KEM
        return P256_G + _mlkem768_public_key()
    if group == 0x0201:
        return _mlkem768_public_key()
    raise ProbeError(f"no key share builder for group 0x{group:04x}")


# ------------------------------------------------------------------ building
def _u8(n): return struct.pack(">B", n)
def _u16(n): return struct.pack(">H", n)
def _u24(n): return struct.pack(">I", n)[1:]
def _vec8(b): return _u8(len(b)) + b
def _vec16(b): return _u16(len(b)) + b


def _ext(kind: int, body: bytes) -> bytes:
    return _u16(kind) + _vec16(body)


def client_hello(groups: List[int], shares: List[int], padding: int = 0,
                 server_name: str = "") -> bytes:
    """A TLS 1.3 ClientHello HANDSHAKE MESSAGE (not yet split into records).
    groups = supported_groups in preference order; shares = groups that get a
    key share; padding = extra bytes in a padding extension (RFC 7685)."""
    exts = b""
    if server_name and not _is_ip(server_name):
        name = server_name.encode("ascii", "strict")
        exts += _ext(0, _vec16(_u8(0) + _vec16(name)))
    exts += _ext(43, _vec8(_u16(TLS13)))                       # supported_versions
    exts += _ext(10, _vec16(b"".join(_u16(g) for g in groups)))  # supported_groups
    sigs = (0x0403, 0x0503, 0x0603, 0x0804, 0x0805, 0x0806, 0x0807, 0x0401, 0x0501)
    exts += _ext(13, _vec16(b"".join(_u16(s) for s in sigs)))  # signature_algorithms
    entries = b"".join(_u16(g) + _vec16(key_share_for(g)) for g in shares)
    exts += _ext(51, _vec16(entries))                          # key_share
    exts += _ext(45, _vec8(_u8(1)))                            # psk modes: psk_dhe_ke
    if padding:
        exts += _ext(21, bytes(padding))                       # padding
    body = (_u16(0x0303) + secrets.token_bytes(32) + _vec8(secrets.token_bytes(32))
            + _vec16(b"".join(_u16(c) for c in (0x1301, 0x1302, 0x1303)))
            + _vec8(b"\x00") + _vec16(exts))
    return _u8(CLIENT_HELLO) + _u24(len(body)) + body


def records(message: bytes, size: int = MAX_RECORD) -> bytes:
    """Split a handshake message into TLS records of at most `size` bytes.
    size may be larger than 2^14 on purpose, to test the record-size limit."""
    out = b""
    for i in range(0, len(message), size):
        part = message[i:i + size]
        out += _u8(HANDSHAKE) + _u16(0x0301) + _u16(len(part)) + part
    return out


# ------------------------------------------------------------------ parsing
@dataclass
class Reply:
    """What the server said first."""
    kind: str = "none"          # server_hello | hello_retry | alert | closed | timeout | garbage
    group: int = 0              # negotiated group (or the one an HRR asks for)
    version: int = 0
    share_len: int = 0
    alert: str = ""
    seconds: float = 0.0
    detail: str = ""

    def text(self) -> str:
        if self.kind == "server_hello":
            return (f"ServerHello, group {group_name(self.group)}"
                    + (f", key share {self.share_len} bytes" if self.share_len else ""))
        if self.kind == "hello_retry":
            return f"HelloRetryRequest asking for {group_name(self.group)}"
        if self.kind == "alert":
            return f"alert: {self.alert}"
        return self.kind + (f" ({self.detail})" if self.detail else "")


def group_name(g: int) -> str:
    return GROUP_NAMES.get(g, f"0x{g:04x}")


def parse_reply(data: bytes) -> Reply:
    """Parse the first server flight.  Every length is checked against the
    data really received: a hostile server must not be able to crash us."""
    r = Reply()
    if not data:
        r.kind = "closed"
        return r
    if len(data) < 5:
        r.kind, r.detail = "garbage", "short record"
        return r
    ctype, _ver, length = struct.unpack(">BHH", data[:5])
    payload = data[5:5 + length]
    if ctype == ALERT and len(payload) >= 2:
        r.kind, r.alert = "alert", ALERTS.get(payload[1], f"alert {payload[1]}")
        return r
    if ctype != HANDSHAKE or len(payload) < 4 or payload[0] != SERVER_HELLO:
        r.kind, r.detail = "garbage", f"record type {ctype}"
        return r
    body = payload[4:4 + int.from_bytes(payload[1:4], "big")]
    try:
        pos = 2                                         # legacy_version
        random = body[pos:pos + 32]
        pos += 32
        pos += 1 + body[pos]                            # session id
        pos += 2 + 1                                    # cipher suite, compression
        ext_len = int.from_bytes(body[pos:pos + 2], "big")
        pos += 2
        end = min(len(body), pos + ext_len)
        hrr = random == HRR_RANDOM
        while pos + 4 <= end:
            kind = int.from_bytes(body[pos:pos + 2], "big")
            n = int.from_bytes(body[pos + 2:pos + 4], "big")
            ext = body[pos + 4:pos + 4 + n]
            pos += 4 + n
            if kind == 43 and len(ext) >= 2:
                r.version = int.from_bytes(ext[:2], "big")
            elif kind == 51 and len(ext) >= 2:
                r.group = int.from_bytes(ext[:2], "big")
                if not hrr and len(ext) >= 4:
                    r.share_len = int.from_bytes(ext[2:4], "big")
        r.kind = "hello_retry" if hrr else "server_hello"
    except (IndexError, ValueError):
        r.kind, r.detail = "garbage", "malformed ServerHello"
    return r


# ------------------------------------------------------------------ targets
def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def allowed_hosts() -> List[str]:
    raw = os.environ.get("MINICOMP_PROBE_ALLOW", "")
    return [h.strip().lower() for h in raw.split(",") if h.strip()]


def resolve_target(host: str, port: int) -> Tuple[str, int]:
    """Return the ONE checked IP address we are allowed to connect to."""
    if not isinstance(port, int) or not 1 <= port <= 65535:
        raise ProbeError("port must be 1..65535")
    if not re.fullmatch(r"[A-Za-z0-9.\-:\[\]]{1,253}", host or ""):
        raise ProbeError("bad host name")
    host = host.strip("[]")
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ProbeError(f"cannot resolve {host}: {exc}") from None
    ip = infos[0][4][0]
    if ipaddress.ip_address(ip).is_loopback:
        return ip, port
    if host.lower() in allowed_hosts() or ip in allowed_hosts():
        return ip, port
    raise ProbeError(
        f"{host} ({ip}) is not this computer. Only test servers you own or are "
        "authorised to test. To allow it, set MINICOMP_PROBE_ALLOW=" + host)


# ------------------------------------------------------------------ talking
class Prober:
    """Sends hellos to ONE checked address, within the connection budget."""

    def __init__(self, ip: str, port: int, server_name: str = "",
                 max_connections: int = MAX_CONNECTIONS):
        self.ip, self.port, self.server_name = ip, port, server_name
        self.left = max_connections
        self.family = socket.AF_INET6 if ":" in ip else socket.AF_INET

    def _connect(self) -> socket.socket:
        if self.left <= 0:
            raise ProbeError("connection budget used up")
        self.left -= 1
        time.sleep(PAUSE)
        s = socket.socket(self.family, socket.SOCK_STREAM)
        s.settimeout(TIMEOUT)
        s.connect((self.ip, self.port))
        return s

    def send(self, data: bytes, chunks: Optional[List[bytes]] = None) -> Reply:
        """Send `data` (or the given chunks, one send each) and parse the reply."""
        started = time.time()
        try:
            with self._connect() as s:
                for part in (chunks or [data]):
                    s.sendall(part)
                reply = parse_reply(_read_flight(s))
        except socket.timeout:
            reply = Reply(kind="timeout")
        except ConnectionResetError:
            reply = Reply(kind="closed", detail="connection reset")
        except OSError as exc:
            reply = Reply(kind="closed", detail=exc.strerror or type(exc).__name__)
        reply.seconds = time.time() - started
        return reply

    def hello(self, groups, shares, padding=0, record_size=MAX_RECORD) -> Reply:
        msg = client_hello(groups, shares, padding, self.server_name)
        return self.send(records(msg, record_size))

    def slow_hold(self, cap: float) -> Tuple[float, bool]:
        """Send 5 bytes of a record header and then nothing.  How long does
        the server keep the half-open handshake?  Returns (seconds, still_open)."""
        cap = max(1.0, min(cap, SLOW_CAP))
        started = time.time()
        try:
            with self._connect() as s:
                s.sendall(records(client_hello([0x001D], [0x001D]))[:5])
                s.settimeout(cap)
                try:
                    s.recv(1)                     # returns b"" when the server closes
                except socket.timeout:
                    return cap, True
                except OSError:
                    pass
        except OSError:
            pass
        return time.time() - started, False


def _read_flight(s: socket.socket) -> bytes:
    """Read the first record completely (bounded)."""
    data = b""
    while len(data) < READ_LIMIT:
        try:
            chunk = s.recv(4096)
        except socket.timeout:
            if data:
                break
            raise
        if not chunk:
            break
        data += chunk
        if len(data) >= 5:
            need = 5 + int.from_bytes(data[3:5], "big")
            if len(data) >= need:
                break
    return data[:READ_LIMIT]


# ------------------------------------------------------------------ the checks
@dataclass
class NetFinding:
    rule: str
    severity: str               # warning | info | ok
    title: str
    detail: str
    hint: str = ""


@dataclass
class ProbeReport:
    target: str
    server: str = ""
    findings: List[NetFinding] = field(default_factory=list)
    replies: List[Tuple[str, str]] = field(default_factory=list)   # (test, reply text)
    error: str = ""

    def add(self, *args, **kw):
        self.findings.append(NetFinding(*args, **kw))

    def as_dict(self) -> Dict:
        return {"target": self.target, "server": self.server, "error": self.error,
                "findings": [f.__dict__ for f in self.findings],
                "replies": [{"test": t, "reply": r} for t, r in self.replies]}

    def text(self) -> str:
        lines = [f"PQC handshake probe: {self.target}" + (f"  ({self.server})" if self.server else "")]
        if self.error:
            lines.append("error: " + self.error)
        lines.append("")
        mark = {"warning": "!!", "info": "--", "ok": "ok"}
        for f in self.findings:
            lines.append(f"[{mark.get(f.severity, '--')}] {f.rule} {f.title}")
            lines.append(f"     {f.detail}")
            if f.hint:
                lines.append(f"     fix: {f.hint}")
        if self.replies:
            lines.append("\nWhat the server answered:")
            for test, reply in self.replies:
                lines.append(f"  {test:34} {reply}")
        return "\n".join(lines)


def run_probe(host: str = "127.0.0.1", port: int = 4433, slow_seconds: float = 10.0,
              server_label: str = "") -> ProbeReport:
    """Run every check against one server.  At most MAX_CONNECTIONS connections."""
    ip, port = resolve_target(host, port)
    report = ProbeReport(f"{host}:{port}", server_label)
    p = Prober(ip, port, server_name=host)
    X, H = GROUPS["x25519"], GROUPS["X25519MLKEM768"]

    def note(test: str, reply: Reply) -> Reply:
        report.replies.append((test, reply.text()))
        return reply

    # Baseline: classical only.  If even this fails, nothing else makes sense.
    base = note("classical (x25519 only)", p.hello([X], [X]))
    if base.kind not in ("server_hello", "hello_retry"):
        report.error = (f"the server did not answer a normal TLS 1.3 hello ({base.text()}). "
                        "Is it a TLS 1.3 server on this port?")
        return report

    # NET001: does it negotiate the hybrid when that is all we offer?
    pqc = note("hybrid only (X25519MLKEM768)", p.hello([H], [H]))
    if pqc.kind == "server_hello" and pqc.group == H:
        ok_len = pqc.share_len == SERVER_SHARE_LEN[H]
        report.add("NET001", "ok" if ok_len else "warning",
                   "post-quantum hybrid key exchange supported",
                   f"The server chose X25519MLKEM768; its key share is {pqc.share_len} bytes"
                   + ("" if ok_len else f" (expected {SERVER_SHARE_LEN[H]}: non-standard)") + ".")
    else:
        report.add("NET001", "warning", "no post-quantum key exchange",
                   f"Offered only X25519MLKEM768; the server answered: {pqc.text()}. "
                   "Recorded traffic could be decrypted later by a quantum computer "
                   "(harvest now, decrypt later).",
                   "Use OpenSSL 3.5+ (or another PQC-capable TLS library) and enable "
                   "X25519MLKEM768 in the server's groups list.")

    # NET002: both offered, hybrid first, both with key shares: which wins?
    both = note("hybrid + classical, hybrid first", p.hello([H, X], [H, X]))
    if pqc.kind == "server_hello" and pqc.group == H:
        if both.kind == "server_hello" and both.group == X:
            report.add("NET002", "warning", "server prefers classical over post-quantum",
                       "When the client offers both, the server picks x25519. Every normal "
                       "client then gets no quantum protection, although the server could "
                       "give it.",
                       "Put X25519MLKEM768 first in the server's groups list.")
        elif both.kind == "server_hello" and both.group == H:
            report.add("NET002", "ok", "post-quantum preferred when both are offered",
                       "The server picks X25519MLKEM768 over x25519.")
        # NET003: client lists hybrid first but only sends a classical share.
        # A server that prefers PQC should answer HelloRetryRequest(hybrid).
        retry = note("hybrid listed, only x25519 share", p.hello([H, X], [X]))
        if retry.kind == "hello_retry" and retry.group == H:
            report.add("NET003", "ok", "asks for the hybrid when the client sent only classical",
                       "HelloRetryRequest for X25519MLKEM768: costs one round trip, keeps "
                       "quantum protection.")
        elif retry.kind == "server_hello" and retry.group == X:
            report.add("NET003", "info", "accepts classical without asking for the hybrid",
                       "A client that lists the hybrid but sends only an x25519 share gets "
                       "x25519. This saves a round trip; a network attacker cannot force it, "
                       "because TLS 1.3 signs the whole handshake, but such clients stay "
                       "classical.")

    # NET004: duplicate key shares for one group are forbidden (RFC 8446 4.2.8).
    # (Only meaningful when the server supports the hybrid at all.)
    hybrid_ok = pqc.kind == "server_hello" and pqc.group == H
    dup = note("duplicate key shares (2 x hybrid)", p.hello([H, X], [H, H])) if hybrid_ok \
        else Reply(kind="skipped")
    if dup.kind == "skipped":
        pass
    elif dup.kind == "alert" or dup.kind == "closed":
        report.add("NET004", "ok", "rejects duplicate key shares", f"Answer: {dup.text()}.")
    elif dup.kind in ("server_hello", "hello_retry"):
        report.add("NET004", "info", "does not check for duplicate key shares",
                   "Clients MUST NOT send two shares for one group; RFC 8446 (4.2.8) lets the "
                   "server check this but does not require it. Not checking means a client "
                   "can make it parse extra 1216-byte shares it will never use.",
                   "Nothing to fix in the configuration; a stricter TLS library may check it.")

    # NET005: a single record above 2^14 bytes must be refused (record_overflow).
    big = note("one 20 KB record (limit is 16 KB)",
               p.hello([H, X], [H], padding=18000, record_size=1 << 15))
    if big.kind in ("server_hello", "hello_retry"):
        report.add("NET005", "warning", "accepts records larger than 16 KB",
                   "RFC 8446 limits a record to 2^14 bytes; this server took a bigger one, so "
                   "it buffers more per record than the standard allows.",
                   "Update the TLS library.")
    else:
        report.add("NET005", "ok", "refuses records larger than 16 KB", f"Answer: {big.text()}.")

    # NET006: how big a ClientHello (split into legal records) will it buffer?
    largest = 0
    for size in OVERSIZE_STEPS:
        r = note(f"ClientHello of {size // 1024} KB", p.hello([H, X], [H], padding=size))
        if r.kind in ("server_hello", "hello_retry"):
            largest = size
        else:
            break
    if largest >= OVERSIZE_STEPS[-1]:
        report.add("NET006", "info", f"accepts a ClientHello of {largest // 1024} KB",
                   "That is about the largest a TLS 1.3 ClientHello can be (its extensions "
                   "have a 16-bit length). Each unauthenticated connection can make the server "
                   "buffer and parse this much; a hybrid hello needs only about 1.5 KB. This "
                   "alone is not a vulnerability, but with no connection or rate limit it "
                   "multiplies.",
                   "Rate-limit new handshakes per client IP and cap concurrent half-open "
                   "handshakes at the front end.")
    else:
        report.add("NET006", "ok" if largest else "warning",
                   f"largest ClientHello accepted: {largest // 1024} KB",
                   "Bigger hellos were refused, which limits per-connection memory."
                   if largest else "Even the 8 KB hello was refused. Normal hybrid hellos are "
                   "about 1.5 KB, but some clients send bigger ones; check that they connect.")

    # NET007: fragmented hello (legal): many small records.
    msg = client_hello([H, X], [H], server_name=host)
    frag = note("hybrid hello in 64-byte records", p.send(records(msg, 64)))
    report.add("NET007", "ok" if frag.kind in ("server_hello", "hello_retry") else "info",
               "fragmented ClientHello " + ("reassembled" if frag.kind in
                                            ("server_hello", "hello_retry") else "refused"),
               f"The 1.5 KB hybrid hello split into {len(msg) // 64 + 1} records: "
               f"{frag.text()}. Middleboxes that cannot reassemble this break PQC TLS.")

    # NET008: slow hello: how long is a half-open handshake kept?
    held, still_open = p.slow_hold(slow_seconds)
    report.replies.append(("5 bytes, then silence", f"held {held:.1f} s"
                           + (" (still open)" if still_open else "")))
    if still_open:
        report.add("NET008", "warning", f"keeps a stalled handshake open for {held:.0f} s or more",
                   "Each client can hold a connection slot by sending a few bytes and then "
                   "nothing (Slowloris style). Big multi-record PQC hellos make slow senders "
                   "look normal, so a timeout matters more.",
                   "Set a handshake timeout of a few seconds (e.g. nginx "
                   "ssl_handshake_timeout / client_header_timeout, HAProxy timeout "
                   "client-hs) and limit connections per IP.")
    else:
        report.add("NET008", "ok", f"closes a stalled handshake after {held:.0f} s", "")
    return report


# ------------------------------------------------------------------ lab server
def find_openssl(path: str = "") -> str:
    exe = path or os.environ.get("MINICOMP_OPENSSL", "") or shutil.which("openssl") or ""
    if not exe or not os.path.isfile(exe):
        raise ProbeError("OpenSSL not found. Install OpenSSL 3.5 or newer (MSYS2 UCRT64: "
                         "pacman -S mingw-w64-ucrt-x86_64-openssl) or pass --openssl PATH.")
    return os.path.abspath(exe)


def openssl_version(exe: str) -> Tuple[str, Tuple[int, int]]:
    out = subprocess.run([exe, "version"], capture_output=True, text=True,
                         timeout=10, check=False).stdout.strip()
    m = re.search(r"OpenSSL (\d+)\.(\d+)", out)
    if not m:
        raise ProbeError(f"{exe} does not look like OpenSSL ({out[:60]!r})")
    return out, (int(m.group(1)), int(m.group(2)))


class LabServer:
    """`openssl s_server` on 127.0.0.1, with a throwaway certificate.
    Use as `with LabServer() as lab: run_probe("127.0.0.1", lab.port)`."""

    def __init__(self, openssl: str = "", groups: str = ""):
        self.exe = find_openssl(openssl)
        self.version, ver = openssl_version(self.exe)
        if ver < (3, 5):
            raise ProbeError(f"{self.version} has no post-quantum key exchange; "
                             "OpenSSL 3.5 or newer is needed for the lab server.")
        if groups and not re.fullmatch(r"[A-Za-z0-9:]{1,200}", groups):
            raise ProbeError("bad --lab-groups value")
        self.groups, self.proc, self.tmp, self.port = groups, None, None, 0

    def __enter__(self) -> "LabServer":
        self.tmp = tempfile.TemporaryDirectory(prefix="minicomp-lab-")
        key = os.path.join(self.tmp.name, "key.pem")
        cert = os.path.join(self.tmp.name, "cert.pem")
        subprocess.run([self.exe, "req", "-x509", "-newkey", "ec", "-pkeyopt",
                        "ec_paramgen_curve:P-256", "-nodes", "-days", "1",
                        "-subj", "/CN=localhost", "-keyout", key, "-out", cert],
                       capture_output=True, timeout=30, check=True)
        with socket.socket() as s:                    # pick a free port on loopback
            s.bind(("127.0.0.1", 0))
            self.port = s.getsockname()[1]
        cmd = [self.exe, "s_server", "-accept", f"127.0.0.1:{self.port}", "-cert", cert,
               "-key", key, "-tls1_3", "-www", "-quiet"]
        if self.groups:
            cmd += ["-groups", self.groups]
        self.proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                     stderr=subprocess.DEVNULL)
        deadline = time.time() + 10
        while time.time() < deadline:                 # wait until it listens
            if self.proc.poll() is not None:
                self.__exit__(None, None, None)
                raise ProbeError("the OpenSSL lab server did not start")
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.5).close()
                return self
            except OSError:
                time.sleep(0.1)
        self.__exit__(None, None, None)
        raise ProbeError("the OpenSSL lab server did not start listening")

    def __exit__(self, *exc):
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
        if self.tmp:
            self.tmp.cleanup()
            self.tmp = None


def run_lab(openssl: str = "", groups: str = "", slow_seconds: float = 10.0) -> ProbeReport:
    """Start a local OpenSSL test server, probe it, stop it."""
    with LabServer(openssl, groups) as lab:
        label = f"lab: {lab.version.split('(')[0].strip()} s_server" + (
            f", groups {groups}" if groups else ", default groups")
        report = run_probe("127.0.0.1", lab.port, slow_seconds, label)
    report.findings.append(NetFinding(
        "LAB", "info", "this was OpenSSL's test server",
        "s_server is a test tool with no handshake timeout, so NET008 always shows here. "
        "Probe your real server (nginx, HAProxy, ...) for its own limits."))
    return report
