"""PQC handshake probe (minicomp/handshake.py).

Most tests use a tiny FAKE TLS server in a thread, so they need no OpenSSL
and no network: it reads our ClientHello and answers with a hand-made
ServerHello, HelloRetryRequest or alert, depending on the scenario.
One test runs against a real OpenSSL 3.5+ s_server when one is installed
(set MINICOMP_OPENSSL to its path); it is skipped otherwise.
"""
import os
import random
import socket
import struct
import threading
import unittest
from unittest import mock

from minicomp import handshake as hs

H, X = hs.GROUPS["X25519MLKEM768"], hs.GROUPS["x25519"]


# ------------------------------------------------------------------ helpers
def parse_client_hello(msg: bytes):
    """Return (supported_groups, [(group, share_len)], padding_len) of a ClientHello."""
    assert msg[0] == hs.CLIENT_HELLO
    body = msg[4:4 + int.from_bytes(msg[1:4], "big")]
    pos = 2 + 32
    pos += 1 + body[pos]
    pos += 2 + int.from_bytes(body[pos:pos + 2], "big")
    pos += 1 + body[pos]
    end = pos + 2 + int.from_bytes(body[pos:pos + 2], "big")
    pos += 2
    groups, shares, padding = [], [], 0
    while pos < end:
        kind, n = struct.unpack(">HH", body[pos:pos + 4])
        ext = body[pos + 4:pos + 4 + n]
        pos += 4 + n
        if kind == 10:
            groups = [int.from_bytes(ext[2 + i:4 + i], "big") for i in range(0, len(ext) - 2, 2)]
        elif kind == 51:
            i = 2
            while i < len(ext):
                g, ln = struct.unpack(">HH", ext[i:i + 4])
                shares.append((g, ln))
                i += 4 + ln
        elif kind == 21:
            padding = n
    return groups, shares, padding


def server_hello(group: int, share_len: int = 0, hrr: bool = False) -> bytes:
    rnd = hs.HRR_RANDOM if hrr else os.urandom(32)
    ks = struct.pack(">H", group) if hrr else struct.pack(">HH", group, share_len) + bytes(share_len)
    exts = struct.pack(">HH", 43, 2) + b"\x03\x04" + struct.pack(">HH", 51, len(ks)) + ks
    body = b"\x03\x03" + rnd + b"\x20" + bytes(32) + b"\x13\x01\x00" + struct.pack(">H", len(exts)) + exts
    msg = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack(">H", len(msg)) + msg


def alert(code: int) -> bytes:
    return b"\x15\x03\x03\x00\x02\x02" + bytes([code])


class FakeServer:
    """Answers each connection like a TLS 1.3 server with the given policy.
    prefer: group order the server prefers; supports: groups it knows."""

    def __init__(self, prefer=(X, H), supports=(X, H), slow_close=1.0):
        self.prefer, self.supports, self.slow_close = prefer, supports, slow_close
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        self.hellos = []
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(conn,), daemon=True).start()

    def _serve(self, conn):
        with conn:
            conn.settimeout(self.slow_close)
            data = b""
            try:
                msg, overflow = b"", False
                while True:
                    while len(data) < 5:
                        chunk = conn.recv(65536)
                        if not chunk:
                            return
                        data += chunk
                    n = int.from_bytes(data[3:5], "big")
                    while len(data) < 5 + n:
                        chunk = conn.recv(65536)
                        if not chunk:
                            return
                        data += chunk
                    if n > hs.MAX_RECORD:
                        overflow = True
                    msg += data[5:5 + n]
                    data = data[5 + n:]
                    if len(msg) >= 4 and len(msg) >= 4 + int.from_bytes(msg[1:4], "big"):
                        break
            except socket.timeout:
                return                                      # stalled client: close
            if overflow:
                conn.sendall(alert(22))
                return
            groups, shares, _pad = parse_client_hello(msg)
            self.hellos.append((groups, shares))
            share_groups = [g for g, _ in shares]
            if len(set(share_groups)) != len(share_groups):
                conn.sendall(alert(47))
                return
            # Strict server preference: pick the best group the client lists;
            # answer with it if a share came, else ask for it (HelloRetryRequest).
            for g in self.prefer:
                if g in groups and g in self.supports:
                    if g in share_groups:
                        conn.sendall(server_hello(g, hs.SERVER_SHARE_LEN[g]))
                    else:
                        conn.sendall(server_hello(g, hrr=True))
                    return
            conn.sendall(alert(40))

    def close(self):
        self.sock.close()


def fast():
    """Make the probe quick in tests (no pauses)."""
    return mock.patch.object(hs, "PAUSE", 0)


# ------------------------------------------------------------------ tests
class BuildTests(unittest.TestCase):
    def test_hybrid_hello_has_a_1216_byte_share(self):
        groups, shares, _ = parse_client_hello(hs.client_hello([H, X], [H, X]))
        self.assertEqual(groups, [H, X])
        self.assertEqual(shares, [(H, 1216), (X, 32)])

    def test_mlkem_key_coefficients_are_below_q(self):
        key = hs._mlkem768_public_key()
        self.assertEqual(len(key), 1184)
        for i in range(0, 1152, 3):
            a = key[i] | ((key[i + 1] & 0x0F) << 8)
            b = (key[i + 1] >> 4) | (key[i + 2] << 4)
            self.assertLess(a, 3329)
            self.assertLess(b, 3329)

    def test_records_split_and_padding(self):
        msg = hs.client_hello([X], [X], padding=40000)
        self.assertEqual(parse_client_hello(msg)[2], 40000)
        recs = hs.records(msg)
        self.assertEqual(recs[0], hs.HANDSHAKE)
        self.assertEqual(int.from_bytes(recs[3:5], "big"), hs.MAX_RECORD)


class ParseTests(unittest.TestCase):
    def test_server_hello_hrr_and_alert(self):
        r = hs.parse_reply(server_hello(H, 1120))
        self.assertEqual((r.kind, r.group, r.share_len, r.version), ("server_hello", H, 1120, 0x0304))
        r = hs.parse_reply(server_hello(H, hrr=True))
        self.assertEqual((r.kind, r.group), ("hello_retry", H))
        self.assertEqual(hs.parse_reply(alert(22)).alert, "record_overflow")
        self.assertEqual(hs.parse_reply(b"").kind, "closed")

    def test_hostile_replies_never_crash_the_parser(self):
        rng = random.Random(1)
        good = server_hello(X, 32)
        for _ in range(3000):
            data = bytearray(good)
            for _ in range(rng.randint(1, 6)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            data = bytes(data[:rng.randint(0, len(data))])
            self.assertIsInstance(hs.parse_reply(data), hs.Reply)


class TargetTests(unittest.TestCase):
    def test_loopback_is_allowed_and_others_are_refused(self):
        self.assertEqual(hs.resolve_target("127.0.0.1", 443), ("127.0.0.1", 443))
        with mock.patch.dict(os.environ, {"MINICOMP_PROBE_ALLOW": ""}):
            with self.assertRaises(hs.ProbeError) as ctx:
                hs.resolve_target("8.8.8.8", 443)
        self.assertIn("authorised", str(ctx.exception))

    def test_allow_list_and_bad_values(self):
        with mock.patch.dict(os.environ, {"MINICOMP_PROBE_ALLOW": "192.0.2.7"}):
            self.assertEqual(hs.resolve_target("192.0.2.7", 8443), ("192.0.2.7", 8443))
        for host, port in (("127.0.0.1", 0), ("127.0.0.1", 70000), ("a b", 443),
                           ("x;rm -rf /", 443), ("", 443)):
            with self.assertRaises(hs.ProbeError):
                hs.resolve_target(host, port)

    def test_connection_budget(self):
        p = hs.Prober("127.0.0.1", 9, max_connections=0)
        with self.assertRaises(hs.ProbeError):
            p._connect()


class ProbeTests(unittest.TestCase):
    def run_against(self, **policy):
        server = FakeServer(**policy)
        self.addCleanup(server.close)
        with fast():
            report = hs.run_probe("127.0.0.1", server.port, slow_seconds=3)
        return {f.rule: f for f in report.findings}, report, server

    def test_server_that_prefers_classical_is_flagged(self):
        found, report, _ = self.run_against(prefer=(X, H))
        self.assertEqual(found["NET001"].severity, "ok")
        self.assertEqual(found["NET002"].severity, "warning")
        self.assertEqual(found["NET004"].severity, "ok")          # rejects duplicates
        self.assertEqual(found["NET005"].severity, "ok")          # record_overflow
        self.assertEqual(found["NET008"].severity, "ok")          # closes stalled hello
        self.assertLessEqual(len(report.replies), hs.MAX_CONNECTIONS)

    def test_pqc_first_server_and_hrr(self):
        found, _, _ = self.run_against(prefer=(H, X))
        self.assertEqual(found["NET002"].severity, "ok")
        self.assertEqual(found["NET003"].severity, "ok")          # asks for the hybrid

    def test_server_without_pqc(self):
        found, _, _ = self.run_against(prefer=(X,), supports=(X,))
        self.assertEqual(found["NET001"].severity, "warning")
        self.assertNotIn("NET002", found)
        self.assertNotIn("NET004", found)

    def test_non_tls_port_gives_a_clear_error(self):
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        self.addCleanup(s.close)

        def answer():
            conn, _ = s.accept()
            with conn:
                conn.recv(100)
                conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\n")
        threading.Thread(target=answer, daemon=True).start()
        with fast():
            report = hs.run_probe("127.0.0.1", s.getsockname()[1], slow_seconds=1)
        self.assertIn("TLS 1.3 server", report.error)


class RealOpenSSLTest(unittest.TestCase):
    def test_lab_server(self):
        try:
            exe = hs.find_openssl()
            if hs.openssl_version(exe)[1] < (3, 5):
                raise hs.ProbeError("old")
        except (hs.ProbeError, OSError):
            self.skipTest("OpenSSL 3.5+ not installed (set MINICOMP_OPENSSL)")
        with fast():
            report = hs.run_lab(exe, slow_seconds=1)
        found = {f.rule: f for f in report.findings}
        self.assertEqual(report.error, "")
        self.assertEqual(found["NET001"].severity, "ok")            # X25519MLKEM768 works
        self.assertEqual(found["NET005"].severity, "ok")
        self.assertIn("LAB", found)


if __name__ == "__main__":
    unittest.main()
