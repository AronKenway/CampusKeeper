"""Unit tests for built-in RFC 8484 local DoH proxy and Windows 10 full DoH parity."""

import pathlib
import socket
import struct
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import doh_proxy
import privacy_guard


def make_dns_response(query: bytes, ip: str = "93.184.216.34", ttl: int = 120) -> bytes:
    txid = query[:2]
    question = query[12:]
    header = txid + struct.pack("!HHHHH", 0x8180, 1, 1, 0, 0)
    answer = b"\xc0\x0c" + struct.pack("!HHIH", 1, 1, ttl, 4) + socket.inet_aton(ip)
    return header + question + answer


class DohProxyTests(unittest.TestCase):
    def test_parses_question_and_extracts_clamped_ttl(self):
        q = doh_proxy.build_test_query("Example.COM")
        self.assertEqual(doh_proxy.parse_dns_question(q), ("example.com", 1, 1))
        resp = make_dns_response(q, ttl=180)
        self.assertEqual(doh_proxy.extract_min_ttl(resp), 180)
        resp_low = make_dns_response(q, ttl=5)
        self.assertEqual(doh_proxy.extract_min_ttl(resp_low), doh_proxy.MIN_CACHE_TTL)

    def test_udp_tcp_forwarding_caching_and_failover(self):
        # Bind an ephemeral high port for isolated unit testing
        probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()

        proxy = doh_proxy.LocalDohProxy("alidns", listen_ip="127.0.0.1", listen_port=port)
        bad_pool = mock.Mock()
        bad_pool.query.side_effect = RuntimeError("primary timeout")
        good_pool = mock.Mock()
        good_pool.query.side_effect = lambda wire, timeout=4.0: make_dns_response(wire, "203.0.113.5", ttl=120)
        proxy._pools = [bad_pool, good_pool]

        ok, _ = proxy.start()
        self.assertTrue(ok)
        try:
            q1 = doh_proxy.build_test_query("test.campus.local")
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(3)
                s.sendto(q1, ("127.0.0.1", port))
                r1, _ = s.recvfrom(4096)
                self.assertEqual(r1[:2], q1[:2])
                self.assertEqual(good_pool.query.call_count, 1)

                # Second query with different txid must hit cache without calling upstream!
                tx2 = b"\x77\x66"
                s.sendto(tx2 + q1[2:], ("127.0.0.1", port))
                r2, _ = s.recvfrom(4096)
                self.assertEqual(r2[:2], tx2)
                self.assertEqual(good_pool.query.call_count, 1)

            # TCP query must also work seamlessly
            with socket.create_connection(("127.0.0.1", port), timeout=3) as ts:
                ts.sendall(struct.pack("!H", len(q1)) + q1)
                rlen = struct.unpack("!H", ts.recv(2))[0]
                r3 = ts.recv(rlen)
                self.assertEqual(r3[:2], q1[:2])

            stats = proxy.stats()
            self.assertTrue(stats["running"])
            self.assertEqual(stats["queries_total"], 3)
            self.assertEqual(stats["cache_hits"], 2)
        finally:
            proxy.stop()

    def test_privacy_audit_recognizes_local_doh_engine_as_fully_protected(self):
        adapter = {"guid": "11111111-1111-1111-1111-111111111111", "dns_servers": ["127.0.0.53", "223.5.5.5"]}
        report = privacy_guard.inspect_adapter_dns_privacy(
            adapter,
            local_doh_stats={"running": True, "preset_name": "阿里公共 DNS (DoH)", "queries_total": 42, "cache_hits": 15},
        )
        self.assertEqual(report["status"], "protected")
        self.assertTrue(report["doh_enabled"])
        self.assertIn("已开启内置 DoH 加密引擎", report["summary"])

        # Safe fallback script includes primary 127.0.0.53 + public fallback; strict uses 127.0.0.53 only
        safe_script = privacy_guard.build_apply_local_doh_script(11, "alidns", strict=False)
        self.assertIn("'127.0.0.53', '223.5.5.5'", safe_script)
        strict_script = privacy_guard.build_apply_local_doh_script(11, "alidns", strict=True)
        self.assertIn("@('127.0.0.53')", strict_script)


if __name__ == "__main__":
    unittest.main()
