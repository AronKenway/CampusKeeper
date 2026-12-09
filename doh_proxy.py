"""Built-in local RFC 8484 DoH (DNS-over-HTTPS) proxy for Windows 10 / 11 parity.

Listens on 127.0.0.53:53 (UDP + TCP, no admin rights required on Windows) and
forwards raw DNS wire queries over TLS-verified HTTPS directly to upstream DoH
bootstrap IPs (zero DNS bootstrap loops, persistent Keep-Alive connections,
and an in-memory TTL cache).
"""

from __future__ import annotations

from collections import OrderedDict
from concurrent.futures import ThreadPoolExecutor
import http.client
import logging
import os
import socket
import ssl
import struct
import threading
import time
from typing import Any

try:
    import certifi
except Exception:
    certifi = None


logger = logging.getLogger("campus_keeper")

LOCAL_DOH_LISTEN_IP = "127.0.0.53"
LOCAL_DOH_LISTEN_PORT = 53
MIN_CACHE_TTL = 30
MAX_CACHE_TTL = 600
MAX_CACHE_ENTRIES = 2048
IP_UNICAST_IF = 31  # Windows IPPROTO_IP option to pin outbound socket to a physical adapter


# Verified HTTP/1.1 RFC 8484 upstream servers (direct bootstrap IP + TLS hostname + path)
LOCAL_DOH_UPSTREAMS: dict[str, dict[str, Any]] = {
    "alidns": {
        "name": "阿里公共 DNS (DoH)",
        "endpoints": [
            ("223.5.5.5", "dns.alidns.com", "/dns-query"),
            ("223.6.6.6", "dns.alidns.com", "/dns-query"),
        ],
        "fallback_ip": "223.5.5.5",
        "dynamic_bootstrap": False,
    },
    "dnspod": {
        "name": "腾讯 DNSPod (DoH)",
        "endpoints": [
            ("1.12.12.12", "doh.pub", "/dns-query"),
            ("120.53.53.53", "doh.pub", "/dns-query"),
        ],
        "fallback_ip": "119.29.29.29",
        "dynamic_bootstrap": False,
    },
    "doh360": {
        "name": "360 安全 DNS (DoH)",
        "endpoints": [
            ("221.181.72.233", "doh.360.cn", "/dns-query"),
            ("39.156.84.71", "doh.360.cn", "/dns-query"),
            ("111.7.73.60", "doh.360.cn", "/dns-query"),
        ],
        "fallback_ip": "101.226.4.6",
        "dynamic_bootstrap": True,
    },
    "cloudflare": {
        "name": "Cloudflare (DoH)",
        "endpoints": [
            ("1.1.1.1", "cloudflare-dns.com", "/dns-query"),
            ("1.0.0.1", "cloudflare-dns.com", "/dns-query"),
        ],
        "fallback_ip": "1.1.1.1",
        "dynamic_bootstrap": False,
    },
}

DEFAULT_PROBE_ORDER = ("alidns", "dnspod", "doh360", "cloudflare")


def _is_usable_public_ipv4(ip: str) -> bool:
    """Return True if ip is a non-private, non-loopback, non-Fake-IP (198.18.0.0/15) IPv4."""
    try:
        packed = socket.inet_aton(ip)
    except OSError:
        return False
    a, b = packed[0], packed[1]
    if a in (0, 10, 127):
        return False
    if a == 100 and 64 <= b <= 127:
        return False
    if a == 169 and b == 254:
        return False
    if a == 172 and 16 <= b <= 31:
        return False
    if a == 192 and b == 168:
        return False
    if a == 198 and b in (18, 19):  # TUN/VPN Fake-IP range
        return False
    if a >= 224:
        return False
    return True


def resolve_bootstrap_ips(hostname: str) -> list[str]:
    """Best-effort resolve live public IPv4s for CDN-backed DoH hosts (filtering out Fake-IPs)."""
    ips: list[str] = []
    try:
        for info in socket.getaddrinfo(hostname, 443, socket.AF_INET, socket.SOCK_STREAM):
            ip = info[4][0]
            if _is_usable_public_ipv4(ip) and ip not in ips:
                ips.append(ip)
    except OSError:
        pass
    return ips


def _make_ssl_context() -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if certifi is not None:
        try:
            ctx.load_verify_locations(cafile=certifi.where())
        except Exception:
            pass
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def parse_dns_question(packet: bytes) -> tuple[str, int, int] | None:
    """Extract (qname_lower, qtype, qclass) from an RFC 1035 DNS message."""
    if len(packet) < 12:
        return None
    qdcount = struct.unpack("!H", packet[4:6])[0]
    if qdcount < 1:
        return None
    idx = 12
    labels = []
    limit = len(packet)
    while idx < limit:
        length = packet[idx]
        idx += 1
        if length == 0:
            break
        if length & 0xC0:
            return None  # compressed question not expected in queries
        if idx + length > limit:
            return None
        labels.append(packet[idx : idx + length].decode("ascii", errors="replace").lower())
        idx += length
    if idx + 4 > limit:
        return None
    qtype, qclass = struct.unpack("!HH", packet[idx : idx + 4])
    return (".".join(labels), qtype, qclass)


def extract_min_ttl(response: bytes) -> int:
    """Inspect answer section TTLs and return a safe clamped cache TTL in seconds."""
    if len(response) < 12:
        return MIN_CACHE_TTL
    rcode = response[3] & 0x0F
    if rcode != 0:
        return 0  # Do not cache NXDOMAIN/SERVFAIL aggressively
    qdcount, ancount = struct.unpack("!HH", response[4:8])
    if ancount == 0:
        return MIN_CACHE_TTL

    idx = 12
    limit = len(response)
    for _ in range(qdcount):
        while idx < limit:
            length = response[idx]
            if length == 0:
                idx += 1
                break
            if length & 0xC0 == 0xC0:
                idx += 2
                break
            idx += 1 + length
        idx += 4

    min_ttl = MAX_CACHE_TTL
    found_ttl = False
    for _ in range(ancount):
        if idx >= limit:
            break
        while idx < limit:
            length = response[idx]
            if length == 0:
                idx += 1
                break
            if length & 0xC0 == 0xC0:
                idx += 2
                break
            idx += 1 + length
        if idx + 10 > limit:
            break
        _rtype, _rclass, ttl, rdlen = struct.unpack("!HHIH", response[idx : idx + 10])
        idx += 10 + rdlen
        found_ttl = True
        if ttl < min_ttl:
            min_ttl = ttl

    if not found_ttl:
        return MIN_CACHE_TTL
    return max(MIN_CACHE_TTL, min(MAX_CACHE_TTL, int(min_ttl)))


def build_servfail_response(query: bytes) -> bytes:
    if len(query) < 12:
        return b""
    txid = query[:2]
    flags = 0x8182  # QR=1, RD=1, RA=1, RCODE=2 (SERVFAIL)
    return txid + struct.pack("!HHHHH", flags, 0, 0, 0, 0)


def build_test_query(domain: str = "www.msftconnecttest.com") -> bytes:
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.strip(".").split(".")) + b"\x00"
    return b"\x43\x4b\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + qname + b"\x00\x01\x00\x01"


class _DirectIPHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection that dials a bootstrap IP directly while verifying the real TLS hostname.

    When a physical egress adapter (source_ip + interface_index) is supplied on Windows,
    it attempts direct physical-adapter binding (IP_UNICAST_IF) first so domestic DoH
    endpoints bypass VPN TUN interference, falling back cleanly to the default OS route.
    """

    def __init__(
        self,
        bootstrap_ip: str,
        tls_hostname: str,
        *,
        timeout: float = 4.0,
        context: ssl.SSLContext,
        source_ip: str = "",
        interface_index: int = 0,
    ):
        super().__init__(tls_hostname, 443, timeout=timeout, context=context)
        self._bootstrap_ip = bootstrap_ip
        self._tls_hostname = tls_hostname
        self._source_ip = source_ip
        self._interface_index = int(interface_index or 0)

    def _dial_raw_socket(self, *, bind_physical: bool, dial_timeout: float) -> socket.socket:
        if bind_physical and self._source_ip and self._interface_index > 0 and os.name == "nt":
            raw = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                raw.settimeout(dial_timeout)
                raw.bind((self._source_ip, 0))
                raw.setsockopt(socket.IPPROTO_IP, IP_UNICAST_IF, socket.htonl(self._interface_index))
                raw.connect((self._bootstrap_ip, 443))
                return raw
            except Exception:
                raw.close()
                raise
        return socket.create_connection((self._bootstrap_ip, 443), dial_timeout)

    def connect(self):
        attempts: list[tuple[bool, float]] = []
        if self._source_ip and self._interface_index > 0 and os.name == "nt":
            attempts.append((True, min(float(self.timeout), 2.0)))
        attempts.append((False, float(self.timeout)))

        last_exc: Exception | None = None
        for bind_physical, dial_timeout in attempts:
            raw = None
            try:
                raw = self._dial_raw_socket(bind_physical=bind_physical, dial_timeout=dial_timeout)
                raw.settimeout(float(self.timeout))
                self.sock = self._context.wrap_socket(raw, server_hostname=self._tls_hostname)
                return
            except Exception as exc:
                last_exc = exc
                if raw is not None:
                    try:
                        raw.close()
                    except OSError:
                        pass
        if last_exc is not None:
            raise last_exc
        raise OSError("Failed to connect to DoH upstream")


class _DohUpstreamPool:
    """Thread-safe persistent HTTPS Keep-Alive client for a single DoH endpoint."""

    def __init__(
        self,
        bootstrap_ip: str,
        hostname: str,
        path: str,
        ssl_ctx: ssl.SSLContext,
        *,
        source_ip: str = "",
        interface_index: int = 0,
    ):
        self.bootstrap_ip = bootstrap_ip
        self.hostname = hostname
        self.path = path
        self.ssl_ctx = ssl_ctx
        self.source_ip = source_ip
        self.interface_index = int(interface_index or 0)
        self._lock = threading.Lock()
        self._idle: list[_DirectIPHTTPSConnection] = []

    def query(self, wire_query: bytes, timeout: float = 4.0) -> bytes:
        for attempt in range(2):
            conn, from_idle = self._borrow(timeout)
            try:
                conn.request(
                    "POST",
                    self.path,
                    body=wire_query,
                    headers={
                        "Host": self.hostname,
                        "Content-Type": "application/dns-message",
                        "Accept": "application/dns-message",
                        "Content-Length": str(len(wire_query)),
                        "Connection": "keep-alive",
                    },
                )
                resp = conn.getresponse()
                body = resp.read(65535)
                if resp.status != 200 or len(body) < 12:
                    conn.close()
                    raise RuntimeError(f"DoH HTTP {resp.status}")
                self._release(conn)
                return body
            except Exception:
                try:
                    conn.close()
                except Exception:
                    pass
                # Only retry if we reused a possibly-stale Keep-Alive socket; don't double-dial a fresh timeout.
                if (not from_idle) or attempt == 1:
                    raise
        raise RuntimeError("DoH query failed")

    def _borrow(self, timeout: float) -> tuple[_DirectIPHTTPSConnection, bool]:
        with self._lock:
            if self._idle:
                conn = self._idle.pop()
                conn.timeout = timeout
                return conn, True
        return (
            _DirectIPHTTPSConnection(
                self.bootstrap_ip,
                self.hostname,
                timeout=timeout,
                context=self.ssl_ctx,
                source_ip=self.source_ip,
                interface_index=self.interface_index,
            ),
            False,
        )

    def _release(self, conn: _DirectIPHTTPSConnection) -> None:
        with self._lock:
            if len(self._idle) < 6:
                self._idle.append(conn)
                return
        try:
            conn.close()
        except Exception:
            pass

    def close_all(self) -> None:
        with self._lock:
            conns = list(self._idle)
            self._idle.clear()
        for conn in conns:
            try:
                conn.close()
            except Exception:
                pass


class LocalDohProxy:
    """Local UDP + TCP RFC 8484 DNS-over-HTTPS proxy bound to loopback (127.0.0.53:53)."""

    def __init__(
        self,
        preset_key: str = "alidns",
        *,
        listen_ip: str = LOCAL_DOH_LISTEN_IP,
        listen_port: int = LOCAL_DOH_LISTEN_PORT,
    ):
        if preset_key not in LOCAL_DOH_UPSTREAMS:
            preset_key = "alidns"
        self.preset_key = preset_key
        self.listen_ip = listen_ip
        self.listen_port = int(listen_port)

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._ssl_ctx = _make_ssl_context()
        self._egress_source_ip = ""
        self._egress_interface_index = 0
        self._pools: list[_DohUpstreamPool] = []
        self._rebuild_pools(preset_key)

        self._cache: OrderedDict[tuple[str, int, int], tuple[bytes, float]] = OrderedDict()
        self._udp_sock: socket.socket | None = None
        self._tcp_sock: socket.socket | None = None
        self._udp_thread: threading.Thread | None = None
        self._tcp_thread: threading.Thread | None = None
        self._executor: ThreadPoolExecutor | None = None

        self._running = False
        self._last_error = ""
        self._queries_total = 0
        self._cache_hits = 0
        self._upstream_errors = 0

    def _build_endpoints(self, preset_key: str, *, allow_dynamic_dns: bool = False) -> list[tuple[str, str, str]]:
        preset = LOCAL_DOH_UPSTREAMS.get(preset_key) or LOCAL_DOH_UPSTREAMS["alidns"]
        endpoints = list(preset["endpoints"])
        if allow_dynamic_dns and (not self._running) and preset.get("dynamic_bootstrap") and endpoints:
            host = endpoints[0][1]
            path = endpoints[0][2]
            existing_ips = {ip for ip, _, _ in endpoints}
            fresh = [
                (ip, host, path)
                for ip in resolve_bootstrap_ips(host)
                if ip not in existing_ips
            ]
            if fresh:
                endpoints = fresh[:2] + endpoints
        return endpoints

    def _rebuild_pools(self, preset_key: str, *, allow_dynamic_dns: bool = False) -> None:
        endpoints = self._build_endpoints(preset_key, allow_dynamic_dns=allow_dynamic_dns)
        old_pools = self._pools
        self._pools = [
            _DohUpstreamPool(
                ip,
                host,
                path,
                self._ssl_ctx,
                source_ip=self._egress_source_ip,
                interface_index=self._egress_interface_index,
            )
            for ip, host, path in endpoints
        ]
        self.preset_key = preset_key if preset_key in LOCAL_DOH_UPSTREAMS else "alidns"
        for pool in old_pools:
            pool.close_all()

    def set_egress_interface(self, source_ip: str = "", interface_index: int = 0) -> None:
        """Bind upstream DoH dials to the physical maintenance adapter (with default-route fallback)."""
        clean_ip = (source_ip or "").strip()
        clean_idx = int(interface_index or 0)
        with self._lock:
            if clean_ip == self._egress_source_ip and clean_idx == self._egress_interface_index:
                return
            self._egress_source_ip = clean_ip
            self._egress_interface_index = clean_idx
            self._rebuild_pools(self.preset_key, allow_dynamic_dns=False)

    def set_preset(self, preset_key: str, *, refresh_bootstrap: bool = False) -> None:
        with self._lock:
            if preset_key not in LOCAL_DOH_UPSTREAMS:
                preset_key = "alidns"
            if preset_key == self.preset_key and not refresh_bootstrap:
                return
            self._rebuild_pools(preset_key, allow_dynamic_dns=refresh_bootstrap)
            self._cache.clear()

    @property
    def is_running(self) -> bool:
        with self._lock:
            return self._running

    def stats(self) -> dict[str, Any]:
        with self._lock:
            preset = LOCAL_DOH_UPSTREAMS[self.preset_key]
            return {
                "running": self._running,
                "listen": f"{self.listen_ip}:{self.listen_port}",
                "preset_key": self.preset_key,
                "preset_name": preset["name"],
                "queries_total": self._queries_total,
                "cache_hits": self._cache_hits,
                "upstream_errors": self._upstream_errors,
                "last_error": self._last_error,
            }

    def start(self) -> tuple[bool, str]:
        with self._lock:
            if self._running:
                return True, f"本地 DoH 引擎已在运行（{self.listen_ip}:{self.listen_port}）"
            self._stop_event.clear()

            udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            tcp_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            try:
                udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                udp_sock.settimeout(1.0)
                udp_sock.bind((self.listen_ip, self.listen_port))

                tcp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                tcp_sock.settimeout(1.0)
                tcp_sock.bind((self.listen_ip, self.listen_port))
                tcp_sock.listen(32)
            except OSError as exc:
                udp_sock.close()
                tcp_sock.close()
                self._last_error = str(exc)
                return False, f"无法监听本地 DNS 端口 {self.listen_ip}:{self.listen_port}：{exc}"

            self._udp_sock = udp_sock
            self._tcp_sock = tcp_sock
            self._executor = ThreadPoolExecutor(max_workers=12, thread_name_prefix="CKDoH")
            self._running = True
            self._last_error = ""

            self._udp_thread = threading.Thread(target=self._udp_loop, name="CampusKeeperDoHUDP", daemon=True)
            self._tcp_thread = threading.Thread(target=self._tcp_loop, name="CampusKeeperDoHTCP", daemon=True)
            self._udp_thread.start()
            self._tcp_thread.start()
            logger.info(
                "已启动内置 DoH 加密引擎：%s:%s -> %s",
                self.listen_ip,
                self.listen_port,
                LOCAL_DOH_UPSTREAMS[self.preset_key]["name"],
            )
            return True, f"已启动内置 DoH 加密引擎（{self.listen_ip}:{self.listen_port}）"

    def stop(self) -> None:
        self._stop_event.set()
        with self._lock:
            self._running = False
            udp_sock, self._udp_sock = self._udp_sock, None
            tcp_sock, self._tcp_sock = self._tcp_sock, None
            executor, self._executor = self._executor, None
            pools = list(self._pools)

        for sock in (udp_sock, tcp_sock):
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
        for thread in (self._udp_thread, self._tcp_thread):
            if thread is not None and thread.is_alive():
                thread.join(timeout=2.0)
        if executor is not None:
            executor.shutdown(wait=False)
        for pool in pools:
            pool.close_all()

    def resolve_wire(self, query: bytes, *, timeout: float = 4.0) -> bytes:
        """Resolve a raw DNS wire query using cache or upstream RFC 8484 DoH."""
        if len(query) < 12:
            return b""
        txid = query[:2]
        q_key = parse_dns_question(query)
        now = time.monotonic()

        with self._lock:
            self._queries_total += 1
            if q_key is not None and q_key in self._cache:
                cached_body, expires_at = self._cache[q_key]
                if now < expires_at:
                    self._cache.move_to_end(q_key)
                    self._cache_hits += 1
                    return txid + cached_body[2:]
                del self._cache[q_key]
            pools = list(self._pools)

        last_exc = None
        for pool in pools:
            try:
                resp = pool.query(query, timeout=timeout)
                if len(resp) >= 12:
                    resp = txid + resp[2:]
                    if q_key is not None:
                        ttl = extract_min_ttl(resp)
                        if ttl > 0:
                            with self._lock:
                                self._cache[q_key] = (resp, now + ttl)
                                self._cache.move_to_end(q_key)
                                while len(self._cache) > MAX_CACHE_ENTRIES:
                                    self._cache.popitem(last=False)
                    return resp
            except Exception as exc:
                last_exc = exc
                continue

        with self._lock:
            self._upstream_errors += 1
            if last_exc is not None:
                self._last_error = str(last_exc)
        return build_servfail_response(query)

    def self_test(self, domain: str = "www.msftconnecttest.com", *, timeout: float = 2.5) -> bool:
        """Verify end-to-end encrypted DoH resolution works before switching system DNS."""
        try:
            resp = self.resolve_wire(build_test_query(domain), timeout=timeout)
            return len(resp) >= 12 and (resp[3] & 0x0F) == 0
        except Exception as exc:
            with self._lock:
                self._last_error = str(exc)
            return False

    def probe_and_select_preset(
        self,
        preferred_key: str,
        *,
        domain: str = "www.msftconnecttest.com",
        candidates: tuple[str, ...] = DEFAULT_PROBE_ORDER,
    ) -> tuple[bool, str, dict[str, str]]:
        """Test preferred DoH preset first; if blocked by campus firewall, auto-fallback to a working preset."""
        if preferred_key not in LOCAL_DOH_UPSTREAMS:
            preferred_key = "alidns"
        order = [preferred_key] + [k for k in candidates if k in LOCAL_DOH_UPSTREAMS and k != preferred_key]
        errors: dict[str, str] = {}

        for key in order:
            self.set_preset(key, refresh_bootstrap=True)
            with self._lock:
                self._last_error = ""
            if self.self_test(domain):
                return True, key, errors
            err = self.stats().get("last_error") or "请求超时或无响应"
            errors[key] = err
            logger.info("DoH 节点自检未通过：%s (%s) -> %s", key, LOCAL_DOH_UPSTREAMS[key]["name"], err)

        self.set_preset(preferred_key, refresh_bootstrap=False)
        return False, preferred_key, errors

    def _udp_loop(self) -> None:
        while not self._stop_event.is_set():
            sock = self._udp_sock
            if sock is None:
                break
            try:
                data, addr = sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            executor = self._executor
            if executor is not None and not self._stop_event.is_set():
                executor.submit(self._handle_udp, sock, data, addr)

    def _handle_udp(self, sock: socket.socket, data: bytes, addr: tuple[str, int]) -> None:
        try:
            resp = self.resolve_wire(data)
            if resp:
                # Truncate UDP reply to 512 bytes with TC bit if oversized (client retries via TCP)
                if len(resp) > 1232:
                    resp = resp[:2] + bytes([resp[2] | 0x02]) + resp[3:512]
                sock.sendto(resp, addr)
        except OSError:
            pass

    def _tcp_loop(self) -> None:
        while not self._stop_event.is_set():
            sock = self._tcp_sock
            if sock is None:
                break
            try:
                client, _addr = sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            executor = self._executor
            if executor is not None and not self._stop_event.is_set():
                executor.submit(self._handle_tcp, client)
            else:
                client.close()

    def _handle_tcp(self, client: socket.socket) -> None:
        client.settimeout(5.0)
        try:
            length_bytes = self._recv_exact(client, 2)
            if not length_bytes:
                return
            msg_len = struct.unpack("!H", length_bytes)[0]
            if msg_len < 12 or msg_len > 8192:
                return
            query = self._recv_exact(client, msg_len)
            if not query:
                return
            resp = self.resolve_wire(query)
            if resp:
                client.sendall(struct.pack("!H", len(resp)) + resp)
        except OSError:
            pass
        finally:
            try:
                client.close()
            except OSError:
                pass

    @staticmethod
    def _recv_exact(sock: socket.socket, count: int) -> bytes:
        chunks = []
        remaining = count
        while remaining > 0:
            data = sock.recv(remaining)
            if not data:
                return b""
            chunks.append(data)
            remaining -= len(data)
        return b"".join(chunks)
