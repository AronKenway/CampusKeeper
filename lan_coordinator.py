"""Zero-server LAN peer discovery & leader-standby election for shared WiFi routers.

Prevents multiple CampusKeeper clients on the same WiFi router from fighting over
accounts or simultaneously rotating sessions, while providing automatic failover
when the active leader goes offline and an observer/privacy-only mode for roommates
without an account pool.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import secrets
import socket
import struct
import threading
import time
from typing import Any


logger = logging.getLogger("campus_keeper")

PROTO_VERSION = "ck-lan-v1"
LAN_COOP_PORT = 45821
HEARTBEAT_INTERVAL_SECONDS = 5.0
PEER_TIMEOUT_SECONDS = 25.0
FAILOVER_OFFLINE_SECONDS = 45.0
IP_UNICAST_IF = 31

CLIENT_ROLES = {
    "auto": "自动主备协作（推荐：同 WiFi 自动选 1 台维护，其余热备防抢号）",
    "prefer_leader": "优先担任主维护节点（常驻主力机）",
    "standby_only": "优先热备待命（主节点离线时再接管）",
    "privacy_only": "仅隐私守护模式（无号池专用：只做加密 DNS 保护，绝不登录或抢号）",
}

ROLE_WEIGHTS = {
    "prefer_leader": 2,
    "auto": 1,
    "standby_only": 0,
    "privacy_only": -1,
}


def default_node_name() -> str:
    try:
        name = socket.gethostname().strip()
        if name:
            return name[:32]
    except Exception:
        pass
    return "CampusKeeper-PC"


def ipv4_subnet_prefix(ipv4: str) -> str:
    """Return /24 prefix (e.g. '192.168.1') for quick same-LAN matching."""
    try:
        addr = ipaddress.ip_address(str(ipv4 or "").strip())
        if addr.version != 4:
            return ""
        parts = str(addr).split(".")
        return ".".join(parts[:3])
    except ValueError:
        return ""


def compute_broadcast_targets(source_ip: str) -> list[str]:
    targets = []
    prefix = ipv4_subnet_prefix(source_ip)
    if prefix:
        targets.append(f"{prefix}.255")
    if "255.255.255.255" not in targets:
        targets.append("255.255.255.255")
    return targets


def _canonical_sign_payload(packet: dict[str, Any]) -> bytes:
    fields = {k: packet.get(k) for k in sorted(packet.keys()) if k != "sig"}
    return json.dumps(fields, ensure_ascii=False, separators=(",", ":"), sort_keys=True).encode("utf-8")


def sign_packet(packet: dict[str, Any], secret: str) -> str:
    if not secret:
        return ""
    return hmac.new(secret.encode("utf-8"), _canonical_sign_payload(packet), hashlib.sha256).hexdigest()


def verify_packet_signature(packet: dict[str, Any], secret: str) -> bool:
    peer_requires_auth = bool(packet.get("auth_required"))
    if not secret:
        # Open LAN mode ignores packets that require a room secret
        return not peer_requires_auth
    if not peer_requires_auth:
        return False
    provided = str(packet.get("sig") or "")
    expected = sign_packet(packet, secret)
    return bool(provided) and hmac.compare_digest(provided, expected)


@dataclass
class PeerSnapshot:
    node_id: str
    node_name: str
    ip: str
    subnet: str
    portal_host: str
    role_pref: str
    can_maintain: bool
    is_leader: bool
    online: bool
    portal_auth: bool
    started_at: float
    last_seen: float = field(default_factory=time.monotonic)
    version: str = ""


@dataclass(frozen=True)
class ElectionResult:
    effective_role: str  # "leader" | "leader_failover" | "standby" | "privacy_only" | "observer"
    should_maintain: bool
    leader_id: str
    leader_name: str
    leader_ip: str
    active_peer_count: int
    summary: str


def _candidate_rank(node: PeerSnapshot) -> tuple:
    """Higher tuple wins leader election (strictly deterministic across all peers)."""
    weight = ROLE_WEIGHTS.get(node.role_pref, 1)
    sticky_healthy = 1 if (node.is_leader and node.online) else 0
    online_flag = 1 if node.online else 0
    # Earlier started_at wins tie-breaks; smaller node_id breaks exact ties deterministically
    return (weight, sticky_healthy, online_flag, -float(node.started_at), node.node_id)


def elect_leader(
    self_node: PeerSnapshot,
    peers: list[PeerSnapshot],
    *,
    now_mono: float,
    offline_seconds: float = 0.0,
    peer_timeout: float = PEER_TIMEOUT_SECONDS,
    failover_offline_seconds: float = FAILOVER_OFFLINE_SECONDS,
) -> ElectionResult:
    """Deterministically elect the single active maintainer for the current WiFi LAN."""
    live_peers = [
        p
        for p in peers
        if p.node_id != self_node.node_id
        and (now_mono - p.last_seen) <= peer_timeout
        and (not self_node.subnet or not p.subnet or p.subnet == self_node.subnet)
        and (not self_node.portal_host or not p.portal_host or p.portal_host == self_node.portal_host)
    ]
    total_nodes = 1 + len(live_peers)

    # Identify remote leader among peers (if any)
    eligible_peers = [p for p in live_peers if p.can_maintain and p.role_pref != "privacy_only"]
    best_remote = max(eligible_peers, key=_candidate_rank) if eligible_peers else None

    if self_node.role_pref == "privacy_only":
        if best_remote:
            return ElectionResult(
                effective_role="privacy_only",
                should_maintain=False,
                leader_id=best_remote.node_id,
                leader_name=best_remote.node_name,
                leader_ip=best_remote.ip,
                active_peer_count=len(live_peers),
                summary=f"仅隐私守护（正由 {best_remote.node_name} 维护网络）",
            )
        return ElectionResult(
            effective_role="privacy_only",
            should_maintain=False,
            leader_id="",
            leader_name="",
            leader_ip="",
            active_peer_count=len(live_peers),
            summary="仅隐私守护（不参与登录与轮替）",
        )

    if not self_node.can_maintain:
        if best_remote:
            return ElectionResult(
                effective_role="observer",
                should_maintain=False,
                leader_id=best_remote.node_id,
                leader_name=best_remote.node_name,
                leader_ip=best_remote.ip,
                active_peer_count=len(live_peers),
                summary=f"观察模式（正由 {best_remote.node_name} 维护网络）",
            )
        return ElectionResult(
            effective_role="observer",
            should_maintain=False,
            leader_id="",
            leader_name="",
            leader_ip="",
            active_peer_count=len(live_peers),
            summary="未配置可用号池",
        )

    # Self CAN maintain. Compare against all eligible peers.
    all_eligible = [self_node] + eligible_peers
    winner = max(all_eligible, key=_candidate_rank)

    if winner.node_id == self_node.node_id:
        detail = f"（局域网共 {total_nodes} 台在线）" if live_peers else "（独立维护）"
        return ElectionResult(
            effective_role="leader",
            should_maintain=True,
            leader_id=self_node.node_id,
            leader_name=self_node.node_name,
            leader_ip=self_node.ip,
            active_peer_count=len(live_peers),
            summary=f"主维护节点{detail}",
        )

    # Another peer won the election — yield unless internet has been down past failover threshold!
    if offline_seconds >= failover_offline_seconds:
        return ElectionResult(
            effective_role="leader_failover",
            should_maintain=True,
            leader_id=self_node.node_id,
            leader_name=self_node.node_name,
            leader_ip=self_node.ip,
            active_peer_count=len(live_peers),
            summary=f"故障接管维护（原主节点 {winner.node_name} 长时间未恢复外网）",
        )

    return ElectionResult(
        effective_role="standby",
        should_maintain=False,
        leader_id=winner.node_id,
        leader_name=winner.node_name,
        leader_ip=winner.ip,
        active_peer_count=len(live_peers),
        summary=f"热备待命（正由 {winner.node_name} 维护，共 {total_nodes} 台）",
    )


class LanCoordinator:
    """Background UDP broadcast heartbeat & peer table manager."""

    def __init__(self, port: int = LAN_COOP_PORT, app_version: str = "2.6.0"):
        self.port = int(port)
        self.app_version = app_version
        self.node_id = secrets.token_hex(6)
        self.started_at = time.time()

        self._lock = threading.RLock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._rx_sock: socket.socket | None = None
        self._peers: dict[str, PeerSnapshot] = {}

        # Dynamic state updated by MaintenanceWorker
        self._enabled: bool = True
        self._source_ip: str = ""
        self._interface_index: int | None = None
        self._portal_host: str = "10.4.66.2"
        self._node_name: str = default_node_name()
        self._role_pref: str = "auto"
        self._secret: str = ""
        self._can_maintain: bool = False
        self._is_leader: bool = False
        self._online: bool = False
        self._portal_auth: bool = False
        self._offline_since_mono: float | None = None
        self._last_rx_error: str = ""

    def start(self) -> None:
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(target=self._run, name="CampusKeeperLanCoop", daemon=True)
            self._thread.start()

    def stop(self) -> None:
        self._stop_event.set()
        with self._lock:
            sock = self._rx_sock
            self._rx_sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=2.0)

    def update_local_state(
        self,
        *,
        enabled: bool,
        source_ip: str,
        interface_index: int | None,
        portal_host: str,
        node_name: str,
        role_pref: str,
        secret: str,
        can_maintain: bool,
        online: bool,
        portal_auth: bool,
    ) -> None:
        now = time.monotonic()
        with self._lock:
            self._enabled = bool(enabled)
            self._source_ip = str(source_ip or "").strip()
            self._interface_index = interface_index
            self._portal_host = str(portal_host or "").strip().lower()
            self._node_name = (str(node_name or "").strip() or default_node_name())[:32]
            self._role_pref = role_pref if role_pref in ROLE_WEIGHTS else "auto"
            self._secret = str(secret or "")
            self._can_maintain = bool(can_maintain)
            self._online = bool(online)
            self._portal_auth = bool(portal_auth)
            if online:
                self._offline_since_mono = None
            elif self._offline_since_mono is None:
                self._offline_since_mono = now

    def evaluate(self) -> ElectionResult:
        now_mono = time.monotonic()
        with self._lock:
            self._prune_peers_locked(now_mono)
            self_node = self._self_snapshot_locked(now_mono)
            if not self._enabled:
                if self._role_pref == "privacy_only":
                    return ElectionResult("privacy_only", False, "", "", "", 0, "仅隐私守护（未启用局域网协作）")
                if not self._can_maintain:
                    return ElectionResult("observer", False, "", "", "", 0, "未配置可用号池")
                self._is_leader = True
                return ElectionResult("leader", True, self.node_id, self._node_name, self._source_ip, 0, "独立维护（未启用局域网协作）")

            offline_sec = 0.0
            if self._offline_since_mono is not None and not self._online:
                offline_sec = max(0.0, now_mono - self._offline_since_mono)

            result = elect_leader(
                self_node,
                list(self._peers.values()),
                now_mono=now_mono,
                offline_seconds=offline_sec,
            )
            self._is_leader = result.should_maintain
            return result

    def active_peers(self) -> list[PeerSnapshot]:
        now_mono = time.monotonic()
        with self._lock:
            self._prune_peers_locked(now_mono)
            return list(self._peers.values())

    def diagnostics_summary(self) -> dict[str, str]:
        decision = self.evaluate()
        peers = self.active_peers()
        with self._lock:
            enabled = self._enabled
            has_secret = bool(self._secret)
            rx_err = self._last_rx_error

        if not enabled:
            return {
                "lan_coop_status": "已关闭（独立模式）",
                "lan_peers": "未启用局域网协作",
            }

        auth_tag = "已启用口令校验 (HMAC)" if has_secret else "局域网免密自动发现"
        status_text = f"{decision.summary} · {auth_tag}"
        if rx_err:
            status_text += f"（监听警告：{rx_err}）"

        if not peers:
            peers_text = "暂未发现同 WiFi 下的其他 CampusKeeper 节点（若确定有其他设备运行但搜不到，请检查路由器是否开启了 AP 隔离或防火墙拦截 UDP 45821）"
        else:
            parts = []
            for p in sorted(peers, key=lambda x: x.node_name):
                tag = "主维护" if p.is_leader else ("仅隐私" if p.role_pref == "privacy_only" else "热备")
                net = "在线" if p.online else "离线"
                parts.append(f"{p.node_name}({p.ip}, {tag}, {net})")
            peers_text = "；".join(parts)

        return {
            "lan_coop_status": status_text,
            "lan_peers": peers_text,
        }

    def _self_snapshot_locked(self, now_mono: float) -> PeerSnapshot:
        return PeerSnapshot(
            node_id=self.node_id,
            node_name=self._node_name,
            ip=self._source_ip,
            subnet=ipv4_subnet_prefix(self._source_ip),
            portal_host=self._portal_host,
            role_pref=self._role_pref,
            can_maintain=self._can_maintain,
            is_leader=self._is_leader,
            online=self._online,
            portal_auth=self._portal_auth,
            started_at=self.started_at,
            last_seen=now_mono,
            version=self.app_version,
        )

    def _prune_peers_locked(self, now_mono: float) -> None:
        expired = [nid for nid, peer in self._peers.items() if (now_mono - peer.last_seen) > PEER_TIMEOUT_SECONDS]
        for nid in expired:
            del self._peers[nid]

    def _build_heartbeat_bytes(self) -> tuple[bytes, str, int | None]:
        with self._lock:
            payload: dict[str, Any] = {
                "proto": PROTO_VERSION,
                "node_id": self.node_id,
                "node_name": self._node_name,
                "version": self.app_version,
                "role_pref": self._role_pref,
                "can_maintain": self._can_maintain,
                "is_leader": self._is_leader,
                "online": self._online,
                "portal_auth": self._portal_auth,
                "portal_host": self._portal_host,
                "subnet": ipv4_subnet_prefix(self._source_ip),
                "started_at": round(self.started_at, 3),
                "ts": int(time.time()),
                "auth_required": bool(self._secret),
            }
            if self._secret:
                payload["sig"] = sign_packet(payload, self._secret)
            raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            return raw, self._source_ip, self._interface_index

    def _send_heartbeat(self) -> None:
        with self._lock:
            if not self._enabled or not self._source_ip:
                return
        raw, source_ip, if_idx = self._build_heartbeat_bytes()
        targets = compute_broadcast_targets(source_ip)
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            if if_idx and os.name == "nt":
                try:
                    sock.setsockopt(socket.IPPROTO_IP, IP_UNICAST_IF, struct.pack("!I", int(if_idx)))
                except OSError:
                    pass
            sock.bind((source_ip, 0))
            for dst in targets:
                try:
                    sock.sendto(raw, (dst, self.port))
                except OSError:
                    pass
        except OSError as exc:
            logger.debug("发送局域网协作心跳失败：%s", exc)
        finally:
            sock.close()

    def ingest_packet(self, raw: bytes, sender_ip: str, now_mono: float | None = None) -> bool:
        """Parse, verify, and record an incoming peer heartbeat packet."""
        if len(raw) > 2048:
            return False
        try:
            packet = json.loads(raw.decode("utf-8"))
        except Exception:
            return False
        if not isinstance(packet, dict) or packet.get("proto") != PROTO_VERSION:
            return False

        node_id = str(packet.get("node_id") or "").strip()
        if not node_id or node_id == self.node_id:
            return False

        with self._lock:
            if not self._enabled:
                return False
            if not verify_packet_signature(packet, self._secret):
                return False
            local_subnet = ipv4_subnet_prefix(self._source_ip)
            peer_subnet = str(packet.get("subnet") or ipv4_subnet_prefix(sender_ip))
            if local_subnet and peer_subnet and peer_subnet != local_subnet:
                return False

            peer = PeerSnapshot(
                node_id=node_id[:32],
                node_name=str(packet.get("node_name") or sender_ip)[:32],
                ip=str(sender_ip or ""),
                subnet=peer_subnet,
                portal_host=str(packet.get("portal_host") or "").strip().lower(),
                role_pref=str(packet.get("role_pref") or "auto"),
                can_maintain=bool(packet.get("can_maintain")),
                is_leader=bool(packet.get("is_leader")),
                online=bool(packet.get("online")),
                portal_auth=bool(packet.get("portal_auth")),
                started_at=float(packet.get("started_at") or time.time()),
                last_seen=time.monotonic() if now_mono is None else now_mono,
                version=str(packet.get("version") or ""),
            )
            self._peers[peer.node_id] = peer
            return True

    def _open_rx_socket(self) -> socket.socket | None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            sock.settimeout(1.0)
            sock.bind(("0.0.0.0", self.port))
            with self._lock:
                self._rx_sock = sock
                self._last_rx_error = ""
            return sock
        except OSError as exc:
            sock.close()
            with self._lock:
                self._last_rx_error = str(exc)
            logger.debug("局域网协作监听端口 %s 绑定失败：%s", self.port, exc)
            return None

    def _run(self) -> None:
        sock = self._open_rx_socket()
        next_tx = 0.0
        next_rebind = time.monotonic() + 10.0

        while not self._stop_event.is_set():
            now = time.monotonic()
            if sock is None and now >= next_rebind:
                sock = self._open_rx_socket()
                next_rebind = now + 15.0

            if now >= next_tx:
                self._send_heartbeat()
                next_tx = now + HEARTBEAT_INTERVAL_SECONDS

            if sock is None:
                self._stop_event.wait(1.0)
                continue

            try:
                data, addr = sock.recvfrom(2048)
                self.ingest_packet(data, addr[0])
            except socket.timeout:
                continue
            except OSError:
                if self._stop_event.is_set():
                    break
                try:
                    sock.close()
                except OSError:
                    pass
                sock = None
                next_rebind = time.monotonic() + 10.0

        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
