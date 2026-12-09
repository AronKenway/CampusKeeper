"""Native Windows IPv4 adapter discovery, throughput sampling, and DNS/DoH privacy guard."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import ipaddress
import os
import re
import socket
import struct
import subprocess
import sys
import winreg
from typing import Any


def windows_supports_native_doh() -> bool:
    """Return True on Windows 11 / Server 2022+ (build >= 22000) where OS native DoH is supported."""
    if os.name != "nt":
        return False
    try:
        return int(sys.getwindowsversion().build) >= 22000
    except Exception:
        return False


# Windows IP Helper constants
AF_INET = 2
GAA_FLAG_SKIP_ANYCAST = 0x0002
GAA_FLAG_SKIP_MULTICAST = 0x0004
GAA_FLAG_INCLUDE_PREFIX = 0x0010
GAA_FLAG_INCLUDE_GATEWAYS = 0x0080

ERROR_SUCCESS = 0
ERROR_BUFFER_OVERFLOW = 111

IF_TYPE_ETHERNET_CSMACD = 6
IF_TYPE_PPP = 23
IF_TYPE_SOFTWARE_LOOPBACK = 24
IF_TYPE_PROP_VIRTUAL = 53
IF_TYPE_IEEE80211 = 71
IF_TYPE_TUNNEL = 131

IF_OPER_STATUS_UP = 1
MEDIA_CONNECT_STATE_CONNECTED = 1

MAX_ADAPTER_ADDRESS_LENGTH = 8
IF_MAX_STRING_SIZE = 256
IF_MAX_PHYS_ADDRESS_LENGTH = 32


DOH_PRESETS = {
    "alidns": {
        "name": "阿里公共 DNS (DoH)",
        "servers": [
            ("223.5.5.5", "https://dns.alidns.com/dns-query"),
            ("223.6.6.6", "https://dns.alidns.com/dns-query"),
        ],
        "fallback_ip": "223.5.5.5",
        "note": "国内延迟低、稳定，加密所有 DNS 域名查询（推荐）",
    },
    "dnspod": {
        "name": "腾讯 DNSPod (DoH)",
        "servers": [
            ("1.12.12.12", "https://doh.pub/dns-query"),
            ("120.53.53.53", "https://doh.pub/dns-query"),
        ],
        "fallback_ip": "119.29.29.29",
        "note": "国内解析快，官方 DoH 加密节点",
    },
    "doh360": {
        "name": "360 安全 DNS (DoH)",
        "servers": [
            ("221.181.72.233", "https://doh.360.cn/dns-query"),
            ("39.156.84.71", "https://doh.360.cn/dns-query"),
        ],
        "fallback_ip": "101.226.4.6",
        "requires_local_engine": True,
        "note": "校园网屏蔽阿里/腾讯 DoH IP 时首选（CDN 节点，抗封锁）",
    },
    "cloudflare": {
        "name": "Cloudflare (DoH)",
        "servers": [
            ("1.1.1.1", "https://cloudflare-dns.com/dns-query"),
            ("1.0.0.1", "https://cloudflare-dns.com/dns-query"),
        ],
        "fallback_ip": "1.1.1.1",
        "note": "国际隐私 DNS（部分校园网直连可能超时）",
    },
}

KNOWN_PUBLIC_DOH_IPS = {
    ip for preset in DOH_PRESETS.values() for ip, _ in preset["servers"]
} | {"8.8.8.8", "8.8.4.4", "119.29.29.29", "180.76.76.76", "101.226.4.6", "123.125.81.6"}

LOCAL_DOH_LOOPBACK_IP = "127.0.0.53"


class SOCKADDR_IN(ctypes.Structure):
    _fields_ = [
        ("sin_family", ctypes.c_ushort),
        ("sin_port", ctypes.c_ushort),
        ("sin_addr", ctypes.c_ubyte * 4),
        ("sin_zero", ctypes.c_char * 8),
    ]


class SOCKET_ADDRESS(ctypes.Structure):
    _fields_ = [
        ("lpSockaddr", ctypes.c_void_p),
        ("iSockaddrLength", ctypes.c_int),
    ]


class IP_ADAPTER_UNICAST_ADDRESS_LH(ctypes.Structure):
    pass


IP_ADAPTER_UNICAST_ADDRESS_LH._fields_ = [
    ("Length", wintypes.ULONG),
    ("Flags", wintypes.DWORD),
    ("Next", ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS_LH)),
    ("Address", SOCKET_ADDRESS),
    ("PrefixOrigin", ctypes.c_int),
    ("SuffixOrigin", ctypes.c_int),
    ("DadState", ctypes.c_int),
    ("ValidLifetime", wintypes.ULONG),
    ("PreferredLifetime", wintypes.ULONG),
    ("LeaseLifetime", wintypes.ULONG),
    ("OnLinkPrefixLength", ctypes.c_ubyte),
]


class IP_ADAPTER_DNS_SERVER_ADDRESS_XP(ctypes.Structure):
    pass


IP_ADAPTER_DNS_SERVER_ADDRESS_XP._fields_ = [
    ("Length", wintypes.ULONG),
    ("Reserved", wintypes.DWORD),
    ("Next", ctypes.POINTER(IP_ADAPTER_DNS_SERVER_ADDRESS_XP)),
    ("Address", SOCKET_ADDRESS),
]


class IP_ADAPTER_GATEWAY_ADDRESS_LH(ctypes.Structure):
    pass


IP_ADAPTER_GATEWAY_ADDRESS_LH._fields_ = [
    ("Length", wintypes.ULONG),
    ("Reserved", wintypes.DWORD),
    ("Next", ctypes.POINTER(IP_ADAPTER_GATEWAY_ADDRESS_LH)),
    ("Address", SOCKET_ADDRESS),
]


class IP_ADAPTER_ADDRESSES_LH(ctypes.Structure):
    pass


IP_ADAPTER_ADDRESSES_LH._fields_ = [
    ("Length", wintypes.ULONG),
    ("IfIndex", wintypes.DWORD),
    ("Next", ctypes.POINTER(IP_ADAPTER_ADDRESSES_LH)),
    ("AdapterName", ctypes.c_char_p),
    ("FirstUnicastAddress", ctypes.POINTER(IP_ADAPTER_UNICAST_ADDRESS_LH)),
    ("FirstAnycastAddress", ctypes.c_void_p),
    ("FirstMulticastAddress", ctypes.c_void_p),
    ("FirstDnsServerAddress", ctypes.POINTER(IP_ADAPTER_DNS_SERVER_ADDRESS_XP)),
    ("DnsSuffix", wintypes.LPWSTR),
    ("Description", wintypes.LPWSTR),
    ("FriendlyName", wintypes.LPWSTR),
    ("PhysicalAddress", ctypes.c_ubyte * MAX_ADAPTER_ADDRESS_LENGTH),
    ("PhysicalAddressLength", wintypes.DWORD),
    ("Flags", wintypes.DWORD),
    ("Mtu", wintypes.DWORD),
    ("IfType", wintypes.DWORD),
    ("OperStatus", ctypes.c_int),
    ("Ipv6IfIndex", wintypes.DWORD),
    ("ZoneIndices", wintypes.DWORD * 16),
    ("FirstPrefix", ctypes.c_void_p),
    ("TransmitLinkSpeed", ctypes.c_uint64),
    ("ReceiveLinkSpeed", ctypes.c_uint64),
    ("FirstWinsServerAddress", ctypes.c_void_p),
    ("FirstGatewayAddress", ctypes.POINTER(IP_ADAPTER_GATEWAY_ADDRESS_LH)),
    ("Ipv4Metric", wintypes.ULONG),
    ("Ipv6Metric", wintypes.ULONG),
    ("Luid", ctypes.c_uint64),
]


class GUID_BYTES(ctypes.Structure):
    _fields_ = [("Data", ctypes.c_ubyte * 16)]


class MIB_IF_ROW2(ctypes.Structure):
    _fields_ = [
        ("InterfaceLuid", ctypes.c_uint64),
        ("InterfaceIndex", wintypes.ULONG),
        ("InterfaceGuid", GUID_BYTES),
        ("Alias", wintypes.WCHAR * (IF_MAX_STRING_SIZE + 1)),
        ("Description", wintypes.WCHAR * (IF_MAX_STRING_SIZE + 1)),
        ("PhysicalAddressLength", wintypes.ULONG),
        ("PhysicalAddress", ctypes.c_ubyte * IF_MAX_PHYS_ADDRESS_LENGTH),
        ("PermanentPhysicalAddress", ctypes.c_ubyte * IF_MAX_PHYS_ADDRESS_LENGTH),
        ("Mtu", wintypes.ULONG),
        ("Type", wintypes.ULONG),
        ("TunnelType", ctypes.c_int),
        ("MediaType", ctypes.c_int),
        ("PhysicalMediumType", ctypes.c_int),
        ("AccessType", ctypes.c_int),
        ("DirectionType", ctypes.c_int),
        ("InterfaceAndOperStatusFlags", ctypes.c_ubyte),
        ("OperStatus", ctypes.c_int),
        ("AdminStatus", ctypes.c_int),
        ("MediaConnectState", ctypes.c_int),
        ("NetworkGuid", GUID_BYTES),
        ("ConnectionType", ctypes.c_int),
        ("TransmitLinkSpeed", ctypes.c_uint64),
        ("ReceiveLinkSpeed", ctypes.c_uint64),
        ("InOctets", ctypes.c_uint64),
        ("InUcastPkts", ctypes.c_uint64),
        ("InNUcastPkts", ctypes.c_uint64),
        ("InDiscards", ctypes.c_uint64),
        ("InErrors", ctypes.c_uint64),
        ("InUnknownProtos", ctypes.c_uint64),
        ("InUcastOctets", ctypes.c_uint64),
        ("InMulticastOctets", ctypes.c_uint64),
        ("InBroadcastOctets", ctypes.c_uint64),
        ("OutOctets", ctypes.c_uint64),
        ("OutUcastPkts", ctypes.c_uint64),
        ("OutNUcastPkts", ctypes.c_uint64),
        ("OutDiscards", ctypes.c_uint64),
        ("OutErrors", ctypes.c_uint64),
        ("OutUcastOctets", ctypes.c_uint64),
        ("OutMulticastOctets", ctypes.c_uint64),
        ("OutBroadcastOctets", ctypes.c_uint64),
        ("OutQLen", ctypes.c_uint64),
    ]


_iphlpapi = None


def _get_iphlpapi():
    global _iphlpapi
    if _iphlpapi is None:
        if os.name != "nt":
            raise OSError("Windows IP Helper API is only available on Windows")
        dll = ctypes.WinDLL("iphlpapi.dll")
        dll.GetAdaptersAddresses.argtypes = [
            wintypes.ULONG,
            wintypes.ULONG,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.POINTER(wintypes.ULONG),
        ]
        dll.GetAdaptersAddresses.restype = wintypes.ULONG
        dll.GetIfEntry2.argtypes = [ctypes.POINTER(MIB_IF_ROW2)]
        dll.GetIfEntry2.restype = wintypes.ULONG
        _iphlpapi = dll
    return _iphlpapi


def _sockaddr_to_ipv4(sock_addr: SOCKET_ADDRESS) -> str:
    if not sock_addr.lpSockaddr or sock_addr.iSockaddrLength < ctypes.sizeof(SOCKADDR_IN):
        return ""
    addr_in = ctypes.cast(sock_addr.lpSockaddr, ctypes.POINTER(SOCKADDR_IN)).contents
    if addr_in.sin_family != AF_INET:
        return ""
    return socket.inet_ntoa(bytes(addr_in.sin_addr))


def _query_if_row2(interface_index: int, luid: int = 0) -> MIB_IF_ROW2 | None:
    try:
        dll = _get_iphlpapi()
        row = MIB_IF_ROW2()
        if luid:
            row.InterfaceLuid = luid
        else:
            row.InterfaceIndex = int(interface_index)
        if dll.GetIfEntry2(ctypes.byref(row)) == ERROR_SUCCESS:
            return row
    except Exception:
        return None
    return None


def get_adapter_octets(interface_index: int) -> tuple[int, int] | None:
    """Return (in_octets, out_octets) for an interface index without spawning processes."""
    if not interface_index or os.name != "nt":
        return None
    row = _query_if_row2(int(interface_index))
    if row is None:
        return None
    return int(row.InOctets), int(row.OutOctets)


def query_adapters_native() -> list[dict[str, Any]]:
    """Query IPv4 adapters via iphlpapi.dll (zero PowerShell spawns, <1 ms)."""
    dll = _get_iphlpapi()
    flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_INCLUDE_GATEWAYS
    buf_len = wintypes.ULONG(32768)
    buf = None

    for _ in range(4):
        buf = ctypes.create_string_buffer(buf_len.value)
        ret = dll.GetAdaptersAddresses(AF_INET, flags, None, buf, ctypes.byref(buf_len))
        if ret == ERROR_SUCCESS:
            break
        if ret == ERROR_BUFFER_OVERFLOW:
            continue
        raise OSError(f"GetAdaptersAddresses failed with error {ret}")
    else:
        raise OSError("GetAdaptersAddresses buffer overflow")

    rows: list[dict[str, Any]] = []
    if buf is None or buf_len.value == 0:
        return rows

    ptr = ctypes.cast(buf, ctypes.POINTER(IP_ADAPTER_ADDRESSES_LH))
    while ptr:
        item = ptr.contents
        ipv4 = ""
        u_ptr = item.FirstUnicastAddress
        while u_ptr:
            candidate = _sockaddr_to_ipv4(u_ptr.contents.Address)
            if candidate and not candidate.startswith("169.254.") and candidate != "127.0.0.1":
                ipv4 = candidate
                break
            u_ptr = u_ptr.contents.Next

        if ipv4:
            has_gateway = False
            g_ptr = item.FirstGatewayAddress
            while g_ptr:
                gw = _sockaddr_to_ipv4(g_ptr.contents.Address)
                if gw and gw != "0.0.0.0":
                    has_gateway = True
                    break
                g_ptr = g_ptr.contents.Next

            dns_servers: list[str] = []
            d_ptr = item.FirstDnsServerAddress
            while d_ptr:
                dns_ip = _sockaddr_to_ipv4(d_ptr.contents.Address)
                if dns_ip and dns_ip not in dns_servers:
                    dns_servers.append(dns_ip)
                d_ptr = d_ptr.contents.Next

            row2 = _query_if_row2(int(item.IfIndex), int(item.Luid))
            if row2 is not None:
                # Bit 0 of InterfaceAndOperStatusFlags is HardwareInterface.
                hardware = bool(row2.InterfaceAndOperStatusFlags & 0x01)
                physical_medium = int(row2.PhysicalMediumType)
                media_connected = int(row2.MediaConnectState) == MEDIA_CONNECT_STATE_CONNECTED
                in_octets = int(row2.InOctets)
                out_octets = int(row2.OutOctets)
            else:
                hardware = item.IfType in (IF_TYPE_ETHERNET_CSMACD, IF_TYPE_IEEE80211)
                physical_medium = 9 if item.IfType == IF_TYPE_IEEE80211 else (14 if item.IfType == IF_TYPE_ETHERNET_CSMACD else 0)
                media_connected = item.OperStatus == IF_OPER_STATUS_UP
                in_octets = 0
                out_octets = 0

            alias = item.FriendlyName or ""
            description = item.Description or ""
            joined = f"{alias} {description}".casefold()
            is_virtual = (
                not hardware
                or item.IfType in (IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL, IF_TYPE_PROP_VIRTUAL, IF_TYPE_PPP)
                or any(
                    marker in joined
                    for marker in (
                        "virtual",
                        "hyper-v",
                        "vethernet",
                        "vmware",
                        "virtualbox",
                        "wintun",
                        "wireguard",
                        "tailscale",
                        "zerotier",
                        "mihomo",
                        "clash",
                        "sing-box",
                        "vpn",
                        "tap-windows",
                        "loopback",
                    )
                )
            )
            guid_text = ""
            if item.AdapterName:
                guid_text = item.AdapterName.decode("ascii", errors="ignore").strip("{}").lower()

            rows.append(
                {
                    "InterfaceAlias": alias,
                    "InterfaceIndex": int(item.IfIndex),
                    "InterfaceGuid": guid_text,
                    "InterfaceDescription": description,
                    "AdapterStatus": "Up" if item.OperStatus == IF_OPER_STATUS_UP else "Disconnected",
                    "MediaConnectionState": "Connected" if media_connected else "Disconnected",
                    "HardwareInterface": hardware,
                    "NdisPhysicalMedium": physical_medium,
                    "Virtual": is_virtual,
                    "IPv4Address": ipv4,
                    "HasGateway": has_gateway,
                    "InterfaceMetric": int(item.Ipv4Metric),
                    "DnsServers": dns_servers,
                    "InOctets": in_octets,
                    "OutOctets": out_octets,
                }
            )

        ptr = item.Next

    return rows


def detect_active_vpn_adapters(rows: list[dict[str, Any]] | None = None) -> list[str]:
    """Return friendly names of active VPN / TUN virtual adapters."""
    if rows is None:
        try:
            rows = query_adapters_native()
        except Exception:
            return []
    found = []
    for row in rows:
        if str(row.get("AdapterStatus") or "").casefold() != "up":
            continue
        alias = str(row.get("InterfaceAlias") or "")
        desc = str(row.get("InterfaceDescription") or "")
        ip = str(row.get("IPv4Address") or "")
        joined = f"{alias} {desc}".casefold()
        if (
            ip.startswith("198.18.")
            or any(
                kw in joined
                for kw in ("vpn", "wintun", "wireguard", "tun", "clash", "mihomo", "tailscale", "sing-box", "tap-windows")
            )
        ):
            found.append(alias or desc or ip)
    return found


def is_private_ipv4(ip_text: str) -> bool:
    try:
        addr = ipaddress.ip_address(str(ip_text or "").strip())
        return addr.version == 4 and (addr.is_private or addr.is_link_local or addr.is_loopback)
    except ValueError:
        return False


def is_fake_ip(ip_text: str) -> bool:
    """Detect RFC 2544 benchmark range 198.18.0.0/15 commonly used by TUN Fake-IP proxies."""
    try:
        addr = ipaddress.ip_address(str(ip_text or "").strip())
        return addr.version == 4 and addr in ipaddress.ip_network("198.18.0.0/15")
    except ValueError:
        return False


def read_interface_doh_settings(interface_guid: str) -> dict[str, dict[str, Any]]:
    """Read Windows 11 per-interface DoH registry entries without requiring admin rights."""
    if os.name != "nt" or not interface_guid:
        return {}
    guid_clean = str(interface_guid).strip("{}").lower()
    if not guid_clean:
        return {}

    result: dict[str, dict[str, Any]] = {}
    base_paths = (
        rf"SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\{{{guid_clean}}}\DohInterfaceSettings\Doh",
        rf"SYSTEM\CurrentControlSet\Services\Dnscache\InterfaceSpecificParameters\{{{guid_clean.upper()}}}\DohInterfaceSettings\Doh",
    )
    for base_path in base_paths:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base_path, 0, winreg.KEY_READ) as root:
                index = 0
                while True:
                    try:
                        ip_name = winreg.EnumKey(root, index)
                        index += 1
                    except OSError:
                        break
                    with winreg.OpenKey(root, ip_name, 0, winreg.KEY_READ) as sub:
                        entry: dict[str, Any] = {}
                        for key_name in ("DohFlags", "DohTemplate"):
                            try:
                                val, _ = winreg.QueryValueEx(sub, key_name)
                                entry[key_name] = val
                            except FileNotFoundError:
                                pass
                        # DohFlags bit 0x1 = enable DoH, 0x8 = auto-upgrade/prefer
                        flags = int(entry.get("DohFlags", 0) or 0)
                        entry["enabled"] = bool(flags & 0x1) or bool(entry.get("DohTemplate"))
                        result[ip_name] = entry
        except OSError:
            continue
        if result:
            break
    return result


def read_global_doh_templates() -> dict[str, dict[str, Any]]:
    """Read Windows global DoH server entries (Template + Flags) from registry."""
    if os.name != "nt":
        return {}
    entries: dict[str, dict[str, Any]] = {}
    path = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DohWellKnownServers"
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path, 0, winreg.KEY_READ) as root:
            index = 0
            while True:
                try:
                    ip_name = winreg.EnumKey(root, index)
                    index += 1
                except OSError:
                    break
                try:
                    with winreg.OpenKey(root, ip_name, 0, winreg.KEY_READ) as sub:
                        tmpl = ""
                        flags = 0
                        try:
                            val, _ = winreg.QueryValueEx(sub, "Template")
                            tmpl = str(val or "")
                        except OSError:
                            pass
                        try:
                            fval, _ = winreg.QueryValueEx(sub, "Flags")
                            flags = int(fval or 0)
                        except OSError:
                            pass
                        if tmpl:
                            # In Windows 11 Dnscache, Flags bit 0x8 enables global AutoUpgrade to DoH.
                            entries[ip_name] = {
                                "template": tmpl,
                                "flags": flags,
                                "auto_upgrade": bool(flags & 0x8),
                                "allow_udp_fallback": bool(flags & 0x1),
                            }
                except OSError:
                    pass
    except OSError:
        pass
    return entries


def inspect_adapter_dns_privacy(
    adapter: dict[str, Any] | None,
    *,
    local_doh_stats: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate DNS encryption status on the maintained network adapter."""
    if not adapter:
        return {
            "status": "unknown",
            "summary": "未检测到维护网卡",
            "dns_servers": [],
            "doh_enabled": False,
            "campus_cleartext_dns": False,
            "recommendation": "连接网络后再检测 DNS 加密状态",
        }

    dns_servers = list(adapter.get("dns_servers") or adapter.get("DnsServers") or [])
    if dns_servers and dns_servers[0] == LOCAL_DOH_LOOPBACK_IP:
        if local_doh_stats and local_doh_stats.get("running"):
            preset_name = local_doh_stats.get("preset_name") or "DoH"
            q_total = int(local_doh_stats.get("queries_total") or 0)
            hits = int(local_doh_stats.get("cache_hits") or 0)
            return {
                "status": "protected",
                "summary": f"已开启内置 DoH 加密引擎（{LOCAL_DOH_LOOPBACK_IP} → {preset_name}，已加密 {q_total} 次 / 缓存命中 {hits} 次）",
                "dns_servers": dns_servers,
                "doh_enabled": True,
                "campus_cleartext_dns": False,
                "recommendation": "全系统 DNS 查询正通过内置 DoH 引擎走 HTTPS (443) 加密转发，Windows 10/11 均已达到完整加密保护",
            }
        return {
            "status": "warning",
            "summary": f"网卡已指向内置 DoH（{LOCAL_DOH_LOOPBACK_IP}），但本地加密引擎未运行",
            "dns_servers": dns_servers,
            "doh_enabled": False,
            "campus_cleartext_dns": False,
            "recommendation": "请重新点击「配置加密 DNS (DoH)」启动内置引擎，或点「恢复自动 DNS」还原",
        }

    guid = str(adapter.get("guid") or adapter.get("InterfaceGuid") or "")
    doh_map = read_interface_doh_settings(guid)
    known_templates = read_global_doh_templates()

    encrypted_servers = []
    cleartext_private = []
    cleartext_public = []

    for ip in dns_servers:
        doh_info = doh_map.get(ip)
        global_info = known_templates.get(ip)
        global_active = isinstance(global_info, dict) and bool(global_info.get("auto_upgrade"))
        if (doh_info and doh_info.get("enabled")) or global_active:
            encrypted_servers.append(ip)
        elif is_private_ipv4(ip):
            cleartext_private.append(ip)
        else:
            cleartext_public.append(ip)

    if dns_servers and len(encrypted_servers) == len(dns_servers):
        return {
            "status": "protected",
            "summary": f"已开启 DoH 加密 DNS（{', '.join(encrypted_servers)}）",
            "dns_servers": dns_servers,
            "doh_enabled": True,
            "campus_cleartext_dns": False,
            "recommendation": "DNS 查询已全程加密（自动升级 DoH 且禁止回退明文），学校 DNS 服务器无法直接记录你解析的域名",
        }

    if encrypted_servers:
        return {
            "status": "partial",
            "summary": f"部分加密（DoH: {', '.join(encrypted_servers)}；明文: {', '.join(cleartext_private + cleartext_public)}）",
            "dns_servers": dns_servers,
            "doh_enabled": True,
            "campus_cleartext_dns": bool(cleartext_private),
            "recommendation": "建议清理明文备用 DNS，避免域名查询回退到明文",
        }

    if cleartext_private:
        if not windows_supports_native_doh():
            return {
                "status": "risk",
                "summary": f"明文内网 DNS（{', '.join(cleartext_private)}）— 域名查询对学校可见",
                "dns_servers": dns_servers,
                "doh_enabled": False,
                "campus_cleartext_dns": True,
                "recommendation": "强烈建议点击「配置加密 DNS (DoH)」，客户端将自动在 Windows 10 上启用内置全系统 DoH 加密引擎（127.0.0.53）",
            }
        return {
            "status": "risk",
            "summary": f"明文内网 DNS（{', '.join(cleartext_private)}）— 域名查询对学校可见",
            "dns_servers": dns_servers,
            "doh_enabled": False,
            "campus_cleartext_dns": True,
            "recommendation": "强烈建议点击「配置加密 DNS (DoH)」改用阿里/腾讯等加密 DNS（不影响 10.4.66.2 门户认证）",
        }

    if cleartext_public:
        if not windows_supports_native_doh():
            return {
                "status": "warning",
                "summary": f"公共明文 DNS（{', '.join(cleartext_public)}）— 尚未启用内置 DoH 引擎",
                "dns_servers": dns_servers,
                "doh_enabled": False,
                "campus_cleartext_dns": False,
                "recommendation": "点击「配置加密 DNS (DoH)」即可一键启用 Windows 10 内置全系统 DoH 加密引擎（127.0.0.53）",
            }
        can_upgrade = [ip for ip in cleartext_public if ip in known_templates or ip in KNOWN_PUBLIC_DOH_IPS]
        return {
            "status": "warning",
            "summary": f"公共明文 DNS（{', '.join(cleartext_public)}）— 尚未启用 DoH",
            "dns_servers": dns_servers,
            "doh_enabled": False,
            "campus_cleartext_dns": False,
            "recommendation": (
                "当前使用的是公共 DNS 但未开启 DoH，建议一键开启加密"
                if can_upgrade
                else "建议切换至支持 Windows 原生 DoH 的公共加密 DNS"
            ),
        }

    return {
        "status": "unknown",
        "summary": "未读取到 IPv4 DNS 服务器",
        "dns_servers": [],
        "doh_enabled": False,
        "campus_cleartext_dns": False,
        "recommendation": "等待网卡获取完整 DHCP/DNS 配置",
    }


def _ps_quote(value: str) -> str:
    return "'" + str(value).replace("'", "''") + "'"


def build_apply_doh_script(interface_index: int, preset_key: str) -> str:
    """Build an elevated PowerShell script to configure IPv4 DNS + Windows 11 DoH (with Win10 fallback)."""
    if preset_key not in DOH_PRESETS:
        raise ValueError(f"未知 DoH 预设：{preset_key}")
    preset = DOH_PRESETS[preset_key]
    ips = [ip for ip, _ in preset["servers"]]
    ip_array = ", ".join(_ps_quote(ip) for ip in ips)
    lines = [
        "$ErrorActionPreference = 'Stop'",
        f"Set-DnsClientServerAddress -InterfaceIndex {int(interface_index)} -ServerAddresses @({ip_array})",
        "$ckStatus = 'OK:DOH_ENABLED'",
        "if (Get-Command Add-DnsClientDohServerAddress -ErrorAction SilentlyContinue) {",
    ]
    for ip, template in preset["servers"]:
        lines.append(
            f"  try {{ Remove-DnsClientDohServerAddress -ServerAddress {_ps_quote(ip)} -ErrorAction SilentlyContinue }} catch {{}}"
        )
        lines.append(
            f"  Add-DnsClientDohServerAddress -ServerAddress {_ps_quote(ip)} -DohTemplate {_ps_quote(template)} "
            f"-AllowFallbackToUdp $false -AutoUpgrade $true"
        )
    lines.append("} else {")
    lines.append("  $netshOk = $true")
    for ip, template in preset["servers"]:
        lines.append(
            f"  & netsh.exe dns add encryption server={ip} dohtemplate={template} autoupgrade=yes udpfallback=no *> $null"
        )
        lines.append("  if ($LASTEXITCODE -ne 0) { $netshOk = $false }")
    lines.append("  if (-not $netshOk) { $ckStatus = 'OK:WIN10_PUBLIC_DNS_ONLY' }")
    lines.append("}")
    lines.append("Clear-DnsClientCache")
    return "\n".join(lines)


def build_apply_local_doh_script(interface_index: int, preset_key: str, *, strict: bool = False) -> str:
    """Point an adapter's IPv4 DNS to CampusKeeper's built-in loopback DoH engine (127.0.0.53)."""
    if preset_key not in DOH_PRESETS:
        raise ValueError(f"未知 DoH 预设：{preset_key}")
    fallback_ip = DOH_PRESETS[preset_key]["fallback_ip"]
    dns_list = [LOCAL_DOH_LOOPBACK_IP] if strict else [LOCAL_DOH_LOOPBACK_IP, fallback_ip]
    ip_array = ", ".join(_ps_quote(ip) for ip in dns_list)
    return "\n".join(
        [
            "$ErrorActionPreference = 'Stop'",
            f"Set-DnsClientServerAddress -InterfaceIndex {int(interface_index)} -ServerAddresses @({ip_array})",
            "$ckStatus = 'OK:LOCAL_DOH_ENABLED'",
            "Clear-DnsClientCache",
        ]
    )


def build_reset_dhcp_dns_script(interface_index: int) -> str:
    """Build an elevated PowerShell script to restore DHCP automatic DNS."""
    return "\n".join(
        [
            "$ErrorActionPreference = 'Stop'",
            f"Set-DnsClientServerAddress -InterfaceIndex {int(interface_index)} -ResetServerAddresses",
            "Clear-DnsClientCache",
        ]
    )


def run_elevated_powershell(script: str, timeout: int = 45) -> tuple[bool, str]:
    """Run a one-shot PowerShell script via Windows UAC elevation (RunAs)."""
    if os.name != "nt":
        return False, "仅支持 Windows"
    import tempfile

    script_path = None
    out_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8-sig", suffix=".ps1", prefix="CampusKeeperDoh_", delete=False
        ) as f:
            out_path = f.name + ".result.txt"
            wrapped = (
                "$ErrorActionPreference = 'Stop'\n"
                "$ckStatus = 'OK'\n"
                "try {\n"
                f"{script}\n"
                f"  Set-Content -LiteralPath {_ps_quote(out_path)} -Value $ckStatus -Encoding UTF8\n"
                "} catch {\n"
                f"  Set-Content -LiteralPath {_ps_quote(out_path)} -Value ('ERR:' + $_.Exception.Message) -Encoding UTF8\n"
                "  exit 1\n"
                "}\n"
            )
            f.write(wrapped)
            script_path = f.name

        launcher = (
            f"$p = Start-Process -FilePath 'powershell.exe' -Verb RunAs -WindowStyle Hidden -Wait -PassThru "
            f"-ArgumentList @('-NoProfile','-ExecutionPolicy','Bypass','-File',{_ps_quote(script_path)}); "
            f"exit $p.ExitCode"
        )
        creationflags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", launcher],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
            creationflags=creationflags,
        )
        if out_path and os.path.exists(out_path):
            content = open(out_path, "r", encoding="utf-8-sig", errors="replace").read().strip()
            if content == "OK:LOCAL_DOH_ENABLED":
                return (
                    True,
                    "内置全系统 DoH 加密引擎（127.0.0.53）已启动并生效！\n"
                    "全系统应用（浏览器、微信、各类软件）的域名查询现在均走 HTTPS 加密转发。",
                )
            if content == "OK:DOH_ENABLED":
                return True, "加密 DNS (DoH) 配置已生效并刷新系统缓存"
            if content == "OK":
                return True, "DNS 配置已生效并刷新系统缓存"
            if content == "OK:WIN10_PUBLIC_DNS_ONLY":
                return (
                    True,
                    "已将网卡 DNS 切换为公共 DNS（已避开学校内网 DNS）并刷新缓存。\n\n"
                    "检测到当前系统为 Windows 10，系统本身不支持全局原生 DoH。"
                    "建议同时在 Edge / Chrome 浏览器「设置 → 安全性 → 使用安全 DNS」中开启 DoH，"
                    "即可实现浏览域名全程加密。",
                )
            if content.startswith("ERR:"):
                return False, content[4:].strip()
        if proc.returncode == 0:
            return True, "DNS 配置已执行"
        stderr = proc.stderr.decode("utf-8", errors="ignore").strip() or proc.stderr.decode("gbk", errors="ignore").strip()
        if "canceled" in stderr.lower() or "取消" in stderr:
            return False, "已取消管理员授权"
        return False, stderr or f"管理员命令未完成（退出码 {proc.returncode}）"
    except subprocess.TimeoutExpired:
        return False, "等待管理员授权或命令执行超时"
    except Exception as exc:
        return False, str(exc)
    finally:
        for path in (script_path, out_path):
            if path and os.path.exists(path):
                try:
                    os.remove(path)
                except OSError:
                    pass


def apply_doh_preset(interface_index: int, preset_key: str) -> tuple[bool, str]:
    script = build_apply_doh_script(interface_index, preset_key)
    return run_elevated_powershell(script)


def apply_local_doh_adapter_dns(interface_index: int, preset_key: str, *, strict: bool = False) -> tuple[bool, str]:
    script = build_apply_local_doh_script(interface_index, preset_key, strict=strict)
    return run_elevated_powershell(script)


def reset_adapter_dns_to_dhcp(interface_index: int) -> tuple[bool, str]:
    script = build_reset_dhcp_dns_script(interface_index)
    return run_elevated_powershell(script)


def build_privacy_audit(
    adapter: dict[str, Any] | None,
    settings: dict[str, Any],
    accounts: list[Any],
    all_rows: list[dict[str, Any]] | None = None,
    *,
    local_doh_stats: dict[str, Any] | None = None,
) -> dict[str, str]:
    """Generate human-readable privacy diagnostics rows for the GUI."""
    dns_report = inspect_adapter_dns_privacy(adapter, local_doh_stats=local_doh_stats)
    vpns = detect_active_vpn_adapters(all_rows)
    enabled_count = sum(1 for acc in accounts if getattr(acc, "enabled", False))
    mode = settings.get("rotation_mode", "daily_fixed")
    strategy = settings.get("rotation_strategy", "sequential")

    # Assess rotation anti-pattern quality
    if enabled_count < 2:
        rotation_eval = f"较弱（当前仅 {enabled_count} 个启用账号，至少需要 2 个账号才能真正轮替）"
    elif mode == "daily_fixed" and strategy == "sequential":
        rotation_eval = f"一般（{enabled_count} 个账号，但每日固定时间 + 固定顺序容易形成规律，建议启用随机窗口与随机洗牌）"
    else:
        mode_text = {
            "daily_fixed": "每日固定时间",
            "daily_window": "每日随机窗口",
            "interval": "按时长随机抖动",
        }.get(mode, mode)
        strat_text = {
            "sequential": "顺序",
            "shuffle": "随机洗牌",
            "lru": "最少使用优先",
        }.get(strategy, strategy)
        rotation_eval = f"良好（{enabled_count} 个账号，{mode_text} + {strat_text}）"

    tunnel_text = (
        f"检测到加密隧道网卡：{', '.join(vpns)}（走隧道的流量 SNI 已加密）"
        if vpns
        else "未检测到系统级 VPN/加密隧道（直连 HTTPS 的 TLS SNI 仍可能被网关审计；建议配合浏览器 ECH 或合规加密隧道）"
    )

    edge_isolation = "已启用（登录代理严格白名单仅放行门户 IP + 无痕临时配置 + 禁用遥测）"
    probe_stealth = (
        "已启用（自适应退避 + 随机抖动，降低机械探测特征）"
        if settings.get("adaptive_probe", True)
        else "已关闭（固定间隔探活）"
    )

    return {
        "privacy_dns": dns_report["summary"],
        "privacy_dns_tip": dns_report["recommendation"],
        "privacy_tunnel": tunnel_text,
        "privacy_rotation": rotation_eval,
        "privacy_proxy_isolation": edge_isolation,
        "privacy_probe_stealth": probe_stealth,
        "privacy_boundary": "技术说明：账号轮替打散实名关联，DoH 防校园 DNS 明文窃听；若需彻底隐藏 HTTPS 目标域名(SNI)，需配合浏览器 ECH 或加密隧道。",
    }
