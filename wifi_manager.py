"""Native Windows WiFi control; keys go straight to the per-user WLAN store."""
import ctypes as ct
from ctypes import wintypes as wt
from dataclasses import dataclass, field
import hashlib
import os
import re
import time
import uuid
import xml.etree.ElementTree as ET


class WifiError(RuntimeError):
    pass


class GUID(ct.Structure):
    _fields_ = [("data1", ct.c_uint32), ("data2", ct.c_uint16),
                ("data3", ct.c_uint16), ("data4", ct.c_ubyte * 8)]

    @classmethod
    def parse(cls, value):
        return cls.from_buffer_copy(uuid.UUID(str(value).strip("{}")).bytes_le)

    def text(self):
        return str(uuid.UUID(bytes_le=bytes(self)))


class SSID(ct.Structure):
    _fields_ = [("length", wt.ULONG), ("data", ct.c_ubyte * 32)]

    def raw(self):
        return bytes(self.data[:min(self.length, 32)])


class InterfaceInfo(ct.Structure):
    _fields_ = [("guid", GUID), ("description", wt.WCHAR * 256), ("state", ct.c_int)]


class AvailableNetwork(ct.Structure):
    _fields_ = [
        ("profile", wt.WCHAR * 256), ("ssid", SSID), ("bss_type", ct.c_int),
        ("bssids", wt.ULONG), ("connectable", wt.BOOL), ("reason", wt.DWORD),
        ("phy_count", wt.ULONG), ("phy_types", ct.c_int * 8), ("more_phy", wt.BOOL),
        ("signal", wt.ULONG), ("secured", wt.BOOL), ("auth", ct.c_int),
        ("cipher", ct.c_int), ("flags", wt.DWORD), ("reserved", wt.DWORD),
    ]


class Association(ct.Structure):
    _fields_ = [("ssid", SSID), ("bss_type", ct.c_int), ("bssid", ct.c_ubyte * 6),
                ("phy_type", ct.c_int), ("phy_index", wt.ULONG), ("signal", wt.ULONG),
                ("rx_rate", wt.ULONG), ("tx_rate", wt.ULONG)]


class Security(ct.Structure):
    _fields_ = [("secured", wt.BOOL), ("one_x", wt.BOOL), ("auth", ct.c_int), ("cipher", ct.c_int)]


class Connection(ct.Structure):
    _fields_ = [("state", ct.c_int), ("mode", ct.c_int), ("profile", wt.WCHAR * 256),
                ("association", Association), ("security", Security)]


class ConnectionParameters(ct.Structure):
    _fields_ = [("mode", ct.c_int), ("profile", wt.LPCWSTR), ("ssid", ct.c_void_p),
                ("bssid_list", ct.c_void_p), ("bss_type", ct.c_int), ("flags", wt.DWORD)]


def display_ssid(raw):
    for encoding in ("utf-8", "gb18030"):
        try:
            return raw.decode(encoding)
        except UnicodeDecodeError:
            pass
    return raw.hex().upper()


@dataclass
class WifiRequest:
    interface_guid: str
    ssid: str
    security: str = "wpa2"
    password: str = field(default="", repr=False)
    ssid_hex: str = ""
    profile: str = ""
    hidden: bool = False
    portal_auth: bool = False

    def raw_ssid(self):
        try:
            raw = bytes.fromhex(self.ssid_hex) if self.ssid_hex else self.ssid.encode("utf-8")
        except (ValueError, UnicodeError):
            raise WifiError("WiFi 名称编码无效") from None
        if not 1 <= len(raw) <= 32 or b"\x00" in raw:
            raise WifiError("WiFi 名称必须为 1 到 32 字节，不能包含空字符")
        return raw


def build_profile(request):
    raw = request.raw_ssid()
    if request.security not in ("wpa2", "wpa3", "open"):
        raise WifiError("此安全类型请先在 Windows 中完成连接，再选择已保存的配置")
    password = request.password
    key_type = "passPhrase"
    if request.security in ("wpa2", "wpa3"):
        if request.security == "wpa2" and re.fullmatch(r"[0-9a-fA-F]{64}", password):
            key_type = "networkKey"
        elif not 8 <= len(password) <= 63 or any(ord(c) < 32 or ord(c) > 126 for c in password):
            raise WifiError("密码需要 8 到 63 个 ASCII 字符；WPA2 还支持 64 位十六进制密钥")
    elif password:
        raise WifiError("开放网络不使用 WiFi 密码，请确认安全类型")
    name = "CampusKeeper-" + hashlib.sha256(raw + request.security.encode("ascii")).hexdigest()[:24]
    root = ET.Element("WLANProfile", xmlns="http://www.microsoft.com/networking/WLAN/profile/v1")
    ET.SubElement(root, "name").text = name
    config = ET.SubElement(root, "SSIDConfig")
    ssid = ET.SubElement(config, "SSID")
    ET.SubElement(ssid, "hex").text = raw.hex().upper()
    ET.SubElement(config, "nonBroadcast").text = str(request.hidden).lower()
    ET.SubElement(root, "connectionType").text = "ESS"
    # Manual mode keeps pause/clear meaningful: Windows won't switch by itself.
    ET.SubElement(root, "connectionMode").text = "manual"
    security = ET.SubElement(ET.SubElement(root, "MSM"), "security")
    auth = ET.SubElement(security, "authEncryption")
    ET.SubElement(auth, "authentication").text = {"wpa2": "WPA2PSK", "wpa3": "WPA3SAE", "open": "open"}[request.security]
    ET.SubElement(auth, "encryption").text = "none" if request.security == "open" else "AES"
    ET.SubElement(auth, "useOneX").text = "false"
    if request.security != "open":
        key = ET.SubElement(security, "sharedKey")
        ET.SubElement(key, "keyType").text = key_type
        ET.SubElement(key, "protected").text = "false"
        ET.SubElement(key, "keyMaterial").text = password
    return name, ET.tostring(root, encoding="unicode")


def target_matches(connection, target):
    return bool(connection and connection.get("ssid_hex", "").lower() == target["ssid_hex"].lower())


def normalize_target(target):
    if not target:
        return {}
    try:
        guid = str(uuid.UUID(str(target["interface_guid"]).strip("{}")))
        raw = bytes.fromhex(target["ssid_hex"])
        profile = target["profile"]
        if not 1 <= len(raw) <= 32 or not isinstance(profile, str) or not profile or len(profile) > 255 or "\x00" in profile:
            raise ValueError()
        return {"interface_guid": guid, "ssid": display_ssid(raw), "ssid_hex": raw.hex(),
                "profile": profile, "portal_auth": target.get("portal_auth") is True}
    except (ValueError, KeyError, TypeError, AttributeError):
        raise WifiError("指定 WiFi 配置无效，请在 WiFi 页面重新选择或取消指定") from None


class NativeWifi:
    def __init__(self):
        if os.name != "nt":
            raise WifiError("WiFi 管理仅支持 Windows")
        self.api = ct.WinDLL("wlanapi.dll")
        handle, pointer, guid = wt.HANDLE, ct.c_void_p, ct.POINTER(GUID)
        signatures = {
            "WlanOpenHandle": [wt.DWORD, pointer, ct.POINTER(wt.DWORD), ct.POINTER(handle)],
            "WlanCloseHandle": [handle, pointer],
            "WlanEnumInterfaces": [handle, pointer, ct.POINTER(pointer)],
            "WlanGetAvailableNetworkList": [handle, guid, wt.DWORD, pointer, ct.POINTER(pointer)],
            "WlanScan": [handle, guid, pointer, pointer, pointer],
            "WlanQueryInterface": [handle, guid, ct.c_int, pointer, ct.POINTER(wt.DWORD), ct.POINTER(pointer), ct.POINTER(ct.c_int)],
            "WlanSetProfile": [handle, guid, wt.DWORD, wt.LPCWSTR, wt.LPCWSTR, wt.BOOL, pointer, ct.POINTER(wt.DWORD)],
            "WlanConnect": [handle, guid, ct.POINTER(ConnectionParameters), pointer],
            "WlanFreeMemory": [pointer],
        }
        for name, arguments in signatures.items():
            function = getattr(self.api, name)
            function.argtypes = arguments
            function.restype = None if name == "WlanFreeMemory" else wt.DWORD
        self.handle = handle()
        version = wt.DWORD()
        self._check(self.api.WlanOpenHandle(2, None, ct.byref(version), ct.byref(self.handle)), "打开无线服务")

    @staticmethod
    def _check(code, operation):
        if code == 5:
            raise WifiError(f"{operation}被 Windows 拒绝。请检查 WLAN 服务、应用权限及位置访问权限后重试（错误 5）")
        if code:
            raise WifiError(f"{operation}失败（Windows 错误 {code}），请检查 WiFi 开关、网卡及 WLAN AutoConfig 服务")

    def __enter__(self):
        return self

    def __exit__(self, *args):
        self.api.WlanCloseHandle(self.handle, None)

    def _list(self, pointer, item_type):
        try:
            count = ct.cast(pointer, ct.POINTER(wt.DWORD))[0]
            if count > 4096:
                raise WifiError("无线服务返回了异常数据")
            return [item_type.from_buffer_copy(ct.string_at(pointer.value + 8 + index * ct.sizeof(item_type), ct.sizeof(item_type))) for index in range(count)]
        finally:
            self.api.WlanFreeMemory(pointer)

    def interfaces(self):
        pointer = ct.c_void_p()
        self._check(self.api.WlanEnumInterfaces(self.handle, None, ct.byref(pointer)), "枚举无线网卡")
        return [{"guid": row.guid.text(), "description": row.description, "state": row.state}
                for row in self._list(pointer, InterfaceInfo)]

    def networks(self, interface_guid):
        guid, pointer = GUID.parse(interface_guid), ct.c_void_p()
        self._check(self.api.WlanGetAvailableNetworkList(self.handle, ct.byref(guid), 2, None, ct.byref(pointer)), "读取 WiFi 列表")
        networks = []
        for row in self._list(pointer, AvailableNetwork):
            raw = row.ssid.raw()
            if not raw or row.bss_type != 1:
                continue
            if row.auth == 1 and not row.secured:
                security = "open"
            elif row.cipher == 4:
                security = {7: "wpa2", 9: "wpa3"}.get(row.auth, "saved")
            else:
                security = "saved"
            networks.append({
                "ssid": display_ssid(raw), "ssid_hex": raw.hex(), "profile": row.profile,
                "security": security, "signal": int(row.signal), "connected": bool(row.flags & 1),
            })
        return sorted(networks, key=lambda row: (not row["connected"], -row["signal"], row["ssid"]))

    def scan(self, stop_event):
        interfaces = self.interfaces()
        for interface in interfaces:
            guid = GUID.parse(interface["guid"])
            # A scan is asynchronous; a refused scan still permits the cached list.
            self.api.WlanScan(self.handle, ct.byref(guid), None, None, None)
        if stop_event.wait(2):
            raise WifiError("扫描已取消")
        errors = []
        for interface in interfaces:
            try:
                interface["networks"] = self.networks(interface["guid"])
            except WifiError as exc:
                interface["networks"] = []
                errors.append(str(exc))
        return {"interfaces": interfaces, "error": "；".join(errors)}

    def connection(self, interface_guid):
        guid, size, pointer, opcode = GUID.parse(interface_guid), wt.DWORD(), ct.c_void_p(), ct.c_int()
        code = self.api.WlanQueryInterface(self.handle, ct.byref(guid), 7, None, ct.byref(size), ct.byref(pointer), ct.byref(opcode))
        if code == 5023:  # ERROR_INVALID_STATE: disconnected is an ordinary state.
            return None
        self._check(code, "读取 WiFi 连接")
        try:
            if size.value < ct.sizeof(Connection):
                raise WifiError("无线服务返回了不完整的连接信息")
            value = ct.cast(pointer, ct.POINTER(Connection)).contents
            if value.state != 1:
                return None
            raw = value.association.ssid.raw()
            return {"ssid": display_ssid(raw), "ssid_hex": raw.hex(), "profile": value.profile}
        finally:
            self.api.WlanFreeMemory(pointer)

    def save(self, request):
        guid = GUID.parse(request.interface_guid)
        raw = request.raw_ssid()
        if request.security == "saved":
            available = self.networks(request.interface_guid)
            if not request.profile or not any(row["profile"] == request.profile and row["ssid_hex"] == raw.hex() for row in available):
                raise WifiError("请先在 Windows 中连接该 WiFi，再扫描并选择其已保存配置")
            if request.password:
                raise WifiError("使用 Windows 已保存配置时无需填写密码")
            profile = request.profile
        else:
            profile, xml = build_profile(request)
            reason = wt.DWORD()
            try:
                code = self.api.WlanSetProfile(self.handle, ct.byref(guid), 2, xml, None, True, None, ct.byref(reason))
            finally:
                xml = None
            if code:
                self._check(code, f"保存 WiFi 配置（原因码 {reason.value}）")
        return normalize_target({"interface_guid": guid.text(), "ssid_hex": raw.hex(),
                                 "profile": profile, "portal_auth": request.portal_auth})

    def ensure_connected(self, target, stop_event, reconnect=True, timeout=25):
        if target_matches(self.connection(target["interface_guid"]), target):
            return True
        if not reconnect or stop_event.is_set():
            return False
        guid = GUID.parse(target["interface_guid"])
        params = ConnectionParameters(0, target["profile"], None, None, 1, 0)
        self._check(self.api.WlanConnect(self.handle, ct.byref(guid), ct.byref(params), None), "连接目标 WiFi")
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if stop_event.wait(1):
                return False
            if target_matches(self.connection(target["interface_guid"]), target):
                return True
        raise WifiError("连接未完成：请检查 WiFi 密码、信号和路由器；目标已保存，稍后会重试")
