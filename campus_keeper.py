import os
import sys
import time
import ctypes
import errno
import http.client
import http.server
import ipaddress
import json
import logging
import re
import secrets
import select
import shutil
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime

import privacy_guard

from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys
from selenium.webdriver.edge.options import Options as EdgeOptions
from selenium.webdriver.edge.service import Service as EdgeService
from selenium.webdriver.support.ui import Select, WebDriverWait
from selenium.common.exceptions import WebDriverException, TimeoutException

try:
    import pystray
    from PIL import Image, ImageDraw
except Exception:
    pystray = None
    Image = None
    ImageDraw = None


def get_runtime_base_dir() -> str:
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def make_edge_driver_path(runtime_dir: str) -> str:
    return os.path.join(runtime_dir, "drivers", "msedgedriver.exe")


# =========================
# 只改这里
# =========================
BASE_DIR = get_runtime_base_dir()
PORTAL_HOME_URL = "http://10.4.66.2"
WIRED_INTERFACE_ALIAS = ""  # 兼容旧版有线网卡配置。
NETWORK_MODE = os.getenv("CAMPUS_NET_INTERFACE_TYPE", "auto").strip().lower()
NETWORK_INTERFACE_ALIAS = os.getenv("CAMPUS_NET_INTERFACE_ALIAS", "").strip()
USERNAME = os.getenv("CAMPUS_NET_USERNAME", "").strip()
PASSWORD_FALLBACK = ""
OPERATOR_TEXT = "中国移动"  # 页面上显示的运营商文字
OPERATOR_VALUE_HINT = "cmcc"  # 运营商 value 常见关键词

# 这里改成你当前环境和驱动的真实路径
PYTHON_EXE = sys.executable
EDGE_DRIVER_PATH = make_edge_driver_path(BASE_DIR)
EDGE_DRIVER_DOWNLOAD_BASE_URL = "https://msedgedriver.microsoft.com"

CHECK_INTERVAL = 20
LOGIN_COOLDOWN_SECONDS = 45
POST_LOGIN_WAIT_SECONDS = 6
WIRED_ADAPTER_REFRESH_SECONDS = 60
BIND_BROWSER_LOGIN_TO_WIRED = True  # 兼容旧名称；绑定当前选中的有线或 WiFi 网卡。
HEADLESS = True  # 首次调试建议 False，成功后再改 True
ENABLE_TRAY_ICON = "--no-tray" not in sys.argv


# =========================
# 路径 / 日志
# =========================
LOG_PATH = os.path.join(BASE_DIR, "campus_keeper.log")
LOG_DATE_MARK_PATH = os.path.join(BASE_DIR, "log_date.txt")

logger = logging.getLogger("campus_keeper")
logger.setLevel(logging.INFO)
logger.handlers.clear()
logger.propagate = False

_shutdown_event = threading.Event()
_tray_icon = None
_cancel_event = ContextVar("maintenance_cancel_event", default=None)
_log_lock = threading.RLock()
MAX_LOG_BYTES = 2 * 1024 * 1024
LOG_TRIM_KEEP_BYTES = 128 * 1024
IP_UNICAST_IF = 31
PUBLIC_FALLBACK_DNS = ("223.5.5.5", "119.29.29.29")
_dns_cache: dict[tuple[str, str], tuple[str, float]] = {}
_dns_cache_lock = threading.Lock()


class MaintenanceCancelled(Exception):
    pass


@contextmanager
def interruptible_maintenance(event):
    token = _cancel_event.set(event)
    try:
        yield
    finally:
        _cancel_event.reset(token)


def maintenance_checkpoint():
    event = _cancel_event.get()
    if event is not None and event.is_set():
        raise MaintenanceCancelled()


def maintenance_wait(seconds):
    event = _cancel_event.get()
    if event is None:
        time.sleep(seconds)
    elif event.wait(seconds):
        raise MaintenanceCancelled()


def _close_logger_handlers():
    for handler in list(logger.handlers):
        try:
            handler.flush()
            handler.close()
        except Exception:
            pass
    logger.handlers.clear()


def setup_logger(force_truncate: bool = False):
    with _log_lock:
        _close_logger_handlers()
        os.makedirs(os.path.dirname(LOG_PATH) or ".", exist_ok=True)
        mode = "w" if force_truncate else "a"
        fh = logging.FileHandler(LOG_PATH, mode=mode, encoding="utf-8")
        fh.setFormatter(logging.Formatter("%(asctime)s [%(levelname)s] %(message)s"))
        logger.addHandler(fh)


def _trim_oversized_log():
    with _log_lock:
        try:
            if not os.path.exists(LOG_PATH) or os.path.getsize(LOG_PATH) <= MAX_LOG_BYTES:
                return
            _close_logger_handlers()
            with open(LOG_PATH, "rb") as src:
                src.seek(-LOG_TRIM_KEEP_BYTES, os.SEEK_END)
                tail = src.read()
            newline = tail.find(b"\n")
            if newline >= 0:
                tail = tail[newline + 1 :]
            with open(LOG_PATH, "wb") as dst:
                dst.write(tail)
        except OSError:
            pass
        finally:
            setup_logger(force_truncate=False)


def clear_log_file():
    """Immediately truncate campus_keeper.log (for user privacy cleanup)."""
    with _log_lock:
        setup_logger(force_truncate=True)
        try:
            with open(LOG_DATE_MARK_PATH, "w", encoding="utf-8") as f:
                f.write(today_str())
        except OSError:
            pass
        logger.info("已清理运行日志。")


def today_str() -> str:
    return datetime.now().strftime("%Y-%m-%d")


def maybe_reset_log_for_new_day():
    with _log_lock:
        today = today_str()
        old = None

        if os.path.exists(LOG_DATE_MARK_PATH):
            try:
                with open(LOG_DATE_MARK_PATH, "r", encoding="utf-8") as f:
                    old = f.read().strip()
            except Exception:
                old = None

        if old != today:
            setup_logger(force_truncate=True)
            try:
                with open(LOG_DATE_MARK_PATH, "w", encoding="utf-8") as f:
                    f.write(today)
            except Exception:
                pass
            logger.info("检测到新的一天，已清空旧日志。")
        else:
            if not logger.handlers:
                setup_logger(force_truncate=False)
            _trim_oversized_log()


def create_tray_image():
    if Image is None or ImageDraw is None:
        return None

    image = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    draw.ellipse((8, 8, 56, 56), fill=(31, 171, 84, 255), outline=(255, 255, 255, 255), width=4)
    draw.ellipse((25, 25, 39, 39), fill=(255, 255, 255, 255))
    return image


def open_log_from_tray(icon=None, item=None):
    try:
        if not os.path.exists(LOG_PATH):
            with open(LOG_PATH, "a", encoding="utf-8"):
                pass
        os.startfile(LOG_PATH)
    except Exception as e:
        logger.warning("从托盘打开日志失败：%s", e)


def request_shutdown_from_tray(icon=None, item=None):
    logger.info("收到托盘退出指令，准备停止脚本。")
    _shutdown_event.set()
    if icon is not None:
        try:
            icon.stop()
        except Exception:
            pass


def start_tray_indicator():
    global _tray_icon

    if not ENABLE_TRAY_ICON:
        return None
    if pystray is None or Image is None or ImageDraw is None:
        logger.warning("未安装 pystray/Pillow，无法显示系统托盘运行标识。")
        return None

    image = create_tray_image()
    menu = pystray.Menu(
        pystray.MenuItem("校园网保活运行中", lambda icon, item: None, enabled=False),
        pystray.MenuItem("打开日志", open_log_from_tray),
        pystray.MenuItem("退出", request_shutdown_from_tray),
    )
    _tray_icon = pystray.Icon("CampusKeeper", image, "校园网保活运行中", menu)
    thread = threading.Thread(target=_tray_icon.run, name="CampusKeeperTray", daemon=True)
    thread.start()
    logger.info("系统托盘运行标识已启动。")
    return _tray_icon


def stop_tray_indicator():
    global _tray_icon

    if _tray_icon is None:
        return
    try:
        _tray_icon.stop()
    except Exception:
        pass
    _tray_icon = None


def sleep_with_shutdown(seconds: int) -> bool:
    return not _shutdown_event.wait(seconds)


# =========================
# 单实例
# =========================
_mutex = None


def ensure_single_instance():
    global _mutex
    mutex_name = "Global\\CampusKeeper_Selenium_Edge_DriverPath"
    _mutex = ctypes.windll.kernel32.CreateMutexW(None, False, mutex_name)
    if ctypes.windll.kernel32.GetLastError() == 183:
        maybe_reset_log_for_new_day()
        logger.info("检测到已有实例在运行，本次退出。")
        sys.exit(0)


# =========================
# 基础工具
# =========================
def get_password() -> str:
    return os.getenv("CAMPUS_NET_PASSWORD", "").strip()


def decode_bytes(data: bytes) -> str:
    for enc in ("utf-8", "gbk", "cp936", "mbcs"):
        try:
            return data.decode(enc)
        except Exception:
            pass
    return data.decode("utf-8", errors="ignore")


def run_powershell(script: str, timeout: int = 15) -> str:
    creationflags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        creationflags=creationflags,
    )
    stdout = decode_bytes(result.stdout).strip()
    stderr = decode_bytes(result.stderr).strip()
    if result.returncode != 0:
        raise RuntimeError(stderr or stdout or f"PowerShell exited with {result.returncode}")
    return stdout


def version_major(value: str):
    match = re.search(r"\b(\d+)(?:\.\d+)+\b", str(value or ""))
    if not match:
        return None
    return safe_int(match.group(1), default=None)


def edge_driver_version_compatible(edge_version: str, driver_version_output: str) -> bool:
    edge_prefix = version_prefix(edge_version)
    driver_prefix = version_prefix(driver_version_output)
    return bool(edge_prefix and driver_prefix and edge_prefix == driver_prefix)


def version_prefix(value: str):
    match = re.search(r"\b(\d+)\.(\d+)\.(\d+)(?:\.\d+)?\b", str(value or ""))
    return tuple(int(part) for part in match.groups()) if match else None


def has_local_proxy_environment() -> bool:
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        value = os.getenv(name, "").strip()
        if not value:
            continue
        try:
            parsed = urllib.parse.urlparse(value if "://" in value else f"http://{value}")
        except ValueError:
            continue
        if (parsed.hostname or "").lower() in {"127.0.0.1", "localhost", "::1"}:
            return True
    return False


def edge_urlopen(url: str, timeout: int):
    """Open an EdgeDriver URL, retrying once without a stale localhost proxy."""
    failures = []
    openers = [("系统网络", urllib.request.build_opener())]
    if has_local_proxy_environment():
        openers.append(("直连", urllib.request.build_opener(urllib.request.ProxyHandler({}))))

    for label, opener in openers:
        maintenance_checkpoint()
        try:
            return opener.open(url, timeout=timeout)
        except Exception as exc:
            maintenance_checkpoint()
            if isinstance(exc, urllib.error.HTTPError) and exc.code == 404:
                raise
            failures.append(f"{label}: {exc}")
    raise RuntimeError("；".join(failures))


def get_installed_edge_version() -> str:
    script = r"""
$paths = @(
    'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe',
    'C:\Program Files\Microsoft\Edge\Application\msedge.exe'
)
foreach ($path in $paths) {
    if (Test-Path -LiteralPath $path) {
        (Get-Item -LiteralPath $path).VersionInfo.ProductVersion
        exit 0
    }
}
exit 1
"""
    return run_powershell(script, timeout=10).strip()


def get_edge_driver_version_output(path: str = None) -> str:
    if path is None:
        path = EDGE_DRIVER_PATH
    if not os.path.exists(path):
        return ""

    creationflags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
    result = subprocess.run(
        [path, "--version"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=10,
        creationflags=creationflags,
    )
    if result.returncode != 0:
        return ""
    return (decode_bytes(result.stdout) or decode_bytes(result.stderr)).strip()


def edge_driver_backup_path(driver_version_output: str) -> str:
    match = re.search(r"\b(\d+(?:\.\d+)+)\b", driver_version_output or "")
    suffix = match.group(1) if match else datetime.now().strftime("%Y%m%d_%H%M%S")
    return os.path.join(
        os.path.dirname(EDGE_DRIVER_PATH),
        f"msedgedriver_{suffix}_backup.exe",
    )


def decode_edge_release_version(data: bytes) -> str:
    if not data:
        return ""
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16").strip()
    return data.decode("utf-8-sig", errors="ignore").strip()


def get_latest_edge_driver_version(edge_version: str) -> str:
    edge_prefix = version_prefix(edge_version)
    edge_major = version_major(edge_version)
    if edge_prefix is None or edge_major is None:
        return ""

    for release_key in (
        ".".join(str(part) for part in edge_prefix),
        str(edge_major),
    ):
        url = f"{EDGE_DRIVER_DOWNLOAD_BASE_URL}/LATEST_RELEASE_{release_key}"
        try:
            with edge_urlopen(url, timeout=10) as response:
                latest = decode_edge_release_version(response.read(256))
            maintenance_checkpoint()
            if version_prefix(latest) == edge_prefix:
                return latest
        except MaintenanceCancelled:
            raise
        except Exception as exc:
            logger.warning("读取 EdgeDriver 发布号失败（%s）：%s", release_key, exc)
    return ""


def edge_driver_download_versions(edge_version: str):
    exact = str(edge_version or "").strip()
    if exact:
        yield exact
    try:
        latest = get_latest_edge_driver_version(exact)
    except MaintenanceCancelled:
        raise
    except Exception as exc:
        logger.warning("读取 EdgeDriver 主版本发布号失败：%s", exc)
        latest = ""
    if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", latest) and latest != exact and edge_driver_version_compatible(exact, latest):
        yield latest


def download_edge_driver(edge_version: str) -> bytes:
    failures = []
    for release_version in edge_driver_download_versions(edge_version):
        url = f"{EDGE_DRIVER_DOWNLOAD_BASE_URL}/{release_version}/edgedriver_win64.zip"
        try:
            with tempfile.TemporaryDirectory(prefix="campus_edge_driver_") as tmp_dir:
                zip_path = os.path.join(tmp_dir, "edgedriver_win64.zip")
                with edge_urlopen(url, timeout=10) as response:
                    with open(zip_path, "wb") as f:
                        while True:
                            maintenance_checkpoint()
                            chunk = response.read1(65536)
                            if not chunk:
                                break
                            f.write(chunk)

                with zipfile.ZipFile(zip_path) as zf:
                    driver_name = next(
                        (
                            name
                            for name in zf.namelist()
                            if os.path.basename(name).lower() == "msedgedriver.exe"
                        ),
                        "",
                    )
                    if not driver_name:
                        raise ValueError("下载包中没有 msedgedriver.exe")
                    with zf.open(driver_name) as src:
                        return src.read()
        except MaintenanceCancelled:
            raise
        except Exception as exc:
            failures.append(f"{release_version}: {exc}")
            logger.warning("EdgeDriver 下载失败，准备尝试其他发布号：%s", failures[-1])
    raise RuntimeError("EdgeDriver 下载全部失败：" + "；".join(failures))


def install_edge_driver_from(edge_version: str, current_driver_output: str) -> str:
    new_driver_data = download_edge_driver(edge_version)

    os.makedirs(os.path.dirname(EDGE_DRIVER_PATH), exist_ok=True)
    temp_driver_path = EDGE_DRIVER_PATH + ".new"
    with open(temp_driver_path, "wb") as f:
        f.write(new_driver_data)

    try:
        new_driver_output = get_edge_driver_version_output(temp_driver_path)
        if not edge_driver_version_compatible(edge_version, new_driver_output):
            raise RuntimeError(
                f"下载的 EdgeDriver 版本不匹配：Edge={edge_version}，Driver={new_driver_output or '未知'}"
            )

        maintenance_checkpoint()
        if os.path.exists(EDGE_DRIVER_PATH):
            backup_path = edge_driver_backup_path(current_driver_output)
            if not os.path.exists(backup_path):
                shutil.copy2(EDGE_DRIVER_PATH, backup_path)

        os.replace(temp_driver_path, EDGE_DRIVER_PATH)
        return get_edge_driver_version_output()
    finally:
        if os.path.exists(temp_driver_path):
            try:
                os.remove(temp_driver_path)
            except OSError:
                pass


def ensure_compatible_edge_driver() -> bool:
    maintenance_checkpoint()
    try:
        edge_version = get_installed_edge_version()
    except Exception as e:
        logger.error("读取 Microsoft Edge 版本失败：%s", e)
        return False

    maintenance_checkpoint()
    try:
        current_driver_output = get_edge_driver_version_output()
    except (OSError, subprocess.TimeoutExpired) as exc:
        logger.warning("现有 EdgeDriver 无法运行，尝试替换：%s", exc)
        current_driver_output = ""
    maintenance_checkpoint()
    if edge_driver_version_compatible(edge_version, current_driver_output):
        logger.info("EdgeDriver 版本匹配：Edge=%s，Driver=%s", edge_version, current_driver_output)
        return True

    logger.warning(
        "EdgeDriver 与 Edge 版本不匹配，准备自动更新：Edge=%s，Driver=%s",
        edge_version,
        current_driver_output or "未找到",
    )

    try:
        new_driver_output = install_edge_driver_from(edge_version, current_driver_output)
    except MaintenanceCancelled:
        raise
    except Exception as e:
        logger.error("EdgeDriver 自动更新失败：%s", e)
        return False

    if not edge_driver_version_compatible(edge_version, new_driver_output):
        logger.error("EdgeDriver 自动更新后仍不匹配：Edge=%s，Driver=%s", edge_version, new_driver_output)
        return False

    logger.info("EdgeDriver 自动更新完成：%s", new_driver_output)
    return True


def safe_int(value, default=0) -> int:
    try:
        return int(value)
    except Exception:
        return default


def bool_value(value) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in ("true", "1", "yes")


def valid_ipv4(value: str) -> bool:
    try:
        ip = ipaddress.ip_address((value or "").strip())
    except Exception:
        return False
    return ip.version == 4 and not ip.is_loopback and not ip.is_link_local


_network_cache_info = None
_network_cache_until = 0.0
_network_cache_key = None
_ip_interface_meta: dict[str, tuple[int, list[str]]] = {}
_ip_interface_meta_lock = threading.Lock()


def register_interface_meta(ipv4: str, interface_index: int | None, dns_servers: list[str] | None = None):
    if ipv4 and interface_index and interface_index != 9999:
        with _ip_interface_meta_lock:
            _ip_interface_meta[str(ipv4)] = (int(interface_index), list(dns_servers or []))


def lookup_interface_meta(source_ip: str | None) -> tuple[int | None, list[str] | None]:
    if not source_ip:
        return None, None
    with _ip_interface_meta_lock:
        entry = _ip_interface_meta.get(str(source_ip))
    if entry:
        return entry[0], entry[1]
    return None, None


def select_network_interface(rows, mode="auto", interface_alias="", interface_guid=""):
    """Select one physical IPv4 adapter; auto mode keeps Ethernet priority."""
    if mode not in ("auto", "wired", "wifi"):
        raise ValueError(f"未知网络模式：{mode}")
    configured_alias = str(interface_alias or "").strip().casefold()
    candidates = []
    for row in rows:
        alias = str(row.get("InterfaceAlias") or "")
        description = str(row.get("InterfaceDescription") or "")
        joined_name = f"{alias} {description}".casefold()
        ipv4 = str(row.get("IPv4Address") or "").strip()
        medium = safe_int(row.get("NdisPhysicalMedium"), default=-1)
        guid = str(row.get("InterfaceGuid") or "").strip("{}").lower()
        if interface_guid and guid != str(interface_guid).strip("{}").lower():
            continue
        if configured_alias and alias.strip().casefold() != configured_alias:
            continue
        if not valid_ipv4(ipv4) or ipv4 == "0.0.0.0":
            continue
        if str(row.get("AdapterStatus") or "").casefold() != "up":
            continue
        if str(row.get("MediaConnectionState") or "").casefold() != "connected":
            continue
        if not bool_value(row.get("HardwareInterface")) or bool_value(row.get("Virtual")):
            continue
        if not bool_value(row.get("HasGateway")):
            continue
        if medium == 10 or any(word in joined_name for word in (
            "bluetooth", "蓝牙", "tap-windows", "loopback", "vpn", "wi-fi direct",
        )):
            continue
        is_wifi = medium in (1, 9) or any(word in joined_name for word in (
            "wi-fi", "wifi", "wireless", "wlan", "无线",
        ))
        kind = "wifi" if is_wifi else "wired"
        if mode != "auto" and kind != mode:
            continue
        candidates.append({
            "alias": alias,
            "description": description,
            "ipv4": ipv4,
            "interface_index": safe_int(row.get("InterfaceIndex"), default=9999),
            "metric": safe_int(row.get("InterfaceMetric"), default=9999),
            "kind": kind,
            "guid": guid,
            "dns_servers": list(row.get("DnsServers") or []),
        })
    if not candidates:
        return None
    selected = min(candidates, key=lambda item: (
        item["kind"] != "wired", item["metric"], item["interface_index"],
    ))
    register_interface_meta(selected["ipv4"], selected["interface_index"], selected["dns_servers"])
    return selected


def _query_adapter_rows_powershell() -> list[dict]:
    script = r"""
$ErrorActionPreference = 'SilentlyContinue'
Get-NetIPConfiguration | ForEach-Object {
    $adapter = $_.NetAdapter
    $ip = $_.IPv4Address | Where-Object {
        $_.IPv4Address -and -not $_.IPv4Address.StartsWith('169.254.')
    } | Select-Object -First 1
    if ($null -ne $adapter -and $null -ne $ip) {
        $metric = Get-NetIPInterface -InterfaceIndex $_.InterfaceIndex -AddressFamily IPv4 -ErrorAction SilentlyContinue
        $metricValue = 9999
        if ($null -ne $metric) {
            $metricValue = [int]$metric.InterfaceMetric
        }
        [PSCustomObject]@{
            InterfaceAlias = $_.InterfaceAlias
            InterfaceIndex = [int]$_.InterfaceIndex
            InterfaceGuid = $adapter.InterfaceGuid.ToString()
            InterfaceDescription = $_.InterfaceDescription
            AdapterStatus = $adapter.Status.ToString()
            MediaConnectionState = $adapter.MediaConnectionState.ToString()
            HardwareInterface = [bool]$adapter.HardwareInterface
            NdisPhysicalMedium = [int]$adapter.NdisPhysicalMedium
            Virtual = [bool]$adapter.Virtual
            IPv4Address = $ip.IPv4Address
            HasGateway = [bool]$_.IPv4DefaultGateway
            InterfaceMetric = $metricValue
        }
    }
} | ConvertTo-Json -Compress
"""
    output = run_powershell(script)
    rows = json.loads(output) if output else []
    if isinstance(rows, dict):
        rows = [rows]
    return rows


def query_network_adapter_rows() -> list[dict]:
    """Query IPv4 adapters natively via iphlpapi.dll, falling back to PowerShell if needed."""
    if os.name == "nt":
        try:
            return privacy_guard.query_adapters_native()
        except Exception as exc:
            logger.debug("原生网卡查询回退到 PowerShell：%s", exc)
    return _query_adapter_rows_powershell()


def get_network_interface_info(force: bool = False, mode=None, interface_alias=None, interface_guid=""):
    global _network_cache_info, _network_cache_until, _network_cache_key

    mode = NETWORK_MODE if mode is None else mode
    if interface_alias is None:
        interface_alias = NETWORK_INTERFACE_ALIAS or WIRED_INTERFACE_ALIAS
    key = (mode, str(interface_alias).strip().casefold(), str(interface_guid).strip("{}").lower())

    now = time.monotonic()
    if not force and key == _network_cache_key and now < _network_cache_until:
        return _network_cache_info

    try:
        rows = query_network_adapter_rows()
    except Exception as e:
        logger.warning("读取网卡信息失败：%s", e)
        _network_cache_info = None
        _network_cache_key = key
        _network_cache_until = now + min(10, CHECK_INTERVAL)
        return None

    selected = select_network_interface(rows, mode, interface_alias, interface_guid)
    if selected is None:
        logger.warning("未找到可用网卡：模式=%s，指定网卡=%s", mode, interface_alias or "自动")
    _network_cache_info = selected
    _network_cache_key = key
    _network_cache_until = now + (min(WIRED_ADAPTER_REFRESH_SECONDS, CHECK_INTERVAL) if selected else min(10, CHECK_INTERVAL))
    return selected


def get_wired_interface_info(force: bool = False):
    """Compatibility entry point for callers explicitly requesting Ethernet."""
    return get_network_interface_info(force, mode="wired", interface_alias=WIRED_INTERFACE_ALIAS)


def decode_http_body(body: bytes, charset: str = "") -> str:
    candidates = []
    if charset:
        candidates.append(charset)
    candidates.extend(("utf-8", "gb18030", "gbk"))

    seen = set()
    for encoding in candidates:
        normalized = str(encoding or "").strip().lower()
        if not normalized or normalized in seen:
            continue
        seen.add(normalized)
        try:
            return body.decode(normalized)
        except (LookupError, UnicodeDecodeError):
            continue
    return body.decode("utf-8", errors="replace")


def _bind_socket_to_interface(sock: socket.socket, source_ip: str | None, interface_index: int | None = None):
    if interface_index and os.name == "nt":
        try:
            sock.setsockopt(socket.IPPROTO_IP, IP_UNICAST_IF, struct.pack("!I", int(interface_index)))
        except OSError:
            pass
    if source_ip:
        sock.bind((source_ip, 0))


def _dns_query_a_bound(
    host: str,
    dns_server: str,
    source_ip: str | None = None,
    interface_index: int | None = None,
    timeout: float = 3.0,
) -> list[str]:
    """Minimal RFC 1035 A-record query bound to the maintained interface (bypasses TUN Fake-IP)."""
    labels = [part for part in host.strip(".").split(".") if part]
    if not labels:
        return []
    txid = secrets.token_bytes(2)
    header = txid + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in labels) + b"\x00"
    packet = header + qname + b"\x00\x01\x00\x01"

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(timeout)
    try:
        _bind_socket_to_interface(sock, source_ip, interface_index)
        sock.sendto(packet, (dns_server, 53))
        data, _ = sock.recvfrom(1024)
    finally:
        sock.close()

    if len(data) < 12 or data[:2] != txid:
        return []
    ancount = struct.unpack("!H", data[6:8])[0]
    if ancount <= 0:
        return []

    idx = 12
    data_len = len(data)
    while idx < data_len and data[idx] != 0:
        step = data[idx]
        if step & 0xC0 == 0xC0:
            idx += 2
            break
        idx += step + 1
    else:
        idx += 1
    idx += 4  # QTYPE + QCLASS

    ips: list[str] = []
    for _ in range(ancount):
        if idx >= data_len:
            break
        if data[idx] & 0xC0 == 0xC0:
            idx += 2
        else:
            while idx < data_len and data[idx] != 0:
                idx += data[idx] + 1
            idx += 1
        if idx + 10 > data_len:
            break
        rtype, _rclass, _ttl, rdlen = struct.unpack("!HHIH", data[idx : idx + 10])
        idx += 10
        if idx + rdlen > data_len:
            break
        if rtype == 1 and rdlen == 4:
            ip_text = socket.inet_ntoa(data[idx : idx + 4])
            if valid_ipv4(ip_text) and not privacy_guard.is_fake_ip(ip_text):
                ips.append(ip_text)
        idx += rdlen
    return ips


def _resolve_ipv4_on_interface(
    host: str,
    source_ip: str | None = None,
    interface_index: int | None = None,
    dns_servers: list[str] | None = None,
    timeout: float = 3.0,
) -> str:
    """Resolve host to a real IPv4, avoiding TUN Fake-IP (198.18.0.0/15) pollution."""
    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.version == 4:
            return host
    except ValueError:
        pass

    cache_key = (host.lower(), str(source_ip or ""))
    now = time.monotonic()
    with _dns_cache_lock:
        cached = _dns_cache.get(cache_key)
        if cached and now < cached[1]:
            return cached[0]

    # Try bound DNS servers first when we have a physical source IP + interface_index
    servers: list[str] = []
    for candidate in list(dns_servers or []) + list(PUBLIC_FALLBACK_DNS):
        if candidate and not privacy_guard.is_fake_ip(candidate) and candidate not in servers:
            servers.append(candidate)

    if source_ip and interface_index:
        for dns_server in servers:
            try:
                ips = _dns_query_a_bound(host, dns_server, source_ip, interface_index, timeout=min(timeout, 2.5))
                if ips:
                    with _dns_cache_lock:
                        _dns_cache[cache_key] = (ips[0], now + 300.0)
                    return ips[0]
            except Exception:
                continue

    # Try system DNS if it does not return a Fake-IP
    try:
        infos = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)
        for info in infos:
            addr = info[4][0]
            if valid_ipv4(addr) and not privacy_guard.is_fake_ip(addr):
                with _dns_cache_lock:
                    _dns_cache[cache_key] = (addr, now + 300.0)
                return addr
    except Exception:
        pass

    # Fallback: bound UDP DNS even without interface_index (handles TUN Fake-IP systems)
    if source_ip:
        for dns_server in servers:
            try:
                ips = _dns_query_a_bound(host, dns_server, source_ip, interface_index, timeout=min(timeout, 2.5))
                if ips:
                    with _dns_cache_lock:
                        _dns_cache[cache_key] = (ips[0], now + 300.0)
                    return ips[0]
            except Exception:
                continue

    return host


class _BoundHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host, port=None, timeout=8, source_address=None, interface_index=None):
        super().__init__(host, port=port, timeout=timeout, source_address=source_address)
        self._interface_index = interface_index

    def connect(self):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            src_ip = self.source_address[0] if self.source_address else None
            _bind_socket_to_interface(sock, src_ip, self._interface_index)
            sock.connect((self.host, self.port))
            self.sock = sock
        except Exception:
            sock.close()
            raise


def http_get_text(
    url: str,
    timeout: int = 8,
    source_ip: str = None,
    max_redirects: int = 5,
    *,
    interface_index: int = None,
    dns_servers: list[str] = None,
):
    if source_ip and (interface_index is None or dns_servers is None):
        known_idx, known_dns = lookup_interface_meta(source_ip)
        if interface_index is None:
            interface_index = known_idx
        if dns_servers is None and known_dns is not None:
            dns_servers = known_dns

    current_url = url

    for _ in range(max_redirects + 1):
        maintenance_checkpoint()
        parsed = urllib.parse.urlparse(current_url)
        if parsed.scheme.lower() != "http":
            raise ValueError(f"只支持 HTTP 检测地址：{current_url}")

        host = parsed.hostname
        if not host:
            raise ValueError(f"URL 缺少 host：{current_url}")

        port = parsed.port or 80
        path = urllib.parse.urlunparse(("", "", parsed.path or "/", parsed.params, parsed.query, ""))
        source_address = (source_ip, 0) if source_ip else None
        connect_host = (
            _resolve_ipv4_on_interface(host, source_ip, interface_index, dns_servers, timeout=min(timeout, 3.0))
            if source_ip
            else host
        )
        conn = _BoundHTTPConnection(
            connect_host,
            port,
            timeout=timeout,
            source_address=source_address,
            interface_index=interface_index,
        )

        try:
            conn.request(
                "GET",
                path,
                headers={
                    "User-Agent": "Mozilla/5.0",
                    "Host": parsed.netloc,
                    "Connection": "close",
                },
            )
            resp = conn.getresponse()
            body = resp.read(262144)

            if resp.status in (301, 302, 303, 307, 308):
                location = resp.getheader("Location")
                if location:
                    current_url = urllib.parse.urljoin(current_url, location)
                    continue

            charset = resp.headers.get_content_charset() or ""
            text = decode_http_body(body, charset)
            return resp.status, current_url, text
        finally:
            conn.close()

    raise TimeoutError(f"重定向次数过多：{url}")


@dataclass(frozen=True)
class PortalSessionState:
    authenticated: bool | None
    title: str
    message: str
    username: str = ""
    final_url: str = ""


def extract_portal_uid(html_text: str) -> str:
    """Extract authenticated uid from Dr.COM logout page HTML (never logged raw)."""
    match = re.search(r"\buid\s*=\s*['\"]([^'\"]+)['\"]", str(html_text or ""), re.I)
    return match.group(1).strip() if match else ""


def portal_uid_matches(portal_uid: str, account_username: str) -> bool:
    """Match portal uid (e.g. 'P2502...@cmcc') against stored account username."""
    uid = str(portal_uid or "").strip().casefold()
    user = str(account_username or "").strip().casefold()
    if not uid or not user:
        return False
    if uid == user:
        return True
    base_uid = uid.split("@", 1)[0]
    base_user = user.split("@", 1)[0]
    return bool(base_uid and base_uid == base_user)


def get_portal_session_state(source_ip: str = None, *, interface_index: int = None) -> PortalSessionState:
    try:
        kwargs = {"timeout": 8, "source_ip": source_ip}
        if interface_index is not None:
            kwargs["interface_index"] = interface_index
        status, final_url, text = http_get_text(PORTAL_HOME_URL, **kwargs)
    except MaintenanceCancelled:
        raise
    except Exception as exc:
        return PortalSessionState(None, "", f"认证门户不可访问：{exc}")

    title_match = re.search(r"<title[^>]*>(.*?)</title>", text, re.I | re.S)
    title = re.sub(r"\s+", " ", title_match.group(1)).strip() if title_match else ""
    lowered = f"{title}\n{text}".lower()
    uid = extract_portal_uid(text)

    title_lowered = title.lower()
    if "登录页" in title_lowered or "login" in title_lowered:
        return PortalSessionState(False, title, "门户等待登录", "", final_url)
    if "注销页" in title_lowered or "logout" in title_lowered:
        return PortalSessionState(True, title, "门户存在已认证会话", uid, final_url)
    if "type=\"password\"" in lowered or "type='password'" in lowered:
        return PortalSessionState(False, title, "门户等待登录", "", final_url)
    if status == 200 and "login" in lowered and "logout" not in lowered:
        return PortalSessionState(False, title, "门户等待登录", "", final_url)
    return PortalSessionState(None, title, f"无法识别认证门户状态：{final_url}", "", final_url)


def discover_portal_logout_url(source_ip: str = None, *, interface_index: int = None) -> str:
    kwargs = {"timeout": 8, "source_ip": source_ip}
    if interface_index is not None:
        kwargs["interface_index"] = interface_index
    _, _, text = http_get_text(PORTAL_HOME_URL, **kwargs)
    parsed_home = urllib.parse.urlparse(PORTAL_HOME_URL)
    host = parsed_home.hostname
    if not host:
        raise ValueError("认证门户地址无效。")

    port_match = re.search(r"authlogoutport\s*=\s*(\d+)", text, re.I)
    path_match = re.search(r"authlogoutpath\s*=\s*['\"]([^'\"]+)['\"]", text, re.I)
    param_match = re.search(r"authlogoutparam\s*=\s*['\"]([^'\"]*)['\"]", text, re.I)

    port = int(port_match.group(1)) if port_match else (parsed_home.port or 80)
    path = path_match.group(1) if path_match else "/eportal/?c=ACSetting&a=Logout&ver=1.0"
    parameter = param_match.group(1) if param_match else "url=drappall"
    separator = "&" if "?" in path else "?"
    return f"http://{host}:{port}{path}{separator}{parameter}"


def logout_wired_session(source_ip: str = None, timeout: int = 15, *, interface_index: int = None) -> tuple[bool, str]:
    portal_kwargs = {"interface_index": interface_index} if interface_index is not None else {}
    current = get_portal_session_state(source_ip, **portal_kwargs)
    if current.authenticated is False:
        return True, "当前已经是未认证状态"
    if current.authenticated is None:
        return False, current.message

    try:
        logout_url = discover_portal_logout_url(source_ip, **portal_kwargs)
        req_kwargs = {"timeout": 8, "source_ip": source_ip}
        if interface_index is not None:
            req_kwargs["interface_index"] = interface_index
        http_get_text(logout_url, **req_kwargs)
    except MaintenanceCancelled:
        raise
    except Exception as exc:
        logger.warning("注销当前网卡认证会话失败：%s", exc)
        return False, f"注销请求失败：{exc}"

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        state = get_portal_session_state(source_ip, **portal_kwargs)
        if state.authenticated is False:
            logger.info("当前网卡认证会话已注销。")
            return True, "当前网卡认证会话已注销"
        maintenance_wait(1)
    return False, "注销请求已发送，但门户仍显示已认证"


class BoundHTTPProxyServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, server_address, handler_class, source_ip: str, allowed_hosts=None, interface_index=None):
        self.source_ip = source_ip
        self.allowed_hosts = (
            frozenset(str(h).strip().lower() for h in allowed_hosts if h)
            if allowed_hosts is not None
            else None
        )
        self.interface_index = interface_index
        self.blocked_hosts: set[str] = set()
        self.closing = threading.Event()
        super().__init__(server_address, handler_class)


class BoundHTTPProxyHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        logger.debug("网卡绑定代理：" + fmt, *args)

    def _is_host_allowed(self, host: str) -> bool:
        allowed = getattr(self.server, "allowed_hosts", None)
        if not isinstance(allowed, (set, frozenset, tuple, list)):
            return True
        return str(host or "").strip().lower() in allowed

    def do_CONNECT(self):
        """Tunnel HTTPS traffic while keeping the upstream socket on source_ip."""
        host, separator, port_text = self.path.partition(":")
        if not separator or not host or not port_text.isdigit():
            self.send_error(400, "Invalid CONNECT target")
            return

        self.close_connection = True
        if not self._is_host_allowed(host):
            logger.debug("已拦截非门户 HTTPS 连接（防止遥测泄露与超时）：%s", self.path)
            try:
                self.send_error(403, "Blocked non-portal host")
            except OSError:
                pass
            return

        upstream = None
        try:
            try:
                upstream = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                upstream.settimeout(12)
                if_idx = getattr(self.server, "interface_index", None)
                _bind_socket_to_interface(
                    upstream,
                    self.server.source_ip,
                    if_idx if isinstance(if_idx, int) else None,
                )
                upstream.connect((host, int(port_text)))
            except (OSError, ValueError, OverflowError) as exc:
                logger.warning("网卡绑定 HTTPS 隧道建立失败（%s）：%s", self.path, exc)
                try:
                    self.send_error(502, "Could not connect to upstream")
                except OSError:
                    pass
                return

            try:
                self.send_response(200, "Connection Established")
                self.end_headers()
                self.connection.settimeout(None)
                upstream.settimeout(None)
            except OSError as exc:
                self._log_tunnel_error(exc, browser_side=True)
                return
            self._relay_tunnel(upstream)
        finally:
            if upstream is not None:
                upstream.close()

    def _log_tunnel_error(self, exc, browser_side=False):
        disconnected = (getattr(exc, "winerror", None) in (10053, 10054)
                        or exc.errno in (errno.ECONNABORTED, errno.ECONNRESET, errno.EPIPE))
        if disconnected and (browser_side or self.server.closing.is_set()):
            logger.debug("HTTPS 隧道已断开（%s）：%s", self.path, exc)
        else:
            logger.warning("网卡绑定 HTTPS 隧道转发失败（%s）：%s", self.path, exc)

    def _relay_tunnel(self, upstream):
        sockets = [self.connection, upstream]
        idle_deadline = time.monotonic() + 30.0
        while True:
            if self.server.closing.is_set():
                return
            try:
                readable, _, _ = select.select(sockets, [], [], 1.0)
            except OSError as exc:
                self._log_tunnel_error(exc)
                return
            if not readable:
                if time.monotonic() >= idle_deadline:
                    return
                continue
            idle_deadline = time.monotonic() + 30.0
            for source in readable:
                try:
                    data = source.recv(65536)
                except OSError as exc:
                    self._log_tunnel_error(exc, browser_side=source is self.connection)
                    return
                if not data:
                    return
                target = upstream if source is self.connection else self.connection
                try:
                    target.sendall(data)
                except OSError as exc:
                    self._log_tunnel_error(exc, browser_side=target is self.connection)
                    return

    def do_GET(self):
        self.proxy_request()

    def do_POST(self):
        self.proxy_request()

    def do_HEAD(self):
        self.proxy_request()

    def do_OPTIONS(self):
        self.proxy_request()

    def proxy_request(self):
        parsed = urllib.parse.urlparse(self.path)
        if not parsed.scheme:
            host_header = self.headers.get("Host")
            if not host_header:
                self.send_error(400, "Missing Host header")
                return
            parsed = urllib.parse.urlparse(f"http://{host_header}{self.path}")

        if parsed.scheme.lower() != "http" or not parsed.hostname:
            self.send_error(502, "Only HTTP requests can be proxied")
            return

        if not self._is_host_allowed(parsed.hostname):
            blocked_set = getattr(self.server, "blocked_hosts", None)
            if isinstance(blocked_set, set) and len(blocked_set) < 20:
                blocked_set.add(str(parsed.hostname).lower())
            logger.debug("已拦截非门户 HTTP 请求：%s", self.path)
            try:
                self.send_error(403, "Blocked non-portal host")
            except OSError:
                pass
            return

        self.close_connection = True

        content_length = safe_int(self.headers.get("Content-Length"), default=0)
        body = self.rfile.read(content_length) if content_length > 0 else None
        target_path = urllib.parse.urlunparse(("", "", parsed.path or "/", parsed.params, parsed.query, ""))

        headers = {}
        skipped_headers = {
            "connection",
            "keep-alive",
            "proxy-authenticate",
            "proxy-authorization",
            "proxy-connection",
            "te",
            "trailer",
            "transfer-encoding",
            "upgrade",
        }
        for key, value in self.headers.items():
            if key.lower() not in skipped_headers:
                headers[key] = value
        headers["Host"] = parsed.netloc
        headers["Connection"] = "close"

        if_idx = getattr(self.server, "interface_index", None)
        conn = _BoundHTTPConnection(
            parsed.hostname,
            parsed.port or 80,
            timeout=15,
            source_address=(self.server.source_ip, 0),
            interface_index=if_idx if isinstance(if_idx, int) else None,
        )

        try:
            conn.request(self.command, target_path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()

            self.send_response(resp.status, resp.reason)
            for key, value in resp.getheaders():
                lower = key.lower()
                if lower in skipped_headers or lower == "content-length":
                    continue
                self.send_header(key, value)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Connection", "close")
            self.end_headers()

            if self.command != "HEAD":
                self.wfile.write(data)
        except Exception as e:
            logger.warning("网卡绑定代理转发失败：%s", e)
            try:
                self.send_error(502, str(e))
            except Exception:
                pass
        finally:
            conn.close()


class WiredBrowserProxy:
    def __init__(self, source_ip: str, *, allowed_hosts=None, interface_index: int = None):
        self._validate_source_ip(source_ip)
        if interface_index is None:
            interface_index, _ = lookup_interface_meta(source_ip)
        self.httpd = BoundHTTPProxyServer(
            ("127.0.0.1", 0),
            BoundHTTPProxyHandler,
            source_ip,
            allowed_hosts=allowed_hosts,
            interface_index=interface_index,
        )
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @staticmethod
    def _validate_source_ip(source_ip: str):
        try:
            address = ipaddress.ip_address(str(source_ip or ""))
        except ValueError as exc:
            raise OSError(f"维护网卡地址无效：{source_ip}") from exc
        if address.version != 4 or address.is_unspecified or address.is_loopback:
            raise OSError(f"维护网卡地址不可用于 IPv4 出站绑定：{source_ip}")

        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.bind((str(address), 0))
        finally:
            probe.close()

    @property
    def port(self) -> int:
        return int(self.httpd.server_address[1])

    def start(self):
        self.thread.start()

    def begin_close(self):
        self.httpd.closing.set()

    def stop(self):
        self.begin_close()
        if self.thread.is_alive():
            self.httpd.shutdown()
            self.thread.join(timeout=2)
        self.httpd.server_close()


# =========================
# 严格外网检测
# =========================
EXTERNAL_PROBES = (
    ("http://www.msftconnecttest.com/connecttest.txt", "msftconnecttest.com", "Microsoft Connect Test", 200),
    ("http://www.msftncsi.com/ncsi.txt", "msftncsi.com", "Microsoft NCSI", 200),
    ("http://connect.rom.miui.com/generate_204", "connect.rom.miui.com", None, 204),
    ("http://connectivitycheck.platform.hicloud.com/generate_204", "connectivitycheck.platform.hicloud.com", None, 204),
)


def strict_external_net_ok(
    source_ip: str = None,
    *,
    interface_index: int = None,
    dns_servers: list[str] = None,
) -> bool:
    if not source_ip:
        interface = get_network_interface_info()
        if not interface:
            return False
        source_ip = interface["ipv4"]
        if interface_index is None:
            interface_index = interface.get("interface_index")
        if dns_servers is None:
            dns_servers = interface.get("dns_servers")

    portal_host = (urllib.parse.urlparse(PORTAL_HOME_URL).hostname or "10.4.66.2").lower()
    passed = 0

    for url, expected_host, expected_text, expected_status in EXTERNAL_PROBES:
        maintenance_checkpoint()
        try:
            kwargs = {"timeout": 6, "source_ip": source_ip}
            if interface_index is not None:
                kwargs["interface_index"] = interface_index
            if dns_servers is not None:
                kwargs["dns_servers"] = dns_servers
            status, final_url, text = http_get_text(url, **kwargs)
            host = (urllib.parse.urlparse(final_url).netloc or "").lower()

            if portal_host in host:
                continue
            if expected_host not in host:
                continue
            if status != expected_status:
                continue
            if expected_text is not None and expected_text.lower() not in text.lower():
                continue

            passed += 1
            if passed >= 2:
                return True
        except MaintenanceCancelled:
            raise
        except Exception:
            continue

    return passed >= 2


# =========================
# Selenium 登录
# =========================
def first_interactable_element(driver, candidates, wait_seconds=10, *, allow_buttons: bool = False):
    """
    只返回可见、可用、非 readonly 的元素，避免误选隐藏 input / 只读 input。
    allow_buttons=True 时允许匹配 <button>、<input type='submit|button'>、<a> 等可点击提交控件。
    """
    end_time = time.monotonic() + wait_seconds
    excluded_types = ("hidden", "checkbox", "radio") if allow_buttons else ("hidden", "submit", "button", "checkbox", "radio")

    while time.monotonic() < end_time:
        for by, value in candidates:
            maintenance_checkpoint()
            try:
                elements = driver.find_elements(by, value)
            except Exception:
                continue

            for el in elements:
                try:
                    if not el.is_displayed():
                        continue
                    if not el.is_enabled():
                        continue

                    readonly = (el.get_attribute("readonly") or "").lower()
                    disabled = (el.get_attribute("disabled") or "").lower()
                    input_type = (el.get_attribute("type") or "").lower()

                    if not allow_buttons and readonly in ("true", "readonly"):
                        continue
                    if disabled in ("true", "disabled"):
                        continue
                    if input_type in excluded_types:
                        continue

                    return el
                except Exception:
                    continue

        maintenance_wait(0.2)

    return None


def set_text_robust(driver, element, text):
    """
    先走原生 clear/send_keys；失败时退回 JS 赋值并触发 input/change。
    """
    try:
        driver.execute_script("arguments[0].scrollIntoView({block:'center'});", element)
    except Exception:
        pass

    try:
        element.click()
    except Exception:
        pass

    try:
        element.clear()
        element.send_keys(text)
        return True
    except Exception:
        pass

    try:
        driver.execute_script(
            """
            const el = arguments[0];
            const value = arguments[1];
            el.focus();
            try { el.removeAttribute('readonly'); } catch(e) {}
            el.value = value;
            el.dispatchEvent(new Event('input', { bubbles: true }));
            el.dispatchEvent(new Event('change', { bubbles: true }));
            """,
            element,
            text,
        )
        return True
    except Exception:
        return False


def try_select_operator(
    driver,
    operator_text: str = OPERATOR_TEXT,
    operator_value_hint: str = OPERATOR_VALUE_HINT,
) -> bool:
    operator_text = str(operator_text or "").strip()
    operator_value_hint = str(operator_value_hint or "").strip()

    try:
        selects = driver.find_elements(By.TAG_NAME, "select")
        for sel_el in selects:
            try:
                if not sel_el.is_displayed() or not sel_el.is_enabled():
                    continue
                html = (sel_el.get_attribute("innerHTML") or "")
                if (
                    (operator_text and operator_text in html)
                    or (operator_value_hint and operator_value_hint.lower() in html.lower())
                ):
                    sel = Select(sel_el)
                    if operator_text:
                        try:
                            sel.select_by_visible_text(operator_text)
                            logger.info("已通过 select[visible text] 选择运营商。")
                            return True
                        except Exception:
                            pass
                    if operator_value_hint:
                        try:
                            sel.select_by_value(operator_value_hint)
                            logger.info("已通过 select[value] 选择运营商。")
                            return True
                        except Exception:
                            pass
            except Exception:
                continue
    except Exception:
        pass

    try:
        radios = driver.find_elements(By.CSS_SELECTOR, "input[type='radio'], input[type='checkbox']")
        for r in radios:
            try:
                if not r.is_displayed() or not r.is_enabled():
                    continue
                value = (r.get_attribute("value") or "").lower()
                if operator_value_hint and operator_value_hint.lower() in value:
                    driver.execute_script("arguments[0].click();", r)
                    logger.info("已通过 radio/check 选择运营商。")
                    return True
            except Exception:
                continue
    except Exception:
        pass

    xpath_candidates = ["//*[contains(text(), '移动')]", "//label[contains(., '移动')]"]
    if operator_text and "'" not in operator_text:
        xpath_candidates[:0] = [
            f"//*[contains(text(), '{operator_text}')]",
            f"//label[contains(., '{operator_text}')]",
        ]

    for xp in xpath_candidates:
        try:
            els = driver.find_elements(By.XPATH, xp)
            for el in els:
                if el.is_displayed():
                    driver.execute_script("arguments[0].click();", el)
                    logger.info("已通过文本点击选择运营商。")
                    return True
        except Exception:
            continue

    logger.warning("未明确找到运营商控件，继续尝试登录。")
    return False


@dataclass(frozen=True)
class LoginResult:
    success: bool
    category: str
    message: str
    verified_account: bool = False


def classify_login_failure(page_text: str) -> tuple[str, str]:
    text = re.sub(r"\s+", " ", str(page_text or "")).strip()
    lowered = text.lower()

    capacity_markers = ("达到上限", "已达上限", "终端数", "在线数", "超过最大", "并发数")
    invalid_markers = (
        "账号或密码错误",
        "密码错误",
        "用户不存在",
        "账号不存在",
        "无效账号",
        "认证失败",
        "账号已注销",
        "用户已注销",
        "账号已冻结",
    )
    suspended_markers = ("欠费", "停机", "暂停服务", "账号冻结")

    if any(marker in lowered for marker in capacity_markers):
        return "capacity", "账号在线终端数可能已达到上限"
    if any(marker in lowered for marker in invalid_markers):
        return "invalid_account", "账号无效或凭据错误"
    if any(marker in lowered for marker in suspended_markers):
        return "suspended", "账号当前不可用"
    return "login_failed", "页面提交完成，但当前网卡外网未恢复"


def selenium_login_account(
    source_ip: str,
    username: str,
    password: str,
    operator_text: str = OPERATOR_TEXT,
    operator_value_hint: str = OPERATOR_VALUE_HINT,
    *,
    driver_prechecked: bool = False,
    interface_index: int = None,
    dns_servers: list[str] = None,
) -> LoginResult:
    maintenance_checkpoint()
    logger.info("开始使用 Selenium + Edge 执行登录。")

    username = str(username or "").strip()
    password = str(password or "")
    if not username or not password:
        logger.error("账号或密码未配置。")
        return LoginResult(False, "missing_credentials", "账号或密码未配置")

    portal_kwargs = {"interface_index": interface_index} if interface_index is not None else {}
    probe_kwargs = {}
    if interface_index is not None:
        probe_kwargs["interface_index"] = interface_index
    if dns_servers is not None:
        probe_kwargs["dns_servers"] = dns_servers

    portal_state = get_portal_session_state(source_ip, **portal_kwargs)
    maintenance_checkpoint()
    if portal_state.authenticated is True:
        logger.info("认证门户已经存在会话，本次不重复提交账号。")
        matched = portal_uid_matches(portal_state.username, username)
        return LoginResult(True, "existing_session", "门户已经存在认证会话", matched)

    if not driver_prechecked and not ensure_compatible_edge_driver():
        logger.error("EdgeDriver 不可用，跳过本次 Selenium 登录。")
        return LoginResult(False, "driver_error", "EdgeDriver 不可用")

    if not os.path.exists(EDGE_DRIVER_PATH):
        logger.error("未找到 EdgeDriver：%s", EDGE_DRIVER_PATH)
        return LoginResult(False, "driver_error", "未找到 EdgeDriver")

    temp_profile_dir = tempfile.mkdtemp(prefix="campus_edge_profile_")
    options = EdgeOptions()
    options.page_load_strategy = "eager"
    if HEADLESS:
        options.add_argument("--headless=new")
    options.add_argument("--inprivate")
    options.add_argument(f"--user-data-dir={temp_profile_dir}")
    options.add_argument("--disable-gpu")
    options.add_argument("--no-first-run")
    options.add_argument("--no-default-browser-check")
    options.add_argument("--disable-popup-blocking")
    options.add_argument("--disable-background-networking")
    options.add_argument("--disable-sync")
    options.add_argument("--disable-extensions")
    options.add_argument("--disable-component-update")
    options.add_argument("--disable-domain-reliability")
    options.add_argument("--no-pings")
    options.add_argument("--metrics-recording-only")
    options.add_argument("--window-size=1280,900")

    driver = None
    browser_proxy = None
    try:
        maintenance_checkpoint()
        if source_ip and BIND_BROWSER_LOGIN_TO_WIRED:
            try:
                portal_host = (urllib.parse.urlparse(PORTAL_HOME_URL).hostname or "").strip().lower()
                final_host = (urllib.parse.urlparse(portal_state.final_url or "").hostname or "").strip().lower()
                allowed_set = {h for h in (portal_host, final_host) if h}
                allowed = allowed_set or None
                browser_proxy = WiredBrowserProxy(
                    source_ip,
                    allowed_hosts=allowed,
                    interface_index=interface_index,
                )
                browser_proxy.start()
                options.add_argument(f"--proxy-server=http://127.0.0.1:{browser_proxy.port}")
                logger.info(
                    "已启用网卡绑定门户白名单代理：127.0.0.1:%s -> %s（仅放行 %s）",
                    browser_proxy.port,
                    source_ip,
                    ", ".join(sorted(allowed_set)) if allowed_set else "*",
                )
            except Exception as e:
                logger.error("网卡绑定代理启动失败，取消登录以免认证到其他连接：%s", e)
                return LoginResult(False, "network_binding_error", "无法绑定维护网卡，已取消本次登录")

        service = EdgeService(executable_path=EDGE_DRIVER_PATH)
        if os.name == "nt":
            service.creation_flags = subprocess.CREATE_NO_WINDOW
        driver = webdriver.Edge(service=service, options=options)
        maintenance_checkpoint()
        driver.set_page_load_timeout(20)
        wait = WebDriverWait(driver, 12)

        driver.get(PORTAL_HOME_URL)

        def page_ready(browser):
            maintenance_checkpoint()
            return browser.execute_script("return document.readyState") in ("interactive", "complete")

        wait.until(page_ready)
        maintenance_wait(1.5)

        user_candidates = [
            (By.CSS_SELECTOR, "input[name='DDDDD'][type='text']"),
            (By.NAME, "DDDDD"),
            (By.NAME, "user_account"),
            (By.NAME, "username"),
            (By.NAME, "user"),
            (By.CSS_SELECTOR, "input[id*='user']"),
            (By.CSS_SELECTOR, "input[placeholder*='账号']"),
            (By.CSS_SELECTOR, "input[placeholder*='学号']"),
            (By.CSS_SELECTOR, "input[type='text']"),
        ]

        pwd_candidates = [
            (By.CSS_SELECTOR, "input[name='upass'][type='password']"),
            (By.NAME, "upass"),
            (By.NAME, "user_password"),
            (By.NAME, "password"),
            (By.CSS_SELECTOR, "input[id*='pass']"),
            (By.CSS_SELECTOR, "input[type='password']"),
        ]

        btn_candidates = [
            (By.CSS_SELECTOR, "input[type='submit']"),
            (By.CSS_SELECTOR, "input[type='button'][value*='登录']"),
            (By.CSS_SELECTOR, "button[type='submit']"),
            (By.XPATH, "//button[contains(., '登录')]"),
            (By.XPATH, "//a[contains(., '登录')]"),
            (By.CSS_SELECTOR, ".login-btn"),
            (By.CSS_SELECTOR, ".btn-login"),
            (By.CSS_SELECTOR, "#loginButton"),
            (By.CSS_SELECTOR, "#loginBtn"),
            (By.CSS_SELECTOR, "input[name='0MKKey']"),
        ]

        user_el = first_interactable_element(driver, user_candidates, wait_seconds=10)
        pwd_el = first_interactable_element(driver, pwd_candidates, wait_seconds=10)

        if user_el is None or pwd_el is None:
            # Some campus portals embed the login form inside an <iframe>.
            try:
                frames = driver.find_elements(By.TAG_NAME, "iframe")
            except Exception:
                frames = []
            for frame in frames:
                try:
                    driver.switch_to.default_content()
                    driver.switch_to.frame(frame)
                    f_user = first_interactable_element(driver, user_candidates, wait_seconds=2)
                    f_pwd = first_interactable_element(driver, pwd_candidates, wait_seconds=2)
                    if f_user is not None and f_pwd is not None:
                        user_el, pwd_el = f_user, f_pwd
                        logger.info("已在门户 iframe 内定位到账号与密码输入框。")
                        break
                except Exception:
                    continue
            else:
                try:
                    driver.switch_to.default_content()
                except Exception:
                    pass

        if user_el is None or pwd_el is None:
            diag_url = ""
            diag_title = ""
            diag_body = ""
            diag_inputs = 0
            try:
                diag_url = str(driver.current_url or "")
                diag_title = str(driver.title or "")
                diag_body = re.sub(r"\s+", " ", driver.find_element(By.TAG_NAME, "body").text or "").strip()[:180]
                diag_inputs = len(driver.find_elements(By.TAG_NAME, "input"))
            except Exception:
                pass
            blocked_extra = []
            if browser_proxy is not None:
                blocked_extra = sorted(
                    h for h in getattr(browser_proxy.httpd, "blocked_hosts", set())
                    if not any(s in h for s in ("microsoft.com", "bing.com", "msn.com", "msedge.net"))
                )
            logger.error(
                "没有找到可交互的账号框或密码框（URL=%s，标题=%s，input数=%s，拦截=%s，页面摘要=%s）。",
                diag_url or "-",
                diag_title or "-",
                diag_inputs,
                ",".join(blocked_extra) if blocked_extra else "无",
                diag_body or "空",
            )
            return LoginResult(False, "portal_changed", "没有找到账号框或密码框")

        maintenance_checkpoint()
        if not set_text_robust(driver, user_el, username):
            logger.error("账号输入失败。")
            return LoginResult(False, "portal_changed", "账号输入失败")

        maintenance_checkpoint()
        if not set_text_robust(driver, pwd_el, password):
            logger.error("密码输入失败。")
            return LoginResult(False, "portal_changed", "密码输入失败")

        logger.info("已填入账号和密码。")

        try:
            driver.execute_script("document.body.click();")
        except Exception:
            pass

        maintenance_checkpoint()
        try_select_operator(driver, operator_text, operator_value_hint)

        btn_el = first_interactable_element(driver, btn_candidates, wait_seconds=5, allow_buttons=True)
        if btn_el is not None:
            maintenance_checkpoint()
            try:
                btn_el.click()
            except Exception:
                maintenance_checkpoint()
                driver.execute_script("arguments[0].click();", btn_el)

            logger.info("已点击登录按钮。")
        else:
            maintenance_checkpoint()
            try:
                pwd_el.send_keys(Keys.ENTER)
                logger.info("未定位到明确登录按钮，已尝试回车提交。")
            except Exception:
                logger.error("没有找到可提交的登录按钮。")
                return LoginResult(False, "portal_changed", "没有找到登录按钮")

        # Interruptible settle wait: poll early once the portal accepts the login.
        settle_deadline = time.monotonic() + POST_LOGIN_WAIT_SECONDS
        while time.monotonic() < settle_deadline:
            maintenance_wait(min(1.5, max(0.2, settle_deadline - time.monotonic())))
            post_state = get_portal_session_state(source_ip, **portal_kwargs)
            if post_state.authenticated is True:
                break

        if strict_external_net_ok(source_ip, **probe_kwargs):
            logger.info("登录后外网恢复正常。")
            return LoginResult(True, "success", "登录后当前网卡外网恢复正常", True)

        # If portal already shows authenticated, give routing/NAT one short grace retry.
        post_state = get_portal_session_state(source_ip, **portal_kwargs)
        if post_state.authenticated is True:
            maintenance_wait(2.0)
            if strict_external_net_ok(source_ip, **probe_kwargs):
                logger.info("登录后外网恢复正常（二次确认通过）。")
                return LoginResult(True, "success", "登录后当前网卡外网恢复正常", True)

        try:
            page_text = driver.find_element(By.TAG_NAME, "body").text
        except Exception:
            page_text = ""
        category, message = classify_login_failure(page_text)
        logger.warning("已执行页面登录动作，但外网仍未恢复：%s", message)
        return LoginResult(False, category, message)

    except MaintenanceCancelled:
        raise
    except TimeoutException as e:
        maintenance_checkpoint()
        logger.error("页面等待超时：%s", e)
        return LoginResult(False, "timeout", "认证页面等待超时")
    except WebDriverException as e:
        maintenance_checkpoint()
        logger.error("Selenium/Edge 启动或登录异常：%s", e)
        return LoginResult(False, "browser_error", f"Edge 登录异常：{e}")
    except Exception as e:
        maintenance_checkpoint()
        logger.error("浏览器自动登录异常：%s", e)
        return LoginResult(False, "unexpected_error", f"登录异常：{e}")
    finally:
        if browser_proxy is not None:
            browser_proxy.begin_close()
        if driver is not None:
            try:
                driver.quit()
            except Exception:
                pass
        if browser_proxy is not None:
            try:
                browser_proxy.stop()
            except Exception:
                pass
        shutil.rmtree(temp_profile_dir, ignore_errors=True)


def selenium_login(source_ip: str = None) -> bool:
    username = os.getenv("CAMPUS_NET_USERNAME", "").strip() or USERNAME
    result = selenium_login_account(
        source_ip,
        username,
        get_password(),
        OPERATOR_TEXT,
        OPERATOR_VALUE_HINT,
    )
    return result.success


# =========================
# 主循环
# =========================
def main_loop():
    logger.info("校园网保活脚本启动。")
    logger.info("网络维护模式：%s（auto 为有线优先，无有线时维护 WiFi）。", NETWORK_MODE)
    logger.info("检查间隔：%s 秒", CHECK_INTERVAL)

    last_login_try = 0.0

    while not _shutdown_event.is_set():
        maybe_reset_log_for_new_day()

        try:
            interface = get_network_interface_info(force=True)
            if interface is None:
                logger.warning("本轮未找到可用维护网卡，跳过认证检测。")
                if not sleep_with_shutdown(CHECK_INTERVAL):
                    break
                continue

            source_ip = interface["ipv4"]
            logger.info("当前维护网卡：%s (%s)，IPv4=%s", interface["alias"], interface["kind"], source_ip)

            if strict_external_net_ok(source_ip):
                logger.info("当前网卡网络正常。")
            else:
                refreshed = get_network_interface_info(force=True)
                if refreshed is None:
                    logger.warning("刷新后未找到可用维护网卡，跳过本轮登录。")
                    if not sleep_with_shutdown(CHECK_INTERVAL):
                        break
                    continue

                source_ip = refreshed["ipv4"]
                logger.warning("当前网卡外网检测未通过，准备检查是否需要登录。")

                if strict_external_net_ok(source_ip):
                    logger.info("刷新维护网卡后检测正常。")
                    if not sleep_with_shutdown(CHECK_INTERVAL):
                        break
                    continue

                now = time.monotonic()
                if now - last_login_try >= LOGIN_COOLDOWN_SECONDS:
                    last_login_try = now
                    ok = selenium_login(source_ip)
                    if ok and strict_external_net_ok(source_ip):
                        logger.info("登录后外网恢复正常。")
                    else:
                        logger.warning("登录动作已执行，但外网仍未恢复。")
                else:
                    logger.info("距离上次登录尝试太近，先不重复提交。")

        except Exception as e:
            logger.exception("主循环异常：%s", e)

        if not sleep_with_shutdown(CHECK_INTERVAL):
            break

    logger.info("校园网保活脚本已停止。")


if __name__ == "__main__":
    maybe_reset_log_for_new_day()
    ensure_single_instance()
    start_tray_indicator()
    try:
        main_loop()
    finally:
        stop_tray_indicator()
