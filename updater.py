"""GitHub Releases version check, SHA-256 verified download, and in-place auto-upgrade."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile


GITHUB_OWNER = "AronKenway"
GITHUB_REPO = "CampusKeeper"
RELEASES_API_URL = f"https://api.github.com/repos/{GITHUB_OWNER}/{GITHUB_REPO}/releases/latest"
RELEASES_PAGE_URL = f"https://github.com/{GITHUB_OWNER}/{GITHUB_REPO}/releases"
USER_AGENT = "CampusKeeper-Updater/2.5"


class UpdateError(RuntimeError):
    pass


@dataclass(frozen=True)
class ReleaseInfo:
    version: str
    tag: str
    name: str
    notes: str
    published_at: str
    html_url: str
    upgrade_asset_name: str
    upgrade_asset_url: str
    upgrade_asset_size: int
    installer_asset_name: str
    installer_asset_url: str
    checksums_url: str


def parse_version(value: str) -> tuple[int, ...]:
    cleaned = str(value or "").strip().lstrip("vV")
    match = re.search(r"(\d+(?:\.\d+)+)", cleaned)
    if not match:
        return (0,)
    return tuple(int(part) for part in match.group(1).split("."))


def is_newer_version(latest: str, current: str) -> bool:
    a = parse_version(latest)
    b = parse_version(current)
    width = max(len(a), len(b))
    a_pad = a + (0,) * (width - len(a))
    b_pad = b + (0,) * (width - len(b))
    return a_pad > b_pad


def _has_local_proxy_env() -> bool:
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        raw = os.getenv(name, "").strip()
        if not raw:
            continue
        try:
            host = (urllib.parse.urlparse(raw if "://" in raw else f"http://{raw}").hostname or "").lower()
        except ValueError:
            continue
        if host in {"127.0.0.1", "localhost", "::1"}:
            return True
    return False


def _validate_https_url(url: str) -> str:
    parsed = urllib.parse.urlparse(str(url or "").strip())
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise UpdateError(f"拒绝访问非 HTTPS 更新地址：{url}")
    return url


def _open_url(url: str, timeout: int = 15, accept: str = "*/*"):
    _validate_https_url(url)
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": accept,
    }
    openers = [("系统网络", urllib.request.build_opener())]
    if _has_local_proxy_env():
        openers.append(("直连", urllib.request.build_opener(urllib.request.ProxyHandler({}))))

    failures = []
    for label, opener in openers:
        req = urllib.request.Request(url, headers=headers)
        try:
            return opener.open(req, timeout=timeout)
        except urllib.error.HTTPError as exc:
            if exc.code in (403, 404):
                raise UpdateError(f"GitHub 接口返回 HTTP {exc.code}（请检查网络或仓库 Release 状态）") from exc
            failures.append(f"{label}: HTTP {exc.code}")
        except Exception as exc:
            failures.append(f"{label}: {exc}")
    raise UpdateError("连接 GitHub 失败：" + "；".join(failures))


def parse_release_payload(payload: dict) -> ReleaseInfo:
    tag = str(payload.get("tag_name") or "").strip()
    version = tag.lstrip("vV") or str(payload.get("name") or "").strip()
    assets = payload.get("assets") or []

    upgrade_name = ""
    upgrade_url = ""
    upgrade_size = 0
    installer_name = ""
    installer_url = ""
    checksums_url = ""

    for asset in assets:
        name = str(asset.get("name") or "")
        url = str(asset.get("browser_download_url") or "")
        size = int(asset.get("size") or 0)
        lower = name.lower()
        if lower.startswith("campuskeeper_upgrade_") and lower.endswith(".zip"):
            upgrade_name = name
            upgrade_url = url
            upgrade_size = size
        elif lower.startswith("campuskeeper-setup-") and lower.endswith(".exe"):
            installer_name = name
            installer_url = url
        elif lower == "sha256sums.txt":
            checksums_url = url

    return ReleaseInfo(
        version=version,
        tag=tag or f"v{version}",
        name=str(payload.get("name") or tag or version).strip(),
        notes=str(payload.get("body") or "").strip(),
        published_at=str(payload.get("published_at") or "").strip(),
        html_url=str(payload.get("html_url") or RELEASES_PAGE_URL).strip(),
        upgrade_asset_name=upgrade_name,
        upgrade_asset_url=upgrade_url,
        upgrade_asset_size=upgrade_size,
        installer_asset_name=installer_name,
        installer_asset_url=installer_url,
        checksums_url=checksums_url,
    )


def check_latest_release(current_version: str, *, api_url: str = RELEASES_API_URL, timeout: int = 12) -> dict:
    with _open_url(api_url, timeout=timeout, accept="application/vnd.github+json") as resp:
        data = json.loads(resp.read(512 * 1024).decode("utf-8", errors="replace"))
    if not isinstance(data, dict):
        raise UpdateError("GitHub Release 响应格式无效")
    release = parse_release_payload(data)
    has_update = is_newer_version(release.version, current_version)
    frozen = bool(getattr(sys, "frozen", False))
    return {
        "has_update": has_update,
        "current_version": current_version,
        "latest_version": release.version,
        "release": release,
        "can_auto_upgrade": frozen and bool(release.upgrade_asset_url),
    }


def parse_sha256sums(text: str) -> dict[str, str]:
    result: dict[str, str] = {}
    for raw_line in str(text or "").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        match = re.match(r"^([0-9a-fA-F]{64})\s+\*?(.+)$", line)
        if match:
            digest = match.group(1).lower()
            filename = os.path.basename(match.group(2).strip()).lower()
            result[filename] = digest
    return result


def _safe_extract_zip(zip_path: str, dest_dir: str) -> None:
    dest_real = os.path.realpath(dest_dir)
    with zipfile.ZipFile(zip_path, "r") as zf:
        for member in zf.infolist():
            target = os.path.realpath(os.path.join(dest_real, member.filename))
            if target != dest_real and not target.startswith(dest_real + os.sep):
                raise UpdateError(f"更新压缩包路径不安全：{member.filename}")
        zf.extractall(dest_real)


def _find_upgrader_script(root_dir: str) -> str:
    for current, _dirs, files in os.walk(root_dir):
        for name in files:
            if name.lower() == "upgrade-campuskeeper.ps1":
                return os.path.join(current, name)
    return ""


def download_and_stage_upgrade(
    release: ReleaseInfo,
    *,
    progress_cb=None,
    cancel_event=None,
    timeout: int = 30,
) -> tuple[str, str]:
    """Download, verify SHA-256, and extract an upgrade ZIP. Returns (upgrader_ps1, stage_dir)."""
    if not release.upgrade_asset_url or not release.upgrade_asset_name:
        raise UpdateError("该 Release 未包含客户端一键升级包（CampusKeeper_Upgrade_*.zip），请前往 GitHub 下载安装程序。")

    stage_dir = os.path.join(
        tempfile.gettempdir(),
        f"CampusKeeper_AutoUpdate_{release.version}_{uuid.uuid4().hex[:8]}",
    )
    os.makedirs(stage_dir, exist_ok=True)
    zip_path = os.path.join(stage_dir, release.upgrade_asset_name)
    extract_dir = os.path.join(stage_dir, "extracted")

    try:
        expected_sha = ""
        if release.checksums_url:
            with _open_url(release.checksums_url, timeout=15) as resp:
                sums_text = resp.read(128 * 1024).decode("utf-8", errors="replace")
            sums = parse_sha256sums(sums_text)
            expected_sha = sums.get(release.upgrade_asset_name.lower(), "")

        hasher = hashlib.sha256()
        downloaded = 0
        total = release.upgrade_asset_size

        with _open_url(release.upgrade_asset_url, timeout=timeout) as resp:
            if not total:
                try:
                    total = int(resp.headers.get("Content-Length") or 0)
                except ValueError:
                    total = 0
            with open(zip_path, "wb") as out:
                while True:
                    if cancel_event is not None and cancel_event.is_set():
                        raise UpdateError("已取消下载更新")
                    chunk = resp.read(65536)
                    if not chunk:
                        break
                    out.write(chunk)
                    hasher.update(chunk)
                    downloaded += len(chunk)
                    if progress_cb is not None:
                        progress_cb(downloaded, total)

        actual_sha = hasher.hexdigest().lower()
        if expected_sha and actual_sha != expected_sha:
            raise UpdateError("更新包 SHA-256 校验失败，文件可能损坏或被篡改，已中止更新。")

        os.makedirs(extract_dir, exist_ok=True)
        _safe_extract_zip(zip_path, extract_dir)
        upgrader_ps1 = _find_upgrader_script(extract_dir)
        if not upgrader_ps1:
            raise UpdateError("更新包结构不完整：未找到 Upgrade-CampusKeeper.ps1")

        payload_dir = os.path.join(os.path.dirname(upgrader_ps1), "payload")
        if not os.path.isfile(os.path.join(payload_dir, "CampusKeeper.exe")) or not os.path.isfile(
            os.path.join(payload_dir, "_internal", "python311.dll")
        ):
            raise UpdateError("更新包结构不完整：缺少新版程序核心文件")

        return upgrader_ps1, stage_dir
    except Exception:
        shutil.rmtree(stage_dir, ignore_errors=True)
        raise


def launch_in_place_upgrade(
    upgrader_ps1: str,
    target_dir: str,
    current_pid: int,
    *,
    no_launch: bool = False,
) -> subprocess.Popen:
    """Spawn detached PowerShell in-place upgrader that waits for current_pid to exit.

    IMPORTANT: Never combine CREATE_NO_WINDOW with DETACHED_PROCESS on Windows;
    doing so causes powershell.exe to exit immediately with code 0 without running
    the script. CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP works reliably on
    both Windows 10 and Windows 11.
    """
    if os.name != "nt":
        raise UpdateError("一键原地更新仅支持 Windows 客户端")
    creationflags = subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP
    cmd = [
        "powershell.exe",
        "-NoProfile",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        upgrader_ps1,
        "-Target",
        target_dir,
        "-NonInteractive",
        "-WaitPid",
        str(int(current_pid)),
    ]
    if no_launch:
        cmd.append("-NoLaunch")
    return subprocess.Popen(
        cmd,
        cwd=os.path.dirname(upgrader_ps1),
        stdin=subprocess.DEVNULL,
        creationflags=creationflags,
        close_fds=True,
    )
