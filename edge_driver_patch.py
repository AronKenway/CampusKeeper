import argparse
import os
import re
import shutil
import subprocess
import sys
import tempfile
import zipfile
from datetime import datetime
from pathlib import Path
from urllib.parse import urlparse


DOWNLOAD_BASE = "https://msedgedriver.microsoft.com"
PATCH_VERSION = "2.0.0"
CLIENT_EXE_NAMES = ("CampusKeeper.exe", "campus_keeper.exe")
CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


def executable_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent


def ps_quote(value) -> str:
    return "'" + str(value).replace("'", "''") + "'"


PROXY_ENV_NAMES = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
)


def direct_network_environment():
    env = os.environ.copy()
    for name in PROXY_ENV_NAMES:
        env.pop(name, None)
    env["NO_PROXY"] = "*"
    env["no_proxy"] = "*"
    return env


def has_local_proxy_configuration() -> bool:
    for name in PROXY_ENV_NAMES:
        value = os.environ.get(name, "").strip()
        if not value:
            continue
        try:
            hostname = (urlparse(value if "://" in value else f"http://{value}").hostname or "").lower()
        except ValueError:
            hostname = ""
        if hostname in {"127.0.0.1", "localhost", "::1"}:
            return True
    return False


def run_process(command, timeout=120, check=True, env=None):
    result = subprocess.run(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        timeout=timeout,
        creationflags=CREATE_NO_WINDOW,
        env=env,
    )
    if check and result.returncode != 0:
        message = decode_output(result.stderr) or decode_output(result.stdout)
        raise RuntimeError(message.strip() or f"命令执行失败：{result.returncode}")
    return result


def system_command(name: str):
    """Find a Windows inbox command even when PATH is minimal."""
    found = shutil.which(name)
    if found:
        return found
    if os.name != "nt":
        return None
    system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    candidates = [
        system_root / "System32" / "WindowsPowerShell" / "v1.0" / name,
        system_root / "System32" / name,
    ]
    return next((str(path) for path in candidates if path.is_file()), None)


def decode_output(data: bytes) -> str:
    for encoding in ("utf-8", "gb18030", "mbcs"):
        try:
            return data.decode(encoding)
        except Exception:
            continue
    return data.decode("utf-8", errors="replace")


def powershell(script: str, timeout=120, env=None) -> str:
    executable = system_command("powershell.exe")
    if not executable:
        raise RuntimeError("找不到 Windows PowerShell。")
    result = run_process(
        [
            executable,
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            script,
        ],
        timeout=timeout,
        env=env,
    )
    return decode_output(result.stdout).strip()


def file_product_version(path: Path) -> str:
    script = f"(Get-Item -LiteralPath {ps_quote(path)}).VersionInfo.ProductVersion"
    return powershell(script, timeout=15).strip()


def find_edge() -> tuple[Path, str]:
    candidates = [
        Path(os.environ.get("ProgramFiles(x86)", "")) / "Microsoft/Edge/Application/msedge.exe",
        Path(os.environ.get("ProgramFiles", "")) / "Microsoft/Edge/Application/msedge.exe",
        Path(os.environ.get("LOCALAPPDATA", "")) / "Microsoft/Edge/Application/msedge.exe",
    ]
    for path in candidates:
        if path.is_file():
            version = file_product_version(path)
            if version:
                return path, version
    raise RuntimeError("没有检测到 Microsoft Edge，请先安装或更新 Edge。")


def version_major(value: str):
    match = re.search(r"\b(\d+)(?:\.\d+)+\b", str(value or ""))
    return int(match.group(1)) if match else None


def version_prefix(value: str):
    """Return Edge's compatible three-part version prefix."""
    match = re.search(r"\b(\d+)\.(\d+)\.(\d+)(?:\.\d+)?\b", str(value or ""))
    return tuple(int(part) for part in match.groups()) if match else None


def compatible_driver(edge_version: str, driver_version_text: str) -> bool:
    edge_prefix = version_prefix(edge_version)
    driver_prefix = version_prefix(driver_version_text)
    return bool(edge_prefix and driver_prefix and edge_prefix == driver_prefix)


def driver_version(path: Path) -> str:
    if not path.is_file():
        return ""
    result = run_process([str(path), "--version"], timeout=15, check=False)
    return (decode_output(result.stdout) or decode_output(result.stderr)).strip()


def decode_release_version(data: bytes) -> str:
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16").strip()
    return data.decode("utf-8-sig", errors="ignore").strip()


def download_file(url: str, destination: Path):
    destination.parent.mkdir(parents=True, exist_ok=True)
    direct_env = direct_network_environment()
    local_proxy = has_local_proxy_configuration()
    failures = []

    def reset_destination():
        if destination.exists():
            destination.unlink()

    def powershell_script(direct=False, bits=False):
        direct_setup = ""
        if direct:
            direct_setup = "[Net.WebRequest]::DefaultWebProxy = $null\n"
        if bits:
            return f"""
$ErrorActionPreference = 'Stop'
{direct_setup}Import-Module BitsTransfer
Start-BitsTransfer -Source {ps_quote(url)} -Destination {ps_quote(destination)} -ProxyUsage NoProxy
"""
        return f"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
{direct_setup}Invoke-WebRequest -Uri {ps_quote(url)} -OutFile {ps_quote(destination)} -UseBasicParsing -TimeoutSec 120
"""

    curl = system_command("curl.exe")
    attempts = []
    if local_proxy:
        attempts.extend(
            [
                ("curl 直连", curl, direct_env),
                ("PowerShell 直连", powershell_script(direct=True), direct_env),
                ("BITS 直连", powershell_script(direct=True, bits=True), direct_env),
            ]
        )
    attempts.extend(
        [
            ("PowerShell", powershell_script(), None),
            ("curl", curl, None),
            ("BITS", powershell_script(bits=True), None),
        ]
    )

    for label, command, env in attempts:
        if not command:
            continue
        reset_destination()
        try:
            if label.startswith("PowerShell") or label.startswith("BITS"):
                powershell(command, timeout=240 if label.startswith("BITS") else 150, env=env)
            else:
                curl_args = [
                    command,
                    "--fail",
                    "--location",
                    "--connect-timeout",
                    "20",
                    "--max-time",
                    "150",
                    "--retry",
                    "2",
                    "--retry-delay",
                    "2",
                    "--user-agent",
                    f"CampusKeeper-EdgeDriver-Updater/{PATCH_VERSION}",
                    "--output",
                    str(destination),
                ]
                if label == "curl 直连":
                    curl_args[1:1] = ["--noproxy", "*"]
                run_process(curl_args + [url], timeout=170, env=env)
            if destination.is_file() and destination.stat().st_size > 0:
                return
            failures.append(f"{label}: 没有生成有效文件")
        except Exception as exc:
            failures.append(f"{label}: {exc}")

    reset_destination()
    raise RuntimeError("；".join(failures) or "下载失败")


def release_candidates(edge_version: str, temp_dir: Path, log) -> list[str]:
    candidates = [edge_version]
    major = version_major(edge_version)
    prefix = version_prefix(edge_version)
    if major is None or prefix is None:
        return candidates

    # Microsoft documents matching the first three version components. The
    # three-part release endpoint is more precise than the major-only one.
    prefixes = [".".join(str(part) for part in prefix), str(major)]
    for release_prefix in prefixes:
        manifest = temp_dir / f"LATEST_RELEASE_{release_prefix.replace('.', '_')}.txt"
        try:
            download_file(f"{DOWNLOAD_BASE}/LATEST_RELEASE_{release_prefix}", manifest)
            latest = decode_release_version(manifest.read_bytes())
            if (
                latest
                and latest not in candidates
                and version_major(latest) == major
                and version_prefix(latest) == prefix
            ):
                candidates.append(latest)
                log(f"检测到兼容驱动：{latest}")
                break
        except Exception as exc:
            log(f"读取 {release_prefix} 发布号失败，继续尝试其他候选：{exc}")
    return candidates


def wait_for_executable_exit(executable: Path, timeout=20) -> bool:
    deadline = datetime.now().timestamp() + timeout
    while datetime.now().timestamp() < deadline:
        if not process_ids_for_executable(executable):
            return True
        import time

        time.sleep(0.25)
    return not process_ids_for_executable(executable)


def client_executable(directory: Path):
    for name in CLIENT_EXE_NAMES:
        path = directory / name
        if path.is_file():
            return path
    return None


def is_client_directory(directory: Path) -> bool:
    return directory.is_dir() and client_executable(directory) is not None


def find_client_directory(explicit=None):
    if explicit:
        directory = Path(explicit).expanduser().resolve()
        return directory if is_client_directory(directory) else None

    base = executable_dir()
    home = Path.home()
    roots = [base, Path.cwd(), base.parent, home / "Desktop", home / "Downloads"]
    names = ("CampusKeeperClientPortable", "CampusKeeperPortable")
    candidates = []
    for root in roots:
        candidates.append(root)
        candidates.extend(root / name for name in names)
        if root.is_dir():
            try:
                candidates.extend(item for item in root.iterdir() if item.is_dir())
            except OSError:
                pass

    seen = set()
    for directory in candidates:
        try:
            resolved = directory.resolve()
        except OSError:
            continue
        key = os.path.normcase(str(resolved))
        if key in seen:
            continue
        seen.add(key)
        if is_client_directory(resolved):
            return resolved
    return None


def process_ids_for_executable(executable: Path) -> list[int]:
    script = f"""
$target = [IO.Path]::GetFullPath({ps_quote(executable)})
Get-CimInstance Win32_Process | Where-Object {{
    $_.ExecutablePath -and ([IO.Path]::GetFullPath($_.ExecutablePath) -ieq $target)
}} | ForEach-Object {{ $_.ProcessId }}
"""
    try:
        output = powershell(script, timeout=20)
    except Exception:
        return []
    return [int(line.strip()) for line in output.splitlines() if line.strip().isdigit()]


def stop_executable(executable: Path) -> bool:
    process_ids = process_ids_for_executable(executable)
    for process_id in process_ids:
        run_process(["taskkill.exe", "/PID", str(process_id), "/F"], timeout=20, check=False)
    return bool(process_ids)


def backup_name(driver_path: Path, old_version: str) -> Path:
    match = re.search(r"\b(\d+(?:\.\d+)+)\b", old_version or "")
    suffix = match.group(1) if match else "unknown"
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    return driver_path.with_name(f"msedgedriver_{suffix}_backup_{timestamp}.exe")


def install_update(client_dir: Path, log, restart=True) -> dict:
    client_dir = client_dir.resolve()
    app_exe = client_executable(client_dir)
    if app_exe is None:
        raise RuntimeError("所选目录中没有 CampusKeeper.exe 或 campus_keeper.exe。")

    driver_dir = client_dir / "drivers"
    driver_path = driver_dir / "msedgedriver.exe"
    edge_path, edge_version = find_edge()
    old_version = driver_version(driver_path)

    log(f"客户端目录：{client_dir}")
    log(f"Edge：{edge_version}")
    log(f"当前 EdgeDriver：{old_version or '未安装'}")

    if compatible_driver(edge_version, old_version):
        log("当前 EdgeDriver 与 Edge 的前三段版本已经匹配，无需替换。")
        if restart and not process_ids_for_executable(app_exe):
            subprocess.Popen([str(app_exe)], cwd=str(client_dir), creationflags=CREATE_NO_WINDOW)
        return {
            "changed": False,
            "edge_version": edge_version,
            "driver_version": old_version,
            "backup": "",
        }

    with tempfile.TemporaryDirectory(prefix="CampusKeeperEdgePatch_") as temp_name:
        temp_dir = Path(temp_name)
        downloaded_driver = None
        selected_version = ""
        failures = []

        for release_version in release_candidates(edge_version, temp_dir, log):
            zip_path = temp_dir / f"edgedriver_{release_version}.zip"
            log(f"正在下载 EdgeDriver {release_version}...")
            try:
                download_file(
                    f"{DOWNLOAD_BASE}/{release_version}/edgedriver_win64.zip",
                    zip_path,
                )
                with zipfile.ZipFile(zip_path) as archive:
                    member = next(
                        (
                            name
                            for name in archive.namelist()
                            if Path(name).name.lower() == "msedgedriver.exe"
                        ),
                        None,
                    )
                    if member is None:
                        raise RuntimeError("压缩包中没有 msedgedriver.exe")
                    candidate_path = temp_dir / f"msedgedriver_{release_version}.exe"
                    with archive.open(member) as source, candidate_path.open("wb") as target:
                        shutil.copyfileobj(source, target)

                candidate_output = driver_version(candidate_path)
                if not compatible_driver(edge_version, candidate_output):
                    raise RuntimeError(
                        f"驱动版本校验失败：Edge={edge_version}，驱动={candidate_output or '未知'}"
                    )
                downloaded_driver = candidate_path
                selected_version = candidate_output
                break
            except Exception as exc:
                failures.append(f"{release_version}: {exc}")
                log(f"下载 {release_version} 失败，尝试下一候选版本。")

        if downloaded_driver is None:
            raise RuntimeError("所有驱动下载候选均失败：" + "；".join(failures))

        app_was_running = stop_executable(app_exe)
        if app_was_running and not wait_for_executable_exit(app_exe):
            raise RuntimeError("无法关闭正在运行的 CampusKeeper，请手动退出后重试。")
        stop_executable(driver_path)
        if not wait_for_executable_exit(driver_path):
            raise RuntimeError("无法释放旧 EdgeDriver 文件，请关闭相关 Edge 自动化窗口后重试。")
        driver_dir.mkdir(parents=True, exist_ok=True)
        backup_path = None
        if driver_path.is_file():
            backup_path = backup_name(driver_path, old_version)
            shutil.copy2(driver_path, backup_path)
            log(f"旧驱动已备份：{backup_path.name}")

        staged_path = driver_path.with_suffix(".exe.new")
        shutil.copy2(downloaded_driver, staged_path)
        try:
            os.replace(staged_path, driver_path)
        finally:
            if staged_path.exists():
                staged_path.unlink()

        installed_version = driver_version(driver_path)
        if not compatible_driver(edge_version, installed_version):
            if backup_path and backup_path.is_file():
                shutil.copy2(backup_path, driver_path)
            raise RuntimeError(
                f"替换后的驱动校验失败：Edge={edge_version}，驱动={installed_version or '未知'}"
            )

        log(f"更新完成：{installed_version}")
        if restart:
            subprocess.Popen([str(app_exe)], cwd=str(client_dir), creationflags=CREATE_NO_WINDOW)
            log("CampusKeeper 客户端已重新启动。")

        return {
            "changed": True,
            "edge_version": edge_version,
            "driver_version": installed_version or selected_version,
            "backup": str(backup_path or ""),
            "was_running": app_was_running,
            "edge_path": str(edge_path),
        }


def launch_native_gui(target=None, restart=True) -> int:
    """Run a small Windows Forms shell without depending on Tcl/Tk."""
    frozen = bool(getattr(sys, "frozen", False))
    patch_exe = Path(sys.executable).resolve()
    child_prefix = "" if frozen else f'"{Path(__file__).resolve()}"'
    log_path = executable_dir() / "CampusKeeperEdgeDriverPatch.log"
    header = (
        f"$PatchExe = {ps_quote(patch_exe)}\n"
        f"$ChildPrefix = {ps_quote(child_prefix)}\n"
        f"$InitialTarget = {ps_quote(str(target or ''))}\n"
        f"$LogPath = {ps_quote(log_path)}\n"
        f"$NoRestart = ${'false' if restart else 'true'}\n"
    )
    script = header + r'''
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$form = New-Object System.Windows.Forms.Form
$form.Text = 'CampusKeeper EdgeDriver 更新补丁 2.0.0'
$form.StartPosition = 'CenterScreen'
$form.ClientSize = New-Object System.Drawing.Size(700, 455)
$form.FormBorderStyle = 'FixedDialog'
$form.MaximizeBox = $false
$form.MinimizeBox = $true
$form.Font = New-Object System.Drawing.Font('Microsoft YaHei UI', 9)

$title = New-Object System.Windows.Forms.Label
$title.Text = 'CampusKeeper EdgeDriver 更新补丁 2.0.0'
$title.Location = New-Object System.Drawing.Point(24, 20)
$title.AutoSize = $true
$title.Font = New-Object System.Drawing.Font('Microsoft YaHei UI', 16, [System.Drawing.FontStyle]::Bold)
$form.Controls.Add($title)

$subtitle = New-Object System.Windows.Forms.Label
$subtitle.Text = '自动匹配本机 Edge，备份并替换客户端控制器。'
$subtitle.Location = New-Object System.Drawing.Point(27, 58)
$subtitle.AutoSize = $true
$subtitle.ForeColor = [System.Drawing.Color]::FromArgb(82, 91, 102)
$form.Controls.Add($subtitle)

$pathLabel = New-Object System.Windows.Forms.Label
$pathLabel.Text = '客户端目录'
$pathLabel.Location = New-Object System.Drawing.Point(27, 94)
$pathLabel.AutoSize = $true
$form.Controls.Add($pathLabel)

$pathBox = New-Object System.Windows.Forms.TextBox
$pathBox.Location = New-Object System.Drawing.Point(28, 116)
$pathBox.Size = New-Object System.Drawing.Size(535, 28)
$pathBox.ReadOnly = $true
$pathBox.Text = $InitialTarget
$form.Controls.Add($pathBox)

$chooseButton = New-Object System.Windows.Forms.Button
$chooseButton.Text = '选择目录'
$chooseButton.Location = New-Object System.Drawing.Point(575, 114)
$chooseButton.Size = New-Object System.Drawing.Size(96, 30)
$form.Controls.Add($chooseButton)

$statusLabel = New-Object System.Windows.Forms.Label
$statusLabel.Text = $(if ($InitialTarget) { '准备更新' } else { '请选择客户端目录' })
$statusLabel.Location = New-Object System.Drawing.Point(27, 161)
$statusLabel.AutoSize = $true
$statusLabel.Font = New-Object System.Drawing.Font('Microsoft YaHei UI', 10, [System.Drawing.FontStyle]::Bold)
$form.Controls.Add($statusLabel)

$progress = New-Object System.Windows.Forms.ProgressBar
$progress.Location = New-Object System.Drawing.Point(28, 188)
$progress.Size = New-Object System.Drawing.Size(643, 18)
$progress.Style = 'Blocks'
$form.Controls.Add($progress)

$logBox = New-Object System.Windows.Forms.TextBox
$logBox.Location = New-Object System.Drawing.Point(28, 222)
$logBox.Size = New-Object System.Drawing.Size(643, 170)
$logBox.Multiline = $true
$logBox.ReadOnly = $true
$logBox.ScrollBars = 'Vertical'
$logBox.Font = New-Object System.Drawing.Font('Consolas', 9)
$logBox.Text = '补丁只会更新 drivers\msedgedriver.exe，并会先备份旧驱动。'
$form.Controls.Add($logBox)

$startButton = New-Object System.Windows.Forms.Button
$startButton.Text = '开始更新'
$startButton.Location = New-Object System.Drawing.Point(28, 410)
$startButton.Size = New-Object System.Drawing.Size(100, 32)
$form.Controls.Add($startButton)

$closeButton = New-Object System.Windows.Forms.Button
$closeButton.Text = '关闭'
$closeButton.Location = New-Object System.Drawing.Point(571, 410)
$closeButton.Size = New-Object System.Drawing.Size(100, 32)
$form.Controls.Add($closeButton)

$script:PatchProcess = $null
$script:Running = $false

$chooseButton.Add_Click({
    $dialog = New-Object System.Windows.Forms.FolderBrowserDialog
    $dialog.Description = '请选择包含 CampusKeeper.exe 的客户端目录'
    $dialog.ShowNewFolderButton = $false
    if ($pathBox.Text -and (Test-Path -LiteralPath $pathBox.Text)) {
        $dialog.SelectedPath = $pathBox.Text
    }
    if ($dialog.ShowDialog($form) -eq [System.Windows.Forms.DialogResult]::OK) {
        $pathBox.Text = $dialog.SelectedPath
        $statusLabel.Text = '准备更新'
    }
    $dialog.Dispose()
})

$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 250
$timer.Add_Tick({
    if (-not $script:PatchProcess -or -not $script:PatchProcess.HasExited) {
        return
    }

    $timer.Stop()
    $exitCode = $script:PatchProcess.ExitCode
    $script:PatchProcess.Dispose()
    $script:PatchProcess = $null
    $script:Running = $false
    $progress.Style = 'Blocks'
    $progress.Value = $(if ($exitCode -eq 0) { 100 } else { 0 })
    $startButton.Enabled = $true
    $chooseButton.Enabled = $true
    $closeButton.Enabled = $true

    if (Test-Path -LiteralPath $LogPath) {
        $recentLog = Get-Content -LiteralPath $LogPath -Tail 20 -ErrorAction SilentlyContinue
        $logBox.Text = ($recentLog -join [Environment]::NewLine)
        $logBox.SelectionStart = $logBox.TextLength
        $logBox.ScrollToCaret()
    }

    if ($exitCode -eq 0) {
        $statusLabel.Text = '更新完成'
        [System.Windows.Forms.MessageBox]::Show(
            $form,
            'EdgeDriver 已更新并验证完成。旧驱动已自动备份。',
            'CampusKeeper',
            'OK',
            'Information'
        ) | Out-Null
    } else {
        $statusLabel.Text = '更新失败'
        [System.Windows.Forms.MessageBox]::Show(
            $form,
            '更新没有完成，请查看窗口中的日志。',
            'CampusKeeper',
            'OK',
            'Error'
        ) | Out-Null
    }
})

$startUpdate = {
    if ($script:Running) { return }
    $target = $pathBox.Text.Trim()
    $hasClient = (
        (Test-Path -LiteralPath (Join-Path $target 'CampusKeeper.exe')) -or
        (Test-Path -LiteralPath (Join-Path $target 'campus_keeper.exe'))
    )
    if (-not $target -or -not $hasClient) {
        [System.Windows.Forms.MessageBox]::Show(
            $form,
            '所选目录中没有 CampusKeeper.exe 或 campus_keeper.exe。',
            '目录无效',
            'OK',
            'Warning'
        ) | Out-Null
        return
    }

    $escapedTarget = $target.Replace('"', '\"')
    $arguments = $ChildPrefix + ' --silent --target "' + $escapedTarget + '"'
    if ($NoRestart) { $arguments += ' --no-restart' }

    $processInfo = New-Object System.Diagnostics.ProcessStartInfo
    $processInfo.FileName = $PatchExe
    $processInfo.Arguments = $arguments
    $processInfo.UseShellExecute = $false
    $processInfo.CreateNoWindow = $true

    try {
        $script:PatchProcess = [System.Diagnostics.Process]::Start($processInfo)
        $script:Running = $true
        $statusLabel.Text = '正在检查并更新...'
        $logBox.Text = '正在检测 Edge 版本并下载匹配的 EdgeDriver，请稍候。'
        $progress.Style = 'Marquee'
        $progress.MarqueeAnimationSpeed = 28
        $startButton.Enabled = $false
        $chooseButton.Enabled = $false
        $closeButton.Enabled = $false
        $timer.Start()
    } catch {
        $statusLabel.Text = '无法启动更新'
        $logBox.Text = $_.Exception.Message
    }
}

$startButton.Add_Click($startUpdate)
$closeButton.Add_Click({ $form.Close() })
$form.Add_FormClosing({
    param($sender, $eventArgs)
    if ($script:Running) {
        $eventArgs.Cancel = $true
        [System.Windows.Forms.MessageBox]::Show(
            $form,
            '更新正在进行，请等待完成后再关闭。',
            'CampusKeeper',
            'OK',
            'Information'
        ) | Out-Null
    }
})

$autoStart = New-Object System.Windows.Forms.Timer
$autoStart.Interval = 650
$autoStart.Add_Tick({
    $autoStart.Stop()
    if ($InitialTarget) { & $startUpdate }
})

$autoStart.Start()
[void]$form.ShowDialog()
$timer.Dispose()
$autoStart.Dispose()
$form.Dispose()
'''

    script_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8-sig",
            suffix=".ps1",
            prefix="CampusKeeperEdgePatchGui_",
            delete=False,
        ) as script_file:
            script_file.write(script)
            script_path = Path(script_file.name)
        result = run_process(
            [
                system_command("powershell.exe") or "powershell.exe",
                "-NoProfile",
                "-ExecutionPolicy",
                "Bypass",
                "-STA",
                "-File",
                str(script_path),
            ],
            timeout=1800,
            check=False,
        )
        return result.returncode
    finally:
        if script_path:
            try:
                script_path.unlink(missing_ok=True)
            except OSError:
                pass


def write_patch_log(message: str):
    path = executable_dir() / "CampusKeeperEdgeDriverPatch.log"
    try:
        with path.open("a", encoding="utf-8") as file:
            file.write(f"{datetime.now():%Y-%m-%d %H:%M:%S} {message}\n")
    except OSError:
        pass


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--target")
    parser.add_argument("--silent", action="store_true")
    parser.add_argument("--no-restart", action="store_true")
    args = parser.parse_args()

    target = find_client_directory(args.target)
    if args.silent:
        if target is None:
            write_patch_log("未找到 CampusKeeper 客户端目录。")
            return 2
        try:
            result = install_update(target, write_patch_log, restart=not args.no_restart)
            write_patch_log(f"完成：{result}")
            return 0
        except Exception as exc:
            write_patch_log(f"失败：{exc}")
            return 1

    return launch_native_gui(target=target, restart=not args.no_restart)


if __name__ == "__main__":
    raise SystemExit(main())
