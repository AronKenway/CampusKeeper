"""Launch the built client with an empty, temporary profile and no Python PATH."""
import json
import argparse
import ctypes as ct
from ctypes import wintypes as wt
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time


def process_window_titles(pid):
    user32 = ct.WinDLL("user32", use_last_error=True)
    callback_type = ct.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
    user32.EnumWindows.argtypes = [callback_type, wt.LPARAM]
    user32.GetWindowThreadProcessId.argtypes = [wt.HWND, ct.POINTER(wt.DWORD)]
    user32.GetWindowTextW.argtypes = [wt.HWND, wt.LPWSTR, ct.c_int]
    titles = []
    @callback_type
    def visit(hwnd, unused):
        process_id = wt.DWORD()
        user32.GetWindowThreadProcessId(hwnd, ct.byref(process_id))
        if process_id.value == pid:
            title = ct.create_unicode_buffer(512)
            user32.GetWindowTextW(hwnd, title, len(title))
            if title.value:
                titles.append(title.value)
        return True
    user32.EnumWindows(visit, 0)
    return titles


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--no-network", action="store_true")
    args = parser.parse_args()
    root = Path(__file__).resolve().parents[1]
    version = "2.2.1"
    package = root / f"CampusKeeperClientPortable_{version}"
    system_root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    powershell = system_root / "System32/WindowsPowerShell/v1.0/powershell.exe"
    with tempfile.TemporaryDirectory(prefix="campus_network_smoke_") as temporary:
        profile = Path(temporary) / "CampusKeeper"
        profile.mkdir()
        (profile / "settings.json").write_text(json.dumps({
            "autostart": False, "network_mode": "wifi", "network_interface_alias": "",
            "maintenance_enabled": not args.no_network,
        }), encoding="utf-8")
        env = {key: value for key, value in os.environ.items() if not key.startswith(("PYTHON", "CONDA"))}
        env["LOCALAPPDATA"] = temporary
        env["PATH"] = os.pathsep.join(str(path) for path in (system_root / "System32", system_root, powershell.parent))
        child = subprocess.Popen([str(package / "CampusKeeper.exe")], cwd=package, env=env)
        try:
            state = {}
            deadline = time.monotonic() + 80
            while time.monotonic() < deadline:
                assert child.poll() is None, f"Packaged client exited: {child.returncode}"
                if args.no_network and any(version in title for title in process_window_titles(child.pid)):
                    break
                state_path = profile / "runtime_state.json"
                if state_path.exists():
                    state = json.loads(state_path.read_text(encoding="utf-8"))
                    if state.get("active_interface"):
                        break
                time.sleep(1)
            if not args.no_network:
                assert state.get("active_interface"), "No selected WiFi interface after 80 seconds"
            window_json = subprocess.check_output([
                str(powershell), "-NoProfile", "-Command",
                f"Get-Process -Id {child.pid} | Select-Object Responding,MainWindowTitle | ConvertTo-Json",
            ], creationflags=subprocess.CREATE_NO_WINDOW)
            window = json.loads(window_json.decode("utf-8"))
            titles = process_window_titles(child.pid)
            assert window["Responding"] and any(version in title for title in titles), (window, titles)
            assert json.loads((profile / "settings.json").read_text())["autostart"] is False
            assert not (profile / "accounts.json").exists()
            print("PACKAGED_SMOKE_OK", titles, "selected_interface=", state.get("active_interface", "maintenance paused"))
        finally:
            child.terminate()
            child.wait(timeout=10)
    return 0


if __name__ == "__main__":
    sys.exit(main())
