"""Exercise the actual upgrade ZIP without touching the live installation."""
import ctypes
from ctypes import wintypes
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import zipfile

from smoke_portable_network import process_window_titles

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from account_store import Account, AccountStore
from campus_keeper_app import APP_VERSION


def digest(path):
    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def main():
    package_name = f"CampusKeeper_Upgrade_{APP_VERSION}"
    old_exe = ROOT / "CampusKeeperClientPortable_2.1.0" / "CampusKeeper.exe"
    with tempfile.TemporaryDirectory(prefix="upgrade_smoke_", dir=ROOT / "build") as work:
        work = Path(work)
        with zipfile.ZipFile(ROOT / f"{package_name}.zip") as archive:
            assert archive.testzip() is None
            forbidden = {"account_pool.dat", "settings.json", "runtime_state.json", "campus_keeper.log", "msedgedriver.exe"}
            assert not {Path(name).name for name in archive.namelist()} & forbidden
            archive.extractall(work)
        payload = work / package_name / "payload"
        target = work / "Old client with spaces"
        internal = target / "_internal"
        drivers = target / "drivers"
        profile = work / "Profile" / "CampusKeeper"
        for directory in (internal, drivers, profile):
            directory.mkdir(parents=True)

        exe = target / "CampusKeeper.exe"
        exe.write_bytes(old_exe.read_bytes())
        (internal / "old-only.txt").write_text("old runtime", encoding="ascii")
        driver = drivers / "msedgedriver.exe"
        driver.write_bytes(b"driver fixture, not executable")
        settings = profile / "settings.json"
        settings.write_text(json.dumps({"autostart": False, "maintenance_enabled": False}), encoding="utf-8")
        accounts = profile / "account_pool.dat"
        account_store = AccountStore(str(accounts))
        account_store.save([Account.create("Upgrade Test", "test-user", "test-only")])
        state = profile / "runtime_state.json"
        state.write_text("{}", encoding="ascii")
        log = target / "campus_keeper.log"
        log.write_text("previous logs", encoding="ascii")
        (target / "log_date.txt").write_text(time.strftime("%Y-%m-%d"), encoding="ascii")

        old_hash = digest(exe)
        untouched = {file: digest(file) for file in (driver, settings, accounts, state, log)}
        system = Path(os.environ["SystemRoot"]) / "System32"
        powershell = system / "WindowsPowerShell/v1.0/powershell.exe"
        env = {key: value for key, value in os.environ.items() if not key.startswith(("CONDA", "PYTHON"))}
        env.update(PATH=f"{system};{powershell.parent}", LOCALAPPDATA=str(profile.parent))
        command = [str(powershell), "-NoProfile", "-ExecutionPolicy", "Bypass", "-File",
                   str(work / package_name / "Upgrade-CampusKeeper.ps1"), "-Target", str(target), "-NonInteractive", "-NoLaunch"]

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.CreateFileW.argtypes = [wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                       wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE]
        kernel.CreateFileW.restype = wintypes.HANDLE
        kernel.CloseHandle.argtypes = [wintypes.HANDLE]
        lock = kernel.CreateFileW(str(internal), 0x80000000, 3, None, 3, 0x02000000, None)
        assert lock != ctypes.c_void_p(-1).value, ctypes.get_last_error()
        try:
            failed = subprocess.run(command, env=env, timeout=90, capture_output=True)
            assert failed.returncode == 1, failed.stdout
            assert digest(exe) == old_hash and (internal / "old-only.txt").is_file()
        finally:
            kernel.CloseHandle(lock)

        subprocess.run(command, env=env, timeout=90, check=True)
        assert digest(exe) == digest(payload / "CampusKeeper.exe")
        assert not (internal / "old-only.txt").exists()
        backups = list(target.glob("CampusKeeper-backup-*/CampusKeeper.exe"))
        assert len(backups) == 1 and digest(backups[0]) == old_hash
        assert all(digest(file) == sha for file, sha in untouched.items())

        child = subprocess.Popen([str(exe)], cwd=target, env=env, creationflags=subprocess.CREATE_NO_WINDOW)
        try:
            until = time.monotonic() + 35
            while time.monotonic() < until and child.poll() is None:
                if f"CampusKeeper {APP_VERSION}" in process_window_titles(child.pid):
                    break
                time.sleep(0.2)
            else:
                raise AssertionError("Upgraded client window did not start")
            assert digest(accounts) == untouched[accounts]
            assert account_store.load()[0].alias == "Upgrade Test"
        finally:
            child.terminate()
            child.wait(timeout=10)
    print("UPGRADE_SMOKE_OK: ZIP, rollback, unchanged data/driver, DPAPI, isolated packaged launch")


if __name__ == "__main__":
    main()
