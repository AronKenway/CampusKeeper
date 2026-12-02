import os
import shlex
import sys
import winreg


RUN_KEY_PATH = r"Software\Microsoft\Windows\CurrentVersion\Run"
RUN_VALUE_NAME = "CampusKeeper"


def startup_command():
    if getattr(sys, "frozen", False):
        return sys.executable, "--minimized", os.path.dirname(sys.executable)

    python_exe = sys.executable
    pythonw_exe = os.path.join(os.path.dirname(python_exe), "pythonw.exe")
    if os.path.exists(pythonw_exe):
        python_exe = pythonw_exe
    script_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "campus_keeper_app.py")
    return python_exe, f'"{script_path}" --minimized', os.path.dirname(script_path)


def startup_command_line() -> str:
    executable, arguments, _ = startup_command()
    return f'"{executable}" {arguments}'.strip()


def set_autostart(enabled: bool):
    access = winreg.KEY_SET_VALUE | winreg.KEY_QUERY_VALUE
    with winreg.CreateKeyEx(winreg.HKEY_CURRENT_USER, RUN_KEY_PATH, 0, access) as key:
        if enabled:
            winreg.SetValueEx(
                key,
                RUN_VALUE_NAME,
                0,
                winreg.REG_SZ,
                startup_command_line(),
            )
            return
        try:
            winreg.DeleteValue(key, RUN_VALUE_NAME)
        except FileNotFoundError:
            pass


def get_autostart_status() -> dict:
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, RUN_KEY_PATH, 0, winreg.KEY_READ) as key:
            value, value_type = winreg.QueryValueEx(key, RUN_VALUE_NAME)
    except FileNotFoundError:
        return {"exists": False, "healthy": False, "message": "未创建"}
    except OSError as exc:
        return {"exists": False, "healthy": False, "message": str(exc)}

    expected = startup_command_line()
    actual = str(value or "").strip()
    healthy = value_type == winreg.REG_SZ and actual.casefold() == expected.casefold()
    try:
        parsed = shlex.split(actual, posix=False)
        execute = parsed[0].strip('"') if parsed else ""
    except Exception:
        execute = ""
    return {
        "exists": True,
        "healthy": healthy,
        "execute": execute,
        "arguments": actual[len(f'"{execute}"') :].strip() if execute else actual,
        "working_directory": startup_command()[2],
        "last_result": "-",
        "message": "正常" if healthy else "启动路径需要修复",
    }

