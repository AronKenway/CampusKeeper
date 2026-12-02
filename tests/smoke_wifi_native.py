"""Opt-in Windows test: temporary WLAN profiles only, never switches WiFi."""
import ctypes as ct
from ctypes import wintypes as wt
from pathlib import Path
import sys
import threading
import uuid
import xml.etree.ElementTree as ET

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from wifi_manager import GUID, NativeWifi, WifiRequest


def main():
    with NativeWifi() as wifi:
        result = wifi.scan(threading.Event())
        assert result["interfaces"], "No WiFi adapter"
        interface = result["interfaces"][0]
        guid = GUID.parse(interface["guid"])
        before = wifi.connection(interface["guid"])
        wifi.api.WlanGetProfile.argtypes = [wt.HANDLE, ct.POINTER(GUID), wt.LPCWSTR, ct.c_void_p,
                                          ct.POINTER(ct.c_void_p), ct.POINTER(wt.DWORD), ct.POINTER(wt.DWORD)]
        wifi.api.WlanGetProfile.restype = wt.DWORD
        wifi.api.WlanDeleteProfile.argtypes = [wt.HANDLE, ct.POINTER(GUID), wt.LPCWSTR, ct.c_void_p]
        wifi.api.WlanDeleteProfile.restype = wt.DWORD
        passed = []
        for security in ("wpa2", "wpa3", "open"):
            name = "CK-Test-" + uuid.uuid4().hex[:20]
            request = WifiRequest(interface["guid"], name, security,
                                  "temporary-test-only" if security != "open" else "")
            target = wifi.save(request)
            try:
                pointer, flags, access = ct.c_void_p(), wt.DWORD(0), wt.DWORD()
                code = wifi.api.WlanGetProfile(wifi.handle, ct.byref(guid), target["profile"], None,
                                              ct.byref(pointer), ct.byref(flags), ct.byref(access))
                wifi._check(code, "Read test profile")
                try:
                    xml = ct.wstring_at(pointer)
                    assert "temporary-test-only" not in xml, "Plaintext test key in stored profile"
                    root = ET.fromstring(xml)
                    protected = root.findtext(".//{*}sharedKey/{*}protected")
                    assert security == "open" or protected == "true", "Key is not protected"
                finally:
                    wifi.api.WlanFreeMemory(pointer)
                passed.append(security)
            finally:
                wifi._check(wifi.api.WlanDeleteProfile(wifi.handle, ct.byref(guid), target["profile"], None), "Delete test profile")
        after = wifi.connection(interface["guid"])
        assert before == after, "Existing connection changed"
        print("NATIVE_WIFI_SMOKE_OK", "profiles=", passed,
              "network_count=", len(interface["networks"]), "existing_connection_unchanged=True")


if __name__ == "__main__":
    main()
