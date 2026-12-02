import ctypes as ct
from ctypes import wintypes as wt
import json
import pathlib
import sys
import tempfile
import threading
import unittest
from unittest import mock
import xml.etree.ElementTree as ET

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import campus_keeper as core
import wifi_manager as wifi
from app_state import SettingsStore

GUID = "12345678-1234-5678-90ab-1234567890ab"
NS = {"w": "http://www.microsoft.com/networking/WLAN/profile/v1"}


def target():
    return {"interface_guid": GUID, "ssid": "Test WiFi", "ssid_hex": b"Test WiFi".hex(),
            "profile": "Test Windows Profile", "portal_auth": False}


class WifiProfileTests(unittest.TestCase):
    def test_wpa2_profile_escapes_key_and_uses_ssid_bytes(self):
        request = wifi.WifiRequest(GUID, "Cafe & <test>", password="test&<pass>")
        name, xml = wifi.build_profile(request)
        root = ET.fromstring(xml)
        self.assertEqual(root.findtext("w:SSIDConfig/w:SSID/w:hex", namespaces=NS), request.ssid.encode().hex().upper())
        self.assertEqual(root.findtext("w:MSM/w:security/w:sharedKey/w:keyMaterial", namespaces=NS), request.password)
        self.assertEqual(root.findtext("w:connectionMode", namespaces=NS), "manual")
        self.assertTrue(name.startswith("CampusKeeper-"))
        self.assertNotIn(request.password, repr(request))

    def test_wpa3_does_not_downgrade_to_wpa2(self):
        _, xml = wifi.build_profile(wifi.WifiRequest(GUID, "Test", "wpa3", "test-password"))
        root = ET.fromstring(xml)
        self.assertEqual(root.findtext("w:MSM/w:security/w:authEncryption/w:authentication", namespaces=NS), "WPA3SAE")

    def test_open_network_has_no_shared_key(self):
        _, xml = wifi.build_profile(wifi.WifiRequest(GUID, "Open Test", "open"))
        self.assertNotIn("keyMaterial", xml)
        self.assertIn("<encryption>none</encryption>", xml)

    def test_hidden_network_and_non_utf8_ssid_preserve_bytes(self):
        raw = "测试网络".encode("gb18030")
        request = wifi.WifiRequest(GUID, "Test", "open", ssid_hex=raw.hex(), hidden=True)
        _, xml = wifi.build_profile(request)
        self.assertIn(raw.hex().upper(), xml)
        self.assertIn("<nonBroadcast>true</nonBroadcast>", xml)

    def test_invalid_names_and_keys_are_rejected_without_leaking_password(self):
        for name, key in (("", "abcdefgh"), ("x" * 33, "abcdefgh"), ("ok", "short"),
                          ("ok", "test-password-" + "x" * 70), ("ok", "abcdefgh\x00")):
            with self.subTest(name=name):
                with self.assertRaises(wifi.WifiError) as error:
                    wifi.build_profile(wifi.WifiRequest(GUID, name, password=key))
                self.assertNotIn(key, str(error.exception))

    def test_hex_key_supported_for_wpa2_only(self):
        request = wifi.WifiRequest(GUID, "Test", password="a" * 64)
        self.assertIn("<keyType>networkKey</keyType>", wifi.build_profile(request)[1])
        request.security = "wpa3"
        with self.assertRaises(wifi.WifiError):
            wifi.build_profile(request)

    def test_settings_only_store_target_identity_not_password(self):
        with tempfile.TemporaryDirectory() as directory, mock.patch("app_state.get_app_data_dir", return_value=directory):
            store = SettingsStore()
            store.save({"wifi_target": {**target(), "password": "TEST-DO-NOT-STORE"}, "autostart": False})
            text = pathlib.Path(store.path).read_text(encoding="utf-8")
            self.assertNotIn("TEST-DO-NOT-STORE", text)
            self.assertNotIn('"password"', text)
            self.assertEqual(store.load()["wifi_target"], target())
            self.assertFalse(store.load()["autostart"])

    def test_malformed_target_is_not_silently_ignored(self):
        for change in ({"interface_guid": "bad"}, {"profile": ""}, {"ssid_hex": "xyz"}, {"ssid_hex": ""}):
            with self.subTest(change=change), self.assertRaises(wifi.WifiError):
                wifi.normalize_target({**target(), **change})

    def test_ssid_is_case_sensitive(self):
        self.assertTrue(wifi.target_matches({"ssid_hex": b"Test WiFi".hex()}, target()))
        self.assertFalse(wifi.target_matches({"ssid_hex": b"test wifi".hex()}, target()))
        self.assertFalse(wifi.target_matches(None, target()))

    def test_guid_round_trip(self):
        self.assertEqual(wifi.GUID.parse("{" + GUID.upper() + "}").text(), GUID)

    def test_targeted_adapter_does_not_fall_back_to_another_wifi(self):
        from test_network_maintenance import adapter
        row = adapter("WLAN", 9, InterfaceGuid=GUID)
        self.assertIsNotNone(core.select_network_interface([row], "wifi", interface_guid=GUID.upper()))
        self.assertIsNone(core.select_network_interface([row], "wifi", interface_guid="00000000-0000-0000-0000-000000000000"))


class NativeWifiMockTests(unittest.TestCase):
    def setUp(self):
        self.client = wifi.NativeWifi.__new__(wifi.NativeWifi)
        self.client.api = mock.Mock()
        self.client.handle = wt.HANDLE(1)

    def test_scan_classifies_open_and_personal_networks(self):
        cases = ((1, False, 0, "open"), (7, True, 4, "wpa2"),
                 (9, True, 4, "wpa3"), (6, True, 4, "saved"))
        for auth, secured, cipher, expected in cases:
            with self.subTest(auth=auth):
                row = wifi.AvailableNetwork()
                row.ssid.length = 4
                row.ssid.data[:4] = b"Test"
                row.bss_type = 1
                row.auth, row.secured, row.cipher = auth, secured, cipher
                self.client.api.WlanGetAvailableNetworkList.return_value = 0
                with mock.patch.object(self.client, "_list", return_value=[row]):
                    networks = self.client.networks(GUID)
                self.assertEqual(networks[0]["security"], expected)

    def test_save_passes_key_only_to_native_api_not_file_or_process(self):
        self.client.api.WlanSetProfile.return_value = 0
        request = wifi.WifiRequest(GUID, "Test WiFi", password="test-password")
        with mock.patch("builtins.open", side_effect=AssertionError("must not write a file")):
            saved = self.client.save(request)
        args = self.client.api.WlanSetProfile.call_args.args
        self.assertEqual(args[2], 2)
        self.assertIn("test-password", args[3])
        self.assertNotIn("password", saved)
        self.assertNotIn("test-password", json.dumps(saved))

    def test_profile_api_errors_do_not_echo_key_or_xml(self):
        self.client.api.WlanSetProfile.return_value = 5
        with self.assertRaises(wifi.WifiError) as error:
            self.client.save(wifi.WifiRequest(GUID, "Test WiFi", password="test-password"))
        self.assertNotIn("test-password", str(error.exception))
        self.assertNotIn("WLANProfile", str(error.exception))

    def test_existing_profile_requires_exact_ssid_match(self):
        self.client.networks = mock.Mock(return_value=[{"profile": "Saved", "ssid_hex": b"Other".hex()}])
        with self.assertRaises(wifi.WifiError):
            self.client.save(wifi.WifiRequest(GUID, "Test WiFi", "saved", profile="Saved"))
        self.client.api.WlanSetProfile.assert_not_called()

    def test_already_connected_never_reconnects(self):
        self.client.connection = mock.Mock(return_value=target())
        self.assertTrue(self.client.ensure_connected(target(), threading.Event()))
        self.client.api.WlanConnect.assert_not_called()

    def test_read_only_check_never_switches_network(self):
        self.client.connection = mock.Mock(return_value={"ssid_hex": b"Other".hex()})
        self.assertFalse(self.client.ensure_connected(target(), threading.Event(), reconnect=False))
        self.client.api.WlanConnect.assert_not_called()

    def test_connection_waits_for_target_not_merely_any_network(self):
        self.client.api.WlanConnect.return_value = 0
        self.client.connection = mock.Mock(side_effect=[None, {"ssid_hex": b"Other".hex()}, target()])
        event = mock.Mock()
        event.is_set.return_value = False
        event.wait.return_value = False
        self.assertTrue(self.client.ensure_connected(target(), event))
        self.assertEqual(self.client.connection.call_count, 3)
        self.client.api.WlanConnect.assert_called_once()

    def test_connection_timeout_is_reported(self):
        self.client.connection = mock.Mock(return_value=None)
        self.client.api.WlanConnect.return_value = 0
        with self.assertRaises(wifi.WifiError):
            self.client.ensure_connected(target(), threading.Event(), timeout=0)

    def test_stop_during_connection_wait(self):
        self.client.connection = mock.Mock(return_value=None)
        self.client.api.WlanConnect.return_value = 0
        event = mock.Mock()
        event.is_set.return_value = False
        event.wait.return_value = True
        self.assertFalse(self.client.ensure_connected(target(), event))

    def test_query_frees_windows_allocated_memory(self):
        data = wifi.Connection()
        data.state = 1
        raw = b"Test WiFi"
        data.association.ssid.length = len(raw)
        data.association.ssid.data[:len(raw)] = raw
        def query(*args):
            ct.cast(args[4], ct.POINTER(wt.DWORD))[0] = ct.sizeof(data)
            ct.cast(args[5], ct.POINTER(ct.c_void_p))[0] = ct.addressof(data)
            return 0
        self.client.api.WlanQueryInterface.side_effect = query
        value = self.client.connection(GUID)
        self.assertEqual(value["ssid_hex"], raw.hex())
        self.client.api.WlanFreeMemory.assert_called_once()

    def test_disconnected_state_is_not_an_error(self):
        self.client.api.WlanQueryInterface.return_value = 5023
        self.assertIsNone(self.client.connection(GUID))


if __name__ == "__main__":
    unittest.main()
