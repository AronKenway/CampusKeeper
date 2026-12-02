from copy import deepcopy
from datetime import datetime
import pathlib
import sys
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import campus_keeper_app as app
from app_state import DEFAULT_SETTINGS, DEFAULT_RUNTIME_STATE
from wifi_manager import WifiRequest, WifiError
from test_wifi_manager import GUID, target


class WifiWorkerTests(unittest.TestCase):
    def setUp(self):
        self.settings = {**deepcopy(DEFAULT_SETTINGS), "network_interface_alias": "", "network_mode": "wifi", "wifi_target": target(), "autostart": False}
        self.settings_store = mock.Mock()
        self.settings_store.load.side_effect = lambda: deepcopy(self.settings)
        self.settings_store.save.side_effect = lambda value: self.settings.update(deepcopy(value))
        self.state_store = mock.Mock()
        self.state_store.load.return_value = {**deepcopy(DEFAULT_RUNTIME_STATE), "last_rotation_date": datetime.now().date().isoformat()}
        self.accounts = mock.Mock()
        self.accounts.load.return_value = []
        self.worker = app.MaintenanceWorker(self.accounts, self.settings_store, self.state_store)
        self.worker._status = mock.Mock()
        self.wifi_patch = mock.patch.object(app, "NativeWifi")
        self.wifi = self.wifi_patch.start().return_value.__enter__.return_value
        self.addCleanup(self.wifi_patch.stop)
        self.wifi.ensure_connected.return_value = True
        self.wifi.save.return_value = target()
        self.interface = {"kind": "wifi", "alias": "WLAN", "interface_index": 2, "ipv4": "192.0.2.20"}
        self.select_patch = mock.patch.object(app.core, "get_network_interface_info", return_value=self.interface)
        self.select = self.select_patch.start()
        self.addCleanup(self.select_patch.stop)
        self.portal_patch = mock.patch.object(app.core, "get_portal_session_state",
                                              return_value=app.core.PortalSessionState(True, "", "authenticated"))
        self.portal = self.portal_patch.start()
        self.addCleanup(self.portal_patch.stop)
        self.net_patch = mock.patch.object(app.core, "strict_external_net_ok", return_value=True)
        self.net = self.net_patch.start()
        self.addCleanup(self.net_patch.stop)
        driver = mock.patch.object(app.core, "ensure_compatible_edge_driver", return_value=True)
        driver.start()
        self.addCleanup(driver.stop)
        bind = mock.patch.object(app.core.WiredBrowserProxy, "_validate_source_ip")
        bind.start()
        self.addCleanup(bind.stop)

    def test_home_wifi_does_not_read_accounts_or_contact_campus_portal(self):
        self.worker._perform("cycle")
        self.accounts.load.assert_not_called()
        self.portal.assert_not_called()
        self.net.assert_called_once_with("192.0.2.20")
        self.assertEqual(self.worker._status.call_args.kwargs["next_rotation"], "未启用")
        self.assertEqual(self.select.call_args.kwargs["interface_guid"], GUID)

    def test_disconnected_target_never_checks_other_wifi_ip(self):
        self.wifi.ensure_connected.side_effect = [False, WifiError("timeout")]
        self.worker._perform("cycle")
        self.portal.assert_not_called()
        self.net.assert_not_called()
        self.accounts.load.assert_not_called()

    def test_check_does_not_reconnect(self):
        self.wifi.ensure_connected.return_value = False
        self.worker._perform("check")
        self.wifi.ensure_connected.assert_called_once()
        self.assertFalse(self.wifi.ensure_connected.call_args.kwargs["reconnect"])

    def test_retry_backoff_avoids_repeated_connection_attempts(self):
        self.wifi.ensure_connected.return_value = False
        self.worker._perform("cycle")
        self.wifi.ensure_connected.reset_mock()
        self.worker._perform("cycle")
        self.wifi.ensure_connected.assert_called_once()
        self.assertFalse(self.wifi.ensure_connected.call_args.kwargs["reconnect"])

    def test_pause_prevents_wifi_reconnection(self):
        self.settings["maintenance_enabled"] = False
        self.worker._perform("cycle")
        self.wifi.ensure_connected.assert_not_called()

    def test_wired_auto_priority_does_not_switch_wifi(self):
        self.settings["network_mode"] = "auto"
        self.select.return_value = {**self.interface, "kind": "wired"}
        self.worker._perform("check")
        self.wifi.ensure_connected.assert_not_called()
        self.portal.assert_called_once()

    def test_explicit_connect_preserves_autostart_and_clears_password(self):
        request = WifiRequest(GUID, "Test WiFi", password="test-password")
        self.worker._perform(("wifi_connect", request))
        self.assertEqual(request.password, "")
        self.assertFalse(self.settings["autostart"])
        self.assertEqual(self.settings["wifi_target"], target())
        self.assertEqual(self.settings["network_mode"], "wifi")
        self.assertEqual(self.settings["network_interface_alias"], "")
        self.assertNotIn("test-password", str(self.settings))

    def test_failed_profile_save_keeps_previous_target_and_clears_password(self):
        self.wifi.save.side_effect = WifiError("access denied")
        request = WifiRequest(GUID, "Different WiFi", password="test-password")
        self.worker._perform(("wifi_connect", request))
        self.settings_store.save.assert_not_called()
        self.wifi.ensure_connected.assert_not_called()
        self.assertEqual(request.password, "")

    def test_failed_connect_preserves_target_for_retry(self):
        self.wifi.ensure_connected.side_effect = WifiError("bad password or signal")
        request = WifiRequest(GUID, "Test WiFi", password="test-password")
        self.worker._perform(("wifi_connect", request))
        self.assertEqual(request.password, "")
        self.assertEqual(self.settings["wifi_target"], target())

    def test_stop_discards_queued_password(self):
        request = WifiRequest(GUID, "Test WiFi", password="test-password")
        self.worker.request_wifi(request)
        self.worker.stop()
        self.assertEqual(request.password, "")

    def test_scan_failure_is_returned_to_ui(self):
        self.wifi.scan.side_effect = WifiError("access denied")
        results = []
        self.worker.wifi_scanned.connect(results.append)
        self.worker._perform("wifi_scan")
        self.assertEqual(results[0]["interfaces"], [])
        self.assertIn("access denied", results[0]["error"])

    def test_malformed_target_blocks_authentication(self):
        self.settings["wifi_target_error"] = "bad config"
        self.worker._perform("cycle")
        self.select.assert_not_called()
        self.portal.assert_not_called()

    def test_campus_target_keeps_account_rotation_and_ssid_identity(self):
        self.settings["wifi_target"]["portal_auth"] = True
        self.state_store.load.return_value["last_rotation_date"] = "2000-01-01"
        self.accounts.load.return_value = [mock.Mock(id="test-account", enabled=True)]
        with mock.patch.object(self.worker, "_authenticate", return_value=(True, "ok")) as authenticate:
            self.worker._perform("cycle")
        self.assertTrue(authenticate.call_args.kwargs["rotate"])
        self.assertEqual(authenticate.call_args.args[0], self.interface["ipv4"])
        saved_states = [call.args[0] for call in self.state_store.save.call_args_list]
        self.assertTrue(any(value.get("active_interface", "").endswith(target()["ssid_hex"]) for value in saved_states))

    def test_ssid_changed_during_probe_cancels_campus_authentication(self):
        self.settings["wifi_target"]["portal_auth"] = True
        self.state_store.load.return_value["last_rotation_date"] = "2000-01-01"
        self.accounts.load.return_value = [mock.Mock(id="test-account", enabled=True)]
        self.wifi.ensure_connected.side_effect = [True, False]
        with mock.patch.object(self.worker, "_authenticate") as authenticate:
            self.worker._perform("cycle")
        authenticate.assert_not_called()

    def test_missing_target_adapter_ip_never_uses_another_adapter(self):
        self.select.side_effect = [self.interface, None]
        self.worker._perform("cycle")
        self.net.assert_not_called()
        self.portal.assert_not_called()

    def test_target_save_failure_reports_previous_target(self):
        self.wifi.save.return_value = {**target(), "ssid": "Different"}
        self.settings_store.save.side_effect = OSError("disk unavailable")
        request = WifiRequest(GUID, "Different", password="test-password")
        results = []
        self.worker.wifi_finished.connect(results.append)
        self.worker._perform(("wifi_connect", request))
        self.assertEqual(results[0]["target"], target())
        self.wifi.ensure_connected.assert_not_called()
        self.assertEqual(request.password, "")


if __name__ == "__main__":
    unittest.main()
