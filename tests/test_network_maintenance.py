import json
import pathlib
import sys
import tempfile
import unittest
from copy import deepcopy
from datetime import datetime
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import campus_keeper as core
import campus_keeper_app as app
from app_state import DEFAULT_RUNTIME_STATE, DEFAULT_SETTINGS, SettingsStore


def adapter(alias="Ethernet", medium=14, ip="192.0.2.10", index=1, metric=50, **extra):
    value = {
        "InterfaceAlias": alias,
        "InterfaceDescription": "Physical adapter",
        "InterfaceIndex": index,
        "NdisPhysicalMedium": medium,
        "IPv4Address": ip,
        "AdapterStatus": "Up",
        "MediaConnectionState": "Connected",
        "HardwareInterface": True,
        "Virtual": False,
        "HasGateway": True,
        "InterfaceMetric": metric,
    }
    value.update(extra)
    return value


class NetworkSelectionTests(unittest.TestCase):
    def setUp(self):
        self.wired = adapter()
        self.wifi = adapter("WLAN 2", 9, "192.0.2.20", 2, 10)
        core._network_cache_until = 0

    def test_wifi_only_is_selected_by_default(self):
        self.assertEqual(core.select_network_interface([self.wifi])["kind"], "wifi")

    def test_auto_keeps_wired_even_if_wifi_metric_is_lower(self):
        selected = core.select_network_interface([self.wifi, self.wired])
        self.assertEqual(selected["ipv4"], "192.0.2.10")

    def test_modes_and_explicit_alias_are_respected(self):
        rows = [self.wifi, self.wired]
        self.assertEqual(core.select_network_interface(rows, "wifi")["alias"], "WLAN 2")
        self.assertEqual(core.select_network_interface(rows, "wired")["alias"], "Ethernet")
        self.assertEqual(core.select_network_interface(rows, interface_alias=" wlan 2 ")["kind"], "wifi")
        self.assertIsNone(core.select_network_interface(rows, "wifi", "Ethernet"))
        self.assertIsNone(core.select_network_interface([self.wifi], "wired"))
        self.assertIsNone(core.select_network_interface(rows, interface_alias="Missing"))

    def test_wireless_medium_and_name_variants(self):
        for alias, medium in (("Renamed", 9), ("Renamed", 1), ("Wi-Fi", 0), ("Wireless", 0)):
            with self.subTest(alias=alias, medium=medium):
                self.assertEqual(core.select_network_interface([adapter(alias, medium)])["kind"], "wifi")

    def test_disconnected_or_invalid_wired_falls_back_to_wifi(self):
        for fields in (
            {"AdapterStatus": "Disconnected"}, {"MediaConnectionState": "Disconnected"},
            {"HasGateway": False}, {"IPv4Address": "169.254.1.2"},
            {"IPv4Address": "127.0.0.1"}, {"IPv4Address": "0.0.0.0"},
            {"IPv4Address": "::1"}, {"IPv4Address": "invalid"},
        ):
            with self.subTest(fields=fields):
                selected = core.select_network_interface([adapter(**fields), self.wifi])
                self.assertEqual(selected["kind"], "wifi")

    def test_virtual_vpn_and_bluetooth_are_excluded(self):
        for bad in (
            adapter(Virtual=True), adapter(HardwareInterface=False), adapter(medium=10),
            adapter("VPN"), adapter("Bluetooth"), adapter("Wi-Fi Direct"),
        ):
            with self.subTest(bad=bad):
                self.assertIsNone(core.select_network_interface([bad]))

    def test_metric_then_index_break_ties_for_same_kind(self):
        rows = [self.wifi, adapter("WLAN 3", 9, index=3, metric=10)]
        self.assertEqual(core.select_network_interface(rows)["interface_index"], 2)

    @mock.patch.object(core, "query_network_adapter_rows")
    def test_cache_does_not_cross_modes_or_pinned_alias(self, query_rows):
        query_rows.return_value = [self.wifi, self.wired]
        self.assertEqual(core.get_network_interface_info(mode="auto", interface_alias="")["kind"], "wired")
        self.assertEqual(core.get_network_interface_info(mode="wifi", interface_alias="")["kind"], "wifi")
        self.assertIsNone(core.get_network_interface_info(mode="wifi", interface_alias="Missing"))
        self.assertEqual(query_rows.call_count, 3)

    @mock.patch.object(core, "query_network_adapter_rows")
    def test_forced_refresh_handles_wifi_disconnect_and_reconnect(self, query_rows):
        query_rows.side_effect = [[self.wifi], [], [self.wifi]]
        selected = [core.get_network_interface_info(force=True, mode="auto", interface_alias="") for _ in range(3)]
        self.assertEqual(selected[0]["kind"], "wifi")
        self.assertIsNone(selected[1])
        self.assertEqual(selected[2]["kind"], "wifi")

    @mock.patch.object(core, "get_network_interface_info")
    @mock.patch.object(core, "http_get_text")
    def test_external_probes_bind_to_selected_wifi(self, get_text, get_interface):
        get_interface.return_value = {"ipv4": "192.0.2.20"}
        get_text.side_effect = [
            (200, "http://www.msftconnecttest.com/connecttest.txt", "Microsoft Connect Test"),
            (200, "http://www.msftncsi.com/ncsi.txt", "Microsoft NCSI"),
        ]
        self.assertTrue(core.strict_external_net_ok())
        for call in get_text.call_args_list:
            self.assertEqual(call.kwargs["source_ip"], "192.0.2.20")

    def test_proxy_binding_failure_never_falls_back_to_other_network(self):
        with mock.patch.object(core, "get_portal_session_state", return_value=core.PortalSessionState(False, "", "")), \
             mock.patch.object(core, "ensure_compatible_edge_driver", return_value=True), \
             mock.patch.object(core.os.path, "exists", return_value=True), \
             mock.patch.object(core, "WiredBrowserProxy", side_effect=OSError("bind failed")), \
             mock.patch.object(core.webdriver, "Edge") as browser:
            result = core.selenium_login_account("192.0.2.20", "test-user", "test-only")
        self.assertEqual(result.category, "network_binding_error")
        browser.assert_not_called()


class NetworkSettingsTests(unittest.TestCase):
    def test_old_settings_gain_auto_mode_without_enabling_autostart(self):
        with tempfile.TemporaryDirectory() as root, mock.patch("app_state.get_app_data_dir", return_value=root):
            store = SettingsStore()
            store.save({"wired_interface_alias": "Ethernet", "autostart": False})
            value = store.load()
            self.assertEqual(value["network_mode"], "auto")
            self.assertEqual(value["network_interface_alias"], "Ethernet")
            self.assertFalse(value["autostart"])
            value.update(network_mode="wifi", network_interface_alias="")
            store.save(value)
            self.assertEqual(store.load()["network_interface_alias"], "")
            self.assertEqual(store.load()["network_mode"], "wifi")
            self.assertFalse(store.load()["autostart"])


class MaintenanceNetworkTests(unittest.TestCase):
    def setUp(self):
        self.settings = {**DEFAULT_SETTINGS, "network_mode": "wifi", "network_interface_alias": "", "autostart": False}
        self.state = {**deepcopy(DEFAULT_RUNTIME_STATE), "last_rotation_date": datetime.now().date().isoformat()}
        self.settings_store = mock.Mock()
        self.settings_store.load.side_effect = lambda: self.settings.copy()
        self.state_store = mock.Mock()
        self.state_store.load.side_effect = lambda: deepcopy(self.state)
        self.state_store.save.side_effect = lambda value: self.state.update(deepcopy(value))
        self.accounts = mock.Mock()
        self.accounts.load.return_value = [mock.Mock(id="test-account", alias="Test", enabled=True)]
        self.worker = app.MaintenanceWorker(self.accounts, self.settings_store, self.state_store)
        self.interface = {"alias": "WLAN 2", "kind": "wifi", "ipv4": "192.0.2.20", "interface_index": 2}
        self.worker._status = mock.Mock()

    def perform(self, action="cycle", online=True, interface=True):
        with mock.patch.object(core, "get_network_interface_info", return_value=self.interface if interface else None) as selected, \
             mock.patch.object(core, "strict_external_net_ok", return_value=online) as external, \
             mock.patch.object(core, "get_portal_session_state", return_value=core.PortalSessionState(True, "", "authenticated")) as portal, \
             mock.patch.object(core, "ensure_compatible_edge_driver", return_value=True), \
             mock.patch.object(core.WiredBrowserProxy, "_validate_source_ip"), \
             mock.patch.object(self.worker, "_authenticate", return_value=(True, "OK")) as login:
            self.worker._perform(action)
        return selected, external, portal, login

    def test_online_wifi_is_maintained_without_reauthentication(self):
        selected, external, portal, login = self.perform()
        selected.assert_called_once_with(force=True, mode="wifi", interface_alias="")
        external.assert_called_once_with("192.0.2.20")
        portal.assert_called_once_with("192.0.2.20")
        login.assert_not_called()
        self.assertEqual(self.worker._status.call_args.kwargs["kind"], "online")
        self.assertIn("WiFi", self.worker._status.call_args.kwargs["headline"])

    def test_offline_wifi_uses_same_authentication_flow_and_ip(self):
        _, _, _, login = self.perform(online=False)
        self.assertEqual(login.call_args.args[0], "192.0.2.20")
        self.assertFalse(login.call_args.kwargs["rotate"])

    def test_midnight_rotation_is_preserved_for_wifi(self):
        self.state["last_rotation_date"] = "2000-01-01"
        _, _, _, login = self.perform()
        self.assertTrue(login.call_args.kwargs["rotate"])
        self.assertEqual(self.state["last_rotation_date"], datetime.now().date().isoformat())

    def test_no_adapter_never_probes_or_authenticates(self):
        _, external, portal, login = self.perform(interface=False)
        external.assert_not_called()
        portal.assert_not_called()
        login.assert_not_called()

    def test_switching_adapter_invalidates_verified_account(self):
        self.state.update(active_interface="1:192.0.2.10", active_account_verified=True)
        self.perform()
        self.assertFalse(self.state["active_account_verified"])
        self.assertEqual(self.state["active_interface"], "2:192.0.2.20")

    def test_paused_maintenance_stays_paused(self):
        self.settings["maintenance_enabled"] = False
        selected, _, _, login = self.perform()
        selected.assert_not_called()
        login.assert_not_called()

    def test_check_is_read_only_when_rotation_is_not_due(self):
        _, _, _, login = self.perform(action="check", online=False)
        login.assert_not_called()

    def test_check_remains_read_only_when_rotation_is_overdue(self):
        self.state["last_rotation_date"] = "2000-01-01"
        _, _, _, login = self.perform(action="check")
        login.assert_not_called()

    def test_empty_pool_does_not_mark_online_wifi_as_authentication_failure(self):
        self.accounts.load.return_value = []
        self.state["last_rotation_date"] = "2000-01-01"
        _, _, _, login = self.perform()
        login.assert_not_called()
        self.assertEqual(self.worker._status.call_args.kwargs["kind"], "online")
        self.assertEqual(self.worker._status.call_args.kwargs["maintenance"], "等待配置账号")

    def test_diagnostics_uses_selected_mode_before_any_cycle(self):
        with mock.patch.object(core, "get_installed_edge_version", return_value="154.0.1.1"), \
             mock.patch.object(core, "get_edge_driver_version_output", return_value="154.0.1.1"), \
             mock.patch.object(core, "get_network_interface_info", return_value=self.interface) as selected, \
             mock.patch.object(core, "strict_external_net_ok", return_value=True), \
             mock.patch.object(core, "get_portal_session_state", return_value=core.PortalSessionState(True, "", "authenticated")), \
             mock.patch.object(app, "get_autostart_status", return_value={}):
            self.worker._perform("diagnostics")
        selected.assert_called_once_with(force=True, mode="wifi", interface_alias="")


if __name__ == "__main__":
    unittest.main()
