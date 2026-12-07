"""Tests for CampusKeeper 2.4.0 bug fixes, smart rotation engine, and privacy/DoH guard."""

from copy import deepcopy
from datetime import datetime, timedelta
import os
import pathlib
import sys
import tempfile
import threading
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import campus_keeper as core
import campus_keeper_app as app
import privacy_guard
import rotation_engine
from account_store import Account
from app_state import DEFAULT_RUNTIME_STATE, DEFAULT_SETTINGS


class ButtonAndPortalFixTests(unittest.TestCase):
    def test_first_interactable_element_allows_buttons_only_when_requested(self):
        submit_btn = mock.Mock()
        submit_btn.is_displayed.return_value = True
        submit_btn.is_enabled.return_value = True
        submit_btn.get_attribute.side_effect = lambda name: {"type": "submit"}.get(name, "")

        driver = mock.Mock()
        driver.find_elements.return_value = [submit_btn]

        # Text input search must still skip submit buttons
        self.assertIsNone(
            core.first_interactable_element(driver, [("css selector", "input")], wait_seconds=0.05, allow_buttons=False)
        )
        # Button search must now match submit buttons immediately!
        found = core.first_interactable_element(driver, [("css selector", "button")], wait_seconds=0.5, allow_buttons=True)
        self.assertIs(found, submit_btn)

    def test_extracts_and_matches_drcom_portal_uid(self):
        html = "<title>注销页</title><script>uid='S20260000001@cmcc';v4ip='192.0.2.50';</script>"
        uid = core.extract_portal_uid(html)
        self.assertEqual(uid, "S20260000001@cmcc")
        self.assertTrue(core.portal_uid_matches(uid, "S20260000001"))
        self.assertTrue(core.portal_uid_matches(uid, "s20260000001@cmcc"))
        self.assertFalse(core.portal_uid_matches(uid, "S99999999999"))

    def test_proxy_whitelist_blocks_non_portal_https_telemetry(self):
        handler = object.__new__(core.BoundHTTPProxyHandler)
        handler.server = mock.Mock(
            source_ip="192.0.2.3",
            closing=threading.Event(),
            allowed_hosts=frozenset({"10.4.66.2"}),
        )
        handler.path = "edge.microsoft.com:443"
        handler.connection = mock.Mock()
        handler.send_error = mock.Mock()
        handler.send_response = mock.Mock()

        with mock.patch.object(core.socket, "socket") as sock_factory:
            handler.do_CONNECT()

        sock_factory.assert_not_called()
        handler.send_error.assert_called_once_with(403, "Blocked non-portal host")
        handler.send_response.assert_not_called()

    def test_external_probes_contain_no_https_redirect_traps(self):
        urls = [entry[0] for entry in core.EXTERNAL_PROBES]
        self.assertGreaterEqual(len(urls), 4)
        for bad in ("baidu.com", "163.com"):
            self.assertFalse(any(bad in u for u in urls))

    def test_oversized_log_is_trimmed_safely(self):
        with tempfile.TemporaryDirectory() as root:
            old_log = core.LOG_PATH
            old_mark = core.LOG_DATE_MARK_PATH
            old_max = core.MAX_LOG_BYTES
            old_keep = core.LOG_TRIM_KEEP_BYTES
            try:
                core.LOG_PATH = os.path.join(root, "campus_keeper.log")
                core.LOG_DATE_MARK_PATH = os.path.join(root, "log_date.txt")
                core.MAX_LOG_BYTES = 1024
                core.LOG_TRIM_KEEP_BYTES = 256
                with open(core.LOG_DATE_MARK_PATH, "w", encoding="utf-8") as f:
                    f.write(core.today_str())
                with open(core.LOG_PATH, "w", encoding="utf-8") as f:
                    for i in range(100):
                        f.write(f"line-{i:04d}-" + ("x" * 30) + "\n")
                core.maybe_reset_log_for_new_day()
                self.assertLessEqual(os.path.getsize(core.LOG_PATH), 512)
            finally:
                core._close_logger_handlers()
                core.LOG_PATH = old_log
                core.LOG_DATE_MARK_PATH = old_mark
                core.MAX_LOG_BYTES = old_max
                core.LOG_TRIM_KEEP_BYTES = old_keep


class SmartRotationAndRetryTests(unittest.TestCase):
    def setUp(self):
        self.accounts = [
            Account.create("A", "u1", "p1"),
            Account.create("B", "u2", "p2"),
            Account.create("C", "u3", "p3"),
        ]

    def test_daily_window_plans_within_window_and_manual_rotate_preserves_daily(self):
        settings = {**DEFAULT_SETTINGS, "rotation_mode": "daily_window", "rotation_time": "00:00", "rotation_window_minutes": 120}
        state = deepcopy(DEFAULT_RUNTIME_STATE)
        state["last_rotation_date"] = "2026-12-01"
        now = datetime(2026, 12, 2, 0, 1, 0)

        due, mutated = rotation_engine.is_rotation_due(settings, state, now)
        self.assertTrue(mutated)
        planned = datetime.fromisoformat(state["planned_rotation_at"])
        self.assertGreaterEqual(planned, datetime(2026, 12, 2, 0, 0, 0))
        self.assertLessEqual(planned, datetime(2026, 12, 2, 2, 0, 0))

        # Manual rotation must NOT swallow today's scheduled daily rotation
        rotation_engine.record_rotation_completed(settings, state, now, scheduled=False)
        self.assertEqual(state["last_rotation_date"], "2026-12-01")

        # Scheduled rotation marks today complete
        rotation_engine.record_rotation_completed(settings, state, planned, scheduled=True)
        self.assertEqual(state["last_rotation_date"], "2026-12-02")
        due_after, _ = rotation_engine.is_rotation_due(settings, state, planned + timedelta(minutes=1))
        self.assertFalse(due_after)

    def test_interval_mode_schedules_with_jitter_and_resets_on_rotation(self):
        settings = {**DEFAULT_SETTINGS, "rotation_mode": "interval", "rotation_interval_hours": 6, "rotation_jitter_minutes": 30}
        state = deepcopy(DEFAULT_RUNTIME_STATE)
        now = datetime(2026, 12, 2, 10, 0, 0)

        due, mutated = rotation_engine.is_rotation_due(settings, state, now)
        self.assertFalse(due)
        self.assertTrue(mutated)
        target = datetime.fromisoformat(state["next_rotation_at"])
        self.assertGreaterEqual(target, now + timedelta(hours=5, minutes=30))
        self.assertLessEqual(target, now + timedelta(hours=6, minutes=30))

        due_later, _ = rotation_engine.is_rotation_due(settings, state, target + timedelta(seconds=1))
        self.assertTrue(due_later)

    def test_lru_and_shuffle_avoid_active_account_and_never_drop_cooled(self):
        results = {
            self.accounts[0].id: {"use_count": 5, "last_used": "2026-12-02 10:00:00"},
            self.accounts[1].id: {"use_count": 3, "last_used": "2026-12-02 09:00:00"},
            self.accounts[2].id: {"use_count": 1, "last_used": "2026-12-01 08:00:00"},
        }
        ordered_lru = rotation_engine.order_candidates(
            self.accounts, self.accounts[0].id, rotate=True, strategy="lru", account_results=results
        )
        # C has lowest use_count, B second, active A last
        self.assertEqual([a.id for a in ordered_lru], [self.accounts[2].id, self.accounts[1].id, self.accounts[0].id])

        # Shuffle never puts active_id first
        for _ in range(15):
            ordered_shuf = rotation_engine.order_candidates(
                self.accounts, self.accounts[0].id, rotate=True, strategy="shuffle"
            )
            self.assertNotEqual(ordered_shuf[0].id, self.accounts[0].id)
            self.assertEqual(ordered_shuf[-1].id, self.accounts[0].id)

        # Never-give-up: even if ALL accounts are cooled, all 3 are returned sorted by earliest expiry
        health = rotation_engine.AccountHealthTracker()
        health.record_account_failure(self.accounts[0].id, "capacity", 100.0)  # +300s
        health.record_account_failure(self.accounts[1].id, "timeout", 100.0)   # +60s
        health.record_account_failure(self.accounts[2].id, "capacity", 100.0)  # +300s
        ordered_cooled = rotation_engine.order_candidates(
            self.accounts, self.accounts[0].id, rotate=False, health=health, now_mono=110.0
        )
        self.assertEqual(len(ordered_cooled), 3)
        self.assertEqual(ordered_cooled[0].id, self.accounts[1].id)

    def test_round_backoff_is_gentle_and_capped_at_two_minutes(self):
        health = rotation_engine.AccountHealthTracker()
        delays = [health.record_round_failure(100.0 * i) for i in range(1, 8)]
        self.assertEqual(delays, [25.0, 45.0, 75.0, 120.0, 120.0, 120.0, 120.0])
        health.reset_round_backoff()
        self.assertEqual(health.round_retry_remaining(999.0), 0.0)

    def test_debounce_prevents_kicking_online_session_on_single_transient_blip(self):
        settings = {**DEFAULT_SETTINGS, "network_mode": "wifi", "network_interface_alias": ""}
        state = {**deepcopy(DEFAULT_RUNTIME_STATE), "last_rotation_date": datetime.now().date().isoformat()}
        s_store = mock.Mock()
        s_store.load.side_effect = lambda: settings.copy()
        st_store = mock.Mock()
        st_store.load.side_effect = lambda: deepcopy(state)
        st_store.save.side_effect = lambda v: state.update(deepcopy(v))
        a_store = mock.Mock()
        a_store.load.return_value = self.accounts

        worker = app.MaintenanceWorker(a_store, s_store, st_store)
        worker._offline_debounce_seconds = 0.01
        worker._status = mock.Mock()
        iface = {"alias": "WLAN 2", "kind": "wifi", "ipv4": "192.0.2.20", "interface_index": 2}

        with mock.patch.object(core, "get_network_interface_info", return_value=iface), \
             mock.patch.object(core, "get_portal_session_state", return_value=core.PortalSessionState(True, "注销页", "门户存在已认证会话", "u1@cmcc")), \
             mock.patch.object(core, "strict_external_net_ok", side_effect=[False, True]), \
             mock.patch.object(worker, "_authenticate") as auth:
            worker._perform("cycle")

        auth.assert_not_called()
        self.assertEqual(worker._status.call_args.kwargs["kind"], "online")
        self.assertEqual(state["active_account_id"], self.accounts[0].id)
        self.assertTrue(state["active_account_verified"])

    def test_existing_session_recovery_stops_looping_and_verifies_account(self):
        settings = {**DEFAULT_SETTINGS}
        state = deepcopy(DEFAULT_RUNTIME_STATE)
        s_store = mock.Mock()
        s_store.load.return_value = settings
        st_store = mock.Mock()
        st_store.load.side_effect = lambda: deepcopy(state)
        st_store.save.side_effect = lambda v: state.update(deepcopy(v))
        a_store = mock.Mock()
        a_store.load.return_value = self.accounts

        worker = app.MaintenanceWorker(a_store, s_store, st_store)
        worker._status = mock.Mock()

        with mock.patch.object(core, "get_portal_session_state", side_effect=[
            core.PortalSessionState(False, "登录页", "wait"),
            core.PortalSessionState(True, "注销页", "online", "u1@cmcc"),
        ]), \
             mock.patch.object(core, "selenium_login_account", side_effect=[
                 core.LoginResult(False, "login_failed", "页面提交完成，但当前网卡外网未恢复", False),
                 core.LoginResult(True, "existing_session", "门户已经存在认证会话", False),
             ]) as login, \
             mock.patch.object(core, "strict_external_net_ok", return_value=True):
            ok, _ = worker._authenticate("192.0.2.20", self.accounts, state, False, "reauth")

        self.assertTrue(ok)
        self.assertEqual(login.call_count, 2)  # Did NOT loop to 3rd account!
        self.assertEqual(state["active_account_id"], self.accounts[0].id)
        self.assertTrue(state["active_account_verified"])


class PrivacyGuardTests(unittest.TestCase):
    def test_detects_campus_cleartext_dns_vs_doh_protected(self):
        adapter_campus = {"guid": "11111111-1111-1111-1111-111111111111", "dns_servers": ["10.252.0.6", "10.252.0.101"]}
        with mock.patch.object(privacy_guard, "read_interface_doh_settings", return_value={}):
            report = privacy_guard.inspect_adapter_dns_privacy(adapter_campus)
        self.assertEqual(report["status"], "risk")
        self.assertTrue(report["campus_cleartext_dns"])
        self.assertFalse(report["doh_enabled"])

        adapter_doh = {"guid": "11111111-1111-1111-1111-111111111111", "dns_servers": ["223.5.5.5", "223.6.6.6"]}
        with mock.patch.object(
            privacy_guard,
            "read_interface_doh_settings",
            return_value={"223.5.5.5": {"enabled": True}, "223.6.6.6": {"enabled": True}},
        ), mock.patch.object(privacy_guard, "read_global_doh_templates", return_value={}):
            report_ok = privacy_guard.inspect_adapter_dns_privacy(adapter_doh)
        self.assertEqual(report_ok["status"], "protected")
        self.assertTrue(report_ok["doh_enabled"])

        # Windows 11 global AutoUpgrade (Flags & 0x8) in DohWellKnownServers must also report protected!
        with mock.patch.object(privacy_guard, "read_interface_doh_settings", return_value={}), \
             mock.patch.object(
                 privacy_guard,
                 "read_global_doh_templates",
                 return_value={
                     "223.5.5.5": {"template": "https://dns.alidns.com/dns-query", "flags": 8, "auto_upgrade": True},
                     "223.6.6.6": {"template": "https://dns.alidns.com/dns-query", "flags": 8, "auto_upgrade": True},
                 },
             ):
            report_global = privacy_guard.inspect_adapter_dns_privacy(adapter_doh)
        self.assertEqual(report_global["status"], "protected")
        self.assertTrue(report_global["doh_enabled"])

    def test_builds_valid_doh_and_dhcp_scripts(self):
        script = privacy_guard.build_apply_doh_script(11, "alidns")
        self.assertIn("-InterfaceIndex 11", script)
        self.assertIn("223.5.5.5", script)
        self.assertIn("https://dns.alidns.com/dns-query", script)
        self.assertIn("-AllowFallbackToUdp $false", script)
        # Must gracefully guard Add-DnsClientDohServerAddress and fall back on Windows 10
        self.assertIn("Get-Command Add-DnsClientDohServerAddress", script)
        self.assertIn("netsh.exe dns add encryption", script)
        self.assertIn("OK:WIN10_PUBLIC_DNS_ONLY", script)

        reset_script = privacy_guard.build_reset_dhcp_dns_script(11)
        self.assertIn("-ResetServerAddresses", reset_script)

    def test_windows_10_dns_audit_reports_browser_doh_guidance(self):
        adapter_pub = {"guid": "11111111-1111-1111-1111-111111111111", "dns_servers": ["223.5.5.5", "223.6.6.6"]}
        with mock.patch.object(privacy_guard, "windows_supports_native_doh", return_value=False), \
             mock.patch.object(privacy_guard, "read_interface_doh_settings", return_value={}), \
             mock.patch.object(privacy_guard, "read_global_doh_templates", return_value={}):
            report = privacy_guard.inspect_adapter_dns_privacy(adapter_pub)
        self.assertEqual(report["status"], "partial")
        self.assertIn("Windows 10", report["summary"])
        self.assertIn("Edge/Chrome", report["recommendation"])

    def test_fake_ip_detection(self):
        self.assertTrue(privacy_guard.is_fake_ip("198.18.0.62"))
        self.assertTrue(privacy_guard.is_fake_ip("198.19.255.1"))
        self.assertFalse(privacy_guard.is_fake_ip("192.168.1.100"))
        self.assertFalse(privacy_guard.is_fake_ip("223.5.5.5"))


if __name__ == "__main__":
    unittest.main()
