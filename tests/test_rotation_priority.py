from copy import deepcopy
from datetime import datetime
import pathlib
import sys
import threading
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import campus_keeper_app as app
from app_state import DEFAULT_SETTINGS, DEFAULT_RUNTIME_STATE


class RotationPriorityTests(unittest.TestCase):
    def setUp(self):
        self.settings = mock.Mock()
        self.settings.load.return_value = {**DEFAULT_SETTINGS, "network_interface_alias": ""}
        self.state = mock.Mock()
        self.state.load.return_value = {
            **deepcopy(DEFAULT_RUNTIME_STATE), "last_rotation_date": "2000-01-01", "active_interface": "2:192.0.2.2",
        }
        self.accounts = mock.Mock()
        self.accounts.load.return_value = [
            app.Account.create("First", "test-a", "test-only"),
            app.Account.create("Second", "test-b", "test-only"),
        ]
        self.worker = app.MaintenanceWorker(self.accounts, self.settings, self.state)

    def test_rotate_interrupts_active_reauth_and_jumps_the_queue_once(self):
        entered = threading.Event()
        rotate_done = threading.Event()
        events = []

        def perform(action):
            events.append(action)
            if action == "reauth":
                try:
                    entered.set()
                    app.core.maintenance_wait(5)
                finally:
                    events.append("reauth-cleanup")
            elif action == "rotate":
                rotate_done.set()
                self.worker.stop()

        self.worker._perform = perform
        self.worker.request("reauth")
        thread = threading.Thread(target=self.worker.run)
        thread.start()
        try:
            self.assertTrue(entered.wait(2))
            self.assertTrue(self.worker.request("diagnostics"))
            self.assertTrue(self.worker.request("rotate"))
            self.assertFalse(self.worker.request("rotate"))
            self.assertTrue(rotate_done.wait(2))
        finally:
            self.worker.stop()
            thread.join(5)
        self.assertEqual(events, ["reauth", "reauth-cleanup", "rotate"])

    def test_pending_reauth_is_removed_and_rotation_runs_first(self):
        self.assertTrue(self.worker.request("diagnostics"))
        self.assertTrue(self.worker.request("reauth"))
        self.assertTrue(self.worker.request("rotate"))
        self.assertFalse(self.worker.request("reauth"))
        self.assertEqual(list(self.worker._actions), ["rotate", "diagnostics"])

    def test_midnight_timer_wakes_at_configured_rotation_time(self):
        with mock.patch.object(app, "datetime") as clock:
            clock.now.return_value = datetime(2026, 11, 11, 23, 59, 58)
            self.assertEqual(self.worker._wait_interval(), 2.0)

    def test_daily_rotation_checks_driver_before_logging_out(self):
        for ready in (False, True):
            with self.subTest(driver_ready=ready):
                self.worker._driver_retry_at = 0
                calls = []
                core = app.core
                interface = {"alias": "Test", "kind": "wifi", "ipv4": "192.0.2.2", "interface_index": 2}
                with mock.patch.object(core, "get_network_interface_info", return_value=interface), \
                     mock.patch.object(core, "get_portal_session_state", return_value=core.PortalSessionState(True, "", "online")), \
                     mock.patch.object(core, "strict_external_net_ok", return_value=True), \
                     mock.patch.object(core.WiredBrowserProxy, "_validate_source_ip"), \
                     mock.patch.object(core, "ensure_compatible_edge_driver", side_effect=lambda: calls.append("driver") or ready), \
                     mock.patch.object(core, "logout_wired_session", side_effect=lambda ip: (calls.append("logout") or True, "ok")), \
                     mock.patch.object(core, "selenium_login_account", return_value=core.LoginResult(True, "success", "ok", True)) as login:
                    self.worker._perform("cycle")
                self.assertEqual(calls, ["driver", "logout"] if ready else ["driver"])
                if ready:
                    self.assertTrue(login.call_args.kwargs["driver_prechecked"])
                else:
                    login.assert_not_called()
                    self.state.save.assert_not_called()

    def test_rotation_uses_next_account_after_interrupted_login(self):
        accounts = self.accounts.load()
        core = app.core
        state = self.state.load()
        with mock.patch.object(core, "get_portal_session_state", return_value=core.PortalSessionState(False, "", "")), \
             mock.patch.object(core, "selenium_login_account", side_effect=[core.MaintenanceCancelled(), core.LoginResult(True, "success", "ok", True)]) as login:
            with self.assertRaises(core.MaintenanceCancelled):
                self.worker._authenticate("192.0.2.2", accounts, state, False, "reauth")
            self.worker._authenticate("192.0.2.2", accounts, state, True, "rotate")
        self.assertEqual(login.call_args.args[1], "test-b")
        self.assertEqual(state["active_account_id"], accounts[1].id)


if __name__ == "__main__":
    unittest.main()
