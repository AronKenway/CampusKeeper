"""Render the settings/dashboard without real accounts, startup tasks or network calls."""
import os
import pathlib
import sys
import tempfile
from unittest import mock

os.environ.setdefault("QT_QPA_PLATFORM", "windows" if os.name == "nt" else "offscreen")
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import campus_keeper_app as app


def main():
    output = pathlib.Path(__file__).resolve().parents[1] / "build" / "network_ui_smoke"
    output.mkdir(parents=True, exist_ok=True)
    qt = app.QApplication([])
    with tempfile.TemporaryDirectory() as root, \
         mock.patch("account_store.get_app_data_dir", return_value=root), \
         mock.patch("app_state.get_app_data_dir", return_value=root), \
         mock.patch.object(app.MaintenanceWorker, "start"), \
         mock.patch.object(app.MainWindow, "ensure_startup_task"), \
         mock.patch.object(app.MainWindow, "refresh_log"), \
         mock.patch.object(app, "set_autostart") as autostart, \
         mock.patch.object(app.QMessageBox, "information"):
        store = app.SettingsStore()
        store.save({"autostart": False})
        window = app.MainWindow()
        window.show()
        window.nav.setCurrentRow(3)
        window.network_mode_combo.setCurrentIndex(window.network_mode_combo.findData("wifi"))
        window.save_settings()
        saved = store.load()
        assert saved["network_mode"] == "wifi"
        assert saved["autostart"] is False
        autostart.assert_not_called()
        window.load_settings()
        assert window.network_mode_combo.currentData() == "wifi"
        for width, height in ((900, 620), (1040, 700)):
            window.resize(width, height)
            qt.processEvents()
            assert window.network_mode_combo.width() > 220
            assert window.network_mode_combo.geometry().bottom() < window.network_mode_combo.parentWidget().height()
            assert window.grab().save(str(output / f"settings_{width}.png"))
        window.nav.setCurrentRow(0)
        window.update_status({
            "kind": "online", "headline": "WiFi 网络正常", "message": "门户存在已认证会话",
            "adapter": "WLAN 2 (WiFi)", "ipv4": "192.0.2.20", "external": "正常",
            "portal": "已认证", "account": "已认证，账号未知", "next_rotation": "每天 00:00",
            "last_result": "-", "maintenance": "运行中",
        })
        qt.processEvents()
        assert window.grab().save(str(output / "dashboard.png"))
        window.account_store.add(app.Account.create("Test", "test-user", "test-only"))
        buttons = {button.text(): button for button in window.pages.currentWidget().findChildren(app.QPushButton)}
        buttons["重新认证"].click()
        assert "已受理" in window.statusBar().currentMessage()
        with mock.patch.object(app.QMessageBox, "question", return_value=app.QMessageBox.StandardButton.Yes):
            buttons["立即轮替"].click()
        assert "轮替已受理" in window.statusBar().currentMessage()
        assert window.worker._actions[0] == "rotate" and "reauth" not in window.worker._actions
        window.update_action_state("rotate", "running")
        assert "正在执行" in window.statusBar().currentMessage()
        window.update_action_state("rotate", "finished")
        assert "已结束" in window.statusBar().currentMessage()
        window.nav.setCurrentRow(5)
        guid = "12345678-1234-5678-90ab-1234567890ab"
        page = window.wifi_page
        page.apply_scan({"interfaces": [{"guid": guid, "description": "WiFi 6 Test Adapter", "networks": [
            {"ssid": "Example WiFi", "ssid_hex": b"Example WiFi".hex(), "security": "wpa2", "profile": "", "signal": 80},
            {"ssid": "Saved WiFi", "ssid_hex": b"Saved WiFi".hex(), "security": "wpa2", "profile": "Saved Profile", "signal": 50},
        ]}]})
        assert page.security.currentData() == "wpa2"
        page.password.setText("test-password")
        request = page.request_value()
        assert request.ssid == "Example WiFi" and request.password == "test-password"
        assert not request.portal_auth
        page.ssid.setCurrentIndex(1)
        assert page.security.currentData() == "saved" and not page.password.text()
        assert page.request_value().profile == "Saved Profile"
        page.ssid.setEditText("Manual WiFi")
        assert page.security.currentData() == "wpa2"
        page.password.setText("test-password")
        assert page.request_value().ssid_hex == ""
        page.password.clear()
        page.ssid.setCurrentIndex(0)
        page.status.setText("扫描完成")
        for width, height in ((900, 620), (1040, 700)):
            window.resize(width, height)
            qt.processEvents()
            assert page.connect_button.mapTo(page, page.connect_button.rect().bottomRight()).y() < page.height()
            assert page.ssid.width() > 220
            assert window.grab().save(str(output / f"wifi_{width}.png"))
        window.tray.hide()
        window.hide()
        window.worker.stop()
    print("UI_SMOKE_OK: settings save/reload, autostart preserved, screenshots at", output)


if __name__ == "__main__":
    main()
