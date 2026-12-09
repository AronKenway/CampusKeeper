import os
import secrets
import sys
import threading
import time
import urllib.parse
from collections import deque
from datetime import datetime, timedelta

from PySide6.QtCore import QLockFile, QSize, Qt, QThread, QTime, QTimer, QUrl, Signal
from PySide6.QtGui import QAction, QColor, QDesktopServices, QFont, QIcon, QPainter, QPixmap
from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QDialogButtonBox,
    QFormLayout,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSpinBox,
    QStackedWidget,
    QSystemTrayIcon,
    QTableWidget,
    QTableWidgetItem,
    QTimeEdit,
    QVBoxLayout,
    QWidget,
)

import campus_keeper as core
import doh_proxy
import lan_coordinator
import privacy_guard
import rotation_engine
import updater
from account_store import Account, AccountStore, get_app_data_dir
from app_state import RuntimeStateStore, SettingsStore, mask_username, next_enabled_account
from windows_startup import get_autostart_status, set_autostart
from wifi_manager import NativeWifi, WifiError
from wifi_page import WifiPage


APP_VERSION = "2.7.3"
ACTION_LABELS = {
    "rotate": "立即轮替", "reauth": "重新认证", "check": "立即检查",
    "diagnostics": "隐私与诊断", "update_driver": "检查并更新驱动",
}
NETWORK_MODES = {
    "auto": "自动选择（有线优先）",
    "wired": "仅有线",
    "wifi": "仅 WiFi",
}
STATUS_COLORS = {
    "online": "#178447",
    "working": "#b26a00",
    "error": "#c43838",
    "paused": "#6b7280",
    "offline": "#6b7280",
}


def create_status_icon(color: str, size: int = 32) -> QIcon:
    pixmap = QPixmap(size, size)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setPen(QColor("#ffffff"))
    painter.setBrush(QColor(color))
    painter.drawEllipse(4, 4, size - 8, size - 8)
    painter.end()
    return QIcon(pixmap)


class AccountDialog(QDialog):
    def __init__(self, parent=None, account: Account = None, default_alias: str = ""):
        super().__init__(parent)
        self.account = account
        self.setWindowTitle("编辑账号" if account else "添加账号")
        self.setMinimumWidth(430)

        self.alias_edit = QLineEdit(account.alias if account else default_alias)
        self.username_edit = QLineEdit(account.username if account else "")
        self.password_edit = QLineEdit(account.password if account else "")
        self.password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.operator_text_edit = QLineEdit(account.operator_text if account else "中国移动")
        self.operator_hint_edit = QLineEdit(account.operator_value_hint if account else "cmcc")
        self.enabled_check = QCheckBox("参与自动轮替")
        self.enabled_check.setChecked(account.enabled if account else True)
        self.show_password_check = QCheckBox("显示密码")
        self.show_password_check.toggled.connect(
            lambda checked: self.password_edit.setEchoMode(
                QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password
            )
        )

        form = QFormLayout()
        form.setSpacing(12)
        form.addRow("账号别名", self.alias_edit)
        form.addRow("登录账号", self.username_edit)
        form.addRow("登录密码", self.password_edit)
        form.addRow("", self.show_password_check)
        form.addRow("运营商文字", self.operator_text_edit)
        form.addRow("运营商值提示", self.operator_hint_edit)
        form.addRow("", self.enabled_check)

        buttons = QDialogButtonBox(
            QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel
        )
        buttons.accepted.connect(self.validate_and_accept)
        buttons.rejected.connect(self.reject)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.addLayout(form)
        layout.addSpacing(8)
        layout.addWidget(buttons)

    def validate_and_accept(self):
        if not self.alias_edit.text().strip():
            QMessageBox.warning(self, "账号别名", "请输入便于识别的账号别名。")
            return
        if not self.username_edit.text().strip() or not self.password_edit.text():
            QMessageBox.warning(self, "账号信息", "登录账号和密码不能为空。")
            return
        self.accept()

    def value(self) -> Account:
        if self.account:
            return Account(
                id=self.account.id,
                alias=self.alias_edit.text().strip(),
                username=self.username_edit.text().strip(),
                password=self.password_edit.text(),
                operator_text=self.operator_text_edit.text().strip() or "中国移动",
                operator_value_hint=self.operator_hint_edit.text().strip() or "cmcc",
                enabled=self.enabled_check.isChecked(),
                created_at=self.account.created_at,
            )
        return Account.create(
            alias=self.alias_edit.text(),
            username=self.username_edit.text(),
            password=self.password_edit.text(),
            operator_text=self.operator_text_edit.text(),
            operator_value_hint=self.operator_hint_edit.text(),
            enabled=self.enabled_check.isChecked(),
        )


class MaintenanceWorker(QThread):
    status_changed = Signal(dict)
    diagnostics_ready = Signal(dict)
    operation_finished = Signal(str, bool)
    accounts_changed = Signal()
    wifi_scanned = Signal(dict)
    wifi_finished = Signal(dict)
    action_state = Signal(str, str)
    doh_finished = Signal(bool, str)

    def __init__(self, account_store, settings_store, state_store, parent=None):
        super().__init__(parent)
        self.account_store = account_store
        self.settings_store = settings_store
        self.state_store = state_store
        self._stop_event = threading.Event()
        self._wake_event = threading.Event()
        self._actions = deque()
        self._action_lock = threading.Lock()
        self._active_action = None
        self._active_cancel = None
        self._rotating = False
        self._interrupted_account_id = ""
        self._next_rotation_retry = None
        self._driver_retry_at = 0.0
        self._next_wifi_retry = 0.0
        self._health = rotation_engine.AccountHealthTracker()
        self._consecutive_online_cycles = 0
        self._idle_defer_started_at = None
        self._last_traffic_sample = None
        self._offline_debounce_seconds = 1.5
        self._rng = secrets.SystemRandom()
        self.lan_coop = lan_coordinator.LanCoordinator(app_version=APP_VERSION)
        self.local_doh = doh_proxy.LocalDohProxy()

    def request_doh(self, preset_key: str | None, *, use_local_engine: bool = False, strict: bool = False):
        with self._action_lock:
            if self._stop_event.is_set():
                return
            action = (
                ("apply_doh", {"preset": preset_key, "local_engine": bool(use_local_engine), "strict": bool(strict)})
                if preset_key
                else ("reset_dns", None)
            )
            self._actions.append(action)
            self._wake_event.set()

    def request(self, action: str) -> bool:
        with self._action_lock:
            if (self._stop_event.is_set() or (action != "cycle" and action == self._active_action)
                    or action in self._actions or (action == "rotate" and self._rotating)):
                return False
            if action == "rotate":
                # A pending reauthentication is redundant once rotation is requested.
                if "reauth" in self._actions:
                    self._actions.remove("reauth")
                self._actions.appendleft(action)
                if self._active_action in {"cycle", "reauth", "check", "diagnostics", "update_driver"}:
                    self._active_cancel.set()
            else:
                if action == "reauth" and (self._active_action == "rotate" or "rotate" in self._actions):
                    return False
                self._actions.append(action)
            self._wake_event.set()
            return True

    def request_wifi(self, request):
        with self._action_lock:
            if self._stop_event.is_set():
                request.password = ""
                return
            self._actions.append(("wifi_connect", request))
            self._wake_event.set()

    def stop(self):
        with self._action_lock:
            self._stop_event.set()
            self._wake_event.set()
            if self._active_cancel is not None:
                self._active_cancel.set()
            for action in self._actions:
                if isinstance(action, tuple) and action[0] == "wifi_connect":
                    action[1].password = ""
            self._actions.clear()
        self.lan_coop.stop()
        self.local_doh.stop()

    def _ensure_local_doh_state(self):
        try:
            settings = self.settings_store.load()
            if settings.get("local_doh_enabled", False):
                self.local_doh.set_preset(settings.get("local_doh_preset", "alidns"))
                if not self.local_doh.is_running:
                    ok, msg = self.local_doh.start()
                    if not ok:
                        core.logger.warning("启动内置 DoH 加密引擎失败：%s", msg)
            elif self.local_doh.is_running:
                self.local_doh.stop()
        except Exception as exc:
            core.logger.warning("检查内置 DoH 引擎状态异常：%s", exc)

    def run(self):
        self.lan_coop.start()
        self._ensure_local_doh_state()
        try:
            while True:
                with self._action_lock:
                    if self._stop_event.is_set():
                        return
                    self._wake_event.clear()
                    action = self._actions.popleft() if self._actions else "cycle"
                    cancel = self._active_cancel = threading.Event()
                    self._active_action = action if isinstance(action, str) else action[0]

                report = isinstance(action, str) and action in ACTION_LABELS
                outcome = "finished"
                if report:
                    self.action_state.emit(action, "running")
                try:
                    with core.interruptible_maintenance(cancel):
                        core.maintenance_checkpoint()
                        self._perform(action)
                except core.MaintenanceCancelled:
                    outcome = "cancelled"
                    core.logger.info("当前操作已让出，正在切换维护任务。")
                except Exception as exc:
                    outcome = "failed"
                    core.logger.exception("客户端维护线程异常：%s", exc)
                    self.status_changed.emit(
                        {
                            "kind": "error",
                            "headline": "自动维护发生异常",
                            "message": str(exc),
                        }
                    )

                finally:
                    with self._action_lock:
                        self._active_action = self._active_cancel = None
                        self._rotating = False
                        pending = bool(self._actions)
                    if report:
                        self.action_state.emit(action, outcome)

                if pending:
                    continue
                timeout = self._wait_interval()
                self._wake_event.wait(timeout)
        finally:
            self.lan_coop.stop()
            self.local_doh.stop()

    def _wait_interval(self):
        settings = self.settings_store.load()
        interval = max(10, int(settings.get("check_interval", 20)))
        if not settings.get("maintenance_enabled", True):
            return interval

        now = datetime.now()
        state = self.state_store.load()
        until_rotation = rotation_engine.seconds_until_next_rotation(settings, state, now)

        retry_remaining = self._health.round_retry_remaining(time.monotonic())
        if retry_remaining > 0:
            return min(max(1.0, retry_remaining), until_rotation)

        effective_interval = float(interval)
        if settings.get("adaptive_probe", True) and self._consecutive_online_cycles >= 3:
            # Gently stretch & jitter probe interval when stably online to reduce robotic traffic pattern.
            target = min(120.0, effective_interval * 1.8)
            effective_interval = target * self._rng.uniform(0.85, 1.15)

        return min(effective_interval, until_rotation)

    def _status(self, **values):
        base = {
            "kind": "working",
            "headline": "正在检查",
            "message": "",
            "adapter": "未检测",
            "ipv4": "-",
            "external": "检测中",
            "portal": "检测中",
            "account": "未确认",
            "next_rotation": "-",
            "lan_role": "-",
            "last_result": "-",
            "maintenance": "运行中",
        }
        base.update(values)
        self.status_changed.emit(base)

    def _load_accounts(self):
        try:
            return self.account_store.load()
        except Exception as exc:
            self._status(
                kind="error",
                headline="账号池无法读取",
                message=str(exc),
                maintenance="故障",
            )
            return None

    @staticmethod
    def _rotation_clock(settings):
        return rotation_engine.parse_clock(settings.get("rotation_time", "00:00"))

    def _rotation_due(self, settings: dict, state: dict, now: datetime) -> bool:
        due, mutated = rotation_engine.is_rotation_due(settings, state, now)
        if mutated:
            self.state_store.save(state)
        return due

    def _account_label(self, state: dict, accounts: list[Account]) -> str:
        active_id = state.get("active_account_id") or ""
        account = next((item for item in accounts if item.id == active_id), None)
        if account and state.get("active_account_verified"):
            return account.alias
        return "已认证，账号未知"

    def _record_account_result(self, state: dict, account: Account, result, settings: dict | None = None):
        results = state.setdefault("account_results", {})
        previous = results.get(account.id, {})
        failure_count = 0 if result.success else int(previous.get("failure_count", 0)) + 1
        use_count = int(previous.get("use_count", 0)) + (1 if (result.success and result.verified_account) else 0)
        privacy_log = bool((settings or {}).get("privacy_log_mode", False))
        stamp = datetime.now().strftime("%Y-%m-%d" if privacy_log else "%Y-%m-%d %H:%M:%S")
        results[account.id] = {
            "last_used": stamp,
            "last_result": result.message,
            "category": result.category,
            "failure_count": failure_count,
            "use_count": use_count,
        }

    def _ordered_accounts(self, accounts, active_id: str, rotate: bool, settings: dict | None = None, state: dict | None = None):
        cfg = settings or self.settings_store.load()
        strategy = cfg.get("rotation_strategy", "sequential")
        account_results = (state or {}).get("account_results", {})
        return rotation_engine.order_candidates(
            accounts,
            active_id,
            rotate,
            strategy=strategy,
            account_results=account_results,
            health=self._health,
            now_mono=time.monotonic(),
        )

    def _is_adapter_busy_for_rotation(self, interface_index: int, settings: dict, now: datetime) -> tuple[bool, datetime | None]:
        """Defer scheduled rotation briefly if active traffic exceeds idle_threshold_kbps."""
        if not settings.get("idle_rotation_enabled", False):
            self._idle_defer_started_at = None
            return False, None

        max_defer = timedelta(minutes=max(5, int(settings.get("idle_max_defer_minutes", 30))))
        if self._idle_defer_started_at is None:
            self._idle_defer_started_at = now
        deadline = self._idle_defer_started_at + max_defer
        if now >= deadline:
            core.logger.info("智能空闲等待已达上限，执行计划轮替。")
            self._idle_defer_started_at = None
            return False, None

        sample = privacy_guard.get_adapter_octets(interface_index)
        now_mono = time.monotonic()
        if sample is None:
            self._idle_defer_started_at = None
            return False, None

        total_bytes = sample[0] + sample[1]
        prev = self._last_traffic_sample
        self._last_traffic_sample = (interface_index, now_mono, total_bytes)
        if prev is None or prev[0] != interface_index or now_mono <= prev[1]:
            return True, deadline

        elapsed = max(0.5, now_mono - prev[1])
        kbps = max(0.0, (total_bytes - prev[2]) / elapsed / 1024.0)
        threshold = float(settings.get("idle_threshold_kbps", 64))
        if kbps > threshold:
            core.logger.info("当前网卡实时流量 %.1f KB/s > %.0f KB/s，暂缓轮替等待空闲。", kbps, threshold)
            return True, deadline

        self._idle_defer_started_at = None
        return False, None

    def _authenticate(
        self,
        source_ip,
        accounts,
        state,
        rotate: bool,
        reason: str,
        *,
        settings: dict | None = None,
        interface_index: int | None = None,
        dns_servers: list[str] | None = None,
    ):
        cfg = settings or self.settings_store.load()
        previous_id = state.get("active_account_id") or ""
        if rotate and self._interrupted_account_id:
            previous_id = self._interrupted_account_id
        self._interrupted_account_id = ""
        candidates = self._ordered_accounts(
            accounts,
            previous_id,
            rotate,
            settings=cfg,
            state=state,
        )
        if not candidates:
            return False, "没有启用的账号"

        portal = core.get_portal_session_state(source_ip)
        if portal.authenticated is True:
            self._status(
                kind="working",
                headline="正在注销旧会话",
                message=reason,
                portal="已认证，正在注销",
                external="检测中",
                maintenance="轮替中",
            )
            logged_out, message = core.logout_wired_session(source_ip)
            if not logged_out:
                self.operation_finished.emit(message, False)
                return False, message
        elif portal.authenticated is None and core.strict_external_net_ok(source_ip):
            message = "门户状态无法确认，为避免误踢在线会话，本次未强制轮替"
            self.operation_finished.emit(message, False)
            return False, message

        last_submitted_account = None
        for account in candidates:
            core.maintenance_checkpoint()
            self._status(
                kind="working",
                headline=f"正在使用 {account.alias} 认证",
                message=reason,
                adapter="当前维护网卡",
                ipv4=source_ip,
                external="未恢复",
                portal="正在登录",
                account=account.alias,
                maintenance="认证中",
            )
            try:
                result = core.selenium_login_account(
                    source_ip,
                    account.username,
                    account.password,
                    account.operator_text,
                    account.operator_value_hint,
                    driver_prechecked=True,
                    interface_index=interface_index,
                    dns_servers=dns_servers,
                )
            except core.MaintenanceCancelled:
                self._interrupted_account_id = account.id
                raise
            self._record_account_result(state, account, result, cfg)

            if result.success and result.verified_account:
                self._health.record_account_success(account.id)
                state["active_account_id"] = account.id
                state["active_account_verified"] = True
                self.state_store.save(state)
                self.accounts_changed.emit()
                self.operation_finished.emit(f"{account.alias}：{result.message}", True)
                return True, result.message

            # Handle existing_session cleanly: previous attempt or external login already succeeded!
            if result.category == "existing_session":
                post_portal = core.get_portal_session_state(source_ip)
                matched = next(
                    (item for item in accounts if core.portal_uid_matches(post_portal.username, item.username)),
                    last_submitted_account,
                )
                if core.strict_external_net_ok(source_ip):
                    if matched is not None:
                        self._health.record_account_success(matched.id)
                        state["active_account_id"] = matched.id
                        state["active_account_verified"] = True
                        self.state_store.save(state)
                        self.accounts_changed.emit()
                        msg = f"{matched.alias}：会话已建立且外网正常"
                        self.operation_finished.emit(msg, True)
                        return True, msg
                    self._health.reset_round_backoff()
                    self.state_store.save(state)
                    self.operation_finished.emit("门户会话已恢复且外网正常", True)
                    return True, "门户会话已恢复且外网正常"
                # Existing session is stale/broken; break out instead of hammering remaining accounts.
                break

            last_submitted_account = account
            self._health.record_account_failure(account.id, result.category, time.monotonic())

            if result.category in ("invalid_account", "suspended"):
                account.enabled = False
                self.account_store.update(account)
                core.logger.warning("账号别名 %s 已因明确认证失败自动停用。", account.alias)
                self.accounts_changed.emit()

            self.state_store.save(state)
            if result.category in ("driver_error", "network_binding_error", "browser_error"):
                self.operation_finished.emit(result.message, False)
                return False, result.message

        message = "本机号池中的启用账号暂未能恢复网络，将自动持续重试"
        self.operation_finished.emit(message, False)
        return False, message

    def _scan_wifi(self):
        try:
            with NativeWifi() as wifi:
                result = wifi.scan(self._stop_event)
        except Exception as exc:
            result = {"interfaces": [], "error": str(exc)}
        self.wifi_scanned.emit(result)

    def _connect_wifi(self, request):
        target = self.settings_store.load().get("wifi_target", {})
        try:
            with NativeWifi() as wifi:
                new_target = wifi.save(request)
                request.password = ""
                settings = self.settings_store.load()
                settings.update(wifi_target=new_target, network_mode="wifi", network_interface_alias="")
                self.settings_store.save(settings)
                target = new_target
                self._next_wifi_retry = time.monotonic() + 60
                connected = wifi.ensure_connected(target, self._stop_event)
                if not connected:
                    raise WifiError("连接已取消，WiFi 目标已保存")
            self._next_wifi_retry = 0
            result = {"success": True, "message": "WiFi 已连接，维护目标已保存", "target": target}
            self.request("cycle")
        except Exception as exc:
            result = {"success": False, "message": str(exc), "target": target}
        finally:
            request.password = ""
        self.wifi_finished.emit(result)

    def _maintain_wifi(self, target, action):
        reconnect = action != "check" and time.monotonic() >= self._next_wifi_retry
        try:
            with NativeWifi() as wifi:
                if wifi.ensure_connected(target, self._stop_event, reconnect=False):
                    self._next_wifi_retry = 0
                    return True
                if reconnect:
                    self._status(headline="正在重连目标 WiFi", message=target["ssid"], maintenance="连接中")
                    self._next_wifi_retry = time.monotonic() + 60
                    if wifi.ensure_connected(target, self._stop_event):
                        self._next_wifi_retry = 0
                        return True
            message = "目标 WiFi 尚未连接；等待重试" if action != "check" else "目标 WiFi 未连接，本次仅检查"
        except Exception as exc:
            message = str(exc)
        self._status(kind="offline", headline="目标 WiFi 未连接", message=message,
                     adapter=target.get("ssid", "-"), portal="未检测", external="未检测", maintenance="等待连接")
        return False

    def _handle_doh_action(self, payload):
        settings = self.settings_store.load()
        interface = core.get_network_interface_info(
            force=True,
            mode=settings["network_mode"],
            interface_alias=settings["network_interface_alias"],
        )
        if not interface or not interface.get("interface_index"):
            self.doh_finished.emit(False, "未检测到可用维护网卡，无法修改 DNS 配置")
            return
        if_idx = int(interface["interface_index"])
        source_ip = str(interface.get("ipv4") or "")
        self.local_doh.set_egress_interface(source_ip, if_idx)

        if not payload:
            ok, msg = privacy_guard.reset_adapter_dns_to_dhcp(if_idx)
            if ok:
                self.local_doh.stop()
                self.settings_store.update(lambda s: s.update({"local_doh_enabled": False}))
            self.doh_finished.emit(ok, msg)
            self._collect_diagnostics(update_driver=False)
            return

        if isinstance(payload, str):
            preset_key = payload
            use_local = not privacy_guard.windows_supports_native_doh()
            strict = False
        else:
            preset_key = payload.get("preset", "alidns")
            use_local = bool(payload.get("local_engine")) or (not privacy_guard.windows_supports_native_doh())
            strict = bool(payload.get("strict"))

        if preset_key not in privacy_guard.DOH_PRESETS:
            preset_key = "alidns"
        preset_meta = privacy_guard.DOH_PRESETS[preset_key]
        if preset_meta.get("requires_local_engine"):
            use_local = True

        def _format_probe_failure(errors: dict[str, str]) -> str:
            lines = ["内置 DoH 连通性自检未通过：当前网络下所有内置 DoH 节点均无法直连 443 端口。"]
            for key, err in errors.items():
                name = privacy_guard.DOH_PRESETS.get(key, {}).get("name", key)
                lines.append(f"• {name}：{err}")
            lines.append("请先确保外网畅通，并检查防火墙或虚拟网卡代理是否拦截了 443 端口。")
            return "\n".join(lines)

        active_preset = preset_key
        auto_switched_note = ""

        if not use_local:
            # Even on Windows 11, verify the chosen DoH IP is not blocked by campus firewall
            # before locking AllowFallbackToUdp=$false (which would break DNS if blocked!).
            probe = doh_proxy.LocalDohProxy(preset_key)
            probe.set_egress_interface(source_ip, if_idx)
            ok_probe, active_preset, probe_errors = probe.probe_and_select_preset(preset_key)
            if not ok_probe:
                detail = _format_probe_failure(probe_errors)
                core.logger.warning("DoH 自检失败（Win11 原生路径）：%s", probe_errors)
                self.doh_finished.emit(False, detail)
                self._collect_diagnostics(update_driver=False)
                return
            if active_preset != preset_key:
                orig_name = privacy_guard.DOH_PRESETS[preset_key]["name"]
                new_name = privacy_guard.DOH_PRESETS[active_preset]["name"]
                auto_switched_note = f"检测到当前校园网拦截了「{orig_name}」，已自动切换为畅通节点「{new_name}」！\n\n"
            if privacy_guard.DOH_PRESETS[active_preset].get("requires_local_engine"):
                use_local = True
                preset_key = active_preset

        if use_local:
            self.local_doh.set_preset(preset_key, refresh_bootstrap=True)
            started, start_msg = self.local_doh.start()
            if not started:
                self.doh_finished.emit(False, start_msg)
                self._collect_diagnostics(update_driver=False)
                return
            ok_probe, active_preset, probe_errors = self.local_doh.probe_and_select_preset(preset_key)
            if not ok_probe:
                self.local_doh.stop()
                detail = _format_probe_failure(probe_errors)
                core.logger.warning("内置 DoH 引擎自检失败：%s", probe_errors)
                self.doh_finished.emit(False, detail)
                self._collect_diagnostics(update_driver=False)
                return
            if active_preset != preset_key and not auto_switched_note:
                orig_name = privacy_guard.DOH_PRESETS[preset_key]["name"]
                new_name = privacy_guard.DOH_PRESETS[active_preset]["name"]
                auto_switched_note = f"检测到当前校园网拦截了「{orig_name}」，已自动穿透切换为畅通节点「{new_name}」！\n\n"
            ok, msg = privacy_guard.apply_local_doh_adapter_dns(if_idx, active_preset, strict=strict)
            if ok:
                self.settings_store.update(
                    lambda s: s.update(
                        {
                            "local_doh_enabled": True,
                            "local_doh_preset": active_preset,
                            "local_doh_strict": strict,
                        }
                    )
                )
                msg = auto_switched_note + msg
            else:
                self.local_doh.stop()
        else:
            ok, msg = privacy_guard.apply_doh_preset(if_idx, active_preset)
            if ok:
                self.local_doh.stop()
                self.settings_store.update(lambda s: s.update({"local_doh_enabled": False}))
                msg = auto_switched_note + msg

        self.doh_finished.emit(ok, msg)
        self._collect_diagnostics(update_driver=False)

    def _perform(self, action):
        core.maybe_reset_log_for_new_day()

        if isinstance(action, tuple) and action[0] == "wifi_connect":
            self._connect_wifi(action[1])
            return
        if isinstance(action, tuple) and action[0] in ("apply_doh", "reset_dns"):
            self._handle_doh_action(action[1])
            return
        if action == "wifi_scan":
            self._scan_wifi()
            return
        if action == "diagnostics":
            self._collect_diagnostics(update_driver=False)
            return
        if action == "update_driver":
            self._collect_diagnostics(update_driver=True)
            return

        settings = self.settings_store.load()
        core.CHECK_INTERVAL = int(settings.get("check_interval", 20))
        if settings.get("portal_url"):
            core.PORTAL_HOME_URL = settings["portal_url"]

        manual_action = action in ("rotate", "reauth", "check")
        if manual_action and action in ("rotate", "reauth"):
            self._health.reset_round_backoff()

        if not settings.get("maintenance_enabled", True) and not manual_action:
            self._status(
                kind="paused",
                headline="自动维护已暂停",
                message="可从主窗口或托盘恢复",
                external="未检测",
                portal="未检测",
                account="未检测",
                next_rotation="已暂停",
                maintenance="已暂停",
            )
            return

        self._status(headline="正在检查网络连接", message=NETWORK_MODES[settings["network_mode"]])
        if settings.get("wifi_target_error"):
            self._status(kind="error", headline="WiFi 配置需要修复", message=settings["wifi_target_error"])
            return
        interface = core.get_network_interface_info(
            force=True,
            mode=settings["network_mode"],
            interface_alias=settings["network_interface_alias"],
        )
        core.maintenance_checkpoint()
        wifi_target = settings.get("wifi_target") or {}
        targeted_wifi = bool(wifi_target and settings["network_mode"] != "wired"
                             and (interface is None or interface["kind"] == "wifi"))
        if targeted_wifi:
            if not self._maintain_wifi(wifi_target, action):
                return
            interface = core.get_network_interface_info(
                force=True, mode="wifi", interface_alias="",
                interface_guid=wifi_target["interface_guid"],
            )
        if interface is None:
            self._consecutive_online_cycles = 0
            self._status(
                kind="offline",
                headline="未检测到可用维护网卡",
                message=f"当前模式：{NETWORK_MODES[settings['network_mode']]}；等待网卡连接并获取 IPv4 网关",
                adapter="未连接",
                external="未检测",
                portal="未检测",
                account="-",
            )
            return

        source_ip = interface["ipv4"]
        self.local_doh.set_egress_interface(source_ip, int(interface.get("interface_index") or 0))
        network_label = "WiFi" if interface["kind"] == "wifi" else "有线"
        adapter_label = f"{interface['alias']} ({network_label})"
        if targeted_wifi:
            adapter_label += f" / {wifi_target['ssid']}"
        if targeted_wifi and not wifi_target.get("portal_auth", False):
            external_ok = core.strict_external_net_ok(source_ip)
            self._status(
                kind="online" if external_ok else "error",
                headline="WiFi 网络正常" if external_ok else "WiFi 已连接，外网不可用",
                message=wifi_target["ssid"], adapter=adapter_label, ipv4=source_ip,
                external="正常" if external_ok else "失败", portal="未启用校园网认证",
                account="不使用号池", next_rotation="未启用", lan_role="普通 WiFi", maintenance="运行中",
            )
            return

        portal_host = (urllib.parse.urlparse(core.PORTAL_HOME_URL).hostname or "").strip().lower()
        client_role = settings.get("client_role", "auto")

        # Privacy-only mode: roommate/device without an account pool (DoH + LAN observer, never touches portal login).
        if client_role == "privacy_only":
            external_ok = core.strict_external_net_ok(source_ip)
            self.lan_coop.update_local_state(
                enabled=settings.get("lan_coop_enabled", True),
                source_ip=source_ip,
                interface_index=interface.get("interface_index"),
                portal_host=portal_host,
                node_name=settings.get("lan_node_name", ""),
                role_pref="privacy_only",
                secret=settings.get("lan_coop_secret", ""),
                can_maintain=False,
                online=external_ok,
                portal_auth=False,
            )
            lan_decision = self.lan_coop.evaluate()
            self._status(
                kind="online" if external_ok else "offline",
                headline=f"{network_label} 仅隐私守护运行中" if external_ok else f"{network_label} 外网未连接（仅隐私守护）",
                message=f"{lan_decision.summary}；本机不参与校园网登录或轮替",
                adapter=adapter_label,
                ipv4=source_ip,
                external="正常" if external_ok else "失败",
                portal="已跳过（仅隐私模式）",
                account="不使用号池",
                next_rotation="未启用",
                lan_role=lan_decision.summary,
                maintenance="仅隐私守护",
            )
            return

        core.maintenance_checkpoint()
        portal = core.get_portal_session_state(source_ip)
        external_ok = core.strict_external_net_ok(source_ip)

        # 2-strike debounce: avoid kicking a healthy authenticated session on a single transient blip.
        if not external_ok and portal.authenticated is True and action == "cycle":
            core.maintenance_wait(self._offline_debounce_seconds)
            external_ok = core.strict_external_net_ok(source_ip)
            if external_ok:
                core.logger.info("外网二次探测已通过，判定为瞬时抖动，保持当前会话不断开。")

        accounts = self._load_accounts()
        if accounts is None:
            return
        state = self.state_store.load()
        now = datetime.now()

        interface_key = f"{interface['interface_index']}:{source_ip}"
        if targeted_wifi:
            interface_key += ":" + wifi_target["ssid_hex"]
        if state.get("active_interface") != interface_key:
            # An account verified on Ethernet is not proof of a WiFi session.
            state["active_account_verified"] = False
            state["active_interface"] = interface_key
            self._next_rotation_retry = None
            self._idle_defer_started_at = None
            self._last_traffic_sample = None
            self.state_store.save(state)

        # Auto-identify current authenticated account from Dr.COM portal uid if available.
        if portal.authenticated is True and getattr(portal, "username", ""):
            matched_acc = next(
                (item for item in accounts if core.portal_uid_matches(portal.username, item.username)),
                None,
            )
            if matched_acc and (
                state.get("active_account_id") != matched_acc.id or not state.get("active_account_verified")
            ):
                state["active_account_id"] = matched_acc.id
                state["active_account_verified"] = True
                self.state_store.save(state)

        if not state.get("last_rotation_date"):
            state["last_rotation_date"] = now.date().isoformat()
            self.state_store.save(state)

        enabled_accounts = [item for item in accounts if item.enabled]
        has_accounts = bool(enabled_accounts)

        # LAN peer coordination & leader-standby election (prevents multi-PC account fighting on shared WiFi).
        self.lan_coop.update_local_state(
            enabled=settings.get("lan_coop_enabled", True),
            source_ip=source_ip,
            interface_index=interface.get("interface_index"),
            portal_host=portal_host,
            node_name=settings.get("lan_node_name", ""),
            role_pref=client_role,
            secret=settings.get("lan_coop_secret", ""),
            can_maintain=has_accounts and settings.get("maintenance_enabled", True),
            online=external_ok,
            portal_auth=(portal.authenticated is True),
        )
        lan_decision = self.lan_coop.evaluate()
        lan_role_label = lan_decision.summary
        if lan_decision.effective_role == "leader_failover":
            core.logger.warning("局域网原主节点长时间未恢复外网，本机自动接管维护。")

        due = self._rotation_due(settings, state, now)
        if due and self._next_rotation_retry and now < self._next_rotation_retry:
            due = False

        # Idle-window traffic guard for scheduled rotation (only when currently online).
        idle_deferred_until = None
        if due and external_ok and action == "cycle" and lan_decision.should_maintain:
            busy, defer_deadline = self._is_adapter_busy_for_rotation(interface.get("interface_index", 0), settings, now)
            if busy:
                due = False
                idle_deferred_until = defer_deadline

        # In LAN standby mode (another healthy maintainer is active), yield automatic auth & rotation!
        lan_standby = (lan_decision.effective_role == "standby")
        if lan_standby and action == "cycle":
            due = False

        next_rotation_label = (
            "热备待命中（由主节点轮替）"
            if lan_standby
            else (
                rotation_engine.format_next_rotation_label(settings, state, now, idle_deferred_until=idle_deferred_until)
                if len(enabled_accounts) >= 2
                else ("仅 1 个启用账号（无法轮替）" if len(enabled_accounts) == 1 else "未配置账号")
            )
        )

        should_rotate = has_accounts and (action == "rotate" or (due and action != "check" and lan_decision.should_maintain))
        should_reauth = has_accounts and (action == "reauth" or (not external_ok and action != "check" and lan_decision.should_maintain))

        # Gentle capped backoff when offline retries failed (never permanently gives up!).
        if (should_rotate or should_reauth) and not manual_action:
            retry_wait = self._health.round_retry_remaining(time.monotonic())
            if retry_wait > 0:
                wait_sec = max(1, int(round(retry_wait)))
                self._status(
                    kind="error",
                    headline=f"{network_label} 等待网络恢复重试",
                    message=f"校网波动重试退避中，将在约 {wait_sec} 秒后自动再次尝试登录",
                    adapter=adapter_label,
                    ipv4=source_ip,
                    external="正常" if external_ok else "失败",
                    portal=portal.message,
                    account=self._account_label(state, accounts) if portal.authenticated else "未登录",
                    next_rotation=next_rotation_label,
                    maintenance=f"约 {wait_sec} 秒后重试",
                )
                return

        if should_rotate or should_reauth:
            self._consecutive_online_cycles = 0
            if action not in ("rotate", "reauth") and time.monotonic() < self._driver_retry_at:
                self._status(kind="error", headline="等待重试 EdgeDriver", external="正常" if external_ok else "失败",
                             next_rotation=next_rotation_label,
                             message="驱动上次检查未通过，未注销现有会话", maintenance="等待重试")
                return
            if should_rotate:
                with self._action_lock:
                    core.maintenance_checkpoint()
                    self._rotating = True
            self._status(headline="正在检查 EdgeDriver", message="驱动就绪后才注销旧会话",
                         next_rotation=next_rotation_label, maintenance="准备认证")
            driver_ready = core.ensure_compatible_edge_driver()
            core.maintenance_checkpoint()
            if not driver_ready:
                self._driver_retry_at = time.monotonic() + 300
                message = "驱动检查或更新失败，未注销现有会话。请检查下载网络或使用独立驱动更新包。"
                self._status(kind="error", headline="EdgeDriver 不可用", message=message,
                             adapter=adapter_label, ipv4=source_ip, external="正常" if external_ok else "失败",
                             portal=portal.message, next_rotation=next_rotation_label,
                             last_result=message, maintenance="等待重试")
                if should_rotate or action == "reauth":
                    self.operation_finished.emit(message, False)
                return
            self._driver_retry_at = 0.0

            # Driver downloads may outlast the current DHCP lease or WiFi connection.
            try:
                core.WiredBrowserProxy._validate_source_ip(source_ip)
            except OSError:
                self._status(kind="offline", headline="维护网卡地址已变化", message="未注销旧会话，等待重新检测网卡",
                             next_rotation=next_rotation_label)
                return
            if targeted_wifi:
                # Don't submit campus credentials if Windows switched SSIDs during probes.
                with NativeWifi() as wifi:
                    if not wifi.ensure_connected(wifi_target, self._stop_event, reconnect=False):
                        self._status(kind="offline", headline="WiFi 已切换", message="已取消本轮校园网认证",
                                     next_rotation=next_rotation_label)
                        return
            core.maintenance_checkpoint()
            scheduled_rotation = bool(due and action != "rotate")
            if action == "rotate":
                reason = "手动轮替"
            elif should_rotate:
                mode_name = rotation_engine.ROTATION_MODES.get(settings.get("rotation_mode", "daily_fixed"), "定时")
                reason = f"{mode_name}自动轮替"
            elif action == "reauth":
                reason = "手动重新认证"
            else:
                reason = f"{network_label} 外网探测未通过，自动重新认证"
            portal_status = {True: "已认证", False: "未认证", None: "未知"}[portal.authenticated]
            core.logger.info("认证触发：%s；网卡类型=%s，外网探测=%s，门户=%s。",
                             reason, network_label, "通过" if external_ok else "未通过", portal_status)
            ok, message = self._authenticate(
                source_ip,
                accounts,
                state,
                rotate=should_rotate,
                reason=reason,
                interface_index=interface.get("interface_index"),
                dns_servers=interface.get("dns_servers"),
            )
            if ok:
                self._health.reset_round_backoff()
                self._next_rotation_retry = None
                self._idle_defer_started_at = None
                if should_rotate:
                    state = self.state_store.load()
                    rotation_engine.record_rotation_completed(
                        settings, state, now, scheduled=scheduled_rotation
                    )
                    self.state_store.save(state)
                external_ok = core.strict_external_net_ok(source_ip)
                portal = core.get_portal_session_state(source_ip)
                accounts = self.account_store.load()
                state = self.state_store.load()
                refreshed_next = rotation_engine.format_next_rotation_label(settings, state, now)
                self._status(
                    kind="online" if external_ok else "error",
                    headline=f"{network_label} 网络正常" if external_ok else "认证完成但外网检测失败",
                    message=message,
                    adapter=adapter_label,
                    ipv4=source_ip,
                    external="正常" if external_ok else "失败",
                    portal="已认证" if portal.authenticated else "未确认",
                    account=self._account_label(state, accounts),
                    next_rotation=refreshed_next,
                    lan_role=lan_role_label,
                    last_result=message,
                )
            else:
                backoff_sec = int(round(self._health.record_round_failure(time.monotonic())))
                self._next_rotation_retry = now + timedelta(seconds=backoff_sec)
                self._status(
                    kind="error",
                    headline=f"{network_label} 认证暂未恢复（自动重试中）",
                    message=f"{message}（将在 {backoff_sec} 秒后重试）",
                    adapter=adapter_label,
                    ipv4=source_ip,
                    external="失败",
                    portal=portal.message,
                    account="等待重试",
                    next_rotation=next_rotation_label,
                    lan_role=lan_role_label,
                    last_result=message,
                    maintenance=f"约 {backoff_sec} 秒后重试",
                )
            return

        if external_ok:
            self._consecutive_online_cycles += 1
            self._health.reset_round_backoff()
            if portal.authenticated is True:
                account_label = self._account_label(state, accounts)
                portal_label = "已认证"
            elif portal.authenticated is False:
                account_label = "外部已联网（未走本门户）"
                portal_label = "未认证（外网已直通）"
            else:
                account_label = "状态未知"
                portal_label = "状态未知"
            headline = f"{network_label} 网络正常"
            message = portal.message
            if lan_standby:
                message = f"{lan_role_label}；主节点离线时将自动无缝接管"
            elif not has_accounts:
                message = f"当前 {network_label} 网络可用；没有启用账号，无法自动登录或轮替"
            elif idle_deferred_until is not None:
                message = f"轮替时间已到，检测到当前网络活跃，将在空闲时自动切换（最晚 {idle_deferred_until.strftime('%H:%M')}）"
            self._status(
                kind="online",
                headline=headline,
                message=message,
                adapter=adapter_label,
                ipv4=source_ip,
                external="正常",
                portal=portal_label,
                account=account_label,
                next_rotation=next_rotation_label,
                lan_role=lan_role_label,
                maintenance="热备待命" if lan_standby else ("运行中" if has_accounts else "等待配置账号"),
            )
        else:
            self._consecutive_online_cycles = 0
            msg = (
                f"{lan_role_label}；等待主节点恢复（超时后自动接管）"
                if lan_standby
                else ("没有启用账号可用于自动登录" if not has_accounts else "等待下一次认证尝试")
            )
            self._status(
                kind="error",
                headline=f"{network_label} 网络未认证",
                message=msg,
                adapter=adapter_label,
                ipv4=source_ip,
                external="失败",
                portal=portal.message,
                account="未登录",
                next_rotation=next_rotation_label,
                lan_role=lan_role_label,
                maintenance="热备守望中" if lan_standby else "运行中",
            )

    def _collect_diagnostics(self, update_driver: bool):
        result = {}
        try:
            if update_driver:
                ready = core.ensure_compatible_edge_driver()
                result["driver_update"] = "成功" if ready else "失败"
                self._driver_retry_at = 0.0 if ready else time.monotonic() + 300
            edge_version = core.get_installed_edge_version()
            driver_version = core.get_edge_driver_version_output()
            result.update(
                {
                    "app_version": APP_VERSION,
                    "edge_version": edge_version or "未检测到",
                    "driver_version": driver_version or "未检测到",
                    "driver_compatible": "匹配" if core.edge_driver_version_compatible(edge_version, driver_version) else "不匹配",
                    "driver_path": core.EDGE_DRIVER_PATH,
                }
            )
        except core.MaintenanceCancelled:
            raise
        except Exception as exc:
            result["driver_error"] = str(exc)

        settings = self.settings_store.load()
        target = settings.get("wifi_target") or {}
        if settings.get("wifi_target_error"):
            result["wifi_target"] = settings["wifi_target_error"]
            self.diagnostics_ready.emit(result)
            return
        interface = core.get_network_interface_info(
            force=True,
            mode=settings["network_mode"],
            interface_alias=settings["network_interface_alias"],
        )
        if target and settings["network_mode"] != "wired" and (interface is None or interface["kind"] == "wifi"):
            result["wifi_target"] = target["ssid"]
            interface = core.get_network_interface_info(force=True, mode="wifi", interface_alias="", interface_guid=target["interface_guid"])
            try:
                with NativeWifi() as wifi:
                    connected = wifi.ensure_connected(target, self._stop_event, reconnect=False)
                if not connected:
                    interface = None
                    result["wifi_target"] += "（未连接）"
            except Exception as exc:
                interface = None
                result["wifi_target"] = str(exc)
        result["network_mode"] = NETWORK_MODES[settings["network_mode"]]
        result["network_adapter"] = (
            f"{interface['alias']} ({interface['kind']}) / {interface['ipv4']}" if interface else "未检测到可用维护网卡"
        )
        if interface:
            if target and interface["kind"] == "wifi" and not target.get("portal_auth", False):
                result["portal_state"] = "未启用校园网认证"
            else:
                portal = core.get_portal_session_state(interface["ipv4"])
                result["portal_state"] = portal.message
            result["network_external"] = "正常" if core.strict_external_net_ok(interface["ipv4"]) else "失败"
        else:
            result["portal_state"] = "未检测"
            result["network_external"] = "未检测"

        # Privacy & DoH audit
        try:
            accounts = self.account_store.load()
        except Exception:
            accounts = []
        try:
            result.update(
                privacy_guard.build_privacy_audit(
                    interface,
                    settings,
                    accounts,
                    local_doh_stats=self.local_doh.stats(),
                )
            )
        except Exception as exc:
            result["privacy_dns"] = f"隐私检测异常：{exc}"
        try:
            result.update(self.lan_coop.diagnostics_summary())
        except Exception as exc:
            result["lan_coop_status"] = f"局域网协作状态异常：{exc}"

        startup = get_autostart_status()
        result["autostart"] = startup.get("message", "未知")
        result["autostart_action"] = startup.get("execute", "-")
        result["autostart_workdir"] = startup.get("working_directory", "-")
        result["last_task_result"] = str(startup.get("last_result", "-"))
        self.diagnostics_ready.emit(result)


class UpdateCheckThread(QThread):
    checked = Signal(dict, bool)
    failed = Signal(str, bool)

    def __init__(self, current_version: str, silent: bool = False, parent=None):
        super().__init__(parent)
        self.current_version = current_version
        self.silent = silent

    def run(self):
        try:
            info = updater.check_latest_release(self.current_version)
            self.checked.emit(info, self.silent)
        except Exception as exc:
            self.failed.emit(str(exc), self.silent)


class UpdateDownloadThread(QThread):
    progress = Signal(int, int)
    staged = Signal(str, str)
    failed = Signal(str)

    def __init__(self, release: updater.ReleaseInfo, parent=None):
        super().__init__(parent)
        self.release = release
        self._cancel = threading.Event()

    def cancel(self):
        self._cancel.set()

    def run(self):
        try:
            upgrader_ps1, stage_dir = updater.download_and_stage_upgrade(
                self.release,
                progress_cb=lambda done, total: self.progress.emit(done, total),
                cancel_event=self._cancel,
            )
            self.staged.emit(upgrader_ps1, stage_dir)
        except Exception as exc:
            self.failed.emit(str(exc))


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.account_store = AccountStore()
        self.settings_store = SettingsStore()
        self.state_store = RuntimeStateStore()
        self.settings = self.settings_store.load()
        self._really_quit = False
        self._feedback_action = ""
        self._last_status_kind = "paused"
        self._latest_release = None
        self._update_check_thread = None
        self._update_download_thread = None

        self.setWindowTitle(f"CampusKeeper {APP_VERSION}")
        self.setMinimumSize(900, 620)
        self.resize(1040, 700)
        self.setWindowIcon(create_status_icon(STATUS_COLORS["online"], 48))

        self._build_ui()
        self.statusBar().setSizeGripEnabled(False)
        self._build_tray()
        self._apply_style()

        self.worker = MaintenanceWorker(
            self.account_store,
            self.settings_store,
            self.state_store,
            self,
        )
        self.worker.status_changed.connect(self.update_status)
        self.worker.diagnostics_ready.connect(self.update_diagnostics)
        self.worker.operation_finished.connect(self.show_operation_result)
        self.worker.action_state.connect(self.update_action_state)
        self.worker.finished.connect(self.finish_quit)
        self.worker.accounts_changed.connect(self.refresh_accounts)
        self.worker.wifi_scanned.connect(self.wifi_page.apply_scan)
        self.worker.wifi_finished.connect(self.wifi_connection_finished)
        self.worker.doh_finished.connect(self.on_doh_finished)
        self.wifi_page.scan_requested.connect(lambda: self.worker.request("wifi_scan"))
        self.wifi_page.connect_requested.connect(self.worker.request_wifi)
        self.wifi_page.clear_requested.connect(self.clear_wifi_target)
        self.worker.start()

        self.refresh_accounts()
        self.load_settings()
        self.refresh_log()
        QTimer.singleShot(300, lambda: self.worker.request("diagnostics"))
        QTimer.singleShot(700, self.ensure_startup_task)
        QTimer.singleShot(4000, self.maybe_auto_check_updates)

        self.log_timer = QTimer(self)
        self.log_timer.timeout.connect(self.refresh_log_if_visible)
        self.log_timer.start(5000)

    def _standard_button(self, text, icon, callback, tooltip=""):
        button = QPushButton(text)
        button.setIcon(self.style().standardIcon(icon))
        button.setIconSize(QSize(18, 18))
        button.clicked.connect(callback)
        if tooltip:
            button.setToolTip(tooltip)
        return button

    def _build_ui(self):
        root = QWidget()
        root_layout = QHBoxLayout(root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(190)
        sidebar_layout = QVBoxLayout(sidebar)
        sidebar_layout.setContentsMargins(16, 20, 16, 16)
        sidebar_layout.setSpacing(12)

        brand = QLabel("CampusKeeper")
        brand.setObjectName("brand")
        version = QLabel(f"Windows 客户端  {APP_VERSION}")
        version.setObjectName("versionLabel")
        sidebar_layout.addWidget(brand)
        sidebar_layout.addWidget(version)
        sidebar_layout.addSpacing(12)

        self.nav = QListWidget()
        self.nav.setObjectName("nav")
        self.nav.setSpacing(2)
        for text in ("状态总览", "账号池", "隐私与诊断", "设置", "运行日志", "WiFi"):
            QListWidgetItem(text, self.nav)
        self.nav.currentRowChanged.connect(self.change_page)
        sidebar_layout.addWidget(self.nav, 1)

        self.sidebar_state = QLabel("自动维护启动中")
        self.sidebar_state.setWordWrap(True)
        self.sidebar_state.setObjectName("sidebarState")
        sidebar_layout.addWidget(self.sidebar_state)

        self.pages = QStackedWidget()
        self.pages.addWidget(self._build_dashboard_page())
        self.pages.addWidget(self._build_accounts_page())
        self.pages.addWidget(self._build_diagnostics_page())
        self.pages.addWidget(self._build_settings_page())
        self.pages.addWidget(self._build_log_page())
        self.wifi_page = WifiPage()
        self.wifi_page.set_target(self.settings.get("wifi_target", {}))
        self.pages.addWidget(self.wifi_page)

        root_layout.addWidget(sidebar)
        root_layout.addWidget(self.pages, 1)
        self.setCentralWidget(root)
        self.nav.setCurrentRow(0)

    def _page_header(self, title: str, subtitle: str):
        wrapper = QWidget()
        layout = QVBoxLayout(wrapper)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)
        title_label = QLabel(title)
        title_label.setObjectName("pageTitle")
        subtitle_label = QLabel(subtitle)
        subtitle_label.setObjectName("pageSubtitle")
        subtitle_label.setWordWrap(True)
        layout.addWidget(title_label)
        layout.addWidget(subtitle_label)
        return wrapper

    def _build_dashboard_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(18)
        layout.addWidget(self._page_header("状态总览", "网络连接与认证状态"))

        self.status_frame = QFrame()
        self.status_frame.setObjectName("statusFrame")
        status_layout = QHBoxLayout(self.status_frame)
        status_layout.setContentsMargins(18, 14, 18, 14)
        self.status_dot = QLabel()
        self.status_dot.setFixedSize(18, 18)
        self.status_title = QLabel("正在启动")
        self.status_title.setObjectName("statusTitle")
        self.status_message = QLabel("正在读取当前网络连接状态")
        self.status_message.setWordWrap(True)
        self.status_message.setObjectName("statusMessage")
        status_text = QVBoxLayout()
        status_text.setSpacing(2)
        status_text.addWidget(self.status_title)
        status_text.addWidget(self.status_message)
        status_layout.addWidget(self.status_dot)
        status_layout.addLayout(status_text, 1)
        layout.addWidget(self.status_frame)

        details = QFrame()
        details.setObjectName("section")
        grid = QGridLayout(details)
        grid.setContentsMargins(18, 16, 18, 16)
        grid.setHorizontalSpacing(24)
        grid.setVerticalSpacing(14)
        self.status_values = {}
        fields = [
            ("maintenance", "自动维护"),
            ("lan_role", "协作角色"),
            ("adapter", "维护网卡"),
            ("ipv4", "IPv4"),
            ("external", "外网连接"),
            ("portal", "门户会话"),
            ("account", "当前账号"),
            ("next_rotation", "下次轮替"),
            ("last_result", "最近结果"),
        ]
        for index, (key, label) in enumerate(fields):
            row = index // 2
            column = (index % 2) * 2
            label_widget = QLabel(label)
            label_widget.setObjectName("fieldLabel")
            value_widget = QLabel("-")
            value_widget.setObjectName("fieldValue")
            value_widget.setWordWrap(True)
            grid.addWidget(label_widget, row, column)
            grid.addWidget(value_widget, row, column + 1)
            self.status_values[key] = value_widget
        grid.setColumnStretch(1, 1)
        grid.setColumnStretch(3, 1)
        layout.addWidget(details)

        actions = QHBoxLayout()
        self.pause_button = self._standard_button(
            "暂停维护",
            self.style().StandardPixmap.SP_MediaPause,
            self.toggle_maintenance,
        )
        actions.addWidget(self.pause_button)
        actions.addWidget(
            self._standard_button(
                "立即检查",
                self.style().StandardPixmap.SP_BrowserReload,
                lambda: self.request_action("check"),
            )
        )
        actions.addWidget(
            self._standard_button(
                "重新认证",
                self.style().StandardPixmap.SP_DialogApplyButton,
                lambda: self.request_action("reauth"),
                "注销当前维护网卡的会话并使用当前账号重新登录",
            )
        )
        actions.addWidget(
            self._standard_button(
                "立即轮替",
                self.style().StandardPixmap.SP_BrowserReload,
                self.confirm_manual_rotation,
                "注销当前会话并切换到号池中的下一个账号",
            )
        )
        actions.addStretch(1)
        layout.addLayout(actions)
        layout.addStretch(1)
        return page

    def _build_accounts_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(16)
        layout.addWidget(self._page_header("账号池", "账号只保存在当前 Windows 用户的加密存储中，并按表格顺序每日轮替。"))

        toolbar = QHBoxLayout()
        toolbar.addWidget(self._standard_button("添加", self.style().StandardPixmap.SP_FileDialogNewFolder, self.add_account))
        toolbar.addWidget(self._standard_button("编辑", self.style().StandardPixmap.SP_FileDialogDetailedView, self.edit_account))
        toolbar.addWidget(self._standard_button("删除", self.style().StandardPixmap.SP_TrashIcon, self.delete_account))
        toolbar.addSpacing(12)
        toolbar.addWidget(self._standard_button("上移", self.style().StandardPixmap.SP_ArrowUp, lambda: self.move_account(-1)))
        toolbar.addWidget(self._standard_button("下移", self.style().StandardPixmap.SP_ArrowDown, lambda: self.move_account(1)))
        toolbar.addWidget(self._standard_button("启用/停用", self.style().StandardPixmap.SP_DialogApplyButton, self.toggle_account))
        toolbar.addStretch(1)
        layout.addLayout(toolbar)

        self.account_table = QTableWidget(0, 6)
        self.account_table.setHorizontalHeaderLabels(("别名", "登录账号", "运营商", "状态", "最近使用", "最近结果"))
        self.account_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.account_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.account_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.account_table.verticalHeader().setVisible(False)
        self.account_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.account_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        self.account_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.ResizeToContents)
        self.account_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.ResizeToContents)
        self.account_table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self.account_table.horizontalHeader().setSectionResizeMode(5, QHeaderView.ResizeMode.Stretch)
        self.account_table.doubleClicked.connect(self.edit_account)
        layout.addWidget(self.account_table, 1)
        return page

    def _build_diagnostics_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(16)
        layout.addWidget(self._page_header("隐私与诊断", "加密 DNS (DoH) 保护、轮替匿名度体检、驱动与网络环境"))

        actions = QHBoxLayout()
        actions.addWidget(self._standard_button("重新检测", self.style().StandardPixmap.SP_BrowserReload, lambda: self.request_action("diagnostics")))
        actions.addWidget(self._standard_button(
            "配置加密 DNS (DoH)",
            self.style().StandardPixmap.SP_DialogApplyButton,
            self.configure_doh_dialog,
            "将当前维护网卡 DNS 切换为 Windows 原生加密 DoH，防止学校明文 DNS 记录浏览域名",
        ))
        actions.addWidget(self._standard_button(
            "恢复自动 DNS",
            self.style().StandardPixmap.SP_DialogResetButton,
            self.confirm_reset_dns,
            "恢复当前维护网卡为 DHCP 自动获取 DNS",
        ))
        actions.addWidget(self._standard_button("检查并更新驱动", self.style().StandardPixmap.SP_ArrowDown, lambda: self.request_action("update_driver")))
        actions.addWidget(self._standard_button("修复开机启动", self.style().StandardPixmap.SP_DialogApplyButton, self.repair_startup))
        actions.addStretch(1)
        layout.addLayout(actions)

        self.diagnostics_table = QTableWidget(0, 2)
        self.diagnostics_table.setHorizontalHeaderLabels(("检查项目", "结果"))
        self.diagnostics_table.verticalHeader().setVisible(False)
        self.diagnostics_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.diagnostics_table.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.diagnostics_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.ResizeToContents)
        self.diagnostics_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.diagnostics_table.setWordWrap(True)
        layout.addWidget(self.diagnostics_table, 1)
        return page

    def _build_settings_page(self):
        page = QWidget()
        outer = QVBoxLayout(page)
        outer.setContentsMargins(28, 24, 28, 24)
        outer.setSpacing(14)
        outer.addWidget(self._page_header("设置", "配置自动维护、智能反规律轮替策略与隐私保护。"))

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll_content = QWidget()
        layout = QVBoxLayout(scroll_content)
        layout.setContentsMargins(0, 0, 6, 0)
        layout.setSpacing(14)

        # Section 1: Basic maintenance & network
        basic_box = QFrame()
        basic_box.setObjectName("section")
        basic_form = QFormLayout(basic_box)
        basic_form.setContentsMargins(20, 16, 20, 16)
        basic_form.setSpacing(12)

        self.interval_spin = QSpinBox()
        self.interval_spin.setRange(10, 600)
        self.interval_spin.setSuffix(" 秒")
        self.network_mode_combo = QComboBox()
        for mode, label in NETWORK_MODES.items():
            self.network_mode_combo.addItem(label, mode)
        self.adapter_alias_edit = QLineEdit()
        self.adapter_alias_edit.setPlaceholderText("自动")
        self.adapter_alias_edit.setToolTip("留空时按维护模式选择网卡；也可填写 WLAN 2、以太网等网卡名称。")
        self.portal_url_edit = QLineEdit()
        self.portal_url_edit.setPlaceholderText("http://10.4.66.2")
        self.portal_url_edit.setToolTip("校园网认证门户地址（例如 Dr.COM 门户 http://10.4.66.2）。")
        self.maintenance_check = QCheckBox("启动客户端后自动维护网络")
        self.autostart_check = QCheckBox("登录 Windows 后自动启动客户端")
        self.close_to_tray_check = QCheckBox("关闭主窗口时隐藏到系统托盘")

        basic_form.addRow("基础检测间隔", self.interval_spin)
        basic_form.addRow("认证门户地址", self.portal_url_edit)
        basic_form.addRow("维护网络", self.network_mode_combo)
        basic_form.addRow("指定网卡", self.adapter_alias_edit)
        basic_form.addRow("", self.maintenance_check)
        basic_form.addRow("", self.autostart_check)
        basic_form.addRow("", self.close_to_tray_check)
        layout.addWidget(basic_box)

        # Section 1.5: LAN multi-PC collaboration & client role
        lan_box = QFrame()
        lan_box.setObjectName("section")
        lan_form = QFormLayout(lan_box)
        lan_form.setContentsMargins(20, 16, 20, 16)
        lan_form.setSpacing(12)

        self.client_role_combo = QComboBox()
        for role_key, role_label in lan_coordinator.CLIENT_ROLES.items():
            self.client_role_combo.addItem(role_label, role_key)
        self.client_role_combo.currentIndexChanged.connect(self._sync_rotation_controls)

        self.lan_coop_check = QCheckBox("开启局域网协作（同 WiFi 自动检测在线维护者，防止多人抢号/重复轮替）")
        self.lan_node_name_edit = QLineEdit()
        self.lan_node_name_edit.setPlaceholderText(lan_coordinator.default_node_name())
        self.lan_node_name_edit.setToolTip("显示在室友客户端里的本机名称，留空默认使用计算机名。")
        self.lan_secret_edit = QLineEdit()
        self.lan_secret_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.lan_secret_edit.setPlaceholderText("可选：留空则同 WiFi 自动互认；填写相同口令则仅限自己人互认")
        self.lan_secret_edit.setToolTip("使用 HMAC-SHA256 校验局域网心跳，防止陌生设备干扰；同一宿舍填相同口令即可。")

        lan_form.addRow("本机运行角色", self.client_role_combo)
        lan_form.addRow("防抢号协作", self.lan_coop_check)
        lan_form.addRow("本机节点名称", self.lan_node_name_edit)
        lan_form.addRow("协作口令 (可选)", self.lan_secret_edit)
        layout.addWidget(lan_box)

        # Section 2: Smart anti-pattern rotation strategy
        rot_box = QFrame()
        rot_box.setObjectName("section")
        rot_form = QFormLayout(rot_box)
        rot_form.setContentsMargins(20, 16, 20, 16)
        rot_form.setSpacing(12)

        self.rotation_mode_combo = QComboBox()
        for mode, label in rotation_engine.ROTATION_MODES.items():
            self.rotation_mode_combo.addItem(label, mode)
        self.rotation_mode_combo.currentIndexChanged.connect(self._sync_rotation_controls)

        self.rotation_strategy_combo = QComboBox()
        for strat, label in rotation_engine.ROTATION_STRATEGIES.items():
            self.rotation_strategy_combo.addItem(label, strat)

        self.rotation_time_edit = QTimeEdit()
        self.rotation_time_edit.setDisplayFormat("HH:mm")
        self.rotation_time_edit.setToolTip("固定时间模式下为精确切换时间；随机窗口模式下为窗口起始时间。")

        self.rotation_window_spin = QSpinBox()
        self.rotation_window_spin.setRange(15, 360)
        self.rotation_window_spin.setSuffix(" 分钟")
        self.rotation_window_spin.setToolTip("每日随机时间窗口的跨度（例如 00:00 起 90 分钟内随机时刻切号）。")

        self.rotation_interval_spin = QSpinBox()
        self.rotation_interval_spin.setRange(1, 24)
        self.rotation_interval_spin.setSuffix(" 小时")

        self.rotation_jitter_spin = QSpinBox()
        self.rotation_jitter_spin.setRange(0, 180)
        self.rotation_jitter_spin.setSuffix(" 分钟")
        self.rotation_jitter_spin.setToolTip("按时长轮替时的 ± 随机抖动范围。")

        self.idle_rotation_check = QCheckBox("智能空闲切换（检测到活跃下载/会议流量时暂缓切号）")
        self.idle_rotation_check.toggled.connect(self._sync_rotation_controls)

        self.idle_threshold_spin = QSpinBox()
        self.idle_threshold_spin.setRange(8, 1024)
        self.idle_threshold_spin.setSuffix(" KB/s")

        self.idle_defer_spin = QSpinBox()
        self.idle_defer_spin.setRange(5, 180)
        self.idle_defer_spin.setSuffix(" 分钟")

        rot_form.addRow("轮替触发模式", self.rotation_mode_combo)
        rot_form.addRow("选号防规律策略", self.rotation_strategy_combo)
        rot_form.addRow("基准时间 / 窗口起点", self.rotation_time_edit)
        rot_form.addRow("随机时间窗口长度", self.rotation_window_spin)
        rot_form.addRow("按时长轮替基准", self.rotation_interval_spin)
        rot_form.addRow("时长随机抖动 (±)", self.rotation_jitter_spin)
        rot_form.addRow("", self.idle_rotation_check)
        rot_form.addRow("空闲判定阈值", self.idle_threshold_spin)
        rot_form.addRow("最大暂缓等待", self.idle_defer_spin)
        layout.addWidget(rot_box)

        # Section 3: Privacy hardening
        priv_box = QFrame()
        priv_box.setObjectName("section")
        priv_form = QFormLayout(priv_box)
        priv_form.setContentsMargins(20, 16, 20, 16)
        priv_form.setSpacing(12)

        self.adaptive_probe_check = QCheckBox("自适应探测抖动（网络稳定在线时自动拉长并抖动检测间隔，降低机械探活特征）")
        self.privacy_log_check = QCheckBox("隐私日志模式（账号使用记录仅保留日期，减少本地时间线留痕）")
        clear_traces_btn = self._standard_button(
            "清理本地日志与使用历史",
            self.style().StandardPixmap.SP_TrashIcon,
            self.clear_local_privacy_traces,
            "清空运行日志与账号最近使用历史（不会删除账号池本身）",
        )

        priv_form.addRow("网络隐蔽性", self.adaptive_probe_check)
        priv_form.addRow("本地防留痕", self.privacy_log_check)
        priv_form.addRow("一键清理", clear_traces_btn)
        layout.addWidget(priv_box)

        # Section 4: Software updates via GitHub Releases
        upd_box = QFrame()
        upd_box.setObjectName("section")
        upd_form = QFormLayout(upd_box)
        upd_form.setContentsMargins(20, 16, 20, 16)
        upd_form.setSpacing(12)

        self.update_status_label = QLabel(f"当前版本：v{APP_VERSION}（点击「检查更新」获取 GitHub 最新版本）")
        self.update_status_label.setWordWrap(True)
        self.auto_update_check = QCheckBox("启动客户端时自动检查新版本（仅提示，不静默安装）")

        self.update_progress = QProgressBar()
        self.update_progress.setRange(0, 100)
        self.update_progress.setVisible(False)

        upd_btns = QHBoxLayout()
        self.check_update_btn = self._standard_button(
            "检查更新",
            self.style().StandardPixmap.SP_BrowserReload,
            lambda: self.check_for_updates(silent=False),
        )
        self.apply_update_btn = self._standard_button(
            "一键更新",
            self.style().StandardPixmap.SP_ArrowDown,
            self.start_one_click_update,
            "自动下载 GitHub Release 升级包、校验 SHA-256 并原地升级（保留加密账号池与设置）",
        )
        self.apply_update_btn.setEnabled(False)
        open_release_btn = self._standard_button(
            "打开 GitHub Release",
            self.style().StandardPixmap.SP_DirLinkIcon,
            self.open_github_releases,
        )
        upd_btns.addWidget(self.check_update_btn)
        upd_btns.addWidget(self.apply_update_btn)
        upd_btns.addWidget(open_release_btn)
        upd_btns.addStretch(1)

        upd_form.addRow("软件版本", self.update_status_label)
        upd_form.addRow("自动检查", self.auto_update_check)
        upd_form.addRow("更新操作", upd_btns)
        upd_form.addRow("", self.update_progress)
        layout.addWidget(upd_box)
        layout.addStretch(1)

        scroll.setWidget(scroll_content)
        outer.addWidget(scroll, 1)

        buttons = QHBoxLayout()
        buttons.addWidget(self._standard_button("保存设置", self.style().StandardPixmap.SP_DialogSaveButton, self.save_settings))
        buttons.addStretch(1)
        outer.addLayout(buttons)
        return page

    def _sync_rotation_controls(self):
        privacy_only = self.client_role_combo.currentData() == "privacy_only"
        mode = self.rotation_mode_combo.currentData()
        self.rotation_mode_combo.setEnabled(not privacy_only)
        self.rotation_strategy_combo.setEnabled(not privacy_only)
        self.rotation_time_edit.setEnabled((not privacy_only) and mode in ("daily_fixed", "daily_window"))
        self.rotation_window_spin.setEnabled((not privacy_only) and mode == "daily_window")
        self.rotation_interval_spin.setEnabled((not privacy_only) and mode == "interval")
        self.rotation_jitter_spin.setEnabled((not privacy_only) and mode == "interval")
        self.idle_rotation_check.setEnabled(not privacy_only)
        idle_on = (not privacy_only) and self.idle_rotation_check.isChecked()
        self.idle_threshold_spin.setEnabled(idle_on)
        self.idle_defer_spin.setEnabled(idle_on)

    def _build_log_page(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(16)
        layout.addWidget(self._page_header("运行日志", "日志不会记录账号密码，账号只使用客户端别名。"))
        actions = QHBoxLayout()
        actions.addWidget(self._standard_button("刷新", self.style().StandardPixmap.SP_BrowserReload, self.refresh_log))
        actions.addWidget(self._standard_button("打开日志文件", self.style().StandardPixmap.SP_DialogOpenButton, self.open_log_file))
        actions.addStretch(1)
        layout.addLayout(actions)
        self.log_edit = QPlainTextEdit()
        self.log_edit.setReadOnly(True)
        self.log_edit.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        font = QFont("Consolas")
        font.setPointSize(9)
        self.log_edit.setFont(font)
        layout.addWidget(self.log_edit, 1)
        return page

    def _build_tray(self):
        self.tray = QSystemTrayIcon(self)
        self.tray.setIcon(create_status_icon(STATUS_COLORS["paused"]))
        self.tray.setToolTip("CampusKeeper 正在启动")

        menu = self.tray.contextMenu()
        if menu is None:
            menu = QMenu(self)
            self.tray.setContextMenu(menu)

        show_action = QAction("打开主窗口", self)
        show_action.triggered.connect(self.show_main_window)
        self.tray_pause_action = QAction("暂停维护", self)
        self.tray_pause_action.triggered.connect(self.toggle_maintenance)
        check_action = QAction("立即检查", self)
        check_action.triggered.connect(lambda: self.request_action("check"))
        rotate_action = QAction("立即轮替", self)
        rotate_action.triggered.connect(self.confirm_manual_rotation)
        quit_action = QAction("退出", self)
        quit_action.triggered.connect(self.quit_app)

        menu.addAction(show_action)
        menu.addSeparator()
        menu.addAction(self.tray_pause_action)
        menu.addAction(check_action)
        menu.addAction(rotate_action)
        menu.addSeparator()
        menu.addAction(quit_action)
        self.tray.activated.connect(self.tray_activated)
        self.tray.show()

    def _apply_style(self):
        self.setStyleSheet(
            """
            QWidget { color: #20242a; font-family: "Microsoft YaHei UI"; font-size: 13px; }
            QMainWindow, QStackedWidget { background: #f5f6f8; }
            #sidebar { background: #ffffff; border-right: 1px solid #dfe3e8; }
            #brand { font-size: 20px; font-weight: 700; color: #17202a; }
            #versionLabel { color: #747b85; font-size: 11px; }
            #sidebarState { color: #5d6570; font-size: 12px; padding: 8px 4px; }
            #nav { border: none; background: transparent; outline: none; }
            #nav::item { min-height: 38px; padding-left: 10px; border-radius: 5px; }
            #nav::item:selected { background: #e8f1fb; color: #145c9e; font-weight: 600; }
            #nav::item:hover:!selected { background: #f0f2f4; }
            #pageTitle { font-size: 22px; font-weight: 700; color: #18212b; }
            #pageSubtitle { color: #69717c; }
            #statusFrame, #section { background: #ffffff; border: 1px solid #dde2e7; border-radius: 6px; }
            #statusTitle { font-size: 16px; font-weight: 700; }
            #statusMessage { color: #626b76; }
            #fieldLabel { color: #737b85; }
            #fieldValue { font-weight: 600; color: #242a31; }
            QPushButton { background: #ffffff; border: 1px solid #cfd5dc; border-radius: 5px; padding: 7px 12px; min-height: 20px; }
            QPushButton:hover { background: #f0f5fa; border-color: #9eb8d0; }
            QPushButton:pressed { background: #e4edf5; }
            QLineEdit, QSpinBox, QTimeEdit, QComboBox { background: #ffffff; border: 1px solid #cbd2d9; border-radius: 4px; padding: 6px 8px; min-height: 22px; }
            QLineEdit:focus, QSpinBox:focus, QTimeEdit:focus, QComboBox:focus { border-color: #3c7fb1; }
            QTableWidget, QPlainTextEdit { background: #ffffff; border: 1px solid #d9dee4; border-radius: 4px; gridline-color: #e7eaee; }
            QHeaderView::section { background: #eef1f4; padding: 8px; border: none; border-right: 1px solid #d9dee4; font-weight: 600; }
            QTableWidget::item { padding: 7px; }
            QTableWidget::item:selected { background: #dceafb; color: #1d2935; }
            QCheckBox { spacing: 8px; }
            """
        )

    def change_page(self, index: int):
        self.pages.setCurrentIndex(index)
        if index == 1:
            self.refresh_accounts()
        elif index == 2:
            self.worker.request("diagnostics")
        elif index == 4:
            self.refresh_log()
        elif index == 5 and not self.wifi_page.adapter.count() and self.wifi_page.scan_button.isEnabled():
            self.wifi_page.start_scan()

    def update_status(self, status: dict):
        kind = status.get("kind", "working")
        self._last_status_kind = kind
        color = STATUS_COLORS.get(kind, STATUS_COLORS["working"])
        self.status_dot.setStyleSheet(f"background: {color}; border-radius: 9px;")
        self.status_title.setText(status.get("headline", ""))
        self.status_message.setText(status.get("message", ""))
        for key, widget in self.status_values.items():
            widget.setText(str(status.get(key, "-")))

        maintenance_enabled = self.settings.get("maintenance_enabled", True)
        pause_text = "暂停维护" if maintenance_enabled else "恢复维护"
        self.pause_button.setText(pause_text)
        self.tray_pause_action.setText(pause_text)
        self.sidebar_state.setText(status.get("headline", "CampusKeeper"))
        icon = create_status_icon(color)
        self.tray.setIcon(icon)
        self.tray.setToolTip(f"CampusKeeper | {status.get('headline', '')} | {status.get('account', '-')}")

    def selected_account_id(self):
        row = self.account_table.currentRow()
        if row < 0:
            return ""
        item = self.account_table.item(row, 0)
        return str(item.data(Qt.ItemDataRole.UserRole) or "") if item else ""

    def refresh_accounts(self):
        selected_id = self.selected_account_id()
        try:
            accounts = self.account_store.load()
        except Exception as exc:
            QMessageBox.critical(self, "账号池", f"无法读取账号池：{exc}")
            return
        state = self.state_store.load()
        results = state.get("account_results", {})
        self.account_table.setRowCount(len(accounts))
        selected_row = -1
        for row, account in enumerate(accounts):
            if account.id == selected_id:
                selected_row = row
            result = results.get(account.id, {})
            alias = account.alias
            if account.id == state.get("active_account_id") and state.get("active_account_verified"):
                alias += "  [当前]"
            values = (
                alias,
                mask_username(account.username),
                account.operator_text,
                "启用" if account.enabled else "停用",
                result.get("last_used", "-"),
                result.get("last_result", "-"),
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(str(value))
                if column == 0:
                    item.setData(Qt.ItemDataRole.UserRole, account.id)
                if not account.enabled:
                    item.setForeground(QColor("#8a9199"))
                self.account_table.setItem(row, column, item)
        if selected_row >= 0:
            self.account_table.selectRow(selected_row)

    def add_account(self):
        default_alias = f"账号 {len(self.account_store.load()) + 1}"
        dialog = AccountDialog(self, default_alias=default_alias)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.account_store.add(dialog.value())
            self.refresh_accounts()
            self.worker.request("check")

    def edit_account(self):
        account_id = self.selected_account_id()
        if not account_id:
            QMessageBox.information(self, "编辑账号", "请先选择一个账号。")
            return
        account = self.account_store.get(account_id)
        if account is None:
            return
        dialog = AccountDialog(self, account=account)
        if dialog.exec() == QDialog.DialogCode.Accepted:
            self.account_store.update(dialog.value())
            self.refresh_accounts()
            self.worker.request("check")

    def delete_account(self):
        account_id = self.selected_account_id()
        if not account_id:
            QMessageBox.information(self, "删除账号", "请先选择一个账号。")
            return
        account = self.account_store.get(account_id)
        if account is None:
            return
        state = self.state_store.load()
        was_active = state.get("active_account_id") == account_id
        detail = "删除后会立即切换到下一个启用账号。" if was_active else ""
        reply = QMessageBox.question(
            self,
            "删除账号",
            f"确定从本机号池删除“{account.alias}”吗？{detail}",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        self.account_store.delete(account_id)

        def _drop_account(st):
            if was_active:
                st["active_account_id"] = ""
                st["active_account_verified"] = False
            st.get("account_results", {}).pop(account_id, None)

        self.state_store.update(_drop_account)
        self.refresh_accounts()
        remaining = [item for item in self.account_store.load() if item.enabled]
        self.worker.request("rotate" if was_active and remaining else "check")

    def move_account(self, offset: int):
        account_id = self.selected_account_id()
        if not account_id:
            QMessageBox.information(self, "调整顺序", "请先选择一个账号。")
            return
        self.account_store.move(account_id, offset)
        self.refresh_accounts()
        accounts = self.account_store.load()
        row = next((i for i, item in enumerate(accounts) if item.id == account_id), -1)
        if row >= 0:
            self.account_table.selectRow(row)

    def toggle_account(self):
        account_id = self.selected_account_id()
        if not account_id:
            QMessageBox.information(self, "账号状态", "请先选择一个账号。")
            return
        account = self.account_store.get(account_id)
        if account is None:
            return
        state = self.state_store.load()
        was_active = state.get("active_account_id") == account.id and state.get("active_account_verified")
        account.enabled = not account.enabled
        self.account_store.update(account)
        self.refresh_accounts()
        remaining = [item for item in self.account_store.load() if item.enabled]
        self.worker.request("rotate" if was_active and not account.enabled and remaining else "check")

    def confirm_manual_rotation(self):
        if self.settings.get("client_role") == "privacy_only":
            QMessageBox.information(
                self,
                "仅隐私守护模式",
                "当前本机处于「仅隐私守护模式」，不会执行校园网登录或轮替。\n如需参与轮替，请在「设置 → 本机运行角色」中切换为自动主备协作。",
            )
            return
        if self._feedback_action == "rotate":
            self.statusBar().showMessage("立即轮替已受理，请等待当前网络操作收尾。")
            return
        try:
            accounts = [item for item in self.account_store.load() if item.enabled]
        except Exception as exc:
            QMessageBox.warning(self, "立即轮替", f"无法读取账号池：{exc}")
            return
        if not accounts:
            QMessageBox.warning(self, "立即轮替", "号池中没有启用的账号。")
            return
        reply = QMessageBox.question(
            self,
            "立即轮替",
            "这会注销当前维护网卡的会话并切换到下一个账号，期间可能短暂断网。是否继续？",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply == QMessageBox.StandardButton.Yes:
            self.request_action("rotate")

    def request_action(self, action):
        accepted = self.worker.request(action)
        if self._feedback_action == "rotate" and action != "rotate":
            return
        if accepted:
            self._feedback_action = action
            message = ("轮替已受理；如正在认证，将在安全点切换。" if action == "rotate"
                       else f"{ACTION_LABELS[action]}已受理")
            self.statusBar().showMessage(message)
            if action == "rotate" and not self.isVisible():
                self.tray.showMessage("CampusKeeper", message)
        else:
            self.statusBar().showMessage(f"{ACTION_LABELS[action]}已在处理或排队", 5000)

    def update_action_state(self, action, state):
        if action != self._feedback_action or self._really_quit:
            return
        label = ACTION_LABELS[action]
        if state == "running":
            self.statusBar().showMessage(f"正在执行：{label}")
        else:
            self._feedback_action = ""
            detail = {"finished": "已结束", "cancelled": "已让出给轮替", "failed": "发生异常"}[state]
            self.statusBar().showMessage(f"{label}{detail}", 6500)

    def toggle_maintenance(self):
        settings = self.settings_store.load()
        settings["maintenance_enabled"] = not settings.get("maintenance_enabled", True)
        self.settings_store.save(settings)
        self.settings = settings
        self.maintenance_check.setChecked(settings["maintenance_enabled"])
        self.worker.request("cycle")
        self.pause_button.setText("暂停维护" if settings["maintenance_enabled"] else "恢复维护")
        self.tray_pause_action.setText(self.pause_button.text())
        self.statusBar().showMessage("已恢复自动维护" if settings["maintenance_enabled"] else "已暂停自动维护", 5000)

    def load_settings(self):
        settings = self.settings_store.load()
        self.settings = settings
        self.wifi_page.set_target(settings.get("wifi_target", {}))
        if settings.get("wifi_target_error"):
            self.wifi_page.status.setText(settings["wifi_target_error"])
            self.wifi_page.clear_button.setEnabled(True)
        self.interval_spin.setValue(settings["check_interval"])
        self.portal_url_edit.setText(settings.get("portal_url", "http://10.4.66.2"))
        self.auto_update_check.setChecked(settings.get("auto_check_updates", True))
        self.client_role_combo.setCurrentIndex(max(0, self.client_role_combo.findData(settings.get("client_role", "auto"))))
        self.lan_coop_check.setChecked(settings.get("lan_coop_enabled", True))
        self.lan_node_name_edit.setText(settings.get("lan_node_name", ""))
        self.lan_secret_edit.setText(settings.get("lan_coop_secret", ""))
        value = QTime.fromString(settings["rotation_time"], "HH:mm")
        self.rotation_time_edit.setTime(value if value.isValid() else QTime(0, 0))
        self.rotation_mode_combo.setCurrentIndex(max(0, self.rotation_mode_combo.findData(settings["rotation_mode"])))
        self.rotation_strategy_combo.setCurrentIndex(max(0, self.rotation_strategy_combo.findData(settings["rotation_strategy"])))
        self.rotation_window_spin.setValue(settings["rotation_window_minutes"])
        self.rotation_interval_spin.setValue(settings["rotation_interval_hours"])
        self.rotation_jitter_spin.setValue(settings["rotation_jitter_minutes"])
        self.idle_rotation_check.setChecked(settings["idle_rotation_enabled"])
        self.idle_threshold_spin.setValue(settings["idle_threshold_kbps"])
        self.idle_defer_spin.setValue(settings["idle_max_defer_minutes"])
        self.adaptive_probe_check.setChecked(settings["adaptive_probe"])
        self.privacy_log_check.setChecked(settings["privacy_log_mode"])
        self.network_mode_combo.setCurrentIndex(self.network_mode_combo.findData(settings["network_mode"]))
        self.adapter_alias_edit.setText(settings["network_interface_alias"])
        self.maintenance_check.setChecked(settings["maintenance_enabled"])
        self.autostart_check.setChecked(settings["autostart"])
        self.close_to_tray_check.setChecked(settings["close_to_tray"])
        self._sync_rotation_controls()

    def save_settings(self):
        previous = self.settings_store.load()
        portal_url = self.portal_url_edit.text().strip().rstrip("/") or "http://10.4.66.2"
        if not portal_url.lower().startswith(("http://", "https://")):
            QMessageBox.warning(self, "认证门户地址", "门户地址必须以 http:// 或 https:// 开头。")
            return
        settings = {
            **previous,
            "check_interval": self.interval_spin.value(),
            "portal_url": portal_url,
            "auto_check_updates": self.auto_update_check.isChecked(),
            "client_role": self.client_role_combo.currentData(),
            "lan_coop_enabled": self.lan_coop_check.isChecked(),
            "lan_node_name": self.lan_node_name_edit.text().strip(),
            "lan_coop_secret": self.lan_secret_edit.text().strip(),
            "rotation_time": self.rotation_time_edit.time().toString("HH:mm"),
            "rotation_mode": self.rotation_mode_combo.currentData(),
            "rotation_strategy": self.rotation_strategy_combo.currentData(),
            "rotation_window_minutes": self.rotation_window_spin.value(),
            "rotation_interval_hours": self.rotation_interval_spin.value(),
            "rotation_jitter_minutes": self.rotation_jitter_spin.value(),
            "idle_rotation_enabled": self.idle_rotation_check.isChecked(),
            "idle_threshold_kbps": self.idle_threshold_spin.value(),
            "idle_max_defer_minutes": self.idle_defer_spin.value(),
            "adaptive_probe": self.adaptive_probe_check.isChecked(),
            "privacy_log_mode": self.privacy_log_check.isChecked(),
            "network_mode": self.network_mode_combo.currentData(),
            "network_interface_alias": self.adapter_alias_edit.text().strip(),
            "maintenance_enabled": self.maintenance_check.isChecked(),
            "autostart": self.autostart_check.isChecked(),
            "close_to_tray": self.close_to_tray_check.isChecked(),
        }
        self.settings_store.save(settings)
        self.settings = settings
        # Reset cached planned time if schedule mode/window changed so new schedule takes effect cleanly.
        if (
            previous.get("rotation_mode") != settings["rotation_mode"]
            or previous.get("rotation_time") != settings["rotation_time"]
            or previous.get("rotation_window_minutes") != settings["rotation_window_minutes"]
            or previous.get("rotation_interval_hours") != settings["rotation_interval_hours"]
        ):
            def _reset_plan(st):
                st["planned_rotation_date"] = ""
                st["planned_rotation_at"] = ""
                st["next_rotation_at"] = ""
            self.state_store.update(_reset_plan)
        if previous.get("autostart") != settings["autostart"]:
            try:
                set_autostart(settings["autostart"])
            except Exception as exc:
                QMessageBox.warning(self, "开机启动", f"更新计划任务失败：{exc}")
        self.worker.request("cycle")
        QMessageBox.information(self, "设置", "设置已保存。")

    def clear_local_privacy_traces(self):
        reply = QMessageBox.question(
            self,
            "清理本地日志与使用历史",
            "将清空 campus_keeper.log 与账号历史使用时间线。\n已保存的加密账号池和配置不会被删除。是否继续？",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        core.clear_log_file()
        self.state_store.update(lambda st: st.update({"account_results": {}}))
        self.refresh_accounts()
        self.refresh_log()
        self.statusBar().showMessage("已清理本地运行日志与账号历史记录", 5000)

    def configure_doh_dialog(self):
        dialog = QDialog(self)
        dialog.setWindowTitle("配置加密 DNS (DoH)")
        dialog.setMinimumWidth(500)
        layout = QVBoxLayout(dialog)
        layout.setContentsMargins(20, 20, 20, 20)
        layout.setSpacing(12)

        win11_native = privacy_guard.windows_supports_native_doh()
        if win11_native:
            intro_text = (
                "将当前维护网卡切换为全系统 DNS-over-HTTPS (DoH) 加密，防止校园网 DNS 服务器明文记录你访问的网站。\n"
                "• 认证门户 10.4.66.2 为直连 IP，不受 DNS 切换影响。\n"
                "• 若当前校园网屏蔽了阿里/腾讯 DoH IP，将自动探测并无缝切换至 360 安全 DNS (doh.360.cn) 等畅通节点。"
            )
        else:
            intro_text = (
                "检测到当前系统为 Windows 10：CampusKeeper 将自动启动内置「全系统 DoH 加密引擎（127.0.0.53）」，"
                "让 Windows 10 也能和 Windows 11 一样实现浏览器、微信及所有软件的域名全程 HTTPS 加密！\n"
                "• 自动穿透检测：若校园网屏蔽了阿里/腾讯 DoH IP，将自动切换到 360 安全 DNS (doh.360.cn) 等畅通节点。\n"
                "• 内置高速缓存 + 公共备用 DNS 兜底：客户端退出也不会断网；随时可点「恢复自动 DNS」一键回滚。"
            )

        intro = QLabel(intro_text)
        intro.setWordWrap(True)
        layout.addWidget(intro)

        combo = QComboBox()
        current_preset = self.settings.get("local_doh_preset", "alidns")
        for key, preset in privacy_guard.DOH_PRESETS.items():
            ips = ", ".join(ip for ip, _ in preset["servers"])
            combo.addItem(f"{preset['name']} ({ips}) — {preset['note']}", key)
        idx = combo.findData(current_preset)
        if idx >= 0:
            combo.setCurrentIndex(idx)
        layout.addWidget(combo)

        use_local_check = QCheckBox("使用客户端内置 DoH 加密引擎（127.0.0.53，Windows 10 及 CDN 节点专用）")
        use_local_check.setChecked((not win11_native) or bool(self.settings.get("local_doh_enabled", False)))

        strict_check = QCheckBox("严格模式（不写公共备用 DNS；关闭客户端前需手动恢复自动 DNS）")
        strict_check.setChecked(bool(self.settings.get("local_doh_strict", False)))

        def _sync_local_engine_ui():
            key = combo.currentData()
            requires_local = bool(privacy_guard.DOH_PRESETS.get(key, {}).get("requires_local_engine"))
            if (not win11_native) or requires_local:
                use_local_check.setChecked(True)
                use_local_check.setEnabled(False)
            else:
                use_local_check.setEnabled(True)
            strict_check.setEnabled(use_local_check.isChecked())

        combo.currentIndexChanged.connect(_sync_local_engine_ui)
        use_local_check.toggled.connect(lambda checked: strict_check.setEnabled(bool(checked)))
        _sync_local_engine_ui()

        layout.addWidget(use_local_check)
        layout.addWidget(strict_check)

        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        buttons.accepted.connect(dialog.accept)
        buttons.rejected.connect(dialog.reject)
        layout.addWidget(buttons)

        if dialog.exec() == QDialog.DialogCode.Accepted:
            preset_key = combo.currentData()
            self.statusBar().showMessage("正在启动并配置全系统加密 DNS (DoH)…")
            self.worker.request_doh(
                preset_key,
                use_local_engine=use_local_check.isChecked(),
                strict=strict_check.isChecked(),
            )

    def confirm_reset_dns(self):
        reply = QMessageBox.question(
            self,
            "恢复自动 DNS",
            "将当前维护网卡恢复为 DHCP 自动获取 DNS（需要管理员 UAC 授权）。是否继续？",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if reply == QMessageBox.StandardButton.Yes:
            self.statusBar().showMessage("正在请求管理员权限恢复自动 DNS…")
            self.worker.request_doh(None)

    def on_doh_finished(self, ok: bool, message: str):
        if ok:
            self.statusBar().showMessage(message, 6000)
            QMessageBox.information(self, "DNS 配置", message)
        else:
            self.statusBar().showMessage(f"DNS 配置未完成：{message}", 6000)
            QMessageBox.warning(self, "DNS 配置", message)

    def maybe_auto_check_updates(self):
        if not self.settings.get("auto_check_updates", True):
            return
        self.check_for_updates(silent=True)

    def check_for_updates(self, *, silent: bool = False):
        if self._update_check_thread is not None and self._update_check_thread.isRunning():
            return
        if not silent:
            self.check_update_btn.setEnabled(False)
            self.update_status_label.setText(f"当前版本：v{APP_VERSION}（正在检查 GitHub 最新版本…）")
            self.statusBar().showMessage("正在检查 GitHub 最新版本…")
        thread = UpdateCheckThread(APP_VERSION, silent=silent, parent=self)
        thread.checked.connect(self._on_update_checked)
        thread.failed.connect(self._on_update_check_failed)
        self._update_check_thread = thread
        thread.start()

    def _on_update_checked(self, info: dict, silent: bool):
        self.check_update_btn.setEnabled(True)
        release: updater.ReleaseInfo = info["release"]
        latest = info["latest_version"]
        if info["has_update"]:
            self._latest_release = release
            self.apply_update_btn.setEnabled(bool(info["can_auto_upgrade"]))
            extra = "" if info["can_auto_upgrade"] else "（源码运行模式请前往 GitHub 下载安装包）"
            self.update_status_label.setText(f"当前版本：v{APP_VERSION} → 发现新版本 v{latest}{extra}")
            msg = f"发现新版本 CampusKeeper v{latest}，可在「设置」中点击「一键更新」。"
            self.statusBar().showMessage(msg, 8000)
            if silent:
                self.tray.showMessage("CampusKeeper 有新版本", msg, QSystemTrayIcon.MessageIcon.Information, 5000)
            else:
                notes_preview = (release.notes[:400] + "…") if len(release.notes) > 400 else (release.notes or "无详细更新说明")
                QMessageBox.information(
                    self,
                    "发现新版本",
                    f"当前版本：v{APP_VERSION}\n最新版本：v{latest}\n\n更新内容：\n{notes_preview}",
                )
        else:
            self._latest_release = None
            self.apply_update_btn.setEnabled(False)
            self.update_status_label.setText(f"当前版本：v{APP_VERSION}（已是最新版本）")
            if not silent:
                self.statusBar().showMessage(f"当前 v{APP_VERSION} 已是最新版本", 5000)
                QMessageBox.information(self, "检查更新", f"当前 v{APP_VERSION} 已是最新版本。")

    def _on_update_check_failed(self, error_msg: str, silent: bool):
        self.check_update_btn.setEnabled(True)
        if not silent:
            self.update_status_label.setText(f"当前版本：v{APP_VERSION}（检查更新失败）")
            self.statusBar().showMessage(f"检查更新失败：{error_msg}", 6000)
            QMessageBox.warning(self, "检查更新失败", error_msg)

    def start_one_click_update(self):
        release = self._latest_release
        if release is None:
            return
        if not getattr(sys, "frozen", False):
            QMessageBox.information(self, "一键更新", "当前为 Python 源码运行模式，请通过 git pull 或 GitHub Release 安装程序更新。")
            return
        if self._update_download_thread is not None and self._update_download_thread.isRunning():
            return
        size_mb = f"{release.upgrade_asset_size / (1024 * 1024):.1f} MB" if release.upgrade_asset_size else "未知大小"
        reply = QMessageBox.question(
            self,
            "一键更新 CampusKeeper",
            f"准备下载并原地升级到 v{release.version}（约 {size_mb}）。\n"
            "升级前会自动校验 SHA-256 并备份旧版本，加密账号池、设置和驱动完全保留。\n"
            "升级期间客户端会短暂重启，是否继续？",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.Yes,
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        self.check_update_btn.setEnabled(False)
        self.apply_update_btn.setEnabled(False)
        self.update_progress.setValue(0)
        self.update_progress.setVisible(True)
        self.update_status_label.setText(f"正在下载 v{release.version} 升级包并校验完整性…")
        thread = UpdateDownloadThread(release, parent=self)
        thread.progress.connect(self._on_update_progress)
        thread.staged.connect(self._on_update_staged)
        thread.failed.connect(self._on_update_download_failed)
        self._update_download_thread = thread
        thread.start()

    def _on_update_progress(self, downloaded: int, total: int):
        if total > 0:
            pct = min(100, int(downloaded * 100 / total))
            self.update_progress.setRange(0, 100)
            self.update_progress.setValue(pct)
            self.statusBar().showMessage(f"正在下载更新：{downloaded / (1024 * 1024):.1f} / {total / (1024 * 1024):.1f} MB ({pct}%)")
        else:
            self.update_progress.setRange(0, 0)
            self.statusBar().showMessage(f"正在下载更新：{downloaded / (1024 * 1024):.1f} MB…")

    def _on_update_staged(self, upgrader_ps1: str, _stage_dir: str):
        self.update_progress.setValue(100)
        self.update_status_label.setText("校验通过！正在重启并应用新版…")
        target_dir = os.path.dirname(os.path.abspath(sys.executable))
        try:
            updater.launch_in_place_upgrade(upgrader_ps1, target_dir, os.getpid())
        except Exception as exc:
            self._on_update_download_failed(f"启动升级器失败：{exc}")
            return
        self._updating_exit = True
        self.quit_app()
        # Hard failsafe during auto-update so the detached upgrader never times out waiting for exit.
        QTimer.singleShot(4000, lambda: os._exit(0))

    def _on_update_download_failed(self, error_msg: str):
        self.update_progress.setVisible(False)
        self.check_update_btn.setEnabled(True)
        self.apply_update_btn.setEnabled(self._latest_release is not None and bool(getattr(sys, "frozen", False)))
        self.update_status_label.setText(f"当前版本：v{APP_VERSION}（更新未完成）")
        self.statusBar().showMessage(f"更新失败：{error_msg}", 6000)
        QMessageBox.warning(self, "一键更新失败", error_msg)

    def open_github_releases(self):
        url = self._latest_release.html_url if self._latest_release else updater.RELEASES_PAGE_URL
        QDesktopServices.openUrl(QUrl(url))

    def wifi_connection_finished(self, result):
        self.wifi_page.finished(result)
        self.load_settings()
        self.worker.request("check")

    def clear_wifi_target(self):
        reply = QMessageBox.question(self, "取消指定 WiFi", "停止重连指定 WiFi？当前连接及 Windows 已保存密码会保留。",
                                     QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                                     QMessageBox.StandardButton.No)
        if reply != QMessageBox.StandardButton.Yes:
            return
        settings = self.settings_store.load()
        settings["wifi_target"] = {}
        self.settings_store.save(settings)
        self.wifi_page.set_target({})
        self.wifi_page.status.setText("已取消指定；当前连接未断开")
        self.worker.request("check")

    def ensure_startup_task(self):
        if not self.settings_store.load().get("autostart", True):
            return
        status = get_autostart_status()
        if status.get("healthy"):
            return
        try:
            set_autostart(True)
            self.worker.request("diagnostics")
        except Exception as exc:
            core.logger.warning("自动修复开机启动失败：%s", exc)

    def repair_startup(self):
        try:
            set_autostart(True)
            settings = self.settings_store.load()
            settings["autostart"] = True
            self.settings_store.save(settings)
            self.autostart_check.setChecked(True)
            QMessageBox.information(self, "开机启动", "开机启动任务已修复。")
            self.worker.request("diagnostics")
        except Exception as exc:
            QMessageBox.critical(self, "开机启动", f"修复失败：{exc}")

    def update_diagnostics(self, result: dict):
        labels = {
            "app_version": "客户端版本",
            "lan_coop_status": "局域网协作状态",
            "lan_peers": "同 WiFi 发现节点",
            "privacy_dns": "DNS 隐私状态",
            "privacy_dns_tip": "DNS 加固建议",
            "privacy_tunnel": "加密隧道检测",
            "privacy_rotation": "轮替匿名度评估",
            "privacy_proxy_isolation": "登录代理隔离",
            "privacy_probe_stealth": "探活特征控制",
            "privacy_boundary": "隐私保护边界",
            "network_mode": "维护模式",
            "wifi_target": "目标 WiFi",
            "network_adapter": "维护网卡",
            "network_external": "外网连接",
            "portal_state": "认证门户",
            "edge_version": "Microsoft Edge",
            "driver_version": "EdgeDriver",
            "driver_compatible": "驱动兼容性",
            "driver_path": "驱动路径",
            "driver_update": "驱动更新",
            "driver_error": "驱动错误",
            "autostart": "开机启动",
            "autostart_action": "启动程序",
            "autostart_workdir": "工作目录",
            "last_task_result": "计划任务结果",
        }
        ordered_keys = [key for key in labels if key in result]
        self.diagnostics_table.setRowCount(len(ordered_keys))
        for row, key in enumerate(ordered_keys):
            self.diagnostics_table.setItem(row, 0, QTableWidgetItem(labels[key]))
            val_item = QTableWidgetItem(str(result[key]))
            if key == "privacy_dns":
                text = str(result[key])
                if "明文内网" in text:
                    val_item.setForeground(QColor("#c43838"))
                elif "已开启 DoH" in text or "已开启内置 DoH" in text:
                    val_item.setForeground(QColor("#178447"))
            self.diagnostics_table.setItem(row, 1, val_item)
        self.diagnostics_table.resizeRowsToContents()

    def show_operation_result(self, message: str, success: bool):
        icon = QSystemTrayIcon.MessageIcon.Information if success else QSystemTrayIcon.MessageIcon.Warning
        self.tray.showMessage("CampusKeeper", message, icon, 5000)
        self.refresh_accounts()

    def refresh_log(self):
        try:
            if not os.path.exists(core.LOG_PATH):
                self.log_edit.setPlainText("暂无日志。")
                return
            max_bytes = 128 * 1024
            size = os.path.getsize(core.LOG_PATH)
            with open(core.LOG_PATH, "rb") as file:
                if size > max_bytes:
                    file.seek(-max_bytes, os.SEEK_END)
                    raw = file.read()
                    nl = raw.find(b"\n")
                    if nl >= 0:
                        raw = raw[nl + 1 :]
                else:
                    raw = file.read()
            lines = raw.decode("utf-8", errors="replace").splitlines(keepends=True)
            self.log_edit.setPlainText("".join(lines[-600:]))
            scrollbar = self.log_edit.verticalScrollBar()
            scrollbar.setValue(scrollbar.maximum())
        except Exception as exc:
            self.log_edit.setPlainText(f"读取日志失败：{exc}")

    def refresh_log_if_visible(self):
        if self.pages.currentIndex() == 4:
            self.refresh_log()

    def open_log_file(self):
        try:
            if not os.path.exists(core.LOG_PATH):
                with open(core.LOG_PATH, "a", encoding="utf-8"):
                    pass
            os.startfile(core.LOG_PATH)
        except Exception as exc:
            QMessageBox.warning(self, "运行日志", f"打开日志失败：{exc}")

    def tray_activated(self, reason):
        if reason in (
            QSystemTrayIcon.ActivationReason.Trigger,
            QSystemTrayIcon.ActivationReason.DoubleClick,
        ):
            self.show_main_window()

    def show_main_window(self):
        self.showNormal()
        self.center_on_primary_screen()
        self.raise_()
        self.activateWindow()

    def center_on_primary_screen(self):
        screen = QApplication.primaryScreen()
        if screen is None:
            return
        available = screen.availableGeometry()
        frame = self.frameGeometry()
        frame.moveCenter(available.center())
        self.move(frame.topLeft())

    def closeEvent(self, event):
        if self._really_quit:
            event.accept()
            return
        if self.settings.get("close_to_tray", True):
            event.ignore()
            self.hide()
            self.tray.showMessage(
                "CampusKeeper",
                "客户端仍在托盘中维护网络连接。",
                QSystemTrayIcon.MessageIcon.Information,
                2500,
            )
            return
        event.ignore()
        self.quit_app()

    def quit_app(self):
        if self._really_quit:
            return
        self._really_quit = True
        self.statusBar().showMessage("正在结束网络任务并退出…")
        self.worker.stop()
        if not self.worker.isRunning():
            self.finish_quit()
        else:
            QTimer.singleShot(3000, self.finish_quit)

    def finish_quit(self):
        if not self._really_quit:
            return
        self.tray.hide()
        if hasattr(self, "_wakeup_server") and self._wakeup_server is not None:
            try:
                self._wakeup_server.close()
            except Exception:
                pass
        app_inst = QApplication.instance()
        lock = getattr(app_inst, "instance_lock", None)
        if lock is not None:
            try:
                lock.unlock()
            except Exception:
                pass
        self.hide()
        if app_inst is not None:
            app_inst.exit(0)


def main():
    core.maybe_reset_log_for_new_day()
    app = QApplication(sys.argv)
    app.setApplicationName("CampusKeeper")
    app.setOrganizationName("CampusKeeper")
    app.setQuitOnLastWindowClosed(False)

    ipc_name = "CampusKeeper_SingleInstance_Wakeup"
    lock_path = os.path.join(get_app_data_dir(), "campus_keeper_app.lock")
    instance_lock = QLockFile(lock_path)
    instance_lock.setStaleLockTime(0)
    if not instance_lock.tryLock(100):
        # Wake up the already running instance instead of only showing an info dialog.
        sock = QLocalSocket()
        sock.connectToServer(ipc_name)
        if sock.waitForConnected(500):
            sock.write(b"SHOW\n")
            sock.flush()
            sock.waitForBytesWritten(500)
            sock.disconnectFromServer()
            return 0
        QMessageBox.information(None, "CampusKeeper", "CampusKeeper 客户端已经在运行。")
        return 0
    app.instance_lock = instance_lock

    window = MainWindow()

    QLocalServer.removeServer(ipc_name)
    wakeup_server = QLocalServer(window)

    def _handle_wakeup():
        while wakeup_server.hasPendingConnections():
            conn = wakeup_server.nextPendingConnection()
            if conn is not None:
                conn.readAll()
                conn.disconnectFromServer()
        window.show_main_window()

    wakeup_server.newConnection.connect(_handle_wakeup)
    wakeup_server.listen(ipc_name)
    window._wakeup_server = wakeup_server

    if "--minimized" not in sys.argv or not window.account_store.load():
        window.show()
        window.center_on_primary_screen()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
