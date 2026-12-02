from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox, QComboBox, QFormLayout, QHBoxLayout, QLabel, QLineEdit,
    QMessageBox, QPushButton, QVBoxLayout, QWidget,
)

from wifi_manager import WifiError, WifiRequest, build_profile


class WifiPage(QWidget):
    scan_requested = Signal()
    connect_requested = Signal(object)
    clear_requested = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(28, 24, 28, 24)
        layout.setSpacing(16)
        title = QLabel("WiFi")
        title.setObjectName("pageTitle")
        layout.addWidget(title)
        self.target_label = QLabel("维护目标：未指定")
        self.target_label.setTextFormat(Qt.TextFormat.PlainText)
        self.target_label.setWordWrap(True)
        layout.addWidget(self.target_label)

        form = QFormLayout()
        form.setSpacing(12)
        self.adapter = QComboBox()
        self.adapter.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.adapter.setMinimumContentsLength(20)
        self.adapter.currentIndexChanged.connect(self.update_networks)
        self.ssid = QComboBox()
        self.ssid.setEditable(True)
        self.ssid.setInsertPolicy(QComboBox.InsertPolicy.NoInsert)
        self.ssid.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
        self.ssid.setMinimumContentsLength(20)
        self.ssid.lineEdit().setPlaceholderText("WiFi 名称（SSID）")
        self.ssid.currentIndexChanged.connect(self.select_network)
        self.ssid.editTextChanged.connect(self.ssid_edited)
        self.security = QComboBox()
        for label, value in (("WPA2-Personal / AES", "wpa2"), ("WPA3-Personal / SAE", "wpa3"), ("开放网络（无密码）", "open"), ("Windows 已保存配置", "saved")):
            self.security.addItem(label, value)
        self.password = QLineEdit()
        self.password.setEchoMode(QLineEdit.EchoMode.Password)
        self.password.setPlaceholderText("WiFi 密码")
        self.password.setToolTip("只交给 Windows 保存，不写入客户端配置或日志。")
        self.security.currentIndexChanged.connect(self.security_changed)
        self.show_password = QCheckBox("显示密码")
        self.show_password.toggled.connect(lambda checked: self.password.setEchoMode(
            QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password))
        self.hidden = QCheckBox("隐藏网络")
        self.portal_auth = QCheckBox("校园网账号认证与凌晨轮替")
        self.portal_auth.setToolTip("仅用于当前校园网认证系统；普通家用或办公 WiFi 请保持关闭。")
        form.addRow("无线网卡", self.adapter)
        form.addRow("WiFi 名称", self.ssid)
        form.addRow("安全类型", self.security)
        form.addRow("WiFi 密码", self.password)
        form.addRow("", self.show_password)
        form.addRow("", self.hidden)
        form.addRow("", self.portal_auth)
        layout.addLayout(form)

        buttons = QHBoxLayout()
        self.scan_button = QPushButton("扫描 WiFi")
        self.scan_button.setIcon(self.style().standardIcon(self.style().StandardPixmap.SP_BrowserReload))
        self.scan_button.clicked.connect(self.start_scan)
        self.connect_button = QPushButton("保存并连接")
        self.connect_button.setIcon(self.style().standardIcon(self.style().StandardPixmap.SP_DialogApplyButton))
        self.connect_button.clicked.connect(self.submit)
        self.clear_button = QPushButton("取消指定")
        self.clear_button.setIcon(self.style().standardIcon(self.style().StandardPixmap.SP_DialogCancelButton))
        self.clear_button.setToolTip("停止指定 WiFi 的重连，不断开当前网络，不删除 Windows 已保存配置。")
        self.clear_button.clicked.connect(self.clear_requested.emit)
        for button in (self.scan_button, self.connect_button, self.clear_button):
            buttons.addWidget(button)
        buttons.addStretch()
        layout.addLayout(buttons)
        self.status = QLabel("尚未扫描")
        self.status.setTextFormat(Qt.TextFormat.PlainText)
        self.status.setWordWrap(True)
        layout.addWidget(self.status)
        layout.addStretch()
        self.target = {}
        self.set_busy(False)

    def set_target(self, target):
        self.target = target or {}
        self.target_label.setText("维护目标：" + (self.target.get("ssid") or "未指定"))
        self.clear_button.setEnabled(bool(self.target))

    def set_busy(self, busy):
        for control in (self.adapter, self.ssid, self.security, self.password, self.show_password,
                        self.hidden, self.portal_auth, self.scan_button, self.connect_button):
            control.setEnabled(not busy)
        self.clear_button.setEnabled(not busy and bool(self.target))
        if not busy:
            self.security_changed()

    def start_scan(self):
        self.set_busy(True)
        self.status.setText("正在扫描…")
        self.scan_requested.emit()

    def apply_scan(self, result):
        previous = self.adapter.currentData() or {}
        desired_guid = previous.get("guid") or self.target.get("interface_guid")
        self.adapter.blockSignals(True)
        self.adapter.clear()
        interfaces = result.get("interfaces", [])
        for interface in interfaces:
            self.adapter.addItem(interface["description"], interface)
        selected = next((i for i, row in enumerate(interfaces) if row["guid"] == desired_guid), 0)
        self.adapter.setCurrentIndex(selected)
        self.adapter.blockSignals(False)
        self.set_busy(False)
        self.update_networks()
        self.status.setText(result.get("error") or ("扫描完成" if interfaces else "未检测到无线网卡"))

    def update_networks(self):
        interface = self.adapter.currentData() or {}
        self.adapter.setToolTip(interface.get("description", ""))
        current = self.ssid.currentText() or self.target.get("ssid", "")
        self.ssid.blockSignals(True)
        self.ssid.clear()
        seen = set()
        for row in interface.get("networks", []):
            key = (row["ssid_hex"], row["security"], row["profile"])
            if key in seen:
                continue
            seen.add(key)
            self.ssid.addItem(row["ssid"], row)
        if current:
            index = self.ssid.findText(current)
            self.ssid.setCurrentIndex(index)
            if index < 0:
                self.ssid.setEditText(current)
        self.ssid.blockSignals(False)
        self.select_network()

    def select_network(self):
        row = self.ssid.currentData() or {}
        security = "saved" if row.get("profile") else row.get("security", "wpa2")
        self.security.setCurrentIndex(self.security.findData(security))
        self.password.clear()
        self.show_password.setChecked(False)
        self.hidden.setChecked(False)
        self.portal_auth.setChecked(bool(self.target.get("portal_auth")) if self.ssid.currentText() == self.target.get("ssid") else False)

    def security_changed(self):
        required = self.security.currentData() in ("wpa2", "wpa3")
        self.password.setEnabled(required and self.security.isEnabled())
        self.show_password.setEnabled(required and self.security.isEnabled())
        if not required:
            self.password.clear()
            self.show_password.setChecked(False)

    def ssid_edited(self, text):
        row = self.ssid.currentData() or {}
        if row.get("ssid") != text and self.security.currentData() == "saved":
            self.security.setCurrentIndex(self.security.findData("wpa2"))

    def request_value(self):
        interface = self.adapter.currentData() or {}
        if not interface.get("guid"):
            raise WifiError("请先扫描并选择无线网卡")
        row = self.ssid.currentData() or {}
        text = self.ssid.currentText()  # SSIDs may legitimately contain spaces.
        if row.get("ssid") != text:
            row = {}
        request = WifiRequest(
            interface["guid"], text, self.security.currentData(), self.password.text(),
            ssid_hex=row.get("ssid_hex", ""), profile=row.get("profile", ""),
            hidden=self.hidden.isChecked(), portal_auth=self.portal_auth.isChecked(),
        )
        request.raw_ssid()
        if request.security == "saved":
            if not request.profile:
                raise WifiError("请从扫描列表中选择 Windows 已保存的网络，或改用 WPA2 并输入密码")
        else:
            build_profile(request)
        return request

    def submit(self):
        try:
            request = self.request_value()
        except WifiError as exc:
            self.status.setText(str(exc))
            return
        reply = QMessageBox.question(self, "连接 WiFi",
            f"将连接到「{request.ssid}」，并设为唯一 WiFi 维护目标。当前网络可能短暂中断，密码由 Windows 保存。是否继续？",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No, QMessageBox.StandardButton.No)
        if reply != QMessageBox.StandardButton.Yes:
            request.password = ""
            return
        self.password.clear()
        self.show_password.setChecked(False)
        self.set_busy(True)
        self.status.setText("正在保存并连接…")
        self.connect_requested.emit(request)

    def finished(self, result):
        self.set_busy(False)
        self.set_target(result.get("target", {}))
        self.status.setText(result["message"])
