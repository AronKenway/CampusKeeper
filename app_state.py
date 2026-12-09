import json
import os
import threading
from copy import deepcopy

from account_store import get_app_data_dir
from wifi_manager import normalize_target, WifiError


DEFAULT_SETTINGS = {
    "check_interval": 20,
    "portal_url": "http://10.4.66.2",
    "auto_check_updates": True,
    "client_role": "auto",  # auto | prefer_leader | standby_only | privacy_only
    "lan_coop_enabled": True,
    "lan_node_name": "",
    "lan_coop_secret": "",
    "rotation_time": "00:00",
    "rotation_mode": "daily_fixed",  # daily_fixed | daily_window | interval
    "rotation_strategy": "sequential",  # sequential | shuffle | lru
    "rotation_window_minutes": 90,
    "rotation_interval_hours": 6,
    "rotation_jitter_minutes": 30,
    "idle_rotation_enabled": False,
    "idle_threshold_kbps": 64,
    "idle_max_defer_minutes": 30,
    "adaptive_probe": True,
    "privacy_log_mode": False,
    "local_doh_enabled": False,
    "local_doh_preset": "alidns",
    "local_doh_strict": False,
    "wired_interface_alias": "",
    "network_mode": "auto",
    "network_interface_alias": None,
    "wifi_target": {},
    "maintenance_enabled": True,
    "close_to_tray": True,
    "autostart": True,
}

DEFAULT_RUNTIME_STATE = {
    "active_account_id": "",
    "active_account_verified": False,
    "last_rotation_date": "",
    "planned_rotation_date": "",
    "planned_rotation_at": "",
    "next_rotation_at": "",
    "account_results": {},
}


class JsonStore:
    def __init__(self, filename: str, defaults: dict):
        self.path = os.path.join(get_app_data_dir(), filename)
        self.defaults = defaults
        self._lock = threading.RLock()

    def load(self) -> dict:
        with self._lock:
            result = deepcopy(self.defaults)
            if not os.path.exists(self.path):
                return result
            try:
                with open(self.path, "r", encoding="utf-8") as file:
                    value = json.load(file)
                if isinstance(value, dict):
                    result.update(value)
            except Exception:
                return result
            return result

    def save(self, value: dict):
        with self._lock:
            os.makedirs(os.path.dirname(self.path), exist_ok=True)
            temp_path = self.path + ".tmp"
            with open(temp_path, "w", encoding="utf-8") as file:
                json.dump(value, file, ensure_ascii=False, indent=2)
                file.flush()
                os.fsync(file.fileno())
            os.replace(temp_path, self.path)

    def update(self, mutator):
        """Atomically load, mutate, and save JSON state under the store lock."""
        with self._lock:
            current = self.load()
            updated = mutator(current)
            target = current if updated is None else updated
            self.save(target)
            return target


class SettingsStore(JsonStore):
    def __init__(self):
        super().__init__("settings.json", DEFAULT_SETTINGS)

    def load(self) -> dict:
        value = super().load()
        value["check_interval"] = max(10, min(600, int(value.get("check_interval", 20))))
        portal_url = str(value.get("portal_url") or DEFAULT_SETTINGS["portal_url"]).strip().rstrip("/")
        if not portal_url.lower().startswith(("http://", "https://")):
            portal_url = DEFAULT_SETTINGS["portal_url"]
        value["portal_url"] = portal_url
        if not isinstance(value.get("rotation_time"), str) or ":" not in value["rotation_time"]:
            value["rotation_time"] = "00:00"
        if value.get("rotation_mode") not in ("daily_fixed", "daily_window", "interval"):
            value["rotation_mode"] = "daily_fixed"
        if value.get("rotation_strategy") not in ("sequential", "shuffle", "lru"):
            value["rotation_strategy"] = "sequential"
        value["rotation_window_minutes"] = max(15, min(360, int(value.get("rotation_window_minutes", 90))))
        value["rotation_interval_hours"] = max(1, min(24, int(value.get("rotation_interval_hours", 6))))
        value["rotation_jitter_minutes"] = max(0, min(180, int(value.get("rotation_jitter_minutes", 30))))
        value["idle_threshold_kbps"] = max(8, min(1024, int(value.get("idle_threshold_kbps", 64))))
        value["idle_max_defer_minutes"] = max(5, min(180, int(value.get("idle_max_defer_minutes", 30))))
        if value.get("client_role") not in ("auto", "prefer_leader", "standby_only", "privacy_only"):
            value["client_role"] = "auto"
        value["lan_node_name"] = str(value.get("lan_node_name") or "").strip()[:32]
        value["lan_coop_secret"] = str(value.get("lan_coop_secret") or "").strip()[:64]
        if value.get("local_doh_preset") not in ("alidns", "dnspod", "cloudflare"):
            value["local_doh_preset"] = "alidns"
        for key in (
            "maintenance_enabled",
            "close_to_tray",
            "autostart",
            "auto_check_updates",
            "lan_coop_enabled",
            "idle_rotation_enabled",
            "adaptive_probe",
            "privacy_log_mode",
            "local_doh_enabled",
            "local_doh_strict",
        ):
            value[key] = bool(value.get(key, DEFAULT_SETTINGS[key]))
        value["wired_interface_alias"] = str(value.get("wired_interface_alias") or "")
        if value.get("network_mode") not in ("auto", "wired", "wifi"):
            value["network_mode"] = "auto"
        alias = value.get("network_interface_alias")
        value["network_interface_alias"] = str(
            value["wired_interface_alias"] if alias is None else alias
        ).strip()
        value["wifi_target_error"] = ""
        try:
            value["wifi_target"] = normalize_target(value.get("wifi_target"))
        except WifiError as exc:
            value["wifi_target_error"] = str(exc)
            value["wifi_target"] = {}
        return value

    def save(self, value: dict):
        value = dict(value)
        value["wifi_target"] = normalize_target(value.get("wifi_target"))
        value.pop("wifi_target_error", None)
        super().save(value)


class RuntimeStateStore(JsonStore):
    def __init__(self):
        super().__init__("runtime_state.json", DEFAULT_RUNTIME_STATE)


def mask_username(username: str) -> str:
    value = str(username or "")
    if len(value) <= 4:
        return "*" * len(value)
    if len(value) <= 7:
        return value[:2] + "*" * (len(value) - 4) + value[-2:]
    return value[:4] + "*" * (len(value) - 6) + value[-2:]


def next_enabled_account(accounts, active_account_id: str = "", excluded_ids=None):
    excluded = set(excluded_ids or [])
    enabled = [item for item in accounts if item.enabled and item.id not in excluded]
    if not enabled:
        return None

    all_enabled = [item for item in accounts if item.enabled]
    active_index = next(
        (index for index, item in enumerate(all_enabled) if item.id == active_account_id),
        -1,
    )
    for step in range(1, len(all_enabled) + 1):
        candidate = all_enabled[(active_index + step) % len(all_enabled)]
        if candidate.id not in excluded:
            return candidate
    return None

