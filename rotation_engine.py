"""Anti-pattern account rotation planner and resilient never-give-up retry tracker."""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta
from typing import Any


ROTATION_MODES = {
    "daily_fixed": "每日固定时间",
    "daily_window": "每日随机时间窗口（推荐）",
    "interval": "按在线时长随机轮替",
}

ROTATION_STRATEGIES = {
    "sequential": "按列表顺序轮替",
    "shuffle": "随机洗牌轮替（反规律）",
    "lru": "最少使用优先（均衡分摊）",
}

_sysrand = secrets.SystemRandom()


def parse_clock(rotation_text: str) -> tuple[int, int]:
    text = str(rotation_text or "00:00")
    try:
        hour, minute = map(int, text.split(":", 1))
        if 0 <= hour < 24 and 0 <= minute < 60:
            return hour, minute
    except ValueError:
        pass
    return 0, 0


def _parse_iso(value: str) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    try:
        return datetime.fromisoformat(value)
    except ValueError:
        return None


def _ensure_daily_window_target(settings: dict[str, Any], state: dict[str, Any], now: datetime) -> tuple[datetime, bool]:
    """Ensure today's randomized rotation target exists in state; return (target_dt, mutated)."""
    today = now.date().isoformat()
    hour, minute = parse_clock(settings.get("rotation_time", "00:00"))
    window_minutes = max(15, min(360, int(settings.get("rotation_window_minutes", 90))))
    window_start = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    window_end = window_start + timedelta(minutes=window_minutes)

    planned_date = state.get("planned_rotation_date")
    planned_dt = _parse_iso(state.get("planned_rotation_at", ""))
    if planned_date == today and planned_dt is not None and window_start <= planned_dt <= window_end:
        return planned_dt, False

    offset_seconds = _sysrand.randint(0, window_minutes * 60)
    target = window_start + timedelta(seconds=offset_seconds)
    state["planned_rotation_date"] = today
    state["planned_rotation_at"] = target.isoformat(timespec="seconds")
    return target, True


def _ensure_interval_target(settings: dict[str, Any], state: dict[str, Any], now: datetime) -> tuple[datetime, bool]:
    """Ensure an interval-based next_rotation_at exists in state; return (target_dt, mutated)."""
    existing = _parse_iso(state.get("next_rotation_at", ""))
    if existing is not None:
        return existing, False
    target = compute_next_interval_rotation(settings, now)
    state["next_rotation_at"] = target.isoformat(timespec="seconds")
    return target, True


def compute_next_interval_rotation(settings: dict[str, Any], now: datetime) -> datetime:
    base_hours = max(1, min(24, int(settings.get("rotation_interval_hours", 6))))
    jitter_min = max(0, min(180, int(settings.get("rotation_jitter_minutes", 30))))
    base_seconds = base_hours * 3600
    jitter_seconds = min(jitter_min * 60, max(0, base_seconds - 600))
    delta = base_seconds + (_sysrand.randint(-jitter_seconds, jitter_seconds) if jitter_seconds > 0 else 0)
    return now + timedelta(seconds=max(600, delta))


def is_rotation_due(settings: dict[str, Any], state: dict[str, Any], now: datetime) -> tuple[bool, bool]:
    """Check whether a scheduled rotation is due. Returns (is_due, state_mutated)."""
    mode = settings.get("rotation_mode", "daily_fixed")
    today = now.date().isoformat()

    if mode == "interval":
        target, mutated = _ensure_interval_target(settings, state, now)
        return now >= target, mutated

    if mode == "daily_window":
        if state.get("last_rotation_date") == today:
            return False, False
        target, mutated = _ensure_daily_window_target(settings, state, now)
        return now >= target, mutated

    # Default: daily_fixed
    hour, minute = parse_clock(settings.get("rotation_time", "00:00"))
    reached = (now.hour, now.minute) >= (hour, minute)
    return reached and state.get("last_rotation_date") != today, False


def record_rotation_completed(
    settings: dict[str, Any],
    state: dict[str, Any],
    now: datetime,
    *,
    scheduled: bool,
) -> None:
    """Update rotation schedule state after a successful rotation.

    Manual rotation never swallows a scheduled daily rotation (daily_fixed / daily_window),
    whereas in interval mode it restarts the interval countdown from now.
    """
    mode = settings.get("rotation_mode", "daily_fixed")
    if mode == "interval":
        state["next_rotation_at"] = compute_next_interval_rotation(settings, now).isoformat(timespec="seconds")
        state["last_rotation_date"] = now.date().isoformat()
        return

    if scheduled:
        state["last_rotation_date"] = now.date().isoformat()
        state["planned_rotation_date"] = ""
        state["planned_rotation_at"] = ""


def seconds_until_next_rotation(settings: dict[str, Any], state: dict[str, Any], now: datetime) -> float:
    """Return seconds until next scheduled rotation (for worker wake-up scheduling)."""
    mode = settings.get("rotation_mode", "daily_fixed")
    today = now.date().isoformat()

    if mode == "interval":
        target = _parse_iso(state.get("next_rotation_at", ""))
        if target is None:
            return float(max(10, int(settings.get("check_interval", 20))))
        return max(1.0, (target - now).total_seconds())

    if mode == "daily_window":
        if state.get("last_rotation_date") != today:
            planned = _parse_iso(state.get("planned_rotation_at", ""))
            if state.get("planned_rotation_date") == today and planned is not None:
                if planned > now:
                    return (planned - now).total_seconds()
                return 1.0
        hour, minute = parse_clock(settings.get("rotation_time", "00:00"))
        next_start = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
        if next_start <= now:
            next_start += timedelta(days=1)
        return max(1.0, (next_start - now).total_seconds())

    # daily_fixed
    hour, minute = parse_clock(settings.get("rotation_time", "00:00"))
    next_rotation = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if next_rotation <= now:
        next_rotation += timedelta(days=1)
    return max(1.0, (next_rotation - now).total_seconds())


def format_next_rotation_label(
    settings: dict[str, Any],
    state: dict[str, Any],
    now: datetime | None = None,
    *,
    idle_deferred_until: datetime | None = None,
) -> str:
    """Human-readable next rotation text for the Dashboard."""
    now = now or datetime.now()
    if idle_deferred_until is not None and idle_deferred_until > now:
        return f"等待空闲切换（最晚 {idle_deferred_until.strftime('%H:%M')}）"

    mode = settings.get("rotation_mode", "daily_fixed")
    if mode == "interval":
        target = _parse_iso(state.get("next_rotation_at", ""))
        if target is None:
            hours = int(settings.get("rotation_interval_hours", 6))
            return f"约每 {hours} 小时随机"
        if target <= now:
            return "即将轮替"
        day_tag = "今天 " if target.date() == now.date() else "明天 "
        return f"{day_tag}{target.strftime('%H:%M')}（随机间隔）"

    if mode == "daily_window":
        today = now.date().isoformat()
        planned = _parse_iso(state.get("planned_rotation_at", ""))
        if state.get("last_rotation_date") != today and state.get("planned_rotation_date") == today and planned:
            if planned <= now:
                return "即将轮替"
            return f"今天 {planned.strftime('%H:%M')}（随机窗口）"
        start = str(settings.get("rotation_time") or "00:00")
        window = int(settings.get("rotation_window_minutes", 90))
        return f"明日 {start} 起 {window} 分钟内随机"

    clock = str(settings.get("rotation_time") or "00:00")
    return f"每天 {clock}"


class AccountHealthTracker:
    """Tracks temporary per-account cooldowns and round-level capped retry backoff.

    Design principle: NEVER permanently give up when network is offline.
    Cooled accounts are deprioritized behind healthy accounts, but always included
    as fallback so transient campus network hiccups always self-heal.
    """

    BACKOFF_STEPS = (25, 45, 75, 120)  # seconds, strictly capped at 2 minutes

    def __init__(self):
        self._cooldown_until: dict[str, float] = {}
        self._consecutive_account_failures: dict[str, int] = {}
        self._round_failures: int = 0
        self._next_round_retry_at: float = 0.0

    def record_account_success(self, account_id: str) -> None:
        self._cooldown_until.pop(account_id, None)
        self._consecutive_account_failures.pop(account_id, None)
        self.reset_round_backoff()

    def record_account_failure(self, account_id: str, category: str, now_mono: float) -> None:
        count = self._consecutive_account_failures.get(account_id, 0) + 1
        self._consecutive_account_failures[account_id] = count
        if category == "capacity":
            # 5m -> 10m -> 15m cap
            delay = min(900, 300 * min(count, 3))
        elif category in ("timeout", "login_failed", "unexpected_error"):
            # 1m -> 2m -> 5m cap
            delay = min(300, 60 * (2 ** min(count - 1, 2)))
        else:
            delay = 60
        self._cooldown_until[account_id] = now_mono + delay

    def cooldown_remaining(self, account_id: str, now_mono: float) -> float:
        return max(0.0, self._cooldown_until.get(account_id, 0.0) - now_mono)

    def record_round_failure(self, now_mono: float) -> float:
        """Record that a full authentication round failed; return seconds until next retry."""
        idx = min(self._round_failures, len(self.BACKOFF_STEPS) - 1)
        delay = float(self.BACKOFF_STEPS[idx])
        self._round_failures += 1
        self._next_round_retry_at = now_mono + delay
        return delay

    def reset_round_backoff(self) -> None:
        self._round_failures = 0
        self._next_round_retry_at = 0.0

    def round_retry_remaining(self, now_mono: float) -> float:
        return max(0.0, self._next_round_retry_at - now_mono)


def order_candidates(
    accounts: list[Any],
    active_id: str,
    rotate: bool,
    *,
    strategy: str = "sequential",
    account_results: dict[str, Any] | None = None,
    health: AccountHealthTracker | None = None,
    now_mono: float = 0.0,
) -> list[Any]:
    """Order enabled accounts according to rotation strategy and health cooldowns.

    Guarantees:
    - All enabled accounts are returned (cooled accounts go to the tail, NEVER dropped).
    - When rotate=True and >= 2 enabled accounts exist, active_id is placed last so we
      switch away from it whenever any other account succeeds.
    - When rotate=False (reauth), active_id is tried first (unless it is on cooldown while
      healthy alternatives exist).
    """
    enabled = [item for item in accounts if getattr(item, "enabled", False)]
    if not enabled:
        return []
    if len(enabled) == 1:
        return list(enabled)

    results = account_results or {}

    def _cooldown(acc) -> float:
        return health.cooldown_remaining(acc.id, now_mono) if health is not None else 0.0

    if not rotate:
        current = next((item for item in enabled if item.id == active_id), None)
        others = [item for item in enabled if item.id != active_id]
        base = ([current] + others) if current else list(enabled)
    elif strategy == "shuffle":
        others = [item for item in enabled if item.id != active_id]
        _sysrand.shuffle(others)
        current = next((item for item in enabled if item.id == active_id), None)
        base = others + ([current] if current else [])
    elif strategy == "lru":
        others = [item for item in enabled if item.id != active_id]
        # Sort by (usage_count, last_used_str, random_tiebreak)
        tie = {item.id: _sysrand.random() for item in others}

        def _lru_key(item):
            meta = results.get(item.id, {})
            return (
                int(meta.get("use_count", 0)),
                str(meta.get("last_used", "")),
                tie[item.id],
            )

        others.sort(key=_lru_key)
        current = next((item for item in enabled if item.id == active_id), None)
        base = others + ([current] if current else [])
    else:
        # Classic sequential rotation starting after active_id
        active_index = next((idx for idx, item in enumerate(enabled) if item.id == active_id), -1)
        base = [enabled[(active_index + step) % len(enabled)] for step in range(1, len(enabled) + 1)]

    if health is None:
        return base

    # Keep healthy accounts ahead of cooled accounts, while preserving cooled accounts as fallback!
    healthy = [item for item in base if _cooldown(item) <= 0.0]
    cooled = sorted(
        [item for item in base if _cooldown(item) > 0.0],
        key=lambda item: _cooldown(item),
    )
    return healthy + cooled
