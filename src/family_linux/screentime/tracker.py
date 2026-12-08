"""Screen time usage tracker and curfew evaluation for Family Linux.

Calculates remaining screen time, bedtime curfews, and determines
when to send user warnings or lock child sessions.
"""

from __future__ import annotations

import json
import os
import time
from datetime import datetime, timedelta
from pathlib import Path
from typing import Dict, Optional, Tuple, Any

from family_linux.models import MINUTES_PER_DAY, ChildAccount

DEFAULT_USAGE_FILE = Path("/var/lib/family-linux/screentime.json")


class ScreenTimeTracker:
    """Tracks daily active minutes for children and evaluates curfew restrictions."""

    def __init__(self, usage_file: Optional[Path | str] = None, dry_run: bool = False):
        if usage_file:
            self.usage_file = Path(usage_file)
        else:
            if os.path.exists(DEFAULT_USAGE_FILE) or os.access("/var/lib", os.W_OK):
                self.usage_file = DEFAULT_USAGE_FILE
            else:
                user_home = Path.home()
                self.usage_file = user_home / ".local" / "share" / "family-linux" / "screentime.json"

        self.dry_run = dry_run

    def _load_data(self) -> Dict[str, Any]:
        if not self.usage_file.exists():
            return {}
        try:
            with open(self.usage_file, "r", encoding="utf-8") as f:
                return json.load(f)
        except (json.JSONDecodeError, OSError):
            return {}

    def _save_data(self, data: Dict[str, Any]) -> None:
        if self.dry_run:
            return
        self.usage_file.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.usage_file.with_name(self.usage_file.name + ".tmp")
        fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
        try:
            os.chmod(tmp, 0o600)
        except OSError:
            pass
        os.replace(tmp, self.usage_file)

    def get_today_str(self, now: Optional[datetime] = None) -> str:
        dt = now or datetime.now()
        return dt.strftime("%Y-%m-%d")

    def get_minutes_used(self, username: str, now: Optional[datetime] = None) -> int:
        """Returns total screen time consumed today in minutes."""
        data = self._load_data()
        today = self.get_today_str(now)
        user_data = data.get(username, {})
        if user_data.get("date") == today:
            return int(user_data.get("minutes", 0))
        return 0

    def add_minutes_used(self, username: str, minutes: int, now: Optional[datetime] = None) -> int:
        """Increments consumed minutes for today."""
        data = self._load_data()
        today = self.get_today_str(now)
        user_data = data.get(username, {})
        if user_data.get("date") == today:
            current = int(user_data.get("minutes", 0))
        else:
            current = 0

        new_total = current + minutes
        data[username] = {
            "date": today,
            "minutes": new_total,
            "updated_at": (now or datetime.now()).isoformat(),
        }
        self._save_data(data)
        return new_total

    def reset_usage(self, username: str) -> None:
        """Resets today's consumed screen time for a user."""
        data = self._load_data()
        if username in data:
            data[username]["minutes"] = 0
            self._save_data(data)

    def evaluate_limits(
        self, child: ChildAccount, now: Optional[datetime] = None
    ) -> Tuple[bool, str, int]:
        """
        Evaluates whether a child is currently permitted to be logged in.
        Returns:
            (allowed: bool, reason: str, remaining_minutes: int)
        """
        policy = child.time_limits
        if not policy.enabled:
            return True, "Limits disabled", 9999

        dt = now or datetime.now()
        minute = dt.hour * 60 + dt.minute
        wake = _clock_minutes(policy.wake_time)

        # Each evening has its own bedtime (Friday and Saturday nights use the weekend one). A
        # bedtime at or before the wake time is after midnight, so it is counted into the next day.
        def bedtime_for(evening: datetime) -> Tuple[str, int]:
            text = policy.bedtime_weekend if evening.weekday() in (4, 5) else policy.bedtime_weekday
            clock = _clock_minutes(text)
            return text, clock + MINUTES_PER_DAY if clock <= wake else clock

        if minute < wake:
            # Before the wake time, last evening's bedtime governs (it may not have arrived yet).
            curfew_str, bed = bedtime_for(dt - timedelta(days=1))
            bed -= MINUTES_PER_DAY
        else:
            curfew_str, bed = bedtime_for(dt)

        if minute >= bed:
            return False, f"Curfew active ({curfew_str} to {policy.wake_time})", 0

        minutes_to_bed = bed - minute

        # Check daily quota
        used_today = self.get_minutes_used(child.username, dt)
        remaining_quota = max(0, policy.daily_limit_minutes - used_today)

        if remaining_quota <= 0:
            return False, f"Daily limit reached ({policy.daily_limit_minutes} minutes)", 0

        # Effective remaining time is minimum of quota and curfew
        effective_remaining = min(remaining_quota, minutes_to_bed)
        return True, "Within allowed hours and quota", effective_remaining


def _clock_minutes(text: str) -> int:
    hours, minutes = text.split(":")
    return int(hours) * 60 + int(minutes)
