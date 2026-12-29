"""Rules of engagement: what may be done, how hard, and when."""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from datetime import datetime
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from .rate import DEFAULT_PROFILE, PROFILES

TECHNIQUES = ("discovery", "port_scan", "vuln_scan", "web", "validation")
_HHMM = re.compile(r"^([01]\d|2[0-3]):[0-5]\d$")


@dataclass
class TimeWindow:
    """Testing is allowed on `days` (0 = Monday) from `start` until `end` (HH:MM, end not
    included). A window that ends before it starts runs past midnight and belongs to the day
    it started on."""
    days: list[int] = field(default_factory=lambda: [0, 1, 2, 3, 4])
    start: str = "09:00"
    end: str = "17:00"
    tz: str = "UTC"

    def contains(self, when: float | None = None) -> bool:
        now = datetime.fromtimestamp(time.time() if when is None else when, ZoneInfo(self.tz))
        hhmm, today = now.strftime("%H:%M"), now.weekday()
        if self.start < self.end:
            return today in self.days and self.start <= hhmm < self.end
        return (today in self.days and hhmm >= self.start) or ((today - 1) % 7 in self.days and hhmm < self.end)

    def problems(self) -> list[str]:
        out = [f"'{t}' is not a time (HH:MM)" for t in (self.start, self.end) if not _HHMM.match(t)]
        if self.start == self.end:
            out.append("the window starts and ends at the same time")
        if not self.days or any(d not in range(7) for d in self.days):
            out.append("days must be one or more of 0 (Monday) to 6 (Sunday)")
        try:
            ZoneInfo(self.tz)
        except (ZoneInfoNotFoundError, ValueError):
            out.append(f"'{self.tz}' is not a time zone")
        return out


@dataclass
class RulesOfEngagement:
    allowed: list[str] = field(default_factory=lambda: list(TECHNIQUES))
    rate: str = DEFAULT_PROFILE         # the fastest profile a scan may use
    notes: str = ""

    def allows(self, technique: str) -> bool:
        return technique in self.allowed

    def problems(self) -> list[str]:
        out = [f"unknown technique '{t}'" for t in self.allowed if t not in TECHNIQUES]
        if self.rate not in PROFILES:
            out.append(f"unknown rate profile '{self.rate}'")
        return out

    def allows_rate(self, name: str) -> bool:
        order = list(PROFILES)
        return name in PROFILES and order.index(name) <= order.index(self.rate)
