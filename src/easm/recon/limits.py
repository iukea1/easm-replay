"""When a target may be scanned, and how fast.

`limits` is part of the permission, so the gate checks it like the rest. Stops are in the database (targets.py).
"""

import datetime as dt
import re
import zoneinfo
from dataclasses import dataclass

from . import KitError

KEYS = {"hours", "days", "timezone", "max_requests_per_second"}
DAYS = ("mon", "tue", "wed", "thu", "fri", "sat", "sun")
HOURS = re.compile(r"([01]\d|2[0-3]):([0-5]\d)-(?:([01]\d|2[0-3]):([0-5]\d)|24:00)")

# Every tool in BBOT that keeps its own speed, and the setting for it. 0 means unlimited there.
RATES = (
    "web.http_rate_limit",
    "dns.brute_rate_limit",
    "modules.legba.rate_limit",
    "modules.nuclei.ratelimit",
    "modules.portscan.rate",
    "modules.webbrute.rate",
    "modules.webbrute_shortnames.rate",
)
RATE_OPTIONS = {"rate", "ratelimit", "rate_limit"}
# Chrome has no speed setting, so it opens one page at a time.
ONE_AT_A_TIME = "modules.gowitness.threads"
# They start many processes that know nothing of each other, so no setting keeps the total low.
UNLIMITABLE = {"legba", "medusa"}


@dataclass(frozen=True)
class Limits:
    hours: tuple | None = None  # (start, end) in minutes after midnight; end <= start means the next day
    days: tuple = DAYS  # the days on which a window starts
    timezone: str = "UTC"
    max_rate: int | None = None  # requests per second, for each tool

    @property
    def summary(self):
        when = []
        if self.days != DAYS:
            when.append(", ".join(d.capitalize() for d in self.days))
        if self.hours:
            when.append("-".join(f"{m // 60:02}:{m % 60:02}" for m in self.hours))
        if when:
            when.append(self.timezone)
        rate = f"max {self.max_rate} requests/s" if self.max_rate else ""
        return ", ".join(filter(None, [" ".join(when), rate]))

    def _instant(self, day, minutes, pick):
        """The moment a local clock shows this time. When clocks change it may exist twice or never."""
        local = dt.datetime.combine(day, dt.time()) + dt.timedelta(minutes=minutes)
        zone = zoneinfo.ZoneInfo(self.timezone)
        return pick(local.replace(tzinfo=zone, fold=fold).astimezone(dt.timezone.utc) for fold in (0, 1))

    def _windows(self, now, days=10):
        """[start, end) of the windows around `now`, joined where they touch, for so many days."""
        today = now.astimezone(zoneinfo.ZoneInfo(self.timezone)).date()
        start, end = self.hours or (0, 24 * 60)
        if end <= start:
            end += 24 * 60
        joined = []
        for offset in range(-2, days):
            day = today + dt.timedelta(days=offset)
            if DAYS[day.weekday()] not in self.days:
                continue
            # Around a clock change take the shorter reading, so a scan never runs outside the hours.
            opens = self._instant(day, start, max)
            closes = self._instant(day, end, min)
            if joined and opens <= joined[-1][1]:
                joined[-1][1] = closes
            elif opens < closes:
                joined.append([opens, closes])
        return joined

    def _always(self):
        return self.days == DAYS and self.hours in (None, (0, 24 * 60))

    def is_open(self, now):
        return self._always() or any(opens <= now < closes for opens, closes in self._windows(now))

    def next_change(self, now):
        """When the window closes, or opens again. None if it never closes, or doesn't open in the next weeks."""
        if self._always():
            return None
        # A clock change can swallow the only window of a week, so look further if there is none.
        for days in (10, 50):
            moments = [moment for window in self._windows(now, days) for moment in window if moment > now]
            if moments:
                return min(moments)
        return None

    def config(self):
        """The rate as BBOT settings. BBOT accepts options of modules that are not enabled."""
        if not self.max_rate:
            return {}
        config = {}
        for path in (*RATES, ONE_AT_A_TIME):
            *parents, option = path.split(".")
            place = config
            for parent in parents:
                place = place.setdefault(parent, {})
            place[option] = 1 if path == ONE_AT_A_TIME else self.max_rate
        return config

    def check(self, baked):
        """Raise KitError if BBOT's resolved configuration is faster than allowed, whatever set it."""
        if not self.max_rate:
            return
        enabled = set(baked.scan_modules)
        endless = sorted(enabled & UNLIMITABLE)
        if endless:
            raise KitError(
                f"the permission limits the request rate, which {', '.join(endless)} can't keep to. Leave it out."
            )
        options = baked.config.get("modules", {})
        # Any option with such a name counts, so a new BBOT module can't slip through.
        paths = [f"modules.{m}.{o}" for m in enabled for o in options.get(m) or {} if o in RATE_OPTIONS]
        paths += [p for p in RATES if not p.startswith("modules.")]
        for path in sorted(paths):
            value = _get(baked.config, path)
            if not _within(value, self.max_rate):
                raise KitError(
                    f"{path} is {value or 'unlimited'}, but the permission allows {self.max_rate} requests per second"
                )
        if "gowitness" in enabled and not _within(_get(baked.config, ONE_AT_A_TIME), 1):
            raise KitError(f"{ONE_AT_A_TIME} must stay 1, because the permission limits the request rate")


def _get(config, path):
    for key in path.split("."):
        config = (config or {}).get(key)
    return config


def _within(value, most):
    return isinstance(value, (int, float)) and 0 < value <= most


def parse(data, where):
    """The `limits` section of a permission as Limits, or None without one."""
    if data is None:
        return None
    if not isinstance(data, dict) or not data:
        raise KitError(f"{where}: 'limits' needs hours, days, timezone or max_requests_per_second")
    for unknown in sorted(map(str, set(data) - KEYS)):
        raise KitError(f"{where}: unknown key 'limits.{unknown}'")
    if "timezone" in data and not {"hours", "days"} & set(data):
        raise KitError(f"{where}: limits.timezone has no effect without limits.hours or limits.days")
    return Limits(
        hours=_hours(data["hours"], where) if "hours" in data else None,
        days=_days(data["days"], where) if "days" in data else DAYS,
        timezone=_timezone(data.get("timezone", "UTC"), where),
        max_rate=_rate(data["max_requests_per_second"], where) if "max_requests_per_second" in data else None,
    )


def _hours(value, where):
    match = HOURS.fullmatch(value) if isinstance(value, str) else None
    if not match:
        raise KitError(f'{where}: limits.hours must look like "22:00-06:00", in quotes')
    start = int(match[1]) * 60 + int(match[2])
    end = int(match[3]) * 60 + int(match[4]) if match[3] else 24 * 60
    if start == end:
        raise KitError(f"{where}: limits.hours starts and ends at the same time. Leave it out to allow the whole day.")
    return start, end


def _days(value, where):
    if not isinstance(value, list) or not value or not all(isinstance(d, str) and d.lower() in DAYS for d in value):
        raise KitError(f"{where}: limits.days must be a list of {', '.join(DAYS)}")
    chosen = {d.lower() for d in value}
    return tuple(d for d in DAYS if d in chosen)


def _timezone(value, where):
    try:
        return zoneinfo.ZoneInfo(value).key
    except (zoneinfo.ZoneInfoNotFoundError, ValueError, TypeError, OSError):
        raise KitError(f"{where}: limits.timezone must be a name such as Europe/Berlin") from None


def _rate(value, where):
    if type(value) is not int or value < 1:
        raise KitError(f"{where}: limits.max_requests_per_second must be a whole number, 1 or more")
    return value
