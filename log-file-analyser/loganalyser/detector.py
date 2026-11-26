"""Flag suspicious behaviour using configurable sliding-window rules.

Three rules are applied to every record:

* ``failed_login`` - many 401/403 responses to one client in a short window
  (password guessing or credential stuffing).
* ``request_rate`` - one client sending more requests than a threshold in a
  short window (aggressive bot or simple denial of service).
* ``sensitive_path`` - requests for paths attackers probe for, such as
  ``/.env`` or ``/wp-admin`` (vulnerability scanning).
"""

from __future__ import annotations

import bisect
import logging
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta

from loganalyser.config import DetectionRules
from loganalyser.models import LogRecord

logger = logging.getLogger(__name__)

MAX_EXAMPLE_PATHS = 5


@dataclass
class Alert:
    """One suspicious-activity finding for one client."""

    rule: str
    ip: str
    first_seen: datetime
    last_seen: datetime
    count: int
    detail: str = ""
    example_paths: list[str] = field(default_factory=list)


class SlidingWindow:
    """Timestamps for one client, trimmed to the last ``window`` of time.

    A deque gives O(1) removal of old entries from the left. Records that
    arrive slightly out of order (for example when two rotated files
    overlap) are inserted in sorted position instead of being miscounted.
    """

    def __init__(self, window: timedelta) -> None:
        self.window = window
        self.times: deque[datetime] = deque()

    def add(self, timestamp: datetime) -> int:
        """Add a timestamp and return how many fall inside the window."""
        if not self.times or timestamp >= self.times[-1]:
            self.times.append(timestamp)
        else:
            bisect.insort(self.times, timestamp)
        newest = self.times[-1]
        while newest - self.times[0] > self.window:
            self.times.popleft()
        return len(self.times)

    def __len__(self) -> int:
        return len(self.times)

    @property
    def oldest(self) -> datetime:
        """Earliest timestamp still inside the window."""
        return self.times[0]


class SuspiciousActivityDetector:
    """Apply the configured rules to each record and collect alerts."""

    def __init__(self, rules: DetectionRules) -> None:
        self.rules = rules
        self._login_window = timedelta(seconds=rules.failed_login_window_seconds)
        self._rate_window = timedelta(seconds=rules.request_rate_window_seconds)
        self._failed: dict[str, SlidingWindow] = defaultdict(
            lambda: SlidingWindow(self._login_window)
        )
        self._rate: dict[str, SlidingWindow] = defaultdict(
            lambda: SlidingWindow(self._rate_window)
        )
        # The newest open alert per (rule, ip). A burst extends its alert;
        # a new burst after a quiet period creates a new alert.
        self._open: dict[tuple[str, str], Alert] = {}
        self._alerts: list[Alert] = []

    def inspect(self, record: LogRecord) -> None:
        """Check one record against every rule."""
        if record.status in self.rules.failed_login_statuses:
            window = self._failed[record.ip]
            if window.add(record.timestamp) >= self.rules.failed_login_threshold:
                self._raise_or_extend("failed_login", record, window, "failed responses")

        window = self._rate[record.ip]
        if window.add(record.timestamp) > self.rules.request_rate_threshold:
            self._raise_or_extend("request_rate", record, window, "requests")

        lowered = record.path.lower()
        if any(lowered.startswith(prefix) for prefix in self.rules.sensitive_paths):
            self._record_probe(record)

    def _raise_or_extend(
        self, rule: str, record: LogRecord, window: SlidingWindow, noun: str
    ) -> None:
        """Create an alert, or extend the open one if this is the same burst.

        The alert starts at the oldest event in the window, so it shows when
        the burst began rather than when the threshold was crossed.
        """
        key = (rule, record.ip)
        in_window = len(window)
        alert = self._open.get(key)
        if alert is None or record.timestamp - alert.last_seen > window.window:
            alert = Alert(rule, record.ip, window.oldest, record.timestamp, in_window)
            self._open[key] = alert
            self._alerts.append(alert)
            logger.info("Alert raised: %s for %s", rule, record.ip)
        alert.first_seen = min(alert.first_seen, record.timestamp)
        alert.last_seen = max(alert.last_seen, record.timestamp)
        alert.count = max(alert.count, in_window)
        alert.detail = f"peak {alert.count} {noun} within {int(window.window.total_seconds())}s"

    def _record_probe(self, record: LogRecord) -> None:
        key = ("sensitive_path", record.ip)
        alert = self._open.get(key)
        if alert is None:
            alert = Alert("sensitive_path", record.ip, record.timestamp, record.timestamp, 0)
            self._open[key] = alert
            self._alerts.append(alert)
            logger.info("Alert raised: sensitive_path for %s", record.ip)
        alert.count += 1
        alert.first_seen = min(alert.first_seen, record.timestamp)
        alert.last_seen = max(alert.last_seen, record.timestamp)
        if record.path not in alert.example_paths and len(alert.example_paths) < MAX_EXAMPLE_PATHS:
            alert.example_paths.append(record.path)
        alert.detail = f"{alert.count} requests to sensitive paths"

    def alerts(self) -> list[Alert]:
        """Return all alerts, most significant first."""
        return sorted(self._alerts, key=lambda a: (-a.count, a.first_seen))
