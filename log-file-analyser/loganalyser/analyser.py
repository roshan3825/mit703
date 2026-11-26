"""Aggregate traffic statistics from a stream of LogRecords."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from datetime import datetime

from loganalyser.models import LogRecord


@dataclass(frozen=True)
class HourlyBucket:
    """Requests and errors seen in one clock hour."""

    hour: str
    requests: int
    errors: int


class TrafficAnalyser:
    """Count status codes, traffic per hour and the busiest clients/pages.

    Uses ``collections.Counter`` for every tally: each update is O(1) and
    ``most_common`` gives the top-N lists directly. Only counts are kept,
    never the records themselves, so memory grows with the number of
    distinct IPs/paths rather than the number of lines.
    """

    def __init__(self) -> None:
        self.total_requests = 0
        self.total_bytes = 0
        self.status_counts: Counter[int] = Counter()
        self.status_class_counts: Counter[str] = Counter()
        self.method_counts: Counter[str] = Counter()
        self.ip_counts: Counter[str] = Counter()
        self.path_counts: Counter[str] = Counter()
        self.error_path_counts: Counter[str] = Counter()
        self.hourly_requests: Counter[str] = Counter()
        self.hourly_errors: Counter[str] = Counter()
        self.first_seen: datetime | None = None
        self.last_seen: datetime | None = None

    def add(self, record: LogRecord) -> None:
        """Include one record in the statistics."""
        self.total_requests += 1
        self.total_bytes += record.size
        self.status_counts[record.status] += 1
        self.status_class_counts[record.status_class] += 1
        self.method_counts[record.method] += 1
        self.ip_counts[record.ip] += 1
        self.path_counts[record.path] += 1

        hour = record.timestamp.strftime("%Y-%m-%d %H:00 %z")
        self.hourly_requests[hour] += 1
        if record.is_error:
            self.hourly_errors[hour] += 1
            self.error_path_counts[record.path] += 1

        if self.first_seen is None or record.timestamp < self.first_seen:
            self.first_seen = record.timestamp
        if self.last_seen is None or record.timestamp > self.last_seen:
            self.last_seen = record.timestamp

    @property
    def error_count(self) -> int:
        """Number of 4xx and 5xx responses."""
        return self.status_class_counts["4xx"] + self.status_class_counts["5xx"]

    @property
    def error_rate(self) -> float:
        """Percentage of requests that returned 4xx or 5xx (0.0 if empty)."""
        if self.total_requests == 0:
            return 0.0
        return round(100 * self.error_count / self.total_requests, 2)

    @property
    def server_error_rate(self) -> float:
        """Percentage of requests that returned 5xx (0.0 if empty)."""
        if self.total_requests == 0:
            return 0.0
        return round(100 * self.status_class_counts["5xx"] / self.total_requests, 2)

    def hourly_traffic(self) -> list[HourlyBucket]:
        """Return one bucket per hour, in time order."""
        return [
            HourlyBucket(hour, self.hourly_requests[hour], self.hourly_errors[hour])
            for hour in sorted(self.hourly_requests)
        ]

    def peak_hour(self) -> HourlyBucket | None:
        """Return the busiest hour, or None when there is no traffic."""
        buckets = self.hourly_traffic()
        return max(buckets, key=lambda b: b.requests) if buckets else None

    def top_ips(self, n: int) -> list[tuple[str, int]]:
        """Return the n clients with the most requests."""
        return self.ip_counts.most_common(n)

    def top_paths(self, n: int) -> list[tuple[str, int]]:
        """Return the n most requested paths."""
        return self.path_counts.most_common(n)

    def top_error_paths(self, n: int) -> list[tuple[str, int]]:
        """Return the n paths that produced the most errors."""
        return self.error_path_counts.most_common(n)

    def summary(self) -> dict[str, object]:
        """Return headline figures as a flat dictionary."""
        peak = self.peak_hour()
        return {
            "total_requests": self.total_requests,
            "unique_clients": len(self.ip_counts),
            "unique_paths": len(self.path_counts),
            "error_count": self.error_count,
            "error_rate_percent": self.error_rate,
            "server_error_rate_percent": self.server_error_rate,
            "total_bytes": self.total_bytes,
            "first_seen": self.first_seen.isoformat() if self.first_seen else "",
            "last_seen": self.last_seen.isoformat() if self.last_seen else "",
            "peak_hour": peak.hour if peak else "",
            "peak_hour_requests": peak.requests if peak else 0,
        }
