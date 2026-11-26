"""Data structures shared across the modules."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True, slots=True)
class LogRecord:
    """One successfully parsed access-log line.

    The record is immutable (``frozen``) so later stages cannot change data
    by accident, and ``slots`` keeps each instance small in memory.
    """

    ip: str
    timestamp: datetime
    method: str
    path: str
    protocol: str
    status: int
    size: int
    referrer: str
    user_agent: str

    @property
    def is_error(self) -> bool:
        """Return True for client (4xx) and server (5xx) errors."""
        return self.status >= 400

    @property
    def status_class(self) -> str:
        """Return the status family, for example ``"4xx"``."""
        return f"{self.status // 100}xx"


@dataclass(frozen=True, slots=True)
class RejectedLine:
    """A line that could not be parsed.

    Only the location and the reason are kept, never the raw text, because
    a malformed line can still contain an IP address or attacker input.
    """

    file_name: str
    line_number: int
    reason: str
