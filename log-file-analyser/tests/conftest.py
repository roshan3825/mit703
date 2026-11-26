"""Shared test helpers. All IPs are RFC 5737 documentation addresses."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from loganalyser.models import LogRecord

AEDT = timezone(timedelta(hours=11))
BASE_TIME = datetime(2026, 10, 1, 9, 0, 0, tzinfo=AEDT)

VALID_LINE = (
    '203.0.113.5 - - [01/Oct/2026:09:00:00 +1100] "GET /index.html HTTP/1.1" '
    '200 512 "https://example.com/" "Mozilla/5.0"'
)


def make_record(
    ip: str = "192.0.2.10",
    seconds: float = 0,
    path: str = "/",
    status: int = 200,
    size: int = 100,
    method: str = "GET",
) -> LogRecord:
    """Build a LogRecord without going through the parser."""
    return LogRecord(
        ip=ip,
        timestamp=BASE_TIME + timedelta(seconds=seconds),
        method=method,
        path=path,
        protocol="HTTP/1.1",
        status=status,
        size=size,
        referrer="-",
        user_agent="pytest",
    )


def log_line(ip: str, ts: datetime, path: str = "/", status: int = 200) -> str:
    """Format one Combined Log Format line."""
    stamp = ts.strftime("%d/%b/%Y:%H:%M:%S %z")
    return f'{ip} - - [{stamp}] "GET {path} HTTP/1.1" {status} 100 "-" "pytest"'


@pytest.fixture
def record_factory():
    return make_record
