"""Read Apache/Nginx access logs and turn each line into a LogRecord.

Supports the Common and Combined Log Formats, which are the defaults for
both Apache httpd and Nginx. Plain and gzip-compressed (``.gz``) files are
read line by line, so memory use stays flat however large the file is.
"""

from __future__ import annotations

import gzip
import ipaddress
import logging
import re
from collections import Counter
from collections.abc import Callable, Iterator
from datetime import datetime
from pathlib import Path
from typing import TextIO

from loganalyser.exceptions import InputFileError
from loganalyser.models import LogRecord, RejectedLine

logger = logging.getLogger(__name__)

# Quoted fields may contain escaped quotes (\"), which Apache writes when a
# client sends a quote inside its User-Agent or URL.
_QUOTED = r'(?:[^"\\]|\\.)*'

LOG_PATTERN = re.compile(
    r"^(?P<ip>\S+) \S+ \S+ "
    r"\[(?P<time>[^\]]+)\] "
    r'"(?P<method>[A-Z]{3,10}) (?P<path>\S+) (?P<protocol>HTTP/\d(?:\.\d)?)" '
    r"(?P<status>\d{3}) "
    r"(?P<size>\d+|-)"
    rf'(?: "(?P<referrer>{_QUOTED})" "(?P<agent>{_QUOTED})")?'
    r"\s*$"
)

TIME_FORMAT = "%d/%b/%Y:%H:%M:%S %z"
DEFAULT_MAX_LINE_LENGTH = 8192

# Control characters are removed from free-text fields so they cannot forge
# new lines in our own log or break the HTML/CSV output (OWASP log injection).
_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")

RejectHandler = Callable[[RejectedLine], None]


def clean_text(value: str) -> str:
    """Remove control characters from attacker-controlled text."""
    return _CONTROL_CHARS.sub("", value)


def open_log(path: Path) -> TextIO:
    """Open a plain or gzip log file for reading as text.

    Undecodable bytes are replaced rather than raising, so one bad byte
    cannot stop the whole run.

    Raises:
        InputFileError: if the path does not exist, is not a file or
            cannot be opened.
    """
    if not path.exists():
        raise InputFileError(f"Log file not found: {path}")
    if not path.is_file():
        raise InputFileError(f"Not a regular file: {path}")
    try:
        if path.suffix == ".gz":
            return gzip.open(path, mode="rt", encoding="utf-8", errors="replace")
        return path.open(mode="r", encoding="utf-8", errors="replace")
    except OSError as exc:
        raise InputFileError(f"Cannot open {path}: {exc.strerror}") from exc


class LogParser:
    """Parse access-log lines and keep count of what was accepted or rejected.

    Attributes:
        max_line_length: lines longer than this are rejected, which stops a
            single huge line from using excessive memory.
        lines_read: total lines seen across all files.
        lines_parsed: lines turned into a LogRecord.
        reject_reasons: Counter of rejection reasons.
    """

    def __init__(self, max_line_length: int = DEFAULT_MAX_LINE_LENGTH) -> None:
        if max_line_length <= 0:
            raise ValueError("max_line_length must be positive")
        self.max_line_length = max_line_length
        self.lines_read = 0
        self.lines_parsed = 0
        self.reject_reasons: Counter[str] = Counter()

    @property
    def lines_rejected(self) -> int:
        """Number of lines that could not be parsed."""
        return sum(self.reject_reasons.values())

    def parse_line(self, line: str) -> LogRecord:
        """Convert one log line into a LogRecord.

        Raises:
            ValueError: with a short reason if the line is malformed.
        """
        line = line.rstrip("\r\n")
        if not line.strip():
            raise ValueError("empty line")
        if len(line) > self.max_line_length:
            raise ValueError("line too long")

        match = LOG_PATTERN.match(line)
        if match is None:
            raise ValueError("does not match log format")

        ip = match["ip"]
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            raise ValueError("invalid IP address") from None

        try:
            timestamp = datetime.strptime(match["time"], TIME_FORMAT)
        except ValueError:
            raise ValueError("invalid timestamp") from None

        status = int(match["status"])
        if not 100 <= status <= 599:
            raise ValueError("invalid status code")

        size = 0 if match["size"] == "-" else int(match["size"])

        return LogRecord(
            ip=ip,
            timestamp=timestamp,
            method=match["method"],
            path=clean_text(match["path"]),
            protocol=match["protocol"],
            status=status,
            size=size,
            referrer=clean_text(match["referrer"] or "-"),
            user_agent=clean_text(match["agent"] or "-"),
        )

    def parse_lines(
        self,
        lines: Iterator[str],
        file_name: str = "<input>",
        on_reject: RejectHandler | None = None,
    ) -> Iterator[LogRecord]:
        """Yield records from an iterable of lines, reporting bad lines.

        Args:
            lines: any iterable of text lines (an open file works).
            file_name: name used when reporting rejected lines.
            on_reject: optional callback called with a RejectedLine.
        """
        for line_number, line in enumerate(lines, start=1):
            self.lines_read += 1
            try:
                record = self.parse_line(line)
            except ValueError as exc:
                reason = str(exc)
                self.reject_reasons[reason] += 1
                # Log position and reason only: the raw line is untrusted.
                logger.debug("Rejected %s line %d: %s", file_name, line_number, reason)
                if on_reject is not None:
                    on_reject(RejectedLine(file_name, line_number, reason))
                continue
            self.lines_parsed += 1
            yield record

    def parse_file(
        self, path: Path, on_reject: RejectHandler | None = None
    ) -> Iterator[LogRecord]:
        """Yield records from one plain or ``.gz`` log file."""
        logger.info("Reading %s", path.name)
        with open_log(path) as handle:
            yield from self.parse_lines(handle, file_name=path.name, on_reject=on_reject)
