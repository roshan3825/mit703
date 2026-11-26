"""Tests for loganalyser.parser."""

from __future__ import annotations

import gzip

import pytest

from loganalyser.exceptions import InputFileError
from loganalyser.parser import LogParser, clean_text
from tests.conftest import VALID_LINE


def test_parses_combined_log_format_line():
    record = LogParser().parse_line(VALID_LINE)
    assert record.ip == "203.0.113.5"
    assert record.method == "GET"
    assert record.path == "/index.html"
    assert record.status == 200
    assert record.size == 512
    assert record.user_agent == "Mozilla/5.0"
    assert record.timestamp.utcoffset().total_seconds() == 11 * 3600


def test_parses_common_log_format_without_referrer_or_agent():
    line = '198.51.100.4 - frank [10/Oct/2026:13:55:36 -0700] "GET /a.gif HTTP/1.0" 200 2326'
    record = LogParser().parse_line(line)
    assert record.status == 200
    assert record.referrer == "-"
    assert record.user_agent == "-"


def test_dash_size_becomes_zero_and_ipv6_is_accepted():
    line = '2001:db8::1 - - [01/Oct/2026:09:00:00 +1100] "HEAD / HTTP/1.1" 304 - "-" "x"'
    record = LogParser().parse_line(line)
    assert record.ip == "2001:db8::1"
    assert record.size == 0


def test_escaped_quote_inside_user_agent_is_accepted():
    line = VALID_LINE.replace('"Mozilla/5.0"', r'"Bad \"agent\""')
    assert LogParser().parse_line(line).user_agent == r'Bad \"agent\"'


@pytest.mark.parametrize(
    ("line", "reason"),
    [
        ("", "empty line"),
        ("garbage text", "does not match log format"),
        (VALID_LINE.replace("203.0.113.5", "999.1.1.1"), "invalid IP address"),
        (VALID_LINE.replace("01/Oct/2026", "32/Oct/2026"), "invalid timestamp"),
        (VALID_LINE.replace(" 200 ", " 999 "), "invalid status code"),
        (VALID_LINE.rsplit(" ", 3)[0], "does not match log format"),  # truncated line
    ],
)
def test_malformed_lines_raise_value_error_with_reason(line, reason):
    with pytest.raises(ValueError, match=reason):
        LogParser().parse_line(line)


def test_overlong_line_is_rejected():
    parser = LogParser(max_line_length=50)
    with pytest.raises(ValueError, match="line too long"):
        parser.parse_line(VALID_LINE)


def test_parse_lines_skips_bad_lines_and_reports_them():
    rejected = []
    parser = LogParser()
    records = list(parser.parse_lines([VALID_LINE, "bad", VALID_LINE], "x.log", rejected.append))
    assert len(records) == 2
    assert (parser.lines_read, parser.lines_parsed, parser.lines_rejected) == (3, 2, 1)
    assert rejected[0].line_number == 2
    assert rejected[0].file_name == "x.log"


def test_control_characters_are_stripped_from_text_fields():
    assert clean_text("abc\r\nINFO: forged\x1b[31m") == "abcINFO: forged[31m"


def test_reads_gzip_file(tmp_path):
    path = tmp_path / "access.log.gz"
    with gzip.open(path, "wt", encoding="utf-8") as handle:
        handle.write(VALID_LINE + "\n" + VALID_LINE + "\n")
    assert len(list(LogParser().parse_file(path))) == 2


def test_invalid_utf8_bytes_do_not_crash(tmp_path):
    path = tmp_path / "access.log"
    path.write_bytes(VALID_LINE.encode() + b"\n\xff\xfe broken\n")
    parser = LogParser()
    assert len(list(parser.parse_file(path))) == 1
    assert parser.lines_rejected == 1


def test_missing_file_raises_input_file_error(tmp_path):
    with pytest.raises(InputFileError, match="not found"):
        list(LogParser().parse_file(tmp_path / "nope.log"))


def test_directory_is_not_accepted_as_log_file(tmp_path):
    with pytest.raises(InputFileError, match="Not a regular file"):
        list(LogParser().parse_file(tmp_path))
