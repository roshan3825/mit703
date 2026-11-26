"""End-to-end tests for the command-line interface."""

from __future__ import annotations

import csv

import pytest

from loganalyser.cli import EXIT_ERROR, EXIT_OK, main
from loganalyser.privacy import SALT_ENV_VAR
from tests.conftest import BASE_TIME, log_line


@pytest.fixture(autouse=True)
def fixed_salt(monkeypatch):
    monkeypatch.setenv(SALT_ENV_VAR, "cli-test-salt-0123456789")


def write_log(tmp_path, lines):
    path = tmp_path / "access.log"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def read_csv(path):
    with path.open(newline="", encoding="utf-8") as handle:
        return list(csv.DictReader(handle))


def test_full_run_produces_reports_without_raw_ips(tmp_path):
    lines = [log_line("203.0.113.5", BASE_TIME, "/", 200), "garbage",
             log_line("203.0.113.5", BASE_TIME, "/x?token=abc", 404)]
    out = tmp_path / "out"
    assert main([str(write_log(tmp_path, lines)), "-o", str(out)]) == EXIT_OK

    summary = {row["metric"]: row["value"] for row in read_csv(out / "summary.csv")}
    assert summary["total_requests"] == "2"
    assert summary["error_rate_percent"] == "50.0"
    assert len(read_csv(out / "rejected_records.csv")) == 1

    for path in out.iterdir():
        text = path.read_text(encoding="utf-8")
        assert "203.0.113.5" not in text, f"raw IP leaked into {path.name}"
        assert "token=abc" not in text, f"query string leaked into {path.name}"


def test_date_filter_excludes_records(tmp_path):
    early = log_line("192.0.2.1", BASE_TIME.replace(day=1))
    late = log_line("192.0.2.1", BASE_TIME.replace(day=5))
    out = tmp_path / "out"
    main([str(write_log(tmp_path, [early, late])), "-o", str(out), "--since", "2026-10-03"])
    summary = {row["metric"]: row["value"] for row in read_csv(out / "summary.csv")}
    assert summary["total_requests"] == "1"


def test_missing_input_file_returns_error_code(tmp_path, caplog):
    code = main([str(tmp_path / "missing.log"), "-o", str(tmp_path / "out")])
    assert code == EXIT_ERROR
    assert "not found" in caplog.text


def test_bad_config_returns_error_code(tmp_path):
    bad = tmp_path / "rules.yaml"
    bad.write_text("top_n: -1", encoding="utf-8")
    log = write_log(tmp_path, [log_line("192.0.2.1", BASE_TIME)])
    assert main([str(log), "-c", str(bad), "-o", str(tmp_path / "out")]) == EXIT_ERROR


def test_invalid_date_argument_exits_with_usage_error(tmp_path):
    with pytest.raises(SystemExit) as excinfo:
        main([str(tmp_path / "a.log"), "--since", "not-a-date"])
    assert excinfo.value.code == 2
