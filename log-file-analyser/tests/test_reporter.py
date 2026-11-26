"""Tests for loganalyser.reporter."""

from __future__ import annotations

import csv

import pytest

from loganalyser.analyser import TrafficAnalyser
from loganalyser.reporter import ReportWriter, RunInfo, safe_cell
from tests.conftest import make_record


def run_info() -> RunInfo:
    return RunInfo(["a.log"], 2, 2, 0, {}, True, True, 5.0)


@pytest.mark.parametrize("value", ["=1+2", "+cmd", "-2+3", "@SUM(A1)", "\t=x", "＝1"])
def test_formula_like_cells_are_prefixed(value):
    assert safe_cell(value) == "'" + value


@pytest.mark.parametrize("value", ["/index.html", "ip-abc", 42, -5, 3.5])
def test_normal_cells_are_unchanged(value):
    assert safe_cell(value) == value


def test_csv_output_neutralises_injection(tmp_path):
    writer = ReportWriter(tmp_path)
    path = writer.write_csv("t.csv", ["path"], [["=HYPERLINK(\"http://x\")"]])
    with path.open(newline="", encoding="utf-8") as handle:
        rows = list(csv.reader(handle))
    assert rows[1][0].startswith("'=")


def test_html_report_escapes_attacker_controlled_paths(tmp_path):
    analyser = TrafficAnalyser()
    analyser.add(make_record(path="/<script>alert(1)</script>", status=404))
    html = ReportWriter(tmp_path).write_html(analyser, [], run_info()).read_text("utf-8")
    assert "<script>alert(1)</script>" not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_write_all_creates_every_output(tmp_path):
    analyser = TrafficAnalyser()
    analyser.add(make_record())
    analyser.add(make_record(status=500))
    written = ReportWriter(tmp_path / "out").write_all(analyser, [], [], run_info())
    names = {p.name for p in written}
    assert {"summary.csv", "status_codes.csv", "hourly_traffic.csv", "top_clients.csv",
            "top_paths.csv", "suspicious_activity.csv", "rejected_records.csv",
            "report.html"} == names
    assert all(p.exists() for p in written)


def test_output_path_that_is_a_file_is_rejected(tmp_path):
    clash = tmp_path / "reports"
    clash.write_text("x", encoding="utf-8")
    with pytest.raises(NotADirectoryError):
        ReportWriter(clash)
