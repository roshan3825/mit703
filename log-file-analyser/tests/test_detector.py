"""Tests for loganalyser.detector."""

from __future__ import annotations

from loganalyser.config import DetectionRules
from loganalyser.detector import SuspiciousActivityDetector
from tests.conftest import make_record

RULES = DetectionRules(
    failed_login_threshold=5,
    failed_login_window_seconds=60,
    request_rate_threshold=20,
    request_rate_window_seconds=10,
    sensitive_paths=("/.env", "/wp-admin"),
)


def run(records):
    detector = SuspiciousActivityDetector(RULES)
    for record in records:
        detector.inspect(record)
    return detector.alerts()


def test_brute_force_inside_window_raises_one_alert():
    alerts = run(make_record(ip="x", seconds=i * 5, status=401) for i in range(8))
    assert [(a.rule, a.ip, a.count) for a in alerts] == [("failed_login", "x", 8)]
    assert alerts[0].first_seen == make_record(seconds=0).timestamp


def test_failures_spread_beyond_window_do_not_alert():
    # 8 failures, one every 30s: never 5 inside a 60s window.
    assert run(make_record(seconds=i * 30, status=401) for i in range(8)) == []


def test_threshold_boundary_is_inclusive():
    assert len(run(make_record(seconds=i, status=403) for i in range(4))) == 0
    assert len(run(make_record(seconds=i, status=403) for i in range(5))) == 1


def test_separate_bursts_create_separate_alerts():
    first = [make_record(seconds=i, status=401) for i in range(5)]
    second = [make_record(seconds=1000 + i, status=401) for i in range(5)]
    alerts = run(first + second)
    assert [a.rule for a in alerts] == ["failed_login", "failed_login"]


def test_request_rate_flood_is_detected():
    alerts = run(make_record(ip="bot", seconds=i * 0.1) for i in range(30))
    assert any(a.rule == "request_rate" and a.ip == "bot" for a in alerts)


def test_sensitive_paths_match_case_insensitively_and_list_examples():
    alerts = run([
        make_record(ip="scan", path="/.ENV", status=404),
        make_record(ip="scan", path="/wp-admin/install.php", status=404),
        make_record(ip="scan", path="/index.html"),
    ])
    assert len(alerts) == 1
    assert alerts[0].rule == "sensitive_path"
    assert alerts[0].count == 2
    assert alerts[0].example_paths == ["/.ENV", "/wp-admin/install.php"]


def test_out_of_order_records_are_still_counted_in_window():
    seconds = [0, 10, 5, 20, 15]  # slightly shuffled, all within 60s
    alerts = run(make_record(seconds=s, status=401) for s in seconds)
    assert len(alerts) == 1 and alerts[0].count == 5


def test_normal_traffic_raises_no_alerts():
    assert run(make_record(ip=f"c{i}", seconds=i) for i in range(50)) == []

def test_backup_path_is_flagged_by_shipped_rules():
    from pathlib import Path
    from loganalyser.config import load_config
    rules = load_config(Path(__file__).parent.parent / "config" / "rules.yaml").rules
    detector = SuspiciousActivityDetector(rules)
    detector.inspect(make_record(ip="scan", path="/backup.zip", status=404))
    assert [a.rule for a in detector.alerts()] == ["sensitive_path"]