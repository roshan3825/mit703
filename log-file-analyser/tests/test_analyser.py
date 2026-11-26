"""Tests for loganalyser.analyser."""

from __future__ import annotations

from loganalyser.analyser import TrafficAnalyser
from tests.conftest import make_record


def test_error_rate_counts_4xx_and_5xx():
    analyser = TrafficAnalyser()
    for status in (200, 200, 301, 404, 500):
        analyser.add(make_record(status=status))
    assert analyser.error_count == 2
    assert analyser.error_rate == 40.0
    assert analyser.server_error_rate == 20.0


def test_empty_analyser_does_not_divide_by_zero():
    analyser = TrafficAnalyser()
    assert analyser.error_rate == 0.0
    assert analyser.peak_hour() is None
    assert analyser.summary()["total_requests"] == 0


def test_hourly_buckets_are_in_time_order_with_errors():
    analyser = TrafficAnalyser()
    analyser.add(make_record(seconds=3600 * 2, status=500))
    analyser.add(make_record(seconds=0))
    analyser.add(make_record(seconds=60))
    buckets = analyser.hourly_traffic()
    assert [b.requests for b in buckets] == [2, 1]
    assert [b.errors for b in buckets] == [0, 1]
    assert analyser.peak_hour().requests == 2


def test_top_ips_and_paths_are_ranked():
    analyser = TrafficAnalyser()
    for _ in range(3):
        analyser.add(make_record(ip="a", path="/x"))
    analyser.add(make_record(ip="b", path="/y", status=404))
    assert analyser.top_ips(1) == [("a", 3)]
    assert analyser.top_paths(2) == [("/x", 3), ("/y", 1)]
    assert analyser.top_error_paths(5) == [("/y", 1)]


def test_first_and_last_seen_handle_out_of_order_records():
    analyser = TrafficAnalyser()
    analyser.add(make_record(seconds=100))
    analyser.add(make_record(seconds=5))
    assert analyser.first_seen < analyser.last_seen
    assert (analyser.last_seen - analyser.first_seen).total_seconds() == 95
