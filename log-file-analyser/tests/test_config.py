"""Tests for loganalyser.config."""

from __future__ import annotations

from pathlib import Path

import pytest

from loganalyser.config import AppConfig, load_config, parse_config
from loganalyser.exceptions import ConfigError

PROJECT_RULES = Path(__file__).resolve().parent.parent / "config" / "rules.yaml"


def test_shipped_rules_file_is_valid():
    config = load_config(PROJECT_RULES)
    assert config.rules.failed_login_threshold == 10
    assert "/.env" in config.rules.sensitive_paths


def test_none_path_and_empty_file_give_defaults(tmp_path):
    empty = tmp_path / "empty.yaml"
    empty.write_text("", encoding="utf-8")
    assert load_config(None) == AppConfig()
    assert load_config(empty) == AppConfig()


def test_partial_config_keeps_other_defaults():
    config = parse_config({"detection": {"failed_login": {"threshold": 3}}})
    assert config.rules.failed_login_threshold == 3
    assert config.rules.failed_login_window_seconds == 300


@pytest.mark.parametrize(
    ("data", "message"),
    [
        ({"top_n": 0}, "between 1"),
        ({"top_n": True}, "whole number"),
        ({"top_n": "10"}, "whole number"),
        ({"unknown_key": 1}, "Unknown setting"),
        ({"detection": {"failed_login": {"statuses": [200, 999]}}}, "Invalid HTTP status"),
        ({"detection": {"sensitive_paths": ["no-slash"]}}, "starting with '/'"),
        ({"detection": {"request_rate": {"statuses": [401]}}}, "Unknown setting"),
        ({"error_rate_warning_percent": 150}, "0 to 100"),
        (["not", "a", "mapping"], "root must be a mapping"),
    ],
)
def test_invalid_values_raise_config_error(data, message):
    with pytest.raises(ConfigError, match=message):
        parse_config(data)


def test_invalid_yaml_raises_config_error(tmp_path):
    path = tmp_path / "bad.yaml"
    path.write_text("detection: [unclosed", encoding="utf-8")
    with pytest.raises(ConfigError, match="not valid YAML"):
        load_config(path)


def test_python_object_tags_are_refused(tmp_path):
    # safe_load must refuse tags that could run code under yaml.load.
    path = tmp_path / "evil.yaml"
    path.write_text("top_n: !!python/object/apply:os.system ['echo hacked']", encoding="utf-8")
    with pytest.raises(ConfigError):
        load_config(path)


def test_missing_config_file_raises_config_error(tmp_path):
    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "missing.yaml")
