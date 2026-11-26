"""Load and validate the YAML detection rules.

The file is read with ``yaml.safe_load``, which only builds plain Python
types. ``yaml.load`` could construct arbitrary objects from a crafted file.
Every value is type- and range-checked so a typo fails early with a clear
message instead of silently changing detection behaviour.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from loganalyser.exceptions import ConfigError

logger = logging.getLogger(__name__)

DEFAULT_SENSITIVE_PATHS = (
    "/wp-admin",
    "/wp-login.php",
    "/.env",
    "/.git",
    "/phpmyadmin",
    "/admin",
)


@dataclass(frozen=True)
class DetectionRules:
    """Thresholds used by the suspicious-activity detector."""

    failed_login_threshold: int = 10
    failed_login_window_seconds: int = 300
    failed_login_statuses: tuple[int, ...] = (401, 403)
    request_rate_threshold: int = 120
    request_rate_window_seconds: int = 60
    sensitive_paths: tuple[str, ...] = DEFAULT_SENSITIVE_PATHS


@dataclass(frozen=True)
class AppConfig:
    """All settings that come from the configuration file."""

    rules: DetectionRules = field(default_factory=DetectionRules)
    top_n: int = 10
    error_rate_warning_percent: float = 5.0


_TOP_LEVEL_KEYS = {"top_n", "error_rate_warning_percent", "detection"}
_DETECTION_KEYS = {"failed_login", "request_rate", "sensitive_paths"}
_WINDOW_KEYS = {"threshold", "window_seconds", "statuses"}


def _positive_int(value: Any, name: str, maximum: int = 10_000_000) -> int:
    # bool is a subclass of int, so reject it explicitly (``true`` is not 1).
    if isinstance(value, bool) or not isinstance(value, int):
        raise ConfigError(f"{name} must be a whole number, got {value!r}")
    if not 1 <= value <= maximum:
        raise ConfigError(f"{name} must be between 1 and {maximum}, got {value}")
    return value


def _check_keys(section: dict[str, Any], allowed: set[str], where: str) -> None:
    unknown = set(section) - allowed
    if unknown:
        raise ConfigError(f"Unknown setting(s) in {where}: {', '.join(sorted(unknown))}")


def _section(data: dict[str, Any], key: str, where: str) -> dict[str, Any]:
    value = data.get(key, {})
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise ConfigError(f"{where}.{key} must be a mapping")
    return value


def parse_config(data: Any) -> AppConfig:
    """Build an AppConfig from already-loaded YAML data.

    Raises:
        ConfigError: if any key is unknown or any value is invalid.
    """
    if data is None:
        return AppConfig()
    if not isinstance(data, dict):
        raise ConfigError("Configuration root must be a mapping")
    _check_keys(data, _TOP_LEVEL_KEYS, "configuration")

    defaults = DetectionRules()
    detection = _section(data, "detection", "configuration")
    _check_keys(detection, _DETECTION_KEYS, "detection")

    failed = _section(detection, "failed_login", "detection")
    _check_keys(failed, _WINDOW_KEYS, "detection.failed_login")
    statuses = failed.get("statuses", list(defaults.failed_login_statuses))
    if not isinstance(statuses, list) or not statuses:
        raise ConfigError("detection.failed_login.statuses must be a non-empty list")
    for status in statuses:
        if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
            raise ConfigError(f"Invalid HTTP status in failed_login.statuses: {status!r}")

    rate = _section(detection, "request_rate", "detection")
    _check_keys(rate, _WINDOW_KEYS - {"statuses"}, "detection.request_rate")

    paths = detection.get("sensitive_paths", list(defaults.sensitive_paths))
    if not isinstance(paths, list):
        raise ConfigError("detection.sensitive_paths must be a list")
    for path in paths:
        if not isinstance(path, str) or not path.startswith("/"):
            raise ConfigError(f"Sensitive path must be a string starting with '/': {path!r}")

    warning = data.get("error_rate_warning_percent", 5.0)
    is_number = isinstance(warning, (int, float)) and not isinstance(warning, bool)
    if not is_number or not 0 <= warning <= 100:
        raise ConfigError("error_rate_warning_percent must be a number from 0 to 100")

    rules = DetectionRules(
        failed_login_threshold=_positive_int(
            failed.get("threshold", defaults.failed_login_threshold), "failed_login.threshold"
        ),
        failed_login_window_seconds=_positive_int(
            failed.get("window_seconds", defaults.failed_login_window_seconds),
            "failed_login.window_seconds",
            maximum=86_400,
        ),
        failed_login_statuses=tuple(statuses),
        request_rate_threshold=_positive_int(
            rate.get("threshold", defaults.request_rate_threshold), "request_rate.threshold"
        ),
        request_rate_window_seconds=_positive_int(
            rate.get("window_seconds", defaults.request_rate_window_seconds),
            "request_rate.window_seconds",
            maximum=86_400,
        ),
        sensitive_paths=tuple(p.lower() for p in paths),
    )
    return AppConfig(
        rules=rules,
        top_n=_positive_int(data.get("top_n", 10), "top_n", maximum=1000),
        error_rate_warning_percent=float(warning),
    )


def load_config(path: Path | None) -> AppConfig:
    """Load settings from a YAML file, or return defaults when path is None.

    Raises:
        ConfigError: if the file cannot be read or contains invalid settings.
    """
    if path is None:
        logger.info("No config file given; using default detection rules")
        return AppConfig()
    try:
        with path.open(encoding="utf-8") as handle:
            data = yaml.safe_load(handle)
    except FileNotFoundError:
        raise ConfigError(f"Config file not found: {path}") from None
    except OSError as exc:
        raise ConfigError(f"Cannot read config file {path}: {exc.strerror}") from exc
    except yaml.YAMLError as exc:
        raise ConfigError(f"Config file {path} is not valid YAML: {exc}") from exc
    config = parse_config(data)
    logger.info("Loaded detection rules from %s", path.name)
    return config
