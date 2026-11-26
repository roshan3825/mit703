"""Custom exceptions so callers can catch expected failures precisely."""


class LogAnalyserError(Exception):
    """Base class for all errors raised deliberately by this package."""


class ConfigError(LogAnalyserError):
    """Raised when the YAML rules file is missing, unreadable or invalid."""


class InputFileError(LogAnalyserError):
    """Raised when a log file cannot be found or opened."""
