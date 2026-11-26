"""Privacy controls: IP pseudonymisation and query-string removal.

IP addresses are personal information under the Australian Privacy Act
1988 (OAIC 2023), and query strings often carry tokens or email addresses.
By default every IP is replaced with a keyed hash (HMAC-SHA256) before any
counting or reporting happens, so raw addresses never reach the outputs.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import secrets
from dataclasses import replace

from loganalyser.models import LogRecord

logger = logging.getLogger(__name__)

SALT_ENV_VAR = "LOGANALYSER_SALT"
MIN_SALT_LENGTH = 16


class Pseudonymiser:
    """Replace IP addresses with stable, non-reversible tokens.

    The same IP always maps to the same token within a run (and across runs
    when the same secret salt is used), so per-IP counts and detection still
    work. Without the salt the token cannot be linked back to the IP by
    hashing candidate addresses, which a plain unsalted hash would allow.
    """

    def __init__(self, salt: str | None = None, enabled: bool = True) -> None:
        self.enabled = enabled
        if not enabled:
            self._key = b""
            return
        if salt is None:
            salt = os.environ.get(SALT_ENV_VAR)
        if not salt:
            salt = secrets.token_hex(32)
            logger.warning(
                "%s is not set; using a random salt, so tokens will differ between runs",
                SALT_ENV_VAR,
            )
        elif len(salt) < MIN_SALT_LENGTH:
            raise ValueError(f"{SALT_ENV_VAR} must be at least {MIN_SALT_LENGTH} characters")
        self._key = salt.encode("utf-8")
        self._cache: dict[str, str] = {}

    def __repr__(self) -> str:
        # Never expose the salt in logs or tracebacks.
        return f"Pseudonymiser(enabled={self.enabled})"

    def pseudonymise_ip(self, ip: str) -> str:
        """Return a short token for an IP, or the IP itself when disabled."""
        if not self.enabled:
            return ip
        token = self._cache.get(ip)
        if token is None:
            digest = hmac.new(self._key, ip.encode("utf-8"), hashlib.sha256).hexdigest()
            token = f"ip-{digest[:12]}"
            self._cache[ip] = token
        return token


def strip_query(path: str) -> str:
    """Remove the query string and fragment from a URL path."""
    return path.split("?", 1)[0].split("#", 1)[0]


class PrivacyFilter:
    """Apply all privacy rules to a record before it is analysed or stored."""

    def __init__(self, pseudonymiser: Pseudonymiser, keep_query: bool = False) -> None:
        self.pseudonymiser = pseudonymiser
        self.keep_query = keep_query

    def apply(self, record: LogRecord) -> LogRecord:
        """Return a privacy-safe copy of the record."""
        path = record.path if self.keep_query else strip_query(record.path)
        return replace(record, ip=self.pseudonymiser.pseudonymise_ip(record.ip), path=path)
