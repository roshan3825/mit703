"""Tests for loganalyser.privacy."""

from __future__ import annotations

import pytest

from loganalyser.privacy import SALT_ENV_VAR, PrivacyFilter, Pseudonymiser, strip_query
from tests.conftest import make_record

SALT = "test-salt-0123456789abcdef"


def test_same_ip_gives_same_token_and_different_ips_differ():
    pseudo = Pseudonymiser(salt=SALT)
    token = pseudo.pseudonymise_ip("203.0.113.5")
    assert token == pseudo.pseudonymise_ip("203.0.113.5")
    assert token != pseudo.pseudonymise_ip("203.0.113.6")
    assert token.startswith("ip-") and "203.0.113.5" not in token


def test_token_depends_on_salt():
    other = "another-salt-0123456789"
    a = Pseudonymiser(salt=SALT).pseudonymise_ip("192.0.2.1")
    b = Pseudonymiser(salt=other).pseudonymise_ip("192.0.2.1")
    assert a != b


def test_salt_is_read_from_environment(monkeypatch):
    monkeypatch.setenv(SALT_ENV_VAR, SALT)
    assert Pseudonymiser().pseudonymise_ip("192.0.2.1") == Pseudonymiser(
        salt=SALT
    ).pseudonymise_ip("192.0.2.1")


def test_short_salt_is_rejected():
    with pytest.raises(ValueError, match="at least"):
        Pseudonymiser(salt="short")


def test_missing_salt_falls_back_to_random_with_warning(monkeypatch, caplog):
    monkeypatch.delenv(SALT_ENV_VAR, raising=False)
    Pseudonymiser()
    assert "not set" in caplog.text


def test_salt_never_appears_in_repr():
    assert SALT not in repr(Pseudonymiser(salt=SALT))


def test_disabled_pseudonymiser_returns_raw_ip():
    assert Pseudonymiser(enabled=False).pseudonymise_ip("192.0.2.1") == "192.0.2.1"


@pytest.mark.parametrize(
    ("path", "expected"),
    [("/login?user=a@b.com&token=xyz", "/login"), ("/a#frag", "/a"), ("/plain", "/plain")],
)
def test_strip_query(path, expected):
    assert strip_query(path) == expected


def test_privacy_filter_changes_ip_and_path_only():
    record = make_record(ip="192.0.2.1", path="/reset?token=secret", status=302)
    safe = PrivacyFilter(Pseudonymiser(salt=SALT)).apply(record)
    assert safe.ip != record.ip
    assert safe.path == "/reset"
    assert safe.status == record.status and safe.timestamp == record.timestamp


def test_keep_query_option_preserves_query():
    record = make_record(path="/search?q=shoes")
    safe = PrivacyFilter(Pseudonymiser(salt=SALT), keep_query=True).apply(record)
    assert safe.path == "/search?q=shoes"
