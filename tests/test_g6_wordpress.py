"""G6.3 WordPress loginform vs uninitialized installer & failed target-switch tests (offline)."""

from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

_RUNNER_DIR = str(Path(__file__).resolve().parents[1] / "runner")
if _RUNNER_DIR not in sys.path:
    sys.path.insert(0, _RUNNER_DIR)

from runner.oracle import base as oracle_base
from runner.oracle.base import WordPressOracleAdapter
from runner.targets.schema import load_target_profile


class _FakeResp:
    def __init__(self, status_code=200, headers=None, text=""):
        self.status_code = status_code
        self.headers = headers or {}
        self.text = text


def _wp_adapter():
    return WordPressOracleAdapter(SimpleNamespace(health_path="/wp-json/"))


def test_wordpress_health_accepts_200_with_loginform(monkeypatch):
    monkeypatch.setattr(
        oracle_base.requests,
        "get",
        lambda url, timeout=3.0, allow_redirects=False: _FakeResp(
            200, text='<html><body><form name="loginform" id="loginform"></form></body></html>'
        ),
    )
    ok, msg = _wp_adapter().check_health("http://127.0.0.1:8003")
    assert ok is True
    assert msg == ""


def test_wordpress_health_rejects_uninitialized_installer_redirect(monkeypatch):
    monkeypatch.setattr(
        oracle_base.requests,
        "get",
        lambda url, timeout=3.0, allow_redirects=False: _FakeResp(
            302, headers={"Location": "http://localhost/wp-admin/install.php"}
        ),
    )
    ok, msg = _wp_adapter().check_health("http://127.0.0.1:8003")
    assert ok is False
    assert "install.php" in msg


def test_wordpress_health_rejects_200_without_loginform(monkeypatch):
    monkeypatch.setattr(
        oracle_base.requests,
        "get",
        lambda url, timeout=3.0, allow_redirects=False: _FakeResp(200, text="<html><body>Hello</body></html>"),
    )
    ok, msg = _wp_adapter().check_health("http://127.0.0.1:8003")
    assert ok is False
    assert "loginform" in msg


def test_wordpress_health_rejects_unexpected_404(monkeypatch):
    monkeypatch.setattr(
        oracle_base.requests,
        "get",
        lambda url, timeout=3.0, allow_redirects=False: _FakeResp(404, text="Not Found"),
    )
    ok, msg = _wp_adapter().check_health("http://127.0.0.1:8003")
    assert ok is False
    assert "404" in msg


def test_unknown_target_profile_switch_fails_cleanly():
    with pytest.raises(ValueError, match="Unknown target profile"):
        load_target_profile("nonexistent_target_g63")
