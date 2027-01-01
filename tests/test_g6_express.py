"""G6.1 Express identity and data-version verification unit tests (offline)."""

from pathlib import Path
import sys

_RUNNER_DIR = str(Path(__file__).resolve().parents[1] / "runner")
if _RUNNER_DIR not in sys.path:
    sys.path.insert(0, _RUNNER_DIR)

from runner.oracle import base as oracle_base
from runner.oracle.base import EXPRESS_DATA_VERSION, EXPRESS_FIXTURE, ExpressOracleAdapter


class _FakeResp:
    def __init__(self, status_code=200, headers=None, payload=None):
        self.status_code = status_code
        self.headers = headers or {}
        self._payload = payload

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


def test_express_health_accepts_valid_identity(monkeypatch):
    def fake_get(url, timeout=3.0, allow_redirects=False):
        return _FakeResp(
            200,
            headers={"X-WAFBench-App": "vulnerable-app"},
            payload={"status": "UP", "app": "vulnerable-app", "db": "CONNECTED"},
        )

    monkeypatch.setattr(oracle_base.requests, "get", fake_get)
    ok, msg = ExpressOracleAdapter(None).check_health("http://127.0.0.1:8001")
    assert ok is True
    assert msg == ""


def test_express_health_blocks_missing_app_header_even_when_db_connected(monkeypatch):
    def fake_get(url, timeout=3.0, allow_redirects=False):
        return _FakeResp(
            200,
            headers={},
            payload={"status": "UP", "app": "vulnerable-app", "db": "CONNECTED"},
        )

    monkeypatch.setattr(oracle_base.requests, "get", fake_get)
    ok, msg = ExpressOracleAdapter(None).check_health("http://127.0.0.1:8001")
    assert ok is False
    assert "X-WAFBench-App" in msg


def test_express_health_blocks_wrong_app_in_json(monkeypatch):
    def fake_get(url, timeout=3.0, allow_redirects=False):
        return _FakeResp(
            200,
            headers={"X-WAFBench-App": "vulnerable-app"},
            payload={"status": "UP", "app": "juiceshop", "db": "CONNECTED"},
        )

    monkeypatch.setattr(oracle_base.requests, "get", fake_get)
    ok, msg = ExpressOracleAdapter(None).check_health("http://127.0.0.1:8001")
    assert ok is False
    assert "wrong target app" in msg


def test_express_reset_accepts_valid_data_version_and_fixture(monkeypatch):
    def fake_post(url, headers=None, timeout=5.0, allow_redirects=False):
        return _FakeResp(
            200,
            headers={"X-WAFBench-App": "vulnerable-app"},
            payload={"success": True, "fixture": EXPRESS_DATA_VERSION},
        )

    monkeypatch.setattr(oracle_base.requests, "post", fake_post)
    monkeypatch.setattr(oracle_base, "get_fixture_counts", lambda: dict(EXPRESS_FIXTURE))
    monkeypatch.setattr(oracle_base, "get_mock_logs", lambda: [])
    ok, msg = ExpressOracleAdapter(None).reset_and_verify("http://127.0.0.1:8001")
    assert ok is True
    assert msg == ""


def test_express_reset_blocks_missing_data_version(monkeypatch):
    def fake_post(url, headers=None, timeout=5.0, allow_redirects=False):
        return _FakeResp(
            200,
            headers={"X-WAFBench-App": "vulnerable-app"},
            payload={"success": True},
        )

    monkeypatch.setattr(oracle_base.requests, "post", fake_post)
    monkeypatch.setattr(oracle_base, "get_fixture_counts", lambda: dict(EXPRESS_FIXTURE))
    monkeypatch.setattr(oracle_base, "get_mock_logs", lambda: [])
    ok, msg = ExpressOracleAdapter(None).reset_and_verify("http://127.0.0.1:8001")
    assert ok is False
    assert "data version" in msg


def test_express_reset_blocks_wrong_target_header(monkeypatch):
    def fake_post(url, headers=None, timeout=5.0, allow_redirects=False):
        return _FakeResp(
            200,
            headers={"X-WAFBench-App": "other-service"},
            payload={"success": True, "fixture": EXPRESS_DATA_VERSION},
        )

    monkeypatch.setattr(oracle_base.requests, "post", fake_post)
    ok, msg = ExpressOracleAdapter(None).reset_and_verify("http://127.0.0.1:8001")
    assert ok is False
    assert "X-WAFBench-App" in msg
