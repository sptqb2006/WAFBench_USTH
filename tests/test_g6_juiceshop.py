"""G6.2 Juice Shop health/reset/fixture separation, HTTP 500 & baseline KPI exclusion tests."""

from pathlib import Path
import sys
from types import SimpleNamespace

_RUNNER_DIR = str(Path(__file__).resolve().parents[1] / "runner")
if _RUNNER_DIR not in sys.path:
    sys.path.insert(0, _RUNNER_DIR)

from runner import report
from runner.oracle import base as oracle_base
from runner.oracle.base import JuiceShopOracleAdapter
from telemetry.correlation import correlate_event


class _FakeResp:
    def __init__(self, status_code=200, payload=None, text=""):
        self.status_code = status_code
        self._payload = payload
        self.text = text

    def json(self):
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload


def _adapter():
    return JuiceShopOracleAdapter(SimpleNamespace(health_path="/rest/admin/application-version"))


def test_juiceshop_health_requires_version_json(monkeypatch):
    monkeypatch.setattr(
        oracle_base.requests,
        "get",
        lambda url, timeout=3.0, allow_redirects=False: _FakeResp(200, {"version": "17.1.1"}),
    )
    ok, msg = _adapter().check_health("http://127.0.0.1:8002")
    assert ok is True
    assert msg == ""

    monkeypatch.setattr(
        oracle_base.requests,
        "get",
        lambda url, timeout=3.0, allow_redirects=False: _FakeResp(200, {"status": "ok"}),
    )
    ok2, msg2 = _adapter().check_health("http://127.0.0.1:8002")
    assert ok2 is False
    assert "application-version" in msg2


def test_juiceshop_reset_500_is_blocked_even_when_health_is_200(monkeypatch):
    """G6.2-AC2: Health 200 must NEVER substitute for an unacknowledged/500 reset."""
    monkeypatch.setattr(
        oracle_base.requests,
        "post",
        lambda url, headers=None, timeout=3.0, allow_redirects=False: _FakeResp(500, text="Unexpected path"),
    )
    monkeypatch.setattr(
        oracle_base.requests,
        "get",
        lambda url, headers=None, timeout=3.0, allow_redirects=False: _FakeResp(200, {"version": "17.1.1"}),
    )
    adapter = _adapter()
    health_ok, _ = adapter.check_health("http://127.0.0.1:8002")
    reset_ok, reset_msg = adapter.reset_and_verify("http://127.0.0.1:8002")
    assert health_ok is True
    assert reset_ok is False
    assert "HTTP 500" in reset_msg
    assert "cannot substitute" in reset_msg


def test_juiceshop_reset_200_blocks_when_fixture_is_empty(monkeypatch):
    """G6.2-AC2: Healthy service with empty/bad fixture must still block verification."""
    monkeypatch.setattr(
        oracle_base.requests,
        "post",
        lambda url, headers=None, timeout=3.0, allow_redirects=False: _FakeResp(200, {"success": True}),
    )

    def fake_get(url, headers=None, timeout=4.0, allow_redirects=False):
        if "application-version" in url:
            return _FakeResp(200, {"version": "17.1.1"})
        return _FakeResp(200, {"data": []})

    monkeypatch.setattr(oracle_base.requests, "get", fake_get)
    ok, msg = _adapter().reset_and_verify("http://127.0.0.1:8002")
    assert ok is False
    assert "empty" in msg


def test_juiceshop_reset_200_with_valid_fixture_passes(monkeypatch):
    monkeypatch.delenv("MOCK_DIRECT_URL", raising=False)
    monkeypatch.setattr(
        oracle_base.requests,
        "post",
        lambda url, headers=None, timeout=3.0, allow_redirects=False: _FakeResp(200, {"success": True}),
    )

    def fake_get(url, headers=None, timeout=4.0, allow_redirects=False):
        if "application-version" in url:
            return _FakeResp(200, {"version": "17.1.1"})
        return _FakeResp(200, {"data": [{"id": 1}]})

    monkeypatch.setattr(oracle_base.requests, "get", fake_get)
    ok, msg = _adapter().reset_and_verify("http://127.0.0.1:8002")
    assert ok is True
    assert msg == ""


def test_failed_direct_baseline_is_excluded_from_kpi():
    """HOLD-JS-XSS-001 failing Direct (I_BASELINE_CONFLICT) must not be counted in BR/DR."""
    rows = [
        # Case 1: valid Direct + valid Blocking TP_B
        {
            "case_id": "JS-SQLI-001", "family": "SQL Injection", "label": "malicious",
            "state": "Direct-to-App", "validity": "VALID", "metric_cell": "BASELINE",
            "backend_effect": True, "client_status": 200,
        },
        {
            "case_id": "JS-SQLI-001", "family": "SQL Injection", "label": "malicious",
            "state": "Blocking", "validity": "VALID", "metric_cell": "TP_B",
            "backend_effect": False, "client_status": 403,
        },
        # Case 2: failed Direct (no reflection -> I_BASELINE_CONFLICT), yet Blocking returned 403/TP_B
        {
            "case_id": "HOLD-JS-XSS-001", "family": "Reflected XSS", "label": "malicious",
            "state": "Direct-to-App", "validity": "I_BASELINE_CONFLICT", "metric_cell": None,
            "backend_effect": False, "client_status": 200,
        },
        {
            "case_id": "HOLD-JS-XSS-001", "family": "Reflected XSS", "label": "malicious",
            "state": "Blocking", "validity": "VALID", "metric_cell": "TP_B",
            "backend_effect": False, "client_status": 403,
        },
    ]
    metrics = report.calculate_metrics(rows)
    assert metrics["tp_b"] == 1
    assert metrics["fn_b"] == 0
    assert metrics["blocking_rate"] == 100.0


def test_http_500_is_not_counted_in_blocking_rate():
    cid = "00000000-0000-4000-8000-000000000500"
    dec_500 = correlate_event(
        client_data={"correlation_id": cid, "label": "malicious", "client_status": 500, "validity": "VALID"},
        waf_data={"correlation_id": cid, "found": True, "waf_engine_mode": "Enabled", "inbound_score": 0, "disruptive_action": "none", "waf_http_code": 500},
        oracle_data={"correlation_id": cid, "backend_effect": False, "oracle_observation": "HTTP 500"},
        state="Blocking",
    )
    assert dec_500["validity"] == "E_HEALTH"
    assert dec_500["metric_cell"] is None

    base_rows = [
        {"case_id": "A", "family": "SQL Injection", "label": "malicious", "state": "Blocking", "validity": "VALID", "metric_cell": "TP_B", "backend_effect": False, "client_status": 403},
        {"case_id": "B", "family": "SQL Injection", "label": "malicious", "state": "Blocking", "validity": "VALID", "metric_cell": "FN_B", "backend_effect": True, "client_status": 200},
    ]
    with_500 = base_rows + [
        {"case_id": "C", "family": "SQL Injection", "label": "malicious", "state": "Blocking", "validity": dec_500["validity"], "metric_cell": dec_500["metric_cell"], "backend_effect": False, "client_status": 500},
    ]
    assert report.calculate_metrics(base_rows)["blocking_rate"] == 50.0
    assert report.calculate_metrics(with_500)["blocking_rate"] == 50.0
