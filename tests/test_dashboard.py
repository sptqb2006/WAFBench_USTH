"""Dashboard pages on synthetic events. No database, gateway or browser needed."""

import sys
from pathlib import Path

import pytest

pd = pytest.importorskip("pandas")
AppTest = pytest.importorskip("streamlit.testing.v1").AppTest
pytestmark = pytest.mark.dashboard

DASHBOARD = Path(__file__).resolve().parents[1] / "dashboard"
STATES = ("Direct-to-App", "DetectionOnly", "Blocking")


def events():
    rows = []
    for n in range(30):
        attack = n < 20
        missed, alarm = n == 0, n == 29
        for state in STATES:
            suffix = "B" if state == "Blocking" else "D"
            cell = "BASELINE" if state == "Direct-to-App" else (
                ("FN_" if missed else "TP_") if attack else ("FP_" if alarm else "TN_")) + suffix
            hit = cell in ("TP_B", "FP_B")
            rows.append({
                "id": len(rows), "correlation_id": f"id-{state}-{n}", "run_id": "run-a", "batch_id": "batch-a", "case_id": f"QA-{n:02}",
                "family_id": "SQL Injection", "label": "malicious" if attack else "benign", "state": state, "repetition": 1,
                "verdict": "FAIL" if missed or alarm else "PASS", "validity": "VALID", "metric_cell": cell, "method": "GET",
                "endpoint": f"/search?q=a%27+OR+{n}", "client_status": 403 if hit else 200, "latency_ms": 5.0 + n,
                "disruptive_action": "block" if hit else "allow", "root_rule_id": 942100.0, "root_rule_name": "SQLi <b>rule</b>",
                "matched_rule_ids": [942100], "inbound_score": 5.0, "app_received": None, "backend_effect": missed,
            })
    return pd.DataFrame(rows)


@pytest.fixture
def show(monkeypatch):
    """Run one page with chosen events and stored audit records."""
    monkeypatch.syspath_prepend(str(DASHBOARD))
    for name in ("data_loader", "ui", "evidence"):
        sys.modules.pop(name, None)
    import data_loader
    import evidence

    def run(page, frame=None, audit=None, query=None):
        frame = events() if frame is None else frame
        monkeypatch.setattr(data_loader, "load_dashboard_data", lambda *a, **k: (frame, False, None))
        monkeypatch.setattr(data_loader, "load_corpus_cases", dict)
        monkeypatch.setattr(data_loader, "latest_health", list)
        monkeypatch.setattr(evidence, "stored_audit", audit or (lambda cid: None))
        app = AppTest.from_file(str(DASHBOARD / "pages" / page), default_timeout=30)
        for key, value in (query or {}).items():
            app.query_params[key] = value
        app.run()
        assert not app.exception
        return app
    yield run
    for name in ("data_loader", "ui", "evidence"):
        sys.modules.pop(name, None)


def words(app):
    return " ".join(m.value for m in [*app.markdown, *app.caption, *app.warning, *app.info])


def pick(app, label, value):
    next(s for s in app.selectbox if s.label == label).set_value(value)
    app.run()
    assert not app.exception
    return app


def test_results_state_the_rates_and_name_the_wrong_cases(show):
    page = words(show("1_Overview.py"))
    assert "19 of 20 attacks and 1 of 10 normal requests" in page
    assert "<b>95.00%</b>" in page and "<b>10.00%</b>" in page
    assert page.count("class='miss'") == 1 + 1 and page.count("class='alarm'") == 1 + 1  # one mark plus the key
    assert "evidence?id=id-Blocking-0" in page and "a' OR 0" not in page and "a&#x27; OR 0" in page
    assert "id-Blocking-1'" in page and ">QA-01</a>" not in page


def test_uncounted_and_missing_values_are_never_shown_as_zero(show):
    frame = events()
    frame = frame[frame["state"] != "DetectionOnly"].copy()
    frame.loc[frame["case_id"] == "QA-01", ["validity", "metric_cell"]] = ["E_HEALTH", None]
    page = words(show("1_Overview.py", frame))
    assert "18 of 19 attacks" in page
    assert "N/A" in page
    assert "E_HEALTH" in page and "HTTP 5xx or no response." in page


def test_cases_page_counts_and_exports_only_the_filtered_rows(show):
    app = pick(show("2_Case_Explorer.py"), "Mode", "Blocking")
    assert "**30 of 90 requests**" in words(app)
    assert any("mode=Blocking" in c.value and "30 of 90 rows" in c.value for c in app.caption)
    pick(app, "Result", "Missed attack (FN)")
    assert "**1 of 90 requests**" in words(app)
    app.text_input[0].set_value("no such request").run()
    assert "**0 of 90 requests**" in words(app)


def test_evidence_does_not_replace_an_empty_result(show):
    app = show("3_Evidence_Viewer.py")
    assert any(s.label.startswith("Request (90 of 90") for s in app.selectbox)
    app.text_input[0].set_value("no such request").run()
    assert not app.exception
    assert any("0 of 90 requests" in w.value for w in app.warning)
    assert not any(s.label.startswith("Request (") for s in app.selectbox)


def test_evidence_shows_the_stored_audit_and_nothing_invented(show):
    stored = {"waf_txn_id": "tx-1", "matched_rule_ids": [942100], "inbound_score": 5}
    app = show("3_Evidence_Viewer.py", audit=lambda cid: stored, query={"id": "id-Blocking-0"})
    page = words(app)
    assert "Attack not blocked. The WAF missed it." in page
    assert '"tx-1"' in app.json[0].value
    assert "Unknown" in page  # app_received was never recorded
    assert "942100 SQLi &lt;b&gt;rule&lt;/b&gt;" in page and "942100.0" not in page

    app = show("3_Evidence_Viewer.py", query={"id": "id-Blocking-0"})
    assert "No audit record is stored for this request." in words(app)
    everything = words(app) + " ".join(j.value for j in app.json)
    assert "OWASP_CRS" not in everything and "ModSecurity v3.0" not in everything


def test_evidence_reports_a_database_error_as_such(show):
    def broken(cid):
        raise ConnectionError
    app = show("3_Evidence_Viewer.py", audit=broken, query={"id": "id-Blocking-1"})
    assert any("cannot be reached" in w.value for w in app.warning)


def test_pages_explain_an_empty_database(show):
    empty = pd.DataFrame()
    for page in ("1_Overview.py", "2_Case_Explorer.py", "3_Evidence_Viewer.py"):
        assert any("No benchmark results yet" in i.value for i in show(page, empty).info)


def test_live_page_claims_a_block_only_with_audit_proof(show, monkeypatch):
    import requests

    import data_loader
    reply = type("Reply", (), {"status_code": 403, "text": "denied", "headers": {}})()
    monkeypatch.setattr(requests, "get", lambda *a, **k: type("Up", (), {"status_code": 200})())
    monkeypatch.setattr(requests, "request", lambda *a, **k: reply)
    proof = {"found": True, "db_online": True, "disruptive_action": "block", "waf_http_code": 403, "waf_engine_mode": "Enabled"}
    for audit, kind, expected in ((proof, "error", "The audit log confirms it"), ({"found": False, "db_online": True}, "warning", "I_UNATTRIBUTED")):
        monkeypatch.setattr(data_loader, "fetch_live_demo_telemetry", lambda *a, _audit=audit, **k: _audit)
        app = show("4_Live_Demo.py")
        app.button[0].click().run()
        assert not app.exception
        assert any(expected in m.value for m in getattr(app, kind))
    reply.status_code = 200
    app = show("4_Live_Demo.py")
    app.button[0].click().run()
    assert any("the WAF decision is unknown" in m.value for m in app.warning)
