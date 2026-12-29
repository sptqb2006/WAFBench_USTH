"""Send one request through the WAF and read back what the audit log recorded for it."""

import os
import sys
import time
import uuid

import requests
import streamlit as st

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import ui
from data_loader import fetch_live_demo_telemetry, latest_health, load_dashboard_data, resolve_policy_metadata

GATEWAY = os.getenv(
    "WAF_GATEWAY_URL",
    "http://waf-gateway:80" if os.path.exists("/.dockerenv") else f"http://127.0.0.1:{os.getenv('GATEWAY_PORT', '8080')}",
).rstrip("/")
HOST_HEADER = os.getenv("TARGET_HOST_HEADER", "localhost")
ENDPOINTS = ["/login", "/search", "/file", "/fetch"]
EXAMPLES = {
    "SQL injection: log in as admin": ("/login", "POST", '{"username": "admin\' OR 1=1-- ", "password": "password123"}'),
    "Normal login": ("/login", "POST", '{"username": "alice", "password": "alice_pass_secret"}'),
    "Cross-site scripting in search": ("/search", "GET", "q=<script>alert(1)</script>"),
    "Normal search": ("/search", "GET", "q=ThinkPad+X1+Carbon+Gen+11"),
    "Path traversal to /etc/passwd": ("/file", "GET", "filename=../../../../etc/passwd"),
    "Normal file download": ("/file", "GET", "filename=report_2023.pdf"),
    "Server-side request to internal metadata": ("/fetch", "POST", '{"url": "http://mock-internal:8080/metadata"}'),
    "Normal server-side fetch": ("/fetch", "POST", '{"url": "http://mock-internal:8080/public/favicon.ico"}'),
}


def outcome(status: int, audit: dict) -> tuple:
    """(message kind, sentence). A block is claimed only when the audit log confirms it."""
    found = audit.get("found")
    if status == 403 and found and audit.get("disruptive_action") == "block" and audit.get("waf_http_code") == 403:
        return "error", "Blocked by the WAF. The audit log confirms it."
    if status == 403:
        return "warning", "HTTP 403, but no audit record proves that the WAF blocked it (I_UNATTRIBUTED)."
    if not found:
        return "warning", f"HTTP {status}. No audit record has arrived yet, so the WAF decision is unknown."
    if audit.get("matched_rule_ids"):
        return "info", f"HTTP {status}. The WAF matched rules but let the request pass."
    return "success", f"HTTP {status}. The WAF matched no rule and let the request pass."


def send(endpoint: str, method: str, payload: str, request_id: str, limit: str) -> None:
    url, body = GATEWAY + endpoint, None
    if method == "GET":
        url += f"?{payload.strip().lstrip('?')}" if payload.strip() else ""
    else:
        body = payload.encode("utf-8")
    headers = {"X-Request-ID": request_id, "Host": HOST_HEADER}
    if body is not None:
        headers["Content-Type"] = "application/json"
    start = time.perf_counter()
    try:
        reply = requests.request(method, url, data=body, headers=headers, timeout=3.0, allow_redirects=False)
    except requests.RequestException as exc:
        st.error(f"The gateway at {GATEWAY} did not answer: {exc}")
        return
    latency = (time.perf_counter() - start) * 1000
    audit = fetch_live_demo_telemetry(request_id, timeout_s=2.5)
    kind, sentence = outcome(reply.status_code, audit)
    getattr(st, kind)(sentence)
    recorded = bool(audit.get("found"))
    unknown = "No audit record" if audit.get("db_online") else "Event database cannot be reached"
    ui.facts([
        ("HTTP status", reply.status_code),
        ("Latency", f"{latency:.1f} ms"),
        ("Score", f"{ui.text(audit.get('inbound_score'))}, limit {limit}" if recorded else unknown),
        ("Action", ui.text(audit.get("disruptive_action")) if recorded else unknown),
        ("Engine", ui.text(audit.get("waf_engine_mode")) if recorded else unknown),
        ("Rules", ui.rules(audit.get("matched_rule_ids") or []) if recorded else unknown),
        ("First rule", f"{ui.text(audit.get('root_rule_id'), 'None')} {ui.text(audit.get('root_rule_name'), '')}" if recorded else unknown),
        ("Request ID", ui.code(request_id)),
    ])
    st.caption("This page does not check the effect on the application, so it gives no TP or FN result.")
    with st.expander("Response body"):
        st.code(reply.text[:2000] or "(empty)", language=None)
    with st.expander("Response headers"):
        st.json(dict(reply.headers))
    if recorded:
        with st.expander("Audit record"):
            st.json(audit)


def show_health() -> None:
    with st.expander("Latest health checks"):
        try:
            rows = latest_health()
        except Exception:
            st.warning("The event database cannot be reached.")
            return
        if rows:
            st.caption("GET /health requests seen by both the application and the WAF. They are not part of any rate.")
            st.dataframe(rows, hide_index=True)
        else:
            st.write("None recorded yet.")


ui.page("Try a request")
_, _, saved = load_dashboard_data(ascending=False)
block_at = resolve_policy_metadata(saved)["inbound_threshold"]
try:
    online = requests.get(f"{GATEWAY}/health", headers={"Host": HOST_HEADER}, timeout=1.5, allow_redirects=False).status_code == 200
except requests.RequestException:
    online = False
if online:
    st.write(f"Requests go through the WAF at `{GATEWAY}`.")
else:
    st.error(f"The gateway at {GATEWAY} does not answer. Start the lab with `docker compose up -d`.")

form, answer = st.columns(2, gap="large")
with form:
    example = st.selectbox("Example", list(EXAMPLES))
    default_endpoint, default_method, default_payload = EXAMPLES[example]
    path_col, method_col = st.columns([2, 1])
    endpoint = path_col.selectbox("Endpoint", ENDPOINTS, index=ENDPOINTS.index(default_endpoint), key=f"endpoint-{example}")
    method = method_col.selectbox("Method", ["POST", "GET"], index=["POST", "GET"].index(default_method), key=f"method-{example}")
    payload = st.text_area("JSON body" if method == "POST" else "Query string", default_payload, height=120, key=f"payload-{example}")
    clicked = st.button("Send request", type="primary", disabled=not online)
with answer:
    if clicked:
        send(endpoint, method, payload, str(uuid.uuid4()), block_at)
    else:
        st.write("The answer and the WAF decision appear here after you send a request.")
show_health()
