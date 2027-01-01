"""Filters and the evidence panel shared by the Cases and Evidence pages."""

import json
from typing import Any, Dict, Tuple

import pandas as pd
import streamlit as st

import ui
from data_loader import stored_audit

OUTCOMES = {
    "All": None,
    "Wrong (missed or false alarm)": ui.WRONG,
    "Missed attack (FN)": ("FN_B", "FN_B_STAR", "FN_D"),
    "False alarm (FP)": ("FP_B", "FP_D"),
    "Attack caught (TP)": ("TP_B", "TP_D"),
    "Normal request passed (TN)": ("TN_B", "TN_D"),
    "Not counted (I_, E_)": (),
}


def _options(values: pd.Series) -> list:
    return ["All"] + sorted(values.dropna().map(ui.text).unique())


def filter_events(df: pd.DataFrame, corpus: Dict[str, dict]) -> Tuple[pd.DataFrame, Dict[str, Any]]:
    """Draw the filter row and return the matching events with the choices made."""
    path = df["endpoint"].fillna("").astype(str).str.split("?").str[0]
    search_col, outcome_col, mode_col = st.columns([2, 1, 1])
    query = search_col.text_input("Search", placeholder="Case ID, request ID, rule ID or request text").strip()
    outcome = outcome_col.selectbox("Result", list(OUTCOMES))
    mode = mode_col.selectbox("Mode", _options(df["state"]))
    family_col, label_col, path_col, action_col, status_col = st.columns(5)
    family = family_col.selectbox("Attack family", _options(df["family_id"]))
    label = label_col.selectbox("Label", _options(df["label"]))
    endpoint = path_col.selectbox("Endpoint", _options(path))
    action = action_col.selectbox("WAF action", _options(df["disruptive_action"]))
    status = status_col.selectbox("HTTP status", _options(df["client_status"]))

    keep = pd.Series(True, index=df.index)
    if outcome.startswith("Not counted"):
        keep &= df["validity"].fillna("").astype(str).str.startswith(("I_", "E_"))
    elif OUTCOMES[outcome]:
        keep &= df["metric_cell"].isin(OUTCOMES[outcome])
    for column, chosen in (("state", mode), ("family_id", family), ("label", label),
                           ("disruptive_action", action), ("client_status", status)):
        if chosen != "All":
            keep &= df[column].map(ui.text) == chosen
    if endpoint != "All":
        keep &= path == endpoint
    if query:
        fields = [c for c in ("case_id", "correlation_id", "root_rule_id", "root_rule_name", "matched_rule_ids",
                              "waf_payload_snippet") if c in df.columns]
        def found(row):
            hay = [ui.text(row[c], "") if not isinstance(row[c], list) else str(row[c]) for c in fields]
            return query.lower() in " ".join([*hay, ui.request_text(row, corpus)]).lower()
        keep &= df.apply(found, axis=1)
    choices = {"search": query or None, "result": outcome, "mode": mode, "family": family, "label": label,
               "endpoint": endpoint, "action": action, "status": status}
    return df[keep], choices


def show_event(record: pd.Series, df: pd.DataFrame, corpus: Dict[str, dict], limit: str) -> None:
    """One request followed through the client, the WAF and the application."""
    st.subheader(f"{ui.text(record['case_id'])}, {ui.text(record['state'])}, repetition {ui.text(record.get('repetition'), '1')}", anchor=False)
    st.markdown(f"{ui.result_code(record)} {ui.result(record)}", unsafe_allow_html=True)

    st.code(ui.request_text(record, corpus), language=None, wrap_lines=True)

    sent, waf, application = st.columns(3, gap="large")
    with sent:
        st.markdown("**1. Request**")
        ui.facts([
            ("Endpoint", ui.code(f"{ui.text(record.get('method'), '')} {ui.text(record.get('endpoint')).split('?')[0]}")),
            ("HTTP status", ui.text(record.get("client_status"), "No response")),
            ("Latency", "Unknown" if ui.missing(record.get("latency_ms")) else f"{float(record['latency_ms']):.2f} ms"),
            ("Label", ui.text(record.get("label"))),
        ])
    with waf:
        st.markdown("**2. WAF**")
        if record["state"] == "Direct-to-App":
            st.write("Not used. This request went straight to the application.")
        else:
            ui.facts([
                ("Score", f"{ui.text(record.get('inbound_score'))}, limit {limit}"),
                ("Action", ui.text(record.get("disruptive_action"))),
                ("Engine", ui.text(record.get("waf_engine_mode"))),
                ("Rules", ui.rules(record.get("matched_rule_ids"))),
                ("First rule", f"{ui.text(record.get('root_rule_id'), 'None')} {ui.text(record.get('root_rule_name'), '')}"),
                ("Matched in", ui.code(record.get("waf_matched_variable"), "None")),
                ("Matched text", ui.code(record.get("waf_payload_snippet"), "None")),
            ])
    with application:
        st.markdown("**3. Application**")
        ui.facts([
            ("Received it", ui.yes_no(record.get("app_received"))),
            ("Was affected", ui.yes_no(record.get("backend_effect"))),
            ("Observation", ui.text(record.get("oracle_observation"), "None")),
            ("Validity", ui.text(record.get("validity"))),
            ("Reason", ui.text(record.get("invalid_reason"), "None")),
        ])

    same = df[(df["case_id"] == record["case_id"]) & (df["repetition"] == record["repetition"]) & (df["run_id"] == record["run_id"])]
    if len(same) > 1:
        st.markdown("**Same case in every mode**")
        order = {"Direct-to-App": 0, "DetectionOnly": 1, "Blocking": 2}
        ui.table(["Mode", "HTTP", "Score", "Affected", "Result", ""], [
            (r["state"], ui.text(r.get("client_status"), "No response"),
             "" if r["state"] == "Direct-to-App" else ui.text(r.get("inbound_score")), ui.yes_no(r.get("backend_effect")),
             ui.result_code(r), "Shown above" if r["correlation_id"] == record["correlation_id"] else ui.evidence_link(r["correlation_id"], "Open"))
            for _, r in same.sort_values("state", key=lambda s: s.map(order)).iterrows()], numeric=(1, 2))

    audit_tab, event_tab, ref_tab = st.tabs(["Audit record", "Stored event", "References"])
    with audit_tab:
        try:
            audit, reachable = stored_audit(record["correlation_id"]), True
        except Exception:
            audit, reachable = None, False
        if not reachable:
            st.warning("The event database cannot be reached, so the audit record cannot be shown.")
        elif audit is None:
            st.write("No audit record is stored for this request." + (
                " Direct requests never have one." if record["state"] == "Direct-to-App" else ""))
        else:
            st.caption("Fields the telemetry worker read from the ModSecurity audit log. The reference is the SHA-256 of the raw log line.")
            st.json(audit)
    with event_tab:
        st.caption("The row in normalized_events.")
        st.json(json.loads(record.to_json(date_format="iso")))
    with ref_tab:
        ui.facts([
            ("Request ID", ui.code(record["correlation_id"])),
            ("Request SHA-256", ui.code(record.get("request_sha256"))),
            ("Audit log reference", ui.code(record.get("raw_log_ref"))),
            ("WAF transaction", ui.code(record.get("waf_txn_id"))),
            ("Run", ui.code(record.get("run_id"))),
            ("Batch", ui.code(record.get("batch_id"))),
            ("Recorded at", ui.text(record.get("created_at"))),
        ])
