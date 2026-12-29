"""Evidence of one request. Opened from a link (?id=...) or by choosing a request here."""

import os
import sys

import pandas as pd
import streamlit as st

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import ui
from data_loader import load_corpus_cases, load_dashboard_data, resolve_policy_metadata
from evidence import filter_events, show_event

FIELDS = [
    ("Client", "correlation_id", "Request ID sent as X-Request-ID. It joins the three logs."),
    ("Client", "client_status", "HTTP status the test runner received."),
    ("Client", "request_sha256", "SHA-256 of the request. Equal in all modes of one case."),
    ("WAF", "waf_txn_id", "Transaction ID given by ModSecurity."),
    ("WAF", "inbound_score", "Sum of the scores of the matched rules."),
    ("WAF", "disruptive_action", "block or allow, read from the audit log."),
    ("WAF", "matched_rule_ids", "Every rule that matched. 949110 is the rule that compares the score with the limit."),
    ("WAF", "root_rule_id", "The first rule in that list, not always the one that caused the block."),
    ("WAF", "raw_log_ref", "SHA-256 of the raw audit log line."),
    ("Application", "app_received", "Whether the application logged the request."),
    ("Application", "backend_effect", "Whether the attack changed or exposed something."),
    ("Result", "metric_cell", "TP, FN, FP or TN. _B is Blocking, _D is DetectionOnly."),
    ("Result", "validity", "VALID, or the reason the request is not counted."),
]

ui.page("Evidence")
df, is_demo, saved = load_dashboard_data(ascending=False)
ui.source_note(is_demo)
if df.empty:
    ui.no_batch()
    st.stop()

corpus = load_corpus_cases()
record = None
wanted = st.query_params.get("id")
if wanted:
    match = df[df["correlation_id"] == wanted]
    if match.empty:
        st.warning(f"Request {wanted} is not in the latest batch. Choose one below.")
    else:
        record = match.iloc[0]
        if st.button("Choose another request"):
            st.query_params.clear()
            st.rerun()

if record is None:
    found, _ = filter_events(df, corpus)
    if found.empty:
        st.warning(f"0 of {len(df)} requests match these filters. Change or reset a filter to see evidence.")
        st.stop()
    names = {r["correlation_id"]: f"{r['case_id']}, {r['state']}, repetition {ui.text(r['repetition'])}, "
                                  f"{ui.text(r['metric_cell'], '') or ui.text(r['validity'])}" for _, r in found.iterrows()}
    chosen = st.selectbox(f"Request ({len(found)} of {len(df)} match)", list(names), format_func=names.get)
    record = found[found["correlation_id"] == chosen].iloc[0]
    st.divider()

show_event(record, df, corpus, resolve_policy_metadata(saved)["inbound_threshold"])

with st.expander("What the fields mean"):
    st.dataframe(pd.DataFrame(FIELDS, columns=["Source", "Field", "Meaning"]), hide_index=True)
