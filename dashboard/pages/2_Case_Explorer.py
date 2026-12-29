"""Every request of the latest batch in one table, with filters, evidence and export."""

import json
import os
import sys

import pandas as pd
import streamlit as st

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import ui
from data_loader import load_corpus_cases, load_dashboard_data, resolve_policy_metadata
from evidence import filter_events, show_event
from telemetry.export_snapshot import build_snapshot, scope_line

ui.page("Cases")
df, is_demo, saved = load_dashboard_data(ascending=False)
corpus = load_corpus_cases()
ui.source_note(is_demo)
requests_tab, corpus_tab = st.tabs(["Requests sent", "Test cases"])

with requests_tab:
    if df.empty:
        ui.no_batch()
    else:
        found, choices = filter_events(df, corpus)
        st.markdown(f"**{len(found)} of {len(df)} requests**")
        shown = pd.DataFrame({
            "Case": found["case_id"],
            "Mode": found["state"],
            "Rep.": found["repetition"],
            "Result": [ui.text(r["metric_cell"], "") or ui.text(r["validity"]) for _, r in found.iterrows()],
            "Score": [("" if r["state"] == "Direct-to-App" else ui.text(r.get("inbound_score"))) for _, r in found.iterrows()],
            "HTTP": found["client_status"].map(ui.text),
            "Action": found["disruptive_action"].map(ui.text),
            "Rules": found["matched_rule_ids"].map(lambda v: ui.rules(v, "")),
            "Label": found["label"],
            "Request": [ui.request_text(r, corpus) for _, r in found.iterrows()],
        })
        picked = st.dataframe(
            shown, hide_index=True, height=min(520, 38 + 35 * max(1, len(shown))), on_select="rerun", selection_mode="single-row",
            column_config={"Request": st.column_config.TextColumn(width="large"), "Rep.": st.column_config.NumberColumn(width="small")},
        ).selection.rows
        csv_data = found.to_csv(index=False).encode("utf-8")
        snapshot = build_snapshot(
            found["correlation_id"], csv_data, "sample_events.json" if is_demo else "event-db",
            {"batch": ", ".join(sorted(df["batch_id"].dropna().astype(str).unique())),
             **{k: v for k, v in choices.items() if v not in (None, "All")}},
            "newest first", len(df),
        )
        stem = f"wafbench_cases_{snapshot['snapshot_id']}"
        csv_col, ids_col, _ = st.columns([1, 1, 2])
        csv_col.download_button(f"Download {len(found)} rows (CSV)", csv_data, f"{stem}.csv", "text/csv", disabled=found.empty)
        ids_col.download_button("Download filter and ID list", json.dumps(snapshot, indent=2, default=str),
                                f"{stem}.snapshot.json", "application/json", disabled=found.empty)
        st.caption(scope_line(snapshot))
        if picked:
            st.divider()
            show_event(found.iloc[picked[0]], df, corpus, resolve_policy_metadata(saved)["inbound_threshold"])
        elif not found.empty:
            st.write("Select a row to see its evidence.")

with corpus_tab:
    if not corpus:
        st.write("The corpus folder was not found.")
    else:
        cases = pd.DataFrame(corpus.values())
        family_col, label_col = st.columns(2)
        family = family_col.selectbox("Attack family", ["All", *sorted(cases["family"].dropna().unique())], key="corpus_family")
        label = label_col.selectbox("Label", ["All", *sorted(cases["label"].dropna().unique())], key="corpus_label")
        part = cases[((cases["family"] == family) | (family == "All")) & ((cases["label"] == label) | (label == "All"))]
        st.markdown(f"**{len(part)} of {len(cases)} test cases**")
        st.dataframe(pd.DataFrame({
            "Case": part["case_id"], "Family": part["family"], "Label": part["label"], "Folder": part["folder"],
            "Method": part["method"], "Request": [ui.request_text(r, corpus) for _, r in part.iterrows()],
        }), hide_index=True, height=560, column_config={"Request": st.column_config.TextColumn(width="large")})
