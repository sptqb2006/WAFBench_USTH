#!/usr/bin/env python3
"""Results of the latest benchmark batch: rates, a map of every case, wrong results, response time, validity."""

import html
import os
import sys

import pandas as pd
import streamlit as st

_DASH_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_REPO_ROOT = os.path.dirname(_DASH_DIR)
for _p in (_DASH_DIR, _REPO_ROOT):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import ui
from data_loader import (
    format_latency,
    load_corpus_cases,
    load_dashboard_data,
    resolve_policy_metadata,
    valid_latency,
)
from telemetry import stage4 as _stage4

FAMILIES = ["SQL Injection", "Reflected XSS", "Path Traversal", "SSRF"]
MODES = ["Direct-to-App", "DetectionOnly", "Blocking"]


def wilson_ci_95(successes: int, total: int) -> tuple:
    lo, hi, _ = _stage4.wilson_ci_95(successes, total)
    return (lo, hi)


def rate(hit: int, miss: int) -> str:
    return f"{100 * hit / (hit + miss):.2f}%" if hit + miss else "N/A"


def of(hit: int, miss: int) -> str:
    return f"{hit} of {hit + miss} ({rate(hit, miss)})" if hit + miss else "N/A"


def counted(df: pd.DataFrame) -> pd.DataFrame:
    """Data contract: only VALID rows with a final metric cell enter a rate."""
    return df[(df["validity"] == "VALID") & df["metric_cell"].notna() & (df["metric_cell"] != "PENDING_TELEMETRY")]


def cells(df: pd.DataFrame) -> dict:
    """Canonical Stage 4 case-level cell counts (excludes Holdout, Burst, 500, and M1/Website)."""
    agg = _stage4.aggregate_metrics(df.to_dict("records"))
    return {
        "TP_B": agg["tp_b"],
        "FN_B": agg["fn_b"],
        "FP_B": agg["fp_b"],
        "TN_B": agg["tn_b"],
        "TP_D": agg["tp_d"],
        "FN_D": agg["fn_d"],
        "FP_D": agg["fp_d"],
        "TN_D": agg["tn_d"],
        "_agg": agg,
    }


def show_rates(c: dict, events: pd.DataFrame, saved_rpr) -> None:
    agg = c.get("_agg") or _stage4.aggregate_metrics(events.to_dict("records"))
    if c["TP_B"] + c["FN_B"] + c["FP_B"] + c["TN_B"]:
        parts = []
        if c["TP_B"] + c["FN_B"]:
            parts.append(f"{c['TP_B']} of {c['TP_B'] + c['FN_B']} attacks")
        if c["FP_B"] + c["TN_B"]:
            parts.append(f"{c['FP_B']} of {c['FP_B'] + c['TN_B']} normal requests")
        st.markdown(f"In Blocking mode the WAF stopped **{' and '.join(parts)}**.")
    rows = []
    for name, short, hit, miss in (
        ("Blocking rate", "BR", "TP_B", "FN_B"), ("Detection rate", "DR", "TP_D", "FN_D"),
        ("False positive rate, Blocking", "FPR_B", "FP_B", "TN_B"), ("False positive rate, DetectionOnly", "FPR_D", "FP_D", "TN_D"),
    ):
        n = c[hit] + c[miss]
        lo, hi = wilson_ci_95(c[hit], n) if n else (None, None)
        interval = f"{lo:.1f}% to {hi:.1f}%" if lo is not None else "N/A"
        rows.append((name, short, f"{c[hit]} of {n}", ui.Markup(f"<b>{rate(c[hit], c[miss])}</b>"), interval, ui.code(f"{hit} / ({hit} + {miss})")))
    passed = agg["holdout_passed"]
    total_hold = agg["holdout_total"]
    if agg["regression_pass_rate"] is not None:
        rpr = f"{agg['regression_pass_rate']:.2f}%"
    elif saved_rpr is not None:
        rpr = f"{float(saved_rpr):.2f}%"
    else:
        rpr = "N/A"
    rows.append(("Regression pass rate", "RPR", f"{passed} of {total_hold}", ui.Markup(f"<b>{rpr}</b>"), "", "Holdout cases passed / evaluated"))
    ui.table(["Metric", "", "Cases", "Rate", "95% interval (Wilson)", "Formula"], rows, numeric=(2, 3, 4))
    if "repetition" in events.columns and events["repetition"].nunique() > 1:
        st.caption("Case-level aggregation (unit=case): each eligible case counts once after repetition agreement; HOLD-* cases are scored separately in RPR.")


def show_map(events: pd.DataFrame) -> None:
    st.header("Case map", anchor=False)
    mode = st.radio("Mode", ["Blocking", "DetectionOnly"], horizontal=True)
    verb = "Blocked" if mode == "Blocking" else "Flagged"
    st.markdown(
        "<div class='wb-key'>"
        f"<span><i></i>{verb} attack</span><span><i class='miss'></i>Missed attack</span>"
        f"<span><i class='low'></i>Normal request passed</span><span><i class='alarm'></i>False alarm</span>"
        "<span><i class='out'></i>Not counted</span></div>", unsafe_allow_html=True)
    shown = events[events["state"] == mode].copy()
    shown["wrong"] = shown["metric_cell"].isin(ui.WRONG)
    known = [f for f in FAMILIES if f in set(shown["family_id"])]
    for title, attack in (("Attacks", True), ("Normal requests", False)):
        part = shown[(shown["label"] == "malicious") == attack]
        if part.empty:
            continue
        st.markdown(f"**{title}**")
        for family in known + sorted(set(part["family_id"].dropna()) - set(FAMILIES)):
            marks, right, total = [], 0, 0
            for case_id, reps in part[part["family_id"] == family].groupby("case_id"):
                worst = reps.sort_values("wrong", ascending=False).iloc[0]
                cell = ui.text(worst["metric_cell"], "")
                kind = ("out" if cell not in ui.RESULTS else "miss" if cell.startswith("FN") else
                        "alarm" if cell.startswith("FP") else "low" if cell.startswith("TN") else "hit")
                if kind != "out":
                    total += 1
                    right += not worst["wrong"]
                tip = f"{case_id}: {ui.result(worst)} Score {ui.text(worst.get('inbound_score'))}."
                if reps["wrong"].any() and not reps["wrong"].all():
                    tip += f" Wrong in {int(reps['wrong'].sum())} of {len(reps)} repetitions."
                tip = html.escape(tip, quote=True)
                marks.append(f"<a class='{kind}' href='{ui.evidence_url(worst['correlation_id'])}' target='_self' title=\"{tip}\" aria-label=\"{tip}\"></a>")
            if marks:
                st.markdown(f"<div class='wb-row'><div>{html.escape(family)}<small>{right} of {total} correct</small></div>"
                            f"<div class='wb-marks'>{''.join(marks)}</div></div>", unsafe_allow_html=True)
    st.caption("One mark is one case. With several repetitions the mark shows the worst one. Select a mark to open its evidence.")


def show_wrong(events: pd.DataFrame, limit: str) -> None:
    st.header("Wrong results", anchor=False)
    wrong = events[events["metric_cell"].isin(ui.WRONG)]
    if wrong.empty:
        st.write("None. Every counted request got the expected result.")
        return
    corpus = load_corpus_cases()
    rows = []
    for case_id, found in wrong.sort_values("state").groupby("case_id"):
        missed = found["metric_cell"].str.startswith("FN").any()
        r = found.iloc[0]
        results = ui.Markup("<br>".join(
            ui.result_code(reps.iloc[0]) + (f" {len(reps)} times" if len(reps) > 1 else "") for _, reps in found.groupby("metric_cell")))
        rows.append((not missed, case_id, (
            ui.evidence_link(r["correlation_id"], case_id), results, ui.code(ui.request_text(r, corpus)),
            ui.text(r.get("inbound_score")), ui.rules(r.get("matched_rule_ids")))))
    ui.table(["Case", "Result", "Request", "Score", "Rules"], [row for _, _, row in sorted(rows, key=lambda x: x[:2])], numeric=(3,))
    st.caption(f"FN is a missed attack, FP a false alarm. _B is Blocking mode, _D is DetectionOnly. The WAF acts when the score reaches {limit}.")


def show_matrices(c: dict) -> None:
    st.header("Confusion matrices", anchor=False)
    for column, mode, act, suffix in zip(st.columns(2, gap="large"), ("Blocking", "DetectionOnly"), ("Blocked", "Flagged"), "BD"):
        with column:
            st.markdown(f"**{mode}**")
            ui.table(["", act, f"Not {act.lower()}"], [
                ("Attack", ui.Markup(f"<b>{c[f'TP_{suffix}']}</b> TP_{suffix}"), ui.Markup(f"<b>{c[f'FN_{suffix}']}</b> FN_{suffix}")),
                ("Normal request", ui.Markup(f"<b>{c[f'FP_{suffix}']}</b> FP_{suffix}"), ui.Markup(f"<b>{c[f'TN_{suffix}']}</b> TN_{suffix}")),
            ], numeric=(1, 2))


def show_families(events: pd.DataFrame) -> None:
    st.header("By attack family", anchor=False)
    fam_rows = _stage4.summarize_by_family(events.to_dict("records"))
    rows = [
        (
            fr["family"],
            of(fr["tp_b"], fr["fn_b"]),
            of(fr["tp_d"], fr["fn_d"]),
            of(fr["fp_b"], fr["tn_b"]),
            of(fr["fp_d"], fr["tn_d"]),
        )
        for fr in sorted(fam_rows, key=lambda x: str(x["family"]))
    ]
    ui.table(["Family", "BR", "DR", "FPR_B", "FPR_D"], rows, numeric=(1, 2, 3, 4))


def show_latency(df: pd.DataFrame) -> None:
    st.header("Response time", anchor=False)
    values = valid_latency(df)
    direct = values[df["state"] == "Direct-to-App"].quantile(0.5)
    rows = []
    for mode in MODES:
        v = values[df["state"] == mode]
        if len(v):
            added = "" if mode == "Direct-to-App" else format_latency(v.quantile(0.5) - direct)
            rows.append((mode, f"{v.count()} of {len(v)}", *(format_latency(v.quantile(q)) for q in (0.5, 0.95, 0.99)), added))
    ui.table(["Mode", "Valid", "p50", "p95", "p99", "Added by the WAF (p50)"], rows, numeric=(1, 2, 3, 4, 5))
    st.caption("p50: half of the requests took this long or less. p95 and p99: 95% and 99% did. "
               "Valid: an HTTP response came back, errors such as 500 included.")


def show_validity(df: pd.DataFrame) -> None:
    st.header("Which requests are counted", anchor=False)
    rows = [(ui.code(name), count, f"{100 * count / len(df):.1f}%", ui.VALIDITY.get(name, "No description."))
            for name, count in df["validity"].map(ui.text).value_counts().items()]
    ui.table(["Validity", "Requests", "Share", "Meaning"], rows, numeric=(1, 2))
    st.caption("Codes that start with I_ are inconclusive and E_ are errors. Neither enters a rate.")


def show_progress(events: pd.DataFrame) -> None:
    waf = events[events["state"] != "Direct-to-App"]
    waf = (waf.sort_values("id") if "id" in waf.columns else waf).reset_index(drop=True)
    if len(waf) < 2:
        return
    with st.expander("How the rates settled during the run"):
        cell = waf["metric_cell"].replace({"FN_B_STAR": "FN_B"})
        lines = {}
        for name, hit, miss in (("DR", "TP_D", "FN_D"), ("BR", "TP_B", "FN_B"), ("FPR_B", "FP_B", "TN_B")):
            hits, all_ = (cell == hit).cumsum(), cell.isin([hit, miss]).cumsum()
            lines[name] = (100 * hits / all_.where(all_ > 0)).ffill()
        chart = pd.DataFrame(lines).dropna(axis=1, how="all")
        chart.index = range(1, len(chart) + 1)
        st.line_chart(chart, x_label="Requests through the WAF", y_label="Percent", color=["#1c5a44", "#5b8def", "#b3261e"][:chart.shape[1]])


ui.page("Results")
df, is_demo, saved = load_dashboard_data(ascending=True)
ui.source_note(is_demo)
if df.empty:
    ui.no_batch()
    st.stop()

runs = sorted(df["run_id"].dropna().astype(str).unique())
if len(runs) > 1:
    run = st.selectbox("Run", ["All runs in this batch", *runs])
    df = df if run.startswith("All runs") else df[df["run_id"] == run]
meta = resolve_policy_metadata(saved)
ui.facts([
    ("Run", ui.code(", ".join(sorted(df["run_id"].dropna().astype(str).unique())))),
    ("Config", f"{meta['config_revision']}, paranoia level {meta['paranoia_level']}, block at score {meta['inbound_threshold']}"),
    ("CRS version", meta["crs_version"]),
    ("Requests", f"{len(df)} ({ui.count(df['case_id'].nunique(), 'case')}, {ui.count(df['state'].nunique(), 'mode')}, "
                 f"{ui.count(df['repetition'].nunique(), 'repetition')})"),
])

valid = counted(df)
counts = cells(df)
show_rates(counts, df, (saved or {}).get("regression_pass_rate"))
show_map(df)
show_wrong(valid, meta["inbound_threshold"])
show_matrices(counts)
show_families(df)
show_latency(df)
show_validity(df)
show_progress(valid)
