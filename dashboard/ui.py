"""Shared look and small helpers of the dashboard. Colours and sizes live in .streamlit/config.toml."""

import html
import json
from typing import Any, Iterable, Sequence
from urllib.parse import quote, unquote_plus

import pandas as pd
import streamlit as st

CSS = """<style>
.stMainBlockContainer { padding: 3rem 3rem 5rem; max-width: 1240px; }
table.wb-table { border-collapse: collapse; width: 100%; margin: 0 0 .5rem; border: 0; font-variant-numeric: tabular-nums; }
table.wb-table th, table.wb-table td { padding: .5rem 1.25rem .5rem 0; border: 0; border-bottom: 1px solid #d5dcd8; text-align: left; vertical-align: top; }
table.wb-table th:last-child, table.wb-table td:last-child { padding-right: 0; }
.wb-table thead th { color: #55625c; font-weight: 600; }
table.wb-table .num { text-align: right; white-space: nowrap; }
.wb-table a { white-space: nowrap; }
.wb-table code, .wb-facts code { overflow-wrap: anywhere; white-space: pre-wrap; color: inherit; background: none; padding: 0; font-size: .9375rem; }
.wb-facts { display: grid; grid-template-columns: minmax(7rem, max-content) minmax(0, 1fr); gap: .35rem 1rem; margin: 0 0 1rem; }
.wb-facts dt { color: #55625c; font-weight: 400; }
.wb-facts dd { margin: 0; overflow-wrap: anywhere; }
.wb-wrong { color: #b3261e; font-weight: 600; }
.wb-right { color: #1c5a44; font-weight: 600; }
.wb-row { display: grid; grid-template-columns: 11rem minmax(0, 1fr); gap: 1rem; align-items: center; margin-bottom: .6rem; }
.wb-row small { display: block; color: #55625c; font-size: .875rem; }
.wb-marks { display: flex; flex-wrap: wrap; gap: 2px; }
.wb-marks a, .wb-key i { display: inline-block; box-sizing: border-box; width: 16px; height: 22px; border: 1px solid #1c5a44; background: #1c5a44; }
.wb-marks a:hover, .wb-marks a:focus-visible { outline: 3px solid #17211c; outline-offset: 1px; }
.wb-marks .low, .wb-key .low { background: #dfe8e3; border-color: #a9bcb2; }
.wb-marks .miss, .wb-key .miss { background: #fff; border: 3px solid #b3261e; }
.wb-marks .alarm, .wb-key .alarm { background: #b3261e; border-color: #b3261e; }
.wb-marks .out, .wb-key .out { background: #fff; border: 1px dashed #7b8781; }
.wb-key { display: flex; flex-wrap: wrap; gap: .4rem 1.25rem; align-items: center; margin: .25rem 0 1.25rem; }
.wb-key span { display: inline-flex; gap: .5rem; align-items: center; }
@media (max-width: 700px) { .wb-row { grid-template-columns: 1fr; gap: .3rem; } .wb-table { display: block; overflow-x: auto; } }
</style>"""

RESULTS = {
    "TP_B": "Attack blocked.",
    "FN_B": "Attack not blocked. The WAF missed it.",
    "FN_B_STAR": "The WAF blocked it, but the application was still affected. Counted as missed.",
    "TN_B": "Normal request allowed.",
    "FP_B": "Normal request blocked. False alarm.",
    "TP_D": "Attack flagged.",
    "FN_D": "Attack not flagged. The WAF missed it.",
    "TN_D": "Normal request not flagged.",
    "FP_D": "Normal request flagged. False alarm.",
    "BASELINE": "Direct request, used as the baseline.",
    "PENDING_TELEMETRY": "Waiting for the audit record.",
}
WRONG = ("FN_B", "FN_B_STAR", "FP_B", "FN_D", "FP_D")
VALIDITY = {
    "VALID": "Counted. All required evidence agrees.",
    "I_UNATTRIBUTED": "HTTP 403 without an audit record that proves the WAF blocked it.",
    "I_BASELINE_CONFLICT": "No usable Direct baseline, or the attack had no effect without the WAF.",
    "I_UNSTABLE": "Repetitions of the case disagree.",
    "I_ORACLE": "The effect on the application is unknown.",
    "I_UNPAIRED": "A single request without its other modes.",
    "E_CORRELATION": "The request ID is missing or does not match across the logs.",
    "E_HEALTH": "HTTP 5xx or no response.",
    "E_MODE": "The WAF ran in another mode than requested.",
    "E_FIXTURE": "The test data could not be reset.",
    "E_INPUT": "The result row is incomplete.",
}


class Markup(str):
    """Text that is already safe HTML. Everything else is escaped."""


def page(title: str) -> None:
    st.set_page_config(page_title=f"{title} - WAFBench", layout="wide")
    st.html(CSS)
    st.title(title, anchor=False)


def missing(value: Any) -> bool:
    if value is None:
        return True
    try:
        return bool(pd.isna(value))
    except (TypeError, ValueError):
        return False


def text(value: Any, default: str = "Unknown") -> str:
    """Show whole numbers without .0, and say so when a value was not recorded."""
    if missing(value) or str(value).strip() in ("", "None", "nan"):
        return default
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    return str(value)


def rules(value: Any, default: str = "None") -> str:
    """Every rule that matched, in log order."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return value.replace(",", ", ")
    if isinstance(value, (list, tuple)):
        return ", ".join(text(v) for v in value) or default
    return text(value, default)


def yes_no(value: Any) -> str:
    return "Unknown" if missing(value) else ("Yes" if str(value).lower() in ("true", "1") else "No")


def code(value: Any, default: str = "Unknown") -> Markup:
    shown = text(value, default)
    return Markup(html.escape(shown) if shown == default else f"<code>{html.escape(shown)}</code>")


def _cell(value: Any) -> str:
    return str(value) if isinstance(value, Markup) else html.escape(str(value))


def table(headers: Sequence[str], rows: Iterable[Sequence[Any]], numeric: Sequence[int] = ()) -> None:
    def line(tag, values):
        return "<tr>" + "".join(
            f"<{tag}{' class=num' if i in numeric else ''}>{_cell(v)}</{tag}>" for i, v in enumerate(values)) + "</tr>"
    body = "".join(line("td", row) for row in rows)
    st.markdown(f"<table class='wb-table'><thead>{line('th', headers)}</thead><tbody>{body}</tbody></table>", unsafe_allow_html=True)


def facts(pairs: Iterable[Sequence[Any]]) -> None:
    items = "".join(f"<dt>{_cell(k)}</dt><dd>{_cell(v)}</dd>" for k, v in pairs)
    st.markdown(f"<dl class='wb-facts'>{items}</dl>", unsafe_allow_html=True)


def evidence_url(correlation_id: Any) -> str:
    return f"evidence?id={quote(str(correlation_id))}"


def evidence_link(correlation_id: Any, label: str) -> Markup:
    return Markup(f"<a href='{evidence_url(correlation_id)}' target='_self'>{html.escape(label)}</a>")


def result(record: Any) -> str:
    cell = text(record.get("metric_cell"), "")
    if cell in RESULTS:
        return RESULTS[cell]
    code_name = text(record.get("validity"))
    return f"Not counted. {VALIDITY.get(code_name, code_name)}"


def result_code(record: Any) -> Markup:
    cell = text(record.get("metric_cell"), "") or text(record.get("validity"))
    kind = "wb-wrong" if cell in WRONG else "wb-right" if cell in RESULTS else ""
    return Markup(f"<span class='{kind}'>{html.escape(cell)}</span>")


def request_text(record: Any, corpus: dict) -> str:
    """What was actually sent: the JSON body, or the readable form of the query."""
    body = (corpus.get(str(record.get("case_id"))) or {}).get("body")
    return str(body) if body else unquote_plus(text(record.get("endpoint")))


def count(number: int, noun: str) -> str:
    return f"{number} {noun}{'' if number == 1 else 's'}"


def source_note(is_demo: bool) -> None:
    if is_demo:
        st.warning("Demo data from sample_events.json. The event database is empty or cannot be reached.")


def no_batch() -> None:
    st.info("No benchmark results yet. Run `./wafbench run --profile C0 --reps 3`, then reload this page.")
