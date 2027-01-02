"""EVIDENCE panel of the Matrix: what the KPIs rest on (G4.5). The counting rules stay in telemetry/stage4.py."""

from collections import Counter
from typing import Any, Dict, List, Optional

from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from cli.ui.theme import DEFAULT_BOX
from telemetry.stage4 import WAF_STATES, aggregate_metrics, case_group_key, evaluate_case_eligibility

SAVED_KPIS = (("DR", "detection_rate"), ("BR", "blocking_rate"), ("FPR_D", "detection_fpr"),
              ("FPR_B", "blocking_fpr"), ("RPR", "regression_pass_rate"))


def summarize_evidence(events: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Where the WAF scores come from, which limits were recorded, and which evidence is missing."""
    waf = [e for e in events if e.get("state") in WAF_STATES]
    limits = Counter((e.get("inbound_threshold"), e.get("outbound_threshold")) for e in waf)
    units = evaluate_case_eligibility(events)
    return {
        "requests": len(waf),
        "duplicates": units["duplicate_requests"],
        "pending": sum(1 for e in waf if e.get("metric_cell") == "PENDING_TELEMETRY"),
        "sources": Counter(
            str(e.get("score_source") or ("not recorded" if e.get("inbound_score") is not None else "none")) for e in waf
        ),
        "limits": {k: n for k, n in limits.items() if None not in k},
        "no_limit": sum(n for k, n in limits.items() if None in k),
        # These rows count as "not detected" although the score or the limit was never recorded.
        "undetected_unproven": sum(
            1 for e in waf
            if e.get("validity") == "VALID" and e.get("metric_cell") in ("FN_D", "TN_D")
            and None in (e.get("inbound_score"), e.get("inbound_threshold"))
        ),
        "left_out": Counter(u["excluded_code"] for u in units["excluded_main"] + units["excluded_holdout"]),
        "holdout": len(units["eligible_holdout"]) + len(units["excluded_holdout"]),
        "scopes": len({case_group_key(e)[:4] for e in events}),
    }


def compare_with_saved(events: List[Dict[str, Any]], saved: Optional[Dict[str, Any]]) -> Optional[List[str]]:
    """KPIs saved with this batch that a recount of its rows does not give. None when nothing was saved."""
    if not saved or {str(e.get("batch_id")) for e in events} != {str(saved.get("batch_id"))}:
        return None

    def text(rate: Any) -> str:
        return "N/A" if rate is None else f"{float(rate):.2f}%"

    recount = aggregate_metrics(events)
    return [f"{name} saved {text(saved.get(key))}, recount {text(recount[key])}"
            for name, key in SAVED_KPIS if text(saved.get(key)) != text(recount[key])]


def _counts(values: Counter) -> str:
    return ", ".join(f"{name} {n}" for name, n in values.most_common()) or "none"


def build_evidence_panel(
    events: List[Dict[str, Any]], saved: Optional[Dict[str, Any]], *, part_of_batch: bool = False, truncated: bool = False
) -> Any:
    """A yellow value needs a look before the KPIs are quoted."""
    if not events:
        return Text("")
    ev = summarize_evidence(events)
    limits = [f"{i} / {o}" + ("" if len(ev["limits"]) == 1 else f" ({n})") for (i, o), n in sorted(ev["limits"].items())]
    if ev["no_limit"]:
        limits.append(f"not recorded for {ev['no_limit']} requests")
    if part_of_batch:
        differs, saved_text = None, "not compared, they cover more than this run"
    else:
        differs = compare_with_saved(events, saved)
        saved_text = "none saved" if differs is None else "; ".join(differs) or "same as a recount of these rows"
    rows = [
        ("Requests through the WAF", f"{ev['requests']}" + (
            f", {ev['duplicates']} stored twice and counted once" if ev["duplicates"] else ""), False),
        ("Waiting for audit", str(ev["pending"]), ev["pending"] > 0),
        ("Score source", _counts(ev["sources"]), "none" in ev["sources"]),
        ("Limit inbound / outbound", ", ".join(limits) or "none", ev["no_limit"] > 0 or len(ev["limits"]) > 1),
        ("Not detected, score or limit unknown", str(ev["undetected_unproven"]), ev["undetected_unproven"] > 0),
        ("Left out of the KPIs", _counts(ev["left_out"]), bool(ev["left_out"])),
        ("Holdout", f"{ev['holdout']} units, counted only in RPR", False),
        ("KPIs saved with the batch", saved_text, bool(differs)),
    ]
    if truncated:
        rows.insert(0, ("Rows loaded", "the limit was reached, older rows of this batch may be missing", True))
    if ev["scopes"] > 1:
        rows.insert(0, ("Mixed results", f"{ev['scopes']} sets of run, app and config are added together", True))
    table = Table(box=DEFAULT_BOX, expand=True, show_header=False, caption_justify="left",
                  caption="One unit is one case in one WAF mode. Repeats count once.")
    table.add_column("Item", style="bold white", no_wrap=True)
    table.add_column("Value", ratio=1)
    for item, value, warn in rows:
        table.add_row(item, Text(value, style="yellow" if warn else ""))
    return Panel(table, title="[bold]EVIDENCE[/bold]", title_align="left", box=DEFAULT_BOX)
