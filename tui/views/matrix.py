"""View 2: 3-State Execution Matrix, Metrics Summary, Family Breakdown."""

from collections import Counter
from itertools import groupby
from typing import Any, Dict, List, Optional

from rich.console import Group
from rich.panel import Panel
from rich.table import Table
from rich.text import Text
from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.widgets import Label, Select, Static

from cli.observation import number
from cli.ui.db_client import (
    compute_family_breakdown,
    compute_metrics_summary,
    fetch_events_and_config,
)
from cli.ui.evidence import build_evidence_panel
from cli.ui.renderables import (
    build_family_breakdown_table,
    build_metrics_summary_panel,
    build_three_state_table,
)
from cli.ui.sanitizers import safe_str
from cli.ui.theme import DEFAULT_BOX

STATES = ("Direct-to-App", "DetectionOnly", "Blocking")


def matrix_key(e: Dict[str, Any]) -> Optional[tuple]:
    """(batch, run, target, profile, case, repetition), or None when the event cannot be placed.

    Target and profile stay None when they were not stored. They are never guessed from a name.
    """
    batch_id, run_id, case_id = (str(e.get(k) or "").strip() for k in ("batch_id", "run_id", "case_id"))
    repetition = number(e.get("repetition"))
    if e.get("state") not in STATES or not (batch_id and run_id and case_id) or repetition is None:
        return None
    target = e.get("target_id") or e.get("target") or None
    return batch_id, run_id, target, e.get("profile") or None, case_id, repetition


def recorded_config(metrics_cfg: Optional[Dict[str, Any]], batch_id: Any) -> str:
    """The config saved with this batch. A profile file on disk or in .env proves nothing about it."""
    cfg = metrics_cfg or {}
    if str(cfg.get("batch_id")) != str(batch_id):
        return "unknown"
    return str(cfg.get("config_revision") or "unknown")


def _cell_name(e: Dict[str, Any]) -> str:
    cell = str(e.get("metric_cell") or e.get("verdict") or "N/A")
    return "pending audit" if cell == "PENDING_TELEMETRY" else cell


def _describe(e: Dict[str, Any]) -> str:
    text = f"HTTP {e.get('client_status')} | "
    if e["state"] == "Direct-to-App":
        validity = e.get("validity") or "VALID"
        return text + f"Effect={e.get('backend_effect')}" + ("" if validity == "VALID" else f" ({validity})")
    if e["state"] == "DetectionOnly":
        score, limit = e.get("inbound_score"), e.get("inbound_threshold")
        shown = "-" if score is None else ("~" if e.get("score_source") == "estimated" else "") + str(score)
        return text + f"Score={shown}{'' if limit is None else f'/{limit}'} ({_cell_name(e)})"
    return text + f"{e.get('disruptive_action') or 'none'} ({_cell_name(e)})"


def _summarize_cell(cell: List[Dict[str, Any]]) -> str:
    """Show every different result. Picking one would hide the problem."""
    if not cell:
        return "Not executed"
    results = list(dict.fromkeys(_describe(e) for e in cell))
    if len(results) > 1:
        return f"CONFLICT x{len(cell)}: " + " vs ".join(results)
    return results[0] if len(cell) == 1 else f"DUPLICATE x{len(cell)}: {results[0]}"


class OverviewMatrixView(VerticalScroll):
    """View 2: Measured batch results from PostgreSQL event-db."""

    DEFAULT_CSS = """
    OverviewMatrixView {
        height: 1fr;
        padding: 0 1;
    }
    #matrix-filter-bar {
        height: auto;
        margin: 0 0 1 0;
        padding: 1;
        background: #161b22;
        border: round #30363d;
        align: left middle;
    }
    #matrix-run-select {
        width: 36;
        margin: 0 2 0 1;
    }
    #matrix-table-widget, #metrics-panel-widget, #evidence-panel-widget, #family-panel-widget {
        margin: 0 0 1 0;
    }
    """

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self.events: List[Dict[str, Any]] = []
        self.metrics_cfg: Dict[str, Any] = {}
        self.source_label: str = "Not loaded (open Matrix tab)"
        self.selected_run: str = "ALL"
        self._has_loaded: bool = False
        self._load_seq: int = 0
        self.cancelled_loads: int = 0
        self.load_limit: int = 2000

    def _load_runtime_data(self) -> None:
        self.events, self.metrics_cfg, self.source_label = fetch_events_and_config(limit=self.load_limit)
        self._has_loaded = True

    def on_view_activated(self) -> None:
        """Lazy-load Matrix data only when the user actually opens View 2 (G5.3-S1)."""
        if not self._has_loaded:
            self.refresh_data()

    def on_view_deactivated(self) -> None:
        """Cancel in-flight Matrix DB query when leaving View 2."""
        self.cancel_pending_load()

    def cancel_pending_load(self) -> None:
        self._load_seq += 1
        try:
            workers = getattr(self.app, "workers", None)
            if workers is not None:
                cancelled = workers.cancel_group(self, "matrix-load")
                if cancelled:
                    self.cancelled_loads += len(cancelled)
        except Exception:
            pass

    def _filtered_events(self) -> List[Dict[str, Any]]:
        if self.source_label != "PostgreSQL event-db" or not self.events:
            return []
        if self.selected_run == "ALL":
            return self.events
        return [e for e in self.events if str(e.get("run_id") or "") == self.selected_run]

    def _build_run_options(self) -> List[tuple[str, str]]:
        if self.source_label != "PostgreSQL event-db" or not self.events:
            return [("All runs in latest batch", "ALL")]
        run_ids = sorted({str(e.get("run_id")) for e in self.events if e.get("run_id")})
        return [("All runs in latest batch", "ALL")] + [(r, r) for r in run_ids]

    @staticmethod
    def _build_matrix_records(
        events: List[Dict[str, Any]], metrics_cfg: Optional[Dict[str, Any]] = None
    ) -> List[Dict[str, Any]]:
        """One record per matrix_key. Events without a full key are left out, see _unkeyed."""
        grouped: Dict[tuple, Dict[str, List[Dict[str, Any]]]] = {}
        for e in events:
            key = matrix_key(e)
            if key is None:
                continue
            cell = grouped.setdefault(key, {s: [] for s in STATES})[e["state"]]
            # The same stored request read twice is not a second measurement.
            if e not in cell:
                cell.append(e)

        records = []
        for key, cells in grouped.items():
            batch_id, run_id, target, profile, case_id, repetition = key
            present = [e for state in STATES for e in cells[state]]
            issues = [name for name, found in (
                ("CONFLICT", any(len({_describe(e) for e in cell}) > 1 for cell in cells.values())),
                ("DUPLICATE", any(len(cell) > 1 for cell in cells.values())),
                ("INPUT DIFFERS", len({e["request_sha256"] for e in present if e.get("request_sha256")}) > 1),
            ) if found]
            # Blocking decides the row. Without it, report the strongest state that did run.
            last = next(cells[s][0] for s in reversed(STATES) if cells[s])
            records.append({
                "key": key,
                "group": (batch_id, run_id, target or "unknown", profile or recorded_config(metrics_cfg, batch_id)),
                "case_id": f"{case_id} #{repetition}",
                "attack_class": str(last.get("family_id") or last.get("family") or "Unknown"),
                "label": str(last.get("label") or "unknown"),
                "direct_summary": _summarize_cell(cells["Direct-to-App"]),
                "detection_summary": _summarize_cell(cells["DetectionOnly"]),
                "blocking_summary": _summarize_cell(cells["Blocking"]),
                "validity": "REVIEW" if issues else str(last.get("validity") or "UNMEASURED"),
                "verdict": ", ".join(issues) or _cell_name(last),
                "issues": issues,
                "missing": [s for s in STATES if not cells[s]],
                "unverified_input": any(not e.get("request_sha256") for e in present),
            })
        order = {r["group"]: i for i, r in reversed(list(enumerate(records)))}
        return sorted(records, key=lambda r: (order[r["group"]], r["key"][4], r["key"][5]))

    @staticmethod
    def _describe_issues(records: List[Dict[str, Any]], unkeyed: int) -> str:
        counts = Counter(name for r in records for name in r["issues"])
        parts = [f"{counts[name]} {name.lower()}" for name in ("CONFLICT", "DUPLICATE", "INPUT DIFFERS") if counts[name]]
        missing = sum(1 for r in records if r["missing"])
        unverified = sum(1 for r in records if r["unverified_input"])
        if missing:
            parts.append(f"{missing} with a state not executed")
        if unverified:
            parts.append(f"{unverified} without a request fingerprint")
        if unkeyed:
            parts.append(f"{unkeyed} events not shown (batch, run, case, repetition or state missing)")
        return f"{len(records)} rows. " + ("Check: " + ", ".join(parts) if parts else "No duplicate, conflict or missing state.")

    def _render_matrix_widget(self, ev_list: List[Dict[str, Any]]) -> Any:
        if not ev_list:
            empty = Table(box=DEFAULT_BOX, expand=True)
            empty.add_column("Status", style="yellow")
            empty.add_row("No batch results in event-db, or it is not reachable. Run: ./wafbench run --profile C0 --reps 3")
            empty.add_row(
                "Send and Burst rows stay in Studio > Logs. They are single requests, not a Direct, "
                "DetectionOnly and Blocking set of one case, so the Matrix cannot compare them."
            )
            return Panel(empty, title="[bold]3-STATE EXECUTION MATRIX[/bold]", box=DEFAULT_BOX)
        records = self._build_matrix_records(ev_list, self.metrics_cfg)
        unkeyed = sum(1 for e in ev_list if matrix_key(e) is None)
        tables = []
        for (batch_id, run_id, target, config), rows in groupby(records, key=lambda r: r["group"]):
            title = f"Run {run_id} | Batch {batch_id} | App: {target} | Config: {config}"
            tables.append(build_three_state_table(list(rows), title=safe_str(title)))
        return Group(Text(self._describe_issues(records, unkeyed), style="yellow"), *tables)

    def _render_evidence_widget(self, ev_list: List[Dict[str, Any]]) -> Any:
        return build_evidence_panel(
            ev_list, self.metrics_cfg,
            part_of_batch=len(ev_list) < len(self.events), truncated=len(self.events) >= self.load_limit,
        )

    def _meta_text(self) -> str:
        batch_id = str(self.events[0].get("batch_id") or "unknown") if self.events else "none"
        return (
            f"[bold cyan]Source:[/bold cyan] {safe_str(self.source_label)}  |  "
            f"[bold cyan]Batch:[/bold cyan] {safe_str(batch_id[:14])}  |  "
            f"[bold cyan]Config:[/bold cyan] {safe_str(recorded_config(self.metrics_cfg, batch_id))}"
        )

    def compose(self) -> ComposeResult:
        with Horizontal(id="matrix-filter-bar"):
            yield Label("[bold white]Run Filter:[/bold white]")
            yield Select(self._build_run_options(), value="ALL", id="matrix-run-select", allow_blank=False)
            yield Label(self._meta_text(), id="matrix-meta-label")

        ev_list = self._filtered_events()
        metrics = compute_metrics_summary(ev_list, self.metrics_cfg)
        family_rows = compute_family_breakdown(ev_list)

        yield Static(self._render_matrix_widget(ev_list), id="matrix-table-widget")
        yield Static(build_metrics_summary_panel(metrics), id="metrics-panel-widget")
        yield Static(self._render_evidence_widget(ev_list), id="evidence-panel-widget")
        yield Static(build_family_breakdown_table(family_rows), id="family-panel-widget")

    def on_select_changed(self, event: Select.Changed) -> None:
        if event.select.id == "matrix-run-select" and event.value != Select.BLANK:
            self.selected_run = str(event.value)
            self._redraw_tables()

    def _redraw_tables(self) -> None:
        ev_list = self._filtered_events()
        metrics = compute_metrics_summary(ev_list, self.metrics_cfg)
        family_rows = compute_family_breakdown(ev_list)
        try:
            self.query_one("#matrix-table-widget", Static).update(self._render_matrix_widget(ev_list))
            self.query_one("#metrics-panel-widget", Static).update(build_metrics_summary_panel(metrics))
            self.query_one("#evidence-panel-widget", Static).update(self._render_evidence_widget(ev_list))
            self.query_one("#family-panel-widget", Static).update(build_family_breakdown_table(family_rows))
        except Exception:
            pass

    def refresh_data(self) -> None:
        """Loads Matrix data asynchronously with bounded limit and cancellation support."""
        self._load_seq += 1
        seq = self._load_seq
        self.source_label = "Loading..."
        try:
            self.query_one("#matrix-meta-label", Label).update(self._meta_text())
        except Exception:
            pass
        self._load_matrix_worker(seq)

    @work(thread=True, group="matrix-load", exclusive=True)
    def _load_matrix_worker(self, seq: int) -> None:
        try:
            events, cfg, src = fetch_events_and_config(limit=self.load_limit)
        except Exception as exc:
            events, cfg, src = [], {}, f"Error: {exc}"
        try:
            self.app.call_from_thread(self._apply_matrix_load, seq, events, cfg, src)
        except Exception:
            pass

    def _apply_matrix_load(
        self,
        seq: int,
        events: List[Dict[str, Any]],
        cfg: Dict[str, Any],
        src: str,
    ) -> None:
        if seq != self._load_seq:
            return
        self.events = events
        self.metrics_cfg = cfg
        self.source_label = src
        self._has_loaded = True
        try:
            sel = self.query_one("#matrix-run-select", Select)
            opts = self._build_run_options()
            sel.set_options(opts)
            valid_vals = {v for _, v in opts}
            if self.selected_run not in valid_vals:
                self.selected_run = "ALL"
            sel.value = self.selected_run
            self.query_one("#matrix-meta-label", Label).update(self._meta_text())
        except Exception:
            pass
        self._redraw_tables()
