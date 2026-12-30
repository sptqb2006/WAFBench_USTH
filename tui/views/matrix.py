"""View 2: 3-State Execution Matrix, Metrics Summary, Family Breakdown."""

from typing import Any, Dict, List

from rich.panel import Panel
from rich.table import Table
from textual import work
from textual.app import ComposeResult
from textual.containers import Horizontal, VerticalScroll
from textual.widgets import Label, Select, Static

from cli.ui.db_client import (
    compute_family_breakdown,
    compute_metrics_summary,
    fetch_events_and_config,
)
from cli.ui.renderables import (
    build_family_breakdown_table,
    build_metrics_summary_panel,
    build_three_state_table,
)
from cli.ui.sanitizers import safe_str
from cli.ui.theme import DEFAULT_BOX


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
    #matrix-table-widget, #metrics-panel-widget, #family-panel-widget {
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
        """Lazy-load Matrix data only when View 2 is opened (G5.3-S1)."""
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
            return [("All Runs", "ALL")]
        run_ids = sorted({str(e.get("run_id")) for e in self.events if e.get("run_id")})
        return [("All Runs", "ALL")] + [(r, r) for r in run_ids]

    @staticmethod
    def _build_matrix_records(events: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        grouped: Dict[str, Dict[str, Any]] = {}
        for e in events:
            cid = f"{e.get('case_id') or 'UNKNOWN'} #{e.get('repetition') or '?'}"
            if cid not in grouped:
                grouped[cid] = {
                    "case_id": cid,
                    "attack_class": str(e.get("family_id") or e.get("family") or "Unknown"),
                    "label": str(e.get("label") or "unknown"),
                    "direct_summary": "Not executed",
                    "detection_summary": "Not executed",
                    "blocking_summary": "Not executed",
                    "validity": str(e.get("validity") or "UNMEASURED"),
                    "verdict": str(e.get("metric_cell") or e.get("verdict") or "N/A"),
                }
            st = str(e.get("state") or "")
            code = e.get("client_status")
            score = e.get("inbound_score")
            action = str(e.get("disruptive_action") or "none")
            cell = str(e.get("metric_cell") or e.get("verdict") or "N/A")
            if st == "Direct-to-App":
                grouped[cid]["direct_summary"] = f"HTTP {code} | Effect={e.get('backend_effect')}"
            elif st == "DetectionOnly":
                grouped[cid]["detection_summary"] = f"HTTP {code} | Score={score if score is not None else '-'}"
            elif st == "Blocking":
                grouped[cid]["blocking_summary"] = f"HTTP {code} | {action} ({cell})"
                grouped[cid]["validity"] = str(e.get("validity") or "UNMEASURED")
                grouped[cid]["verdict"] = cell
        return sorted(grouped.values(), key=lambda x: x["case_id"])

    def _render_matrix_widget(self, ev_list: List[Dict[str, Any]]) -> Any:
        if not ev_list:
            empty = Table(box=DEFAULT_BOX, expand=True)
            empty.add_column("Status", style="yellow")
            empty.add_row("No batch results in event-db. Run: ./wafbench run --profile C0 --reps 3")
            return Panel(empty, title="[bold]3-STATE EXECUTION MATRIX[/bold]", box=DEFAULT_BOX)
        return build_three_state_table(self._build_matrix_records(ev_list))

    def compose(self) -> ComposeResult:
        rev = safe_str(self.metrics_cfg.get("config_revision"), "C0")
        meta = f"[bold cyan]Source:[/bold cyan] {safe_str(self.source_label)}  |  [bold cyan]Profile:[/bold cyan] {rev}"

        with Horizontal(id="matrix-filter-bar"):
            yield Label("[bold white]Run Filter:[/bold white]")
            yield Select(self._build_run_options(), value="ALL", id="matrix-run-select", allow_blank=False)
            yield Label(meta, id="matrix-meta-label")

        ev_list = self._filtered_events()
        metrics = compute_metrics_summary(ev_list, self.metrics_cfg)
        family_rows = compute_family_breakdown(ev_list)

        yield Static(self._render_matrix_widget(ev_list), id="matrix-table-widget")
        yield Static(build_metrics_summary_panel(metrics), id="metrics-panel-widget")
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
            self.query_one("#family-panel-widget", Static).update(build_family_breakdown_table(family_rows))
        except Exception:
            pass

    def refresh_data(self) -> None:
        """Loads Matrix data asynchronously with bounded limit and cancellation support."""
        self._load_seq += 1
        seq = self._load_seq
        self.source_label = "Loading..."
        rev = safe_str(self.metrics_cfg.get("config_revision"), "C0")
        try:
            self.query_one("#matrix-meta-label", Label).update(
                f"[bold cyan]Source:[/bold cyan] {safe_str(self.source_label)}  |  [bold cyan]Profile:[/bold cyan] {rev}"
            )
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
        rev = safe_str(self.metrics_cfg.get("config_revision"), "C0")
        try:
            sel = self.query_one("#matrix-run-select", Select)
            opts = self._build_run_options()
            sel.set_options(opts)
            valid_vals = {v for _, v in opts}
            if self.selected_run not in valid_vals:
                self.selected_run = "ALL"
            sel.value = self.selected_run
            self.query_one("#matrix-meta-label", Label).update(
                f"[bold cyan]Source:[/bold cyan] {safe_str(self.source_label)}  |  [bold cyan]Profile:[/bold cyan] {rev}"
            )
        except Exception:
            pass
        self._redraw_tables()
