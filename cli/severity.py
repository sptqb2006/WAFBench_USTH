"""Shared severity rendering for local CRS audit scores and blackbox Website targets.

Local targets are scored from the ModSecurity v3 JSON audit log (`inbound_score`).
Website (M1_BLACKBOX) targets are not behind WAFBench's local ModSecurity instance,
so no `X-Request-ID` audit record exists locally; for those rows we show the
HTTP-observable outcome only, never a fabricated CRS anomaly score.
"""

from typing import Any, Dict

DENY_CODES = frozenset({403, 406, 429})


def format_severity(row: Dict[str, Any], inbound_threshold: int) -> str:
    """Returns Rich markup for a log row's Severity cell."""
    sc_val = row.get("anomaly_score")
    if sc_val not in ("", None):
        try:
            sc_int = int(float(sc_val))
        except (TypeError, ValueError):
            sc_int = None
        if sc_int is not None:
            if sc_int >= inbound_threshold:
                return "[bold bright_red]CRITICAL[/bold bright_red]"
            if sc_int > 0:
                return "[bold bright_yellow]WARNING[/bold bright_yellow]"
            return "[bright_green]NORMAL[/bright_green]"

    if str(row.get("target") or "") == "Website":
        try:
            code_int = int(row.get("status_code"))
        except (TypeError, ValueError):
            return "[dim]N/A[/dim]"
        if code_int in DENY_CODES:
            return "[bold bright_cyan]DENIED[/bold bright_cyan]"
        if 400 <= code_int < 500:
            return "[bold bright_yellow]4xx[/bold bright_yellow]"
        if 200 <= code_int < 400:
            return "[bright_green]ALLOWED[/bright_green]"
        return "[bright_magenta]ERROR[/bright_magenta]"

    return "[dim]-[/dim]"


def severity_legend(inbound_threshold: int, has_website: bool = False) -> str:
    """Returns Rich markup describing the Severity column mapping."""
    base = (
        f"[bold bright_red]CRITICAL[/bold bright_red] (>={inbound_threshold}) | "
        f"[bold bright_yellow]WARNING[/bold bright_yellow] (1-{max(1, inbound_threshold - 1)}) | "
        f"[bright_green]NORMAL[/bright_green] (0)"
    )
    if has_website:
        base += (
            "  ||  Website (no local CRS audit): "
            "[bold bright_cyan]DENIED[/bold bright_cyan] (403/406/429) | "
            "[bold bright_yellow]4xx[/bold bright_yellow] | "
            "[bright_green]ALLOWED[/bright_green] | "
            "[bright_magenta]ERROR[/bright_magenta]"
        )
    return base
