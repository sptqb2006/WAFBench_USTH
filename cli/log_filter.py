"""One log filter for every history view. Pure functions: no file, database or UI access."""

from collections import Counter
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple

from cli.observation import number

ACTIVE = "@active"  # follow the target, mode or run the operator is working in
ALL = "*"  # widen this dimension only
LEGACY_RUN = "@legacy"  # rows written before run_id was recorded


@dataclass(frozen=True)
class LogFilter:
    """None means the dimension is not limited. The time range is UTC, [since, until)."""

    target: Optional[str] = None
    run: Optional[str] = None
    mode: Optional[str] = None
    http: Optional[str] = None
    since: Optional[datetime] = None
    until: Optional[datetime] = None


@dataclass(frozen=True)
class Selection:
    """Rows fixed at the moment the operator acted. Later appends cannot change them."""

    rows: List[Dict[str, Any]]
    total: int
    filters: Dict[str, Any]


def filter_record(f: LogFilter) -> Dict[str, Any]:
    return {
        "app": f.target or "all",
        "run": {None: "all", ALL: "all recorded", LEGACY_RUN: "unknown"}.get(f.run, f.run),
        "mode": f.mode or "all",
        "http": f.http or "all",
        "since_utc": f.since.isoformat(timespec="seconds") if f.since else None,
        "until_utc": f.until.isoformat(timespec="seconds") if f.until else None,
    }


def run_of(row: Dict[str, Any]) -> str:
    return str(row.get("run_id") or "").strip()


def http_class(row: Dict[str, Any]) -> str:
    code = number(row.get("http_status", row.get("status_code")))
    return str(code) if code in (200, 403) else "other"


def captured_utc(row: Dict[str, Any]) -> Optional[datetime]:
    """Session timestamps have no zone and were written in the local time of this machine."""
    try:
        return datetime.fromisoformat(str(row.get("timestamp") or "")).astimezone(timezone.utc)
    except (ValueError, OSError, OverflowError):
        return None


def matches(row: Dict[str, Any], f: LogFilter) -> bool:
    if f.target is not None and str(row.get("target") or "").casefold() != f.target.casefold():
        return False
    if f.mode is not None and row.get("state") != f.mode:
        return False
    if f.run is not None:
        run = run_of(row)
        if f.run == LEGACY_RUN:
            if run:
                return False
        elif f.run == ALL:
            # Rows without a run stay in their own group instead of being given one.
            if not run:
                return False
        elif run != f.run:
            return False
    if f.http is not None and http_class(row) != f.http:
        return False
    if f.since is not None or f.until is not None:
        captured = captured_utc(row)
        if captured is None:
            return False
        if f.since is not None and captured < f.since:
            return False
        if f.until is not None and captured >= f.until:
            return False
    return True


def filter_rows(rows: List[Dict[str, Any]], f: LogFilter) -> List[Dict[str, Any]]:
    return [r for r in rows if matches(r, f)]


def resolve(
    scope: Dict[str, str],
    active_target: str,
    active_mode: str,
    active_run: Optional[str] = None,
    now: Optional[datetime] = None,
) -> LogFilter:
    """Turn the operator's choices into a filter. Target and mode follow the active ones by default."""

    def pick(key, active):
        value = scope.get(key, ACTIVE)
        return {ACTIVE: active, ALL: None}.get(value, value)

    run = scope.get("run")
    http = scope.get("http", ALL)
    minutes = scope.get("time", ALL)
    since = None
    if minutes != ALL:
        since = (now or datetime.now(timezone.utc)) - timedelta(minutes=int(minutes))
    return LogFilter(
        target=pick("target", active_target),
        mode=pick("mode", active_mode),
        run=active_run if run == ACTIVE else run,
        http=None if http == ALL else http,
        since=since,
    )


def list_runs(rows: List[Dict[str, Any]]) -> List[Tuple[str, str]]:
    """(label, run_id) for each recorded run, newest first."""
    counts = Counter(run_of(r) for r in rows)
    first = {}
    for row in rows:
        first.setdefault(run_of(row), captured_utc(row))
    counts.pop("", None)
    labels = []
    for run, count in counts.items():
        started = first[run].astimezone().strftime("%d/%m %H:%M:%S") if first[run] else run[:18]
        labels.append((f"{started} ({count})", run))
    return labels[::-1]


def count_new(shown: List[Dict[str, Any]], current: List[Dict[str, Any]]) -> int:
    """Rows in current that the reader has not seen yet, compared by UUID and not by length."""
    def ids(rows):
        return Counter(r.get("correlation_id") for r in rows)
    return sum((ids(current) - ids(shown)).values())
