"""Records what an export contains, so a file can be checked against the screen it came from."""

import hashlib
import json
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Iterable, Optional


def build_snapshot(
    ids: Iterable[Any], data: bytes, source: str, filters: Dict[str, Any], order: str, total_count: int
) -> Dict[str, Any]:
    """The id is derived from the content: same rows, filter and file give the same id."""
    ids = [str(i or "") for i in ids]
    body = {
        "source": source,
        "filters": filters,
        "order": order,
        "matched_count": len(ids),
        "total_count": total_count,
        "data_sha256": hashlib.sha256(data).hexdigest(),
        "repeated_ids": {i: n for i, n in Counter(ids).items() if n > 1},
        "ids": ids,
    }
    digest = hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode("utf-8")).hexdigest()
    return {
        "snapshot_id": digest[:12],
        "captured_at_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        **body,
    }


def snapshot_path(csv_path: Any) -> Path:
    return Path(csv_path).with_suffix(".snapshot.json")


def scope_line(snapshot: Dict[str, Any]) -> str:
    chosen = ", ".join(f"{k}={v}" for k, v in snapshot["filters"].items() if v is not None)
    return (
        f"Scope: {chosen or 'all rows'}  |  {snapshot['matched_count']} of {snapshot['total_count']} rows  |  "
        f"Snapshot {snapshot['snapshot_id']}"
    )


def describe_csv(csv_path: Any) -> str:
    """Scope text for a report. A CSV edited after its export must not borrow the old scope."""
    snapshot = _read(snapshot_path(csv_path))
    if snapshot is None:
        return "Scope: not recorded for this CSV"
    if hashlib.sha256(Path(csv_path).read_bytes()).hexdigest() != snapshot.get("data_sha256"):
        return "Scope: unknown, this CSV changed after it was exported"
    return scope_line(snapshot)


def _read(path: Path) -> Optional[Dict[str, Any]]:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
