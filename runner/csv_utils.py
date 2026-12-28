"""Lightweight stdlib CSV, missing-value, and quantile utilities for WAFBench."""

from __future__ import annotations

import csv
import math
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence


def is_missing(value: Any) -> bool:
    """Returns True for None, empty/whitespace strings, NaN floats, or 'nan'/'none' tokens."""
    if value is None:
        return True
    if isinstance(value, float):
        return math.isnan(value)
    if isinstance(value, str):
        s = value.strip()
        return s == "" or s.lower() in ("nan", "none", "null")
    return False


def to_float(value: Any) -> Optional[float]:
    if is_missing(value):
        return None
    try:
        f = float(value)
        return None if math.isnan(f) or math.isinf(f) else f
    except (TypeError, ValueError):
        return None


def to_int(value: Any) -> Optional[int]:
    f = to_float(value)
    return int(f) if f is not None else None


def quantile(values: Sequence[float], q: float) -> Optional[float]:
    """Linear-interpolated quantile matching pandas.Series.quantile(q)."""
    clean = sorted(float(v) for v in values if not is_missing(v))
    if not clean:
        return None
    if len(clean) == 1:
        return clean[0]
    pos = (len(clean) - 1) * float(q)
    lo = int(math.floor(pos))
    hi = int(math.ceil(pos))
    if lo == hi:
        return clean[lo]
    return clean[lo] + (clean[hi] - clean[lo]) * (pos - lo)


def read_csv_records(path: str | Path, *, empty_as_none: bool = True) -> List[Dict[str, Any]]:
    """Reads a CSV file into a list of dicts using stdlib csv.DictReader."""
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(f"CSV file not found: {p}")
    rows: List[Dict[str, Any]] = []
    with p.open("r", encoding="utf-8-sig", newline="") as fp:
        reader = csv.DictReader(fp)
        for raw in reader:
            if not raw:
                continue
            if empty_as_none:
                rows.append({k: (None if is_missing(v) else v) for k, v in raw.items() if k is not None})
            else:
                rows.append({k: ("" if v is None else v) for k, v in raw.items() if k is not None})
    return rows


def write_csv_records(
    path: str | Path,
    rows: Iterable[Dict[str, Any]],
    fieldnames: Optional[Sequence[str]] = None,
) -> Path:
    """Writes a list of dicts to a CSV file using stdlib csv.DictWriter."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    row_list = list(rows)
    if fieldnames is None:
        cols: List[str] = []
        seen = set()
        for r in row_list:
            for k in r.keys():
                if k not in seen:
                    seen.add(k)
                    cols.append(k)
        fieldnames = cols
    with p.open("w", encoding="utf-8", newline="") as fp:
        writer = csv.DictWriter(fp, fieldnames=list(fieldnames), extrasaction="ignore")
        writer.writeheader()
        for r in row_list:
            writer.writerow({k: ("" if is_missing(r.get(k)) else r.get(k)) for k in fieldnames})
    return p
