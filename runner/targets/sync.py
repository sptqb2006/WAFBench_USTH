"""Synchronize every exploitable malicious sample across all WAFBench modes and states.

The synchronized corpus is the single source of truth for malicious payloads used by
Direct-to-App, DetectionOnly, Blocking, Burst, and Website targets. Samples are
collected from every built-in corpus, deduplicated by case_id, and materialized into
`corpus/synced_exploitable/` with a manifest recording provenance and mode coverage.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Set

REPO_ROOT = Path(__file__).resolve().parents[2]
CORPUS_ROOT = REPO_ROOT / "corpus"
SYNC_ROOT = CORPUS_ROOT / "synced_exploitable"
SYNC_MALICIOUS_DIR = SYNC_ROOT / "malicious"
MANIFEST_PATH = CORPUS_ROOT / "synced_exploitable_manifest.json"

MODES = ("Direct-to-App", "DetectionOnly", "Blocking")
EVIDENCE_MODES = ("M3_WHITEBOX", "M2_GRAYBOX", "M1_BLACKBOX", "M4_MONITORING")


def _source_roots() -> List[Path]:
    roots: List[Path] = [CORPUS_ROOT / "cases" / "malicious"]
    targets_dir = CORPUS_ROOT / "targets"
    if targets_dir.is_dir():
        roots.extend(sorted(p for p in targets_dir.glob("*/malicious") if p.is_dir()))
    return roots


def collect_malicious_cases(roots: Optional[Iterable[Path]] = None) -> Dict[str, Dict[str, Any]]:
    """Collects all labelled malicious cases, deterministically deduplicated by case_id."""
    found: Dict[str, Dict[str, Any]] = {}
    for root in list(roots) if roots is not None else _source_roots():
        root = Path(root)
        if not root.is_dir():
            continue
        for path in sorted(root.rglob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if not isinstance(data, dict) or str(data.get("label", "")).lower() != "malicious":
                continue
            cid = str(data.get("case_id") or "").strip()
            if not cid:
                continue
            found.setdefault(cid, data)
    return found


def sync_exploitable_malicious(output_dir: Optional[Path] = None) -> Dict[str, Any]:
    """Materializes the unified malicious sample set and its provenance manifest."""
    out_root = Path(output_dir) if output_dir is not None else SYNC_ROOT
    out_malicious = out_root / "malicious"
    out_malicious.mkdir(parents=True, exist_ok=True)

    cases = collect_malicious_cases()
    sources: Dict[str, str] = {}
    for source_root in _source_roots():
        for path in sorted(source_root.rglob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(data, dict) and data.get("case_id") in cases:
                sources.setdefault(str(data["case_id"]), str(path.relative_to(REPO_ROOT)))

    for stale in out_malicious.glob("*.json"):
        if stale.stem not in cases:
            stale.unlink()

    hashes: Dict[str, str] = {}
    for cid, case in sorted(cases.items()):
        payload = json.dumps(case, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
        target_file = out_malicious / f"{cid}.json"
        if not target_file.exists() or target_file.read_text(encoding="utf-8") != payload:
            target_file.write_text(payload, encoding="utf-8")
        hashes[cid] = hashlib.sha256(payload.encode("utf-8")).hexdigest()

    manifest = {
        "schema": 1,
        "case_count": len(cases),
        "modes": list(MODES),
        "evidence_modes": list(EVIDENCE_MODES),
        "corpus_dir": str(out_malicious.relative_to(REPO_ROOT)) if out_malicious.is_relative_to(REPO_ROOT) else str(out_malicious),
        "cases": {cid: {"source": sources.get(cid, "unknown"), "sha256": hashes[cid]} for cid in sorted(cases)},
    }
    manifest_file = MANIFEST_PATH if output_dir is None else (out_root / "synced_exploitable_manifest.json")
    manifest_bytes = json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    if not manifest_file.exists() or manifest_file.read_text(encoding="utf-8") != manifest_bytes:
        manifest_file.write_text(manifest_bytes, encoding="utf-8")
    return manifest


def load_synchronized_malicious(sync_if_missing: bool = True) -> List[Dict[str, Any]]:
    """Loads the unified malicious corpus, refreshing it if not yet materialized."""
    if not SYNC_MALICIOUS_DIR.is_dir() and sync_if_missing:
        sync_exploitable_malicious()
    cases: List[Dict[str, Any]] = []
    if SYNC_MALICIOUS_DIR.is_dir():
        for path in sorted(SYNC_MALICIOUS_DIR.rglob("*.json")):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            if isinstance(data, dict) and str(data.get("label", "")).lower() == "malicious":
                cases.append(data)
    return cases


def synchronized_case_ids() -> Set[str]:
    return {str(c.get("case_id")) for c in load_synchronized_malicious()}


def refresh_synchronized_corpus() -> Dict[str, Any]:
    """Rebuilds the synchronized corpus so new/updated malicious samples propagate to all modes."""
    return sync_exploitable_malicious()
