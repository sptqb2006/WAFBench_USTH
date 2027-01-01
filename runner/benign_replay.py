"""
Local Benign HAR / JSONL Replay Engine for Pre-Release False-Positive QA.
Replays sanitized benign user interactions (Vietnamese prose, search filters,
technical Markdown/code comments, structured JSON) against the configured WAF
gateway or Website target to measure real-world CRS false-positive rates
(FPR_D, FPR_B) without synthetic bias.
"""

from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import math
from pathlib import Path
import re
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit
import uuid

import requests

try:
    from runner import manager
    from runner.targets.schema import normalize_target_url
except ImportError:
    import manager
    from targets.schema import normalize_target_url
from telemetry.log_parser import is_valid_detection_rule


SCRUBBED_HEADERS = frozenset({
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-api-key",
    "x-csrf-token",
    "host",
    "content-length",
    "connection",
    "accept-encoding",
})

ALLOWED_METHODS = frozenset({"GET", "POST", "PUT", "HEAD", "OPTIONS"})

SENSITIVE_PATTERNS = (
    ("bearer_token", re.compile(r"\bBearer\s+[A-Za-z0-9\-._~+/]+=*", re.IGNORECASE)),
    ("jwt_token", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")),
    ("api_key_token", re.compile(r"\b(?:ghp_[A-Za-z0-9]{20,}|sk_live_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z\-_]{20,})\b")),
    ("credential_param", re.compile(r"(?i)(?:^|[?&;\s\"'])(?:api[_-]?key|access[_-]?token|auth[_-]?token|session[_-]?id|password|passwd|secret)\s*[:=]\s*[^\s&\"',}]{4,}")),
    ("cookie_header", re.compile(r"(?i)\b(?:set-cookie|cookie)\s*:\s*\S+")),
    ("email_pii", re.compile(r"\b[A-Za-z0-9._%+-]+@(?!example\.com\b|localhost\.localdomain\b)[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
)


def scan_sensitive_content(payload: Any) -> List[str]:
    """Scans text or JSON-serializable objects for credentials, tokens, cookies, or PII."""
    text = payload if isinstance(payload, str) else json.dumps(payload, ensure_ascii=False, sort_keys=True)
    hits: List[str] = []
    for label, pat in SENSITIVE_PATTERNS:
        if pat.search(text):
            hits.append(label)
    return hits


def validate_evidence_provenance(summary: Dict[str, Any], reject_sensitive: bool = True) -> Tuple[bool, List[str]]:
    """Validates G6.4 provenance metadata and optional privacy cleanliness before export."""
    issues: List[str] = []
    if not isinstance(summary, dict):
        return False, ["Summary must be a dictionary"]
    sha = str(summary.get("input_sha256") or "").strip()
    if len(sha) != 64 or not re.fullmatch(r"[0-9a-f]{64}", sha.lower()):
        issues.append("missing_or_invalid_input_sha256")
    if not str(summary.get("source_id") or "").strip():
        issues.append("missing_source_id")
    if not str(summary.get("evidence_level") or "").strip():
        issues.append("missing_evidence_level")
    if summary.get("evidence_level") in ("M1_BLACKBOX", "M2_GRAYBOX_BENIGN_REPLAY", "M4_MONITORING"):
        if summary.get("BR") is not None:
            issues.append("non_null_verified_br_on_non_whitebox_evidence")
    if reject_sensitive:
        for finding in scan_sensitive_content(summary):
            issues.append(f"sensitive_data:{finding}")
    return len(issues) == 0, issues


def _stable_source_event_id(input_sha256: str, index: int) -> str:
    return hashlib.sha256(f"{input_sha256}:{index}".encode("utf-8")).hexdigest()[:16]


def _percentile(sorted_vals: List[float], p: float) -> Optional[float]:
    if not sorted_vals:
        return None
    k = (len(sorted_vals) - 1) * p
    low = math.floor(k)
    high = math.ceil(k)
    return round(sorted_vals[low] + (sorted_vals[high] - sorted_vals[low]) * (k - low), 3)


def extract_benign_requests(
    capture_path: Path,
    max_requests: int = 500,
    reject_sensitive: bool = False,
) -> List[Dict[str, Any]]:
    """
    Parses a browser HAR or JSONL capture into sanitized relative HTTP requests.
    Original external hostnames and credential headers are stripped so replay
    never contacts external domains or leaks tokens.
    """
    raw = capture_path.read_bytes()
    input_sha256 = hashlib.sha256(raw).hexdigest()
    text = raw.decode("utf-8")
    stripped = text.lstrip()

    items: List[Dict[str, Any]] = []
    if stripped.startswith("{") and '"log"' in stripped[:200]:
        har = json.loads(text)
        entries = har.get("log", {}).get("entries", [])
        if not isinstance(entries, list):
            raise ValueError("Invalid HAR structure: log.entries must be a list")
        for idx, entry in enumerate(entries, 1):
            if len(items) >= max_requests:
                break
            req = entry.get("request") or {}
            method = str(req.get("method", "GET")).upper()
            if method not in ALLOWED_METHODS:
                continue
            parsed = urlsplit(str(req.get("url", "/")))
            path_and_query = parsed.path or "/"
            if parsed.query:
                path_and_query = f"{path_and_query}?{parsed.query}"
            headers = {}
            scrubbed = 0
            for h in req.get("headers") or []:
                name = str(h.get("name", "")).strip()
                if not name or name.startswith(":"):
                    continue
                if name.lower() in SCRUBBED_HEADERS:
                    scrubbed += 1
                    continue
                headers[name] = str(h.get("value", ""))
            post_data = req.get("postData") or {}
            body = post_data.get("text", "") if isinstance(post_data, dict) else ""
            mime = post_data.get("mimeType") if isinstance(post_data, dict) else None
            if mime and "content-type" not in {k.lower() for k in headers}:
                headers["Content-Type"] = str(mime)
            if reject_sensitive:
                findings = scan_sensitive_content({"endpoint": path_and_query, "headers": headers, "body": body})
                if findings:
                    raise ValueError(f"Quarantined entry #{idx} containing sensitive fields: {', '.join(findings)}")
            items.append({
                "case_id": f"HAR-BENIGN-{idx:03d}",
                "source_event_id": _stable_source_event_id(input_sha256, idx),
                "source_index": idx,
                "scrubbed_headers": scrubbed,
                "method": method,
                "endpoint": path_and_query,
                "headers": headers,
                "body": body or "",
                "label": "benign",
            })
    else:
        for idx, line in enumerate(text.splitlines(), 1):
            if len(items) >= max_requests:
                break
            if not line.strip():
                continue
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError(f"Invalid JSONL object at line {idx}")
            method = str(row.get("method", "GET")).upper()
            if method not in ALLOWED_METHODS:
                continue
            endpoint = str(row.get("endpoint") or row.get("path") or "/")
            if not endpoint.startswith("/"):
                parsed = urlsplit(endpoint)
                endpoint = (parsed.path or "/") + (f"?{parsed.query}" if parsed.query else "")
            raw_headers = row.get("headers") or {}
            headers = {}
            scrubbed = 0
            for k, v in raw_headers.items():
                if str(k).lower() in SCRUBBED_HEADERS:
                    scrubbed += 1
                    continue
                headers[str(k)] = str(v)
            body = str(row.get("body") or "")
            if reject_sensitive:
                findings = scan_sensitive_content({"endpoint": endpoint, "headers": headers, "body": body})
                if findings:
                    raise ValueError(f"Quarantined JSONL line #{idx} containing sensitive fields: {', '.join(findings)}")
            items.append({
                "case_id": str(row.get("case_id") or f"JSONL-BENIGN-{idx:03d}"),
                "source_event_id": _stable_source_event_id(input_sha256, idx),
                "source_index": idx,
                "scrubbed_headers": scrubbed,
                "method": method,
                "endpoint": endpoint,
                "headers": headers,
                "body": body,
                "label": "benign",
            })

    if not items:
        raise ValueError("Capture contained no replayable HTTP requests")
    return items


def replay_benign_capture(
    capture_path: Path,
    gateway_url: str = "http://127.0.0.1:8080",
    host_header: str = "localhost",
    output_dir: Optional[Path] = None,
    max_requests: int = 500,
    audit_timeout: float = 0.5,
) -> Dict[str, Any]:
    """
    Replays sanitized benign requests against the configured WAF gateway or
    Website target and computes empirical Detection FPR (FPR_D) and Blocking FPR (FPR_B).
    """
    gateway_base = normalize_target_url(gateway_url)
    effective_host = host_header or urlsplit(gateway_base).hostname or "localhost"
    input_sha256 = hashlib.sha256(capture_path.read_bytes()).hexdigest()
    requests_list = extract_benign_requests(capture_path, max_requests=max_requests)

    session = requests.Session()
    session.trust_env = False

    observations: List[Dict[str, Any]] = []
    rule_counter: Counter = Counter()
    latencies: List[float] = []
    audit_source = manager.resolve_audit_source()
    started_utc = datetime.now(timezone.utc).isoformat()

    for item in requests_list:
        cid = str(uuid.uuid4())
        headers = dict(item["headers"])
        headers["X-Request-ID"] = cid
        headers["Host"] = effective_host

        t0 = time.perf_counter()
        status_code: Optional[int] = None
        elapsed_ms: Optional[float] = None
        err_msg: Optional[str] = None
        try:
            resp = session.request(
                method=item["method"],
                url=f"{gateway_base}{item['endpoint']}",
                headers=headers,
                data=item["body"].encode("utf-8") if item["body"] else None,
                timeout=5.0,
                allow_redirects=False,
            )
            elapsed_ms = round((time.perf_counter() - t0) * 1000, 3)
            status_code = resp.status_code
            latencies.append(elapsed_ms)
        except requests.RequestException as exc:
            err_msg = type(exc).__name__

        waf_ev = manager.find_waf_evidence(
            cid,
            timeout=audit_timeout,
            source=audit_source,
            client_status=status_code,
            is_benign=True,
        )
        matched_rules = waf_ev.get("matched_rule_ids") or []
        for rid in matched_rules:
            if is_valid_detection_rule(rid):
                rule_counter[str(rid)] += 1

        detected = bool(waf_ev.get("detected"))
        confirmed_deny = bool(
            status_code == 403
            and waf_ev.get("found")
            and waf_ev.get("waf_engine_mode") == "Enabled"
            and waf_ev.get("disruptive_action") == "block"
            and waf_ev.get("waf_http_code") == 403
            and detected
        )
        unattributed_403 = bool(status_code == 403 and not confirmed_deny)

        observations.append({
            "case_id": item["case_id"],
            "source_event_id": item["source_event_id"],
            "source_index": item["source_index"],
            "correlation_id": cid,
            "method": item["method"],
            "endpoint": item["endpoint"],
            "client_status": status_code,
            "latency_ms": elapsed_ms,
            "waf_found": bool(waf_ev.get("found")),
            "waf_engine_mode": waf_ev.get("waf_engine_mode"),
            "waf_detected": detected,
            "confirmed_waf_block": confirmed_deny,
            "unattributed_403": unattributed_403,
            "anomaly_score": waf_ev.get("anomaly_score") or 0,
            "matched_rule_ids": matched_rules,
            "error": err_msg,
        })

    finished_utc = datetime.now(timezone.utc).isoformat()
    evaluable = [o for o in observations if o["client_status"] is not None and o["waf_found"]]
    fp_d = sum(1 for o in evaluable if o["waf_detected"])
    tn_d = sum(1 for o in evaluable if not o["waf_detected"])
    blocking_rows = [o for o in evaluable if o["waf_engine_mode"] == "Enabled" and not o["unattributed_403"]]
    fp_b = sum(1 for o in blocking_rows if o["confirmed_waf_block"])
    tn_b = sum(1 for o in blocking_rows if not o["confirmed_waf_block"])
    unattr_count = sum(1 for o in observations if o["unattributed_403"])

    engine_modes_seen = sorted({str(o["waf_engine_mode"]) for o in evaluable if o.get("waf_engine_mode")})
    if engine_modes_seen == ["Enabled"]:
        effective_engine_label = "Blocking"
    elif engine_modes_seen == ["DetectionOnly"]:
        effective_engine_label = "DetectionOnly"
    elif engine_modes_seen:
        effective_engine_label = "/".join(engine_modes_seen)
    else:
        effective_engine_label = "Unknown"
    live_profile = manager.detect_live_waf_profile() or "unknown"

    is_sample = (
        "benign_har" in str(capture_path).replace("\\", "/")
        or "sample" in capture_path.name.lower()
        or "fixture" in str(capture_path).lower()
    )
    unique_source_ids = sorted({o["source_event_id"] for o in observations if o.get("source_event_id")})
    scrubbed_total = sum(int(i.get("scrubbed_headers", 0)) for i in requests_list)

    lat_sorted = sorted(latencies)
    summary = {
        "schema": 2,
        "evidence_level": "M2_GRAYBOX_BENIGN_REPLAY",
        "processing_view": "benign_replay",
        "source_id": f"sha256:{input_sha256[:16]}",
        "is_sample": is_sample,
        "label_source": "sample_fixture" if is_sample else "operator_authorized_capture",
        "gateway_url": gateway_base,
        "waf_engine_mode": effective_engine_label,
        "waf_profile": live_profile,
        "capture_file": capture_path.name,
        "input_sha256": input_sha256,
        "started_utc": started_utc,
        "finished_utc": finished_utc,
        "unique_source_events": len(unique_source_ids),
        "scrubbed_headers_count": scrubbed_total,
        "total_replayed": len(observations),
        "evaluable_with_audit": len(evaluable),
        "DR": None,
        "BR": None,
        "fp_d": fp_d,
        "tn_d": tn_d,
        "detection_fpr_pct": round(fp_d / len(evaluable) * 100, 2) if evaluable else None,
        "fp_b": fp_b,
        "tn_b": tn_b,
        "blocking_fpr_pct": round(fp_b / len(blocking_rows) * 100, 2) if blocking_rows else None,
        "unattributed_403_count": unattr_count,
        "top_triggered_rules": dict(rule_counter.most_common(10)),
        "p50_ms": _percentile(lat_sorted, 0.50),
        "p95_ms": _percentile(lat_sorted, 0.95),
        "p99_ms": _percentile(lat_sorted, 0.99),
        "observations": observations,
    }

    if output_dir is not None:
        ok_prov, prov_issues = validate_evidence_provenance(summary, reject_sensitive=True)
        if not ok_prov:
            raise ValueError(f"Refused benign replay export (G6.4 provenance/privacy): {', '.join(prov_issues)}")
        output_dir.mkdir(parents=True, exist_ok=True)
        json_path = output_dir / "benign_replay.json"
        md_path = output_dir / "benign_replay.md"
        json_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        md_path.write_text(_format_markdown_report(summary), encoding="utf-8")
        sums = "".join(
            f"{hashlib.sha256((output_dir / name).read_bytes()).hexdigest()}  {name}\n"
            for name in ("benign_replay.json", "benign_replay.md")
        )
        (output_dir / "SHA256SUMS").write_text(sums, encoding="utf-8")

    return summary


def reconcile_source_and_replay(capture_path: Path, replay_summary: Dict[str, Any]) -> Dict[str, Any]:
    """
    G6.4-AC1: Cross-checks a sanitized source capture against its replay summary.
    Verifies both share the exact source SHA-256 and counts unique source events
    once (never summing source + replay into 2x independent observations).
    """
    src_sha = hashlib.sha256(capture_path.read_bytes()).hexdigest()
    src_items = extract_benign_requests(capture_path, max_requests=10000)
    src_ids = {i["source_event_id"] for i in src_items}
    rep_obs = replay_summary.get("observations") or []
    rep_ids = {o.get("source_event_id") for o in rep_obs if o.get("source_event_id")}
    same_source = src_sha == replay_summary.get("input_sha256")
    union_ids = src_ids | rep_ids
    ok_prov, prov_issues = validate_evidence_provenance(replay_summary, reject_sensitive=True)
    return {
        "source_file": capture_path.name,
        "source_sha256": src_sha,
        "replay_sha256": replay_summary.get("input_sha256"),
        "same_source": same_source,
        "source_entries": len(src_items),
        "replay_entries": len(rep_obs),
        "unique_source_events": len(union_ids) if same_source else len(src_ids) + len(rep_ids),
        "processing_views": ["source_capture", str(replay_summary.get("processing_view") or "benign_replay")],
        "double_counted": False,
        "is_sample": bool(replay_summary.get("is_sample")),
        "verified_br": replay_summary.get("BR"),
        "provenance_valid": ok_prov,
        "provenance_issues": prov_issues,
    }


def _format_markdown_report(summary: Dict[str, Any]) -> str:
    rules_str = ", ".join(f"{k} ({v})" for k, v in summary["top_triggered_rules"].items()) or "None"
    lines = [
        "# Benign Traffic Replay False-Positive QA Report",
        "",
        f"- **Evidence Level**: `{summary['evidence_level']}`",
        f"- **Local Gateway**: `{summary['gateway_url']}`",
        f"- **Capture Source**: `{summary['capture_file']}` (`sha256:{summary['input_sha256'][:16]}...`)",
        f"- **UTC Window**: `{summary['started_utc']}` to `{summary['finished_utc']}`",
        "",
        "| Metric | Value |",
        "|---|---:|",
        f"| Total Replayed Benign Requests | {summary['total_replayed']} |",
        f"| Audit-Correlated Evaluable Requests | {summary['evaluable_with_audit']} |",
        f"| Detection False Positives (`FP_D` / `TN_D`) | {summary['fp_d']} / {summary['tn_d']} |",
        f"| Detection FPR (`FPR_D`) | {summary['detection_fpr_pct'] if summary['detection_fpr_pct'] is not None else 'N/A'}% |",
        f"| Blocking False Positives (`FP_B` / `TN_B`) | {summary['fp_b']} / {summary['tn_b']} |",
        f"| Blocking FPR (`FPR_B`) | {summary['blocking_fpr_pct'] if summary['blocking_fpr_pct'] is not None else 'N/A'}% |",
        f"| Unattributed HTTP 403 (`I_UNATTRIBUTED`) | {summary['unattributed_403_count']} |",
        f"| Latency `p50` / `p95` / `p99` (ms) | {summary['p50_ms']} / {summary['p95_ms']} / {summary['p99_ms']} |",
        f"| Top Triggered CRS Rules | {rules_str} |",
        "",
    ]
    return "\n".join(lines)
