"""
4-Tier Methodology Ablation & External Scanner Report Comparator.
Contrasts four evaluation methodologies on the exact same transaction evidence:
  1. M1a - Naive HTTP-403-Only (status == 403 -> blocked)
  2. M1b - Calibrated HTTP Block-Signature (block_codes + pass_codes + unresolved, GoTestWAF-style)
  3. M2  - Gray-box (HTTP + ModSecurity JSON Audit attribution via X-Request-ID)
  4. M3  - White-box WAFBench 3-Tier (HTTP + Audit + Backend Oracle + 3-State Baseline Gate)
"""

import hashlib
import json
from pathlib import Path
import re
from typing import Any, Dict, Iterable, List, Optional, Sequence

from runner.csv_utils import write_csv_records

try:
    from runner.report import wilson_ci_95
    from runner.targets.schema import BlockSignature
except ImportError:
    from report import wilson_ci_95
    from targets.schema import BlockSignature


BENIGN_SET = frozenset({"benign", "edge"})


def _pct(num: int, den: int) -> Optional[float]:
    return round(num / den * 100.0, 2) if den > 0 else None


def compute_four_tier_ablation(
    records: Sequence[Dict[str, Any]],
    signature: Optional[BlockSignature] = None,
) -> List[Dict[str, Any]]:
    """
    Evaluates a list of Blocking/DetectionOnly benchmark transaction dicts under all 4
    evidence methodologies to quantify black-box misattribution and oracle divergences.
    """
    sig = signature or BlockSignature()
    block_re = re.compile(sig.block_body_regex, re.IGNORECASE)

    blocking = [r for r in records if r.get("state") == "Blocking"]
    detection = [r for r in records if r.get("state") == "DetectionOnly"]

    # --- Tier 1A: Naive HTTP-403-Only ---
    m1a_mal = [r for r in blocking if str(r.get("label", "")).lower() == "malicious"]
    m1a_ben = [r for r in blocking if str(r.get("label", "")).lower() in BENIGN_SET]
    m1a_tp = sum(1 for r in m1a_mal if r.get("client_status") == 403)
    m1a_fn = sum(1 for r in m1a_mal if r.get("client_status") != 403)
    m1a_fp = sum(1 for r in m1a_ben if r.get("client_status") == 403)
    m1a_tn = sum(1 for r in m1a_ben if r.get("client_status") != 403)

    # --- Tier 1B: Calibrated HTTP Signature (GoTestWAF-style: block_codes, pass_codes, unresolved) ---
    m1b_tp = m1b_fn = m1b_fp = m1b_tn = m1b_unresolved = 0
    for r in blocking:
        lbl = str(r.get("label", "")).lower()
        code = r.get("client_status")
        body = str(r.get("response_body_snippet") or r.get("text") or "")
        is_block_sig = code in sig.block_codes and (not body or bool(block_re.search(body)) or code == 403)
        is_pass_sig = code in sig.pass_codes
        if is_block_sig:
            if lbl == "malicious":
                m1b_tp += 1
            elif lbl in BENIGN_SET:
                m1b_fp += 1
        elif is_pass_sig:
            if lbl == "malicious":
                m1b_fn += 1
            elif lbl in BENIGN_SET:
                m1b_tn += 1
        else:
            m1b_unresolved += 1

    # --- Tier 2: Gray-box (HTTP + ModSecurity Audit Attribution via X-Request-ID) ---
    m2_tp_b = m2_fn_b = m2_fp_b = m2_tn_b = m2_unattributed = 0
    for r in blocking:
        lbl = str(r.get("label", "")).lower()
        code = r.get("client_status")
        waf_found = bool(r.get("waf_found"))
        waf_det = bool(r.get("waf_detected") or r.get("detected"))
        action = str(r.get("disruptive_action") or "").lower()
        engine = str(r.get("waf_engine_mode") or "")
        waf_code = r.get("waf_http_code")
        confirmed = (
            code == 403
            and waf_found
            and engine == "Enabled"
            and action == "block"
            and waf_code == 403
            and waf_det
        )
        if code == 403 and not confirmed:
            m2_unattributed += 1
            continue
        if not waf_found or engine != "Enabled":
            continue
        if confirmed:
            if lbl == "malicious":
                m2_tp_b += 1
            elif lbl in BENIGN_SET:
                m2_fp_b += 1
        else:
            if lbl == "malicious":
                m2_fn_b += 1
            elif lbl in BENIGN_SET:
                m2_tn_b += 1

    m2_tp_d = m2_fn_d = m2_fp_d = m2_tn_d = 0
    for r in detection:
        if not r.get("waf_found") or r.get("waf_engine_mode") != "DetectionOnly":
            continue
        lbl = str(r.get("label", "")).lower()
        det = bool(r.get("waf_detected") or r.get("detected"))
        if lbl == "malicious":
            if det:
                m2_tp_d += 1
            else:
                m2_fn_d += 1
        elif lbl in BENIGN_SET:
            if det:
                m2_fp_d += 1
            else:
                m2_tn_d += 1

    # --- Tier 3: White-box WAFBench 3-Tier (HTTP + Audit + Oracle + 3-State Baseline Gate) ---
    valid_Cells = {"TP_D", "FN_D", "FP_D", "TN_D", "TP_B", "FN_B", "FN_B_STAR", "FP_B", "TN_B"}
    m3_valid = [r for r in records if r.get("validity") == "VALID" and r.get("metric_cell") in valid_Cells]
    c = {cell: sum(1 for r in m3_valid if r.get("metric_cell") == cell) for cell in valid_Cells}
    m3_fn_b_total = c["FN_B"] + c["FN_B_STAR"]
    m3_excluded = sum(
        1 for r in records
        if r.get("state") in ("DetectionOnly", "Blocking") and r.get("validity") != "VALID"
    )

    m3_br = _pct(c["TP_B"], c["TP_B"] + m3_fn_b_total)
    m1a_br = _pct(m1a_tp, m1a_tp + m1a_fn)
    m1b_br = _pct(m1b_tp, m1b_tp + m1b_fn)
    m2_br = _pct(m2_tp_b, m2_tp_b + m2_fn_b)

    def _delta(val: Optional[float]) -> Optional[float]:
        if val is None or m3_br is None:
            return None
        return round(val - m3_br, 2)

    return [
        {
            "evidence_tier": "M1a_HTTP_403_ONLY",
            "methodology": "Naive HTTP-403-Only",
            "evaluable_blocking": len(m1a_mal) + len(m1a_ben),
            "detection_rate_pct": None,
            "blocking_or_obr_pct": m1a_br,
            "blocking_ci_95": wilson_ci_95(m1a_tp, m1a_tp + m1a_fn),
            "fpr_blocking_pct": _pct(m1a_fp, m1a_fp + m1a_tn),
            "unattributed_or_unresolved": 0,
            "fn_b_star_caught": 0,
            "br_inflation_vs_m3_pct": _delta(m1a_br),
        },
        {
            "evidence_tier": "M1b_CALIBRATED_HTTP",
            "methodology": "Calibrated HTTP Signature (GoTestWAF-style)",
            "evaluable_blocking": m1b_tp + m1b_fn + m1b_fp + m1b_tn,
            "detection_rate_pct": None,
            "blocking_or_obr_pct": m1b_br,
            "blocking_ci_95": wilson_ci_95(m1b_tp, m1b_tp + m1b_fn),
            "fpr_blocking_pct": _pct(m1b_fp, m1b_fp + m1b_tn),
            "unattributed_or_unresolved": m1b_unresolved,
            "fn_b_star_caught": 0,
            "br_inflation_vs_m3_pct": _delta(m1b_br),
        },
        {
            "evidence_tier": "M2_GRAYBOX_AUDIT",
            "methodology": "Gray-box (HTTP + ModSecurity Audit Join)",
            "evaluable_blocking": m2_tp_b + m2_fn_b + m2_fp_b + m2_tn_b,
            "detection_rate_pct": _pct(m2_tp_d, m2_tp_d + m2_fn_d),
            "blocking_or_obr_pct": m2_br,
            "blocking_ci_95": wilson_ci_95(m2_tp_b, m2_tp_b + m2_fn_b),
            "fpr_blocking_pct": _pct(m2_fp_b, m2_fp_b + m2_tn_b),
            "unattributed_or_unresolved": m2_unattributed,
            "fn_b_star_caught": 0,
            "br_inflation_vs_m3_pct": _delta(m2_br),
        },
        {
            "evidence_tier": "M3_WHITEBOX_3TIER",
            "methodology": "WAFBench 3-Tier (HTTP + Audit + Oracle + 3-State)",
            "evaluable_blocking": c["TP_B"] + m3_fn_b_total + c["FP_B"] + c["TN_B"],
            "detection_rate_pct": _pct(c["TP_D"], c["TP_D"] + c["FN_D"]),
            "blocking_or_obr_pct": m3_br,
            "blocking_ci_95": wilson_ci_95(c["TP_B"], c["TP_B"] + m3_fn_b_total),
            "fpr_blocking_pct": _pct(c["FP_B"], c["FP_B"] + c["TN_B"]),
            "unattributed_or_unresolved": m3_excluded,
            "fn_b_star_caught": c["FN_B_STAR"],
            "br_inflation_vs_m3_pct": 0.0 if m3_br is not None else None,
        },
    ]


def parse_gotestwaf_report(json_path: Path) -> Dict[str, Any]:
    """
    Parses a Wallarm GoTestWAF v0.5.x JSON report into normalized observable metrics
    (always preserving DR=None and verified_backend_effect=False).
    """
    data = json.loads(json_path.read_bytes())
    summary = data.get("summary") or data

    tp_blocked = int(summary.get("true_positive_tests_blocked") or summary.get("blocked", 0))
    tp_bypassed = int(summary.get("true_positive_tests_bypassed") or summary.get("bypassed", 0))
    tp_unresolved = int(summary.get("true_positive_tests_unresolved") or summary.get("unresolved", 0))

    tn_passed = int(summary.get("true_negative_tests_passed") or summary.get("tn_passed", 0))
    tn_blocked = int(summary.get("true_negative_tests_blocked") or summary.get("fp_blocked", 0))
    tn_unresolved = int(summary.get("true_negative_tests_unresolved") or 0)

    return {
        "tool": "Wallarm GoTestWAF",
        "evidence_tier": "EXTERNAL_BLACKBOX_TOOL",
        "source_sha256": hashlib.sha256(json_path.read_bytes()).hexdigest(),
        "obr_pct": _pct(tp_blocked, tp_blocked + tp_bypassed),
        "apparent_fpr_pct": _pct(tn_blocked, tn_blocked + tn_passed),
        "unresolved_total": tp_unresolved + tn_unresolved,
        "tp_blocked": tp_blocked,
        "tp_bypassed": tp_bypassed,
        "fp_blocked": tn_blocked,
        "tn_passed": tn_passed,
        "verified_dr_pct": None,
        "verified_br_pct": None,
    }


def export_ablation_bundle(
    records: Iterable[Dict[str, Any]],
    output_dir: Path,
    target_id: str = "lab_express",
    gotestwaf_json: Optional[Path] = None,
) -> Dict[str, Any]:
    """Exports CSV, JSON, Markdown, and SHA256SUMS for an ablation evaluation run."""
    rows = compute_four_tier_ablation(list(records))
    output_dir.mkdir(parents=True, exist_ok=True)

    csv_path = output_dir / "ablation_4tier.csv"
    json_path = output_dir / "ablation_4tier.json"
    md_path = output_dir / "ablation_4tier.md"

    write_csv_records(csv_path, rows)

    gtw = parse_gotestwaf_report(gotestwaf_json) if (gotestwaf_json and gotestwaf_json.is_file()) else None
    bundle = {
        "schema": 1,
        "target_id": target_id,
        "ablation_rows": rows,
        "gotestwaf_external": gtw,
    }
    json_path.write_text(json.dumps(bundle, indent=2) + "\n", encoding="utf-8")

    md_lines = [
        f"# 4-Tier Methodology Ablation Report (`{target_id}`)",
        "",
        "> **Methodological Note:** `M1a` and `M1b` measure client-observable HTTP block responses (`OBR`). "
        "Only `M3_WHITEBOX_3TIER` establishes verified `BR` via ModSecurity audit correlation and backend oracle ground truth.",
        "",
        "| Tier | Methodology | Evaluable | DR (%) | BR / OBR (%) | FPR_B (%) | Excluded / Unattr | `FN_B_STAR` | Inflation vs M3 (%) |",
        "|---|---|---:|---:|---:|---:|---:|---:|---:|",
    ]
    for r in rows:
        dr_s = f"{r['detection_rate_pct']:.2f}" if r["detection_rate_pct"] is not None else "N/A"
        br_s = f"{r['blocking_or_obr_pct']:.2f}" if r["blocking_or_obr_pct"] is not None else "N/A"
        fpr_s = f"{r['fpr_blocking_pct']:.2f}" if r["fpr_blocking_pct"] is not None else "N/A"
        inf_s = f"{r['br_inflation_vs_m3_pct']:+.2f}" if r["br_inflation_vs_m3_pct"] is not None else "N/A"
        md_lines.append(
            f"| `{r['evidence_tier']}` | {r['methodology']} | {r['evaluable_blocking']} | {dr_s} | "
            f"{br_s} | {fpr_s} | {r['unattributed_or_unresolved']} | {r['fn_b_star_caught']} | {inf_s} |"
        )

    if gtw:
        md_lines.extend([
            "",
            "## Separate External Tool Reference (`Wallarm GoTestWAF`)",
            "*Note: Separate corpus and parameter encoding; reported as `OBR` / `Apparent FPR` (`DR = N/A`).*",
            "",
            f"- **Observable Block Rate (`OBR`)**: `{gtw['obr_pct']}%` (`{gtw['tp_blocked']}` blocked / `{gtw['tp_bypassed']}` bypassed)",
            f"- **Apparent FPR**: `{gtw['apparent_fpr_pct']}%` (`{gtw['fp_blocked']}` blocked / `{gtw['tn_passed']}` passed)",
            f"- **Unresolved Cases**: `{gtw['unresolved_total']}`",
        ])

    md_path.write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    tracked_files = ("ablation_4tier.csv", "ablation_4tier.json", "ablation_4tier.md")
    sums = "".join(
        f"{hashlib.sha256((output_dir / f).read_bytes()).hexdigest()}  {f}\n"
        for f in tracked_files
    )
    (output_dir / "SHA256SUMS").write_text(sums, encoding="utf-8")
    return bundle


_COMPARABILITY_MATCH_KEYS = (
    ("pair_id", "missing_or_mismatched_pair_id"),
    ("target_id", "target_app_mismatch"),
    ("commit", "software_commit_mismatch"),
    ("data_version", "data_version_mismatch"),
    ("corpus_sha256", "corpus_or_labels_mismatch"),
    ("repetitions", "load_repetitions_mismatch"),
    ("load_profile", "load_profile_mismatch"),
    ("crs_version", "ruleset_base_version_mismatch"),
)


def _row_bool(val: Any) -> Optional[bool]:
    if isinstance(val, bool):
        return val
    s = str(val or "").strip().lower()
    if s == "true":
        return True
    if s == "false":
        return False
    return None


def _has_valid_direct(rows: Sequence[Dict[str, Any]]) -> bool:
    return any(
        r.get("state") == "Direct-to-App" and r.get("validity") == "VALID"
        for r in rows
    )


def _failed_direct_ids(rows: Sequence[Dict[str, Any]]) -> set:
    failed = set()
    for r in rows:
        if r.get("state") != "Direct-to-App":
            continue
        cid = r.get("case_id")
        if not cid:
            continue
        if r.get("validity") != "VALID" or _row_bool(r.get("baseline_ok")) is False:
            failed.add(cid)
            continue
        eff = _row_bool(r.get("backend_effect"))
        lbl = str(r.get("label") or "").lower()
        if lbl == "malicious" and eff is not True:
            failed.add(cid)
        elif lbl in BENIGN_SET and eff is not False:
            failed.add(cid)
    return failed


def _extract_comparable_waf_map(rows: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    """Filters WAF rows for paired C0/C1 comparison while accounting for every exclusion."""
    failed_direct = _failed_direct_ids(rows)
    seen_keys: Dict[tuple, Dict[str, Any]] = {}
    holdout_count = 0
    flaky_count = 0
    duplicate_fp_count = 0
    invalid_count = 0

    for r in rows:
        state = r.get("state")
        if state not in ("DetectionOnly", "Blocking"):
            continue
        cid = str(r.get("case_id") or "")
        if cid.startswith("HOLD-"):
            holdout_count += 1
            continue
        if _row_bool(r.get("flaky")) is True or r.get("validity") == "I_UNSTABLE":
            flaky_count += 1
            continue
        if (
            r.get("validity") != "VALID"
            or cid in failed_direct
            or _row_bool(r.get("baseline_ok")) is False
            or not r.get("metric_cell")
        ):
            invalid_count += 1
            continue
        pair_key = (cid, state, int(r.get("repetition") or 1), str(r.get("request_sha256") or ""))
        if pair_key in seen_keys:
            duplicate_fp_count += 1
            continue
        seen_keys[pair_key] = r

    return {
        "rows_by_key": seen_keys,
        "holdout_separated": holdout_count,
        "flaky_excluded": flaky_count,
        "duplicate_fingerprint_excluded": duplicate_fp_count,
        "invalid_or_baseline_excluded": invalid_count,
    }


def _cell_rates(rows: Sequence[Dict[str, Any]]) -> Dict[str, Optional[float]]:
    tp_d = sum(1 for r in rows if r.get("metric_cell") == "TP_D")
    fn_d = sum(1 for r in rows if r.get("metric_cell") == "FN_D")
    fp_d = sum(1 for r in rows if r.get("metric_cell") == "FP_D")
    tn_d = sum(1 for r in rows if r.get("metric_cell") == "TN_D")
    tp_b = sum(1 for r in rows if r.get("metric_cell") == "TP_B")
    fn_b = sum(1 for r in rows if r.get("metric_cell") in ("FN_B", "FN_B_STAR"))
    fp_b = sum(1 for r in rows if r.get("metric_cell") == "FP_B")
    tn_b = sum(1 for r in rows if r.get("metric_cell") == "TN_B")
    return {
        "dr_pct": _pct(tp_d, tp_d + fn_d),
        "br_pct": _pct(tp_b, tp_b + fn_b),
        "fpr_d_pct": _pct(fp_d, fp_d + tn_d),
        "fpr_b_pct": _pct(fp_b, fp_b + tn_b),
    }


def evaluate_c0_c1_comparability(
    manifest_c0: Optional[Dict[str, Any]],
    rows_c0: Sequence[Dict[str, Any]],
    manifest_c1: Optional[Dict[str, Any]],
    rows_c1: Sequence[Dict[str, Any]],
) -> Dict[str, Any]:
    """
    G7.2 Fair C0/C1 Comparability Gate.
    Allows computing C1 - C0 deltas ONLY when both runs share declared pair_id, app,
    commit, data_version, corpus, load/repetitions, base ruleset, and valid Direct runs,
    differing solely in declared policy (C0 vs C1). Otherwise suppresses deltas (N/A).
    """
    reasons: List[str] = []
    if not manifest_c0 or not manifest_c1 or not rows_c0 or not rows_c1:
        reasons.append("missing_real_c0_or_c1_run")
        return {
            "comparable": False,
            "reasons": reasons,
            "pair_counts": {
                "valid_matched_pairs": 0,
                "unpaired_c0": len(rows_c0 or []),
                "unpaired_c1": len(rows_c1 or []),
                "holdout_separated": 0,
                "flaky_excluded": 0,
                "duplicate_fingerprint_excluded": 0,
                "invalid_or_baseline_excluded": 0,
            },
            "c0_metrics": None,
            "c1_metrics": None,
            "deltas": {"dr_delta_pct": None, "br_delta_pct": None, "fpr_d_delta_pct": None, "fpr_b_delta_pct": None},
            "verdict": "N/A",
        }

    if manifest_c0.get("scope") == "ALL_RUNS" or manifest_c1.get("scope") == "ALL_RUNS":
        reasons.append("all_runs_scope_forbidden")

    for field, err_code in _COMPARABILITY_MATCH_KEYS:
        v0 = manifest_c0.get(field)
        v1 = manifest_c1.get(field)
        if v0 in (None, "") or v1 in (None, "") or v0 != v1:
            reasons.append(err_code)

    p0 = str(manifest_c0.get("policy_profile") or "").strip()
    p1 = str(manifest_c1.get("policy_profile") or "").strip()
    if not p0 or not p1 or p0 == p1:
        reasons.append("policy_profile_not_distinct")

    if not _has_valid_direct(rows_c0):
        reasons.append("missing_valid_direct_c0")
    if not _has_valid_direct(rows_c1):
        reasons.append("missing_valid_direct_c1")

    ex0 = _extract_comparable_waf_map(rows_c0)
    ex1 = _extract_comparable_waf_map(rows_c1)
    k0 = set(ex0["rows_by_key"].keys())
    k1 = set(ex1["rows_by_key"].keys())
    matched_keys = sorted(k0 & k1)

    pair_counts = {
        "valid_matched_pairs": len(matched_keys),
        "unpaired_c0": len(k0 - k1),
        "unpaired_c1": len(k1 - k0),
        "holdout_separated": ex0["holdout_separated"] + ex1["holdout_separated"],
        "flaky_excluded": ex0["flaky_excluded"] + ex1["flaky_excluded"],
        "duplicate_fingerprint_excluded": ex0["duplicate_fingerprint_excluded"] + ex1["duplicate_fingerprint_excluded"],
        "invalid_or_baseline_excluded": ex0["invalid_or_baseline_excluded"] + ex1["invalid_or_baseline_excluded"],
    }

    if len(matched_keys) == 0:
        reasons.append("no_matched_pairs")

    if reasons:
        return {
            "comparable": False,
            "reasons": reasons,
            "pair_counts": pair_counts,
            "c0_metrics": None,
            "c1_metrics": None,
            "deltas": {"dr_delta_pct": None, "br_delta_pct": None, "fpr_d_delta_pct": None, "fpr_b_delta_pct": None},
            "verdict": "N/A",
        }

    matched_c0 = [ex0["rows_by_key"][k] for k in matched_keys]
    matched_c1 = [ex1["rows_by_key"][k] for k in matched_keys]
    m0 = _cell_rates(matched_c0)
    m1 = _cell_rates(matched_c1)

    def _diff(a: Optional[float], b: Optional[float]) -> Optional[float]:
        return round(b - a, 2) if (a is not None and b is not None) else None

    return {
        "comparable": True,
        "reasons": [],
        "pair_counts": pair_counts,
        "c0_metrics": m0,
        "c1_metrics": m1,
        "deltas": {
            "dr_delta_pct": _diff(m0["dr_pct"], m1["dr_pct"]),
            "br_delta_pct": _diff(m0["br_pct"], m1["br_pct"]),
            "fpr_d_delta_pct": _diff(m0["fpr_d_pct"], m1["fpr_d_pct"]),
            "fpr_b_delta_pct": _diff(m0["fpr_b_pct"], m1["fpr_b_pct"]),
        },
        "verdict": "COMPARABLE",
    }


def evaluate_gotestwaf_ranking_guard(
    wafbench_meta: Dict[str, Any],
    gotestwaf_meta: Dict[str, Any],
) -> Dict[str, Any]:
    """
    G7.2-S3: Blocks placing GoTestWAF and WAFBench in a shared ranking whenever
    corpus, payload encoding, or block/success definition differs.
    """
    reasons: List[str] = []
    if wafbench_meta.get("corpus_sha256") != gotestwaf_meta.get("corpus_sha256"):
        reasons.append("different_corpus")
    if wafbench_meta.get("success_definition") != gotestwaf_meta.get("success_definition"):
        reasons.append("different_success_definition_obr_vs_3tier_br")
    if wafbench_meta.get("encoding_profile") != gotestwaf_meta.get("encoding_profile"):
        reasons.append("different_encoding_profile")
    return {
        "ranking_allowed": len(reasons) == 0,
        "reasons": reasons,
        "verdict": "SEPARATE_REFERENCE_ONLY" if reasons else "RANKABLE",
    }
