"""Shared configuration, path bootstrapping, and corpus loading for WAFBench CLI."""

import json
import os
import shutil
import sys
from typing import Any, Dict, List, Optional, Tuple

import requests

CLI_PKG_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(CLI_PKG_DIR)
RUNNER_DIR = os.path.join(REPO_ROOT, "runner")

if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)
if RUNNER_DIR not in sys.path:
    sys.path.insert(0, RUNNER_DIR)

from telemetry.env_loader import apply_dotenv_defaults

apply_dotenv_defaults()

import manager
from runner.targets.schema import load_target_profile

DIRECT_URL = os.getenv("DIRECT_APP_URL", f"http://127.0.0.1:{os.getenv('DIRECT_APP_PORT', '8001')}")
GATEWAY_URL = os.getenv("GATEWAY_URL", f"http://127.0.0.1:{os.getenv('GATEWAY_PORT', '8080')}")
CASES_DIR = os.path.join(REPO_ROOT, "corpus", "cases")
STATES = ["Direct-to-App", "DetectionOnly", "Blocking"]
ENGINE_MAP = {"DetectionOnly": "DetectionOnly", "Blocking": "On"}
FIXTURE_EXPECTED = {"users": 3, "articles": 3, "sessions": 0}


def query_system_state() -> Tuple[Dict[str, bool], Dict[str, str]]:
    """Gathers container readiness (Docker or loopback HTTP/DB probes) and live WAF mode."""
    services = [
        "wb-gateway",
        "wb-app",
        "wb-app-db",
        "wb-mock",
        "wb-telemetry",
        "wb-event-db",
        "wb-dashboard",
    ]
    stack_status = {s: False for s in services}
    docker_visible = False
    try:
        p = manager._run_docker_cmd(["docker", "ps", "--format", "{{.Names}}"], timeout=4.0)
        if p.returncode == 0:
            docker_visible = True
            running = set(p.stdout.decode().splitlines())
            for s in services:
                stack_status[s] = s in running
    except Exception:
        docker_visible = False

    if not docker_visible:
        from telemetry import db as telemetry_db

        try:
            rg = requests.get(f"{GATEWAY_URL}/health", timeout=0.8, allow_redirects=False)
            stack_status["wb-gateway"] = rg.status_code == 200
        except Exception:
            pass
        try:
            ra = requests.get(f"{DIRECT_URL}/health", timeout=0.8, allow_redirects=False)
            if ra.status_code == 200:
                stack_status["wb-app"] = True
                stack_status["wb-app-db"] = ra.json().get("db") == "CONNECTED"
                stack_status["wb-mock"] = True
        except Exception:
            pass
        try:
            rows = telemetry_db._execute("SELECT count(*) AS cnt FROM waf_audit_events;", fetch=True)
            if rows is not None:
                stack_status["wb-event-db"] = True
                stack_status["wb-telemetry"] = True
        except Exception:
            pass
        try:
            dash_url = "http://127.0.0.1:" + os.getenv("DASHBOARD_PORT", "8501")
            rd = requests.get(dash_url + "/_stcore/health", timeout=0.8, allow_redirects=False)
            stack_status["wb-dashboard"] = rd.status_code == 200
        except Exception:
            pass

    mode, mode_source = manager.detect_live_waf_mode(GATEWAY_URL)
    live_profile = (manager.detect_live_waf_profile() if docker_visible else None) or os.getenv("WAF_PROFILE", "c1_tuned")
    remote_host = os.getenv("WAF_REMOTE_DOCKER_HOST", "").strip()
    transport = (
        "Local Docker"
        if shutil.which("docker")
        else (f"SSH Tunnel ({remote_host})" if remote_host else "Local Direct")
    )

    policy_meta = {
        "mode": mode,
        "mode_source": mode_source,
        "docker_visible": docker_visible,
        "profile": live_profile,
        "revision": "C1" if "c1" in str(live_profile).lower() else "C0",
        "paranoia_level": os.getenv("CRS_PARANOIA_LEVEL", "1"),
        "inbound_threshold": os.getenv("CRS_INBOUND_ANOMALY_THRESHOLD", "5"),
        "transport": transport,
    }
    return stack_status, policy_meta


def load_cases(category: Optional[str] = None, target: str = "lab_express") -> List[Dict[str, Any]]:
    """Loads all corpus cases for the given target profile, optionally filtered by family."""
    try:
        prof = load_target_profile(target)
        target_dir = str(prof.resolved_corpus_path())
    except Exception:
        target_dir = CASES_DIR

    cases = []
    if not os.path.exists(target_dir):
        return []
    for root, _, files in os.walk(target_dir):
        for f in files:
            if f.endswith(".json"):
                path = os.path.join(root, f)
                try:
                    with open(path, "r", encoding="utf-8") as fp:
                        data = json.load(fp)
                        if category and category.lower() not in data.get("family", "").lower():
                            continue
                        cases.append(data)
                except Exception:
                    pass
    return sorted(cases, key=lambda x: x.get("case_id", ""))


def get_case_by_id(case_id: str, target: str = "lab_express") -> Optional[Dict[str, Any]]:
    for c in load_cases(target=target):
        if c.get("case_id", "").lower() == case_id.lower():
            return c
    return None
