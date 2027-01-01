#!/usr/bin/env python3
"""
Test Harness Request Manager: request replay, declarative gateway control,
and WAF evidence lookup via telemetry/event-db or local audit stream.
Author: Kieu Dang Vuong
"""

import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit
import uuid

import requests

RUNNER_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_DIR = os.path.dirname(RUNNER_DIR)
if REPO_DIR not in sys.path:
    sys.path.insert(0, REPO_DIR)

from telemetry.env_loader import apply_dotenv_defaults
apply_dotenv_defaults()

from telemetry import db as telemetry_db
from telemetry.correlation import is_detected
from telemetry.log_parser import parse_audit_record
from runner.targets.schema import normalize_target_url

GATEWAY_CONTAINER = os.getenv("GATEWAY_CONTAINER", "wb-gateway")
APP_CONTAINER = os.getenv("APP_CONTAINER", "wb-app")
REMOTE_DOCKER_HOST = os.getenv("WAF_REMOTE_DOCKER_HOST", "").strip()
REMOTE_REPO_DIR = os.getenv("WAF_REMOTE_REPO_DIR", "WAF_USTH").strip()

# Host header sent to every target. Numeric IPs trigger CRS 920350.
HOST_HEADER = os.getenv("TARGET_HOST_HEADER", "localhost")
VOLATILE_HEADERS = {"x-request-id", "host"}
CANARY_ENDPOINT = "/search?q=%3Cscript%3Ealert(1)%3C/script%3E"

_ACTIVE_GATEWAY_STATE = {
    "engine": os.getenv("WAF_RULE_ENGINE", "DetectionOnly"),
    "profile": os.getenv("WAF_PROFILE", "c1_tuned"),
    "backend_host": os.getenv("BACKEND_HOST", "vulnerable-app"),
    "backend_port": str(os.getenv("BACKEND_PORT", "3000")),
}


def reset_headers() -> dict:
    """Returns optional authorization headers for POST /health/reset."""
    token = os.getenv("RESET_AUTH_TOKEN", "").strip()
    return {"X-Reset-Token": token} if token else {}


def _run_docker_cmd(cmd: list, timeout: float = 20.0, env: dict = None) -> subprocess.CompletedProcess:
    """Runs docker locally (retrying non-interactively with sudo -n on permission denied) or via SSH."""
    run_env = {**os.environ, **env} if env else None
    if shutil.which("docker"):
        try:
            proc = subprocess.run(cmd, cwd=REPO_DIR, capture_output=True, timeout=timeout, env=run_env)
            stderr_l = (proc.stderr or b"").decode("utf-8", "replace").lower()
            if proc.returncode != 0 and "permission denied" in stderr_l and shutil.which("sudo"):
                if env:
                    env_args = [f"{k}={v}" for k, v in env.items()]
                    sudo_cmd = ["sudo", "-n", "env", *env_args, *cmd]
                else:
                    sudo_cmd = ["sudo", "-n", *cmd]
                try:
                    sudo_proc = subprocess.run(sudo_cmd, cwd=REPO_DIR, capture_output=True, timeout=timeout)
                    if sudo_proc.returncode == 0:
                        return sudo_proc
                except (subprocess.TimeoutExpired, OSError):
                    pass
            return proc
        except subprocess.TimeoutExpired:
            return subprocess.CompletedProcess(cmd, 124, stdout=b"", stderr=b"Docker command timed out")
        except OSError as exc:
            return subprocess.CompletedProcess(cmd, 127, stdout=b"", stderr=str(exc).encode())
    if REMOTE_DOCKER_HOST:
        env_prefix = (" ".join(f"{k}={shlex.quote(str(v))}" for k, v in env.items()) + " ") if env else ""
        remote_cmd = f"cd {shlex.quote(REMOTE_REPO_DIR)} && {env_prefix}{shlex.join(cmd)}"
        ssh_cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=5", REMOTE_DOCKER_HOST, remote_cmd]
        return subprocess.run(ssh_cmd, capture_output=True, timeout=timeout)
    return subprocess.CompletedProcess(
        cmd,
        returncode=127,
        stdout=b"",
        stderr=b"docker not found in PATH and WAF_REMOTE_DOCKER_HOST is unset",
    )


def docker_exec(container: str, args: list, timeout: float = 10.0, user: str = None) -> tuple:
    """Runs a command inside a container without a TTY. Returns (returncode, stdout, stderr)."""
    cmd = ["docker", "exec"]
    if user:
        cmd += ["-u", user]
    cmd += [container] + args
    try:
        p = _run_docker_cmd(cmd, timeout=timeout)
        return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")
    except Exception as e:
        return -1, "", str(e)


def docker_logs(container: str, tail: int = 500, timeout: float = 10.0) -> str:
    try:
        p = _run_docker_cmd(["docker", "logs", "--tail", str(tail), container], timeout=timeout)
        return p.stdout.decode("utf-8", "replace") + p.stderr.decode("utf-8", "replace")
    except Exception:
        return ""


def request_fingerprint(case_data: dict) -> str:
    """SHA256 over method, endpoint, static headers and body: equal across states and repetitions."""
    headers = sorted(
        (k.lower(), v) for k, v in case_data.get("headers", {}).items() if k.lower() not in VOLATILE_HEADERS
    )
    parts = [case_data.get("method", "GET").upper(), case_data.get("endpoint", "")]
    parts += [f"{k}:{v}" for k, v in headers]
    parts.append(case_data.get("body", "") or "")
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


class RequestManager:
    def __init__(self, timeout: float = 5.0):
        self.session = requests.Session()
        self.timeout = timeout

    def send_request(
        self,
        target_base_url: str,
        case_data: dict,
        correlation_id: str = None,
        host_header: str = None,
    ) -> dict:
        target_base_url = normalize_target_url(target_base_url)
        if not correlation_id:
            correlation_id = str(uuid.uuid4())

        endpoint = case_data.get("endpoint", "")
        method = case_data.get("method", "GET").upper()
        raw_body = case_data.get("body", "")
        effective_host = host_header or urlsplit(target_base_url).hostname or HOST_HEADER

        headers = {}
        for k, v in case_data.get("headers", {}).items():
            headers[k] = v.replace("{correlation_id}", correlation_id).replace("{host}", effective_host)
        headers["X-Request-ID"] = correlation_id
        headers["Host"] = effective_host

        self.session.cookies.clear()

        request_sha256 = request_fingerprint(case_data)
        try:
            t0 = time.perf_counter()
            resp = self.session.request(
                method=method,
                url=f"{target_base_url}{endpoint}",
                headers=headers,
                data=raw_body.encode("utf-8") if raw_body else None,
                timeout=self.timeout,
                allow_redirects=False,
            )
            latency_ms = (time.perf_counter() - t0) * 1000
            return {
                "success": True,
                "correlation_id": correlation_id,
                "request_sha256": request_sha256,
                "status_code": resp.status_code,
                "headers": resp.headers,
                "text": resp.text,
                "latency_ms": latency_ms,
                "error": None,
            }
        except Exception as e:
            return {
                "success": False,
                "correlation_id": correlation_id,
                "request_sha256": request_sha256,
                "status_code": None,
                "headers": {},
                "text": "",
                "latency_ms": None,
                "error": str(e),
            }


# ---------------------------------------------------------------------------
# Declarative WAF Gateway mode & profile control
# ---------------------------------------------------------------------------

def _run_local_reload() -> tuple:
    reload_cmd = os.getenv("WAF_LOCAL_RELOAD_CMD")
    if not reload_cmd:
        return False, "WAF_LOCAL_RELOAD_CMD not set"
    p = subprocess.run(shlex.split(reload_cmd), capture_output=True, text=True, timeout=10.0)
    return p.returncode == 0, (p.stderr or p.stdout).strip()


def _normalize_engine(engine: str) -> str:
    engine_map = {
        "detectiononly": "DetectionOnly",
        "blocking": "On",
        "on": "On",
        "off": "Off",
    }
    return engine_map.get(str(engine).strip().lower(), engine)


_PROFILE_EXCLUSION_FILES = {
    "c0_baseline": "exclusions_c0.conf",
    "c1_tuned": "exclusions_c1.conf",
    "juiceshop_c1": "exclusions_juiceshop_c1.conf",
    "wordpress_c1": "exclusions_wordpress_c1.conf",
}


_GATEWAY_LOCK = threading.Lock()


def _cleanup_stale_gateway_containers() -> None:
    """Removes orphaned '<hash>_wb-gateway' containers left by interrupted recreates."""
    try:
        p = _run_docker_cmd(
            ["docker", "ps", "-a", "--filter", f"name=_{GATEWAY_CONTAINER}", "-q"],
            timeout=5.0,
        )
        if p.returncode == 0:
            ids = [cid.strip() for cid in p.stdout.decode("utf-8", "replace").splitlines() if cid.strip()]
            if ids:
                _run_docker_cmd(["docker", "rm", "-f", *ids], timeout=10.0)
    except Exception:
        pass


def configure_gateway(
    engine: str = None,
    profile: str = None,
    backend_host: str = None,
    backend_port: int = None,
) -> tuple:
    """
    Declaratively configures waf-gateway engine (DetectionOnly | On), profile
    (c0_baseline | c1_tuned | juiceshop_c1 | wordpress_c1), and upstream backend
    by recreating the container with environment variables or updating local Nginx config paths.
    Serialized with _GATEWAY_LOCK to prevent concurrent recreate races.
    """
    with _GATEWAY_LOCK:
        return _configure_gateway_locked(
            engine=engine,
            profile=profile,
            backend_host=backend_host,
            backend_port=backend_port,
        )


def _persist_gateway_env(engine: str = None, profile: str = None) -> None:
    """Keeps local .env and process env aligned with live wb-gateway engine/profile."""
    updates = {}
    if engine is not None:
        norm = _normalize_engine(engine)
        os.environ["WAF_RULE_ENGINE"] = norm
        updates["WAF_RULE_ENGINE"] = norm
    if profile is not None:
        os.environ["WAF_PROFILE"] = str(profile)
        updates["WAF_PROFILE"] = str(profile)
    if not updates:
        return

    env_path = os.path.join(REPO_DIR, ".env")
    if not os.path.isfile(env_path) or os.path.islink(env_path):
        return
    try:
        raw = open(env_path, "r", encoding="utf-8-sig").read()
        lines = [ln.rstrip("\r") for ln in raw.splitlines()]
        seen = set()
        out_lines = []
        for ln in lines:
            stripped = ln.strip()
            if stripped and not stripped.startswith("#") and "=" in stripped:
                key = stripped.split("=", 1)[0].strip()
                if key in updates:
                    out_lines.append(f"{key}={updates[key]}")
                    seen.add(key)
                    continue
            out_lines.append(ln)
        for key, val in updates.items():
            if key not in seen:
                out_lines.append(f"{key}={val}")
        with open(env_path, "w", encoding="utf-8", newline="\n") as fp:
            fp.write("\n".join(out_lines) + "\n")
    except OSError:
        pass


def detect_live_gateway_state(timeout: float = 2.0) -> dict:
    """Reads live WAF_RULE_ENGINE, WAF_PROFILE, BACKEND_HOST, BACKEND_PORT from running wb-gateway."""
    state = {}
    try:
        p = _run_docker_cmd(
            ["docker", "inspect", "--format", "{{range .Config.Env}}{{println .}}{{end}}", GATEWAY_CONTAINER],
            timeout=timeout,
        )
        if p.returncode != 0:
            return state
        for raw_line in p.stdout.decode("utf-8", "replace").splitlines():
            if "=" not in raw_line:
                continue
            key, val = raw_line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if key == "WAF_RULE_ENGINE" and val:
                state["engine"] = _normalize_engine(val)
            elif key == "WAF_PROFILE" and val:
                state["profile"] = val
            elif key == "BACKEND_HOST" and val:
                state["backend_host"] = val
            elif key == "BACKEND_PORT" and val:
                state["backend_port"] = val
    except Exception:
        pass
    return state


def detect_live_waf_profile(timeout: float = 2.0) -> str | None:
    """Returns the live WAF_PROFILE configured on wb-gateway, or None if unavailable."""
    return detect_live_gateway_state(timeout=timeout).get("profile")


def resolve_profile_for_target(prof, current_profile: str = None) -> str:
    """Preserves C1 (default) or explicit C0 when switching between target profiles."""
    active = (current_profile or detect_live_waf_profile() or os.getenv("WAF_PROFILE", "c1_tuned")).strip().lower()
    if active in ("c0", "c0_baseline"):
        return prof.c0_profile
    return prof.c1_profile


def _configure_gateway_locked(
    engine: str = None,
    profile: str = None,
    backend_host: str = None,
    backend_port: int = None,
) -> tuple:
    # Hydrate unspecified fields from live wb-gateway so partial updates
    # (e.g., target switch or mode switch in a fresh CLI process) never
    # clobber the active engine mode, profile, or upstream backend.
    if any(x is None for x in (engine, profile, backend_host, backend_port)):
        live_state = detect_live_gateway_state()
        for k in ("engine", "profile", "backend_host", "backend_port"):
            if live_state.get(k):
                _ACTIVE_GATEWAY_STATE[k] = live_state[k]

    if engine is not None:
        _ACTIVE_GATEWAY_STATE["engine"] = _normalize_engine(engine)
    if profile is not None:
        _ACTIVE_GATEWAY_STATE["profile"] = profile
    if backend_host is not None:
        _ACTIVE_GATEWAY_STATE["backend_host"] = str(backend_host)
    if backend_port is not None:
        _ACTIVE_GATEWAY_STATE["backend_port"] = str(backend_port)

    target_engine = _ACTIVE_GATEWAY_STATE["engine"]
    target_profile = _ACTIVE_GATEWAY_STATE["profile"]
    target_backend_host = _ACTIVE_GATEWAY_STATE["backend_host"]
    target_backend_port = _ACTIVE_GATEWAY_STATE["backend_port"]

    local_main = os.getenv("WAF_LOCAL_MAIN_CONF")
    local_excl = os.getenv("WAF_LOCAL_EXCLUSIONS_CONF")
    if (local_main and os.path.exists(local_main)) or local_excl:
        if local_main and os.path.exists(local_main) and engine is not None:
            with open(local_main, "r", encoding="utf-8") as fp:
                content = fp.read()
            updated = re.sub(r"^SecRuleEngine\s+\S+", f"SecRuleEngine {target_engine}", content, flags=re.MULTILINE)
            with open(local_main, "w", encoding="utf-8") as fp:
                fp.write(updated)

        if local_excl and profile is not None:
            src_name = _PROFILE_EXCLUSION_FILES.get(target_profile, "exclusions_c0.conf")
            src_path = os.path.join(REPO_DIR, "gateway", "modsec", "rules", src_name)
            excl_content = ""
            if os.path.exists(src_path):
                with open(src_path, "r", encoding="utf-8") as fp:
                    excl_content = fp.read()
            os.makedirs(os.path.dirname(local_excl), exist_ok=True)
            with open(local_excl, "w", encoding="utf-8") as fp:
                fp.write(excl_content.rstrip() + "\n")

        ok, msg = _run_local_reload()
        if ok:
            _persist_gateway_env(engine=target_engine, profile=target_profile)
        return ok, "" if ok else msg

    compose_files = ["-f", "docker-compose.yml"]
    targets_compose = os.path.join(REPO_DIR, "docker", "docker-compose.targets.yml")
    if target_backend_host in ("juiceshop", "wordpress") and os.path.exists(targets_compose):
        compose_files += ["-f", "docker/docker-compose.targets.yml"]

    cmd = [
        "docker",
        "compose",
        *compose_files,
        "up",
        "-d",
        "--force-recreate",
        "--no-deps",
        "waf-gateway",
    ]
    env_overrides = {
        "WAF_RULE_ENGINE": target_engine,
        "WAF_PROFILE": target_profile,
        "BACKEND_HOST": target_backend_host,
        "BACKEND_PORT": target_backend_port,
    }
    try:
        _cleanup_stale_gateway_containers()
        p = _run_docker_cmd(cmd, timeout=30.0, env=env_overrides)
        if p.returncode != 0:
            err = (p.stderr or p.stdout).decode("utf-8", "replace").strip()
            if any(tok in err for tok in ("No such container", "Conflict", f"_{GATEWAY_CONTAINER}")):
                _cleanup_stale_gateway_containers()
                _run_docker_cmd(["docker", "rm", "-f", GATEWAY_CONTAINER], timeout=10.0)
                p = _run_docker_cmd(cmd, timeout=30.0, env=env_overrides)
                if p.returncode != 0:
                    err = (p.stderr or p.stdout).decode("utf-8", "replace").strip()
                    return False, err or f"docker compose exited {p.returncode}"
            else:
                return False, err or f"docker compose exited {p.returncode}"
        _persist_gateway_env(engine=target_engine, profile=target_profile)
        gw_url = os.getenv("GATEWAY_URL", f"http://127.0.0.1:{os.getenv('GATEWAY_PORT', '8080')}")
        wait_gateway_ready(gw_url, timeout=8.0, health_path="/")
        return True, f"Gateway recreated (engine={target_engine}, profile={target_profile}, upstream={target_backend_host}:{target_backend_port})"
    except Exception as e:
        return False, str(e)


def detect_live_waf_mode(gateway_url: str = None) -> tuple:
    """
    Detects the actual running ModSecurity engine mode ('Blocking' or 'DetectionOnly')
    without assuming Docker socket access.
    Returns (mode, source).
    """
    # 1. Authoritative check via container rendered config
    try:
        rc, out, _ = docker_exec(
            GATEWAY_CONTAINER,
            ["grep", "-i", "SecRuleEngine", "/tmp/wafbench-modsec/main.conf"],
            timeout=3.0,
        )
        if rc == 0 and out.strip():
            low = out.lower()
            if "on" in low and "detectiononly" not in low:
                return "Blocking", "docker"
            return "DetectionOnly", "docker"
    except Exception:
        pass

    # 2. Fallback: latest audit event recorded in PostgreSQL event-db
    try:
        rows = telemetry_db._execute(
            "SELECT waf_engine_mode FROM waf_audit_events WHERE waf_engine_mode IS NOT NULL ORDER BY id DESC LIMIT 1;",
            fetch=True,
        )
        if rows:
            raw_mode = str(rows[0].get("waf_engine_mode") or "").lower()
            if raw_mode in ("enabled", "on", "blocking"):
                return "Blocking", "event-db"
            if "detection" in raw_mode:
                return "DetectionOnly", "event-db"
    except Exception:
        pass

    # 3. Fallback: lightweight live XSS canary probe against configured gateway
    gw_url = gateway_url or os.getenv("GATEWAY_URL", f"http://127.0.0.1:{os.getenv('GATEWAY_PORT', '8080')}")
    try:
        r = requests.get(
            f"{gw_url}{CANARY_ENDPOINT}",
            headers={"X-Request-ID": str(uuid.uuid4()), "Host": HOST_HEADER},
            timeout=1.5,
            allow_redirects=False,
        )
        if r.status_code == 403:
            return "Blocking", "canary"
        if r.status_code in (200, 404):
            return "DetectionOnly", "canary"
    except Exception:
        pass

    return "DetectionOnly", "default"


def set_waf_mode(engine: str) -> tuple:
    """Sets SecRuleEngine (DetectionOnly | On) declaratively."""
    return configure_gateway(engine=engine)


def wait_gateway_ready(gateway_url: str, timeout: float = 10.0, health_path: str = "/health") -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            r = requests.get(f"{gateway_url}{health_path}", headers={"Host": HOST_HEADER}, timeout=2.0)
            if r.status_code == 200:
                return True
        except Exception:
            pass
        time.sleep(0.3)
    return False


def mode_canary(gateway_url: str, state: str) -> tuple:
    """
    Sends a known XSS request through the gateway.
    DetectionOnly: must pass (200) and be detected in audit telemetry. Blocking: must get 403.
    """
    cid = str(uuid.uuid4())
    try:
        r = requests.get(
            f"{gateway_url}{CANARY_ENDPOINT}",
            headers={"X-Request-ID": cid, "Host": HOST_HEADER},
            timeout=5.0,
        )
        status = r.status_code
    except Exception as e:
        return False, f"canary request failed: {e}"

    expected = 403 if state == "Blocking" else 200
    if status != expected:
        return False, f"canary got HTTP {status}, expected {expected}"

    ev = find_waf_evidence(cid, timeout=1.5, client_status=status, state=state)
    if not ev["detected"]:
        return False, f"canary not detected in audit telemetry (source: {ev['source']})"
    return True, f"canary HTTP {status}, rules {','.join(ev['matched_rule_ids'])}"


# ---------------------------------------------------------------------------
# WAF evidence & App receipt correlation (Single Source of Truth)
# ---------------------------------------------------------------------------

_LOCAL_AUDIT_CACHE: dict = {}
_LOCAL_AUDIT_OFFSET: int = 0
_LOCAL_AUDIT_INODE = None

_LOCAL_APP_CACHE: set = set()
_LOCAL_APP_OFFSET: int = 0
_LOCAL_APP_INODE = None


def _refresh_local_audit_cache(path: str) -> None:
    global _LOCAL_AUDIT_CACHE, _LOCAL_AUDIT_OFFSET, _LOCAL_AUDIT_INODE
    if not os.path.exists(path):
        return
    st = os.stat(path)
    if _LOCAL_AUDIT_INODE != st.st_ino or st.st_size < _LOCAL_AUDIT_OFFSET:
        _LOCAL_AUDIT_CACHE.clear()
        _LOCAL_AUDIT_OFFSET = 0
        _LOCAL_AUDIT_INODE = st.st_ino
    with open(path, "r", encoding="utf-8", errors="replace") as fp:
        fp.seek(_LOCAL_AUDIT_OFFSET)
        while True:
            pos = fp.tell()
            line = fp.readline()
            if not line:
                break
            if not line.endswith("\n"):
                fp.seek(pos)
                break
            _LOCAL_AUDIT_OFFSET = fp.tell()
            parsed = parse_audit_record(line)
            if parsed and parsed.get("correlation_id"):
                _LOCAL_AUDIT_CACHE[parsed["correlation_id"]] = parsed


def _refresh_local_app_cache(path: str) -> None:
    global _LOCAL_APP_CACHE, _LOCAL_APP_OFFSET, _LOCAL_APP_INODE
    if not os.path.exists(path):
        return
    st = os.stat(path)
    if _LOCAL_APP_INODE != st.st_ino or st.st_size < _LOCAL_APP_OFFSET:
        _LOCAL_APP_CACHE.clear()
        _LOCAL_APP_OFFSET = 0
        _LOCAL_APP_INODE = st.st_ino
    with open(path, "r", encoding="utf-8", errors="replace") as fp:
        fp.seek(_LOCAL_APP_OFFSET)
        while True:
            pos = fp.tell()
            line = fp.readline()
            if not line:
                break
            if not line.endswith("\n"):
                fp.seek(pos)
                break
            _LOCAL_APP_OFFSET = fp.tell()
            s = line.strip()
            if s.startswith("{"):
                try:
                    cid = json.loads(s).get("correlation_id")
                    if cid:
                        _LOCAL_APP_CACHE.add(cid)
                except ValueError:
                    pass


def resolve_audit_source() -> str:
    local_audit = os.getenv("WAF_LOCAL_AUDIT_FILE")
    if local_audit and os.path.exists(local_audit):
        return "local_file"
    return "event_db"


def find_waf_evidence(
    correlation_id: str,
    timeout: float = 0.5,
    source: str = None,
    client_status: int = None,
    is_benign: bool = False,
    state: str = None,
    inbound_threshold: int = None,
    outbound_threshold: int = None,
) -> dict:
    """
    Looks up the ModSecurity audit record for a correlation ID via event-db
    (populated by telemetry/worker.py) or local audit file stream.
    Every WAF request is inspected uniformly without bypassing audit logs.
    """
    source = source or resolve_audit_source()
    if source == "local_file":
        adaptive_timeout = 0.05 if (is_benign and client_status == 200) else min(timeout, 0.25)
        sleep_step = 0.015
    else:
        adaptive_timeout = 0.12 if (is_benign and client_status == 200) else timeout
        sleep_step = 0.03

    start = time.monotonic()
    deadline = start + adaptive_timeout
    audit_status = "expired"
    parsed = None
    local_audit = os.getenv("WAF_LOCAL_AUDIT_FILE")

    while True:
        if source == "local_file":
            if not local_audit or not os.path.isfile(local_audit):
                audit_status = "source_error"
                break
            try:
                _refresh_local_audit_cache(local_audit)
            except OSError:
                audit_status = "source_error"
                break
            parsed = _LOCAL_AUDIT_CACHE.get(correlation_id)
        else:
            try:
                parsed = telemetry_db.fetch_waf_audit_event(correlation_id, strict=True)
            except telemetry_db.AuditSourceError:
                audit_status = "source_error"
                break
        if parsed is not None and parsed.get("correlation_id") != correlation_id:
            audit_status = "source_error"
            parsed = None
            break
        if parsed or time.monotonic() >= deadline:
            break
        time.sleep(sleep_step)

    if not parsed:
        return {
            "found": False,
            "audit_status": audit_status,
            "audit_wait_ms": round((time.monotonic() - start) * 1000, 3),
            "detected": False,
            "matched_rule_ids": [],
            "anomaly_score": None,
            "waf_http_code": None,
            "waf_engine_mode": None,
            "disruptive_action": "none",
            "source": source,
        }

    rule_ids = [str(r) for r in (parsed.get("matched_rule_ids") or [])]
    detected = is_detected(
        parsed,
        inbound_threshold=inbound_threshold,
        outbound_threshold=outbound_threshold,
    )
    return {
        "found": True,
        "audit_status": "matched",
        "audit_wait_ms": round((time.monotonic() - start) * 1000, 3),
        "score_source": parsed.get("score_source"),
        "outbound_score_source": parsed.get("outbound_score_source"),
        "correlation_id": parsed.get("correlation_id"),
        "waf_txn_id": parsed.get("waf_txn_id"),
        "raw_log_ref": parsed.get("raw_log_ref"),
        "interrupt_phase": parsed.get("interrupt_phase"),
        "detected": detected,
        "matched_rule_ids": rule_ids,
        "anomaly_score": parsed.get("inbound_score"),
        "outbound_score": parsed.get("outbound_score"),
        "waf_http_code": parsed.get("waf_http_code"),
        "waf_engine_mode": parsed.get("waf_engine_mode"),
        "disruptive_action": parsed.get("disruptive_action"),
        "root_rule_id": parsed.get("root_rule_id"),
        "root_rule_name": parsed.get("root_rule_name"),
        "waf_matched_variable": parsed.get("waf_matched_variable"),
        "waf_payload_snippet": parsed.get("waf_payload_snippet"),
        "source": source,
    }


def seen_by_app(correlation_id: str, timeout: float = 0.4, client_res: dict = None) -> bool:
    """
    Verifies whether the target vulnerable-app processed this correlation_id,
    using app-signed response headers, app access logs in event-db, local log file,
    or container stdout logs (never by inferring from HTTP 200 status).
    """
    if client_res:
        hdrs = {str(k).lower(): str(v) for k, v in (client_res.get("headers") or {}).items()}
        if hdrs.get("x-wafbench-app") == "vulnerable-app" and hdrs.get("x-request-id") == correlation_id:
            return True

    local_app_log = os.getenv("WAF_LOCAL_APP_LOG_FILE")
    deadline = time.time() + timeout
    while True:
        if local_app_log and os.path.exists(local_app_log):
            _refresh_local_app_cache(local_app_log)
            if correlation_id in _LOCAL_APP_CACHE:
                return True
        elif telemetry_db.has_app_access_event(correlation_id):
            return True
        else:
            lines = docker_logs(APP_CONTAINER, tail=300, timeout=2.0).splitlines()
            for line in lines:
                if correlation_id in line and line.lstrip().startswith("{"):
                    try:
                        if json.loads(line).get("correlation_id") == correlation_id:
                            return True
                    except ValueError:
                        pass
        if time.time() >= deadline:
            return False
        time.sleep(0.05)
