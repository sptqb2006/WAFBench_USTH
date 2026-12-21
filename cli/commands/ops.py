"""Cross-platform operational subcommands for WAFBench: init, reset, and doctor."""

import argparse
import importlib.util
import os
from pathlib import Path
import re
import secrets
import shutil
import stat
import subprocess
import sys
from typing import List, Tuple
import uuid

REPO_ROOT = Path(__file__).resolve().parents[2]

SKIP_DIRS = frozenset({
    ".git",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    "results",
})

TEXT_SUFFIXES = frozenset({
    ".sh",
    ".py",
    ".conf",
    ".template",
    ".js",
    ".php",
    ".sql",
    ".tcss",
    ".css",
    ".yml",
    ".yaml",
    ".toml",
})

TEXT_EXACT_NAMES = frozenset({
    "wafbench",
    "Makefile",
    "Dockerfile",
    ".gitattributes",
    ".env.example",
    "requirements.txt",
})

REQUIRED_PACKAGES = ("requests", "psycopg2", "rich", "textual", "pandas")


def iter_candidate_text_files(root: Path) -> List[Path]:
    found: List[Path] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        base = Path(dirpath)
        for fname in filenames:
            p = base / fname
            if fname in TEXT_EXACT_NAMES or p.suffix.lower() in TEXT_SUFFIXES or fname.endswith(".Dockerfile"):
                if p.is_file() and not p.is_symlink():
                    found.append(p)
    return sorted(found)


def find_crlf_files(root: Path) -> List[Path]:
    hits: List[Path] = []
    for p in iter_candidate_text_files(root):
        try:
            data = p.read_bytes()
        except OSError:
            continue
        if b"\r\n" in data:
            hits.append(p)
    return hits


def strip_crlf_file(path: Path) -> bool:
    data = path.read_bytes()
    if b"\r\n" not in data and b"\r" not in data:
        return False
    normalized = data.replace(b"\r\n", b"\n")
    path.write_bytes(normalized)
    return True


def expected_executables(root: Path) -> List[Path]:
    candidates: List[Path] = [
        root / "wafbench",
        root / "gateway" / "entrypoint-wafbench.sh",
    ]
    return [p for p in candidates if p.is_file() and not p.is_symlink()]


def ensure_executable(path: Path) -> bool:
    try:
        mode = path.stat().st_mode
        new_mode = mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH
        if mode != new_mode:
            path.chmod(new_mode)
            return True
    except (OSError, NotImplementedError):
        return False
    return False


def _read_dotenv_keys(env_path: Path) -> dict:
    values = {}
    if not env_path.is_file():
        return values
    for raw in env_path.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        values[k.strip()] = v.strip().strip('"').strip("'")
    return values


def _check_docker() -> Tuple[str, str]:
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return "WARN", "docker CLI not found in PATH"
    try:
        p = subprocess.run(
            [docker_bin, "compose", "version"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        compose_info = (p.stdout or p.stderr).strip().splitlines()[0] if (p.stdout or p.stderr).strip() else "unknown"
        if p.returncode != 0:
            return "WARN", f"docker compose unavailable ({compose_info})"
    except Exception as exc:
        return "WARN", f"docker compose check failed: {exc}"

    try:
        ps = subprocess.run(
            [docker_bin, "ps", "-q"],
            capture_output=True,
            text=True,
            timeout=5,
        )
        if ps.returncode == 0:
            return "OK", f"{compose_info} | docker socket accessible"
        stderr = (ps.stderr or "").lower()
        if "permission denied" in stderr:
            return "WARN", f"{compose_info} | docker socket requires sudo (or add user to docker group)"
        return "WARN", f"{compose_info} | daemon unreachable: {(ps.stderr or '').strip()}"
    except Exception as exc:
        return "WARN", f"{compose_info} | daemon check failed: {exc}"


def run_init_env(root: Path = REPO_ROOT) -> int:
    """Initialize or repair the private local .env file safely across platforms."""
    path = root / ".env"
    if path.is_symlink():
        print("Refusing to edit a symlink", file=sys.stderr)
        return 1
    if hasattr(os, "umask"):
        os.umask(0o077)
    if not path.exists():
        example_path = root / ".env.example"
        if not example_path.is_file():
            print(f"Missing template: {example_path}", file=sys.stderr)
            return 1
        lines = example_path.read_text(encoding="utf-8-sig").splitlines()
        with path.open("x", encoding="utf-8", newline="\n") as f:
            for line in lines:
                line = line.rstrip("\r")
                key = line.partition("=")[0]
                if key in {"APP_DB_PASSWORD", "EVENT_DB_PASSWORD", "RESET_AUTH_TOKEN"}:
                    line = key + "=" + secrets.token_hex(32)
                print(line, file=f)
    else:
        lines = [ln.rstrip("\r") for ln in path.read_text(encoding="utf-8-sig").splitlines()]
        hits = [i for i, line in enumerate(lines) if line.partition("=")[0].strip() == "RESET_AUTH_TOKEN"]
        if len(hits) > 1:
            print("Duplicate RESET_AUTH_TOKEN in .env", file=sys.stderr)
            return 1
        if not hits:
            with path.open("a", encoding="utf-8", newline="\n") as f:
                print("\nRESET_AUTH_TOKEN=" + secrets.token_hex(32), file=f)
        elif not lines[hits[0]].partition("=")[2].strip():
            lines[hits[0]] = "RESET_AUTH_TOKEN=" + secrets.token_hex(32)
            path.write_text("\n".join(lines) + "\n", encoding="utf-8", newline="\n")
    try:
        path.chmod(0o600)
    except (OSError, NotImplementedError):
        pass
    print(f"[OK] Local .env ready: {path}")
    return 0


def run_reset_fixture(root: Path = REPO_ROOT) -> int:
    """Explicit reset of the local laboratory fixture only."""
    try:
        import requests
    except ImportError:
        print("Missing dependency 'requests' (run: pip install -r requirements.txt)", file=sys.stderr)
        return 1

    root_str = str(root)
    if root_str not in sys.path:
        sys.path.insert(0, root_str)
    from telemetry.env_loader import apply_dotenv_defaults

    apply_dotenv_defaults()
    token = os.getenv("RESET_AUTH_TOKEN", "").strip()
    if not token:
        print("Missing RESET_AUTH_TOKEN in .env (run: ./wafbench init)", file=sys.stderr)
        return 1

    port = int(os.getenv("DIRECT_APP_PORT", "8001"))
    session = requests.Session()
    session.trust_env = False
    try:
        response = session.post(
            f"http://127.0.0.1:{port}/health/reset",
            headers={
                "X-Reset-Token": token,
                "X-Request-ID": str(uuid.uuid4()),
            },
            timeout=5,
            allow_redirects=False,
        )
    except Exception as exc:
        print(f"Local fixture reset failed: {exc}", file=sys.stderr)
        return 1

    if response.status_code != 200 or response.json().get("success") is not True:
        print("Local fixture reset failed", file=sys.stderr)
        return 1
    print("Local fixture reset acknowledged")
    return 0


def run_doctor(root: Path = REPO_ROOT, fix: bool = False) -> int:
    errors = 0
    warnings = 0

    def report(level: str, label: str, detail: str) -> None:
        nonlocal errors, warnings
        if level == "FAIL":
            errors += 1
        elif level == "WARN":
            warnings += 1
        print(f"[{level:<4}] {label:<24} {detail}")

    print("=" * 72)
    print("WAFBench Cross-Platform Environment Doctor")
    print("=" * 72)

    # 1. Python version
    ver = sys.version_info
    if (ver.major, ver.minor) >= (3, 10):
        report("OK", "Python Version", f"{ver.major}.{ver.minor}.{ver.micro} ({sys.executable})")
    else:
        report("FAIL", "Python Version", f"{ver.major}.{ver.minor}.{ver.micro} (requires >= 3.10)")

    # 2. Required Python packages
    missing_pkgs = [pkg for pkg in REQUIRED_PACKAGES if importlib.util.find_spec(pkg) is None]
    if not missing_pkgs:
        report("OK", "Python Packages", ", ".join(REQUIRED_PACKAGES))
    else:
        report(
            "FAIL",
            "Python Packages",
            f"Missing: {', '.join(missing_pkgs)} (run: pip install -r requirements.txt)",
        )

    # 3. WSL NTFS mount warning
    resolved_str = str(root.resolve())
    if os.name == "posix" and re.match(r"^/mnt/[a-zA-Z]/", resolved_str):
        report(
            "WARN",
            "Filesystem Location",
            f"{resolved_str} is on Windows NTFS mount; clone inside Linux home (~/) for reliable chmod/LF and faster Docker builds",
        )
    else:
        report("OK", "Filesystem Location", resolved_str)

    # 4. Gitattributes presence
    gitattr = root / ".gitattributes"
    if gitattr.is_file() and "eol=lf" in gitattr.read_text(encoding="utf-8", errors="ignore"):
        report("OK", ".gitattributes", "LF normalization active")
    else:
        report("FAIL", ".gitattributes", "Missing or does not enforce eol=lf")

    # 5. CRLF scan / repair
    crlf_files = find_crlf_files(root)
    if not crlf_files:
        report("OK", "Line Endings (LF)", "Zero CRLF issues detected")
    elif fix:
        fixed_count = 0
        for p in crlf_files:
            if strip_crlf_file(p):
                fixed_count += 1
        report("OK", "Line Endings (LF)", f"Repaired {fixed_count} file(s) from CRLF to LF")
    else:
        sample = ", ".join(str(p.relative_to(root)) for p in crlf_files[:5])
        suffix = f" (+{len(crlf_files) - 5} more)" if len(crlf_files) > 5 else ""
        report(
            "FAIL",
            "Line Endings (LF)",
            f"Found CRLF in {len(crlf_files)} file(s): {sample}{suffix} (run: ./wafbench doctor --fix)",
        )

    # 6. Executable bits on POSIX
    if os.name == "posix":
        non_exec = [p for p in expected_executables(root) if not os.access(p, os.X_OK)]
        if not non_exec:
            report("OK", "Executable Modes", "All launchers and shell scripts are +x")
        elif fix:
            repaired = sum(1 for p in non_exec if ensure_executable(p))
            still_bad = [p for p in expected_executables(root) if not os.access(p, os.X_OK)]
            if still_bad:
                report(
                    "WARN",
                    "Executable Modes",
                    f"Could not chmod +x {len(still_bad)} file(s) (common on /mnt/c NTFS); move repo to ~/ inside WSL",
                )
            else:
                report("OK", "Executable Modes", f"Restored +x on {repaired} file(s)")
        else:
            sample = ", ".join(str(p.relative_to(root)) for p in non_exec)
            report(
                "WARN",
                "Executable Modes",
                f"Not executable: {sample} (run: ./wafbench doctor --fix)",
            )

    # 7. .env & RESET_AUTH_TOKEN
    env_file = root / ".env"
    if not env_file.is_file():
        report("WARN", "Local .env", "Missing .env (run: ./wafbench init)")
    else:
        env_vals = _read_dotenv_keys(env_file)
        if env_vals.get("RESET_AUTH_TOKEN"):
            report("OK", "Local .env", "Present with RESET_AUTH_TOKEN configured")
        else:
            report("WARN", "Local .env", "RESET_AUTH_TOKEN is empty (run: ./wafbench init)")

    # 8. Docker CLI & socket (non-fatal warning when sudo required)
    d_level, d_msg = _check_docker()
    report(d_level, "Docker / Compose", d_msg)

    print("-" * 72)
    print(f"Summary: {errors} error(s), {warnings} warning(s)")
    if errors > 0:
        print("Result: ACTION REQUIRED (see [FAIL] items above)")
        return 1
    print("Result: READY")
    return 0


def register(subparsers: argparse._SubParsersAction) -> None:
    doctor_parser = subparsers.add_parser(
        "doctor",
        help="Verify LF line endings, Python packages, .env, executable bits, and Docker",
    )
    doctor_parser.add_argument(
        "--fix",
        action="store_true",
        help="Strip CRLF line endings and restore executable modes",
    )
    subparsers.add_parser(
        "init",
        help="Initialize or repair the private local .env file safely",
    )
    subparsers.add_parser(
        "reset",
        help="Trigger local application fixture reset (POST 127.0.0.1:8001/health/reset)",
    )
