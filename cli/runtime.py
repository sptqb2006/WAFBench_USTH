"""Select a local interpreter once. Keep init/help/doctor usable before installation."""

from importlib import metadata, util
import os
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parents[1]
MODULES = {"psycopg2-binary": "psycopg2", "pillow": "PIL"}


def runtime_info():
    if os.getenv("WAFBENCH_IN_DOCKER") == "1":
        return "docker", "CLI image, host virtual environments disabled"
    mode = "venv" if sys.prefix != sys.base_prefix else "system"
    if os.getenv("WAFBENCH_NO_VENV_REEXEC") == "1":
        return mode, "current interpreter explicitly requested"
    if Path(sys.prefix).resolve() == (ROOT / ".venv").resolve():
        return mode, "project .venv takes precedence over PATH"
    return mode, "current interpreter, no executable project .venv"


def project_python(root):
    for relative in ("bin/python", "bin/python3", "Scripts/python.exe"):
        path = root / ".venv" / relative
        if path.is_file() and os.access(path, os.X_OK):
            return path
    return None


def select_runtime(args):
    docker = os.getenv("WAFBENCH_IN_DOCKER") == "1"
    if "--docker" in args:
        if docker:
            raise SystemExit("Already running inside the CLI image. Omit --docker.")
        executable = shutil.which("docker")
        if not executable or not (ROOT / "docker-compose.yml").is_file():
            raise SystemExit("--docker needs Docker Compose and the WAFBench source checkout.")
        cmd = [executable, "compose", "-f", str(ROOT / "docker-compose.yml")]
        overlay = ROOT / "docker" / "docker-compose.targets.yml"
        if overlay.is_file():
            cmd.extend(["-f", str(overlay)])
        cmd.extend(["--profile", "cli", "run", "--rm", "--no-deps"])
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            cmd.append("-T")
        if [a for a in args if a != "--docker"] == ["init"] and hasattr(os, "getuid"):
            cmd.extend(["--user", f"{os.getuid()}:{os.getgid()}"])
        cmd += ["wafbench-cli", *(a for a in args if a != "--docker")]
        os.execve(executable, cmd, dict(os.environ, HOST_PWD=str(ROOT)))
        return
    if docker or os.getenv("WAFBENCH_NO_VENV_REEXEC") == "1":
        return
    launcher = ROOT / "wafbench"
    if not launcher.is_file() or Path(sys.prefix).resolve() == (ROOT / ".venv").resolve():
        return
    python = project_python(ROOT)
    if python and os.getenv("_WAFBENCH_REEXEC") != str(ROOT):
        # A venv python is often a symlink to the system python. Compare prefixes instead.
        os.execve(str(python), [str(python), str(launcher), *args],
                  dict(os.environ, _WAFBENCH_REEXEC=str(ROOT)))


def requirements():
    source = ROOT / "requirements.txt"
    if source.is_file() and (ROOT / "wafbench").is_file():
        return [line.strip() for line in source.read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.lstrip().startswith("#")]
    return metadata.requires("wafbench") or []


def package_checks():
    """Return a diagnostic for every required CLI distribution, even when metadata is absent."""
    try:
        from packaging.requirements import InvalidRequirement, Requirement
        from packaging.version import InvalidVersion
    except ImportError:
        return [(False, "packaging is missing, cannot check dependency versions")]
    checks = []
    try:
        for line in requirements():
            req = Requirement(line)
            if req.marker and not req.marker.evaluate({"extra": "cli"}):
                continue
            name = req.name.lower()
            module = MODULES.get(name, name)
            try:
                installed = metadata.version(name)
            except metadata.PackageNotFoundError:
                checks.append((False, f"{name} missing, required {req.specifier}"))
                continue
            available = util.find_spec(module) is not None
            ok = available and req.specifier.contains(installed)
            extra = "" if available else f", module {module} missing"
            checks.append((ok, f"{name} {installed} (required {req.specifier}){extra}"))
    except (InvalidRequirement, InvalidVersion, OSError, metadata.PackageNotFoundError) as exc:
        checks.append((False, f"Cannot verify CLI requirements: {exc}"))
    return checks or [(False, "No CLI dependency declarations found")]


def require_runtime():
    errors = [msg for ok, msg in package_checks() if not ok]
    if sys.version_info < (3, 10):
        errors.insert(0, "Python >=3.10 required")
    if errors:
        raise SystemExit("Unsupported WAFBench environment:\n  " + "\n  ".join(errors) +
                         "\nRun ./wafbench doctor, install requirements.txt in .venv or use ./wafbench --docker.")
