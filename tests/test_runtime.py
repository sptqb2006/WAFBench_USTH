"""G1 runtime checks. No daemon or live service is needed."""

import os
from pathlib import Path
import sys

from packaging.requirements import Requirement
import pytest

from cli import runtime
from cli.readiness import SERVICES, compose_health


@pytest.mark.parametrize("version,expected", [
    ("0.85.1", False), ("0.85.2", True), ("0.89.1", True), ("1.0", False), ("8.2.8", False),
])
def test_textual_contract(monkeypatch, version, expected):
    monkeypatch.setattr(runtime, "requirements", lambda: ["textual>=0.85.2,<1.0"])
    monkeypatch.setattr(runtime.metadata, "version", lambda _: version)
    assert runtime.package_checks()[0][0] is expected


def test_missing_metadata_does_not_report_ready(monkeypatch):
    def absent(name):
        raise runtime.metadata.PackageNotFoundError(name)
    monkeypatch.setattr(runtime.metadata, "version", absent)
    monkeypatch.setattr(runtime, "requirements", lambda: ["textual>=0.85.2,<1.0"])
    with pytest.raises(SystemExit, match="textual missing"):
        runtime.require_runtime()


def test_module_without_files_is_not_ready(monkeypatch):
    monkeypatch.setattr(runtime, "requirements", lambda: ["textual>=0.85.2,<1.0"])
    monkeypatch.setattr(runtime.metadata, "version", lambda _: "0.89.1")
    monkeypatch.setattr(runtime.util, "find_spec", lambda _: None)
    assert runtime.package_checks()[0][0] is False


def test_lock_matches_python_contract():
    lines = (runtime.ROOT / "docker/cli.constraints.txt").read_text().splitlines()
    pins = dict(line.lower().split("==") for line in lines if line and not line.startswith("#"))
    for line in runtime.requirements():
        req = Requirement(line)
        assert pins[req.name.lower()] in req.specifier


@pytest.mark.skipif(sys.version_info < (3, 11), reason="tomllib is in Python 3.11+")
def test_cli_ranges_match_project_metadata():
    import tomllib

    project = tomllib.loads((runtime.ROOT / "pyproject.toml").read_text())["project"]
    expected = project["dependencies"] + project["optional-dependencies"]["cli"]
    assert set(map(Requirement, runtime.requirements())) == set(map(Requirement, expected))


def test_venv_symlink_to_same_interpreter_is_selected(monkeypatch, tmp_path):
    root = tmp_path / "source checkout"
    python = root / ".venv/bin/python"
    python.parent.mkdir(parents=True)
    (root / "wafbench").touch()
    try:
        python.symlink_to(sys.executable)
    except OSError:
        pytest.skip("symlinks not permitted")
    monkeypatch.setattr(runtime, "ROOT", root)
    for key in ("WAFBENCH_NO_VENV_REEXEC", "WAFBENCH_IN_DOCKER", "_WAFBENCH_REEXEC"):
        monkeypatch.delenv(key, raising=False)
    calls = []
    monkeypatch.setattr(os, "execve", lambda *args: calls.append(args))
    runtime.select_runtime(["--tui"])
    assert calls[0][1] == [str(python), str(root / "wafbench"), "--tui"]
    monkeypatch.setattr(sys, "prefix", str(root / ".venv"))
    runtime.select_runtime(["--tui"])
    assert len(calls) == 1


def test_docker_does_not_reenter_host(monkeypatch):
    monkeypatch.setenv("WAFBENCH_IN_DOCKER", "1")
    monkeypatch.setattr(os, "execve", lambda *_: pytest.fail("nested launch"))
    runtime.select_runtime(["doctor"])
    assert runtime.runtime_info()[0] == "docker"
    with pytest.raises(SystemExit, match="Already running"):
        runtime.select_runtime(["--docker"])


def test_explicit_docker_preserves_arguments(monkeypatch):
    monkeypatch.delenv("WAFBENCH_IN_DOCKER", raising=False)
    monkeypatch.setattr(runtime.shutil, "which", lambda _: "/test/docker")
    calls = []
    monkeypatch.setattr(os, "execve", lambda *args: calls.append(args))
    runtime.select_runtime(["--docker", "doctor"])
    _, args, env = calls[0]
    assert args[-2:] == ["wafbench-cli", "doctor"]
    assert "--docker" not in args and "--no-deps" in args
    assert Path(env["HOST_PWD"]) == runtime.ROOT


@pytest.mark.parametrize("state,expected", [
    ("Up 2 seconds (health: starting)", False),
    ("Up 4 minutes (unhealthy)", False),
    ("Up 10 seconds", False),
    ("Up 2 minutes (healthy)", True),
])
def test_running_does_not_imply_healthy(state, expected):
    data = f"wb-app\t{state}\tvulnerable-app\tprimary"
    ready = compose_health(data)
    assert ready["wb-app"] is expected
    assert len(ready) == len(SERVICES) == 7
    assert not ready["wb-app-db"]


def test_parallel_stacks_are_not_combined():
    rows = ("wb-dashboard\tUp 2 days (healthy)\tdashboard\tprimary\n"
            "test-dashboard\tUp 2 seconds (health: starting)\tdashboard\tisolated")
    assert compose_health(rows)["wb-dashboard"]
    assert not compose_health(rows, "isolated")["wb-dashboard"]
    assert not any(compose_health(rows, "absent").values())
