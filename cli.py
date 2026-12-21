#!/usr/bin/env python3
"""Backwards-compatible entrypoint shim for WAFBench CLI (auto-detects local .venv)."""

import importlib.util
import os
import sys

_ROOT = os.path.dirname(os.path.abspath(__file__))


def _maybe_reexec_venv() -> None:
    if os.environ.get("WAFBENCH_NO_VENV_REEXEC") == "1":
        return
    if importlib.util.find_spec("textual") is not None and importlib.util.find_spec("rich") is not None:
        return
    candidates = [
        os.path.join(_ROOT, ".venv", "bin", "python"),
        os.path.join(_ROOT, ".venv", "bin", "python3"),
        os.path.join(os.path.dirname(_ROOT), ".venv", "bin", "python"),
        os.path.join(_ROOT, ".venv", "Scripts", "python.exe"),
    ]
    current = os.path.realpath(sys.executable)
    for py in candidates:
        if os.path.isfile(py) and os.path.realpath(py) != current:
            env = dict(os.environ, WAFBENCH_NO_VENV_REEXEC="1")
            os.execve(py, [py, os.path.abspath(__file__), *sys.argv[1:]], env)


_maybe_reexec_venv()

if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from cli.main import main

if __name__ == "__main__":
    main()
