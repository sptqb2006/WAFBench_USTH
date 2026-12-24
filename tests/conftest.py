"""Keep the G0 regression suite independent of the local benchmark environment."""

import json
from pathlib import Path

import pytest

FIXTURE = Path(__file__).resolve().parents[1] / "qa" / "fixtures" / "session.json"


def pytest_configure(config):
    # Production modules call apply_dotenv_defaults during import.
    patch = pytest.MonkeyPatch()
    patch.setenv("WAFBENCH_ROOT", str(FIXTURE.parent))
    config.add_cleanup(patch.undo)


@pytest.fixture
def rows():
    # Load a fresh copy so tests can vary inputs without changing other cases.
    data = json.loads(FIXTURE.read_text(encoding="utf-8"))
    if data["source"] != "synthetic" or data["schema_version"] != 1:
        raise ValueError("Expected a synthetic v1 session")
    return data["rows"]
