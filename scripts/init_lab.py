"""Initialize the private local .env file safely across Linux, WSL2, macOS, and Windows."""
import os
import secrets
from pathlib import Path

root = Path(__file__).resolve().parents[1]
path = root / ".env"
if path.is_symlink():
    raise SystemExit("Refusing to edit a symlink")
if hasattr(os, "umask"):
    os.umask(0o077)
if not path.exists():
    lines = (root / ".env.example").read_text(encoding="utf-8-sig").splitlines()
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
        raise SystemExit("Duplicate RESET_AUTH_TOKEN")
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
