"""Subprocess runner for invoking compiled ctfkit engines safely."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
BIN_DIR = REPO_ROOT / "bin"


class EngineError(RuntimeError):
    """Raised when an external engine binary cannot run or returns invalid output."""


def find_engine_binary(name: str) -> Path:
    """Locate a compiled engine binary under ./bin or on PATH."""
    local_bin = BIN_DIR / name
    if local_bin.is_file():
        return local_bin

    on_path = shutil.which(name)
    if on_path:
        return Path(on_path)

    raise EngineError(
        f"Engine binary '{name}' not found at {local_bin}. "
        f"Build it first with: make build"
    )


def run_engine_json(name: str, args: list[str]) -> dict[str, Any]:
    """Execute a ctfkit engine binary without shell interpolation and parse JSON stdout."""
    binary = find_engine_binary(name)
    cmd = [str(binary), *args]

    proc = subprocess.run(
        cmd,
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )

    if proc.returncode != 0:
        err_msg = proc.stderr.strip() or proc.stdout.strip() or f"exit code {proc.returncode}"
        raise EngineError(f"{name} failed: {err_msg}")

    try:
        return json.loads(proc.stdout)
    except json.JSONDecodeError as exc:
        raise EngineError(f"{name} returned invalid JSON: {exc}") from exc
