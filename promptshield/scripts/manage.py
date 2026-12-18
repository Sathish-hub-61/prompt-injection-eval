"""Cross-platform entry point used by Makefile and run.ps1."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import venv
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VENV_DIR = ROOT / ".venv"
VENV_PYTHON = (
    VENV_DIR / "Scripts" / "python.exe"
    if os.name == "nt"
    else VENV_DIR / "bin" / "python"
)


def _api_port() -> str:
    """Return a validated loopback API port."""
    raw = os.getenv("PROMPTSHIELD_API_PORT", "8001")
    try:
        port = int(raw)
    except ValueError as exc:
        raise ValueError("PROMPTSHIELD_API_PORT must be an integer") from exc
    if not 1 <= port <= 65_535:
        raise ValueError("PROMPTSHIELD_API_PORT must be between 1 and 65535")
    return str(port)


def run(command: list[str], *, env: dict[str, str] | None = None) -> int:
    """Run a child process from the project root and return its exit code."""
    return subprocess.call(command, cwd=ROOT, env=env)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "task",
        choices=("setup", "train", "api", "dashboard", "eval", "test"),
    )
    args = parser.parse_args()

    if args.task == "setup":
        if not VENV_PYTHON.exists():
            venv.EnvBuilder(with_pip=True).create(VENV_DIR)
        return run(
            [
                str(VENV_PYTHON),
                "-m",
                "pip",
                "install",
                "-r",
                str(ROOT / "requirements.txt"),
            ]
        )

    if not VENV_PYTHON.exists():
        print("Run `make setup` (or `.\run.ps1 setup`) first.", file=sys.stderr)
        return 2

    commands = {
        "train": ["-m", "ml.train"],
        "api": [
            "-m",
            "uvicorn",
            "app.main:app",
            "--host",
            "127.0.0.1",
            "--port",
            _api_port(),
        ],
        "dashboard": [
            "-m",
            "streamlit",
            "run",
            "dashboard/app.py",
            "--server.address",
            "127.0.0.1",
            "--server.port",
            "8501",
        ],
        "eval": ["-m", "redteam.run_eval"],
        "test": ["-m", "pytest", "-q"],
    }
    env = os.environ.copy()
    env["PYTHONPATH"] = str(ROOT)
    return run([str(VENV_PYTHON), *commands[args.task]], env=env)


if __name__ == "__main__":
    raise SystemExit(main())
