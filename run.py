#!/usr/bin/env python3
"""Cross-platform launcher for PathViz (Windows, macOS, Linux).

Usage::

    python run.py              # start the web app
    python run.py --setup      # create .venv, install requirements.txt, then start
    python run.py --no-browser # start without opening a browser tab

Design decisions: it is a Python script rather than ``.bat``/``.sh`` so one file
works everywhere; every path is derived from this file's location, so the project
can live in any folder and be started from any working directory; and it prefers
``.venv`` when present so users don't have to activate anything.
"""
from __future__ import annotations

import argparse
import os
import subprocess
import sys
import venv
from pathlib import Path
from typing import Sequence

ROOT: Path = Path(__file__).resolve().parent
VENV_DIR: Path = ROOT / ".venv"
REQUIREMENTS: Path = ROOT / "requirements.txt"
APP: Path = ROOT / "app.py"
MIN_PYTHON: tuple[int, int] = (3, 11)


def venv_python(venv_dir: Path = VENV_DIR, windows: bool | None = None) -> Path:
    """Return the interpreter path inside ``venv_dir`` for the given OS.

    ``windows`` defaults to the current OS; it is a parameter so both layouts
    can be unit-tested on any machine.
    """
    is_windows = (os.name == "nt") if windows is None else windows
    return venv_dir / ("Scripts/python.exe" if is_windows else "bin/python")


def pick_python(venv_dir: Path = VENV_DIR) -> str:
    """Use the project's virtualenv if it exists, else the running interpreter."""
    candidate = venv_python(venv_dir)
    return str(candidate) if candidate.exists() else sys.executable


def build_command(python: str, app: Path = APP) -> list[str]:
    """Command line that starts the Flask app with ``python``."""
    return [python, str(app)]


def setup(venv_dir: Path = VENV_DIR, requirements: Path = REQUIREMENTS) -> str:
    """Create ``venv_dir`` (if missing) and install ``requirements``; return its python."""
    if not venv_python(venv_dir).exists():
        print(f"Creating virtual environment in {venv_dir} ...")
        venv.EnvBuilder(with_pip=True).create(venv_dir)
    python = str(venv_python(venv_dir))
    subprocess.check_call([python, "-m", "pip", "install", "-r", str(requirements)])
    return python


def has_flask(python: str) -> bool:
    """True if ``python`` can import Flask (cheap pre-flight check)."""
    return subprocess.call([python, "-c", "import flask"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) == 0


def main(argv: Sequence[str] | None = None) -> int:
    """Entry point; returns a process exit code."""
    parser = argparse.ArgumentParser(description="Start PathViz.")
    parser.add_argument("--setup", action="store_true",
                        help="create .venv and install requirements.txt first")
    parser.add_argument("--no-browser", action="store_true",
                        help="do not open a browser tab on start")
    args = parser.parse_args(argv)

    if sys.version_info < MIN_PYTHON:
        print(f"PathViz needs Python {MIN_PYTHON[0]}.{MIN_PYTHON[1]}+, "
              f"found {sys.version_info.major}.{sys.version_info.minor}.", file=sys.stderr)
        return 1

    python = setup() if args.setup else pick_python()
    if not has_flask(python):
        print("Flask is not installed for this interpreter. Run: python run.py --setup",
              file=sys.stderr)
        return 1

    env = os.environ.copy()
    if args.no_browser:
        env["PATHVIZ_OPEN_BROWSER"] = "0"
    try:
        return subprocess.call(build_command(python), cwd=ROOT, env=env)
    except KeyboardInterrupt:
        return 0


if __name__ == "__main__":
    sys.exit(main())
