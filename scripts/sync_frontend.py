"""Keep the Vercel copy of the front end identical to the Flask one.

``static/`` is what Flask serves; ``vercel/public/`` is what Vercel serves. They must not
drift, so ``static/`` is the single source of truth and this script copies it over.

Design decisions
----------------
* Copies **bytes** (``shutil.copyfile``), never text, so CRLF/LF and encoding are preserved
  exactly and ``tests/test_frontend_sync.py`` can assert byte equality.
* Syncs ``index.html`` and the whole ``static/vendor/`` folder (the vendored d3 / Chart.js the
  page loads from ``/static/vendor/``); the destination keeps the same ``static/vendor`` path
  so the same URLs work on both servers.
* Only files that differ are written. ``--check`` writes nothing and exits 1 if anything
  differs (for CI / pre-commit). Files that exist only in the destination vendor folder are
  reported, never deleted.

Usage: ``python scripts/sync_frontend.py [--check]``
"""
from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAGE = Path("index.html")
VENDOR = Path("static") / "vendor"


def pairs(root: Path = ROOT) -> list[tuple[Path, Path]]:
    """``(source, destination)`` for every file that must be identical."""
    out = [(root / "static" / PAGE, root / "vercel" / "public" / PAGE)]
    src = root / "static" / "vendor"
    if src.is_dir():
        out += [(f, root / "vercel" / "public" / VENDOR / f.name)
                for f in sorted(src.iterdir()) if f.is_file()]
    return out


def differs(src: Path, dst: Path) -> bool:
    """True when ``dst`` is missing or its bytes differ from ``src``."""
    return not dst.is_file() or src.read_bytes() != dst.read_bytes()


def sync(root: Path = ROOT, check: bool = False) -> list[Path]:
    """Copy what differs (nothing when ``check``); return the destinations that differed."""
    changed = [dst for src, dst in pairs(root) if differs(src, dst)]
    if not check:
        for src, dst in pairs(root):
            if dst in changed:
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)
    return changed


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="only report; exit 1 if out of sync")
    args = ap.parse_args(argv)
    changed = sync(check=args.check)
    for p in changed:
        print(("differs: " if args.check else "updated: ") + str(p.relative_to(ROOT)))
    if not changed:
        print("already in sync")
    return 1 if (args.check and changed) else 0


if __name__ == "__main__":
    sys.exit(main())
