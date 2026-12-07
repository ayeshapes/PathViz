"""The Flask and Vercel copies of the front end stay identical; vendored scripts are served locally."""
from __future__ import annotations

import importlib.util
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


def _load_script():
    spec = importlib.util.spec_from_file_location("sync_frontend", ROOT / "scripts" / "sync_frontend.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


sync_frontend = _load_script()


def test_index_html_is_byte_identical_in_both_places() -> None:
    assert (ROOT / "static/index.html").read_bytes() == (ROOT / "vercel/public/index.html").read_bytes()


def test_vendor_files_are_byte_identical_in_both_places() -> None:
    src = sorted(p.name for p in (ROOT / "static/vendor").iterdir())
    assert {"d3.min.js", "chart.umd.js"} <= set(src)
    for name in src:
        assert (ROOT / "static/vendor" / name).read_bytes() == (ROOT / "vercel/public/static/vendor" / name).read_bytes()


def test_the_repo_is_in_sync_according_to_the_script() -> None:
    assert sync_frontend.sync(ROOT, check=True) == []
    assert sync_frontend.main(["--check"]) == 0


def _tree(root: Path) -> None:
    (root / "static/vendor").mkdir(parents=True)
    (root / "static/index.html").write_bytes(b"<p>a</p>\r\n")          # CRLF must survive
    (root / "static/vendor/x.js").write_bytes(b"x")
    (root / "vercel/public").mkdir(parents=True)
    (root / "vercel/public/index.html").write_bytes(b"old")


def test_sync_copies_bytes_creates_folders_and_reports_changes(tmp_path: Path) -> None:
    _tree(tmp_path)
    changed = sync_frontend.sync(tmp_path, check=True)
    assert len(changed) == 2 and (tmp_path / "vercel/public/index.html").read_bytes() == b"old"   # check writes nothing
    sync_frontend.sync(tmp_path)
    assert (tmp_path / "vercel/public/index.html").read_bytes() == b"<p>a</p>\r\n"
    assert (tmp_path / "vercel/public/static/vendor/x.js").read_bytes() == b"x"
    assert sync_frontend.sync(tmp_path) == []                           # second run: nothing to do


def test_page_loads_d3_and_chartjs_from_the_vendor_folder_not_a_cdn() -> None:
    html = (ROOT / "static/index.html").read_text(encoding="utf-8")
    srcs = re.findall(r'<script src="([^"]+)"', html)
    assert srcs == ["/static/vendor/d3.min.js", "/static/vendor/chart.umd.js"]
    assert "cdnjs" not in html and "https://" not in " ".join(srcs)
    for s in srcs:    # the same URL must exist under Flask's static folder and Vercel's public folder
        assert (ROOT / "static" / s.removeprefix("/static/")).is_file()
        assert (ROOT / "vercel/public" / s.lstrip("/")).is_file()


def test_flask_serves_the_vendored_scripts(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import app as app_module
    from storage import db as store
    monkeypatch.setattr(store, "DB", str(tmp_path / "t.db"))
    client = app_module.app.test_client()
    for name, marker in (("d3.min.js", b"d3js.org v7.9.0"), ("chart.umd.js", b"Chart.js v4.4.1")):
        r = client.get(f"/static/vendor/{name}")
        assert r.status_code == 200 and marker in r.data
        assert r.data == (ROOT / "static/vendor" / name).read_bytes()
        r.close()


def test_legacy_loop_reads_hops_from_the_run_dict() -> None:
    src = (ROOT / "legacy/main.py").read_text(encoding="utf-8")
    assert "prev[-1]['hops']" in src and "prev[-1][1]" not in src.split('"""')[2]
    assert "Known bug" not in src
    compile(src, "legacy/main.py", "exec")
