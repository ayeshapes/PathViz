"""Tests for run.py's pure helpers (no process is launched)."""
from pathlib import Path

import run


def test_venv_python_layout_per_os(tmp_path: Path) -> None:
    assert run.venv_python(tmp_path, windows=True) == tmp_path / "Scripts" / "python.exe"
    assert run.venv_python(tmp_path, windows=False) == tmp_path / "bin" / "python"


def test_pick_python_falls_back_to_current_interpreter(tmp_path: Path) -> None:
    assert run.pick_python(tmp_path / "missing") == run.sys.executable


def test_pick_python_prefers_existing_venv(tmp_path: Path) -> None:
    py = run.venv_python(tmp_path)
    py.parent.mkdir(parents=True)
    py.touch()
    assert run.pick_python(tmp_path) == str(py)


def test_paths_are_derived_from_the_file_location() -> None:
    assert run.ROOT == Path(run.__file__).resolve().parent
    assert run.APP == run.ROOT / "app.py" and run.REQUIREMENTS.parent == run.ROOT
    assert run.build_command("py") == ["py", str(run.APP)]


def test_main_runs_app_in_project_dir_and_honours_no_browser(monkeypatch) -> None:
    seen = {}
    monkeypatch.setattr(run, "has_flask", lambda python: True)
    monkeypatch.setattr(run.subprocess, "call", lambda cmd, **kw: seen.update(cmd=cmd, **kw) or 0)
    assert run.main(["--no-browser"]) == 0
    assert seen["cwd"] == run.ROOT and seen["env"]["PATHVIZ_OPEN_BROWSER"] == "0"


def test_main_reports_missing_flask(monkeypatch, capsys) -> None:
    monkeypatch.setattr(run, "has_flask", lambda python: False)
    assert run.main([]) == 1 and "--setup" in capsys.readouterr().err
