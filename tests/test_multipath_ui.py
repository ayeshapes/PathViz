"""Multipath Explorer in a real browser against the real app on a simulated network.

Optional: skipped unless Playwright (``pip install playwright``) and Chromium, Chrome or Edge are installed.
"""
from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

import pytest

import app as app_module
from storage import db as store
from tests.test_multipath import A, B, C, D, DEST, diamond, net  # noqa: F401  (net is a fixture)

sync_api = pytest.importorskip("playwright.sync_api")


@pytest.fixture(scope="module")
def browser():
    with sync_api.sync_playwright() as p:
        for options in ({}, {"channel": "chrome"}, {"channel": "msedge"}):      # Playwright's own, else an installed one
            try:
                b = p.chromium.launch(**options)
                break
            except sync_api.Error:
                continue
        else:
            pytest.skip("no Chromium, Chrome or Edge found")
        yield b
        b.close()


@pytest.fixture()
def page(browser, net, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):  # noqa: F811
    from werkzeug.serving import make_server
    net(diamond)
    monkeypatch.setattr(store, "DB", str(tmp_path / "ui.db"))
    monkeypatch.setattr(app_module, "experiments", app_module.JobRegistry(1, 300))
    server = make_server("127.0.0.1", 0, app_module.app, threaded=True)
    server.daemon_threads = False           # so server_close() waits: a late request must not meet the real database
    threading.Thread(target=server.serve_forever, daemon=True).start()
    pg = browser.new_page(viewport={"width": 1280, "height": 900})
    errors: list[str] = []
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.goto(f"http://127.0.0.1:{server.server_port}/")
    pg.wait_for_selector("#mp-hist .empty")
    yield pg
    pg.close()
    server.shutdown()
    server.server_close()
    assert errors == []


def discover(page: Any, flows: int = 12, target: str = DEST) -> None:
    page.fill("#mp-target", target)
    page.fill("#mp-flows", str(flows))
    page.click("#mp-go")
    page.wait_for_selector("#mp-go:not([disabled])")


def test_a_discovery_is_drawn_from_its_result(page: Any) -> None:
    discover(page)
    assert page.inner_text("#mp-verdict") == "Multiple paths observed"
    labels = page.eval_on_selector_all("#mp-topo g[tabindex]", "gs => gs.map(g => g.getAttribute('aria-label'))")
    assert len(labels) == 6 and all(any(x.startswith(ip + ",") for x in labels) for ip in (A, B, C, D, DEST))
    topo = page.text_content("#mp-topo")
    assert "splits here" in topo and "meets here" in topo
    assert "TTL 2" in page.inner_text("#mp-cmp") and D in page.inner_text("#mp-cmp p")
    assert page.locator("#mp-hops .pill.chg").count() == 1
    assert "Multiple paths, 1 divergence point" in page.inner_text("#mp-hist")


def test_picking_flows_changes_the_comparison(page: Any) -> None:
    discover(page)
    page.click("[data-flow='2']")                                       # leaves flow 1 alone
    assert "at least two" in page.inner_text("#mp-cmp")
    page.click("[data-flow='3']")                                       # same branch as flow 1
    assert "no difference" in page.inner_text("#mp-cmp")


def test_one_path_is_not_called_the_only_path(page: Any, net) -> None:  # noqa: F811
    net(lambda f: [A, B, DEST])
    discover(page, 6)
    assert "One path observed" in page.inner_text("#mp-out") and "Other paths may exist" in page.inner_text("#mp-out")


def test_silent_and_unreached_hops_are_marked(page: Any, net) -> None:  # noqa: F811
    net(lambda f: [A, None, B] + [None] * 20)
    discover(page, 6)
    assert "incomplete" in page.inner_text("#mp-verdict")
    assert "not confirmed" in page.text_content("#mp-topo") and "no answer" in page.text_content("#mp-topo")
    assert page.locator("#mp-topo g[fill=none] path[stroke-dasharray]").count() >= 1


def test_a_failure_shows_the_reason_and_no_result(page: Any, net) -> None:  # noqa: F811
    discover(page)
    net(lambda f: [None])
    discover(page, 3)
    assert "nothing to compare" in page.inner_text("#mp-error") and page.inner_text("#mp-out") == ""
    page.fill("#mp-target", "not a host")
    page.click("#mp-go")
    page.wait_for_function("document.querySelector('#mp-error').textContent.includes('valid hostname')")


def test_an_earlier_experiment_can_be_opened_again(page: Any) -> None:
    discover(page)
    page.reload()
    page.click("#mp-hist [data-open]")
    page.wait_for_selector("#mp-verdict")
    assert page.inner_text("#mp-verdict") == "Multiple paths observed"


def test_the_ordinary_trace_still_works_next_to_it(page: Any) -> None:
    page.fill("#target", DEST)
    page.click("#go")
    page.wait_for_function("document.querySelector('#status').textContent.startsWith('Trace complete')")
    assert page.locator("#tbl tr[data-ttl]").count() == 4
