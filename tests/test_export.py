"""Export routes and CSV builders. No network: the trace engine and geo lookups are stubbed."""
from __future__ import annotations

import csv
import io
from pathlib import Path

import pytest

import app as app_module
import export
from intel import geo as geo_module
from storage import db as store

STATS = {"rtts": [1.0, None, 3.0], "sent": 3, "received": 2, "loss_pct": 100 / 3,
         "mean": 2.0, "median": 2.0, "stddev": 1.4142, "jitter": 2.0}
OLD_HOPS = [{"ttl": 1, "ip": "10.0.0.1", "rtt": 2.0}, {"ttl": 2, "ip": None, "rtt": None}]
RICH_HOPS = [{"ttl": 1, "ip": "10.0.0.1", "rtt": 2.0, **STATS},
             {"ttl": 2, "ip": "8.8.8.8", "rtt": 0.0, "rtts": [0.0], "sent": 1, "received": 1,
              "loss_pct": 0.0, "mean": 0.0, "median": 0.0, "stddev": None, "jitter": None}]


@pytest.fixture()
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(store, "DB", str(tmp_path / "t.db"))
    monkeypatch.setattr(geo_module.urllib.request, "urlopen",
                        lambda *a, **k: pytest.fail("live network call attempted"))
    monkeypatch.setattr(geo_module, "geo_cache", {"8.8.8.8": {"country": "US", "isp": "Google"}})
    return app_module.app.test_client()


def rows(resp) -> list[list[str]]:
    return list(csv.reader(io.StringIO(resp.get_data(as_text=True))))


def test_run_csv_has_one_row_per_hop_and_attachment_headers(client) -> None:
    rid = store.save("example.com", RICH_HOPS, flow_id=7, engine="scapy")
    r = client.get(f"/api/run/{rid}/export?format=csv")
    assert r.status_code == 200 and r.mimetype == "text/csv"
    assert r.headers["Content-Disposition"] == f'attachment; filename="pathviz-run-{rid}.csv"'
    got = rows(r)
    assert got[0] == ["ttl", "ip", "rtt", "sent", "received", "loss_pct",
                      "mean", "median", "stddev", "jitter"]
    assert len(got) == 3
    assert got[1][:5] == ["1", "10.0.0.1", "2.0", "3", "2"] and float(got[1][5]) == pytest.approx(100 / 3)


def test_absent_stats_are_blank_but_real_zero_stays_zero(client) -> None:
    old = store.save("example.com", OLD_HOPS)          # 1.0 / OS tracert shape: no statistics at all
    got = rows(client.get(f"/api/run/{old}/export?format=csv"))
    assert got[1] == ["1", "10.0.0.1", "2.0", "", "", "", "", "", "", ""]
    assert got[2] == ["2", "", "", "", "", "", "", "", "", ""]      # timeout: no ip, no rtt
    new = store.save("example.com", RICH_HOPS)
    got = rows(client.get(f"/api/run/{new}/export?format=csv"))
    assert got[2] == ["2", "8.8.8.8", "0.0", "1", "1", "0.0", "0.0", "0.0", "", ""]   # zeros kept, None blank


def test_run_json_is_the_run_view_as_an_attachment(client) -> None:
    rid = store.save("example.com", RICH_HOPS, flow_id=7, engine="scapy")
    r = client.get(f"/api/run/{rid}/export?format=json")
    assert r.status_code == 200 and r.mimetype == "application/json"
    assert r.headers["Content-Disposition"] == f'attachment; filename="pathviz-run-{rid}.json"'
    body = r.get_json()
    assert body["id"] == rid and body["target"] == "example.com" and len(body["hops"]) == 2
    assert client.get(f"/api/run/{rid}/export").get_json()["id"] == rid     # json is the default


@pytest.mark.parametrize("fmt", ["xml", "xlsx", "", "CSV;"])
def test_run_export_rejects_other_formats_with_400(client, fmt: str) -> None:
    rid = store.save("example.com", OLD_HOPS)
    r = client.get(f"/api/run/{rid}/export", query_string={"format": fmt})
    assert r.status_code == 400 and "format" in r.get_json()["error"]


def test_run_export_of_unknown_run_is_404(client) -> None:
    for fmt in ("json", "csv"):
        assert client.get(f"/api/run/9999/export?format={fmt}").status_code == 404


def test_bad_format_is_reported_before_unknown_run(client) -> None:
    assert client.get("/api/run/9999/export?format=xml").status_code == 400


def test_history_csv_lists_every_run_and_hop_across_flow_ids(client) -> None:
    a = store.save("example.com", OLD_HOPS, flow_id=None)
    b = store.save("example.com", RICH_HOPS, flow_id=7)
    store.save("other.org", OLD_HOPS)
    r = client.get("/api/history/example.com/export?format=csv")
    assert r.status_code == 200 and r.mimetype == "text/csv"
    assert r.headers["Content-Disposition"] == 'attachment; filename="pathviz-history-example.com.csv"'
    got = rows(r)
    assert got[0][:3] == ["run_id", "ts", "flow_id"] and got[0][3:] == list(export.HOP_COLUMNS)
    assert [(g[0], g[2], g[3]) for g in got[1:]] == [(str(a), "", "1"), (str(a), "", "2"),
                                                     (str(b), "7", "1"), (str(b), "7", "2")]
    assert all(float(g[1]) > 0 for g in got[1:])                    # timestamp present
    assert got[1][4:] == ["10.0.0.1", "2.0"] + [""] * 7             # blank-not-zero here too
    ids = [h["id"] for h in client.get("/api/history/example.com").get_json()]
    assert sorted({int(g[0]) for g in got[1:]}) == ids              # same runs as the API


def test_history_export_rejects_other_formats_and_bad_targets(client) -> None:
    assert client.get("/api/history/example.com/export?format=json").status_code == 400
    assert client.get("/api/history/-flag/export?format=csv").status_code == 400


def test_history_export_of_unknown_target_is_just_the_header(client) -> None:
    r = client.get("/api/history/nothing.example/export?format=csv")
    assert r.status_code == 200 and len(rows(r)) == 1


def test_csv_quoting_is_left_to_the_csv_module() -> None:
    out = export.run_export_csv({"hops": [{"ttl": 1, "ip": 'a,"b', "rtt": None}]})
    assert list(csv.reader(io.StringIO(out)))[1][1] == 'a,"b'


def test_the_page_has_the_export_buttons_in_both_copies() -> None:
    root = Path(__file__).resolve().parent.parent
    for page in ("static/index.html", "vercel/public/index.html"):
        html = (root / page).read_text(encoding="utf-8")
        for needle in ('id="exp-run-csv"', 'id="exp-run-json"', 'id="exp-hist-csv"', 'id="exp-svg"',
                       "XMLSerializer", "/export?format="):
            assert needle in html, (page, needle)
