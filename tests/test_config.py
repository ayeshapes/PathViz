"""Tests for config.py: defaults, overrides, validation. No real environment is touched."""
from pathlib import Path

import pytest

import config


def test_defaults_match_pre_config_behaviour() -> None:
    s = config.load({})
    assert s.port == 5000 and s.host == "127.0.0.1"
    assert s.web_max_hops == 20 and s.default_max_hops == 30
    assert s.trace_timeout == 180 and s.tracert_wait_ms == 1000
    assert s.geo_url == "http://ip-api.com/batch?fields=query,country,isp"
    assert s.geo_timeout == 8 and s.geo_batch_limit == 100
    assert s.monitor_poll_seconds == 5 and s.default_monitor_minutes == 5
    assert s.history_limit == 200 and s.open_browser is True
    assert s.cli_default_target == "google.com" and s.cli_interval_seconds == 300


def test_default_db_is_anchored_to_project_dir_not_cwd(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.chdir(tmp_path)
    assert config.load({}).db_path == config.BASE_DIR / "pathviz.db"


def test_overrides_are_parsed_and_typed() -> None:
    s = config.load({"PATHVIZ_PORT": "8080", "PATHVIZ_GEO_TIMEOUT": "2.5",
                     "PATHVIZ_OPEN_BROWSER": "off", "PATHVIZ_HOST": " 0.0.0.0 "})
    assert s.port == 8080 and isinstance(s.port, int)
    assert s.geo_timeout == 2.5 and s.open_browser is False and s.host == "0.0.0.0"


def test_relative_db_path_resolves_against_project_dir(tmp_path: Path) -> None:
    assert config.load({"PATHVIZ_DB_PATH": "data/x.db"}).db_path == config.BASE_DIR / "data" / "x.db"
    absolute = tmp_path / "y.db"
    assert config.load({"PATHVIZ_DB_PATH": str(absolute)}).db_path == absolute


def test_blank_value_keeps_default() -> None:
    assert config.load({"PATHVIZ_PORT": "  "}).port == 5000


@pytest.mark.parametrize("name,value", [
    ("PATHVIZ_PORT", "abc"), ("PATHVIZ_PORT", "0"), ("PATHVIZ_OPEN_BROWSER", "maybe"),
    ("PATHVIZ_GEO_TIMEOUT", "x"), ("PATHVIZ_HISTORY_LIMIT", "-5"),
])
def test_invalid_values_fail_fast_naming_the_variable(name: str, value: str) -> None:
    with pytest.raises(config.ConfigError, match=name):
        config.load({name: value})


def test_settings_are_immutable() -> None:
    with pytest.raises(Exception):
        config.load({}).port = 1  # type: ignore[misc]


def test_flow_id_defaults_to_a_constant_zero_and_can_be_overridden() -> None:
    assert config.load({}).flow_id == 0
    assert config.load({"PATHVIZ_FLOW_ID": "12"}).flow_id == 12


def test_negative_flow_id_is_rejected() -> None:
    with pytest.raises(config.ConfigError, match="PATHVIZ_FLOW_ID"):
        config.load({"PATHVIZ_FLOW_ID": "-1"})


def test_loss_threshold_defaults_to_the_classifier_default_and_can_be_overridden() -> None:
    from analysis.classify import DEFAULT_THRESHOLD_PCT
    assert config.load({}).loss_threshold_pct == DEFAULT_THRESHOLD_PCT == 5.0
    assert config.load({"PATHVIZ_LOSS_THRESHOLD_PCT": "12.5"}).loss_threshold_pct == 12.5


def test_negative_loss_threshold_is_rejected() -> None:
    with pytest.raises(config.ConfigError, match="PATHVIZ_LOSS_THRESHOLD_PCT"):
        config.load({"PATHVIZ_LOSS_THRESHOLD_PCT": "-1"})


def test_anomaly_settings_default_to_the_detector_defaults_and_can_be_overridden() -> None:
    from analysis.anomaly import DEFAULT_THRESHOLD, DEFAULT_WINDOW, Method
    s = config.load({})
    assert s.anomaly_window == DEFAULT_WINDOW == 40 and s.anomaly_z == DEFAULT_THRESHOLD[Method.MAD] == 3.5
    s = config.load({"PATHVIZ_ANOMALY_WINDOW": "60", "PATHVIZ_ANOMALY_Z": "4"})
    assert s.anomaly_window == 60 and s.anomaly_z == 4.0


@pytest.mark.parametrize("name,value", [("PATHVIZ_ANOMALY_WINDOW", "9"), ("PATHVIZ_ANOMALY_Z", "-1")])
def test_bad_anomaly_settings_fail_fast(name: str, value: str) -> None:
    with pytest.raises(config.ConfigError, match=name):
        config.load({name: value})


def test_streaming_settings_have_defaults_and_can_be_overridden() -> None:
    s = config.load({})
    assert s.max_concurrent_traces == 4 and s.job_ttl_seconds == 300 and s.sse_heartbeat_seconds == 15.0
    s = config.load({"PATHVIZ_MAX_CONCURRENT_TRACES": "2", "PATHVIZ_JOB_TTL_SECONDS": "60",
                     "PATHVIZ_SSE_HEARTBEAT_SECONDS": "0.5"})
    assert (s.max_concurrent_traces, s.job_ttl_seconds, s.sse_heartbeat_seconds) == (2, 60, 0.5)
    assert isinstance(s.max_concurrent_traces, int) and isinstance(s.sse_heartbeat_seconds, float)


@pytest.mark.parametrize("name,value", [
    ("PATHVIZ_MAX_CONCURRENT_TRACES", "0"), ("PATHVIZ_MAX_CONCURRENT_TRACES", "many"),
    ("PATHVIZ_MAX_CONCURRENT_TRACES", "2.5"),
    ("PATHVIZ_JOB_TTL_SECONDS", "0"), ("PATHVIZ_JOB_TTL_SECONDS", "-1"),
    ("PATHVIZ_SSE_HEARTBEAT_SECONDS", "0"), ("PATHVIZ_SSE_HEARTBEAT_SECONDS", "x"),
])
def test_bad_streaming_settings_fail_fast_naming_the_variable(name: str, value: str) -> None:
    with pytest.raises(config.ConfigError, match=name):
        config.load({name: value})


def test_mda_settings_default_to_the_flows_module_defaults_and_can_be_overridden() -> None:
    from engine import flows
    from engine.probe import MAX_FLOW_ID
    s = config.load({})
    assert s.mda_alpha == flows.DEFAULT_ALPHA == 0.05
    assert s.mda_max_probes == flows.DEFAULT_MAX_PROBES == 300
    assert config._MAXIMUMS["mda_max_probes"] == MAX_FLOW_ID + 1      # one distinct flow id per probe
    s = config.load({"PATHVIZ_MDA_ALPHA": "0.01", "PATHVIZ_MDA_MAX_PROBES": "50"})
    assert (s.mda_alpha, s.mda_max_probes) == (0.01, 50)
    assert isinstance(s.mda_alpha, float) and isinstance(s.mda_max_probes, int)


@pytest.mark.parametrize("name,value", [
    ("PATHVIZ_MDA_ALPHA", "0"), ("PATHVIZ_MDA_ALPHA", "-0.1"), ("PATHVIZ_MDA_ALPHA", "0.6"),
    ("PATHVIZ_MDA_ALPHA", "1"), ("PATHVIZ_MDA_ALPHA", "five percent"),
    ("PATHVIZ_MDA_MAX_PROBES", "0"), ("PATHVIZ_MDA_MAX_PROBES", "16385"),
    ("PATHVIZ_MDA_MAX_PROBES", "2.5"), ("PATHVIZ_MDA_MAX_PROBES", "lots"),
])
def test_bad_mda_settings_fail_fast_naming_the_variable(name: str, value: str) -> None:
    with pytest.raises(config.ConfigError, match=name):
        config.load({name: value})


def test_mda_limits_are_inclusive() -> None:
    s = config.load({"PATHVIZ_MDA_ALPHA": "0.5", "PATHVIZ_MDA_MAX_PROBES": "16384"})
    assert (s.mda_alpha, s.mda_max_probes) == (0.5, 16384)
