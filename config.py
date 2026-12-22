"""Central configuration for PathViz.

Every tunable value lives here and is read from an environment variable named
``PATHVIZ_<FIELD>`` (upper-case), falling back to a default that reproduces the
behaviour the project had before this module existed.

Design decisions
----------------
* A frozen dataclass plus :func:`load` (instead of loose module globals) lets
  tests build a configuration from a plain ``dict`` without touching
  ``os.environ``.
* Invalid values fail fast with a message naming the variable, rather than
  silently falling back and hiding a typo.
* Relative paths are resolved against the project directory, never the current
  working directory, so the database is the same file wherever the app is
  launched from.

Environment variables
---------------------
=============================== =============================================== ==========
Variable                        Meaning                                         Default
=============================== =============================================== ==========
PATHVIZ_DB_PATH                 SQLite file (relative -> project dir)           pathviz.db
PATHVIZ_HOST                    Interface Flask binds to                        127.0.0.1
PATHVIZ_PORT                    TCP port                                        5000
PATHVIZ_OPEN_BROWSER            Open the UI in a browser on start (1/0)         1
PATHVIZ_WEB_MAX_HOPS            Max TTL for traces started from the web UI      20
PATHVIZ_DEFAULT_MAX_HOPS        Max TTL when ``run_trace`` is called bare       30
PATHVIZ_TRACE_TIMEOUT           Seconds before the OS tracer is killed          180
PATHVIZ_TRACERT_WAIT_MS         Per-probe wait passed to Windows ``tracert -w`` 1000
PATHVIZ_GEO_URL                 ip-api.com batch endpoint                       (see below)
PATHVIZ_GEO_TIMEOUT             Seconds to wait for the geo lookup              8
PATHVIZ_GEO_BATCH_LIMIT         Max IPs per geo request (ip-api allows 100)     100
PATHVIZ_MONITOR_POLL_SECONDS    How often the monitor thread wakes up           5
PATHVIZ_DEFAULT_MONITOR_MINUTES Monitor interval if the client sends none       5
PATHVIZ_HISTORY_LIMIT           Runs returned per target by ``store.history``   200
PATHVIZ_CLI_DEFAULT_TARGET      Target for the legacy CLI loop                  google.com
PATHVIZ_CLI_INTERVAL_SECONDS    Sleep between legacy CLI traces                 300
PATHVIZ_ENGINE                  auto = Scapy, falling back to tracert on no     auto
                                rights; scapy = never fall back; fallback = OS
                                tool only
PATHVIZ_TRACE_MODE              Probe type: icmp, udp or tcp                    icmp
PATHVIZ_PROBES_PER_HOP          Probes sent per TTL                             3
PATHVIZ_PROBE_TIMEOUT           Seconds to wait for each probe                  2.0
PATHVIZ_TRACE_PARALLELISM       TTLs probed at once (1 = classic, sequential)   8
PATHVIZ_TRACE_PORT              UDP destination port / TCP port (0 = 33434/80)  0
PATHVIZ_FLOW_ID                 Flow id for ordinary and monitored traces       0
PATHVIZ_LOSS_THRESHOLD_PCT      Per-hop loss (%) above which analysis.classify  5.0
                                treats a hop as lossy (strictly greater than)
PATHVIZ_ANOMALY_WINDOW          Runs per hop in the rolling anomaly baseline    40
                                (at least 10: the detector needs 10 samples)
PATHVIZ_ANOMALY_Z               Robust z-score above which a run is anomalous   3.5
PATHVIZ_ASN_TIMEOUT             Seconds to wait for one Team Cymru DNS answer   3.0
PATHVIZ_ASN_CACHE_DAYS          Days an ip_cache row is trusted                 7
PATHVIZ_MAX_CONCURRENT_TRACES   Async traces (POST /api/trace?async=1) that      4
                                may run at once; more get HTTP 429
PATHVIZ_JOB_TTL_SECONDS         Seconds a finished async job stays readable     300
                                by its event stream before it is forgotten
PATHVIZ_SSE_HEARTBEAT_SECONDS   Idle seconds before the event stream sends a    15
                                keep-alive comment (keeps proxies from
                                closing it; set below your proxy's timeout)
PATHVIZ_MDA_ALPHA               Failure bound of adaptive multipath discovery   0.05
                                (engine.flows.run_adaptive): 0 < alpha <= 0.5
PATHVIZ_MDA_MAX_PROBES          Probe budget *per hop* of that discovery        300
                                (1..16384, one distinct flow id per probe)
PATHVIZ_MULTIPATH_FLOWS         Default flow samples of a Multipath Explorer    12
                                experiment (2..64)
PATHVIZ_MULTIPATH_MAX_FLOWS     Most flow samples one experiment may ask for    32
                                (2..64)
=============================== =============================================== ==========
"""
from __future__ import annotations

import os
from dataclasses import dataclass, fields
from pathlib import Path
from typing import Mapping

BASE_DIR: Path = Path(__file__).resolve().parent
ENV_PREFIX: str = "PATHVIZ_"

_TRUE = frozenset({"1", "true", "yes", "on"})
_FALSE = frozenset({"0", "false", "no", "off"})
_DEFAULT_GEO_URL = "http://ip-api.com/batch?fields=query,country,isp"


class ConfigError(ValueError):
    """Raised when an environment variable holds an unusable value."""


@dataclass(frozen=True)
class Settings:
    """Immutable bundle of every runtime setting (see module docstring)."""

    db_path: Path = BASE_DIR / "pathviz.db"
    host: str = "127.0.0.1"
    port: int = 5000
    open_browser: bool = True
    web_max_hops: int = 20
    default_max_hops: int = 30
    trace_timeout: int = 180
    tracert_wait_ms: int = 1000
    geo_url: str = _DEFAULT_GEO_URL
    geo_timeout: float = 8.0
    geo_batch_limit: int = 100
    monitor_poll_seconds: float = 5.0
    default_monitor_minutes: int = 5
    history_limit: int = 200
    cli_default_target: str = "google.com"
    cli_interval_seconds: int = 300
    engine: str = "auto"
    trace_mode: str = "icmp"
    probes_per_hop: int = 3
    probe_timeout: float = 2.0
    trace_parallelism: int = 8
    trace_port: int = 0
    flow_id: int = 0     # constant on purpose: re-hashing each run would fake route changes
    loss_threshold_pct: float = 5.0   # keep equal to analysis.classify.DEFAULT_THRESHOLD_PCT
    anomaly_window: int = 40          # keep equal to analysis.anomaly.DEFAULT_WINDOW
    anomaly_z: float = 3.5            # keep equal to analysis.anomaly.DEFAULT_THRESHOLD[MAD]
    asn_timeout: float = 3.0
    asn_cache_days: int = 7
    max_concurrent_traces: int = 4    # keep below the gunicorn --threads value: each open stream holds one thread
    job_ttl_seconds: int = 300
    sse_heartbeat_seconds: float = 15.0
    mda_alpha: float = 0.05           # keep equal to engine.flows.DEFAULT_ALPHA
    mda_max_probes: int = 300         # keep equal to engine.flows.DEFAULT_MAX_PROBES
    multipath_flows: int = 12         # 11 answers rule out a hidden 3rd equal branch at 95 % (flows.probes_needed(2)), +1 spare
    multipath_max_flows: int = 32


def _parse_bool(name: str, raw: str) -> bool:
    """Parse ``raw`` as a boolean flag or raise :class:`ConfigError`."""
    value = raw.strip().lower()
    if value in _TRUE:
        return True
    if value in _FALSE:
        return False
    raise ConfigError(f"{name} must be one of 1/0/true/false/yes/no/on/off, got {raw!r}")


def _parse_number(name: str, raw: str, kind: type, minimum: float,
                  maximum: float | None = None) -> float:
    """Parse ``raw`` as ``kind`` (int or float) and enforce ``>= minimum`` (and ``<= maximum`` if given)."""
    try:
        value = kind(raw.strip())
    except ValueError:
        raise ConfigError(f"{name} must be a {kind.__name__}, got {raw!r}") from None
    if value < minimum:
        raise ConfigError(f"{name} must be >= {minimum}, got {value}")
    if maximum is not None and value > maximum:
        raise ConfigError(f"{name} must be <= {maximum}, got {value}")
    return value


def _parse_path(raw: str) -> Path:
    """Expand ``~`` and anchor relative paths at :data:`BASE_DIR`."""
    p = Path(raw.strip()).expanduser()
    return p if p.is_absolute() else BASE_DIR / p


# string fields that accept only a fixed set of values
_CHOICES: dict[str, tuple[str, ...]] = {
    "engine": ("auto", "scapy", "fallback"),
    "trace_mode": ("icmp", "udp", "tcp"),
}

# field -> minimum accepted value, for the numeric fields
_MINIMUMS: dict[str, float] = {
    "port": 1, "web_max_hops": 1, "default_max_hops": 1, "trace_timeout": 1,
    "tracert_wait_ms": 1, "geo_timeout": 0.1, "geo_batch_limit": 1,
    "monitor_poll_seconds": 0.1, "default_monitor_minutes": 1,
    "history_limit": 1, "cli_interval_seconds": 1,
    "probes_per_hop": 1, "probe_timeout": 0.1, "trace_parallelism": 1, "trace_port": 0,
    "flow_id": 0, "loss_threshold_pct": 0,
    "asn_timeout": 0.1, "asn_cache_days": 1,
    "anomaly_window": 10, "anomaly_z": 0,    # window >= anomaly.DEFAULT_MIN_SAMPLES
    "max_concurrent_traces": 1, "job_ttl_seconds": 1, "sse_heartbeat_seconds": 0.1,
    "mda_alpha": 1e-6,        # 0 would never stop: the stopping rule needs alpha > 0
    "mda_max_probes": 1,
    "multipath_flows": 2, "multipath_max_flows": 2,     # one flow has nothing to be compared with
}

# field -> maximum accepted value (only where one makes sense)
_MAXIMUMS: dict[str, float] = {
    "mda_alpha": 0.5,         # a failure bound above 50 % is not a bound
    "mda_max_probes": 16384,  # one distinct flow id per probe: engine.probe.MAX_FLOW_ID + 1
    "multipath_flows": 64, "multipath_max_flows": 64,   # flows run one after another: more would take many minutes
}


def load(env: Mapping[str, str] | None = None) -> Settings:
    """Build :class:`Settings` from ``env`` (defaults to ``os.environ``).

    Unset or empty variables keep their default. Raises :class:`ConfigError`
    for a value that cannot be parsed.
    """
    source = os.environ if env is None else env
    defaults = Settings()
    values: dict[str, object] = {}
    for f in fields(Settings):
        name = ENV_PREFIX + f.name.upper()
        raw = source.get(name)
        if raw is None or not raw.strip():
            continue
        default = getattr(defaults, f.name)
        if isinstance(default, bool):          # bool before int: bool is an int subclass
            values[f.name] = _parse_bool(name, raw)
        elif isinstance(default, Path):
            values[f.name] = _parse_path(raw)
        elif isinstance(default, int):
            values[f.name] = int(_parse_number(name, raw, int, _MINIMUMS.get(f.name, 0), _MAXIMUMS.get(f.name)))
        elif isinstance(default, float):
            values[f.name] = float(_parse_number(name, raw, float, _MINIMUMS.get(f.name, 0), _MAXIMUMS.get(f.name)))
        else:
            value = raw.strip()
            choices = _CHOICES.get(f.name)
            if choices is not None:
                value = value.lower()
                if value not in choices:
                    raise ConfigError(f"{name} must be one of {', '.join(choices)}, got {raw!r}")
            values[f.name] = value
    return Settings(**values)  # type: ignore[arg-type]


settings: Settings = load()
