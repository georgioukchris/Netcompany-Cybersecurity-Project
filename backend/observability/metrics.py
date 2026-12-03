"""Prometheus metrics (text format 0.0.4), no dependency. GET /metrics with
Authorization: Bearer <METRICS_TOKEN>; without METRICS_TOKEN the endpoint does not exist (404).

Only counts and timings: decisions per action, findings per type, security events per name, scan
latency, plus gauges read at scrape time (outbox backlog, database pool). Never values or identities.
"""
from __future__ import annotations

import threading
from collections import defaultdict

_lock = threading.Lock()
_counters: dict[str, dict[tuple, float]] = defaultdict(lambda: defaultdict(float))
_help: dict[str, str] = {}
BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0)
_hist: dict[str, dict] = {}


def _labels(labels: dict) -> tuple:
    return tuple(sorted((k, str(v)[:60]) for k, v in labels.items()))


def inc(name: str, help_text: str, amount: float = 1.0, **labels) -> None:
    with _lock:
        _help[name] = help_text
        _counters[name][_labels(labels)] += amount


def observe(name: str, help_text: str, seconds: float) -> None:
    with _lock:
        _help[name] = help_text
        h = _hist.setdefault(name, {"buckets": [0] * len(BUCKETS), "sum": 0.0, "count": 0})
        for i, bound in enumerate(BUCKETS):
            if seconds <= bound:
                h["buckets"][i] += 1
        h["sum"] += seconds
        h["count"] += 1


def _fmt(labels: tuple) -> str:
    if not labels:
        return ""
    inner = ",".join(f'{k}="{v.replace(chr(92), chr(92) * 2).replace(chr(34), chr(92) + chr(34))}"' for k, v in labels)
    return "{" + inner + "}"


def render(gauges: dict[str, tuple[str, float]] | None = None) -> str:
    lines = []
    with _lock:
        for name, series in sorted(_counters.items()):
            lines += [f"# HELP {name} {_help[name]}", f"# TYPE {name} counter"]
            lines += [f"{name}{_fmt(labels)} {value:g}" for labels, value in sorted(series.items())]
        for name, h in sorted(_hist.items()):
            lines += [f"# HELP {name} {_help[name]}", f"# TYPE {name} histogram"]
            lines += [f'{name}_bucket{{le="{b}"}} {n}' for b, n in zip(BUCKETS, h["buckets"], strict=True)]
            lines += [f'{name}_bucket{{le="+Inf"}} {h["count"]}', f"{name}_sum {h['sum']:g}", f"{name}_count {h['count']}"]
    for name, (help_text, value) in sorted((gauges or {}).items()):
        lines += [f"# HELP {name} {help_text}", f"# TYPE {name} gauge", f"{name} {value:g}"]
    return "\n".join(lines) + "\n"


def reset() -> None:            # tests
    with _lock:
        _counters.clear()
        _hist.clear()
