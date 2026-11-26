"""M4 measurement records, deliberately separate from OGK's seven-field events."""

from __future__ import annotations

import csv
import importlib.metadata
import json
import math
import platform
import re
import sys
from datetime import datetime, timezone
from pathlib import Path


def utc_now() -> str:
    # Keep the measurement tools runnable in the existing Python 3.10 environment.
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")  # noqa: UP017


def label(value: str) -> str:
    """Accept anonymous lab labels, never URLs, tokens or free-form child data."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,80}", value):
        raise ValueError("Use an anonymous label: letters, digits, underscore, hyphen")
    return value


def percentile(values: list[float], percent: int) -> float | None:
    """Nearest-rank quantile; no interpolation or silent inclusion of failures."""
    if not values:
        return None
    if not 1 <= percent <= 100 or any(not math.isfinite(v) or v < 0 for v in values):
        raise ValueError("Invalid measurement")
    return sorted(values)[math.ceil(len(values) * percent / 100) - 1]


def summarize(values: list[float], attempted: int) -> dict:
    return {
        "attempted": attempted,
        "valid": len(values),
        "failed": attempted - len(values),
        "enough_samples": len(values) >= 30,
        "p50": percentile(values, 50),
        "p95": percentile(values, 95),
        "maximum": max(values) if values else None,
    }


def environment() -> dict:
    packages = {}
    for name in ("psutil", "pytest", "black", "ruff"):
        try:
            packages[name] = importlib.metadata.version(name)
        except importlib.metadata.PackageNotFoundError:
            packages[name] = None
    return {
        "os": platform.system(),
        "os_release": platform.release(),
        "os_version": platform.version(),
        "architecture": platform.machine(),
        "python": platform.python_version(),
        "packages": packages,
        "clock": "time.perf_counter_ns on one measurement controller",
        "python_target": "3.11 (record actual version; do not infer certification)",
    }


class Recording:
    """Create a new result directory; preserve raw rows even if a run is interrupted."""

    def __init__(self, folder: Path, metadata: dict, fields: list[str]) -> None:
        folder.mkdir(parents=True, exist_ok=False)
        self.folder = folder
        self.metadata = {
            "started_utc": utc_now(),
            "status": "incomplete",
            "environment": environment(),
            **metadata,
        }
        self.write_json("manifest.json", self.metadata)
        self.stream = (folder / "samples.csv").open("x", encoding="utf-8", newline="")
        self.writer = csv.DictWriter(self.stream, fieldnames=fields)
        self.writer.writeheader()
        self.stream.flush()

    def write_json(self, name: str, value: dict) -> None:
        (self.folder / name).write_text(
            json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False) + "\n",
            encoding="utf-8",
        )

    def append(self, row: dict) -> None:
        self.writer.writerow(row)
        self.stream.flush()

    def finish(self, summary: dict, complete: bool) -> None:
        self.write_json("summary.json", summary)
        self.metadata.update(
            ended_utc=utc_now(),
            status="complete" if complete else "insufficient_or_failed",
        )
        self.write_json("manifest.json", self.metadata)

    def __enter__(self) -> Recording:  # noqa: PYI034 - Python 3.10 lacks typing.Self
        return self

    def __exit__(self, *exc: object) -> None:
        self.stream.close()


def same_process(identity: float, current: float) -> None:
    if identity != current:
        raise ValueError("PID was reused; restart the measurement")


def cpu_percent(
    cpu_delta_sec: float, wall_sec: float, cores: int
) -> tuple[float, float]:
    if wall_sec <= 0 or cpu_delta_sec < 0 or cores < 1:
        raise ValueError("Invalid CPU sample")
    one_core = cpu_delta_sec / wall_sec * 100
    return one_core, one_core / cores


if __name__ == "__main__":
    sys.exit("Import this module through measure_m4.py")
