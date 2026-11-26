"""Driver boundary for real lab observations, with no invented OGK endpoint/ACK."""

from __future__ import annotations

import importlib.util
import time
from pathlib import Path
from typing import Protocol

from m4_support import label


class FlowDriver(Protocol):
    def prepare(self, kind: str, trial: str) -> str:
        """Wait for an unlocked/old-policy baseline; return a unique target label."""
        ...

    def click(self, kind: str, trial: str, target: str) -> None:
        """Click the real Dashboard button; never replace it with an HTTP request."""
        ...

    def observe(self, kind: str, trial: str, target: str) -> dict:
        """Return correlated actual policy/OS-session evidence; bounded blocking."""
        ...

    def close(self) -> None: ...


def load_driver(path: Path) -> FlowDriver:
    # This is trusted local test code, not a downloaded plugin or data file.
    spec = importlib.util.spec_from_file_location("ogk_lab_driver", path.resolve())
    if spec is None or spec.loader is None:
        raise ValueError("Cannot load lab driver")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.create_driver()


def applied(observation: dict, kind: str, trial: str, target: str) -> bool:
    expected = "os_session_locked" if kind == "lock" else "policy_enforced"
    return (
        observation.get("applied") is True
        and observation.get("kind") == expected
        and observation.get("trial") == trial
        and observation.get("target") == target
        and bool(observation.get("evidence"))
    )


def measure_trial(
    driver: FlowDriver,
    kind: str,
    trial: str,
    target: str,
    timeout: float,
    poll: float,
) -> dict:
    baseline = driver.observe(kind, trial, target)
    if baseline.get("applied") is not False:
        raise ValueError("The target is already applied or baseline is unknown")
    start = time.perf_counter_ns()
    driver.click(kind, trial, target)
    dispatched = time.perf_counter_ns()
    deadline = start + int(timeout * 1e9)
    evidence = ""
    status = "timeout"
    end = dispatched
    while end <= deadline:
        observation = driver.observe(kind, trial, target)
        end = time.perf_counter_ns()
        if end > deadline:
            break
        if applied(observation, kind, trial, target):
            evidence = label(observation["evidence"])
            status = "ok"
            break
        time.sleep(min(poll, max(0, (deadline - end) / 1e9)))
        end = time.perf_counter_ns()
    return {
        "status": status,
        "start_mono_ns": start,
        "dispatch_return_mono_ns": dispatched,
        "end_mono_ns": end,
        "elapsed_ms": (end - start) / 1e6,
        "dispatch_ms": (dispatched - start) / 1e6,
        "evidence": evidence,
    }
