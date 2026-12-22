"""Synthetic checks of measurement tooling, never OGK performance results."""

import argparse
import csv
import json
from types import SimpleNamespace

import m4_flow
import measure_m4
import pytest
from m4_support import Recording, cpu_percent, percentile, same_process, summarize


def test_nearest_rank_quantiles_and_insufficient_samples() -> None:
    assert percentile(list(range(1, 31)), 50) == 15
    assert percentile(list(range(1, 31)), 95) == 29
    assert summarize([], 30)["p95"] is None
    assert summarize([1.0] * 29, 30)["enough_samples"] is False
    assert summarize([1.0] * 30, 31)["failed"] == 1
    with pytest.raises(ValueError):
        percentile([float("nan")], 95)


def test_cpu_formula_and_reused_pid() -> None:
    assert cpu_percent(2, 2, 4) == (100, 25)
    assert cpu_percent(4, 2, 4) == (200, 50)
    with pytest.raises(ValueError):
        cpu_percent(1, 0, 4)
    with pytest.raises(ValueError):
        same_process(100, 101)


def test_recording_preserves_partial_rows_and_refuses_overwrite(tmp_path) -> None:
    folder = tmp_path / "run"
    with pytest.raises(RuntimeError), Recording(
        folder, {"test_only": True}, ["status"]
    ) as rec:
        rec.append({"status": "ok"})
        raise RuntimeError("interrupted")
    assert json.loads((folder / "manifest.json").read_text())["status"] == "incomplete"
    assert "ok" in (folder / "samples.csv").read_text()
    with pytest.raises(FileExistsError):
        Recording(folder, {}, ["status"])


def test_cli_rejects_small_sample_and_unconfirmed_lock(tmp_path) -> None:
    out = str(tmp_path / "never-created")
    common = ["--out", out, "--lab", "vm-test", "--workload", "test"]
    with pytest.raises(SystemExit):
        measure_m4.main(
            [
                "dns",
                *common,
                "--samples",
                "29",
                "--domain",
                "example.test",
                "--baseline-port",
                "5353",
                "--cache",
                "warm",
            ]
        )
    with pytest.raises(SystemExit):
        measure_m4.main(["flow", *common, "--adapter", "missing.py", "--kind", "lock"])
    assert not (tmp_path / "never-created").exists()


@pytest.mark.parametrize(
    "domain",
    ["https://example.test/private", "example.com", "a..test", "x" * 64 + ".test"],
)
def test_measurement_accepts_only_safe_fixture_domains(domain: str) -> None:
    with pytest.raises(argparse.ArgumentTypeError):
        measure_m4.safe_test_domain(domain)


def test_dns_records_30_per_mode_and_excludes_timeout(tmp_path, monkeypatch) -> None:
    monkeypatch.setattr(measure_m4.time, "sleep", lambda _: None)
    calls = []

    def query(domain: str, port: int) -> str:
        calls.append(port)
        if len(calls) == 1:
            raise TimeoutError
        return "allow"

    monkeypatch.setattr(measure_m4, "query", query)
    args = measure_m4.parser().parse_args(
        [
            "dns",
            "--out",
            str(tmp_path / "dns"),
            "--lab",
            "test",
            "--workload",
            "test",
            "--domain",
            "example.test",
            "--baseline-port",
            "5353",
            "--cache",
            "uncontrolled",
            "--warmup",
            "0",
        ]
    )
    assert measure_m4.dns(args) == 1
    rows = list(csv.DictReader((args.out / "samples.csv").open()))
    assert len(rows) == 60
    assert calls[:4] == [5353, 53, 53, 5353]  # Alternate order to reduce order bias.
    summary = json.loads((args.out / "summary.json").read_text())["groups"]
    assert summary["without_agent/example.test"]["valid"] == 29
    assert summary["without_agent/example.test"]["failed"] == 1
    assert summary["with_agent/example.test"]["valid"] == 30
    assert rows[0]["status"] == "error"


def test_resources_samples_do_not_prime_with_false_zero(tmp_path, monkeypatch) -> None:
    class Process:
        def __init__(self, pid):
            self.cpu = -1

        def create_time(self):
            return 100

        def cpu_times(self):
            self.cpu += 1
            return SimpleNamespace(user=self.cpu, system=0)

        def memory_info(self):
            return SimpleNamespace(rss=1024)

    fake_psutil = SimpleNamespace(
        Process=Process,
        cpu_count=lambda: 4,
        virtual_memory=lambda: SimpleNamespace(total=4096),
        Error=OSError,
    )
    monkeypatch.setitem(__import__("sys").modules, "psutil", fake_psutil)
    monkeypatch.setattr(measure_m4.time, "sleep", lambda _: None)
    clock = iter(range(31))
    monkeypatch.setattr(measure_m4.time, "perf_counter", lambda: next(clock))
    args = measure_m4.parser().parse_args(
        [
            "resources",
            "--out",
            str(tmp_path / "cpu"),
            "--lab",
            "test",
            "--workload",
            "test",
            "--pid",
            "123",
            "--scenario",
            "idle",
        ]
    )
    assert measure_m4.resources(args) == 0
    rows = list(csv.DictReader((args.out / "samples.csv").open()))
    assert len(rows) == 30
    assert all(float(row["cpu_machine_pct"]) == 25 for row in rows)


class FakeDriver:
    def __init__(self, evidence: str = "os_session_locked") -> None:
        self.clicked = False
        self.evidence = evidence

    def click(self, kind, trial, target):
        self.clicked = True

    def observe(self, kind, trial, target):
        return {
            "applied": self.clicked,
            "kind": self.evidence,
            "trial": trial,
            "target": target,
            "evidence": "observation-001",
        }


def test_flow_requires_actual_correlated_evidence() -> None:
    good = {
        "applied": True,
        "kind": "os_session_locked",
        "trial": "t1",
        "target": "vm1-lock1",
        "evidence": "obs1",
    }
    assert m4_flow.applied(good, "lock", "t1", "vm1-lock1")
    assert not m4_flow.applied({**good, "kind": "http_202"}, "lock", "t1", "vm1-lock1")
    assert not m4_flow.applied({**good, "trial": "old"}, "lock", "t1", "vm1-lock1")
    assert not m4_flow.applied({**good, "target": "other"}, "lock", "t1", "vm1-lock1")


def test_http_acceptance_times_out_and_stale_baseline_is_rejected(monkeypatch) -> None:
    ticks = iter(i * 100_000_000 for i in range(100))
    monkeypatch.setattr(m4_flow.time, "perf_counter_ns", lambda: next(ticks))
    monkeypatch.setattr(m4_flow.time, "sleep", lambda _: None)
    result = m4_flow.measure_trial(FakeDriver("http_202"), "lock", "t1", "v1", 1, 0.1)
    assert result["status"] == "timeout"
    driver = FakeDriver()
    driver.clicked = True
    with pytest.raises(ValueError):
        m4_flow.measure_trial(driver, "lock", "t1", "v1", 1, 0.1)


def test_actual_observation_has_elapsed_time_and_evidence(monkeypatch) -> None:
    ticks = iter([1_000_000_000, 1_100_000_000, 1_300_000_000])
    monkeypatch.setattr(m4_flow.time, "perf_counter_ns", lambda: next(ticks))
    result = m4_flow.measure_trial(FakeDriver(), "lock", "t1", "v1", 5, 0.1)
    assert result["status"] == "ok"
    assert result["elapsed_ms"] == 300
    assert result["dispatch_ms"] == 100
    assert result["evidence"] == "observation-001"
