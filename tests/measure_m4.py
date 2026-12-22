"""M4: resource/DNS measurements and end-to-end lab driver; no Agent mutation."""

from __future__ import annotations

import argparse
import hashlib
import logging
import math
import re
import struct
import time
from pathlib import Path

from check_domains import query
from m4_flow import load_driver, measure_trial
from m4_support import Recording, cpu_percent, label, same_process, summarize, utc_now

LOGGER = logging.getLogger(__name__)


def resources(args: argparse.Namespace) -> int:
    import psutil

    processes = [psutil.Process(pid) for pid in args.pid]
    identities = [p.create_time() for p in processes]
    cores = psutil.cpu_count() or 1
    metadata = {
        "measurement": "resources",
        "scenario": args.scenario,
        "lab": args.lab,
        "workload": args.workload,
        "samples_requested": args.samples,
        "pids": args.pid,
        "logical_cpus": cores,
        "ram_bytes": psutil.virtual_memory().total,
        "interval_sec": args.interval,
        "warmup_sec": args.warmup,
        "rss_note": "sum of selected PIDs; shared pages may be counted twice",
        "scope": "explicit PIDs only; add Service, Tray and workers separately",
    }

    def snapshot() -> tuple[float, int]:
        cpu, rss = 0.0, 0
        for process, identity in zip(processes, identities):
            same_process(identity, process.create_time())
            cpu_times = process.cpu_times()
            cpu += cpu_times.user + cpu_times.system
            rss += process.memory_info().rss
        return cpu, rss

    fields = [
        "sample",
        "ts",
        "status",
        "interval_sec",
        "cpu_one_core_pct",
        "cpu_machine_pct",
        "rss_bytes",
        "error",
    ]
    machine_values, rss_values = [], []
    with Recording(args.out, metadata, fields) as recording:
        time.sleep(args.warmup)
        previous, _ = snapshot()
        previous_at = time.perf_counter()
        for i in range(args.samples):
            time.sleep(args.interval)
            row = {"sample": i + 1, "ts": utc_now(), "status": "ok", "error": ""}
            try:
                current, rss = snapshot()
                now = time.perf_counter()
                elapsed = now - previous_at
                raw, normalized = cpu_percent(current - previous, elapsed, cores)
                row.update(
                    interval_sec=elapsed,
                    cpu_one_core_pct=raw,
                    cpu_machine_pct=normalized,
                    rss_bytes=rss,
                )
                machine_values.append(normalized)
                rss_values.append(float(rss))
                previous, previous_at = current, now
            except (psutil.Error, ValueError) as error:
                row.update(status="error", error=type(error).__name__)
                recording.append(row)
                break  # A missing/reused PID invalidates subsequent deltas.
            recording.append(row)
        summary = {
            "cpu_machine_pct": summarize(machine_values, i + 1),
            "rss_bytes": summarize(rss_values, i + 1),
        }
        complete = len(machine_values) >= 30 and len(machine_values) == args.samples
        recording.finish(summary, complete)
    return 0 if complete else 1


def safe_test_domain(value: str) -> str:
    # Measurements use synthetic safe domains; no child browsing history input.
    if not re.fullmatch(
        r"[a-z0-9]+(?:-[a-z0-9]+)*(?:\.[a-z0-9]+(?:-[a-z0-9]+)*)*\.(test|example)",
        value,
    ):
        raise argparse.ArgumentTypeError("Use a safe .test or .example DNS fixture")
    if len(value) > 253 or any(len(part) > 63 for part in value.split(".")):
        raise argparse.ArgumentTypeError("Domain too long")
    return value


def dns(args: argparse.Namespace) -> int:
    modes = {
        "without_agent": (args.baseline_port, "allow"),
        "with_agent": (args.agent_port, args.expect_agent),
    }
    metadata = {
        "measurement": "dns",
        "lab": args.lab,
        "workload": args.workload,
        "samples_per_mode_domain": args.samples,
        "domains": args.domain,
        "cache_regime": args.cache,
        "warmup_per_mode_domain": args.warmup,
        "resolver_modes": modes,
        "transport": "UDP IPv4 A/IN; 127.0.0.1 only",
        "interval_sec": args.interval,
        "timeout_sec": 2,
        "timing": "before query() to validated reply, includes socket/parser overhead",
    }
    values = {(mode, domain): [] for mode in modes for domain in args.domain}
    fields = [
        "sample",
        "ts",
        "mode",
        "domain",
        "status",
        "observed",
        "elapsed_ms",
        "error",
    ]
    with Recording(args.out, metadata, fields) as recording:
        for domain in args.domain:
            for port, _ in modes.values():
                for _ in range(args.warmup):
                    query(domain, port)
        for i in range(args.samples):
            order = list(modes) if i % 2 == 0 else list(reversed(modes))
            for domain in args.domain:
                for mode in order:
                    port, expected = modes[mode]
                    row = {
                        "sample": i + 1,
                        "ts": utc_now(),
                        "mode": mode,
                        "domain": domain,
                        "status": "ok",
                        "error": "",
                    }
                    start = time.perf_counter_ns()
                    try:
                        observed = query(domain, port)
                        elapsed = (time.perf_counter_ns() - start) / 1e6
                        row.update(observed=observed, elapsed_ms=elapsed)
                        if observed == expected:
                            values[mode, domain].append(elapsed)
                        else:
                            row["status"] = "unexpected_reply"
                    except (OSError, ValueError, IndexError, struct.error) as error:
                        row.update(
                            status="error",
                            error=type(error).__name__,
                            elapsed_ms=(time.perf_counter_ns() - start) / 1e6,
                        )
                    recording.append(row)
                    time.sleep(args.interval)
        summary = {
            f"{mode}/{domain}": summarize(samples, args.samples)
            for (mode, domain), samples in values.items()
        }
        complete = all(
            s["enough_samples"] and s["failed"] == 0 for s in summary.values()
        )
        recording.finish(
            {"unit": "ms", "quantile": "nearest-rank", "groups": summary}, complete
        )
    return 0 if complete else 1


def flow(args: argparse.Namespace) -> int:
    metadata = {
        "measurement": "flow",
        "kind": args.kind,
        "lab": args.lab,
        "workload": args.workload,
        "samples_requested": args.samples,
        "timeout_sec": args.timeout,
        "poll_sec": args.poll,
        "adapter_sha256": hashlib.sha256(args.adapter.read_bytes()).hexdigest(),
        "timing": "controller before real UI click to correlated device evidence received",
        "interpretation": "conservative upper bound: includes click dispatch and observer delay",
        "lab_confirmed": args.lab_confirmed,
    }
    fields = [
        "sample",
        "ts",
        "trial",
        "target",
        "status",
        "start_mono_ns",
        "dispatch_return_mono_ns",
        "end_mono_ns",
        "elapsed_ms",
        "dispatch_ms",
        "evidence",
        "error",
    ]
    values, seen_targets = [], set()
    with Recording(args.out, metadata, fields) as recording:
        driver = load_driver(args.adapter)
        try:
            for i in range(args.samples):
                trial = f"{args.lab}-{args.kind}-{i + 1:03d}"
                row = {"sample": i + 1, "ts": utc_now(), "trial": trial, "error": ""}
                try:
                    target = label(driver.prepare(args.kind, trial))
                    if target in seen_targets:
                        raise ValueError("Each trial needs a fresh target")
                    seen_targets.add(target)
                    row["target"] = target
                    row.update(
                        measure_trial(
                            driver, args.kind, trial, target, args.timeout, args.poll
                        )
                    )
                    if row["status"] == "ok":
                        values.append(row["elapsed_ms"])
                # Preserve partial evidence when an external lab driver fails.
                except Exception as error:  # noqa: BLE001
                    row.update(status="error", error=type(error).__name__)
                    recording.append(row)
                    break  # Require a human to restore a known baseline after an error.
                recording.append(row)
                if row["status"] != "ok":
                    break
        finally:
            driver.close()
        summary = summarize(values, i + 1)
        complete = len(values) == args.samples and len(values) >= 30
        summary.update(
            unit="ms",
            quantile="nearest-rank",
            threshold_ms=5000 if args.kind == "lock" else 60000,
            within_threshold=complete
            and max(values) <= (5000 if args.kind == "lock" else 60000),
        )
        recording.finish(summary, complete)
    return 0 if complete and summary["within_threshold"] else 1


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(description=__doc__)
    sub = root.add_subparsers(dest="measurement", required=True)
    for name, func in (("resources", resources), ("dns", dns), ("flow", flow)):
        command = sub.add_parser(name)
        command.set_defaults(run=func)
        command.add_argument("--samples", type=int, default=30)
        command.add_argument(
            "--out",
            type=Path,
            required=True,
            help="New directory; never overwrite a run",
        )
        command.add_argument(
            "--lab", type=label, required=True, help="Anonymous lab ID"
        )
        command.add_argument(
            "--workload",
            type=label,
            required=True,
            help="Protocol label defined in run notes",
        )
        if name == "resources":
            command.add_argument("--pid", type=int, action="append", required=True)
            command.add_argument("--scenario", choices=("idle", "high"), required=True)
            command.add_argument("--interval", type=float, default=1)
            command.add_argument("--warmup", type=float, default=5)
        elif name == "dns":
            command.add_argument(
                "--domain", type=safe_test_domain, action="append", required=True
            )
            command.add_argument("--baseline-port", type=int, required=True)
            command.add_argument("--agent-port", type=int, default=53)
            command.add_argument(
                "--expect-agent", choices=("allow", "blocked"), default="allow"
            )
            command.add_argument(
                "--cache", choices=("warm", "uncontrolled"), required=True
            )
            command.add_argument("--warmup", type=int, default=3)
            command.add_argument("--interval", type=float, default=0.1)
        else:
            command.add_argument("--adapter", type=Path, required=True)
            command.add_argument("--kind", choices=("policy", "lock"), required=True)
            command.add_argument("--timeout", type=float, default=90)
            command.add_argument("--poll", type=float, default=0.1)
            command.add_argument(
                "--lab-confirmed",
                action="store_true",
                help="VM/test device only, including policy changes",
            )
    return root


def main(argv: list[str] | None = None) -> int:
    cli = parser()
    args = cli.parse_args(argv)
    if args.samples < 30:
        cli.error("At least 30 samples per measurement group are required")
    for name in ("interval", "warmup", "timeout", "poll"):
        value = getattr(args, name, None)
        if value is not None and (
            not math.isfinite(value) or value < 0 or (name != "warmup" and value == 0)
        ):
            cli.error(f"{name} must be finite and positive (warmup may be zero)")
    if args.measurement == "resources" and (
        min(args.pid) < 1 or len(set(args.pid)) != len(args.pid)
    ):
        cli.error("PIDs must be positive and distinct")
    if args.measurement == "dns":
        if (
            not all(1 <= p <= 65535 for p in (args.baseline_port, args.agent_port))
            or args.baseline_port == args.agent_port
        ):
            cli.error("Use distinct DNS ports from 1 to 65535")
        if args.cache == "warm" and args.warmup < 1:
            cli.error("Warm-cache measurement needs warmup")
        if len(set(args.domain)) != len(args.domain):
            cli.error("Duplicate domains would distort sample counts")
    if args.measurement == "flow" and not args.lab_confirmed:
        cli.error(
            "Only run policy/lock measurement on a VM/test device: --lab-confirmed"
        )
    try:
        return args.run(args)
    except (OSError, ValueError, ImportError) as error:
        LOGGER.error(
            "[L6][web] Measurement could not complete (%s)", type(error).__name__
        )
        return 2


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    raise SystemExit(main())
