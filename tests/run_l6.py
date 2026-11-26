"""Run existing and L6 tests, retaining reproducible evidence without touching production."""

from __future__ import annotations

import argparse
import json
import logging
import re
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from pathlib import Path

from m4_support import environment, utc_now

ROOT = Path(__file__).resolve().parents[1]
LOGGER = logging.getLogger(__name__)


def run(command: list[str], output: Path) -> dict:
    start = time.perf_counter()
    result = subprocess.run(
        command,
        cwd=ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    output.write_text(result.stdout + result.stderr, encoding="utf-8")
    return {"exit_code": result.returncode, "elapsed_sec": time.perf_counter() - start}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out", type=Path, required=True, help="New evidence directory"
    )
    args = parser.parse_args()
    folder = args.out.resolve()
    folder.mkdir(parents=True, exist_ok=False)
    started = utc_now()
    node = shutil.which("node")
    if node is None:
        parser.error("Install Node.js before running this suite")
    py = run(
        [
            sys.executable,
            "-m",
            "pytest",
            "tests",
            "-v",
            "-o",
            "junit_family=xunit2",
            f"--junitxml={folder / 'pytest.xml'}",
        ],
        folder / "pytest.txt",
    )
    node_files = sorted(
        str(path.relative_to(ROOT)) for path in (ROOT / "tests").glob("test_*.mjs")
    )
    js = run([node, "--test", "--test-reporter=tap", *node_files], folder / "node.tap")
    git = run(["git", "rev-parse", "HEAD"], folder / "git-head.txt")
    run(["git", "status", "--short"], folder / "git-status.txt")
    run([node, "--version"], folder / "node-version.txt")
    cases = (
        ET.parse(folder / "pytest.xml").findall(".//testcase")
        if (folder / "pytest.xml").exists()
        else []
    )
    unique = {
        (case.get("classname"), case.get("name", "").split("[")[0]) for case in cases
    }
    tap = (folder / "node.tap").read_text(encoding="utf-8")
    summary = {
        "started_utc": started,
        "ended_utc": utc_now(),
        "environment": environment(),
        "python": {
            **py,
            "cases": len(cases),
            "unique_test_functions": len(unique),
            "failed": sum(
                case.find("failure") is not None or case.find("error") is not None
                for case in cases
            ),
            "skipped": sum(case.find("skipped") is not None for case in cases),
        },
        "node": {
            **js,
            "tests": (
                int(re.search(r"^# tests (\d+)", tap, re.MULTILINE)[1])
                if re.search(r"^# tests (\d+)", tap, re.MULTILINE)
                else None
            ),
        },
        "git_recorded": git["exit_code"] == 0,
        "classification": "unit/component mocks + local test-server smoke; NOT full-system integration or M4 performance",
    }
    (folder / "summary.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )
    LOGGER.info(
        "[L6][web] Test evidence saved; pytest=%s node=%s",
        py["exit_code"],
        js["exit_code"],
    )
    return 0 if py["exit_code"] == js["exit_code"] == 0 else 1


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    raise SystemExit(main())
