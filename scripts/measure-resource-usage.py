#!/usr/bin/env python3
"""Measure the ignored resource_usage_loopback_cost test in fresh processes."""

import argparse
import json
import os
from pathlib import Path
import platform
import re
import resource
import statistics
import subprocess
import sys
import tempfile
import time


def run(binary, mode):
    env = dict(os.environ, ZERO_RESOURCE_PROBE=mode, RUST_MIN_STACK="16777216")
    cmd = [str(binary), "resource_usage_loopback_cost", "--ignored", "--nocapture",
           "--test-threads=1"]
    with tempfile.TemporaryFile() as output:
        start = time.monotonic()
        with subprocess.Popen(cmd, env=env, stdout=output, stderr=subprocess.STDOUT) as child:
            _, status, usage = os.wait4(child.pid, 0)
            child.returncode = os.waitstatus_to_exitcode(status)
        wall = time.monotonic() - start
        output.seek(0)
        log = output.read().decode("utf-8", errors="replace")
    match = re.search(
        r"probe enabled=(true|false) successful=(\d+) p99_ns=(\d+) diagnostics_bytes=(\d+)", log
    )
    if child.returncode or "test result: ok. 1 passed" not in log or not match:
        raise SystemExit(log)
    enabled, count, p99, size = match.groups()
    if (enabled == "true") != (mode == "on") or int(count) != 1024:
        raise SystemExit(log)
    cpu = usage.ru_utime + usage.ru_stime
    return {
        "mode": mode,
        "success": int(count),
        "p99_ns": int(p99),
        "diagnostics_bytes": int(size),
        "cpu_ms": round(1000 * cpu, 3),
        "cpu_pct_one_core": round(100 * cpu / wall, 2),
        "wall_ms": round(1000 * wall, 3),
        "max_rss_bytes": usage.ru_maxrss * (1 if sys.platform == "darwin" else 1024),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path, help="release zero-proxy lib test executable")
    args = parser.parse_args()
    if sys.platform not in ("darwin", "linux"):
        parser.error("wait4 RSS units are defined for macOS and Linux only")
    if resource.getrlimit(resource.RLIMIT_NOFILE)[0] < 1024:
        parser.error("raise the process FD limit to at least 1024")
    binary = args.binary.resolve(strict=True)
    samples = [run(binary, mode) for modes in [("off", "on"), ("on", "off"), ("off", "on")]
               for mode in modes]
    medians = {
        mode: {key: statistics.median(row[key] for row in samples if row["mode"] == mode)
               for key in samples[0] if key != "mode"}
        for mode in ("off", "on")
    }
    print(json.dumps({
        "scenario": "stateless_service_loopback_v1",
        "platform": platform.platform(),
        "binary": binary.name,
        "live": 256,
        "warmup": 32,
        "attempts": 1024,
        "samples": samples,
        "medians": medians,
    }, indent=2))


if __name__ == "__main__":
    main()
