#!/usr/bin/env python3
"""Run every fuzz target for a bounded time under time and memory limits.

    python3 scripts/ci/fuzz.py [--seconds 60] [--target parquet]

Needs cargo-fuzz and a nightly toolchain. Targets are the `[[bin]]` entries
of fuzz/Cargo.toml; every one runs, even after another fails. A failure
exits 1 and names the target only: CI logs are public, and a failing input may
be an unfixed vulnerability (SECURITY.md). The input and the fuzzer's output
stay under fuzz/artifacts/; run the target locally to find it again.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tomllib
from pathlib import Path

FUZZ = Path(__file__).resolve().parents[2] / "fuzz"

# The TraceExport sample cap: longer input is refused before any parser runs.
MAX_INPUT_BYTES = 1024 * 1024
INPUT_TIMEOUT_SECONDS = 10
# A backstop for the whole process. The limit on one input is `heap_limit` in
# fuzz/src/lib.rs, which the replay test shares.
PROCESS_MEMORY_MB = 4096


def targets(manifest: Path) -> list[str]:
    with manifest.open("rb") as file:
        return [binary["name"] for binary in tomllib.load(file)["bin"]]


def run_command(target: str, seconds: int, toolchain: str) -> list[str]:
    # libFuzzer writes what it finds into the first directory only, so the
    # tracked seeds and regressions stay as committed. No address sanitizer:
    # the parsers are safe Rust, and it would only slow the run.
    return [
        "cargo",
        f"+{toolchain}",
        "fuzz",
        "run",
        "--sanitizer=none",
        target,
        f"generated/{target}",
        f"corpus/{target}",
        f"regressions/{target}",
        "--",
        f"-max_total_time={seconds}",
        f"-max_len={MAX_INPUT_BYTES}",
        f"-timeout={INPUT_TIMEOUT_SECONDS}",
        f"-rss_limit_mb={PROCESS_MEMORY_MB}",
    ]


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--seconds", type=int, default=60, help="time per target")
    parser.add_argument("--toolchain", default="nightly")
    parser.add_argument("--target", action="append", choices=targets(FUZZ / "Cargo.toml"))
    args = parser.parse_args(argv)

    # Start from the workspace lock file, so the targets run the versions that
    # ship and no second lock file goes stale; cargo only adds libFuzzer.
    shutil.copy(FUZZ.parent / "Cargo.lock", FUZZ / "Cargo.lock")

    # Built first, with its output shown; only the runs are kept quiet.
    build = ["cargo", f"+{args.toolchain}", "fuzz", "build", "--sanitizer=none"]
    subprocess.run(build, cwd=FUZZ, check=True)

    failed = []
    for target in args.target or targets(FUZZ / "Cargo.toml"):
        print(f"fuzz: {target} for {args.seconds}s", flush=True)
        (FUZZ / "generated" / target).mkdir(parents=True, exist_ok=True)
        (FUZZ / "artifacts").mkdir(exist_ok=True)
        command = run_command(target, args.seconds, args.toolchain)
        with (FUZZ / "artifacts" / f"{target}.log").open("wb") as log:
            run = subprocess.run(command, cwd=FUZZ, stdout=log, stderr=subprocess.STDOUT)
        if run.returncode != 0:
            failed.append(target)

    for target in failed:
        print(f"fuzz: {target} failed; see fuzz/artifacts/{target}.log", file=sys.stderr)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
