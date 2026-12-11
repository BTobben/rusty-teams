#!/usr/bin/env python3
"""Measure a native Linux Rusty Teams launch and its browser helpers."""

import argparse
import csv
import math
import os
import subprocess
import sys
import time
from pathlib import Path


def positive_seconds(value):
    seconds = float(value)
    if not math.isfinite(seconds) or seconds <= 0:
        raise argparse.ArgumentTypeError("enter a positive number of seconds")
    return seconds


def process_sample(session_id):
    ticks = {}
    pss_kib = 0
    memory_samples = 0
    for process in Path("/proc").iterdir():
        if not process.name.isdecimal():
            continue
        try:
            stat = (process / "stat").read_text().rsplit(")", 1)[1].split()
        except (OSError, UnicodeError):
            continue
        if int(stat[3]) != session_id or stat[0] in {"Z", "X"}:
            continue
        ticks[(int(process.name), int(stat[19]))] = int(stat[11]) + int(stat[12])
        try:
            for line in (process / "smaps_rollup").read_text().splitlines():
                if line.startswith("Pss:"):
                    pss_kib += int(line.split()[1])
                    memory_samples += 1
                    break
        except OSError:
            # Some browser processes restrict access to their memory statistics.
            continue
    return ticks, pss_kib, memory_samples


def measure(phase, process, seconds, clock_ticks):
    start = time.monotonic()
    previous_ticks = {} if phase == "startup" else None
    total_ticks = 0
    peak_pss_kib = 0
    peak_processes = 0
    incomplete = False
    while True:
        exit_code = process.poll()
        if exit_code is not None:
            raise RuntimeError(
                f"The original app process exited with status {exit_code} during {phase}. "
                "A first sign-in or account switch can restart the app. Use a profile that has "
                "already signed in and quit any running Rusty Teams instance before the run."
            )
        ticks, pss_kib, memory_samples = process_sample(process.pid)
        if previous_ticks is not None:
            total_ticks += sum(current - previous_ticks.get(pid, 0) for pid, current in ticks.items())
        previous_ticks = ticks
        peak_pss_kib = max(peak_pss_kib, pss_kib)
        peak_processes = max(peak_processes, len(ticks))
        incomplete |= memory_samples != len(ticks)
        elapsed = time.monotonic() - start
        if elapsed >= seconds:
            break
        time.sleep(min(0.5, seconds - elapsed))
    if incomplete:
        print(f"{phase}: PSS may be incomplete because some processes could not be read.", file=sys.stderr)
    return (
        phase, f"{elapsed:.2f}", f"{pss_kib / 1024:.2f}", f"{peak_pss_kib / 1024:.2f}",
        f"{100 * total_ticks / clock_ticks / elapsed:.2f}", len(ticks), peak_processes, memory_samples,
    )


def prompt(message):
    print(message, file=sys.stderr, flush=True)
    if not sys.stdin.readline():
        raise RuntimeError("Input ended before the measurement was complete.")


def main():
    parser = argparse.ArgumentParser(
        description=__doc__,
        epilog=(
            "For browser measurements, sign in once before benchmarking, then quit Rusty Teams. "
            "Use the same test account, chat, and browser for both runs. The demo mode has no "
            "sign-in browser. The app stays open after the run. "
            "CPU is reported as a percentage of one core. PSS apportions shared RAM. "
            "The samples can miss short-lived processes. "
            "Only processes in the new Linux session are sampled, so host helpers started "
            "outside that session (such as Flatpak helpers) are excluded."
        ),
    )
    parser.add_argument("--startup-seconds", type=positive_seconds, default=10)
    parser.add_argument("--idle-seconds", type=positive_seconds, default=120)
    parser.add_argument("--sample-seconds", type=positive_seconds, default=5)
    parser.add_argument("command", nargs=argparse.REMAINDER, help="e.g. -- ./target/release/teams")
    args = parser.parse_args()
    command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not command:
        parser.error("provide a Rusty Teams executable after --")
    if sys.platform != "linux":
        parser.error("this measurement requires Linux /proc")

    clock_ticks = os.sysconf("SC_CLK_TCK")
    process = subprocess.Popen(
        command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    writer = csv.writer(sys.stdout)
    writer.writerow((
        "phase", "seconds", "pss_mib", "peak_pss_mib", "cpu_percent_one_core",
        "processes", "peak_processes", "processes_with_pss",
    ))

    def record(phase, seconds):
        writer.writerow(measure(phase, process, seconds, clock_ticks))
        sys.stdout.flush()

    record("startup", args.startup_seconds)
    prompt("When Teams is fully loaded, press Enter to start the idle period.")
    print(f"Leaving Teams idle for {args.idle_seconds:g} seconds.", file=sys.stderr, flush=True)
    try:
        process.wait(timeout=args.idle_seconds)
    except subprocess.TimeoutExpired:
        pass
    record("idle", args.sample_seconds)
    prompt("Press Enter, then immediately open the same chat as in the other run.")
    record("chat", args.sample_seconds)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError) as error:
        sys.exit(str(error))
