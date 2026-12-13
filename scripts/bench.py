"""Measure a command: median wall time over N runs and the peak resident memory of the child.

Usage: python3 scripts/bench.py [-n 5] -- <command> [args...]
Prints: "<median> s · peak <MB> MB" for the command (output discarded). Linux and macOS (`resource.getrusage`).
"""
import resource
import statistics
import subprocess
import sys
import time


def main() -> int:
    args = sys.argv[1:]
    n = 5
    if args[:1] == ["-n"]:
        n, args = int(args[1]), args[2:]
    if args[:1] == ["--"]:
        args = args[1:]
    times = []
    for _ in range(n):
        t = time.perf_counter()
        subprocess.run(args, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
        times.append(time.perf_counter() - t)
    peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss
    peak_mb = peak / (1024 * 1024) if sys.platform == "darwin" else peak / 1024
    print(f"{statistics.median(times):.3f} s · peak {peak_mb:.1f} MB")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
