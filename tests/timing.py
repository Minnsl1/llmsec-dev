"""
Timing guard for the tool extractor, tolerant of a slow or noisy runner.

The ceiling is the primary guard: linear extraction takes 0.01-0.2 s at 240 KB,
and the quadratic bug fixed in v1.2.3 would take about 14 s. The growth ratio
covers 16x in size (linear about 16-25x, quadratic about 256x); below the floor
timer noise dominates, so it only bites above it.
"""
import time

SMALL_CHARS = 15_000
LARGE_CHARS = 240_000
CEILING_SECONDS = 2.0
MAX_GROWTH = 64
FLOOR_SECONDS = 0.01
RUNS = 5


def best_time(work, text, clock=time.perf_counter, runs=RUNS):
    best = float("inf")
    for _ in range(runs):
        start = clock()
        work(text)
        best = min(best, clock() - start)
    return best


def _problem(work, make, clock):
    small = best_time(work, make(SMALL_CHARS), clock)
    large = best_time(work, make(LARGE_CHARS), clock)
    seen = f"{small:.4f} s at {SMALL_CHARS} chars, {large:.4f} s at {LARGE_CHARS}"
    if large >= CEILING_SECONDS:
        return f"{seen}: over the {CEILING_SECONDS} s ceiling"
    if large >= MAX_GROWTH * max(small, FLOOR_SECONDS):
        return f"{seen}: grew faster than linear"
    return None


def assert_scales_linearly(work, make, label, clock=time.perf_counter):
    """``work(make(n))`` must stay linear in ``n``. Measured again once before failing."""
    if not _problem(work, make, clock):
        return
    problem = _problem(work, make, clock)  # a scheduler stall does not repeat; a regression does
    assert not problem, f"{label}: {problem}"
