"""The timing guard itself: it must pass linear work and fail quadratic work."""
import pytest

from tests.timing import assert_scales_linearly


class FakeClock:
    """Time only moves when the code under test says so: deterministic, no sleeps."""

    def __init__(self):
        self.now = 0.0

    def __call__(self):
        return self.now


def _guard(seconds, clock=None):
    """Run the guard over a synthetic callable that costs ``seconds(len(text))``."""
    clock = clock or FakeClock()

    def work(text):
        clock.now += seconds(len(text))

    assert_scales_linearly(work, lambda n: "x" * n, "synthetic", clock=clock)


def test_linear_work_passes():
    _guard(lambda n: n * 1e-6)  # 0.24 s at 240 KB


def test_quadratic_work_fails_on_the_ceiling():
    with pytest.raises(AssertionError, match="synthetic: .* over the 2.0 s ceiling"):
        _guard(lambda n: (n / 100_000) ** 2 * 2.4)  # the v1.2.3 bug: 2.4 s at 100 KB


def test_quadratic_work_under_the_ceiling_fails_on_the_ratio():
    with pytest.raises(AssertionError, match="synthetic: .* grew faster than linear"):
        _guard(lambda n: (n / 240_000) ** 2 * 1.9)


def test_one_stall_is_forgiven():
    calls = []

    def seconds(n):
        calls.append(n)
        return 5.0 if len(calls) <= 10 else n * 1e-6  # the whole first measurement is slow

    _guard(seconds)
    assert len(calls) == 20
