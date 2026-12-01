"""Tests for parallel execution engine (unit-level, no browser)."""
from live.parallel import assess_target_parallel, crawl_parallel


def test_import():
    """Module imports cleanly."""
    assert callable(assess_target_parallel)
    assert callable(crawl_parallel)
