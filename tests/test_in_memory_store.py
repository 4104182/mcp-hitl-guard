import pytest

from mcp_hitl_guard import InMemoryReplayStore, ReplayStoreFullError


def test_active_count_is_read_only_at_expiry() -> None:
    store = InMemoryReplayStore(clock=lambda: 0.0)
    assert store.mark_used("early", 1.0)
    assert store.mark_used("later", 2.0)

    assert store.active_count(now=1.0) == 1
    assert store.active_count(now=2.0) == 0
    assert store.active_count() == 2
    assert store.prune_expired(now=1.0) == 1
    assert store.prune_expired(now=1.0) == 0
    assert not store.mark_used("later", 2.0)


def test_prune_reclaims_capacity_using_store_clock() -> None:
    now = 0.0
    store = InMemoryReplayStore(max_entries=3, clock=lambda: now)
    assert store.mark_used("one", 1.0)
    assert store.mark_used("two", 2.0)
    assert store.mark_used("three", 3.0)
    with pytest.raises(ReplayStoreFullError):
        store.mark_used("four", 4.0)

    now = 2.0
    assert store.active_count() == 1
    assert store.prune_expired() == 2
    assert store.mark_used("four", 4.0)
    assert not store.mark_used("three", 3.0)
    assert store.active_count() == 2


@pytest.mark.parametrize("now", [False, True, float("nan"), float("inf"), float("-inf")])
def test_invalid_cutoff_preserves_entries(now: float) -> None:
    store = InMemoryReplayStore(clock=lambda: 0.0)
    assert store.mark_used("live", 1.0)
    with pytest.raises(ValueError):
        store.active_count(now=now)
    with pytest.raises(ValueError):
        store.prune_expired(now=now)
    assert not store.mark_used("live", 1.0)
