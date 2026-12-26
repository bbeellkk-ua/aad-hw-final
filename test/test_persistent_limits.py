"""Admission зберігається між незалежними limiter instances."""

from security.limits import PersistentRateLimiter


def test_restart_limit(tmp_path):
    path = tmp_path / "limits.db"
    assert PersistentRateLimiter(path, max_calls=1).check("session")[0]
    assert not PersistentRateLimiter(path, max_calls=1).check("session")[0]
    assert PersistentRateLimiter(path, max_calls=1).check("other")[0]