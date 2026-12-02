"""Regression tests for Redis connection recovery in auth abuse tracking."""

import sys
from threading import Lock
from types import SimpleNamespace

from app.services import auth_service


def test_redis_client_retries_after_temporary_unavailability(monkeypatch):
    attempts = {"from_url": 0, "ping": 0}
    clock = {"now": 100.0}

    class FakeRedisClient:
        def ping(self):
            attempts["ping"] += 1
            if attempts["ping"] == 1:
                raise ConnectionError("Redis is temporarily unavailable")
            return True

    class FakeRedisFactory:
        @staticmethod
        def from_url(*args, **kwargs):
            attempts["from_url"] += 1
            return FakeRedisClient()

    monkeypatch.setitem(sys.modules, "redis", SimpleNamespace(Redis=FakeRedisFactory))
    monkeypatch.setattr(auth_service, "monotonic", lambda: clock["now"])
    monkeypatch.setattr(auth_service, "_redis_client", None)
    monkeypatch.setattr(auth_service, "_redis_retry_after", 0.0)
    monkeypatch.setattr(auth_service, "_redis_client_lock", Lock())

    # First connection attempt fails and schedules a bounded retry.
    assert auth_service._get_redis_client() is None
    assert attempts == {"from_url": 1, "ping": 1}

    # Requests during the cooldown do not repeatedly attempt a connection.
    assert auth_service._get_redis_client() is None
    assert attempts == {"from_url": 1, "ping": 1}

    # Once the cooldown expires, the service retries and caches the healthy client.
    clock["now"] += auth_service.REDIS_CLIENT_RETRY_SECONDS
    client = auth_service._get_redis_client()
    assert client is not None
    assert attempts == {"from_url": 2, "ping": 2}
    assert auth_service._get_redis_client() is client
    assert attempts == {"from_url": 2, "ping": 2}
