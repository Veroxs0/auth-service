"""Regression tests for Redis connection recovery in auth abuse tracking."""

import sys
from threading import Lock
from types import SimpleNamespace

from app.services import auth_service
from app.monitoring.metrics import REDIS_CONNECTION_STATUS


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
    assert REDIS_CONNECTION_STATUS._value.get() == 0

    # Requests during the cooldown do not repeatedly attempt a connection.
    assert auth_service._get_redis_client() is None
    assert attempts == {"from_url": 1, "ping": 1}

    # Once the cooldown expires, the service retries and caches the healthy client.
    clock["now"] += auth_service.REDIS_CLIENT_RETRY_SECONDS
    client = auth_service._get_redis_client()
    assert client is not None
    assert attempts == {"from_url": 2, "ping": 2}
    assert REDIS_CONNECTION_STATUS._value.get() == 1
    assert auth_service._get_redis_client() is client
    assert attempts == {"from_url": 2, "ping": 2}


def test_redis_client_retries_after_cached_connection_fails(monkeypatch):
    attempts = {"from_url": 0}
    clock = {"now": 200.0}

    class FakeRedisClient:
        def ping(self):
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

    first_client = auth_service._get_redis_client()
    assert first_client is not None
    assert attempts["from_url"] == 1

    # Simulate an established Redis client whose next operation fails.
    auth_service._mark_redis_unavailable()
    assert REDIS_CONNECTION_STATUS._value.get() == 0
    assert auth_service._get_redis_client() is None
    assert attempts["from_url"] == 1

    clock["now"] += auth_service.REDIS_CLIENT_RETRY_SECONDS
    recovered_client = auth_service._get_redis_client()
    assert recovered_client is not None
    assert recovered_client is not first_client
    assert attempts["from_url"] == 2
    assert REDIS_CONNECTION_STATUS._value.get() == 1
