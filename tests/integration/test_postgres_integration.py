"""PostgreSQL-only integration tests.

These exercise behaviour that SQLite cannot validate: transactional rollback,
row-level locking, enforced foreign keys and concurrent refresh-token use.

They are skipped unless ``TEST_DATABASE_URL`` points at PostgreSQL. Run with::

    TEST_DATABASE_URL=postgresql+psycopg2://user:pass@host:5432/db pytest \
        tests/integration/test_postgres_integration.py
"""

import os
import threading
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import sessionmaker

from app.database import Base, get_db as _database_get_db
from app.main import app, limiter
from app.models import AuditLog, RefreshToken, User

TEST_DATABASE_URL = os.environ.get("TEST_DATABASE_URL")

pytestmark = pytest.mark.skipif(
    not TEST_DATABASE_URL or not TEST_DATABASE_URL.startswith("postgresql"),
    reason="Requires TEST_DATABASE_URL pointing at a PostgreSQL database",
)


@pytest.fixture()
def pg_engine():
    engine = create_engine(TEST_DATABASE_URL, pool_pre_ping=True)
    Base.metadata.create_all(bind=engine)
    try:
        yield engine
    finally:
        Base.metadata.drop_all(bind=engine)
        engine.dispose()


@pytest.fixture()
def pg_session(pg_engine):
    session_local = sessionmaker(bind=pg_engine, autoflush=False, autocommit=False)
    db = session_local()
    try:
        yield db
    finally:
        db.close()


@pytest.fixture()
def pg_client(pg_engine):
    limiter.reset()
    session_local = sessionmaker(bind=pg_engine, autoflush=False, autocommit=False)

    def override_get_db():
        db = session_local()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[_database_get_db] = override_get_db
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.clear()
        limiter.reset()


def _make_user(email: str = "pg@example.com") -> User:
    return User(full_name="PG User", email=email, password_hash="x", role="engineer")


def test_transaction_rollback_discards_changes(pg_session):
    """Uncommitted changes are rolled back cleanly on PostgreSQL."""
    user = _make_user("rollback@example.com")
    pg_session.add(user)
    pg_session.flush()
    assert pg_session.query(User).filter(User.email == "rollback@example.com").count() == 1

    pg_session.rollback()

    assert pg_session.query(User).filter(User.email == "rollback@example.com").count() == 0


def test_row_level_locking_blocks_concurrent_writer(pg_engine):
    """A row locked with SELECT ... FOR UPDATE cannot be grabbed with NOWAIT."""
    session_local = sessionmaker(bind=pg_engine, autoflush=False, autocommit=False)
    holder = session_local()
    contender = session_local()
    try:
        user = _make_user("locked@example.com")
        holder.add(user)
        holder.commit()
        user_id = user.id

        # Holder acquires the row lock inside its transaction.
        locked = holder.query(User).filter(User.id == user_id).with_for_update().one()
        assert locked.id == user_id

        # A second transaction must fail immediately rather than read the row.
        with pytest.raises(OperationalError):
            contender.query(User).filter(User.id == user_id).with_for_update(nowait=True).one()

        # A failed NOWAIT aborts the contender's transaction; reset both sides.
        contender.rollback()
        holder.rollback()

        # After the lock is released the contender can read it again.
        assert contender.query(User).filter(User.id == user_id).one().id == user_id
    finally:
        holder.rollback()
        holder.close()
        contender.rollback()
        contender.close()


def test_foreign_key_constraint_enforced(pg_session):
    """Refresh tokens cannot reference a nonexistent user."""
    token = RefreshToken(
        token_hash="a" * 64,
        user_id=999999,
        expires_at=datetime.now(timezone.utc),
    )
    pg_session.add(token)

    with pytest.raises(IntegrityError):
        pg_session.commit()

    pg_session.rollback()


def test_audit_logs_survive_user_delete_with_fk_set_null(pg_session):
    """Deleting a user keeps audit history and nulls the FK (ON DELETE SET NULL)."""
    user = _make_user("audit-pg@example.com")
    pg_session.add(user)
    pg_session.commit()
    user_id = user.id

    pg_session.add_all(
        [
            AuditLog(user_id=user_id, actor_email=user.email, action="pg_audit_1"),
            AuditLog(user_id=user_id, actor_email=user.email, action="pg_audit_2"),
        ]
    )
    pg_session.commit()

    pg_session.delete(user)
    pg_session.commit()

    rows = (
        pg_session.query(AuditLog)
        .filter(AuditLog.action.in_(["pg_audit_1", "pg_audit_2"]))
        .all()
    )
    assert len(rows) == 2
    assert all(row.user_id is None for row in rows)
    assert pg_session.query(User).filter(User.id == user_id).first() is None


def test_concurrent_refresh_token_is_single_use(pg_client):
    """Two simultaneous refreshes with the same token: one wins, one is rejected."""
    assert (
        pg_client.post(
            "/auth/register",
            json={
                "full_name": "Concurrent User",
                "email": "concurrent@example.com",
                "password": "StrongPass1",
            },
        ).status_code
        == 201
    )
    login = pg_client.post(
        "/auth/login",
        json={"email": "concurrent@example.com", "password": "StrongPass1"},
    )
    assert login.status_code == 200
    refresh_token = login.json()["refresh_token"]

    barrier = threading.Barrier(2)
    results: list[int] = []
    lock = threading.Lock()

    def worker() -> None:
        client = TestClient(app)
        barrier.wait()
        response = client.post("/auth/refresh", json={"refresh_token": refresh_token})
        with lock:
            results.append(response.status_code)

    threads = [threading.Thread(target=worker) for _ in range(2)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(timeout=30)
    assert not any(thread.is_alive() for thread in threads)

    assert sorted(results) == [200, 401]
