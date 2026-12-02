"""Audit log retention regression tests (F-11)."""

from app.database import get_db
from app.main import app
from app.models import User, AuditLog


def test_audit_logs_preserved_after_user_deletion(client):
    """F-11: Deleting a user does not delete historical audit records."""
    from app.services.audit_service import record_audit
    from fastapi import Request

    assert client.post("/auth/register", json={"full_name": "Test User", "email": "user@example.com", "password": "StrongPass1"}).status_code == 201

    db = next(app.dependency_overrides[get_db]())
    try:
        user = db.query(User).filter(User.email == "user@example.com").one()

        # Create audit records belonging to the user
        record_audit(db, action="test_action_1", user_id=user.id, actor_email=user.email, request=None)
        record_audit(db, action="test_action_2", user_id=user.id, actor_email=user.email, request=None)

        audit_count_before = db.query(AuditLog).filter(AuditLog.user_id == user.id).count()
        assert audit_count_before == 3

        # Delete the user
        db.delete(user)
        db.commit()

        # Audit records must remain
        remaining = db.query(AuditLog).filter(AuditLog.action.in_(["test_action_1", "test_action_2"])).all()
        assert len(remaining) == 2

        # Their user_id must be NULL (ON DELETE SET NULL)
        for record in remaining:
            assert record.user_id is None

        # User must be gone
        assert db.query(User).filter(User.id == user.id).first() is None
    finally:
        db.close()

