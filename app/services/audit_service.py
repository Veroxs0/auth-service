"""Persistent security audit records."""

import json
from datetime import datetime, timezone

from fastapi import Request
from sqlalchemy.orm import Session

from app.logging_config import get_security_logger
from app.models import AuditLog

security_logger = get_security_logger()


def record_audit(
    db: Session,
    *,
    action: str,
    user_id: int | None = None,
    actor_email: str | None = None,
    details: dict | None = None,
    request: Request | None = None,
) -> None:
    ip_address = None
    user_agent = None
    if request is not None:
        ip_address = request.client.host if request.client else None
        user_agent = request.headers.get("user-agent")

    try:
        db.add(
            AuditLog(
                user_id=user_id,
                actor_email=actor_email,
                action=action,
                details=json.dumps(details, default=str) if details else None,
                ip_address=ip_address,
                user_agent=user_agent,
                created_at=datetime.now(timezone.utc),
            )
        )
        db.commit()
    except Exception:
        db.rollback()
        security_logger.exception("audit_write_failed", extra={"action": action})
