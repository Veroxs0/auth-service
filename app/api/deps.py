"""Shared dependencies for API endpoints."""

from typing import Annotated

from fastapi import Depends
from sqlalchemy.orm import Session

from app.database import get_db, SessionLocal
from app.models import User
from app.security import get_current_user, require_roles

DbSession = Annotated[Session, Depends(get_db)]
CurrentUser = Annotated[User, Depends(get_current_user)]

__all__ = ["get_db", "DbSession", "CurrentUser", "get_current_user", "require_roles"]
